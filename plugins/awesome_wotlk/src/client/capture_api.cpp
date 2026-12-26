// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The capture tree, derived from the client's own bytes.  the design notes is
// the measurement and `the analysis scripts` is the re-derivation.
//
// capture_api.h states what the module translates and the measured table.  This
// file is the derivation.  It begins at the `CSimpleTop` constructor because
// that is the one function in the chain with an external name: the RTTI
// vtable's `lea` is unique, and the constructor's first two `TSExplicitList`
// initialisers are the frames list and the destroyed list.  From that body the
// rest is read outward:
//
//   ctor pair -> list offsets, link offsets, ctor extent
//   ctor extent -> the writable singleton cell + its getter leaf
//   ctor extent -> the RIP lea whose callee loads the cell and tail-jumps
//   that callee -> PaintScreen; the tail target -> OnLayerRender
//   OnLayerRender -> `lea [top+disp]` + `mov r32, 9` (strata and count)
//   .text -> the AddFrame tail (`levels_dirty`, node batch_dirty, flags test)
//   .text -> the being-scrolled body (`dirty_layers`, mask)
//   .text -> the parent walk (all occurrences must agree)
//   AddFrame -> the nodes array (array base, count rel, data rel)
//
// The scans are raw byte shapes; no disassembler runs here.  The two codegen
// shapes for the list initialisers are handled as one rule because build-8
// moved them out of line: the inline pair has `mov qword [this+disp], link`
// stores in the constructor body, the out-of-line pair has `lea rcx,[this+disp]`
// followed by a call whose callee's first `mov edx, imm32` is the link.  The
// same pair relation (same body, list stride 0x18, link stride 0x10) validates
// both.
//
// Two rules are deliberately not unique and are held to unanimity instead:
// the parent walk (three sites on seven of the nine releases, two on build-8
// and build-9) and the nodes-array readers (several calls, some leaves
// without `.pdata`).
// The first requires every occurrence to agree on the parent, the flags and
// the top-level bit; the second requires one array displacement to produce
// exactly one count read and exactly one data read, with the data read four
// bytes after the count read.
//
// Where a callee is a leaf the exception directory does not describe, its
// reads are taken from a short bounded window.  That is the same fallback
// §30's rank leaf and §48's hit leaf use: a leaf has no unwind info, and
// requiring one would refuse the client for being compiled rather than for
// being wrong.

#include "client/capture_api.h"

#include "client/frame_api.h"
#include "client/image.h"
#include "log.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace captureapi {
namespace {

// --- small things -----------------------------------------------------------

std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

uint8_t* Mutable(const uint8_t* p) { return const_cast<uint8_t*>(p); }

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

int64_t ReadI32(const uint8_t* p) {
    const uint32_t raw = static_cast<uint32_t>(p[0]) |
                         static_cast<uint32_t>(p[1]) << 8 |
                         static_cast<uint32_t>(p[2]) << 16 |
                         static_cast<uint32_t>(p[3]) << 24;
    return static_cast<int32_t>(raw);
}

uint32_t ReadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

bool Room(const uint8_t* p, const uint8_t* end, size_t n) {
    return p <= end && static_cast<size_t>(end - p) >= n;
}

bool InText(const Image& image, const uint8_t* p, size_t n) {
    return p != nullptr && p >= image.text.begin && p <= image.text.end &&
           static_cast<size_t>(image.text.end - p) >= n;
}

bool RexW(uint8_t b) { return (b & 0xF8) == 0x48; }

bool Writable(const Image& image, const uint8_t* p) {
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (p >= region.begin && p < region.end) {
            return region.writable;
        }
    }
    return false;
}

bool BodyAt(BodyLookup body, const uint8_t* at, Body& out) {
    if (body == nullptr || !body(at, out)) {
        return false;
    }
    return out.begin != nullptr && out.begin <= at && at < out.end;
}

bool BodyInText(const Image& image, const Body& body) {
    return body.begin != nullptr && body.begin >= image.text.begin &&
           body.end <= image.text.end && body.begin < body.end;
}

bool Fail(std::string& error, const std::string& message) {
    error = "captureapi: " + message;
    return false;
}

// A `mov qword [reg+disp32], imm32` list initialiser (the inline form, which
// seven of the nine releases use) or a `lea rcx,[reg+disp32]; call init` one
// (the out-of-line form of build-8 and build-9).
struct ListHit {
    const uint8_t* at = nullptr;
    int64_t disp = 0;
    uint32_t link = 0;
};

struct ListPair {
    ListHit frames;
    ListHit destroyed;
    Body ctor;
};

void ScanInlineLists(const Image& image, std::vector<ListHit>& out) {
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 12); ++p) {
        if (p[0] != 0x48 || p[1] != 0xC7) {
            continue;
        }
        const uint8_t modrm = p[2];
        if ((modrm >> 6) != 2 || ((modrm >> 3) & 7) != 0 ||
            (modrm & 7) == 4) {
            continue;
        }
        const int64_t disp = ReadI32(p + 3);
        const uint32_t link = ReadU32(p + 7);
        if (disp < 0x1800 || disp >= 0x1B00 || link < 0x400 || link > 0x500) {
            continue;
        }
        out.push_back({p, disp, link});
    }
}

void ScanOutOfLineLists(const Image& image, BodyLookup body,
                        std::vector<ListHit>& out) {
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 7); ++p) {
        if (!RexW(p[0]) || p[1] != 0x8D) {
            continue;
        }
        const uint8_t modrm = p[2];
        if ((modrm >> 6) != 2 || (modrm & 7) == 4) {
            continue;
        }
        const int64_t disp = ReadI32(p + 3);
        if (disp < 0x1800 || disp >= 0x1B00) {
            continue;
        }
        const uint8_t* const stop = Add(p, 7 + 0x18);
        const uint8_t* call = nullptr;
        for (const uint8_t* q = p + 7; q < stop && Room(q, end, 5); ++q) {
            if (q[0] == 0xE8) {
                call = q;
                break;
            }
        }
        if (call == nullptr) {
            continue;
        }
        const uint8_t* const init = Add(call, 5 + ReadI32(call + 1));
        if (!InText(image, init, 1)) {
            continue;
        }
        Body initBody;
        if (!BodyAt(body, init, initBody)) {
            continue;
        }
        const uint8_t* limit = initBody.end;
        if (Add(initBody.begin, 0x80) < limit) {
            limit = Add(initBody.begin, 0x80);
        }
        uint32_t link = 0;
        bool found = false;
        for (const uint8_t* q = initBody.begin; Room(q, limit, 5); ++q) {
            if (q[0] != 0xBA) {
                continue;
            }
            const uint32_t value = ReadU32(q + 1);
            if (value >= 0x400 && value <= 0x500) {
                link = value;
                found = true;
                break;
            }
        }
        if (!found) {
            continue;
        }
        out.push_back({p, disp, link});
    }
}

void CollectPairs(const std::vector<ListHit>& hits, BodyLookup body,
                  std::vector<ListPair>& out) {
    for (size_t i = 0; i < hits.size(); ++i) {
        for (size_t j = i + 1; j < hits.size(); ++j) {
            const ListHit& a = hits[i];
            const ListHit& b = hits[j];
            if (std::llabs(a.disp - b.disp) != 0x18 ||
                std::llabs(static_cast<int64_t>(a.link) -
                           static_cast<int64_t>(b.link)) != 0x10) {
                continue;
            }
            Body ba;
            Body bb;
            if (!BodyAt(body, a.at, ba) || !BodyAt(body, b.at, bb)) {
                continue;
            }
            if (ba.begin != bb.begin || ba.end != bb.end) {
                continue;
            }
            ListPair pair;
            if (a.disp < b.disp) {
                pair.frames = a;
                pair.destroyed = b;
            } else {
                pair.frames = b;
                pair.destroyed = a;
            }
            pair.ctor = ba;
            out.push_back(pair);
        }
    }
}

// A constructor `lea` whose target loads the singleton cell and ends in a
// tail jump.  The target is `PaintScreen`; the tail jump names
// `OnLayerRender`.
struct PaintHit {
    const uint8_t* site = nullptr;
    const uint8_t* paint = nullptr;
    Body body;
    const uint8_t* render = nullptr;
};

void ScanPaint(const Image& image, const Body& ctor, const uint8_t* cell,
               BodyLookup body, std::vector<PaintHit>& out) {
    for (const uint8_t* p = ctor.begin; Room(p, ctor.end, 7); ++p) {
        if (p[0] != 0x48 || p[1] != 0x8D) {
            continue;
        }
        const uint8_t modrm = p[2];
        if ((modrm >> 6) != 0 || (modrm & 7) != 5) {
            continue;
        }
        const uint8_t* const paint = Add(p, 7 + ReadI32(p + 3));
        if (!InText(image, paint, 1)) {
            continue;
        }
        Body paintBody;
        if (!BodyAt(body, paint, paintBody) ||
            !BodyInText(image, paintBody)) {
            continue;
        }
        bool loads = false;
        for (const uint8_t* q = paintBody.begin;
             Room(q, paintBody.end, 7); ++q) {
            if (q[0] == 0x48 && q[1] == 0x8B && (q[2] >> 6) == 0 &&
                (q[2] & 7) == 5 && Add(q, 7 + ReadI32(q + 3)) == cell) {
                loads = true;
                break;
            }
        }
        if (!loads) {
            continue;
        }
        if (static_cast<size_t>(paintBody.end - paintBody.begin) < 5 ||
            paintBody.end[-5] != 0xE9) {
            continue;
        }
        const uint8_t* const render =
            Add(paintBody.end - 5, 5 + ReadI32(paintBody.end - 4));
        if (!InText(image, render, 1) ||
            (render >= paintBody.begin && render < paintBody.end)) {
            continue;
        }
        out.push_back({p, paint, paintBody, render});
    }
}

struct AddFrameHit {
    const uint8_t* at = nullptr;
    uint8_t base = 0;
    int64_t levels = 0;
    int64_t nodeDirty = 0;
};

void ScanAddFrame(const Image& image, std::vector<AddFrameHit>& out) {
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 7); ++p) {
        if (p[0] != 0xC7) {
            continue;
        }
        const uint8_t modrm = p[1];
        if ((modrm >> 6) != 1 || ((modrm >> 3) & 7) != 0 ||
            (modrm & 7) == 4) {
            continue;
        }
        if (ReadU32(p + 3) != 1) {
            continue;
        }
        const uint8_t base = modrm & 7;
        const int64_t levels = static_cast<int8_t>(p[2]);
        const uint8_t* stop = Add(p, 7 + 0x50);
        if (stop > end) {
            stop = end;
        }
        for (const uint8_t* j = p + 7; Room(j, stop, 6); ++j) {
            if (j[0] != 0x39) {
                continue;
            }
            const uint8_t cmpModrm = j[1];
            if ((cmpModrm >> 6) != 2 || (cmpModrm & 7) == 4) {
                continue;
            }
            const int64_t nodeDirty = ReadI32(j + 2);
            if (nodeDirty < 0 || nodeDirty >= 0x1000) {
                break;
            }
            const uint8_t* setne = nullptr;
            for (const uint8_t* k = j + 6; Room(k, stop, 3) && k < j + 16; ++k) {
                if (k[0] == 0x0F && k[1] == 0x95 && (k[2] >> 6) == 3) {
                    setne = k;
                    break;
                }
            }
            if (setne != nullptr) {
                const uint8_t setReg = setne[2] & 7;
                for (const uint8_t* l = setne + 3;
                     Room(l, stop, 2) && l < setne + 13; ++l) {
                    if (l[0] != 0x09) {
                        continue;
                    }
                    const uint8_t orModrm = l[1];
                    if ((orModrm >> 6) == 0 && (orModrm & 7) == base &&
                        ((orModrm >> 3) & 7) == setReg) {
                        out.push_back({p, base, levels, nodeDirty});
                    }
                    break;
                }
            }
            break;
        }
    }
}

// The `mov dword [node+disp32], -1` cross-check on the AddFrame body.
int CountNodeMinusOne(const Body& body, int64_t nodeDirty) {
    int count = 0;
    for (const uint8_t* p = body.begin; Room(p, body.end, 10); ++p) {
        if (p[0] != 0xC7) {
            continue;
        }
        const uint8_t modrm = p[1];
        if ((modrm >> 6) != 2 || ((modrm >> 3) & 7) != 0 ||
            (modrm & 7) == 4) {
            continue;
        }
        if (ReadI32(p + 2) == nodeDirty && ReadU32(p + 6) == 0xFFFFFFFFu) {
            ++count;
        }
    }
    return count;
}

// The loop bound: AddFrame's body contains one `cmp r32, [strata+d]` with a
// matching `mov [strata+d], r32` store, d between levels_dirty and the nodes
// array.  That is `top_level`, and the store is the grow the compare guards.
int CountTopLevel(const Body& body, uint8_t base, int64_t levelsDirty,
                  int64_t arrayBase, int64_t& found) {
    int count = 0;
    for (const uint8_t* p = body.begin; Room(p, body.end, 3); ++p) {
        // A prefixed compare is one instruction.  It matches at its REX
        // prefix; skip the unprefixed view of the same `3B`.
        if ((*p & 0xF0) != 0x40 && p > body.begin &&
            (p[-1] & 0xF0) == 0x40) {
            continue;
        }
        const uint8_t* q = p;
        if ((*q & 0xF0) == 0x40) {
            ++q;
        }
        if (!Room(q, body.end, 2) || q[0] != 0x3B) {
            continue;
        }
        const uint8_t modrm = q[1];
        const uint8_t mod = modrm >> 6;
        if ((mod != 1 && mod != 2) || (modrm & 7) != base) {
            continue;
        }
        const size_t size = mod == 1 ? 1 : 4;
        if (!Room(q + 2, body.end, size)) {
            continue;
        }
        const int64_t disp =
            mod == 1 ? static_cast<int8_t>(q[2]) : ReadI32(q + 2);
        if (disp <= levelsDirty || disp >= arrayBase || (disp & 3) != 0) {
            continue;
        }
        bool stored = false;
        for (const uint8_t* s = body.begin; Room(s, body.end, 3); ++s) {
            const uint8_t* r = s;
            if ((*r & 0xF0) == 0x40) {
                ++r;
            }
            if (!Room(r, body.end, 2) || r[0] != 0x89) {
                continue;
            }
            const uint8_t storeModrm = r[1];
            const uint8_t storeMod = storeModrm >> 6;
            if ((storeMod != 1 && storeMod != 2) ||
                (storeModrm & 7) != base || ((storeModrm >> 3) & 7) == 4) {
                continue;
            }
            const size_t storeSize = storeMod == 1 ? 1 : 4;
            if (!Room(r + 2, body.end, storeSize)) {
                continue;
            }
            const int64_t storeDisp =
                storeMod == 1 ? static_cast<int8_t>(r[2]) : ReadI32(r + 2);
            if (storeDisp == disp) {
                stored = true;
                break;
            }
        }
        if (stored) {
            found = disp;
            ++count;
        }
    }
    return count;
}

// The one being-scrolled test in AddFrame's body.
int CountStateFlagsTests(const Body& body, int64_t& disp) {
    int count = 0;
    for (const uint8_t* p = body.begin; Room(p, body.end, 10); ++p) {
        if (p[0] != 0xF7) {
            continue;
        }
        const uint8_t modrm = p[1];
        if ((modrm >> 6) != 2 || (modrm & 7) == 4 ||
            ((modrm >> 3) & 7) != 0) {
            continue;
        }
        if (ReadU32(p + 6) != kBeingScrolled) {
            continue;
        }
        disp = ReadI32(p + 2);
        ++count;
    }
    return count;
}

struct DirtyHit {
    const uint8_t* at = nullptr;
    uint8_t base = 0;
    int64_t disp = 0;
    uint32_t mask = 0;
};

void ScanDirtyBodies(const Image& image, int64_t stateFlags, uint8_t bit,
                     BodyLookup body, std::vector<DirtyHit>& out) {
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 4); ++p) {
        if (p[0] != 0x83) {
            continue;
        }
        const uint8_t modrm = p[1];
        if (((modrm >> 3) & 7) != 1 || (modrm & 7) == 4) {
            continue;
        }
        const uint8_t mod = modrm >> 6;
        int64_t disp = 0;
        uint32_t mask = 0;
        if (mod == 2) {
            if (!Room(p, end, 7)) {
                continue;
            }
            disp = ReadI32(p + 2);
            mask = p[6];
        } else if (mod == 1) {
            disp = static_cast<int8_t>(p[2]);
            mask = p[3];
        } else {
            continue;
        }
        if (mask != kDirtyLayers) {
            continue;
        }
        Body dirtyBody;
        if (!BodyAt(body, p, dirtyBody) || !BodyInText(image, dirtyBody)) {
            continue;
        }
        int stores = 0;
        int toggles = 0;
        for (const uint8_t* q = dirtyBody.begin;
             Room(q, dirtyBody.end, 7); ++q) {
            if (q[0] == 0x89) {
                const uint8_t storeModrm = q[1];
                const uint8_t storeMod = storeModrm >> 6;
                if ((storeMod == 1 || storeMod == 2) &&
                    (storeModrm & 7) == (modrm & 7) &&
                    ((storeModrm >> 3) & 7) != 4) {
                    const int64_t at =
                        storeMod == 1 ? static_cast<int8_t>(q[2])
                                      : ReadI32(q + 2);
                    if (at == stateFlags) {
                        ++stores;
                    }
                }
            }
            if (q[0] == 0x0F && q[1] == 0xBA) {
                const uint8_t baModrm = q[2];
                if ((baModrm >> 6) == 3 &&
                    (((baModrm >> 3) & 7) == 5 ||
                     ((baModrm >> 3) & 7) == 6) &&
                    q[3] == bit) {
                    ++toggles;
                }
            }
        }
        if (stores >= 2 && toggles >= 2) {
            out.push_back({p, static_cast<uint8_t>(modrm & 7), disp, mask});
        }
    }
}

struct ParentHit {
    const uint8_t* at = nullptr;
    int64_t parent = 0;
    int64_t flags = 0;
    uint8_t bit = 0;
};

void ScanParentWalks(const Image& image, std::vector<ParentHit>& out) {
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 13); ++p) {
        if (p[0] != 0x48 || p[1] != 0x8B || p[2] != 0x9B) {
            continue;
        }
        const int64_t parent = ReadI32(p + 3);
        if (parent < 0x80 || parent >= 0x400) {
            continue;
        }
        const uint8_t* const q = p + 7;
        if (!Room(q, end, 3) || q[0] != 0x48 || q[1] != 0x85 ||
            q[2] != 0xDB) {
            continue;
        }
        for (const uint8_t* k = q + 3;
             Room(k, end, 7) && k < q + 3 + 0x14; ++k) {
            if (k[0] == 0xF6 && k[1] == 0x83) {
                out.push_back({p, parent, ReadI32(k + 2), k[6]});
                break;
            }
        }
    }
}

// One reader of the nodes array: a count or a data reload, at a displacement
// that is relative to the array base `rcx` was set to.
struct ArrayRead {
    int64_t base = 0;
    bool isCount = false;
    int64_t rel = 0;
};

void ScanArrayReads(const Image& image, const Body& addFrame,
                    uint8_t strataBase, BodyLookup body,
                    std::vector<ArrayRead>& out) {
    const uint8_t* const textEnd = image.text.end;
    for (const uint8_t* p = addFrame.begin; Room(p, addFrame.end, 4); ++p) {
        int64_t base = 0;
        const uint8_t* after = nullptr;
        if (RexW(p[0]) && p[1] == 0x8D) {
            const uint8_t modrm = p[2];
            if (((modrm >> 3) & 7) != 1 || (modrm & 7) != strataBase) {
                continue;
            }
            const uint8_t mod = modrm >> 6;
            if (mod == 2 && Room(p, addFrame.end, 7)) {
                base = ReadI32(p + 3);
                after = p + 7;
            } else if (mod == 1) {
                base = static_cast<int8_t>(p[3]);
                after = p + 4;
            } else {
                continue;
            }
        } else if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xC1) {
            base = static_cast<int8_t>(p[3]);
            after = p + 4;
        } else if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xC1 &&
                   Room(p, addFrame.end, 7)) {
            base = ReadI32(p + 3);
            after = p + 7;
        } else {
            continue;
        }
        if (base < 0x8 || base >= 0x100) {
            continue;
        }
        const uint8_t* call = nullptr;
        for (const uint8_t* q = after;
             q < Add(after, 0x20) && Room(q, textEnd, 5); ++q) {
            if (q[0] == 0xE8) {
                call = q;
                break;
            }
        }
        if (call == nullptr) {
            continue;
        }
        const uint8_t* const target = Add(call, 5 + ReadI32(call + 1));
        if (!InText(image, target, 1)) {
            continue;
        }
        Body callee;
        const uint8_t* begin = target;
        const uint8_t* finish = nullptr;
        if (BodyAt(body, target, callee) && BodyInText(image, callee)) {
            begin = callee.begin;
            finish = callee.end;
        } else {
            finish = Add(target, 0x60);
            if (finish > textEnd) {
                finish = textEnd;
            }
        }
        for (const uint8_t* q = begin; Room(q, finish, 4); ++q) {
            const uint8_t modrm = q[1];
            const uint8_t mod = modrm >> 6;
            if ((mod != 1 && mod != 2) || (modrm & 7) != 1) {
                continue;
            }
            const size_t size = mod == 1 ? 1 : 4;
            if (!Room(q + 2, finish, size)) {
                continue;
            }
            const int64_t rel =
                mod == 1 ? static_cast<int8_t>(q[2]) : ReadI32(q + 2);
            if (rel < 0 || rel >= 0x100) {
                continue;
            }
            const bool rexBefore = q > begin && RexW(q[-1]);
            if (!rexBefore &&
                ((q[0] == 0x3B && ((modrm >> 3) & 7) == 2) ||
                 (q[0] == 0x8B && ((modrm >> 3) & 7) == 0))) {
                out.push_back({base, true, rel});
            }
            if (rexBefore && (q[0] == 0x8B || q[0] == 0x8D)) {
                out.push_back({base, false, rel});
            }
        }
    }
}

}  // namespace

bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error) {
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no .text to scan");
    }

    Targets t;

    // --- the two lists -----------------------------------------------------
    std::vector<ListHit> inlineHits;
    std::vector<ListHit> outOfLineHits;
    ScanInlineLists(image, inlineHits);
    ScanOutOfLineLists(image, body, outOfLineHits);

    std::vector<ListPair> inlinePairs;
    std::vector<ListPair> outOfLinePairs;
    CollectPairs(inlineHits, body, inlinePairs);
    CollectPairs(outOfLineHits, body, outOfLinePairs);

    const size_t pairCount = inlinePairs.size() + outOfLinePairs.size();
    if (pairCount == 0) {
        return Fail(error, "no pair of list initialisers (list stride 0x18, "
                           "link stride 0x10) in one constructor body; "
                           "CSimpleTop's constructor is missing");
    }
    if (pairCount > 1) {
        return Fail(error, "the image holds " + std::to_string(pairCount) +
                               " list-initialiser pairs; CSimpleTop's "
                               "constructor is not unique");
    }
    const ListPair pair =
        inlinePairs.empty() ? outOfLinePairs[0] : inlinePairs[0];
    if (!BodyInText(image, pair.ctor)) {
        return Fail(error, "the constructor's body at rva " +
                               Hex(RvaOf(image, pair.ctor.begin)) +
                               " is not inside .text");
    }
    t.constructor = Mutable(pair.ctor.begin);
    t.framesListOffset = static_cast<size_t>(pair.frames.disp);
    t.framesLinkOffset = pair.frames.link;
    t.destroyedListOffset = static_cast<size_t>(pair.destroyed.disp);
    t.destroyedLinkOffset = pair.destroyed.link;

    // --- the singleton -----------------------------------------------------
    std::vector<const uint8_t*> cells;
    for (const uint8_t* p = pair.ctor.begin;
         Room(p, pair.ctor.end, 7); ++p) {
        if (p[0] != 0x48 || p[1] != 0x89 || (p[2] >> 6) != 0 ||
            (p[2] & 7) != 5) {
            continue;
        }
        const uint8_t* const cell = Add(p, 7 + ReadI32(p + 3));
        if (Writable(image, cell)) {
            cells.push_back(cell);
        }
    }
    if (cells.size() != 1) {
        return Fail(error, std::to_string(cells.size()) +
                               " writable RIP-relative qword store(s) in "
                               "CSimpleTop's constructor; the singleton cell "
                               "is not unique");
    }
    const uint8_t* const cell = cells[0];
    t.cell = Mutable(cell);

    std::vector<const uint8_t*> getters;
    for (const uint8_t* p = image.text.begin;
         Room(p, image.text.end, 8); ++p) {
        if (p[0] == 0x48 && p[1] == 0x8B && (p[2] & 0xC7) == 0x05 &&
            p[7] == 0xC3 && Add(p, 7 + ReadI32(p + 3)) == cell) {
            getters.push_back(p);
        }
    }
    if (getters.size() != 1) {
        return Fail(error, std::to_string(getters.size()) +
                               " `mov rax,[rip+cell]; ret` leaf(s) for the "
                               "singleton cell; CSimpleTop::get is not unique");
    }
    t.getter = Mutable(getters[0]);

    // --- PaintScreen and OnLayerRender -------------------------------------
    std::vector<PaintHit> paints;
    ScanPaint(image, pair.ctor, cell, body, paints);
    if (paints.size() != 1) {
        return Fail(error, std::to_string(paints.size()) +
                               " PaintScreen candidate(s) in the constructor; "
                               "the cell-loading tail-jumping function is not "
                               "unique");
    }
    const PaintHit& paint = paints[0];
    t.paintScreen = Mutable(paint.paint);
    t.onLayerRender = Mutable(paint.render);

    Body renderBody;
    if (!BodyAt(body, paint.render, renderBody) ||
        !BodyInText(image, renderBody)) {
        return Fail(error, "the tail jump lands at rva " +
                               Hex(RvaOf(image, paint.render)) +
                               ", which is not a function the exception "
                               "directory states");
    }

    // The strata run: one `lea [top+disp]` with a strata-sized displacement
    // and one `mov r32, 9`, both in OnLayerRender's body.
    int strataLeas = 0;
    int64_t strataDisp = 0;
    int strataMoves = 0;
    uint32_t strataCount = 0;
    for (const uint8_t* p = renderBody.begin;
         Room(p, renderBody.end, 7); ++p) {
        if (RexW(p[0]) && p[1] == 0x8D) {
            const uint8_t modrm = p[2];
            if ((modrm >> 6) == 2 && (modrm & 7) != 4) {
                const int64_t disp = ReadI32(p + 3);
                if (disp >= 0x1000 && disp < 0x4000) {
                    ++strataLeas;
                    strataDisp = disp;
                }
            }
        }
        if ((p[0] >= 0xB8 && p[0] <= 0xBF) &&
            !(p > renderBody.begin && p[-1] == 0x41) &&
            ReadU32(p + 1) == kStrataCount) {
            ++strataMoves;
            strataCount = ReadU32(p + 1);
        }
        if (p[0] == 0x41 && p[1] >= 0xB8 && p[1] <= 0xBF &&
            Room(p, renderBody.end, 6) && ReadU32(p + 2) == kStrataCount) {
            ++strataMoves;
            strataCount = ReadU32(p + 2);
        }
    }
    if (strataLeas != 1) {
        return Fail(error, std::to_string(strataLeas) +
                               " strata `lea`(s) in OnLayerRender; expected "
                               "one");
    }
    if (strataMoves != 1) {
        return Fail(error, std::to_string(strataMoves) +
                               " `mov r32, 9` in OnLayerRender; expected one");
    }
    t.strataOffset = static_cast<size_t>(strataDisp);
    t.strataCount = strataCount;
    if (t.strataOffset <= t.destroyedListOffset) {
        return Fail(error, "the strata array at +" +
                               Hex(t.strataOffset) +
                               " does not follow the destroyed list at +" +
                               Hex(t.destroyedListOffset));
    }

    // --- AddFrame ----------------------------------------------------------
    std::vector<AddFrameHit> addFrames;
    ScanAddFrame(image, addFrames);
    if (addFrames.size() != 1) {
        return Fail(error, std::to_string(addFrames.size()) +
                               " AddFrame tail(s); the levels/node-dirty "
                               "sequence is not unique");
    }
    const AddFrameHit& addFrame = addFrames[0];
    Body addFrameBody;
    if (!BodyAt(body, addFrame.at, addFrameBody) ||
        !BodyInText(image, addFrameBody)) {
        return Fail(error, "the AddFrame tail at rva " +
                               Hex(RvaOf(image, addFrame.at)) +
                               " is not in a function the exception directory "
                               "states");
    }
    t.addFrame = Mutable(addFrameBody.begin);
    t.strataLevelsDirty = static_cast<size_t>(addFrame.levels);
    t.nodeBatchDirty = static_cast<size_t>(addFrame.nodeDirty);

    if (CountNodeMinusOne(addFrameBody, addFrame.nodeDirty) != 1) {
        return Fail(error, "AddFrame's body does not hold exactly one "
                           "`mov dword [node+" +
                               Hex(addFrame.nodeDirty) +
                               "], -1` matching the tail's compare");
    }

    int64_t stateFlags = 0;
    const int stateTests = CountStateFlagsTests(addFrameBody, stateFlags);
    if (stateTests != 1) {
        return Fail(error, std::to_string(stateTests) +
                               " `test dword [frame+disp], 0x2000` in "
                               "AddFrame's body; expected one");
    }
    if (stateFlags <= 0) {
        return Fail(error, "AddFrame's being-scrolled test reads +" +
                               Hex(static_cast<uint64_t>(stateFlags)) +
                               ", which is not a frame field offset");
    }
    t.stateFlagsOffset = static_cast<size_t>(stateFlags);
    t.beingScrolled = kBeingScrolled;

    // --- the dirty body ----------------------------------------------------
    //
    // The bit index is upstream's 0x2000 folded to its position; the
    // dirty body toggles it with btr/bts.
    uint8_t bit = 0;
    while ((kBeingScrolled >> bit) != 1) {
        ++bit;
    }
    std::vector<DirtyHit> dirtyBodies;
    ScanDirtyBodies(image, stateFlags, bit, body, dirtyBodies);
    if (dirtyBodies.size() != 1) {
        return Fail(error, std::to_string(dirtyBodies.size()) +
                               " body(ies) matching the being-scrolled "
                               "dirty-layers shape; expected one");
    }
    const DirtyHit& dirty = dirtyBodies[0];
    if (dirty.disp <= 0) {
        return Fail(error, "the dirty body writes +" +
                               Hex(static_cast<uint64_t>(dirty.disp)) +
                               ", which is not a frame field offset");
    }
    t.dirtyBody = Mutable(dirty.at);
    t.dirtyLayersOffset = static_cast<size_t>(dirty.disp);
    t.dirtyLayersMask = dirty.mask;

    // --- the parent walk ---------------------------------------------------
    std::vector<ParentHit> walks;
    ScanParentWalks(image, walks);
    if (walks.empty()) {
        return Fail(error, "no parent walk "
                           "(`mov rbx,[rbx+parent]; test rbx,rbx; test byte "
                           "[rbx+flags], bit`) in .text");
    }
    for (const ParentHit& walk : walks) {
        if (walk.parent != walks[0].parent ||
            walk.flags != walks[0].flags || walk.bit != walks[0].bit) {
            return Fail(error, "the parent walks disagree: rva " +
                                   Hex(RvaOf(image, walk.at)) + " says parent "
                                   "+" + Hex(static_cast<uint64_t>(walk.parent)) +
                                   ", flags +" +
                                   Hex(static_cast<uint64_t>(walk.flags)) +
                                   ", bit " + std::to_string(walk.bit));
        }
    }
    if (walks[0].flags != stateFlags) {
        return Fail(error, "the parent walk tests flag offset +" +
                               Hex(static_cast<uint64_t>(walks[0].flags)) +
                               ", where AddFrame's being-scrolled test says +" +
                               Hex(static_cast<uint64_t>(stateFlags)));
    }
    if (walks[0].bit != kTopLevel) {
        return Fail(error, "the parent walk tests bit " +
                               std::to_string(walks[0].bit) +
                               ", where eFlagToplevel is 1");
    }
    t.parentOffset = static_cast<size_t>(walks[0].parent);
    t.topLevel = kTopLevel;

    // --- the nodes array ---------------------------------------------------
    std::vector<ArrayRead> reads;
    ScanArrayReads(image, addFrameBody, addFrame.base, body, reads);

    std::vector<int64_t> bases;
    for (const ArrayRead& read : reads) {
        if (std::find(bases.begin(), bases.end(), read.base) == bases.end()) {
            bases.push_back(read.base);
        }
    }
    int qualifying = 0;
    int64_t arrayBase = 0;
    int64_t countRel = 0;
    int64_t dataRel = 0;
    for (const int64_t base : bases) {
        std::vector<int64_t> counts;
        std::vector<int64_t> datas;
        for (const ArrayRead& read : reads) {
            if (read.base != base) {
                continue;
            }
            std::vector<int64_t>& side = read.isCount ? counts : datas;
            if (std::find(side.begin(), side.end(), read.rel) == side.end()) {
                side.push_back(read.rel);
            }
        }
        if (counts.size() != 1 || datas.size() != 1) {
            continue;
        }
        if (datas[0] != counts[0] + 4) {
            continue;
        }
        ++qualifying;
        arrayBase = base;
        countRel = counts[0];
        dataRel = datas[0];
    }
    if (qualifying != 1) {
        return Fail(error, std::to_string(qualifying) +
                               " nodes-array displacement(s) produce both one "
                               "count read and one four-byte-later data read; "
                               "expected one");
    }
    if (static_cast<size_t>(arrayBase) <= t.strataLevelsDirty) {
        return Fail(error, "the nodes array at +" +
                               Hex(static_cast<uint64_t>(arrayBase)) +
                               " does not follow levels_dirty at +" +
                               Hex(t.strataLevelsDirty));
    }
    t.nodesArrayOffset = static_cast<size_t>(arrayBase);
    t.nodesCountOffset = static_cast<size_t>(arrayBase + countRel);
    t.nodesDataOffset = static_cast<size_t>(arrayBase + dataRel);

    // `batch_dirty` is the tail's `or [strata], reg`: mod=00, no displacement,
    // so the field is at +0 by the shape rather than by assumption.
    t.strataBatchDirty = 0;

    int64_t topLevel = 0;
    const int topLevels =
        CountTopLevel(addFrameBody, addFrame.base, addFrame.levels,
                      arrayBase, topLevel);
    if (topLevels != 1) {
        return Fail(error, std::to_string(topLevels) +
                               " loop-bound compare(s) with a matching store "
                               "between levels_dirty and the nodes array in "
                               "AddFrame's body; top_level is not unique");
    }
    t.strataTopLevel = static_cast<size_t>(topLevel);

    // --- the borrowed frame fields ----------------------------------------
    if (relations.visibleOffset == static_cast<size_t>(stateFlags) ||
        relations.visibleOffset == static_cast<size_t>(dirty.disp) ||
        relations.visibleOffset == static_cast<size_t>(walks[0].parent) ||
        static_cast<size_t>(stateFlags) == static_cast<size_t>(dirty.disp) ||
        static_cast<size_t>(stateFlags) ==
            static_cast<size_t>(walks[0].parent) ||
        static_cast<size_t>(dirty.disp) ==
            static_cast<size_t>(walks[0].parent)) {
        return Fail(error, "the frame fields are not distinct: is_drawn +" +
                               Hex(relations.visibleOffset) +
                               ", state flags +" +
                               Hex(static_cast<uint64_t>(stateFlags)) +
                               ", dirty layers +" +
                               Hex(static_cast<uint64_t>(dirty.disp)) +
                               ", parent +" +
                               Hex(static_cast<uint64_t>(walks[0].parent)));
    }
    t.visibleOffset = relations.visibleOffset;
    t.subobjectOffset = relations.subobjectOffset;
    t.rectOffset = relations.rectOffset;

    out = t;
    return true;
}

namespace {

Targets g_targets;
bool g_ready = false;

bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    if (!frameapi::Ready()) {
        error = "the frame module has not resolved, so the frame's subobject, "
                "rect and is_drawn offset are not known";
        return false;
    }

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= limit) {
            continue;
        }
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(limit - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        Region region;
        region.begin = start;
        region.end = start + span;
        region.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            if (!haveText) {
                image.text = region;
                haveText = true;
            }
            continue;
        }
        data.push_back(region);
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Relations relations;
    relations.subobjectOffset = frameapi::Get().subobjectOffset;
    relations.rectOffset = frameapi::Get().geometry.rect;
    relations.visibleOffset = frameapi::Get().visibleOffset;

    Targets t;
    if (!CheckIn(image, relations, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "captureapi: top cell %p (getter %p, ctor %p), PaintScreen %p -> "
        "OnLayerRender %p, AddFrame %p, dirty body %p; frames list +0x%zx "
        "(link +0x%zx), destroyed +0x%zx (link +0x%zx), strata +0x%zx x %zu "
        "(batch_dirty +0x%zx, levels_dirty +0x%zx, top_level +0x%zx, nodes "
        "+0x%zx count +0x%zx data +0x%zx), node batch_dirty +0x%zx; frame "
        "flags +0x%zx (0x%x), dirty layers +0x%zx (0x%x), parent +0x%zx, "
        "is_drawn +0x%zx, subobject +0x%zx, rect +0x%zx",
        static_cast<void*>(t.cell), static_cast<void*>(t.getter),
        static_cast<void*>(t.constructor), static_cast<void*>(t.paintScreen),
        static_cast<void*>(t.onLayerRender), static_cast<void*>(t.addFrame),
        static_cast<void*>(t.dirtyBody), t.framesListOffset,
        t.framesLinkOffset, t.destroyedListOffset, t.destroyedLinkOffset,
        t.strataOffset, t.strataCount, t.strataBatchDirty,
        t.strataLevelsDirty, t.strataTopLevel, t.nodesArrayOffset,
        t.nodesCountOffset, t.nodesDataOffset, t.nodeBatchDirty,
        t.stateFlagsOffset, t.beingScrolled, t.dirtyLayersOffset,
        t.dirtyLayersMask, t.parentOffset, t.visibleOffset, t.subobjectOffset,
        t.rectOffset);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace captureapi
