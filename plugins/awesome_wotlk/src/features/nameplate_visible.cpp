// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The visibility decision and the stub that carries it into the client.
// `nameplate_visible.h` states the translation and the byte layout; this file
// is the decision and the writes.
#include "features/nameplate_visible.h"

#include "client/visible_api.h"

#include <cstring>

namespace nameplates {

bool DecideVisible(const Settings& s, const VisibleInputs& in) {
    // The client's own answer.  Nothing below can turn a visible plate off.
    if (in.screen_visible) {
        return true;
    }

    // Upstream's edge margin: a plate whose anchor is just outside the
    // viewport stays alive while half a default plate still overlaps it.  The
    // half plate is NDC and `ndcToDdc` multiplies it by the aspect normal
    // component-wise, which is why the two constants are scaled here rather
    // than converted by a call the plugin does not have.
    if (in.mask > 0) {
        const float margin_x = kPlateDefaultWidth * 0.5f * in.aspect_width;
        const float margin_y = kPlateDefaultHeight * 0.5f * in.aspect_height;
        if (in.x >= -margin_x && in.x <= in.rect_width + margin_x &&
            in.y >= -margin_y && in.y <= in.rect_height + margin_y) {
            return true;
        }
    }

    // `clampsUnit`, in upstream's short-circuit order.  The rank is a
    // value here rather than a callable because the caller has already read
    // it; the order is kept so a reader comparing the two can line the
    // conditions up one for one.
    if (s.clampMode() == ClampMode::eDisabled) {
        return false;
    }
    if (!s.clampFilterPasses(in.guid, in.target_guid, in.in_combat)) {
        return false;
    }
    if (!s.clampsRank([&in] { return in.rank; })) {
        return false;
    }

    switch (s.clampMode()) {
        case ClampMode::eAll:
        case ClampMode::eBoss:
            return in.mask == visibleapi::kMaskAllButHeight;
        case ClampMode::eAllEdges:
        case ClampMode::eBossEdges:
            return in.mask > 0;
        case ClampMode::eDisabled:
        default:
            return false;
    }
}

namespace {

// The stub's instructions, as byte runs, for the same reason
// `nameplate_alpha.cpp` keeps its own: the host compares against the sequence
// the builder writes rather than parsing a compiled function.  The comment on
// `kVisibleStubSize` in the header is the authoritative listing.
constexpr uint8_t kSubRsp40[] = {0x48, 0x83, 0xEC, 0x40};
constexpr uint8_t kAddRsp40[] = {0x48, 0x83, 0xC4, 0x40};
constexpr uint8_t kTestAlAl[] = {0x84, 0xC0};
constexpr uint8_t kJne = 0x75;
constexpr uint8_t kJnePastTheFalseArm = 0x0C;
constexpr uint8_t kMovRaxImm[] = {0x48, 0xB8};
constexpr uint8_t kCallRax[] = {0xFF, 0xD0};
constexpr uint8_t kJmpRax[] = {0xFF, 0xE0};

template <size_t N>
void Emit(uint8_t*& p, const uint8_t (&bytes)[N]) {
    std::memcpy(p, bytes, N);
    p += N;
}

// `REX.W 89 /r` with mod=01, rm=100 and SIB 0x24: `mov [rsp+disp8], reg`.
// The disp8 form is five bytes and covers the whole stub local area.
void EmitStoreRsp(uint8_t*& p, uint8_t reg, uint8_t disp) {
    p[0] = static_cast<uint8_t>(0x48 | ((reg >= 8) ? 0x04 : 0x00));
    p[1] = 0x89;
    p[2] = static_cast<uint8_t>(0x44 | ((reg & 7) << 3));
    p[3] = 0x24;
    p[4] = disp;
    p += 5;
}

// `REX.W 8B /r` in the same addressing form: `mov reg, [rsp+disp8]`.
void EmitLoadRsp(uint8_t*& p, uint8_t reg, uint8_t disp) {
    p[0] = static_cast<uint8_t>(0x48 | ((reg >= 8) ? 0x04 : 0x00));
    p[1] = 0x8B;
    p[2] = static_cast<uint8_t>(0x44 | ((reg & 7) << 3));
    p[3] = 0x24;
    p[4] = disp;
    p += 5;
}

void EmitPointer(uint8_t*& p, const void* value) {
    const uint64_t imm = reinterpret_cast<uint64_t>(value);
    std::memcpy(p, &imm, sizeof imm);
    p += sizeof imm;
}

}  // namespace

void BuildVisibleStub(uint8_t* out, bool (*decide)(void*, void*, clientapi::Vec3f*),
                      const void* continuation, const void* deny,
                      uint8_t unit_register, uint8_t world_frame_register,
                      uint8_t out_register) {
    static_assert(sizeof(void*) == 8, "the stub is x86-64");
    static_assert(kVisibleStubSize == 78, "the layout below is 78 bytes");

    uint8_t* p = out;

    // The frame, and the three arguments stored before any of them is
    // overwritten.  See the header: the stub must not assume the client's
    // three registers are disjoint from rcx/rdx/r8.
    Emit(p, kSubRsp40);
    EmitStoreRsp(p, unit_register, 0x20);
    EmitStoreRsp(p, world_frame_register, 0x28);
    EmitStoreRsp(p, out_register, 0x30);
    EmitLoadRsp(p, 1, 0x20);   // rcx: the unit
    EmitLoadRsp(p, 2, 0x28);   // rdx: the world frame
    EmitLoadRsp(p, 8, 0x30);   // r8:  the out position

    Emit(p, kMovRaxImm);
    EmitPointer(p, reinterpret_cast<const void*>(decide));
    Emit(p, kCallRax);
    Emit(p, kAddRsp40);

    // The two destinations, in the client's own branch shape: `al` is 1 on
    // the visible arm and 0 on the shared false one.
    Emit(p, kTestAlAl);
    p[0] = kJne;
    p[1] = kJnePastTheFalseArm;
    p += 2;

    Emit(p, kMovRaxImm);
    EmitPointer(p, deny);
    Emit(p, kJmpRax);

    Emit(p, kMovRaxImm);
    EmitPointer(p, continuation);
    Emit(p, kJmpRax);
}

}  // namespace nameplates
