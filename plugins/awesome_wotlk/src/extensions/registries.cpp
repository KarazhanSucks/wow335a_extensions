// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The registries.  See registries.h for what is translated, what is left out
// and why the value path differs from upstream's.

#include "extensions/registries.h"

#include "client/cvar_api.h"
#include "client/framescript_api.h"
#include "log.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace extensions {
namespace console {
namespace {

// Text to number, with "could not be read" told apart from "read as zero".
//
// Upstream's `sync<T>` -- a helper in its own `include/CVar/CVar.h`, and
// the function this replaces -- parses with `atoi` and `atof`, which answer 0
// for `"qqq"`.  For `ttsVolume` that is a wrong answer rather than a missing
// one: a malformed value would mute the user instead of being ignored.  So a
// value that does not parse keeps whatever the entry already had, which is the
// same choice client/cvar_api.cpp's `ValueInt` makes and for the same reason.
//
// Trailing junk is *not* an error: `strtol` stops at the first character it
// cannot use, so `"1abc"` is read as 1 and `"0x10"` as 0, exactly as `atoi`
// reads them.  The check is for "no number here at all", and it is deliberately
// no stricter -- the client's own value core parses these strings the same way,
// and a CVar whose text the client reads as 1 must not read as something else
// here.
template <typename T>
T Parse(const char* text, T fallback);

template <>
int Parse<int>(const char* text, int fallback) {
    if (text == nullptr) {
        return fallback;
    }
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    return end != text ? static_cast<int>(value) : fallback;
}

template <>
float Parse<float>(const char* text, float fallback) {
    if (text == nullptr) {
        return fallback;
    }
    char* end = nullptr;
    const float value = std::strtof(text, &end);
    return end != text ? value : fallback;
}

}  // namespace

template <typename T>
bool CVarRegistry::Apply(const CVarDesc<T>& desc, Entry& entry, const char* raw) {
    T value = std::get<T>(entry.value);
    if (raw != nullptr) {
        value = Parse<T>(raw, value);
        // Both bounds are evaluated here rather than captured, because one of
        // class S's three is a function: `ttsVoice`'s maximum is however many
        // voices the machine has, and the answer changes when a voice is
        // installed.  `lo`/`hi` are ordered rather than assumed, so a
        // declaration that transposes them clamps instead of doing nothing.
        const T lo = desc.min();
        const T hi = desc.max();
        value = std::clamp(value, std::min(lo, hi), std::max(lo, hi));
    }
    // Upstream's own test, and it is computed *after* the clamp for the
    // reason its comment gives -- a clamp that re-enters through the engine's
    // set stores the clamped value first, so the comparison has to be against
    // what was actually stored.  Here that is what makes a `set` whose value
    // clamps back to the current one fire nothing.
    //
    // Upstream uses this as an argument (`on_change(value, changed)`);
    // this plugin uses it as the gate, because it fires from a read that runs
    // every frame and the redundant case is the common one.  See `OnChange` in
    // the header for what that costs and for the shape it refuses.
    const bool changed = !entry.applied || value != std::get<T>(entry.value);
    entry.value = value;
    if (raw != nullptr) {
        entry.applied = true;
    }
    return changed;
}

// Declared out-of-line for the two types `add` accepts.  An explicit
// instantiation is what keeps the template definition in this file while the
// declaration stays in the header -- and it means a third type reaching `add`
// is a link error naming the type rather than a compile error inside a lambda.
template bool CVarRegistry::Apply<int>(const CVarDesc<int>&, Entry&, const char*);
template bool CVarRegistry::Apply<float>(const CVarDesc<float>&, Entry&, const char*);

// The one place a CVar's value is decided.  Both readers go through it, so a
// read that clamps and a write that clamps cannot drift apart -- which is the
// failure this class would otherwise have in the one direction nobody tests:
// `get` answering a value `set` would never have accepted.
void CVarRegistry::ReadInto(Entry& entry) {
    if (entry.cvar == nullptr) {
        // Not registered.  The entry's own value stands -- it is what `add`
        // seeded and what `set` has been updating since.
        return;
    }
    const char* text = cvarapi::ValueText(entry.cvar);
    if (text == nullptr) {
        return;
    }
    // The value is stored *before* the callback runs, which is what makes a
    // callback that reads its own CVar back terminate: it sees the value this
    // read just stored, the comparison inside `Apply` then finds nothing moved,
    // and the read it made fires nothing.
    if (entry.apply(entry, text) && entry.dispatch) {
        entry.dispatch(entry);
    }
}

template <typename T>
T CVarRegistry::get(const char* name, T fallback) {
    const auto it = index_.find(name != nullptr ? name : "");
    if (it == index_.end()) {
        return fallback;
    }
    Entry& entry = *it->second;
    ReadInto(entry);
    const T* value = std::get_if<T>(&entry.value);
    return value != nullptr ? *value : fallback;
}

template int CVarRegistry::get<int>(const char*, int);
template float CVarRegistry::get<float>(const char*, float);

std::string CVarRegistry::Format(const char* fmt, int value) {
    char buf[64];
    std::snprintf(buf, sizeof buf, fmt != nullptr ? fmt : "%d", value);
    return buf;
}

std::string CVarRegistry::Format(const char* fmt, float value) {
    char buf[64];
    // `float` promotes to `double` through the ellipsis, which is what the
    // client's own formatting does too.
    std::snprintf(buf, sizeof buf, fmt != nullptr ? fmt : "%.2f",
                  static_cast<double>(value));
    return buf;
}

bool CVarRegistry::registerAll() {
    bool all = true;
    for (Entry& entry : entries_) {
        if (entry.cvar == nullptr) {
            entry.cvar = cvarapi::Register(entry.name, entry.desc, entry.flags,
                                           entry.init_value.c_str());
        }
        if (entry.cvar == nullptr) {
            wslog::Error("CVar '%s' could not be registered with the client; "
                         "every Lua function that reads or writes it will "
                         "answer its fallback, and the settings page will show "
                         "nothing for it", entry.name);
            all = false;
            continue;
        }
        // Adopt whatever the client has *now*, and that is what makes this
        // independent of a question a disassembler cannot answer: whether
        // `CVar::reg` overwrites an existing value with `init` or keeps it.
        // Either way the entry and the client agree afterwards, and the entry
        // is what answers before the next read-through.
        refresh(entry.name);
    }
    return all;
}

void CVarRegistry::set(const char* name, const char* raw_value) {
    const auto it = index_.find(name != nullptr ? name : "");
    if (it == index_.end()) {
        wslog::Warn("no CVar named '%s' was declared; ignoring the assignment",
                    name != nullptr ? name : "(null)");
        return;
    }
    Entry& entry = *it->second;

    // Where the entry stood before the assignment.  What decides whether a
    // callback fires is whether the entry *ended* somewhere else, and asking
    // that once, at the end, is what keeps a value that clamps back onto itself
    // from firing: the two applies below can move the value twice -- the second
    // one is the adoption -- and only the net movement is a change.
    const std::variant<int, float> before = entry.value;
    entry.apply(entry, raw_value);

    if (entry.cvar != nullptr) {
        // The *clamped* value is what goes to the client, not the text the
        // caller sent: what the settings page and every other reader of this
        // CVar see is the accepted value.  Rendered with the entry's own format
        // string so the text the client stores is the text `get` and the addon
        // would see.
        const std::string rendered =
            std::holds_alternative<int>(entry.value)
                ? Format(entry.fmt, std::get<int>(entry.value))
                : Format(entry.fmt, std::get<float>(entry.value));
        cvarapi::Set(entry.cvar, rendered.c_str());

        // And then the entry adopts that text -- upstream's own second
        // statement, whose `set` re-applies `cvar->str_` (the text the client
        // stored) through the thunk after the engine's set.  Same move, same
        // reason: the two agree exactly rather than up to a rounding.  Without
        // it, a float set to 0.125 stores the text "0.12" and the very next
        // read moves the value to 0.12 -- a second change, and a second
        // callback, for an assignment the user made once.
        entry.apply(entry, rendered.c_str());
    }

    // Fired last, after the client holds the new text.  That ordering is the
    // upstream's -- its fires come out of the engine's own set, which has
    // already stored -- and it is what makes a callback that reads its own CVar
    // well-behaved here: the read finds the text this assignment stored, so it
    // sees the value the callback was just handed and fires nothing.
    // Firing before the write instead leaves that read looking at the *old*
    // text, and an old text that needs clamping (an out-of-range value sitting
    // in `Config.wtf`, which a read deliberately does not write back) makes it
    // fire a second time with the clamped old value and overwrite the entry the
    // caller had just set.  That is not hypothetical: it is what this plugin did
    // until the host tests's section 10 caught it.
    if (entry.value != before && entry.dispatch) {
        entry.dispatch(entry);
    }
}

void CVarRegistry::refresh(const char* name) {
    const auto it = index_.find(name != nullptr ? name : "");
    if (it != index_.end()) {
        ReadInto(*it->second);
    }
}

bool CVarRegistry::ready() const {
    for (const Entry& entry : entries_) {
        if (entry.cvar == nullptr) {
            return false;
        }
    }
    return true;
}

// --- the events -------------------------------------------------------------

const int& EventRegistry::add(const char* name) {
    const std::string key = name != nullptr ? name : "";
    const auto it = index_.find(key);
    if (it != index_.end()) {
        // Already declared.  Answering the existing slot makes a duplicate a
        // no-op rather than a second name with no id, which is the failure that
        // would show up as an event that never fires.
        return ids_[it->second];
    }
    index_[key] = names_.size();
    names_.push_back(name);
    return ids_.emplace_back(kUnassigned);
}

int EventRegistry::idOf(const char* name) const {
    const auto it = index_.find(name != nullptr ? name : "");
    return it != index_.end() ? ids_[it->second] : kUnassigned;
}

void EventRegistry::fire(const char* name, const char* format, ...) const {
    const int id = idOf(name);
    if (id == kUnassigned) {
        // Not an error.  Every one of class S's events can be fired from a path
        // that runs before the client has taken the names -- a voice install
        // that finishes during startup, say -- and upstream is silent here
        // for the same reason.  What is *not* silent is a name the client never
        // took, which is reported once by the fill hook instead.
        return;
    }
    va_list args;
    va_start(args, format);
    framescriptapi::FireV(id, format, args);
    va_end(args);
}

void EventRegistry::signal(const char* name, lua_State* state, int nargs) const {
    const int id = idOf(name);
    if (id != kUnassigned) {
        framescriptapi::Signal(id, state, nargs);
    }
}

void EventRegistry::fillInto(std::vector<const char*>& out) {
    // The base is the *client's* count, not this registry's, and it is read
    // before the append rather than after.  That is the whole mechanism: the
    // client's own names keep the ids they already had, and the plugin's names
    // land after them.
    const int base = static_cast<int>(out.size());
    out.reserve(out.size() + names_.size());
    out.insert(out.end(), names_.begin(), names_.end());
    for (size_t i = 0; i < ids_.size(); ++i) {
        ids_[i] = base + static_cast<int>(i);
    }
}

std::vector<const char*> EventRegistry::extend(const char** names, int count) {
    std::vector<const char*> out;
    if (names != nullptr && count > 0) {
        out.assign(names, names + count);
    }
    fillInto(out);
    return out;
}

// --- the registries themselves ----------------------------------------------

CVarRegistry& Cvars() {
    static CVarRegistry registry;
    return registry;
}

EventRegistry& Events() {
    static EventRegistry registry;
    return registry;
}

LuaLibRegistry& LuaLibs() {
    static LuaLibRegistry registry;
    return registry;
}

}  // namespace console
}  // namespace extensions
