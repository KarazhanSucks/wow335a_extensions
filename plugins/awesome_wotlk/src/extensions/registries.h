// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The registries class S declares its names into, translated from
// awesome_wotlk's src/AwesomeWotlkLib/Extensions.h.
//
// Upstream's design is kept and its machinery is not.  Three registries
// and two lists are what class S actually touches, and they are here:
//
//   console::CVarRegistry    three real client CVars (ttsVoice, ttsSpeed,
//                            ttsVolume), registered, clamped and read back
//   console::EventRegistry   five real client events, appended to the client's
//                            own name list so the addon's RegisterEvent finds
//                            them
//   console::LuaLibRegistry  the C functions that become C_VoiceChat and
//                            C_TTSSettings
//   CallbackList             the on-enter / on-leave / on-update lists
//
// ## The callback the client would have fired, and what fires it instead
//
// Upstream's `OnChange<T>` exists because the client calls the registry
// back when a CVar changes: its `registerAll` hands `CVar::reg` a thunk, and
// the engine invokes that thunk on every set.  This plugin's `reg` passes a null
// callback (client/cvar_api.h is where that argument is left unresolved), so no
// engine call can arrive, and the registry fires the callbacks itself -- from
// its own read path, through upstream's own comparison:
//
//     a callback fires when the value the plugin has just worked out differs from
//     the one it last dispatched, or on the first dispatch after registration,
//     which is `changed = true` in upstream's terms.
//
// That comparison is upstream's, moved from an argument to a gate, and the
// `OnChange` class below carries the two consequences of the move and refuses
// the one callable shape it cannot serve.
//
// ## What is deliberately not here
//
// * **`TokenRegistry` and the glue lists.**  They belong to classes O, N and D
//   and are not reachable from class S.  The one behavior class S did need
//   from the registry -- the `nameplate<N>` prefix resolving wherever a unit
//   id is accepted -- is §59's `ConsumeToken`, installed at the client's own
//   name resolver; the registry object and its glue lists are still not built,
//   and nothing here reads them.
//
// ## The one structural change, and why it is not a shortcut
//
// Upstream's CVar entry caches its value and keeps the cache fresh from
// the callback the client invokes on every change.  This plugin passes a null
// callback (see client/cvar_api.h for why that question is still open), so a
// cache here would have **no invalidation path at all** -- and a stale
// text-to-speech rate is not something a user can diagnose.  `get` therefore
// reads the client every time, through the same parse-and-clamp the rest of the
// class uses, and the entry's stored value is what answers before registration
// or after a registration that failed.  This is the rule client/cvar_api.h
// already states for the layer underneath; the registry above it is where that
// rule either gets honoured or quietly broken.
//
// The callback section above is not that cache coming back.  A notification is
// not a value: `get` still reads the client on every call, and `on_change` is
// only as fresh as the last read that went through the entry.  A future reader
// who wants the cache back will find that the thing that made it unsafe -- no
// invalidation path -- is exactly the thing the callback below still does not
// provide, because it fires *from* the read rather than before it.
//
// The clamp itself moves.  In upstream it lives in `CVar::sync`, a helper
// in upstream's own `include/CVar/CVar.h` -- not in the client -- and when
// it clamps, it writes the clamped text back through the engine's `set` before
// returning.  This plugin does the same two things in the other order: it parses
// and clamps first, renders the clamped value with the entry's `fmt`, and hands
// that text to `cvarapi::Set` once.  The client never sees a value it would have
// had to clamp, and the value it stores is the clamped one.  The entry then
// adopts that text -- upstream's own second statement in `set`, which
// re-applies the text the client stored -- so at the end of a `set` the plugin's
// value and the client's are the same value and not merely the same number,
// which matters for a float, whose rendering rounds.
//
// Two consequences, both small and both stated rather than left to be found:
//
//   * A value already in range reaches the client as the plugin's canonical
//     rendering of it rather than as the text the caller sent, so
//     `set("ttsVolume", "007")` stores `"7"` here and `"007"` in upstream.
//     Every reader parses the text, so the difference is cosmetic.
//
//   * **A read never writes.**  Upstream's `refresh` runs the value
//     through `sync`, so a value outside its bounds is clamped *and written
//     back*.  Here only `set` writes.  That is deliberate and it is not
//     pedantry: `ttsVoice`'s maximum is a function of how many voices the
//     client has enumerated, and during startup that count is smaller than it
//     will be.  A read that wrote back would turn a temporarily small bound
//     into a permanently lost setting.  Reading still clamps, so nothing
//     out-of-range ever reaches a caller -- the entry and the client's text can
//     therefore disagree after an external edit, and the disagreement is always
//     in the safe direction.
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <variant>
#include <vector>

struct lua_State;

namespace extensions {

// A list of callbacks with no arguments, fired in the order they were added.
//
// Upstream has this in two namespaces (`framescript::kOnUpdate` and
// friends, `glue::kPostLoad` and friends) with identical bodies.  One class,
// three instances -- a second copy would be a second place for the firing
// order to be decided.
class CallbackList {
public:
    void add(std::function<void()> func) { callbacks_.push_back(std::move(func)); }

    void fire() const {
        // The list is copied before firing because a callback is allowed to add
        // another one, and `std::vector` reallocating mid-iteration would
        // invalidate the iterators.  Upstream iterates directly, which is
        // the same thing only as long as nothing does that.
        const std::vector<std::function<void()>> snapshot = callbacks_;
        for (const auto& f : snapshot) {
            f();
        }
    }

    bool empty() const { return callbacks_.empty(); }

private:
    std::vector<std::function<void()>> callbacks_;
};

namespace console {

// A value, or a function that produces one.  Used for a CVar's bounds, because
// one of class S's three is not a constant: `ttsVoice`'s maximum is however many
// voices the machine has, which is not known until the engine is asked.
//
// A function that answers differently over time is the reason this is
// evaluated at every apply rather than read once -- see CVarRegistry::apply.
template <typename T>
class Bound {
public:
    constexpr Bound(T value) : value_(value) {}

    // Not `explicit`, unlike upstream.  Upstream declares its bounds
    // with designated initializers -- `.max{[] { return liveVoiceCount() - 1; }}`
    // -- and designated initializers are C++20 while this plugin compiles as
    // C++17 (see build.sh), so a call site assigns the bound after construction
    // (`desc.max = [] { return liveVoiceCount() - 1; };`).  That is
    // copy-initialization, which an explicit constructor would reject.
    //
    // The `enable_if` is upstream's `!std::is_arithmetic_v<F>` by another
    // route: no arithmetic type converts to `T (*)()`, so the value constructor
    // above keeps every number.
    template <typename F,
              typename = std::enable_if_t<std::is_convertible_v<F, T (*)()>>>
    constexpr Bound(F fn) : fn_(fn) {}

    T operator()() const { return fn_ != nullptr ? fn_() : value_; }

private:
    T value_{};
    T (*fn_)() = nullptr;
};

// A CVar's change callback: upstream's `OnChange<T>`, with the one shape
// this plugin cannot honour turned into a compile error.
//
// Upstream's class is a `std::function<void(T, bool)>` with three
// converting constructors -- `(value, changed)`, value-only and nullary -- and
// it is invoked by the client.  Here it is invoked by the registry's read path
// (see the file comment), which changes two things and both are deliberate:
//
//   * **A set that left the value alone is not observable.**  Upstream
//     fires on *every* engine set and lets `changed` say whether anything
//     moved; a reader cannot see a set at all, only a value, so this plugin fires
//     on transitions -- including the first dispatch after registration.  That
//     is also what makes it safe to check from a read that runs every frame.  No
//     call site in upstream's tree asks for the other behaviour: all
//     fifteen take a value or nothing.
//
//   * **A callback that takes `(T, bool)` is refused.**  Serving it would mean
//     answering a question this design cannot see, and a `changed` that was
//     always `true` would be a lie with a friendly face.  The refusal is a
//     `static_assert` with this comment behind it, so the failure lands at the
//     call site that needs the shape rather than at the callback that gets a
//     wrong answer.
//
// What is *not* different is what a callback may do: it runs after the entry's
// value has been updated *and* after the client has been given the text, so a
// callback that reads its own CVar back sees the new value and does not
// re-fire -- the same re-entrancy upstream's handler has, and the same
// reason it terminates.  The order matters and is not incidental: a callback
// fired before the client had the new text would read the *old* text, and if
// that old text needed clamping the read would fire it again with the clamped
// old value.  See `set`.
template <typename T>
class OnChange {
public:
    OnChange() = default;

    template <typename F, std::enable_if_t<std::is_invocable_v<F&, T>, int> = 0>
    OnChange(F fn) : fn_([fn](T value) mutable { fn(value); }) {}

    template <typename F,
              std::enable_if_t<!std::is_invocable_v<F&, T> &&
                                   std::is_invocable_v<F&>,
                               int> = 0>
    OnChange(F fn) : fn_([fn](T) mutable { fn(); }) {}

    template <typename F,
              std::enable_if_t<!std::is_invocable_v<F&, T> &&
                                   !std::is_invocable_v<F&> &&
                                   std::is_invocable_v<F&, T, bool>,
                               int> = 0>
    OnChange(F) {
        static_assert(std::is_invocable_v<F&, T>,
                      "a CVar on_change callback cannot take upstream's "
                      "second argument: `changed` is what an engine set says "
                      "about itself, and this plugin fires from a reader that "
                      "cannot see a set which left the value alone.  Take the "
                      "value alone, or nothing -- see registries.h");
    }

    void operator()(T value) const {
        if (fn_) {
            fn_(value);
        }
    }

    explicit operator bool() const { return static_cast<bool>(fn_); }

private:
    std::function<void(T)> fn_;
};

// A CVar as the plugin declares it.  `T` is `int` or `float`; anything else is
// a compile error at `CVarRegistry::add`, which is where the message is useful.
template <typename T>
struct CVarDesc {
    const char* name = nullptr;
    const char* desc = nullptr;
    T init{};
    Bound<T> min{std::numeric_limits<T>::lowest()};
    Bound<T> max{std::numeric_limits<T>::max()};
    // The format the value is rendered with -- one string for both places the
    // port writes text, so a value cannot read one way when it is first
    // registered and another way after it is changed.
    //
    // (Upstream renders `init_value` with `std::format("{}", ...)` and
    // uses `fmt` only for the clamp re-entry.  This plugin cannot use
    // `std::format` -- C++17 -- and it would rather have the one rendering than
    // two, so `fmt` does both.  For the three int CVars class S declares the
    // two renderings produce the same text; for a float they differ in the
    // number of decimals, which every reader parses away.)
    const char* fmt = std::is_floating_point_v<T> ? "%.2f" : "%d";
    uint32_t flags = 0;
    OnChange<T> on_change;
};

// The three CVars class S declares, plus the bookkeeping to keep them in step
// with the client's own copy.
class CVarRegistry {
public:
    // Declare a CVar.  Does not touch the client -- `registerAll` does that,
    // once, when the client's CVar system is known to exist.
    //
    // Upstream asserts on a duplicate name; this plugin does not, because
    // `assert` compiles out in a release build and the failure it guards is one
    // that would otherwise be silent.  `add` returns false instead, and
    // `registerAll` reports it at the point where the name would be lost.
    template <typename T>
    bool add(CVarDesc<T> desc) {
        static_assert(std::is_same_v<T, int> || std::is_same_v<T, float>,
                      "a CVar value is an int or a float -- the client's own "
                      "value-setting core parses with atoi and atof and has no "
                      "third case");
        if (desc.name == nullptr || desc.name[0] == '\0') {
            return false;
        }
        if (index_.find(desc.name) != index_.end()) {
            return false;
        }

        Entry& entry = entries_.emplace_back();
        entry.name = desc.name;
        entry.desc = desc.desc;
        entry.fmt = desc.fmt;
        entry.flags = desc.flags;
        entry.init_value = Format(desc.fmt, desc.init);
        entry.value = desc.init;
        entry.apply = [desc](Entry& e, const char* raw) {
            return Apply<T>(desc, e, raw);
        };
        // Left empty for a CVar with no callback, so the call sites can ask
        // whether there is one -- and so that a frame-loop read of a CVar
        // nothing watches is a comparison and a branch rather than a
        // `std::function` call that does nothing.
        if (desc.on_change) {
            entry.dispatch = [desc](Entry& e) {
                desc.on_change(std::get<T>(e.value));
            };
        }

        index_[entry.name] = &entry;
        return true;
    }

    // The value, by name.
    //
    // **Reads the client**, through the same parse-and-clamp `set` uses, so a
    // change this plugin did not make -- `SetCVar` from the addon, `/console`,
    // an edit to `Config.wtf` -- is visible on the very next call.  The entry's
    // stored value is what answers when the CVar is not registered: before
    // `registerAll`, or after a registration that failed.
    //
    // Not `const`, because it is a read that updates the entry.  Clamps but
    // does not write back; see the class comment.
    //
    // **This is also where a change the plugin did not make is noticed**, and so
    // where `on_change` fires for one: the value the read worked out is
    // compared with the one the entry last stored, and an entry whose callback
    // is set fires when the two differ.  A read of an unchanged value fires
    // nothing, which is what lets the caller be a frame loop.
    //
    // A name that was never declared, or one declared with a different type,
    // answers `fallback` -- upstream asserts and then returns a
    // default-constructed value, which is the same answer minus the crash in a
    // debug build.
    template <typename T>
    T get(const char* name, T fallback = T{});

    // Register every declared CVar with the client, and adopt whatever value
    // the client already had.  Calling it twice is harmless: `CVar::reg`
    // updates a CVar that already exists, and adopting the client's value is
    // idempotent -- the second pass dispatches nothing, because the comparison
    // sees the value it dispatched the first time.
    //
    // The adoption is also where every `on_change` fires for the first time,
    // with the value the client ended up holding.
    //
    // Returns false if any name could not be registered, which is the state
    // where a Lua function would set a CVar that the settings page cannot see.
    bool registerAll();

    // Assign a value, as text, in the client's own words.
    //
    // The text is clamped and then handed to the client, and the entry's typed
    // value is updated from the clamped text -- so a caller reading the value
    // back sees what the client stored rather than what it asked for.  That is
    // upstream's behaviour, and it is the one that matters: the addon
    // shows the user the value that was accepted.
    //
    // Fires `on_change` once, at the end, when the entry's value ended
    // somewhere other than where it started -- and not when the assignment
    // clamps back onto the current value, which is upstream computing its
    // `changed` after the clamp.  "Ended somewhere other than where it started"
    // rather than "the text the caller sent was different", because the entry
    // adopts the client's rendering of the clamped value on the way through: a
    // float sent as 0.125 is stored as the text "0.12", and a callback handed
    // 0.125 for a value the client holds as 0.12 would be the plugin inventing a
    // value.  The `set` before a `registerAll` is the one case where there is
    // no client to adopt from, and there the entry's own clamp is the answer.
    void set(const char* name, const char* raw_value);

    // Read a value back out of the client and re-apply it, without answering
    // it.  `registerAll` uses this to adopt whatever the client already had,
    // which is the state a CVar read from `Config.wtf` is in.  A caller that
    // wants the value should call `get`, which does the same read.
    //
    // Fires `on_change` on the same rule as `get`, and that is not a
    // coincidence: this is the same read.  It is where the *first* dispatch
    // happens, because `registerAll` is the first moment the plugin knows what
    // the client holds.
    void refresh(const char* name);

    // True when every declared CVar is registered with the client.
    bool ready() const;

    size_t size() const { return entries_.size(); }

private:
    struct Entry {
        const char* name = nullptr;
        const char* desc = nullptr;
        const char* fmt = nullptr;
        uint32_t flags = 0;
        std::string init_value;
        std::variant<int, float> value;
        void* cvar = nullptr;   // the client's CVar, once registered
        // False until a value has been dispatched to `on_change` once.  The
        // upstream's field of the same name and the same job: it is what makes
        // the first dispatch fire even though nothing has moved yet, which is
        // how a callback that installs something gets called at startup instead
        // of waiting for the user to touch the setting.
        bool applied = false;
        // Answers whether the entry's value moved.  It does not fire anything
        // itself: a caller fires once the client has been given the text, which
        // is the order upstream's own fires happen in and the order that
        // keeps a callback which reads its own CVar from seeing the text it had
        // before the set.  See `set`.
        std::function<bool(Entry&, const char*)> apply;
        // The `on_change` call, or empty when the CVar declares none.  A second
        // callable rather than a flag on the entry, because the type lives in
        // the lambda and `ReadInto` -- which is shared by both readers -- does
        // not know it.
        std::function<void(Entry&)> dispatch;
    };

    // Parse `raw`, clamp it, and store it.  Templated on the entry's type
    // rather than switching on a tag, so the clamp is the same expression the
    // upstream's `sync<T>` uses and the two cannot drift.
    //
    // Answers whether the value moved, by upstream's own `changed`
    // computation: false when nothing was passed in, and otherwise "differs
    // from what the entry already held, or nothing has been dispatched yet".
    // It is the *caller's* gate, and both callers use it as one.
    template <typename T>
    static bool Apply(const CVarDesc<T>& desc, Entry& entry, const char* raw);

    // Read the client's current text into the entry.  Shared by `get` and
    // `refresh` so that the two cannot end up clamping differently.
    static void ReadInto(Entry& entry);

    static std::string Format(const char* fmt, int value);
    static std::string Format(const char* fmt, float value);

    // A deque, not a vector: `index_` holds pointers into this, and a later
    // `add` must not move the entries that earlier ones handed out.
    std::deque<Entry> entries_;
    std::unordered_map<std::string, Entry*> index_;
};

// The client's events, by name, with the ids the client assigned them.
//
// The design is the whole point and it is one sentence: **an event id is the
// position of its name in the list handed to the client's `fillEvents`**.  So
// this registry owns names, `fillInto` appends them to the client's own list
// and records where each one landed, and `fire` is a no-op until that has
// happened.  Nothing here dispatches anything.
class EventRegistry {
public:
    static constexpr int kUnassigned = -1;

    // Declare an event.  Answers a reference to its id slot, which
    // `fillInto` fills in later -- upstream returns the same reference,
    // and it is stable because `ids_` is a deque.
    const int& add(const char* name);

    // Fire by name, formatting the payload with `printf` rules.
    //
    // A no-op before the client has been given the names, and that is not a
    // defensive check: at startup every one of class S's events is fired from
    // a path that runs before the UI exists.  Upstream relies on the
    // client's own "events are live" test for the same reason; this adds the
    // id check so that a name the client never took cannot be fired as
    // somebody else's id.
    void fire(const char* name, const char* format, ...) const;

    // Fire an event whose arguments are already on a Lua stack.
    void signal(const char* name, lua_State* state, int nargs) const;

    // Append every declared name to `out` and record the ids that results in.
    //
    // The base is `out.size()` -- the *client's* count, not the registry's --
    // which is what makes this safe to call on the client's own list every
    // time the client rebuilds it.  Rebuilding happens on every UI reload, and
    // a one-shot append would not survive one.
    void fillInto(std::vector<const char*>& out);

    // The list to hand back to the client's `fillEvents`: its own names, then
    // the registry's.  `fillInto` is the primitive; this is the shape the
    // client's call site needs, which is what makes the hook four lines.
    //
    // `count` is an `int` because the client's own parameter is 32 bits wide --
    // see framescriptapi::Api::fill_events, which spells out why a detour that
    // widened it would read a garbage upper half.  A null list, a zero count
    // and a negative count all mean "the client has no names yet" and answer
    // the registry's names alone; none of the three is expected, and all three
    // are cheaper to define than to crash on.
    std::vector<const char*> extend(const char** names, int count);

    // The id the client assigned, or kUnassigned.
    int idOf(const char* name) const;

    size_t size() const { return names_.size(); }

private:
    std::vector<const char*> names_;
    std::deque<int> ids_;   // stable references, so `add` can hand one out
    std::unordered_map<std::string, size_t> index_;
};

// The C functions that become global Lua tables.  Upstream's `loadInto` is
// called from its `openFrameXML` hook, with a live `lua_State`; the plugin calls it
// from its claim (bridge.cpp), which runs at the end of every registration burst
// -- the position that hook occupies.  Same reason, and it is why the call is not
// a one-time one: a Lua C function cannot be created without a state to create it
// in, and the state the previous claim built the tables in is destroyed when the
// client enters a world.
class LuaLibRegistry {
public:
    using LuaCFunction = int (*)(lua_State*);

    void add(LuaCFunction func) {
        if (func != nullptr) {
            libs_.push_back(func);
        }
    }

    void loadInto(lua_State* state) const {
        for (LuaCFunction func : libs_) {
            func(state);
        }
    }

    size_t size() const { return libs_.size(); }

private:
    std::vector<LuaCFunction> libs_;
};

// The registries, as functions rather than globals.
//
// Upstream uses a `utils::Accessor<T, Tag>` template whose whole purpose
// is to give each registry one address without an initialisation order.  A
// function-local static is the C++17 way to the same end, and it gives the same
// guarantee: constructed on first use, after everything that could have
// registered into it.
CVarRegistry& Cvars();
EventRegistry& Events();
LuaLibRegistry& LuaLibs();

}  // namespace console

}  // namespace extensions
