// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Class S: C_VoiceChat, C_TTSSettings, and the speech engine behind them.
//
// Fourteen Lua functions from awesome_wotlk's VoiceChat.cpp, the three CVars
// they read and write, and the five events they fire.  It is the largest single
// group in upstream and the only one whose subject is not the client at
// all: every one of the fourteen ends in either SAPI or the CVar registry, and
// the client appears only as the thing that calls them.
//
// That is why this file is mostly a translation and why the five places it is
// not are worth the space they take below.  Each is a case where upstream
// reaches for something the plugin cannot have -- a 32-bit address, an SDK helper
// the toolchain does not ship, a hook, a client function -- and each
// replacement is argued rather than assumed.
//
// Four of the five are numbered deviations below.  The fifth is smaller and
// sits at its own site instead: `WideToUtf8`, where upstream calls the
// client's `storm::str::convertUtf16to8` and the plugin calls
// `WideCharToMultiByte`.  See the string section for why that one is not worth
// a heading.
//
// ## Deviation 1: no `SpEnumTokens`, no `SpGetDescription`
//
// Upstream includes <sphelper.h> and calls the two SDK helpers that
// enumerate a SAPI category and name a token.  mingw-w64 ships neither: there
// is no `sphelper.h`, and `libsapi.a` is a GUID library -- `nm` finds
// `CLSID_SpVoice` and friends in it and *no text symbols at all*.  So the two
// helpers are not merely unlinked, they are unlinkable, and the plugin substitutes
// their bodies rather than their names.  Both are thin wrappers over COM that
// any SAPI host performs directly:
//
//     SpEnumTokens(SPCAT_VOICES, ...)
//         CoCreateInstance(CLSID_SpObjectTokenCategory) + SetId(SPCAT_VOICES)
//         + EnumTokens
//     SpGetDescription(token, &desc)
//         token->GetStringValue(NULL, &desc)   // the "Description" value
//
// Same objects, same registry key, same strings.  What is lost is the SDK's
// fallback chain when a token has no Description -- it falls back to the token's
// full name, then to its id.  A voice token without a Description is a broken
// install, and the plugin skips it rather than inventing a label for it.
//
// ## Deviation 2: no notify callback, no queue, no update hook
//
// This is the one that changes the shape of the class.  Upstream calls
// `SetNotifyCallbackFunction`, which SAPI invokes **on its own thread**, and
// then has to get those events back to the main thread, because Lua is not
// thread-safe.  It does that with a lock-free MPSC queue (`SpeechEventQueue`,
// 138 lines of chunked ring buffer), a `callbacks_in_flight` barrier so that
// `leave()` cannot release the voice out from under a callback, and a per-frame
// `update()` hook that drains the queue.
//
// The plugin calls `SetNotifyWindowMessage` instead, and the whole of that
// machinery drops out.  SAPI posts a message to a window the plugin owns, and the
// client's own message pump delivers it -- on the main thread, because that is
// the thread that owns the window and the only thread that can retrieve its
// messages.  There is no queue to drain, no barrier to wait on, and no hook.
//
// That is a claim about the client, so it was checked against the client rather
// than assumed.  Waystone's pump (RVA 0x13D150, the function that calls
// `__security_check_cookie` on the way out) reads:
//
//     0x13D285  xor  edx, edx          ; hWnd = NULL
//     0x13D287  call PeekMessageA
//     ...
//     0x13D2B4  xor  edx, edx          ; hWnd = NULL
//     0x13D2B6  call GetMessageA
//     0x13D2E9  call TranslateMessage
//     0x13D2F4  call DispatchMessageA
//
// with `wMsgFilterMin` and `wMsgFilterMax` both zero.  `hWnd = NULL` is
// documented as "messages for any window that belongs to the calling thread",
// and every message that survives the accelerator pass at 0x139FB0 -- which
// only ever claims a message for a window that is currently active, and a
// message-only window never is -- goes to `DispatchMessageA`.  So a
// `HWND_MESSAGE` window created on the main thread receives SAPI's post and its
// `WndProc` runs there.
//
// Two consequences worth stating.  Upstream's guarantee is "the queue hop
// lands on the main thread"; the plugin's is "the delivery *is* the main thread",
// which is the same guarantee one indirection shorter.  And the events fire
// when SAPI says they happened rather than at the next frame -- closer to the
// client's own event semantics, and the reason the order in the log is the order
// speech actually finished in.
//
// ## Deviation 3: no enter/leave
//
// The engine is built on first use and lives as long as the process.  The
// upstream's `enter()`/`leave()` are driven by two client hooks the plugin has
// not reached, and `leave()`'s only observable effect is that speech stops --
// which `StopSpeakingText` already offers the addon directly.  Against that,
// finding two client functions in x64 to release one COM object at logout is a
// great deal of work for a lifetime optimisation.
//
// The one thing that is genuinely given up: speech started before a logout
// keeps playing.  Nothing in the addon API depends on it, and it is the sort of
// thing a user would report as a feature.
//
// ## Deviation 4: `luaL_checknumber` is two calls here, not one
//
// Upstream's `lua::checkNumber` is `luaL_checknumber`, which coerces a
// numeric string and raises only if the value is neither a number nor one.
// the design notes claimed this function "drops out" of the plugin; that sentence
// was wrong, and this is the correction: `SpeakText`'s first argument needs it,
// and the plugin spells it `toNumber` + `checkType`.
//
// Those two are not the same function.  `luaL_checktype(L, 1, LUA_TNUMBER)`
// rejects a numeric *string*, where `luaL_checknumber` accepts one, so
// `SpeakText("1", text)` works in upstream and raises here.  The plugin
// accepts being stricter because it is the same choice §5.1 already made for
// `luaL_checktype` over a bare type test, it fails loudly and in the caller's
// own call frame, and the alternative is a fifth signature for a lauxlib
// function whose entire body is the two calls already bound.  Every addon that
// ships in enhancements/002 passes a number.

#include "features/features.h"

#include "extensions/registries.h"
#include "log.h"
#include "lua_bridge/lua_api.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sapi.h>

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cwctype>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace features {
namespace {

using extensions::console::Bound;
using extensions::console::CVarDesc;
using extensions::console::Cvars;
using extensions::console::Events;
using extensions::console::LuaLibs;

// --- names ------------------------------------------------------------------
//
// Every literal class S owns, in one place, because three of the five events
// and all three CVars are also spelled in the addon and any one of them being
// wrong is silent.  the analysis scripts is where the addon's
// own copies are compared against these.

constexpr const char* kEventFailed         = "VOICE_CHAT_TTS_PLAYBACK_FAILED";
constexpr const char* kEventFinished       = "VOICE_CHAT_TTS_PLAYBACK_FINISHED";
constexpr const char* kEventStarted        = "VOICE_CHAT_TTS_PLAYBACK_STARTED";
constexpr const char* kEventVoicesUpdate   = "VOICE_CHAT_TTS_VOICES_UPDATE";
constexpr const char* kEventSpeakTextUpdate = "VOICE_CHAT_TTS_SPEAK_TEXT_UPDATE";

constexpr const char* kCVarVoice  = "ttsVoice";
constexpr const char* kCVarSpeed  = "ttsSpeed";
constexpr const char* kCVarVolume = "ttsVolume";

// The message the notify window is posted, and the window itself.
//
// `WM_APP` and up, which is what the range is reserved for.  The class name is
// prefixed the way the bridge's own global is: a window class is process-wide,
// and a generic name would collide with an addon that made the same choice.
constexpr UINT kNotifyMessage = WM_APP + 0x42;
constexpr const wchar_t* kWindowClass = L"AwesomeWotlk_VoiceNotify";

// --- types ------------------------------------------------------------------

enum PlaybackDest : int {
    eDestLocalPlayback = 1,
    eDestQueuedLocalPlayback = 4,
};

struct Voice {
    int id = 0;
    std::wstring name;
    ISpObjectToken* token = nullptr;
};

// One `Speak` call the engine has already issued, keyed by the stream number
// SAPI gave back.  `started` is what makes a second START for the same stream a
// no-op rather than a second event: SAPI may deliver one per queued item.
struct Utterance {
    int id = 0;
    int dest = 0;
    bool started = false;
};

// --- strings ----------------------------------------------------------------
//
// `utf8ToWide` is upstream's own `utils::utf8ToWide`, which is already
// pure Win32.  `WideToUtf8` is not: upstream calls the *client's*
// `storm::str::convertUtf16to8`.  Substituting `WideCharToMultiByte` is a
// deviation, and a small one -- it is the same conversion, and it is what the
// port already uses in the other direction and in class W's clipboard routine.

std::wstring Utf8ToWide(const char* utf8) {
    if (utf8 == nullptr || utf8[0] == '\0') {
        return {};
    }
    const int len = static_cast<int>(std::char_traits<char>::length(utf8));
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8, len, nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8, len, &out[0], needed);
    return out;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) {
        return {};
    }
    const int len = static_cast<int>(wide.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), len,
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), len, &out[0], needed,
                        nullptr, nullptr);
    return out;
}

// utils::iequals, for the wide overload.  Upstream writes it as
// `std::ranges::equal`, which is C++20; this is the same comparison spelled for
// C++17, and the length test is what `ranges::equal` does implicitly.
bool IEquals(const std::wstring& lhs, const std::wstring& rhs) {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (towlower(static_cast<wint_t>(lhs[i])) !=
            towlower(static_cast<wint_t>(rhs[i]))) {
            return false;
        }
    }
    return true;
}

// --- the voices -------------------------------------------------------------
//
// Deviation 1 lives here.  `enumerateVoices` is upstream's, with
// `SpEnumTokens` and `SpGetDescription` expanded into the calls they make.

// `SpGetDescription(token, &desc)`, minus the fallback chain -- see the file
// comment.  The empty value name means "the token's default value", which is
// the `Description` string the Control Panel writes.
bool DescribeToken(ISpObjectToken* token, std::wstring& out) {
    LPWSTR value = nullptr;
    if (FAILED(token->GetStringValue(nullptr, &value)) || value == nullptr) {
        return false;
    }
    out.assign(value);
    CoTaskMemFree(value);
    return true;
}

std::vector<Voice> EnumerateVoices() {
    std::vector<Voice> voices;

    ISpObjectTokenCategory* category = nullptr;
    if (FAILED(CoCreateInstance(CLSID_SpObjectTokenCategory, nullptr,
                                CLSCTX_ALL, IID_ISpObjectTokenCategory,
                                reinterpret_cast<void**>(&category))) ||
        category == nullptr) {
        // COM is not up, or this machine has no SAPI.  Both are answered the
        // same way and neither is an error: the CVar bound below asks this
        // question during registration, before anything has initialized COM.
        return voices;
    }

    IEnumSpObjectTokens* enumerator = nullptr;
    const HRESULT listed =
        SUCCEEDED(category->SetId(SPCAT_VOICES, FALSE)) &&
        SUCCEEDED(category->EnumTokens(nullptr, nullptr, &enumerator)) &&
        enumerator != nullptr;
    category->Release();
    if (!listed) {
        return voices;
    }

    ISpObjectToken* token = nullptr;
    ULONG fetched = 0;
    while (enumerator->Next(1, &token, &fetched) == S_OK && fetched != 0) {
        std::wstring description;
        if (DescribeToken(token, description)) {
            // Upstream's own refcount dance, kept verbatim: the stored
            // pointer owns one reference, and the loop's reference is released
            // either way.
            token->AddRef();
            Voice voice;
            voice.id = static_cast<int>(voices.size());
            voice.name = std::move(description);
            voice.token = token;
            voices.push_back(std::move(voice));
        }
        token->Release();
    }
    enumerator->Release();
    return voices;
}

void ReleaseVoices(std::vector<Voice>& voices) {
    for (const Voice& v : voices) {
        if (v.token != nullptr) {
            v.token->Release();
        }
    }
    voices.clear();
}

// How many the machine has, asked freshly and thrown away.  Used for the
// `ttsVoice` upper bound, which the CVar registry evaluates at every apply for
// exactly this reason: the answer changes when a voice is installed, and the
// bound has to change with it.
int LiveVoiceCount() {
    std::vector<Voice> voices = EnumerateVoices();
    const int count = static_cast<int>(voices.size());
    ReleaseVoices(voices);
    return count;
}

// `SpClearEvent`, from the SDK's sphelper.cpp.  Ten lines, and unshippable for
// the same reason as the other two helpers -- so it is translated, and the
// `SPET_LPARAM_IS_STRING` case is the one that matters: an event whose payload
// is a string owns it.
void ClearEvent(SPEVENT& event) {
    if (event.elParamType == SPET_LPARAM_IS_TOKEN) {
        if (event.lParam != 0) {
            reinterpret_cast<ISpObjectToken*>(event.lParam)->Release();
        }
    } else if (event.elParamType == SPET_LPARAM_IS_STRING) {
        CoTaskMemFree(reinterpret_cast<void*>(event.lParam));
    }
    event.lParam = 0;
    event.elParamType = SPET_LPARAM_IS_UNDEFINED;
}

// --- the engine -------------------------------------------------------------

enum class EngineState { kNotTried, kReady, kUnavailable };

EngineState g_engine = EngineState::kNotTried;
ISpVoice*   g_voice = nullptr;
HWND        g_window = nullptr;

std::vector<Voice> g_voices;
std::unordered_map<ULONG, Utterance> g_streams;
int g_next_utterance_id = 1;

void OnSpeechNotify();
void RefreshVoices();

LRESULT CALLBACK NotifyWndProc(HWND hwnd, UINT message, WPARAM wparam,
                               LPARAM lparam) {
    if (message == kNotifyMessage) {
        OnSpeechNotify();
        return 0;
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

// A message-only window owned by the calling thread.
//
// `HWND_MESSAGE` as the parent is what keeps it out of `EnumWindows`, off the
// taskbar and out of the client's own window enumeration -- class W ranks
// windows by visibility and title, and a second visible top-level window would
// be a candidate for "the game window".  Message-only windows do receive
// `PostMessage`, which is the entire requirement.
bool CreateNotifyWindow() {
    if (g_window != nullptr) {
        return true;
    }

    WNDCLASSEXW klass = {};
    klass.cbSize = sizeof(klass);
    klass.lpfnWndProc = &NotifyWndProc;
    klass.hInstance = GetModuleHandleW(nullptr);
    klass.lpszClassName = kWindowClass;
    // Registered once; a second registration of the same name fails with
    // ERROR_CLASS_ALREADY_EXISTS, which is success for this purpose.
    if (RegisterClassExW(&klass) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        wslog::Warn("voice: the notify window class could not be registered "
                    "(error %lu)", GetLastError());
        return false;
    }

    g_window = CreateWindowExW(0, kWindowClass, L"", 0, 0, 0, 0, 0,
                               HWND_MESSAGE, nullptr, klass.hInstance, nullptr);
    if (g_window == nullptr) {
        wslog::Warn("voice: the notify window could not be created "
                    "(error %lu)", GetLastError());
        return false;
    }
    return true;
}

// Bring the engine up.  Main thread only, and idempotent.
//
// "Main thread only" is the whole reason this is called from the Lua side
// rather than from ModuleInitialize: every entry point that reaches it is a Lua
// function, which is main-thread by construction, so the window it creates
// belongs to the thread whose pump will deliver its messages.  A window created
// on any other thread would receive nothing.
bool EnsureEngine() {
    if (g_engine != EngineState::kNotTried) {
        return g_engine == EngineState::kReady;
    }

    if (!CreateNotifyWindow()) {
        g_engine = EngineState::kUnavailable;
        return false;
    }

    // Upstream remembers whether this call succeeded so that `leave()` can
    // match it with a CoUninitialize.  Nothing here needs to remember: there is
    // no `leave()` (deviation 3), so every successful call stands for the life
    // of the process, and the apartment belongs to the process either way.
    //
    // S_FALSE -- already initialized on this thread in this mode -- is success,
    // which is upstream's rule.  RPC_E_CHANGED_MODE means the client owns
    // this thread's apartment in the other mode; that is not a failure, because
    // an object created with CLSCTX_ALL is reached the same way from either.
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(com) && com != RPC_E_CHANGED_MODE) {
        wslog::Warn("voice: COM could not be initialized (0x%08lX); the speech "
                    "engine is unavailable", static_cast<unsigned long>(com));
        g_engine = EngineState::kUnavailable;
        return false;
    }

    ISpVoice* created = nullptr;
    if (FAILED(CoCreateInstance(CLSID_SpVoice, nullptr, CLSCTX_ALL,
                                IID_ISpVoice, reinterpret_cast<void**>(&created))) ||
        created == nullptr) {
        wslog::Warn("voice: CLSID_SpVoice could not be created; the speech "
                    "engine is unavailable");
        g_engine = EngineState::kUnavailable;
        return false;
    }

    // The subject of deviation 2: a window message instead of a callback, so
    // that the notification arrives on the thread that can use it.
    if (FAILED(created->SetNotifyWindowMessage(g_window, kNotifyMessage, 0, 0))) {
        wslog::Warn("voice: SetNotifyWindowMessage failed; speech will work but "
                    "the playback events will not fire");
    }

    const ULONGLONG interest =
        SPFEI(SPEI_START_INPUT_STREAM) | SPFEI(SPEI_END_INPUT_STREAM);
    created->SetInterest(interest, interest);

    g_voice = created;
    g_engine = EngineState::kReady;
    wslog::Info("voice: the speech engine is up (window %p, notify 0x%04X)",
                static_cast<void*>(g_window), kNotifyMessage);

    RefreshVoices();
    return true;
}

// Drain what SAPI has queued and turn it into client events.
//
// Runs on the main thread, from the message pump, which is what makes it safe
// to reach the event registry from here at all.
void OnSpeechNotify() {
    if (g_voice == nullptr) {
        return;
    }

    SPEVENT event = {};
    ULONG fetched = 0;
    while (SUCCEEDED(g_voice->GetEvents(1, &event, &fetched)) && fetched == 1) {
        switch (event.eEventId) {
            case SPEI_START_INPUT_STREAM:
            case SPEI_END_INPUT_STREAM: {
                const auto it = g_streams.find(event.ulStreamNum);
                if (it != g_streams.end()) {
                    Utterance& utterance = it->second;
                    if (event.eEventId == SPEI_START_INPUT_STREAM) {
                        if (!utterance.started) {
                            utterance.started = true;
                            Events().fire(kEventStarted, "%d%d%d%d", 1,
                                          utterance.id, 0, utterance.dest);
                        }
                    } else {
                        Events().fire(kEventFinished, "%d%d%d", 1,
                                      utterance.id, utterance.dest);
                        g_streams.erase(it);
                    }
                }
                break;
            }
            default:
                // Interest is limited to the two above, so anything else is a
                // SAPI that ignored SetInterest.  Cleared, not acted on.
                break;
        }
        ClearEvent(event);
    }
}

// Upstream's `refreshVoices`: re-enumerate, and fire the update event only
// when the list actually changed.  The comparison is by name, which is what the
// addon keys on.
void RefreshVoices() {
    std::vector<Voice> fresh = EnumerateVoices();

    bool changed = fresh.size() != g_voices.size();
    if (!changed) {
        for (size_t i = 0; i < fresh.size(); ++i) {
            if (fresh[i].name != g_voices[i].name) {
                changed = true;
                break;
            }
        }
    }

    if (!changed) {
        ReleaseVoices(fresh);
        return;
    }
    ReleaseVoices(g_voices);
    g_voices = std::move(fresh);
    Events().fire(kEventVoicesUpdate, "");
}

int NextUtteranceId() {
    const int id = g_next_utterance_id;
    g_next_utterance_id = (id == INT_MAX) ? 1 : id + 1;
    return id;
}

std::string VoiceName(int voice_id) {
    if (voice_id < 0 || static_cast<size_t>(voice_id) >= g_voices.size()) {
        return {};
    }
    return WideToUtf8(g_voices[static_cast<size_t>(voice_id)].name);
}

// Upstream's `startSpeaking`, unchanged but for the range test, which is
// against a `std::vector` here rather than `std::ssize` (C++20).
ULONG StartSpeaking(int voice_id, const std::wstring& text, int rate,
                    int volume) {
    if (g_voice == nullptr || voice_id < 0 ||
        static_cast<size_t>(voice_id) >= g_voices.size()) {
        return 0;
    }

    ISpObjectToken* token = g_voices[static_cast<size_t>(voice_id)].token;
    if (token == nullptr || FAILED(g_voice->SetVoice(token))) {
        return 0;
    }

    g_voice->SetRate(std::clamp(rate, -10, 10));
    g_voice->SetVolume(static_cast<USHORT>(std::clamp(volume, 0, 100)));

    ULONG stream_num = 0;
    if (FAILED(g_voice->Speak(text.c_str(), SPF_ASYNC, &stream_num))) {
        return 0;
    }
    return stream_num;
}

void SpeakText(int voice_id, const std::wstring& text, int destination, int rate,
               int volume) {
    const int utterance_id = NextUtteranceId();
    const int dest = (destination == eDestQueuedLocalPlayback)
                         ? eDestQueuedLocalPlayback
                         : eDestLocalPlayback;

    const ULONG stream_num =
        StartSpeaking(voice_id, text, rate, static_cast<USHORT>(volume));
    if (stream_num == 0) {
        Events().fire(kEventFailed, "%s%d%d", "InternalError", utterance_id, dest);
        return;
    }
    Utterance utterance;
    utterance.id = utterance_id;
    utterance.dest = dest;
    g_streams[stream_num] = utterance;
}

// Upstream's `stopAllAsync`, translated.
//
// It is asynchronous for a reason that has nothing to do with the notify
// mechanism: purging a queue can block until the engine has finished with the
// utterance in flight, and this is called from a Lua function on the main
// thread.  A synchronous purge is a frozen frame, so the detached thread stays.
//
// It is safe to call the voice from another apartment because SAPI registers
// ISpVoice as `ThreadingModel=Both` -- a free-threaded object, so a direct
// pointer call is legal from anywhere.  The AddRef before the thread starts is
// what keeps the object alive for it; there is no matching release elsewhere,
// because nothing here ever destroys the voice.
void StopAllAsync() {
    if (g_voice == nullptr) {
        return;
    }
    ISpVoice* current = g_voice;
    current->AddRef();
    std::thread([current] {
        const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        current->Speak(nullptr, SPF_PURGEBEFORESPEAK, nullptr);
        current->Release();
        if (SUCCEEDED(com)) {
            CoUninitialize();
        }
    }).detach();
}

// --- the Lua calls, in the client's types -----------------------------------

void PushNumber(lua_State* L, double v) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber != nullptr) {
        api.pushNumber(L, v);
    }
}

bool PushString(lua_State* L, const char* s) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushString == nullptr) {
        return false;
    }
    api.pushString(L, s);
    return true;
}

const char* CheckString(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.checkLstring != nullptr ? api.checkLstring(L, idx, nullptr)
                                       : nullptr;
}

// Upstream's `lua::checkNumber`.  See deviation 4 for what this is not.
double CheckNumber(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    if (api.checkType != nullptr) {
        api.checkType(L, idx, luaapi::kTNumber);
    }
    return api.toNumber != nullptr ? api.toNumber(L, idx) : 0.0;
}

// Upstream's `lua::isNil(l, n)`, spelled the way the plugin has to: Lua 5.1
// has no `lua_isnoneornil`, and `lua_type` answers LUA_TNONE (-1) for a slot
// that does not exist, so "absent or nil" is one comparison.
bool IsAbsentOrNil(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.type == nullptr || api.type(L, idx) <= 0;
}

// --- the two tables ---------------------------------------------------------

// One `{name -> function}` table, bound to a global.
//
// Upstream uses `lua_setfield`, which takes its key as a C string; the
// plugin's only setter is the one the client's own `Register` ends in, which pops
// a key and a value.  So the key goes on first and the table on top of it --
// and the same discipline nests, which is what `PushVoiceList` below needs and
// why neither `lua_setfield` nor `lua_rawseti` has to be bound.
struct Entry {
    const char* name;
    lua_CFunction func;
};

void OpenTable(lua_State* L, const char* global, const Entry* entries,
               size_t count) {
    const luaapi::Api& api = luaapi::Get();
    api.pushString(L, global);                              // [key]
    api.createTable(L, 0, static_cast<int>(count));         // [key, table]
    for (size_t i = 0; i < count; ++i) {
        api.pushString(L, entries[i].name);                 // [key, table, k]
        api.pushCClosure(L, entries[i].func, 0);            // [key, table, k, v]
        api.setTable(L, -3);                                // table[k] = v
    }
    api.setTable(L, luaapi::kGlobalsIndex);                 // globals[key] = t
}

// Upstream's `pushVoiceList` -- an array of `{voiceID, name}`.
//
// Nested, and the reason the push-key-first rule is worth stating once: at the
// inner level the table being written is three slots down, not two, and the
// index is the key rather than a `rawSetI` call the plugin does not have.
void PushVoiceList(lua_State* L, const std::vector<Voice>& voices) {
    const luaapi::Api& api = luaapi::Get();
    api.createTable(L, 0, 0);                               // [list]

    int i = 1;
    for (const Voice& voice : voices) {
        api.pushNumber(L, i);                               // [list, i]
        api.createTable(L, 0, 2);                           // [list, i, v]

        api.pushString(L, "voiceID");
        api.pushNumber(L, voice.id);
        api.setTable(L, -3);                                // v.voiceID = id

        const std::string name = WideToUtf8(voice.name);
        api.pushString(L, "name");
        api.pushString(L, name.c_str());
        api.setTable(L, -3);                                // v.name = name

        api.setTable(L, -3);                                // list[i] = v
        ++i;
    }
}

// --- C_VoiceChat ------------------------------------------------------------

int Lua_GetTtsVoices(lua_State* L) {
    if (!EnsureEngine()) {
        // No engine, no voices -- but the function still answers a table, so
        // that the addon's `for _, v in pairs(...)` sees an empty list rather
        // than an error.  Upstream can only reach the failure by having no
        // SAPI installed, and answers the same way.
        const luaapi::Api& api = luaapi::Get();
        api.createTable(L, 0, 0);
        return 1;
    }
    RefreshVoices();
    PushVoiceList(L, g_voices);
    return 1;
}

int Lua_GetRemoteTtsVoices(lua_State* L) {
    // The remote list is every voice the machine has, whether or not the local
    // client has picked one -- which is the same enumeration, thrown away
    // rather than cached.  Upstream does exactly this.
    std::vector<Voice> voices = EnumerateVoices();
    PushVoiceList(L, voices);
    ReleaseVoices(voices);
    return 1;
}

int Lua_SpeakText(lua_State* L) {
    const int voice_id = static_cast<int>(CheckNumber(L, 1));
    const char* text = CheckString(L, 2);

    int dest = eDestLocalPlayback;
    if (!IsAbsentOrNil(L, 3)) {
        const int asked = static_cast<int>(CheckNumber(L, 3));
        dest = (asked == eDestQueuedLocalPlayback) ? eDestQueuedLocalPlayback
                                                   : eDestLocalPlayback;
    }

    int rate = 0;
    if (!IsAbsentOrNil(L, 4)) {
        rate = static_cast<int>(CheckNumber(L, 4));
    }

    int volume = 100;
    if (!IsAbsentOrNil(L, 5)) {
        volume = static_cast<int>(CheckNumber(L, 5));
    }

    if (EnsureEngine()) {
        SpeakText(voice_id, Utf8ToWide(text), dest, rate, volume);
    } else {
        // Without an engine there is no stream number, so this is the same
        // answer `startSpeaking` gives when SAPI refuses: the failure event,
        // with an utterance id that was never spoken.
        Events().fire(kEventFailed, "%s%d%d", "InternalError",
                      NextUtteranceId(), dest);
    }
    return 0;
}

int Lua_StopSpeakingText(lua_State*) {
    StopAllAsync();
    return 0;
}

// --- C_TTSSettings ----------------------------------------------------------

int Lua_RefreshVoices(lua_State*) {
    RefreshVoices();
    return 0;
}

int Lua_SetDefaultSettings(lua_State*) {
    const int default_voice = (LiveVoiceCount() > 1) ? 1 : 0;
    Cvars().set(kCVarVoice, std::to_string(default_voice).c_str());
    Cvars().set(kCVarSpeed, "0");
    Cvars().set(kCVarVolume, "100");
    Events().fire(kEventVoicesUpdate, "");
    return 0;
}

int Lua_SetSpeechRate(lua_State* L) {
    Cvars().set(kCVarSpeed, CheckString(L, 1));
    return 0;
}

int Lua_SetSpeechVolume(lua_State* L) {
    Cvars().set(kCVarVolume, CheckString(L, 1));
    return 0;
}

int Lua_SetVoiceOption(lua_State* L) {
    if (LiveVoiceCount() > 0) {
        Cvars().set(kCVarVoice, CheckString(L, 1));
        Events().fire(kEventVoicesUpdate, "");
    }
    return 0;
}

int Lua_SetVoiceOptionByName(lua_State* L) {
    const std::wstring wanted = Utf8ToWide(CheckString(L, 1));

    std::vector<Voice> voices = EnumerateVoices();
    int found = -1;
    for (size_t i = 0; i < voices.size(); ++i) {
        if (IEquals(voices[i].name, wanted)) {
            found = static_cast<int>(i);
            break;
        }
    }
    ReleaseVoices(voices);

    if (found >= 0) {
        Cvars().set(kCVarVoice, std::to_string(found).c_str());
        Events().fire(kEventVoicesUpdate, "");
    }
    return 0;
}

int Lua_GetSpeechRate(lua_State* L) {
    PushNumber(L, Cvars().get<int>(kCVarSpeed));
    return 1;
}

int Lua_GetSpeechVolume(lua_State* L) {
    PushNumber(L, Cvars().get<int>(kCVarVolume));
    return 1;
}

int Lua_GetSpeechVoiceID(lua_State* L) {
    PushNumber(L, Cvars().get<int>(kCVarVoice));
    return 1;
}

int Lua_GetVoiceOptionName(lua_State* L) {
    // The engine is not needed to answer this for a wrong id, but it is needed
    // for a right one, and the addon calls this before anything else has.
    EnsureEngine();
    const std::string name = VoiceName(Cvars().get<int>(kCVarVoice));
    PushString(L, name.c_str());
    return 1;
}

// --- installation -----------------------------------------------------------

int OpenVoiceChat(lua_State* L) {
    static const Entry kFunctions[] = {
        {"GetTtsVoices", &Lua_GetTtsVoices},
        {"GetRemoteTtsVoices", &Lua_GetRemoteTtsVoices},
        {"SpeakText", &Lua_SpeakText},
        {"StopSpeakingText", &Lua_StopSpeakingText},
    };
    OpenTable(L, "C_VoiceChat", kFunctions,
              sizeof(kFunctions) / sizeof(kFunctions[0]));
    return 0;
}

int OpenTTSSettings(lua_State* L) {
    // The order is upstream's, and it is not alphabetical: the four
    // getters, then the setters, then the two that reset and refresh.  Kept so
    // that a log of a real client's `C_TTSSettings` reads the way the 32-bit
    // source does, the same rule class W's registration follows.
    static const Entry kFunctions[] = {
        {"GetSpeechRate", &Lua_GetSpeechRate},
        {"GetSpeechVolume", &Lua_GetSpeechVolume},
        {"GetSpeechVoiceID", &Lua_GetSpeechVoiceID},
        {"GetVoiceOptionName", &Lua_GetVoiceOptionName},
        {"SetDefaultSettings", &Lua_SetDefaultSettings},
        {"SetSpeechRate", &Lua_SetSpeechRate},
        {"SetSpeechVolume", &Lua_SetSpeechVolume},
        {"SetVoiceOption", &Lua_SetVoiceOption},
        {"SetVoiceOptionByName", &Lua_SetVoiceOptionByName},
        {"RefreshVoices", &Lua_RefreshVoices},
    };
    OpenTable(L, "C_TTSSettings", kFunctions,
              sizeof(kFunctions) / sizeof(kFunctions[0]));
    return 0;
}

}  // namespace

void InstallVoice() {
    // The three CVars.  The bound on `ttsVoice` is a function because the
    // answer is a property of the machine, not a constant -- and it is
    // evaluated at every apply, so a voice installed while the client is
    // running becomes selectable without a restart.
    //
    // The initial value is upstream's, including the `ttsVoice` oddity:
    // it starts at 1, not 0, because index 0 is the system default voice and
    // upstream prefers to hand the user a named one.
    CVarDesc<int> voice;
    voice.name = kCVarVoice;
    voice.init = 1;
    voice.min = 0;
    voice.max = [] { return LiveVoiceCount() > 0 ? LiveVoiceCount() - 1 : 0; };
    if (!Cvars().add(voice)) {
        wslog::Warn("voice: the CVar %s was already declared", kCVarVoice);
    }

    CVarDesc<int> speed;
    speed.name = kCVarSpeed;
    speed.init = 0;
    speed.min = -10;
    speed.max = 10;
    if (!Cvars().add(speed)) {
        wslog::Warn("voice: the CVar %s was already declared", kCVarSpeed);
    }

    CVarDesc<int> volume;
    volume.name = kCVarVolume;
    volume.init = 100;
    volume.min = 0;
    volume.max = 100;
    if (!Cvars().add(volume)) {
        wslog::Warn("voice: the CVar %s was already declared", kCVarVolume);
    }

    // The five events.  `SPEAK_TEXT_UPDATE` is declared and never fired --
    // that is upstream's state too, not a port omission: it is in the
    // registry and in no `fire` call in the 32-bit source either.  Declaring it
    // keeps an addon's `RegisterEvent` from failing on it, and the ids of the
    // four that *are* fired depend on the order these are added in only within
    // this list, which is why the list is short and explicit.
    for (const char* name : {kEventFailed, kEventFinished, kEventStarted,
                             kEventVoicesUpdate, kEventSpeakTextUpdate}) {
        Events().add(name);
    }

    // What becomes `C_VoiceChat` and `C_TTSSettings`.  Not registered here: a
    // Lua table cannot exist without a Lua state, and the state does not exist
    // until the client makes one.  The bridge's claim drains this list, at the
    // end of every registration burst -- the plugin's answer to upstream's
    // openFrameXML hook -- so the tables are built again after a world entry or
    // a UI reload rather than only once, in a state that no longer exists.
    LuaLibs().add(&OpenVoiceChat);
    LuaLibs().add(&OpenTTSSettings);
}

}  // namespace features
