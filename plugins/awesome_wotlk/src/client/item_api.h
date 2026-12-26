// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The three `CGItem_C` helpers `GetItemInfoInstant` needs, bound by signature.
//
// Upstream reaches all three through hardcoded 32-bit addresses -- two
// `AW_HOOK`s and one `reinterpret_cast` of a `const char* const (*)[29]` --
// and all three are locatable, because each is reached from `GetItemInfo`, the
// client's own function that reads the item cache.  §12.9 is the measurement;
// this file is what the plugin relies on, and what it checks first.
//
// The three are of three different kinds, and the checks differ accordingly:
//
//   * **`kIdToStr` is not a function at all.**  It is an array of 29
//     `const char*`, and it is found by its *use*: the 14-byte pattern is the
//     client's own `mov edx,[rbx+0x5c]; lea rax,[rip+…]; mov rdx,[rax+rdx*8]`,
//     so the match is the read and the array is the `lea`'s target.  Every one
//     of the 29 entries is read and checked at resolve time, because that is the
//     only moment at which "these are the strings this function can return" is a
//     checkable claim -- and they are *copied* then, so that the claim stays true
//     of what `InvTypeToken` returns for the rest of the session whatever the
//     client does to its own array.  The array is in `.data` on every release
//     measured, which is why the copy is what the plugin relies on rather than
//     read-only data.
//
//   * **`getInvArtById`** is a leaf that takes a *display* id and returns the
//     inventory-art path, or `INV_Misc_QuestionMark` for a display id it has no
//     art for.  Its 47-byte pattern carries three wildcards, all three of them
//     the displacement of its stack-cookie load, which is the whole of what the
//     port can check about it beyond uniqueness -- and it says so below rather
//     than dressing a weak check up as a strong one.
//
//   * **`getItemInfoByName`** is both of upstream's string forms in one
//     function: an `item:` link is parsed here, and a bare name is looked up in
//     the client's name map.  Two checks that are not about the body at all:
//     the `lea rdx` in it must name the literal `"item:"`, and its tail `jmp`
//     must land in `.text`.
//
// There is one deliberate deviation from upstream here, and it is
// `getItemInfoByName`'s: see `ItemIdFromText`.
#pragma once

#include <cstdint>
#include <string>

namespace itemapi {

// `CGItem_C::InvType::eInvTypeCount`, from upstream header -- the array's
// length, and the number entries 0 and 28 bracket.  It is a property of the
// client's enum rather than of this plugin, which is why it is the one number here
// that is not measured from the image.
constexpr uint32_t kInvTypeCount = 29;

// Find the array and the two functions, and check what each allows.
//
// Answers false and fills `error` with a reason.
bool Resolve(std::string& error);

// True when Resolve's checks all passed.
bool Ready();

// The `INVTYPE_*` token for an inventory type, or null when `inv_type` is
// outside the array.
//
// Upstream indexes `kIdToStr[item->inv_type]` unchecked, and the difference
// matters exactly once: a cache record whose `inv_type` is not a value the enum
// has would have upstream read past the array.  This answers null instead,
// which the caller turns into a nil -- the same shape as an out-of-range read
// that happened to land on a null pointer, without the read.
//
// Every entry was checked to be an in-image NUL-terminated string at resolve
// time, so what this returns has already been read once.
const char* InvTypeToken(uint32_t inv_type);

// The inventory-art path for a display id -- the client's own answer, passed
// through as upstream passes it.
//
// Not checked, and it cannot be: what it returns is a pointer the client
// produces at call time, into its own static maps or a DBC row.  A null means
// this plugin did not bind the function, not that the client had no art.
const char* InvArtById(uint32_t display_id);

// An item id from an item name or an `item:` link, or 0 when the client does not
// know it.
//
// **Upstream's fallback is not here, and that is the one deviation this
// file makes from it.**  The original is
//
//     item_id = CGItem_C::getItemInfoByName_hook{}(input);
//     if (item_id == 0) { item_id = CGItem_C::getItemId(input); }
//
// where `getItemId` is `initLinkCtx` plus `getItemIdFromLink` -- a link parser
// with a caller-provided 54-word context.  In *this* client the link form never
// reaches that path, because `getItemInfoByName` already parses links itself
// (§12.9); the fallback existed because its 3.3.5a counterpart did not.  So the
// port calls one function where upstream calls three, and answers the same
// id for the same input.
//
// What is *not* claimed: that the two agree on inputs the client cannot resolve.
// Both answer 0 there.
uint32_t ItemIdFromText(const char* text);

}  // namespace itemapi
