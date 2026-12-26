// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime function-pointer-check widening for both x64 client families.
#pragma once

#include <cstdint>
#include <string>

namespace wow_sqlite {
namespace validate {

struct Targets {
    uint8_t* function = nullptr;  // OsValidateFunctionPointer entry
    uint64_t* cellA = nullptr;    // the two cached .text bounds globals
    uint64_t* cellB = nullptr;
};

// Locate the validator, its literal reference and the unique adjacent pair of
// writable qwords it loads.  Reads only; writes nothing.
bool Resolve(Targets& out, std::string& error);

// Ask the client to populate the bounds if needed, prove they are its .text
// range (or already widened), then widen them with a checked write.
bool Widen(const Targets& targets, std::string& error);

}  // namespace validate
}  // namespace wow_sqlite
