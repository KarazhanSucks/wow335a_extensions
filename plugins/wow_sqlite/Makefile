# Build for the dual-arch wow_sqlite plugin.
#
# Two independent DLLs are produced from one plugin directory:
#   bin/x86/wow_sqlite.dll     + bin/x86/wow_sqlite.ini     (32-bit client)
#   bin/x64/wow_sqlite_64.dll  + bin/x64/wow_sqlite_64.ini  (64-bit clients)
# Each architecture also gets a copy of LibSQLite-1.0.lua (the Lua half).
#
# Toolchains:
#   i686-w64-mingw32-g++ / i686-w64-mingw32-gcc      MinGW-w64 32-bit
#   x86_64-w64-mingw32-g++ / x86_64-w64-mingw32-gcc  MinGW-w64 64-bit
#
# The _64 suffix on the 64-bit DLL, ini and log (wow_sqlite_64.log) keeps
# both builds able to share one game folder.

CXX_X86 = i686-w64-mingw32-g++
CC_X86 = i686-w64-mingw32-gcc
CXX_X64 = x86_64-w64-mingw32-g++
CC_X64 = x86_64-w64-mingw32-gcc

# SQLite 3.54.1 amalgamation flags (identical for both architectures, as in
# the vendored third_party/sqlite README): FTS5 and JSON1 in, extension
# loading and shared cache out.
SQLITE_DEFS = -DSQLITE_THREADSAFE=1 \
	-DSQLITE_OMIT_LOAD_EXTENSION \
	-DSQLITE_DQS=0 \
	-DSQLITE_DEFAULT_MEMSTATUS=0 \
	-DSQLITE_ENABLE_FTS5 \
	-DSQLITE_LIKE_DOESNT_MATCH_BLOBS \
	-DSQLITE_OMIT_DEPRECATED \
	-DSQLITE_OMIT_SHARED_CACHE \
	-DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1

CXXFLAGS_X86 = -std=c++17 -O2 -Wall -Wextra -m32 -D_WIN32_WINNT=0x0601 \
	-I src/x86 -I src -I third_party/sqlite
LDFLAGS_X86 = -m32 -shared -static -Wl,--enable-stdcall-fixup

CXXFLAGS_X64 = -std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections \
	-D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -D__USE_MINGW_ANSI_STDIO=1 \
	-static -static-libgcc -static-libstdc++ \
	-I src/x64 -I src/common -I src -I third_party/sqlite
LDFLAGS_X64 = -shared -static -static-libgcc -static-libstdc++ -s \
	-Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat \
	-Wl,--dynamicbase -Wl,--high-entropy-va

X86_SRC = src/x86/wow_sqlite.cpp
X86_DEPS = src/wow_sqlite_version.h src/common/log_paths.h src/x86/wow_sqlite.h

X64_SRC = src/x64/wow_sqlite.cpp src/x64/sites.cpp src/x64/validate.cpp \
	src/common/pattern.cpp
X64_DEPS = src/wow_sqlite_version.h src/common/log_paths.h src/common/pattern.h \
	src/common/plugin_names.h $(wildcard src/x64/*.h)

X86_DIR = bin/x86
X64_DIR = bin/x64
X86_BUILD = build/x86
X64_BUILD = build/x64
X86_DLL = $(X86_DIR)/wow_sqlite.dll
X86_INI = $(X86_DIR)/wow_sqlite.ini
X64_DLL = $(X64_DIR)/wow_sqlite_64.dll
X64_INI = $(X64_DIR)/wow_sqlite_64.ini
X86_LUA = $(X86_DIR)/LibSQLite-1.0.lua
X64_LUA = $(X64_DIR)/LibSQLite-1.0.lua
SQLITE_C = third_party/sqlite/sqlite3.c
SQLITE_H = third_party/sqlite/sqlite3.h

.PHONY: all x86 x64 clean

all: x86 x64

x86: $(X86_DLL) $(X86_INI) $(X86_LUA)
x64: $(X64_DLL) $(X64_INI) $(X64_LUA)

$(X86_DIR) $(X64_DIR) $(X86_BUILD) $(X64_BUILD):
	mkdir -p $@

$(X86_BUILD)/sqlite3.o: $(SQLITE_C) $(SQLITE_H) | $(X86_BUILD)
	$(CC_X86) -c -o $@ $(SQLITE_C) -O2 -m32 $(SQLITE_DEFS)

$(X64_BUILD)/sqlite3.o: $(SQLITE_C) $(SQLITE_H) | $(X64_BUILD)
	$(CC_X64) -c -o $@ $(SQLITE_C) -O2 -m64 -D__USE_MINGW_ANSI_STDIO=1 $(SQLITE_DEFS)

$(X86_DLL): $(X86_SRC) $(X86_DEPS) $(X86_BUILD)/sqlite3.o | $(X86_DIR)
	$(CXX_X86) $(X86_SRC) $(X86_BUILD)/sqlite3.o $(CXXFLAGS_X86) $(LDFLAGS_X86) -o $@

$(X64_DLL): $(X64_SRC) $(X64_DEPS) $(X64_BUILD)/sqlite3.o | $(X64_DIR)
	$(CXX_X64) $(X64_SRC) $(X64_BUILD)/sqlite3.o $(CXXFLAGS_X64) $(LDFLAGS_X64) -o $@

$(X86_INI): wow_sqlite.ini | $(X86_DIR)
	cp $< $@

$(X64_INI): wow_sqlite_64.ini | $(X64_DIR)
	cp $< $@

$(X86_LUA): LibSQLite-1.0.lua | $(X86_DIR)
	cp $< $@

$(X64_LUA): LibSQLite-1.0.lua | $(X64_DIR)
	cp $< $@

clean:
	rm -rf bin build
