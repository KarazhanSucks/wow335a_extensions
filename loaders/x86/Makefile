# Build for the 32-bit WoW 3.3.5a version.dll proxy loader.
#
# Toolchain: i686-w64-mingw32-g++ (MinGW-w64, 32-bit Windows target).
# Outputs:   bin/version.dll (proxy DLL) and bin/plugins.ini (manifest copy).
# CXXFLAGS:  -O2, warnings, C++17, explicit 32-bit target.
# LDFLAGS:   static MinGW runtime (no external runtime DLLs), stdcall symbol
#            fixup so the undecorated names in version.def resolve,
#            --kill-at so the export table carries only the 17 undecorated
#            system names (without it GCC's __declspec(dllexport) also emits
#            decorated duplicates such as GetFileVersionInfoA@16), and -s to
#            strip DWARF debug info from the prebuilt static runtime, which
#            otherwise makes the DLL ~12 MB instead of ~1.2 MB.

CXX = i686-w64-mingw32-g++
CXXFLAGS = -O2 -Wall -Wextra -std=c++17 -m32
LDFLAGS = -m32 -static -s -Wl,--enable-stdcall-fixup -Wl,--kill-at

BIN_DIR = bin
SRC_COMMON = src/common/logger.cpp src/common/manifest_parser.cpp
SRC_PROXY = src/proxy/dllmain.cpp src/proxy/version_proxy.cpp src/proxy/version.def

TARGET_DLL = $(BIN_DIR)/version.dll
TARGET_INI = $(BIN_DIR)/plugins.ini

.PHONY: all clean

all: $(TARGET_DLL) $(TARGET_INI)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(TARGET_DLL): $(SRC_COMMON) $(SRC_PROXY) | $(BIN_DIR)
	$(CXX) -shared -o $@ $(SRC_COMMON) $(SRC_PROXY) $(CXXFLAGS) $(LDFLAGS)

$(TARGET_INI): plugins.ini | $(BIN_DIR)
	cp plugins.ini $@

clean:
	rm -rf $(BIN_DIR)/*.dll $(BIN_DIR)/*.ini $(BIN_DIR)/*.o
