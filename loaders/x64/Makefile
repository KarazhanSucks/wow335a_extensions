# Build for the 64-bit WoW 3.3.5a VCRUNTIME140_1.dll proxy loader.
#
# Toolchain: x86_64-w64-mingw32-g++ (MinGW-w64, 64-bit Windows target).
# Outputs:   bin/VCRUNTIME140_1.dll (proxy DLL) and bin/plugins_64.ini
#            (manifest copy).
# CXXFLAGS:  -O2, warnings, C++17, explicit 64-bit target, one section per
#            function/data (the linker discards the unreferenced part of
#            libstdc++), static MinGW runtime (no external runtime DLLs).
# LDFLAGS:   -shared, static runtime, -s to strip DWARF debug info from the
#            prebuilt static runtime, gc-sections, NX/DYNAMICBASE/HEV.
#
# No import library for VCRUNTIME140_1.dll is linked on purpose: the proxy
# reaches the real System32 DLL through LoadLibrary/GetProcAddress, so a
# self-import would resolve back to this file.

CXX = x86_64-w64-mingw32-g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Wno-cast-function-type -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -static -static-libgcc -static-libstdc++
LDFLAGS = -m64 -shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va

BIN_DIR = bin
SRC = src/proxy/dllmain.cpp src/proxy/vcruntime_proxy.cpp
DEPS = src/common/loader_version.h src/common/log.h src/common/log_paths.h src/proxy/vcruntime_proxy.h
DEF = src/proxy/vcruntime.def

TARGET_DLL = $(BIN_DIR)/VCRUNTIME140_1.dll
TARGET_INI = $(BIN_DIR)/plugins_64.ini

.PHONY: all clean

all: $(TARGET_DLL) $(TARGET_INI)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(TARGET_DLL): $(SRC) $(DEF) $(DEPS) | $(BIN_DIR)
	$(CXX) $(SRC) $(DEF) $(CXXFLAGS) $(LDFLAGS) -o $@

$(TARGET_INI): plugins_64.ini | $(BIN_DIR)
	cp plugins_64.ini $@

clean:
	rm -rf $(BIN_DIR)/*.dll $(BIN_DIR)/*.ini $(BIN_DIR)/*.o
