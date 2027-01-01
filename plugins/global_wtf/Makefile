# Build for the 64-bit global_wtf plugin (global_wtf_64.dll).
#
# Toolchain: x86_64-w64-mingw32-g++ (MinGW-w64, 64-bit Windows target).
# Output:    bin/x64/global_wtf_64.dll (the plugin DLL) and the example
#            bin/x64/global_wtf_64.ini (optional logging settings; defaults
#            apply when the file is absent).
# CXXFLAGS:  -O2, warnings, C++17, explicit 64-bit target, one section per
#            function/data, static MinGW runtime (no external runtime DLLs).
# LDFLAGS:   -shared, static runtime, stripped (-s), gc-sections,
#            NX/DYNAMICBASE/HIGH_ENTROPY_VA.

CXX = x86_64-w64-mingw32-g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -static -static-libgcc -static-libstdc++
LDFLAGS = -shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va

BIN_DIR = bin
OUT_DIR = $(BIN_DIR)/x64
SRC = src/global_wtf.cpp src/hook.S src/common/detour.cpp src/common/pattern.cpp
DEPS = src/global_wtf_version.h src/common/detour.h src/common/log.h src/common/log_paths.h src/common/pattern.h src/common/plugin_names.h

TARGET_DLL = $(OUT_DIR)/global_wtf_64.dll
TARGET_INI = $(OUT_DIR)/global_wtf_64.ini

.PHONY: all clean

all: $(TARGET_DLL) $(TARGET_INI)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(TARGET_DLL): $(SRC) $(DEPS) | $(OUT_DIR)
	$(CXX) $(SRC) $(CXXFLAGS) $(LDFLAGS) -o $@

$(TARGET_INI): global_wtf_64.ini | $(OUT_DIR)
	cp $< $@

clean:
	rm -rf $(BIN_DIR)
