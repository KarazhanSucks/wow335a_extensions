# Build for the dual-arch crash_log plugin.
#
# Two independent DLLs are produced from one plugin directory:
#   bin/x86/crash_log.dll     + bin/x86/crash_log.ini    (32-bit client)
#   bin/x64/crash_log_64.dll  + bin/x64/crash_log_64.ini (64-bit clients)
#
# Toolchains:
#   i686-w64-mingw32-g++    MinGW-w64 32-bit
#   x86_64-w64-mingw32-g++  MinGW-w64 64-bit
#
# The _64 suffix on the 64-bit DLL, ini and output folder (crash_logs_64)
# keeps both builds able to share one game folder.

CXX_X86 = i686-w64-mingw32-g++
CXX_X64 = x86_64-w64-mingw32-g++

CXXFLAGS_X86 = -std=c++17 -O2 -Wall -Wextra -m32 -D_WIN32_WINNT=0x0601 -I src/x86 -I src
LDFLAGS_X86 = -m32 -shared -static -Wl,--enable-stdcall-fixup

CXXFLAGS_X64 = -std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -D__USE_MINGW_ANSI_STDIO=1 -static -static-libgcc -static-libstdc++ -I src/x64 -I src/common -I src
LDFLAGS_X64 = -shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va

X86_SRC = src/x86/crash_log.cpp src/x86/crash_reporter.cpp \
          src/x86/mpq_trace.cpp src/x86/logger.cpp src/x86/detour.cpp
X86_DEPS = src/crash_log_version.h src/common/log_paths.h $(wildcard src/x86/*.h)

X64_SRC = src/x64/entry.cpp src/x64/core.cpp src/x64/logger.cpp \
          src/x64/sites.cpp src/x64/trace.cpp src/x64/api.cpp \
          src/x64/crash_reporter.cpp src/x64/hook64/decode.cpp \
          src/x64/hook64/trampoline.cpp src/x64/hook64/hook.cpp \
          src/common/pattern.cpp src/common/detour.cpp
X64_DEPS = src/crash_log_version.h src/common/pattern.h src/common/detour.h \
           src/common/log_paths.h src/common/plugin_names.h \
           $(wildcard src/x64/*.h src/x64/hook64/*.h)

X86_DIR = bin/x86
X64_DIR = bin/x64
X86_DLL = $(X86_DIR)/crash_log.dll
X86_INI = $(X86_DIR)/crash_log.ini
X64_DLL = $(X64_DIR)/crash_log_64.dll
X64_INI = $(X64_DIR)/crash_log_64.ini

.PHONY: all x86 x64 clean

all: x86 x64

x86: $(X86_DLL) $(X86_INI)
x64: $(X64_DLL) $(X64_INI)

$(X86_DIR) $(X64_DIR):
	mkdir -p $@

$(X86_DLL): $(X86_SRC) $(X86_DEPS) | $(X86_DIR)
	$(CXX_X86) $(X86_SRC) $(CXXFLAGS_X86) $(LDFLAGS_X86) -o $@

$(X86_INI): crash_log.ini | $(X86_DIR)
	cp $< $@

$(X64_DLL): $(X64_SRC) $(X64_DEPS) | $(X64_DIR)
	$(CXX_X64) $(X64_SRC) $(CXXFLAGS_X64) $(LDFLAGS_X64) -o $@

$(X64_INI): crash_log_64.ini | $(X64_DIR)
	cp $< $@

clean:
	rm -rf bin
