# Build for the 64-bit-only awesome_wotlk plugin (awesome_wotlk_64.dll).
#
# Toolchain: x86_64-w64-mingw32-g++, x86_64-w64-mingw32-gcc,
#            x86_64-w64-mingw32-ar (MinGW-w64, 64-bit Windows target).
# Output:    bin/x64/awesome_wotlk_64.dll
#            bin/x64/libSkiaSharp.dll           (required runtime dependency)
#            bin/x64/addons/{AwesomeCVar,Flash,LICENSE}
#
# This plugin has no 32-bit build (the stock 32-bit client is not a target).
# FreeType 2.14.3 is built from the vendored source in deps/freetype-2.14.3
# by tools/build_freetype.sh into build/freetype/libfreetype.a and linked
# statically.  libSkiaSharp.dll is an import-time dependency (the MSDF
# geometry resolver); it must sit next to the client executable (or in the
# loader's search path) and is staged beside the plugin in bin/x64.
#
# CXXFLAGS:  C++17, warnings, explicit 64-bit target, one section per
#            function/data, static MinGW runtime.
# LDFLAGS:   shared, static runtime, stripped, gc-sections,
#            NX/DYNAMICBASE/HIGH_ENTROPY_VA.

CXX = x86_64-w64-mingw32-g++
CC = x86_64-w64-mingw32-gcc
AR = x86_64-w64-mingw32-ar
STRIP = x86_64-w64-mingw32-strip

CXXFLAGS_X64 = -std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections \
	-D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE \
	-static -static-libgcc -static-libstdc++ \
	-I src/common -I src
LDFLAGS_X64 = -shared -static -static-libgcc -static-libstdc++ \
	-Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat \
	-Wl,--dynamicbase -Wl,--high-entropy-va
LDLIBS_X64 = -lole32 -lsapi

# MSDF generator (msdfgen core + FreeType importer + Skia-backed resolver).
MSDFGEN_DEFS = -DMSDFGEN_PUBLIC= -DMSDFGEN_EXT_PUBLIC= -DMSDFGEN_USE_CPP11 \
	-DMSDFGEN_USE_SKIA -DMSDFGEN_DISABLE_SVG -DMSDFGEN_DISABLE_PNG \
	-I deps/freetype-2.14.3/include
# The atlas, D3D9 texture, shaders and FreeType seam use C++20 and Win10 RS4
# declarations (the functions themselves are resolved at run time).
ATLAS_FLAGS = -std=c++20 -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000005
ATLAS_CXXFLAGS = $(filter-out -D_WIN32_WINNT=0x0601,$(CXXFLAGS_X64)) $(MSDFGEN_DEFS) $(ATLAS_FLAGS)
MSDF_CXXFLAGS = $(CXXFLAGS_X64) $(MSDFGEN_DEFS)

CORE_SRCS = \
	src/lua_bridge/bridge.cpp \
	src/lua_bridge/lua_api.cpp \
	src/lua_bridge/hook.S \
	src/client/client_api.cpp \
	src/client/aspect_api.cpp \
	src/client/bindings_api.cpp \
	src/client/camera_api.cpp \
	src/client/capture_api.cpp \
	src/client/capture_hooks_api.cpp \
	src/client/combat_api.cpp \
	src/client/cvar_api.cpp \
	src/client/db_api.cpp \
	src/client/device_api.cpp \
	src/client/distance_api.cpp \
	src/client/focus_api.cpp \
	src/client/font_string_api.cpp \
	src/client/frame_api.cpp \
	src/client/frame_type_api.cpp \
	src/client/framescript_api.cpp \
	src/client/freetype_api.cpp \
	src/client/interact_api.cpp \
	src/client/item_api.cpp \
	src/client/item_cache.cpp \
	src/client/mouse_api.cpp \
	src/client/nameplate_api.cpp \
	src/client/object_api.cpp \
	src/client/rank_api.cpp \
	src/client/reaction_api.cpp \
	src/client/script_api.cpp \
	src/client/securecmd_api.cpp \
	src/client/token_api.cpp \
	src/client/token_ids_api.cpp \
	src/client/validate_api.cpp \
	src/client/visible_api.cpp \
	src/client/world_api.cpp \
	src/extensions/framescript.cpp \
	src/extensions/install.cpp \
	src/extensions/registries.cpp \
	src/features/features.cpp \
	src/features/capture_hooks.cpp \
	src/features/capture_lua.cpp \
	src/features/frame_capture.cpp \
	src/features/window.cpp \
	src/features/unit.cpp \
	src/features/inventory.cpp \
	src/features/item.cpp \
	src/features/voice.cpp \
	src/features/nameplate.cpp \
	src/features/nameplate_alpha.cpp \
	src/features/nameplate_settings.cpp \
	src/features/nameplate_visible.cpp \
	src/features/plate_motion.cpp \
	src/features/plate_registry.cpp \
	src/features/interact.cpp \
	src/hook64/decode.cpp \
	src/hook64/trampoline.cpp \
	src/hook64/hook.cpp

COMMON_SRCS = src/common/detour.cpp src/common/pattern.cpp

MSDFGEN_SRCS = \
	src/third_party/msdfgen/core/Contour.cpp \
	src/third_party/msdfgen/core/DistanceMapping.cpp \
	src/third_party/msdfgen/core/EdgeHolder.cpp \
	src/third_party/msdfgen/core/MSDFErrorCorrection.cpp \
	src/third_party/msdfgen/core/Projection.cpp \
	src/third_party/msdfgen/core/Scanline.cpp \
	src/third_party/msdfgen/core/Shape.cpp \
	src/third_party/msdfgen/core/contour-combiners.cpp \
	src/third_party/msdfgen/core/convergent-curve-ordering.cpp \
	src/third_party/msdfgen/core/edge-coloring.cpp \
	src/third_party/msdfgen/core/edge-segments.cpp \
	src/third_party/msdfgen/core/edge-selectors.cpp \
	src/third_party/msdfgen/core/equation-solver.cpp \
	src/third_party/msdfgen/core/msdf-error-correction.cpp \
	src/third_party/msdfgen/core/msdfgen.cpp \
	src/third_party/msdfgen/core/rasterization.cpp \
	src/third_party/msdfgen/core/render-sdf.cpp \
	src/third_party/msdfgen/core/sdf-error-estimation.cpp \
	src/third_party/msdfgen/ext/import-font.cpp \
	src/third_party/msdfgen/ext/resolve-shape-geometry.cpp \
	src/msdf/glyph_raster.cpp \
	src/msdf/generator_probe.cpp \
	src/msdf/skia_probe.cpp

ATLAS_SRCS = \
	src/msdf/cache.cpp \
	src/msdf/manager.cpp \
	src/msdf/font.cpp \
	src/msdf/atlas_probe.cpp

TEXTURE_SRCS = src/msdf/atlas_texture_d3d9.cpp
SHADER_SRCS = src/msdf/shader_state.cpp src/msdf/shader_probe.cpp
SEAM_SRCS = src/msdf/freetype_hooks.cpp src/msdf/mono_glyph.cpp

OBJ = build/obj
CORE_OBJS = $(patsubst src/%.cpp,$(OBJ)/core/%.o,$(filter %.cpp,$(CORE_SRCS))) \
	$(patsubst src/%.S,$(OBJ)/core/%.o,$(filter %.S,$(CORE_SRCS)))
COMMON_OBJS = $(patsubst src/common/%.cpp,$(OBJ)/common/%.o,$(COMMON_SRCS))
MSDFGEN_OBJS = $(patsubst src/%.cpp,$(OBJ)/msdfgen/%.o,$(MSDFGEN_SRCS))
ATLAS_OBJS = $(patsubst src/%.cpp,$(OBJ)/atlas/%.o,$(ATLAS_SRCS))
TEXTURE_OBJS = $(patsubst src/%.cpp,$(OBJ)/texture/%.o,$(TEXTURE_SRCS))
SHADER_OBJS = $(patsubst src/%.cpp,$(OBJ)/shader/%.o,$(SHADER_SRCS))
SEAM_OBJS = $(patsubst src/%.cpp,$(OBJ)/seam/%.o,$(SEAM_SRCS))
ALL_OBJS = $(CORE_OBJS) $(COMMON_OBJS) $(MSDFGEN_OBJS) $(ATLAS_OBJS) \
	$(TEXTURE_OBJS) $(SHADER_OBJS) $(SEAM_OBJS)

FREETYPE_LIB = build/freetype/libfreetype.a
FREETYPE_DEPS = $(shell find deps/freetype-2.14.3 -type f) \
	src/msdf/freetype_modules.h tools/build_freetype.sh

X64_DIR = bin/x64
X64_DLL = $(X64_DIR)/awesome_wotlk_64.dll
X64_SKIA = $(X64_DIR)/libSkiaSharp.dll
X64_INI = $(X64_DIR)/awesome_wotlk_64.ini

.PHONY: all x64 clean

all: x64
x64: $(X64_DLL) $(X64_SKIA) $(X64_INI)
	rm -rf $(X64_DIR)/addons
	mkdir -p $(X64_DIR)/addons
	cp -R addons/. $(X64_DIR)/addons/

# --- object rules -----------------------------------------------------------

$(OBJ)/core/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_X64) -c $< -o $@

$(OBJ)/core/%.o: src/%.S
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_X64) -c $< -o $@

$(OBJ)/common/%.o: src/common/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_X64) -c $< -o $@

$(OBJ)/msdfgen/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(MSDF_CXXFLAGS) -c $< -o $@

$(OBJ)/atlas/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(ATLAS_CXXFLAGS) -c $< -o $@

$(OBJ)/texture/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(ATLAS_CXXFLAGS) -c $< -o $@

$(OBJ)/shader/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(ATLAS_CXXFLAGS) -c $< -o $@

$(OBJ)/seam/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(ATLAS_CXXFLAGS) -c $< -o $@

# --- FreeType ---------------------------------------------------------------

$(FREETYPE_LIB): $(FREETYPE_DEPS)
	CC=$(CC) AR=$(AR) bash tools/build_freetype.sh

# --- link -------------------------------------------------------------------

$(X64_DLL): $(ALL_OBJS) $(FREETYPE_LIB) deps/skiasharp/libSkiaSharp.dll src/awesome_wotlk_version.h | $(X64_DIR)
	$(CXX) $(LDFLAGS_X64) $(ALL_OBJS) $(FREETYPE_LIB) deps/skiasharp/libSkiaSharp.dll $(LDLIBS_X64) -o $@
	$(STRIP) --strip-unneeded $@ 2>/dev/null || true

$(X64_DIR):
	mkdir -p $@

$(X64_SKIA): deps/skiasharp/libSkiaSharp.dll | $(X64_DIR)
	cp $< $@

$(X64_INI): awesome_wotlk_64.ini | $(X64_DIR)
	cp $< $@

clean:
	rm -rf bin build
