# Top-level orchestration for building components and staging the drop-in
# deployment overlay.
#
# Per-component builds stay in each component's own Makefile:
#   loaders/<arch>/Makefile   -> loaders/<arch>/bin/
#   plugins/<name>/Makefile   -> plugins/<name>/bin/<arch>/
#
# This Makefile only sequences those builds and copies their outputs into
# dist/<arch>/, a tree shaped like the game folder that can be copied over
# a WoW 3.3.5a install (or zipped for a release):
#
#   dist/x86/
#   ├── version.dll      # proxy loaded by Wow.exe from its own folder
#   ├── plugins.ini      # loader manifest (list plugins in load order)
#   └── plugins/         # first-party plugin DLLs + their own .ini files
#
#   dist/x64/
#   ├── VCRUNTIME140_1.dll  # proxy loaded by 64-bit clients from their own folder
#   ├── plugins_64.ini      # x64 loader manifest (list 64-bit plugins)
#   ├── libSkiaSharp.dll    # runtime font-geometry dependency of awesome_wotlk
#   ├── Interface/AddOns/   # addons shipped with awesome_wotlk (AwesomeCVar, Flash)
#   └── plugins/            # first-party x64 plugin DLLs + their own .ini files
#
# One architecture per game folder: Wow.exe is a 32-bit process, so the x86
# tree is the only one that applies to the stock client. The <arch> level
# exists so x86 and x64 artifacts never get mixed in the repo or CI, not
# because the game folder itself has architecture subdirectories.

ARCHS = x86 x64

.PHONY: all dist dist-x86 dist-x64 clean

all:
	$(MAKE) -C loaders/x86 all
	$(MAKE) -C loaders/x64 all
	$(MAKE) -C plugins/global_wtf all
	$(MAKE) -C plugins/mail_fix all
	$(MAKE) -C plugins/billy_fixes all
	$(MAKE) -C plugins/deep_trace all
	$(MAKE) -C plugins/crash_log all
	$(MAKE) -C plugins/wow_sqlite all
	$(MAKE) -C plugins/awesome_wotlk all

dist: $(addprefix dist-,$(ARCHS))

# Stage the x86 loader and every x86 first-party plugin into dist/x86/.
# Third-party sideloads (wow_optimize, ...) are deliberately
# not staged here: they are fetched by the user and go where their own
# instructions say (usually the game root).
dist-x86:
	$(MAKE) -C loaders/x86 all
	@for m in plugins/*/Makefile; do \
		if [ -f "$$m" ] && grep -qE '^x86:' "$$m"; then \
			$(MAKE) -C "$$(dirname "$$m")" x86 || exit 1; \
		fi; \
	done
	rm -rf dist/x86
	mkdir -p dist/x86/plugins
	cp loaders/x86/bin/version.dll dist/x86/
	cp loaders/x86/bin/plugins.ini dist/x86/
	@for d in plugins/*/bin/x86; do \
		if [ -d "$$d" ]; then cp -R "$$d"/. dist/x86/plugins/; fi; \
	done

# Stage the x64 loader into dist/x64/. The two proxies can share one game
# folder because their names differ (version.dll vs VCRUNTIME140_1.dll) and
# Windows skips a wrong-architecture DLL in the application directory.
dist-x64:
	$(MAKE) -C loaders/x64 all
	@for m in plugins/*/Makefile; do \
		if [ -f "$$m" ]; then \
			d="$$(dirname "$$m")"; \
			if grep -qE '^x64:' "$$m"; then \
				$(MAKE) -C "$$d" x64 || exit 1; \
			else \
				$(MAKE) -C "$$d" all || exit 1; \
			fi; \
		fi; \
	done
	rm -rf dist/x64
	mkdir -p dist/x64/plugins
	cp loaders/x64/bin/VCRUNTIME140_1.dll dist/x64/
	cp loaders/x64/bin/plugins_64.ini dist/x64/
	@for d in plugins/*/bin/x64; do \
		if [ -d "$$d" ]; then cp -R "$$d"/. dist/x64/plugins/; fi; \
	done
	@if [ -d plugins/awesome_wotlk/bin/x64 ]; then \
		mv dist/x64/plugins/libSkiaSharp.dll dist/x64/; \
		mkdir -p dist/x64/Interface; \
		mv dist/x64/plugins/addons dist/x64/Interface/AddOns; \
	fi

clean:
	$(MAKE) -C loaders/x86 clean
	$(MAKE) -C loaders/x64 clean
	$(MAKE) -C plugins/global_wtf clean
	$(MAKE) -C plugins/mail_fix clean
	$(MAKE) -C plugins/billy_fixes clean
	$(MAKE) -C plugins/deep_trace clean
	$(MAKE) -C plugins/crash_log clean
	$(MAKE) -C plugins/wow_sqlite clean
	$(MAKE) -C plugins/awesome_wotlk clean
	rm -rf dist
