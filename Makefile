# IRCHub Makefile
# Comprehensive build system for the IRCHub project

# ============================================================================
# Configuration
# ============================================================================

# Compiler: prefer gcc, fall back to clang, then cc, if gcc is not installed.
# An explicit `make CC=<compiler>` (command line / env) always wins.
ifeq ($(origin CC),default)
  CC := $(shell command -v gcc >/dev/null 2>&1 && echo gcc || \
                { command -v clang >/dev/null 2>&1 && echo clang; } || echo cc)
endif
$(info [build] using CC=$(CC))

# Project name
PROJECT = irchub

# Version
VERSION = 2.5.7

# Directories
SRC_DIR = .
BUILD_DIR = build
BIN_DIR = bin
OBJ_DIR = $(BUILD_DIR)/obj

# Source files
# One line: tools (the testnet) read this variable with a single-line match.
HUB_SOURCES = hub_main.c utf8_cut.c hub_netid.c hub_addr.c hub_resolve.c cli_fmt.c field_codec.c cfg_delta.c sync_digest.c pool_rec.c hub_pool.c elf_needs.c ca_certs.c hub_config.c hub_pubip.c hub_crypto.c hub_logic.c hub_storage.c hub_access.c hub_revoke.c hub_gacl.c hub_uhist.c hub_clock.c hub_presence2.c hub_chanwho.c hub_modes.c hub_connlimits.c glob_overlap.c hub_update.c hub_reply.c hub_console.c hub_console_ui.c hub_console_fmt.c hub_console_core.c

# Object files
HUB_OBJECTS = $(HUB_SOURCES:%.c=$(OBJ_DIR)/%.o)

# Executables
HUB_TARGET = $(BIN_DIR)/irchub
KEYGEN_TARGET = $(BIN_DIR)/keygen

# ============================================================================
# Compiler Flags
# ============================================================================

# Detect OS so feature-test macros and library paths stay correct per-platform.
UNAME_S := $(shell uname -s)

# Base flags
CFLAGS = -std=c11

# Warnings.  release / production builds (and the release tooling, which runs
# `make release`) get the standard set, WARN_STD.  debug builds and `make dev`
# (= release + WARN=full) get the full development set, so no warning stays
# hidden while testing; WARN=std|full overrides either way.  The tree must stay
# warning-free under both.  The set is picked after the build mode (below).
# Left out of the full set on purpose: -Wjump-misses-init (C++ compatibility
# only) and -Wformat-truncation=2 (flags bounded snprintf whose result is
# checked).
WARN_STD    = -Wall -Wextra -Wpedantic -Wformat -Werror=format-security
WARN_COMMON = $(WARN_STD) -Wshadow -Wformat=2 -Wstrict-prototypes \
              -Wmissing-prototypes -Wmissing-declarations -Wold-style-definition \
              -Wnested-externs -Wbad-function-cast -Wcast-qual -Wcast-align \
              -Wpointer-arith -Wwrite-strings -Wundef -Wnull-dereference \
              -Wredundant-decls -Wvla -Wfloat-equal -Wdouble-promotion -Winit-self \
              -Wconversion -Wsign-conversion
# Checks only one compiler has (an unknown -W flag is itself a warning).
WARN_GCC    = -Wformat-overflow=2 -Wformat-signedness -Wlogical-op -Wduplicated-cond \
              -Wduplicated-branches -Wstringop-overflow=4 -Warray-bounds=2 \
              -Walloc-zero -Wtrampolines
WARN_CLANG  = -Wunreachable-code-aggressive -Wconditional-uninitialized \
              -Wmissing-variable-declarations -Wcomma -Wloop-analysis -Wassign-enum \
              -Wextra-semi

ifeq ($(UNAME_S),Linux)
# glibc + -std=c11 defines __STRICT_ANSI__ and hides POSIX symbols unless we
# explicitly request a POSIX environment.  _XOPEN_SOURCE adds the XSI part
# (realpath): glibc declares it without, musl does not (as in ircbot).
CFLAGS += -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700
endif
# FreeBSD/other BSD: leaving _POSIX_C_SOURCE unset keeps __BSD_VISIBLE on, which
# is required for MSG_DONTWAIT and flock/LOCK_* used by the hub.

# The hub's self-update transport.  Drop this (and -lcurl below) to build a hub
# without the upgrade feature: every entry point in hub_update.c then reports it
# unavailable instead of falling back to anything.
CFLAGS += -DHAVE_CURL

# make TEST_HOOKS=1: compile in the IRC_TEST_HOOKS environment overrides
# (the testnet's and the README demo's, e.g. IRCHUB_TEST_PUBIP).  Never for a
# release: mkreleases.py refuses a hooked binary.
ifdef TEST_HOOKS
CFLAGS += -DIRC_TEST_HOOKS
endif

# OpenSSL includes (adjust if needed)
INCLUDES = -I/usr/include -I/usr/local/include

# Libraries
# -lcurl is the hub's self-update transport (hub_update.c), guarded by
# HAVE_CURL exactly as ircbot guards its own updater: a hub built without it
# still builds and runs, and reports the upgrade feature unavailable.
LIBS = -lssl -lcrypto -lpthread -lcurl

# libssh: the hub's built-in SSH admin console (hub_console.c).  Always built
# in — it is the only way an admin reaches the hub.  The signed upstream
# tarball is pinned in third_party/ (sha256 checked before every build) and
# built as a minimal static library under $(BUILD_DIR)/libssh: server only, no
# SFTP, GSSAPI, zlib, pcap, examples, exec or group-exchange.  Needs cmake.
# Source: https://www.libssh.org/files/0.12/ (LGPL-2.1, see README).
LIBSSH_VERSION = 0.12.2
LIBSSH_SHA256  = 49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f
LIBSSH_TARBALL = third_party/libssh-$(LIBSSH_VERSION).tar.xz
LIBSSH_BUILD   = $(BUILD_DIR)/libssh
LIBSSH_PREFIX  = $(LIBSSH_BUILD)/inst
LIBSSH_LIB     = $(LIBSSH_PREFIX)/lib/libssh.a
LIBSSH_CMAKE   = -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
                 -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_LIBDIR=lib \
                 -DWITH_SERVER=ON -DWITH_SFTP=OFF -DWITH_GSSAPI=OFF -DWITH_ZLIB=OFF \
                 -DWITH_PCAP=OFF -DWITH_EXAMPLES=OFF -DWITH_NACL=OFF -DWITH_GEX=OFF \
                 -DWITH_EXEC=OFF -DWITH_DEBUG_CALLTRACE=OFF -DWITH_SYMBOL_VERSIONING=OFF \
                 -DWITH_PKCS11_URI=OFF -DWITH_FIDO2=OFF -DUNIT_TESTING=OFF \
                 -DWITH_PKCS11_PROVIDER=OFF -DWITH_BLOWFISH_CIPHER=OFF -DWITH_INSECURE_NONE=OFF \
                 -DWITH_DEBUG_CRYPTO=OFF -DWITH_DEBUG_PACKET=OFF -DWITH_GCRYPT=OFF -DWITH_MBEDTLS=OFF \
                 -DWITH_INTERNAL_DOC=OFF -DCLIENT_TESTING=OFF -DSERVER_TESTING=OFF -DGSSAPI_TESTING=OFF \
                 -DWITH_BENCHMARKS=OFF -DFUZZ_TESTING=OFF -DWITH_ABI_BREAK=OFF -DWITH_HERMETIC_USR=OFF \
                 -DCMAKE_C_FLAGS="-ffunction-sections -fdata-sections"
# Every libssh option is set here, the ones off by default too: a later
# libssh that turned one of them on by default would otherwise build it in.
# -isystem: the pinned libssh headers are third-party code, outside the
# warning set this tree is held to.
INCLUDES += -isystem $(LIBSSH_PREFIX)/include
HUB_LIBS = $(LIBSSH_LIB) $(LIBS)

# Linker flags
LDFLAGS =

# Only code that is used ends up in the binary: every function and object in
# a section of its own, and the linker drops each section nothing references
# — ours, and the objects it pulls from static libraries.  Its own variable,
# on the link line itself, so a release build that sets LDFLAGS / LIBS on the
# command line (tools/relcommon.py) keeps it.  macOS's linker calls it
# -dead_strip.
CFLAGS += -ffunction-sections -fdata-sections
ifeq ($(UNAME_S),Darwin)
GC_LDFLAGS = -Wl,-dead_strip
else
GC_LDFLAGS = -Wl,--gc-sections
endif

# Ports install third-party libs under /usr/local on the BSDs.
ifneq ($(UNAME_S),Linux)
LDFLAGS += -L/usr/local/lib
endif

# ============================================================================
# Build Modes
# ============================================================================

# Default: Release build
ifndef BUILD_MODE
	BUILD_MODE = release
endif

# Debug mode flags
ifeq ($(BUILD_MODE),debug)
	CFLAGS += -g3 -O0 -DDEBUG -fno-omit-frame-pointer
	CFLAGS += -fsanitize=address -fsanitize=undefined
	LDFLAGS += -fsanitize=address -fsanitize=undefined
endif

# Hardening that only some toolchains have (HMK-1): each flag is probed with
# the compiler in use, so gcc 8.5 (Rocky 8), clang and the static musl build
# keep working.  Ubuntu's gcc turns most of these on by default; others do not.
cc_probe = $(shell printf 'int main(void){return 0;}\n' | $(CC) -x c - $(1) -o /dev/null 2>/dev/null && echo $(1))
HARDEN_FLAGS := $(call cc_probe,-fstack-clash-protection) $(call cc_probe,-fcf-protection=full)
# A non-executable stack stated to the linker, not left to the objects' notes:
# the static musl build LTO-links Alpine libraries whose mixed -Wa options make
# lto-wrapper drop --noexecstack ("dropping all '-Xassembler' options").
comma := ,
HARDEN_LDFLAGS := $(call cc_probe,-Wl$(comma)-z$(comma)noexecstack)
# _FORTIFY_SOURCE=3 needs __builtin_dynamic_object_size (gcc 12 / clang 9) and,
# on glibc, 2.33+; musl has no fortify layer, so the level does not matter there.
# GNU make before 4.3 (Rocky 8: 4.2.1) reads a bare '#' inside $(shell ...) as a
# comment, so the probe spells it $(hash).
hash := \#
FORTIFY_LEVEL := $(shell printf '$(hash)include <features.h>\n$(hash)if defined(__GLIBC__) && !__GLIBC_PREREQ(2,33)\n$(hash)error old\n$(hash)endif\nint main(void){return (int)__builtin_dynamic_object_size("",0);}\n' | $(CC) -x c - -O2 -o /dev/null 2>/dev/null && echo 3 || echo 2)

# Release mode flags
ifeq ($(BUILD_MODE),release)
	CFLAGS += -O2 -g -DNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL) $(HARDEN_FLAGS)
	CFLAGS += -fstack-protector-strong -fPIE
	LDFLAGS += -pie -Wl,-z,relro -Wl,-z,now $(HARDEN_LDFLAGS)
endif

# Production mode flags — release hardening + maximum optimization
ifeq ($(BUILD_MODE),production)
	CFLAGS += -O3 -DNDEBUG -march=native -flto=auto
	CFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=$(FORTIFY_LEVEL) $(HARDEN_FLAGS) -fstack-protector-strong -fPIE
	LDFLAGS += -flto=auto -s -pie -Wl,-z,relro -Wl,-z,now $(HARDEN_LDFLAGS)
endif

# Warning set (WARN_* above): full for debug, standard for release/production.
ifeq ($(BUILD_MODE),debug)
WARN ?= full
else
WARN ?= std
endif
ifeq ($(WARN),full)
CC_IS_CLANG := $(shell $(CC) --version 2>/dev/null | grep -qi clang && echo 1)
ifeq ($(CC_IS_CLANG),1)
CFLAGS += $(WARN_COMMON) $(WARN_CLANG)
else
CFLAGS += $(WARN_COMMON) $(WARN_GCC)
endif
else
CFLAGS += $(WARN_STD)
endif

# ============================================================================
# Targets
# ============================================================================

.PHONY: FORCE all clean distclean install uninstall help test valgrind \
        directories debug release production dev check-openssl keygen libssh

# Default target
all: directories check-openssl $(HUB_TARGET) $(KEYGEN_TARGET)

# Create necessary directories
directories:
	@mkdir -p $(OBJ_DIR)
	@mkdir -p $(BIN_DIR)
	@mkdir -p $(BUILD_DIR)

# The compiler and flags of the last build: every object depends on this file, which
# is rewritten only when they differ, so changing mode, WARN or CC rebuilds.
BUILD_STAMP = $(OBJ_DIR)/.buildflags
$(BUILD_STAMP): FORCE | directories
	@$(file >$@.new,$(CC) $(CFLAGS) $(INCLUDES) $(LDFLAGS))
	@if cmp -s $@.new $@; then rm -f $@.new; else mv -f $@.new $@; fi
FORCE:

# Check OpenSSL version
check-openssl:
	@echo "Checking OpenSSL version..."
	@if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl; then \
		echo "OpenSSL version: $$(pkg-config --modversion openssl)"; \
	else \
		echo "Note: pkg-config/openssl.pc not found; relying on compiler default include paths (e.g. FreeBSD base OpenSSL or /usr/local)"; \
	fi
	@echo ""

# ============================================================================
# Hub Server
# ============================================================================

$(HUB_TARGET): $(HUB_OBJECTS) $(LIBSSH_LIB)
	@echo "Linking $@..."
	@$(CC) $(LDFLAGS) $(GC_LDFLAGS) -o $@ $(HUB_OBJECTS) $(HUB_LIBS)
	@echo "Built: $@ (mode: $(BUILD_MODE))"
	@echo ""

# The pinned static libssh (see LIBSSH_* above).  Built once per build tree
# with the same compiler; `make clean` removes it with the rest of build/.
$(LIBSSH_LIB): $(LIBSSH_TARBALL)
	@echo "Building libssh $(LIBSSH_VERSION) (static, server only)..."
	@command -v cmake >/dev/null 2>&1 || { echo "error: cmake is required to build libssh"; exit 1; }
	@sum=$$( (sha256sum $(LIBSSH_TARBALL) 2>/dev/null || shasum -a 256 $(LIBSSH_TARBALL)) | cut -d' ' -f1); \
		[ "$$sum" = "$(LIBSSH_SHA256)" ] || \
		{ echo "error: $(LIBSSH_TARBALL) does not match the pinned sha256"; exit 1; }
	@rm -rf $(LIBSSH_BUILD) && mkdir -p $(LIBSSH_BUILD)/obj
	@tar -xoJf $(LIBSSH_TARBALL) -C $(LIBSSH_BUILD)
	@cd $(LIBSSH_BUILD)/obj && CC="$(CC)" cmake ../libssh-$(LIBSSH_VERSION) \
		$(LIBSSH_CMAKE) -DCMAKE_INSTALL_PREFIX=$(abspath $(LIBSSH_PREFIX)) \
		> ../cmake.log 2>&1 || { cat ../cmake.log; exit 1; }
	@$(MAKE) -C $(LIBSSH_BUILD)/obj -j4 install > $(LIBSSH_BUILD)/make.log 2>&1 || \
		{ tail -40 $(LIBSSH_BUILD)/make.log; exit 1; }
	@echo "Built: $@"

# Just the library (the testnet builds it into its own BUILD_DIR).
libssh: $(LIBSSH_LIB)

# ============================================================================
# Key Generator Utility
# ============================================================================

# keygen.c + bcrypt_pbkdf.c are self-contained (OpenSSL only) and
# byte-identical to their ircbot/utils copies — they link nothing from the hub.
$(KEYGEN_TARGET): $(OBJ_DIR)/keygen.o $(OBJ_DIR)/bcrypt_pbkdf.o | directories
	@echo "Linking $@..."
	@$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built: $@ (mode: $(BUILD_MODE))"
	@echo ""

$(OBJ_DIR)/keygen.o: keygen.c bcrypt_pbkdf.h $(BUILD_STAMP)
	@echo "Compiling $<..."
	@$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(OBJ_DIR)/bcrypt_pbkdf.o: bcrypt_pbkdf.c bcrypt_pbkdf.h $(BUILD_STAMP)
	@echo "Compiling $<..."
	@$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# ============================================================================
# Object Files
# ============================================================================

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c hub.h hub_addr.h hub_resolve.h ca_certs.h cfg_delta.h sync_digest.h elf_needs.h pool_rec.h cli_fmt.h field_codec.h utf8_cut.h hub_uhist.h glob_overlap.h hub_console.h hub_console_fmt.h hub_console_ui.h hub_reply.h $(BUILD_STAMP)
	@echo "Compiling $<..."
	@$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# hub_console.c includes libssh's headers, which exist once the library is built.
$(HUB_OBJECTS): | $(LIBSSH_LIB)

$(OBJ_DIR)/hub_console.o $(OBJ_DIR)/hub_console_ui.o $(OBJ_DIR)/hub_console_fmt.o: hub_console.h hub_console_ui.h hub_console_fmt.h
$(OBJ_DIR)/hub_console_core.o: hub_console.h hub_reply.h
$(OBJ_DIR)/hub_logic.o $(OBJ_DIR)/hub_reply.o: hub_reply.h hub_console.h

# ============================================================================
# Build Modes (shortcuts)
# ============================================================================

debug:
	@$(MAKE) BUILD_MODE=debug all

release:
	@$(MAKE) BUILD_MODE=release all

production:
	@$(MAKE) BUILD_MODE=production all

# Development / test build: release optimisation under the full warning set
# (-O2 is what the flow-based checks need; debug's -O0 hides some of them).
dev:
	@$(MAKE) BUILD_MODE=release WARN=full all

# ============================================================================
# Utility Tools
# ============================================================================

# keygen.c is hand-maintained (Curve25519); do not auto-generate
keygen: $(KEYGEN_TARGET)

# ============================================================================
# Installation
# ============================================================================

# Installation paths
PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
SYSCONFDIR = /etc/irchub
DATADIR = $(PREFIX)/share/irchub
LOGDIR = /var/log/irchub

install: all
	@echo "Installing IRCHub..."
	@install -d $(BINDIR)
	@install -d $(SYSCONFDIR)
	@install -d $(DATADIR)
	@install -d $(LOGDIR)
	@install -m 0755 $(HUB_TARGET) $(BINDIR)/irchub
	@install -m 0755 $(KEYGEN_TARGET) $(BINDIR)/hub_keygen
	@echo "Installed to $(PREFIX)"
	@echo ""
	@echo "First-time setup:"
	@echo "  1. On the first admin's machine: $(BINDIR)/hub_keygen <name>"
	@echo "  2. Run setup (imports that .public.b64): $(BINDIR)/irchub -setup"
	@echo "  3. Start (prompts for the config password): $(BINDIR)/irchub"
	@echo ""
	@echo "Utilities:"
	@echo "  - Admin console: hub_keygen <name> also writes <ts>_<name>_ed25519, then"
	@echo "    ssh -i <ts>_<name>_ed25519 -o IdentitiesOnly=yes -p <hubport> <name>@<hub>"
	@echo ""

uninstall:
	@echo "Uninstalling IRCHub..."
	@rm -f $(BINDIR)/irchub
	@rm -f $(BINDIR)/hub_keygen
	@# hub_decrypt/hub_encrypt: no longer built; removed if an older install left them.
	@rm -f $(BINDIR)/hub_decrypt
	@rm -f $(BINDIR)/hub_encrypt
	@echo "Uninstalled from $(PREFIX)"
	@echo "Note: Config files in $(SYSCONFDIR) and logs in $(LOGDIR) were not removed"

# ============================================================================
# Testing & Debugging
# ============================================================================

# This tree has no tests of its own; they live in the ircbot-testnet repo
# (suite/run.py).  Fail, so a script that runs `make test` is not told all is well.
test:
	@echo "make test: no tests in this tree; run the ircbot-testnet suite" >&2
	@exit 1

# Memory leak detection with Valgrind
# Runs in the foreground until the hub exits (stop it with SIGTERM from another
# shell); a valgrind error or a start failure makes this target fail.
valgrind: debug
	@command -v valgrind >/dev/null 2>&1 || { echo "valgrind not found" >&2; exit 1; }
	@echo "Running Valgrind memory check (output in valgrind-hub.log)..."
	@echo "Note: set HUB_PASS before running the hub binary"
	@valgrind --leak-check=full \
	          --show-leak-kinds=all \
	          --track-origins=yes \
	          --verbose \
	          --error-exitcode=1 \
	          --log-file=valgrind-hub.log \
	          $(HUB_TARGET)

# Static analysis with cppcheck (if available)
analyze:
	@if command -v cppcheck >/dev/null 2>&1; then \
		cppcheck --enable=all --suppress=missingIncludeSystem \
		         --inconclusive --std=c11 $(SRC_DIR)/*.c; \
	else \
		echo "cppcheck not found, skipping static analysis"; \
	fi

# ============================================================================
# Cleaning
# ============================================================================

clean:
	@echo "Cleaning build files..."
	@rm -rf $(BUILD_DIR)
	@rm -f $(HUB_TARGET) $(KEYGEN_TARGET)
	@rmdir $(BIN_DIR) 2>/dev/null || true
	@rm -f *.log
	@echo "Clean complete"

distclean: clean
	@echo "Removing all generated files..."
	@# config, key and pass files (.irchub.cnf, hub_private.pem, ...) are never removed here
	@rm -f irchub.log
	@rm -f *.o *.a *.so
	@rm -f core core.*
	@echo "Distclean complete"

# ============================================================================
# Help
# ============================================================================

help:
	@echo "IRCHub Build System v$(VERSION)"
	@echo ""
	@echo "Usage: make [target] [BUILD_MODE=mode]"
	@echo ""
	@echo "Targets:"
	@echo "  all          - Build everything (default)"
	@echo "  debug        - Build with debug symbols and sanitizers"
	@echo "  release      - Build optimized release version"
	@echo "  production   - Build maximum optimization for production"
	@echo "  dev          - Release build under the full warning set (testing)"
	@echo "  keygen       - Build the keypair generator (bin/keygen)"
	@echo "  install      - Install to $(PREFIX)"
	@echo "  uninstall    - Remove installed files"
	@echo "  test         - No tests here (fails); the suite is in ircbot-testnet"
	@echo "  valgrind     - Run Valgrind memory check"
	@echo "  analyze      - Run static code analysis"
	@echo "  clean        - Remove build files (never a config, key or pass file)"
	@echo "  distclean    - Remove all generated files (keeps config, key and pass files)"
	@echo "  help         - Show this help message"
	@echo ""
	@echo "Build Modes:"
	@echo "  debug        - Debug build with sanitizers (default)"
	@echo "  release      - Optimized release build"
	@echo "  production   - Maximum optimization"
	@echo ""
	@echo "Warnings: WARN=std (release/production default) or WARN=full"
	@echo "  (debug default, and make dev); make clean when switching."
	@echo ""
	@echo "Examples:"
	@echo "  make                    # Build release version"
	@echo "  make debug              # Build debug version"
	@echo "  make BUILD_MODE=debug   # Same as above"
	@echo "  make clean all          # Clean rebuild"
	@echo "  make install PREFIX=/opt/irchub  # Install to /opt"
	@echo ""
	@echo "After building:"
	@echo "  bin/keygen robert             # IRC + SSH keypairs for admin 'robert' (on their machine)"
	@echo "  bin/irchub -setup             # Initial setup (imports robert's .public.b64)"
	@echo "  bin/irchub                    # Run hub (prompts for the config password)"
	@echo "  ssh -i <ts>_robert_ed25519 -p 7000 robert@127.0.0.1  # Admin console"
	@echo "  bin/keygen --passwd <ts>_robert.private.b64  # Add/change the passphrase"
	@echo ""

# ============================================================================
# Dependencies
# ============================================================================

# Auto-generate dependencies (not for clean: generating them needs libssh's
# headers, i.e. a libssh build)
ifeq ($(filter clean distclean help libssh,$(MAKECMDGOALS)),)
# The .d files need libssh built first, and a failure under -include is
# silent (make then stops on "No rule to make target libssh.a"): say why now.
ifeq ($(wildcard $(LIBSSH_LIB)),)
ifeq ($(shell command -v cmake 2>/dev/null),)
$(error cmake is required to build the bundled libssh (Debian/Ubuntu: sudo apt install cmake))
endif
endif
-include $(HUB_OBJECTS:.o=.d)
endif

# Pattern rule for dependency generation
$(OBJ_DIR)/%.d: $(SRC_DIR)/%.c | $(LIBSSH_LIB)
	@mkdir -p $(OBJ_DIR)
	@$(CC) -MM $(CFLAGS) $(INCLUDES) $< | \
		sed 's,\($*\)\.o[ :]*,$(OBJ_DIR)/\1.o $@ : ,g' > $@

# ============================================================================
# Package Creation (Optional)
# ============================================================================

PACKAGE_NAME = $(PROJECT)-$(VERSION)
PACKAGE_DIR = $(BUILD_DIR)/$(PACKAGE_NAME)

package: production
	@echo "Creating package $(PACKAGE_NAME)..."
	@mkdir -p $(PACKAGE_DIR)/bin
	@mkdir -p $(PACKAGE_DIR)/doc
	@cp $(BIN_DIR)/* $(PACKAGE_DIR)/bin/
	@cp README.md $(PACKAGE_DIR)/doc/ 2>/dev/null || true
	@echo "Installation: make install" > $(PACKAGE_DIR)/INSTALL
	@cd $(BUILD_DIR) && tar czf $(PACKAGE_NAME).tar.gz $(PACKAGE_NAME)
	@echo "Package created: $(BUILD_DIR)/$(PACKAGE_NAME).tar.gz"

# ============================================================================
# Special Targets
# ============================================================================

.PRECIOUS: $(OBJ_DIR)/%.o
.SUFFIXES:
.DELETE_ON_ERROR:
