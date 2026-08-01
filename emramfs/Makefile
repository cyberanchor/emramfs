# ============================================================================
#  emramfs — encrypted in-memory RAM filesystem
# ============================================================================
#  Build variants
#  --------------
#    make            Alias for 'release'.
#    make release    -O2, hardened, dynamic. ERROR/INFO logging only.
#    make debug      -O0 -g3, all log levels, -Werror on unchecked results.
#    make sanitize   Debug + AddressSanitizer + UndefinedBehaviorSanitizer.
#    make native     -O3 -march=native (uses every host instruction; NOT
#                    portable to a different CPU).
#    make static     Fully static glibc build (needs static .a dependencies).
#    make musl       Static build via musl-gcc (prefer ./build-static-musl.sh).
#
#  Testing / install
#  -----------------
#    make test       Build and run the full unit + fuzz suite (needs root).
#    make install    Install binary + systemd unit (needs root).
#    make uninstall  Remove installed files (needs root).
#    make clean      Remove build artifacts and test output.
# ============================================================================

CC         ?= cc
PKG_CONFIG ?= pkg-config

BIN  := emramfs
SRC  := emramfs.c

# --- Dependencies via pkg-config (no vendored libraries) --------------------
DEP_CFLAGS      := $(shell $(PKG_CONFIG) --cflags fuse3 libsodium)
DEP_LIBS        := $(shell $(PKG_CONFIG) --libs   fuse3 libsodium)
DEP_LIBS_STATIC := $(shell $(PKG_CONFIG) --static --libs fuse3 libsodium)

# --- Language and diagnostics ----------------------------------------------
STD  := -std=c11
WARN := -Wall -Wextra -Wshadow -Wconversion -Wpointer-arith \
        -Wstrict-prototypes -Wwrite-strings -Wformat=2 -Wvla

# Unchecked return values from crypto helpers are a security bug, not a style
# issue: make them fail the build in the developer-facing targets.
STRICT := -Werror=unused-result -Werror=implicit-function-declaration

# --- Hardening --------------------------------------------------------------
HARDEN_COMMON := -fstack-protector-strong -fstack-clash-protection \
                 -fcf-protection=full
DYN_CFLAGS    := $(HARDEN_COMMON) -fPIE -D_FORTIFY_SOURCE=2
DYN_LDFLAGS   := -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
# Static builds: no PIE, and no _FORTIFY_SOURCE (it is a glibc feature).
STAT_CFLAGS   := $(HARDEN_COMMON)
STAT_LDFLAGS  := -static -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack

PREFIX  ?= /usr/local
BINDIR  := $(PREFIX)/bin
UNITDIR := /etc/systemd/system

.PHONY: all release debug sanitize native static musl test install uninstall clean

all: release

release:
	$(CC) $(STD) $(WARN) $(STRICT) $(DYN_CFLAGS) -O2 -g -DNDEBUG $(DEP_CFLAGS) \
	    -o $(BIN) $(SRC) $(DYN_LDFLAGS) $(DEP_LIBS) -lpthread
	@echo "built: $(BIN) (release — ERROR/INFO logging)"

debug:
	$(CC) $(STD) $(WARN) $(STRICT) $(HARDEN_COMMON) -O0 -g3 \
	    -DEMRAMFS_DEBUG_BUILD $(DEP_CFLAGS) \
	    -o $(BIN) $(SRC) $(DEP_LIBS) -lpthread
	@echo "built: $(BIN) (debug — all log levels available)"

# ASan cannot be combined with -static, so this target stays dynamic.
sanitize:
	$(CC) $(STD) $(WARN) $(STRICT) -O1 -g3 -DEMRAMFS_DEBUG_BUILD \
	    -fsanitize=address,undefined -fno-omit-frame-pointer \
	    -fno-sanitize-recover=all $(DEP_CFLAGS) \
	    -o $(BIN) $(SRC) $(DEP_LIBS) -lpthread \
	    -fsanitize=address,undefined
	@echo "built: $(BIN) (ASan + UBSan). Run with:"
	@echo "  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./$(BIN) -f /mnt/secure"

native:
	$(CC) $(STD) $(WARN) $(STRICT) $(DYN_CFLAGS) -O3 -march=native -mtune=native \
	    -DNDEBUG $(DEP_CFLAGS) -o $(BIN) $(SRC) $(DYN_LDFLAGS) $(DEP_LIBS) -lpthread
	@echo "built: $(BIN) (native — NOT portable to another CPU)"

static:
	$(CC) $(STD) $(WARN) $(STRICT) $(STAT_CFLAGS) -O2 -g -DNDEBUG $(DEP_CFLAGS) \
	    -o $(BIN) $(SRC) $(STAT_LDFLAGS) $(DEP_LIBS_STATIC) -lpthread
	@echo "built: $(BIN) (static). Verify with: ldd ./$(BIN)"

musl:
	$(MAKE) static CC=musl-gcc

test:
	@./unit_test.sh

install: release
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)
	install -d $(DESTDIR)$(UNITDIR)
	install -m 0644 emramfs.service $(DESTDIR)$(UNITDIR)/emramfs.service
	@echo "Now run: systemctl daemon-reload && systemctl enable --now emramfs"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)
	rm -f $(DESTDIR)$(UNITDIR)/emramfs.service

clean:
	rm -f $(BIN) $(BIN).san $(BIN).rel $(BIN).dbg
	rm -rf emramfs-test-* dist
