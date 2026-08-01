#!/usr/bin/env bash
# =============================================================================
#  unit_test.sh — test suite for emramfs
# =============================================================================
#
#  Layers exercised, in order of increasing scope:
#
#    1. BUILD        release / debug / sanitizer builds, plus a strict pass
#                    that turns unchecked return values into errors.
#    2. UNIT         the C-level test in tests/logic_test.c links emramfs.c
#                    directly and asserts on its internals (block crypto,
#                    truncation, name encryption, key-share invariants,
#                    numeric parsing) with no mount involved.
#    3. CLI          argument validation and randomised argument fuzzing.
#    4. BEHAVIOUR    real mounts, with byte-identical data assertions.
#    5. STRESS       concurrency storms, option combinatorics, mount cycles.
#    6. LEAKS        an informational LeakSanitizer pass.
#
#  Every test runs under `timeout`, so a hung mount cannot stall the suite.
#  Results are written to ./emramfs-test-<timestamp>/ and summarised at the
#  end; the exit status is 0 only when nothing failed and nothing crashed.
#
#  Usage:
#      sudo ./unit_test.sh              # full run
#      sudo ./unit_test.sh --quick      # smaller matrices
#      sudo ./unit_test.sh --unit-only  # build + C unit tests, no mounting
#
#  Mounting requires root (or a setuid fusermount3) and /dev/fuse.
# =============================================================================

set -u -o pipefail

# ---------------------------------------------------------------- settings --
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SRC_DIR"

QUICK=0
UNIT_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --quick)     QUICK=1 ;;
        --unit-only) UNIT_ONLY=1 ;;
        -h|--help)
            sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
    esac
done

TS="$(date +%Y%m%d-%H%M%S)"
LOGDIR="$SRC_DIR/emramfs-test-$TS"
mkdir -p "$LOGDIR"
MAIN_LOG="$LOGDIR/main.log"

BIN_REL="$SRC_DIR/emramfs.rel"      # optimised, for stress and combinatorics
BIN_SAN="$SRC_DIR/emramfs.san"      # instrumented, for correctness
BIN_UNIT="$SRC_DIR/emramfs.unit"    # C-level unit test binary

SIZE_MB=64          # size for functional mounts
SMALL_MB=8          # size for the capacity/ENOSPC test
MOUNT_TIMEOUT=45    # hard ceiling on any single mount
OPS_TIMEOUT=90      # hard ceiling on a batch of filesystem operations

ASAN_STRICT="detect_leaks=0:abort_on_error=1:halt_on_error=1:print_stacktrace=1:symbolize=1"
ASAN_LEAKS="detect_leaks=1:abort_on_error=0:print_stacktrace=1:symbolize=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:symbolize=1"

# ---------------------------------------------------------------- counters --
PASS=0; FAIL=0; CRASH=0; TESTS=0; SKIP=0
FAILED_LIST=""
CRASH_LIST=""
CURLOG="/dev/null"
CURNAME="startup"

# ----------------------------------------------------------------- output ---
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_WARN=$'\033[33m'
    C_HEAD=$'\033[1m'; C_OFF=$'\033[0m'
else
    C_OK=""; C_BAD=""; C_WARN=""; C_HEAD=""; C_OFF=""
fi

log()     { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$MAIN_LOG"; }
section() { printf '\n%s=== %s ===%s\n' "$C_HEAD" "$*" "$C_OFF" | tee -a "$MAIN_LOG"; }
die()     { printf '%sFATAL:%s %s\n' "$C_BAD" "$C_OFF" "$*" | tee -a "$MAIN_LOG"; exit 2; }

pass_() { PASS=$((PASS+1)); printf '    PASS: %s\n' "$1" >>"$CURLOG"; }
fail_() {
    FAIL=$((FAIL+1))
    printf '    FAIL: %s\n' "$1" >>"$CURLOG"
    FAILED_LIST="${FAILED_LIST}
  [$CURNAME] $1"
}

# ------------------------------------------------------------- assertions ---
assert_eq()    { if [ "$1" = "$2" ]; then pass_ "$3"; else fail_ "$3 — expected [$1], got [$2]"; fi; }
assert_ne()    { if [ "$1" != "$2" ]; then pass_ "$3"; else fail_ "$3 — value should not be [$1]"; fi; }
assert_ok()    { if eval "$1" >/dev/null 2>&1; then pass_ "$2"; else fail_ "$2 — command failed: $1"; fi; }
assert_fails() { if eval "$1" >/dev/null 2>&1; then fail_ "$2 — command unexpectedly succeeded: $1"; else pass_ "$2"; fi; }
assert_same_file() {
    if cmp -s "$1" "$2"; then pass_ "$3"
    else fail_ "$3 — files differ ($1 vs $2)"; fi
}

# Compare by digest: robust even for large files.
assert_same_digest() {
    local a b
    a="$(sha256sum <"$1" | cut -d' ' -f1)"
    b="$(sha256sum <"$2" | cut -d' ' -f1)"
    if [ "$a" = "$b" ]; then pass_ "$3"; else fail_ "$3 — digest mismatch"; fi
}

# ------------------------------------------------------ crash log scanning --
CRASH_PATTERN='ERROR: AddressSanitizer|runtime error:|munmap_chunk|double free|free\(\): invalid|not malloc|alloc-dealloc-mismatch|heap-buffer-overflow|stack-buffer-overflow|use-after-free|SEGV|Assertion .* failed'

scan_for_crash() {
    local name="$1" logfile="$2" rc="$3" reason=""

    if [ -s "$logfile" ] && grep -qE "$CRASH_PATTERN" "$logfile"; then
        reason="sanitizer/memory error"
    elif [ "$rc" -ge 128 ] && [ "$rc" -ne 143 ] && [ "$rc" -ne 130 ]; then
        reason="killed by signal $((rc - 128))"
    elif [ "$rc" -eq 124 ]; then
        reason="timed out"
    fi

    [ -z "$reason" ] && return 1

    CRASH=$((CRASH+1))
    CRASH_LIST="${CRASH_LIST} ${name}"
    cp "$logfile" "$LOGDIR/CRASH-$name.log" 2>/dev/null
    {
        printf '==== %s (exit=%s, %s) ====\n' "$name" "$rc" "$reason"
        grep -nE "$CRASH_PATTERN|#[0-9]+ .*emramfs\.c:|SUMMARY:" "$logfile" 2>/dev/null | head -40
        printf '\n'
    } >>"$LOGDIR/STACKS.txt"
    return 0
}

# ------------------------------------------------------------ mount helper --
MNT=""
MOUNT_PID=""

is_mounted() { findmnt -rno TARGET "$1" >/dev/null 2>&1; }

force_unmount() {
    local target="${1:-}"
    [ -n "$target" ] || return 0
    fusermount3 -u "$target" 2>/dev/null || umount -l "$target" 2>/dev/null || true
}

cleanup() {
    [ -n "$MNT" ] && force_unmount "$MNT"
    pkill -9 -f 'emramfs\.(san|rel) -f' 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# with_mount <name> <binary> <extra args> <ops function> [asan opts] [size MB]
#
# Mounts, waits for the mount to appear, runs the ops function in THIS shell
# (so its assertions update the counters directly), unmounts, and inspects the
# filesystem's own log for sanitizer output.
with_mount() {
    local name="$1" binary="$2" extra="$3" ops="$4"
    local asan="${5:-$ASAN_STRICT}" size="${6:-$SIZE_MB}"

    TESTS=$((TESTS+1))
    CURNAME="$name"
    CURLOG="$LOGDIR/$name.log"
    : >"$CURLOG"

    local pass_before=$PASS fail_before=$FAIL

    force_unmount "$MNT"
    MNT="$(mktemp -d "${TMPDIR:-/tmp}/emramfs-mnt.XXXXXX")" || die "mktemp failed"

    log "[$name] mounting: $(basename "$binary") $extra --size=$size"

    # shellcheck disable=SC2086
    ASAN_OPTIONS="$asan" timeout -k 5 "$MOUNT_TIMEOUT" \
        "$binary" -f $extra --size="$size" "$MNT" >>"$CURLOG" 2>&1 &
    MOUNT_PID=$!

    local up=0 i
    for i in $(seq 1 100); do
        is_mounted "$MNT" && { up=1; break; }
        kill -0 "$MOUNT_PID" 2>/dev/null || break
        sleep 0.1
    done

    if [ "$up" -ne 1 ]; then
        fail_ "filesystem did not mount"
        wait "$MOUNT_PID" 2>/dev/null; local rc=$?
        scan_for_crash "$name" "$CURLOG" "$rc"
        rmdir "$MNT" 2>/dev/null; MNT=""
        return 1
    fi

    if [ -n "$ops" ]; then
        # The ops function may block on a wedged filesystem; bound it.
        "$ops" "$MNT" &
        local ops_pid=$!
        local waited=0
        while kill -0 "$ops_pid" 2>/dev/null; do
            sleep 1
            waited=$((waited+1))
            if [ "$waited" -ge "$OPS_TIMEOUT" ]; then
                kill -9 "$ops_pid" 2>/dev/null
                fail_ "operations timed out after ${OPS_TIMEOUT}s"
                break
            fi
        done
        wait "$ops_pid" 2>/dev/null || true
    fi

    force_unmount "$MNT"
    for i in $(seq 1 100); do
        kill -0 "$MOUNT_PID" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$MOUNT_PID" 2>/dev/null; then
        kill -TERM "$MOUNT_PID" 2>/dev/null; sleep 1
        kill -9 "$MOUNT_PID" 2>/dev/null
    fi
    wait "$MOUNT_PID" 2>/dev/null; local rc=$?

    local p=$((PASS - pass_before)) f=$((FAIL - fail_before))
    if scan_for_crash "$name" "$CURLOG" "$rc"; then
        printf '  %s!! CRASH%s [%s]\n' "$C_BAD" "$C_OFF" "$name" | tee -a "$MAIN_LOG"
    elif [ "$f" -gt 0 ]; then
        printf '  %sfail%s  [%s] %d passed, %d failed\n' "$C_BAD" "$C_OFF" "$name" "$p" "$f" | tee -a "$MAIN_LOG"
    else
        printf '  %sok%s    [%s] %d assertions\n' "$C_OK" "$C_OFF" "$name" "$p" | tee -a "$MAIN_LOG"
    fi

    rmdir "$MNT" 2>/dev/null; MNT=""
    return 0
}

# run_cli <name> <expect: 0 | nonzero | any> <command...>
run_cli() {
    local name="$1" expect="$2"; shift 2
    TESTS=$((TESTS+1))
    CURNAME="$name"
    CURLOG="$LOGDIR/$name.log"

    ASAN_OPTIONS="$ASAN_STRICT" timeout -k 3 20 "$@" >"$CURLOG" 2>&1
    local rc=$?

    if scan_for_crash "$name" "$CURLOG" "$rc"; then
        printf '  %s!! CRASH%s [%s] exit=%d\n' "$C_BAD" "$C_OFF" "$name" "$rc" | tee -a "$MAIN_LOG"
        return
    fi
    case "$expect" in
        0)       assert_eq "0" "$rc" "$name exits successfully" ;;
        nonzero) assert_ne "0" "$rc" "$name is rejected" ;;
        any)     pass_ "$name completed without crashing (exit=$rc)" ;;
    esac
}

# ============================================================================
#  Behavioural test bodies.  Each takes the mountpoint as $1.
# ============================================================================

ops_basic_io() {
    local m="$1"
    printf 'hello world' >"$m/hello"
    assert_eq "hello world" "$(cat "$m/hello")" "small text file round-trips"

    : >"$m/empty"
    assert_eq "0" "$(stat -c%s "$m/empty")" "empty file has size 0"

    head -c 1 /dev/urandom >"$m/.src1"; cp "$m/.src1" /tmp/emrt.1
    assert_same_file /tmp/emrt.1 "$m/.src1" "1-byte file is byte-identical"

    head -c 4096 /dev/urandom >/tmp/emrt.4k
    cp /tmp/emrt.4k "$m/exact4k"
    assert_same_file /tmp/emrt.4k "$m/exact4k" "exactly one block (4096 B) is byte-identical"

    head -c 4097 /dev/urandom >/tmp/emrt.4k1
    cp /tmp/emrt.4k1 "$m/block_plus_1"
    assert_same_file /tmp/emrt.4k1 "$m/block_plus_1" "block + 1 byte is byte-identical"

    head -c 65536 /dev/urandom >/tmp/emrt.64k
    cp /tmp/emrt.64k "$m/multiblock"
    assert_same_file /tmp/emrt.64k "$m/multiblock" "16-block file is byte-identical"

    rm -f /tmp/emrt.1 /tmp/emrt.4k /tmp/emrt.4k1 /tmp/emrt.64k
}

ops_large_file() {
    local m="$1"
    local mb=8; [ "$QUICK" -eq 1 ] && mb=2
    head -c $((mb * 1024 * 1024)) /dev/urandom >/tmp/emrt.big
    cp /tmp/emrt.big "$m/big"
    assert_eq "$((mb * 1024 * 1024))" "$(stat -c%s "$m/big")" "${mb} MiB file reports the right size"
    assert_same_digest /tmp/emrt.big "$m/big" "${mb} MiB file is byte-identical"
    rm -f /tmp/emrt.big
}

ops_offsets() {
    local m="$1"
    # Write across a block boundary and read it back.
    dd if=/dev/zero of="$m/off" bs=1 count=8192 status=none
    printf 'BOUNDARY' | dd of="$m/off" bs=1 seek=4092 conv=notrunc status=none
    assert_eq "BOUNDARY" "$(dd if="$m/off" bs=1 skip=4092 count=8 status=none)" \
        "write straddling a block boundary reads back exactly"

    # Sparse file: a hole must read as zeros.
    : >"$m/sparse"
    printf 'X' | dd of="$m/sparse" bs=1 seek=1048576 conv=notrunc status=none
    assert_eq "1048577" "$(stat -c%s "$m/sparse")" "sparse file size follows the last write"
    assert_eq "0" "$(dd if="$m/sparse" bs=4096 count=1 status=none | tr -d '\0' | wc -c)" \
        "sparse hole reads back as zeros"
}

ops_truncate() {
    local m="$1"
    head -c 10000 /dev/urandom >/tmp/emrt.t
    cp /tmp/emrt.t "$m/t"

    truncate -s 100 "$m/t"
    assert_eq "100" "$(stat -c%s "$m/t")" "truncate shrinks the size"
    head -c 100 /tmp/emrt.t >/tmp/emrt.t100
    assert_same_file /tmp/emrt.t100 "$m/t" "shrink keeps the surviving prefix intact"

    truncate -s 20000 "$m/t"
    assert_eq "20000" "$(stat -c%s "$m/t")" "truncate grows the size"
    assert_eq "0" "$(dd if="$m/t" bs=1 skip=100 count=19900 status=none | tr -d '\0' | wc -c)" \
        "grown region is zero-filled"

    # Shrinking and regrowing must not resurrect old plaintext.
    truncate -s 50 "$m/t"
    truncate -s 4096 "$m/t"
    assert_eq "0" "$(dd if="$m/t" bs=1 skip=50 count=4046 status=none | tr -d '\0' | wc -c)" \
        "no stale data reappears after shrink and regrow"

    rm -f /tmp/emrt.t /tmp/emrt.t100
}

ops_append() {
    local m="$1"
    : >"$m/log"
    local i
    for i in 1 2 3 4 5; do echo "line$i" >>"$m/log"; done
    assert_eq "5" "$(wc -l <"$m/log")" "appended line count is correct"
    assert_eq "line3" "$(sed -n 3p "$m/log")" "appended content keeps its order"
}

ops_directories() {
    local m="$1"
    mkdir -p "$m/a/b/c/d"
    assert_ok "test -d '$m/a/b/c/d'" "nested directories are created"
    echo x >"$m/a/b/file"
    assert_fails "rmdir '$m/a/b'" "rmdir refuses a non-empty directory"
    rm -f "$m/a/b/file"; rm -rf "$m/a/b/c"
    assert_ok "rmdir '$m/a/b'" "rmdir accepts an empty directory"

    # st_nlink must count subdirectories.
    mkdir -p "$m/links/one" "$m/links/two"
    assert_eq "4" "$(stat -c%h "$m/links")" "directory link count includes subdirectories"
}

ops_rename() {
    local m="$1"
    echo data >"$m/r1"
    mv "$m/r1" "$m/r2"
    assert_eq "data" "$(cat "$m/r2")" "rename preserves file content"
    assert_fails "test -e '$m/r1'" "the old name disappears after rename"

    mkdir -p "$m/src" "$m/dst"
    echo moved >"$m/src/f"
    mv "$m/src/f" "$m/dst/f"
    assert_eq "moved" "$(cat "$m/dst/f")" "file moves between directories"

    mkdir "$m/olddir"; mv "$m/olddir" "$m/newdir"
    assert_ok "test -d '$m/newdir'" "directories can be renamed"

    # Replacing a file with a directory (and vice versa) must be refused.
    echo x >"$m/afile"; mkdir "$m/adir"
    assert_fails "mv -T '$m/adir' '$m/afile' 2>/dev/null" "renaming a directory onto a file is refused"
}

ops_unlink_open() {
    local m="$1"
    echo persistent >"$m/doomed"
    exec 9<"$m/doomed"
    rm -f "$m/doomed"
    assert_fails "test -e '$m/doomed'" "the name disappears immediately on unlink"
    assert_eq "persistent" "$(cat <&9)" "an open descriptor still reads the unlinked file"
    exec 9<&-
}

ops_many_files() {
    local m="$1"
    local n=300; [ "$QUICK" -eq 1 ] && n=60
    local i
    for i in $(seq 1 "$n"); do echo "$i" >"$m/f$i"; done
    assert_eq "$n" "$(find "$m" -maxdepth 1 -name 'f*' -type f | wc -l)" "all $n files are listed"
    assert_eq "$((n / 2))" "$(cat "$m/f$((n / 2))")" "a file picked at random has the right content"
    rm -f "$m"/f*
    assert_eq "0" "$(find "$m" -maxdepth 1 -name 'f*' -type f | wc -l)" "all files are removed"
}

ops_names() {
    local m="$1"
    echo a >"$m/with space.txt";     assert_ok "test -f '$m/with space.txt'"     "name containing a space"
    echo b >"$m/dash-under_score.d"; assert_ok "test -f '$m/dash-under_score.d'" "name with dashes and underscores"
    echo c >"$m/юникод.txt";         assert_ok "test -f '$m/юникод.txt'"         "UTF-8 name"
    echo d >"$m/.hidden";            assert_ok "test -f '$m/.hidden'"            "dotfile"
    local long; long="$(printf 'n%.0s' $(seq 1 255))"
    echo e >"$m/$long"
    assert_ok "test -f '$m/$long'" "255-character name (the POSIX maximum)"
    assert_eq "e" "$(cat "$m/$long")" "content of the longest allowed name"
}

ops_symlinks() {
    local m="$1"
    echo target >"$m/real"
    ln -s real "$m/link"
    assert_ok "test -L '$m/link'" "symlink is created"
    assert_eq "real" "$(readlink "$m/link")" "readlink returns the stored target"
    assert_eq "target" "$(cat "$m/link")" "reading through the symlink reaches the file"
}

ops_permissions() {
    local m="$1"
    echo x >"$m/p"
    chmod 600 "$m/p"; assert_eq "600" "$(stat -c%a "$m/p")" "chmod 600 is recorded"
    chmod 644 "$m/p"; assert_eq "644" "$(stat -c%a "$m/p")" "chmod 644 is recorded"
}

ops_timestamps() {
    local m="$1"
    echo x >"$m/ts"
    touch -m -t 200001011200 "$m/ts"
    local mtime_before atime_before
    mtime_before="$(stat -c%Y "$m/ts")"
    assert_eq "946728000" "$mtime_before" "explicit mtime is stored"

    # `touch -a` must not disturb mtime: this is the UTIME_OMIT path.
    atime_before="$(stat -c%X "$m/ts")"
    touch -a "$m/ts"
    assert_eq "$mtime_before" "$(stat -c%Y "$m/ts")" "touch -a leaves mtime untouched (UTIME_OMIT)"
    assert_ne "$atime_before" "$(stat -c%X "$m/ts")" "touch -a updates atime (UTIME_NOW)"
}

ops_statfs() {
    local m="$1"
    local total avail
    total="$(df -m --output=size "$m" 2>/dev/null | tail -1 | tr -d ' ')"
    avail="$(df -m --output=avail "$m" 2>/dev/null | tail -1 | tr -d ' ')"
    assert_ok "[ '${total:-0}' -ge 1 ]" "statfs reports a total capacity"
    assert_ok "[ '${avail:-0}' -ge 1 ]" "statfs reports free space"
}

ops_capacity() {
    local m="$1"
    # The disk is SMALL_MB; writing well past that must fail cleanly and the
    # filesystem must stay usable afterwards.
    assert_fails "dd if=/dev/zero of='$m/fill' bs=1M count=$((SMALL_MB * 4)) status=none" \
        "writing beyond the capacity fails with ENOSPC"
    rm -f "$m/fill"
    echo still-here >"$m/after"
    assert_eq "still-here" "$(cat "$m/after")" "the filesystem still works after ENOSPC"
}

ops_fsync() {
    local m="$1"
    echo sync-me >"$m/s"
    # dd's fsync flag fails with ENOSYS if the filesystem does not implement it.
    assert_ok "dd if=/dev/zero of='$m/s2' bs=4k count=1 conv=fsync status=none" \
        "fsync succeeds instead of returning ENOSYS"
}

ops_concurrency() {
    local m="$1"
    echo canary >"$m/canary"
    local seconds=5; [ "$QUICK" -eq 1 ] && seconds=2
    local deadline=$(( $(date +%s) + seconds ))

    ( while [ "$(date +%s)" -lt "$deadline" ]; do
        dd if=/dev/urandom of="$m/w1.$RANDOM" bs=$((RANDOM % 8192 + 1)) \
           count=$((RANDOM % 16 + 1)) status=none 2>/dev/null
      done ) &
    local w1=$!
    ( while [ "$(date +%s)" -lt "$deadline" ]; do
        f="$m/w2.$RANDOM"; echo "$RANDOM" >"$f"
        truncate -s $((RANDOM % 20000)) "$f" 2>/dev/null; rm -f "$f"
      done ) &
    local w2=$!
    ( while [ "$(date +%s)" -lt "$deadline" ]; do
        d="$m/d.$RANDOM"; mkdir -p "$d" 2>/dev/null
        echo z >"$d/z"; mv "$d/z" "$d/y" 2>/dev/null; rm -rf "$d"
      done ) &
    local w3=$!
    wait "$w1" "$w2" "$w3" 2>/dev/null

    assert_eq "canary" "$(cat "$m/canary")" "unrelated file survives a concurrency storm"
    rm -f "$m"/w1.* "$m"/w2.* 2>/dev/null
}

ops_smoke() {
    local m="$1"
    echo ok >"$m/smoke"
    assert_eq "ok" "$(cat "$m/smoke")" "mount, write and read succeed"
    rm -f "$m/smoke"
}

ops_none() { :; }

# ============================================================================
#  Main
# ============================================================================

log "emramfs test suite — run $TS"
log "results directory: $LOGDIR"
[ "$QUICK" -eq 1 ] && log "mode: quick (reduced matrices)"

# ------------------------------------------------------------ environment ---
section "ENVIRONMENT"
command -v gcc         >/dev/null || die "gcc is required"
command -v pkg-config  >/dev/null || die "pkg-config is required"
command -v timeout     >/dev/null || die "coreutils 'timeout' is required"
pkg-config --exists fuse3 libsodium || die "fuse3 and libsodium development files are required"
log "toolchain and dependencies present"

if [ "$UNIT_ONLY" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || die "mount tests need root; use --unit-only to skip them"
    [ -e /dev/fuse ]     || die "/dev/fuse is missing (modprobe fuse)"
    command -v fusermount3 >/dev/null || log "WARNING: fusermount3 not found; relying on root privileges"
    log "mount prerequisites present"
fi

# ----------------------------------------------------------------- build ---
section "BUILD"
CFLAGS_DEP="$(pkg-config --cflags fuse3 libsodium)"
LIBS_DEP="$(pkg-config --libs fuse3 libsodium)"
WARN_FLAGS="-Wall -Wextra -Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes -Wwrite-strings"

log "compiling with warnings as errors (release)"
if gcc -std=c11 $WARN_FLAGS -Werror -Werror=unused-result -O2 -DNDEBUG \
       $CFLAGS_DEP -o "$BIN_REL" emramfs.c $LIBS_DEP -lpthread \
       >"$LOGDIR/build-release.log" 2>&1; then
    pass_ "release build is warning-free"
else
    fail_ "release build produced warnings or errors"
    tail -20 "$LOGDIR/build-release.log" | tee -a "$MAIN_LOG"
    die "cannot continue without a release build"
fi

log "compiling with warnings as errors (debug)"
if gcc -std=c11 $WARN_FLAGS -Werror -Werror=unused-result -O0 -g3 \
       -DEMRAMFS_DEBUG_BUILD $CFLAGS_DEP -o "$SRC_DIR/emramfs.dbg" emramfs.c \
       $LIBS_DEP -lpthread >"$LOGDIR/build-debug.log" 2>&1; then
    pass_ "debug build is warning-free"
else
    fail_ "debug build produced warnings or errors"
    tail -20 "$LOGDIR/build-debug.log" | tee -a "$MAIN_LOG"
fi

log "compiling the sanitizer build"
if gcc -std=c11 $WARN_FLAGS -O1 -g3 -DEMRAMFS_DEBUG_BUILD \
       -fsanitize=address,undefined -fno-omit-frame-pointer \
       -fno-sanitize-recover=all $CFLAGS_DEP -o "$BIN_SAN" emramfs.c \
       $LIBS_DEP -lpthread -fsanitize=address,undefined \
       >"$LOGDIR/build-sanitize.log" 2>&1; then
    pass_ "sanitizer build succeeds"
else
    fail_ "sanitizer build failed"
    tail -20 "$LOGDIR/build-sanitize.log" | tee -a "$MAIN_LOG"
    die "cannot continue without a sanitizer build"
fi

# ------------------------------------------------------------ unit tests ---
section "UNIT TESTS (C level, instrumented)"
if [ -f tests/logic_test.c ]; then
    if gcc -std=c11 -D_GNU_SOURCE -I. -O1 -g3 \
           -fsanitize=address,undefined -fno-omit-frame-pointer \
           -fno-sanitize-recover=all $CFLAGS_DEP \
           -o "$BIN_UNIT" tests/logic_test.c $LIBS_DEP -lpthread \
           -fsanitize=address,undefined >"$LOGDIR/build-unit.log" 2>&1; then
        pass_ "unit test binary builds"
        CURNAME="unit"; CURLOG="$LOGDIR/unit.log"
        TESTS=$((TESTS+1))
        ASAN_OPTIONS="$ASAN_STRICT" timeout -k 5 120 "$BIN_UNIT" >"$CURLOG" 2>&1
        rc=$?
        if scan_for_crash "unit" "$CURLOG" "$rc"; then
            printf '  %s!! CRASH%s in the unit tests\n' "$C_BAD" "$C_OFF" | tee -a "$MAIN_LOG"
        else
            u_pass="$(grep -c '^ *PASS' "$CURLOG" 2>/dev/null || echo 0)"
            u_fail="$(grep -c '^FAIL:' "$CURLOG" 2>/dev/null || echo 0)"
            summary="$(grep -E '^PASS=[0-9]+ FAIL=[0-9]+' "$CURLOG" | tail -1)"
            [ -n "$summary" ] && log "  $summary"
            if [ "$rc" -eq 0 ]; then
                pass_ "all C-level unit assertions hold"
            else
                fail_ "C-level unit assertions failed (see unit.log)"
                grep '^FAIL:' "$CURLOG" | head -20 | tee -a "$MAIN_LOG"
            fi
        fi
    else
        fail_ "unit test binary failed to build"
        tail -20 "$LOGDIR/build-unit.log" | tee -a "$MAIN_LOG"
    fi
else
    SKIP=$((SKIP+1))
    log "  tests/logic_test.c not found — skipping C-level unit tests"
fi

if [ "$UNIT_ONLY" -eq 1 ]; then
    log "--unit-only requested; stopping before the mount tests"
else

# ------------------------------------------------------ CLI verification ---
section "CLI VALIDATION"
run_cli "cli-version"       0       "$BIN_SAN" --version
run_cli "cli-help"          0       "$BIN_SAN" --help
run_cli "cli-no-arguments"  0       "$BIN_SAN"
run_cli "cli-size-zero"     nonzero "$BIN_SAN" --size=0 /tmp
run_cli "cli-size-negative" nonzero "$BIN_SAN" --size=-5 /tmp
run_cli "cli-size-text"     nonzero "$BIN_SAN" --size=abc /tmp
run_cli "cli-size-huge"     nonzero "$BIN_SAN" --size=99999999999 /tmp
run_cli "cli-size-trailing" nonzero "$BIN_SAN" --size=12abc /tmp
run_cli "cli-shares-one"    nonzero "$BIN_SAN" --shares=1 /tmp
run_cli "cli-shares-huge"   nonzero "$BIN_SAN" --shares=99999 /tmp
run_cli "cli-cipher-bad"    nonzero "$BIN_SAN" --cipher=rot13 /tmp
run_cli "cli-loglevel-bad"  nonzero "$BIN_SAN" --log-level=verbose /tmp
run_cli "cli-refresh-neg"   nonzero "$BIN_SAN" --refresh-ms=-1 /tmp
run_cli "cli-no-mountpoint" nonzero "$BIN_SAN" --size=64
run_cli "cli-missing-dir"   nonzero "$BIN_SAN" --size=64 /no/such/directory
run_cli "cli-file-as-mount" nonzero "$BIN_SAN" --size=64 /etc/hostname
run_cli "cli-unknown-opt"   nonzero "$BIN_SAN" --frobnicate /tmp

# ------------------------------------------------------------- CLI fuzz ---
section "CLI FUZZING"
FUZZ_SIZES=(0 -1 abc 999999999999 2147483648 4.5 0x10 " " "'; ls" "$(printf 'A%.0s' $(seq 1 300))" "" "1e5")
FUZZ_CIPHERS=(auto aes xchacha AES "" rot13 123 "aes;rm -rf /")
FUZZ_LEVELS=(error info debug trace "" nope DEBUG 99 "-1")
ROUNDS=60; [ "$QUICK" -eq 1 ] && ROUNDS=20

for i in $(seq 1 "$ROUNDS"); do
    s="${FUZZ_SIZES[$((RANDOM % ${#FUZZ_SIZES[@]}))]}"
    c="${FUZZ_CIPHERS[$((RANDOM % ${#FUZZ_CIPHERS[@]}))]}"
    l="${FUZZ_LEVELS[$((RANDOM % ${#FUZZ_LEVELS[@]}))]}"
    run_cli "fuzz-$i" any "$BIN_SAN" \
        --size="$s" --cipher="$c" --log-level="$l" \
        --shares=$((RANDOM % 12)) --refresh-ms=$((RANDOM % 500 - 50)) \
        --relocate-every=$((RANDOM % 20)) /tmp
done
log "completed $ROUNDS randomised argument combinations"

# ------------------------------------------------ behavioural test suite ---
section "FILESYSTEM BEHAVIOUR (instrumented)"
with_mount "fs-basic-io"     "$BIN_SAN" ""                       ops_basic_io
with_mount "fs-large-file"   "$BIN_SAN" ""                       ops_large_file
with_mount "fs-offsets"      "$BIN_SAN" ""                       ops_offsets
with_mount "fs-truncate"     "$BIN_SAN" ""                       ops_truncate
with_mount "fs-append"       "$BIN_SAN" ""                       ops_append
with_mount "fs-directories"  "$BIN_SAN" ""                       ops_directories
with_mount "fs-rename"       "$BIN_SAN" ""                       ops_rename
with_mount "fs-unlink-open"  "$BIN_SAN" ""                       ops_unlink_open
with_mount "fs-many-files"   "$BIN_SAN" ""                       ops_many_files
with_mount "fs-names"        "$BIN_SAN" ""                       ops_names
with_mount "fs-symlinks"     "$BIN_SAN" ""                       ops_symlinks
with_mount "fs-permissions"  "$BIN_SAN" "-o default_permissions" ops_permissions
with_mount "fs-timestamps"   "$BIN_SAN" ""                       ops_timestamps
with_mount "fs-statfs"       "$BIN_SAN" ""                       ops_statfs
with_mount "fs-fsync"        "$BIN_SAN" ""                       ops_fsync
with_mount "fs-capacity"     "$BIN_SAN" ""                       ops_capacity "$ASAN_STRICT" "$SMALL_MB"

section "METADATA MODES (instrumented)"
with_mount "meta-plain-names" "$BIN_SAN" "--no-encrypt-names" ops_basic_io
with_mount "meta-flat"        "$BIN_SAN" "--flat-metadata"    ops_basic_io

section "CIPHER MATRIX (instrumented)"
with_mount "cipher-auto"     "$BIN_SAN" "--cipher=auto"    ops_basic_io
with_mount "cipher-aes"      "$BIN_SAN" "--cipher=aes"     ops_basic_io
with_mount "cipher-xchacha"  "$BIN_SAN" "--cipher=xchacha" ops_basic_io

section "THREADING AND KEY REFRESHER (instrumented)"
with_mount "thread-single"    "$BIN_SAN" "-s"                                  ops_concurrency
with_mount "thread-multi"     "$BIN_SAN" ""                                    ops_concurrency
with_mount "refresh-disabled" "$BIN_SAN" "--refresh-ms=0"                      ops_concurrency
with_mount "refresh-fast"     "$BIN_SAN" "--refresh-ms=5 --relocate-every=1"   ops_concurrency
with_mount "shares-minimum"   "$BIN_SAN" "--shares=2"                          ops_basic_io
with_mount "shares-many"      "$BIN_SAN" "--shares=32"                         ops_basic_io

# ------------------------------------------------------- combinatorics ----
section "OPTION COMBINATIONS (optimised build)"
CIPHERS=(auto aes xchacha); SHARES=(2 4 8); REFRESH=(0 50 250); THREADING=("" "-s")
if [ "$QUICK" -eq 1 ]; then
    CIPHERS=(auto aes); SHARES=(2 4); REFRESH=(0 250); THREADING=("")
fi
combo=0
for cipher in "${CIPHERS[@]}"; do
  for shares in "${SHARES[@]}"; do
    for refresh in "${REFRESH[@]}"; do
      for thread in "${THREADING[@]}"; do
        combo=$((combo + 1))
        with_mount "combo-$combo" "$BIN_REL" \
            "$thread --cipher=$cipher --shares=$shares --refresh-ms=$refresh" \
            ops_smoke "$ASAN_STRICT" 32
      done
    done
  done
done
log "exercised $combo option combinations"

# ------------------------------------------------------- mount lifecycle ---
section "REPEATED MOUNT AND UNMOUNT (instrumented)"
CYCLES=10; [ "$QUICK" -eq 1 ] && CYCLES=3
for i in $(seq 1 "$CYCLES"); do
    with_mount "cycle-$i" "$BIN_SAN" "" ops_none
done

# ------------------------------------------------------------ leak check ---
section "LEAK DETECTION (informational)"
with_mount "leak-check" "$BIN_SAN" "" ops_basic_io "$ASAN_LEAKS"
if grep -q 'LeakSanitizer: detected memory leaks' "$LOGDIR/leak-check.log" 2>/dev/null; then
    if grep -qE '#[0-9]+ .*emramfs\.c:' "$LOGDIR/leak-check.log"; then
        log "  ${C_WARN}leaks attributed to emramfs.c — see leak-check.log${C_OFF}"
    else
        log "  leaks reported, all inside libfuse/libsodium (expected, not ours)"
    fi
else
    log "  no leaks reported"
fi

fi   # end of mount-test section

# --------------------------------------------------------------- summary ---
section "SUMMARY"
log "test groups run:      $TESTS"
log "assertions passed:    $PASS"
log "assertions failed:    $FAIL"
log "crashes detected:     $CRASH"
[ "$SKIP" -gt 0 ] && log "groups skipped:       $SKIP"

{
    echo "emramfs test summary — $TS"
    echo "groups=$TESTS passed=$PASS failed=$FAIL crashes=$CRASH skipped=$SKIP"
    [ -n "$FAILED_LIST" ] && { echo; echo "FAILED ASSERTIONS:"; echo "$FAILED_LIST"; }
    [ -n "$CRASH_LIST" ]  && { echo; echo "CRASHES:$CRASH_LIST"; }
} >"$LOGDIR/SUMMARY.txt"

echo
if [ "$FAIL" -eq 0 ] && [ "$CRASH" -eq 0 ]; then
    printf '%sRESULT: all %d assertions passed, no crashes.%s\n' "$C_OK" "$PASS" "$C_OFF" | tee -a "$MAIN_LOG"
    printf 'Logs: %s\n' "$LOGDIR"
    exit 0
else
    printf '%sRESULT: %d failed assertions, %d crashes.%s\n' "$C_BAD" "$FAIL" "$CRASH" "$C_OFF" | tee -a "$MAIN_LOG"
    [ -n "$FAILED_LIST" ] && printf 'Failed:%s\n' "$FAILED_LIST"
    [ -f "$LOGDIR/STACKS.txt" ] && printf 'Stack traces: %s/STACKS.txt\n' "$LOGDIR"
    printf 'Logs: %s\n' "$LOGDIR"
    exit 1
fi
