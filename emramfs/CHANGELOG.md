# Changelog

All notable changes to emramfs are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and the
project uses [Semantic Versioning](https://semver.org/).

## [1.2.0] — 2026-07-30

Hardening and correctness release. Every item below was verified by the unit
and fuzz suite (`./unit_test.sh`) under AddressSanitizer and UBSan.

### Security

- **Encrypted file names.** Component names are stored as fixed-size AEAD
  blobs (`nonce | ciphertext(256) | tag`) instead of plain `strdup` strings.
  A memory image no longer reveals the names of files or directories, nor
  their lengths. Names are decrypted transiently and wiped after each use.
  Disable with `--no-encrypt-names` if you need the throughput.
- **Encrypted symlink targets**, using the same blob format and a separate
  associated-data domain, so a name blob can never be replayed as a target.
- **`--flat-metadata`.** Reports a fixed owner (0:0), fixed permissions and
  zeroed timestamps, removing ownership and activity patterns from memory.
- **Node metadata moved into libsodium secure memory.** `node_t` is now
  allocated with `sodium_malloc`, so names, sizes and the directory tree are
  `mlock`ed (never swapped) and wiped on free.
- **Names are wiped on deletion.** Previously `free(name)` left readable
  remnants of deleted files in the heap.
- **AEAD domain separation** for data blocks, names and link targets.

### Fixed

- **`utimens` ignored `UTIME_OMIT` / `UTIME_NOW`.** `touch -a file` wrote a
  kernel sentinel value into `mtime`. Both sentinels are now honoured.
- **Integer overflow in `file_write`.** `offset + size` could wrap around
  `SIZE_MAX`, producing a wrong block index. Rejected with `EFBIG`.
- **Unbounded allocation in the block index.** A write far beyond the disk
  size (for example at offset 1 TiB on a 256 MiB disk) tried to allocate a
  gigantic pointer array and could get the process OOM-killed. The index is
  now bounded by the capacity, and the multiplication is overflow-checked.
- **Incorrect short-write handling.** A write larger than the remaining space
  now writes what fits and reports the byte count (POSIX short write), with
  the file size kept consistent, instead of failing and leaving stale state.
  A failed block encryption rolls back the block it had reserved.
- **`st_nlink` for directories was always 2.** It now counts subdirectories,
  which tools such as `find(1)` rely on.
- **Refresher thread used `CLOCK_REALTIME`.** A wall-clock jump (NTP step)
  could stretch or shorten the re-mask interval. The condition variable is
  now bound to `CLOCK_MONOTONIC`.
- **Silent failures in key re-masking and relocation** are now logged instead
  of being swallowed.
- `strtok` replaced with the reentrant `strtok_r` in path resolution.
- `rename` now rejects replacing a directory with a file (and vice versa),
  refuses to rename the root, and frees its temporary name on every path.

### Added

- **New CLI parser.** emramfs parses its own options with `getopt_long` and
  forwards unrecognised arguments to libfuse untouched; the mountpoint comes
  from `fuse_parse_cmdline()` rather than a hand-rolled `argv` scan. This
  removes the shared ownership of option strings with libfuse that caused the
  invalid-free crash fixed in 1.1.1.
- **Strict numeric validation** (`strtol` with full-string and range checks)
  for every numeric option, replacing permissive parsing.
- `fsync`, `fsyncdir`, `flush` and `access` operations, so applications
  calling `fsync()` no longer receive `ENOSYS`.
- `symlink` and `readlink` support.
- Compile-time guards: `_Static_assert` on the cryptographic invariants
  (associated-data length, block alignment, name padding) and
  `warn_unused_result` on every crypto and I/O helper, enforced with
  `-Werror=unused-result` in the debug and sanitize builds.
- `unit_test.sh`: unit tests, behavioural filesystem tests with
  byte-identical assertions, CLI fuzzing, concurrency stress, option
  combinatorics and a leak-detection pass. Every test is time-limited.
- Documented lifetime contract for the key shares (the refresher is joined
  before any share is released — the invariant that keeps it memory-safe).

### Changed

- **The key is assembled once per filesystem operation, not once per block.**
  A 128 KiB write previously performed roughly 256 `mprotect` calls; it now
  performs 8. This is a large reduction in syscalls (and, under KVM, in VM
  exits) with no change to the security property that the assembled key does
  not exist between operations.
- Systemd unit: `Type=simple` (emramfs never calls `sd_notify`), a stale-mount
  cleanup before start, an explicit locale, and additional sandboxing.
  `MemoryDenyWriteExecute` stays disabled and documented — it conflicts with
  the libsodium 1.0.18 secure heap.

### Known limitations

- Hard links and extended attributes are not implemented.
- `readdir` returns a directory in one pass rather than paging by offset.
- A single global lock serialises all operations; this is a deliberate
  trade of throughput for a much smaller concurrency-bug surface.
- None of this defeats a live memory dump taken by whoever controls the
  hypervisor. See the threat model in README.md.

## [1.1.1] — 2026-07-29

### Fixed

- **Crash on any string option (`--cipher`, `--log-level`, …).** The option
  defaults were string literals, and libfuse's option parser called `free()`
  on them, corrupting the heap (`munmap_chunk(): invalid pointer`). Whether it
  aborted depended on the heap layout, which is why it appeared to be caused
  by systemd, by the locale, or by `-o default_permissions` in turn.

## [1.1.0] — 2026-07-25

### Added

- Merged the key-share implementation into the single `emramfs.c`.
- Logging subsystem with `ERROR`/`INFO`/`DEBUG`/`TRACE`, `--log-level`, and
  build gating (`DEBUG`/`TRACE` compiled out of release builds).
- Startup preflight checks for `/dev/fuse` and `fusermount3`, and mountpoint
  validation.
- Printing help when invoked with no arguments.

## [1.0.0] — 2026-07-25

- Initial release: FUSE3 in-memory filesystem with per-block AEAD
  (AES-256-GCM or XChaCha20-Poly1305), block-position binding through
  associated data, scattered XOR key shares with background re-masking and
  relocation, Argon2id passphrase derivation, and a systemd unit.
