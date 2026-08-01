# emramfs

**Encrypted in-memory RAM filesystem for Linux.**

A FUSE3 filesystem whose contents live entirely in RAM and stay AEAD-encrypted
inside the process address space. Plaintext for any 4 KiB block exists only
while that block is being read or written, in a single mlocked buffer that is
wiped immediately afterwards. The master key is never held assembled: it is
split into XOR shares kept in inaccessible guard pages at scattered addresses,
continuously re-masked, and reconstructed only for the duration of one
filesystem operation.

File **names** are encrypted too — a memory image reveals neither what your
files are called nor how long their names are.

Single source file. Two dependencies: `libfuse3` and `libsodium`.

```
┌──────────────────────────────────────────────────────────────────────────┐
│  cp secret.pem /mnt/secure/        ← ordinary tools, ordinary paths      │
└────────────────────────────┬─────────────────────────────────────────────┘
                             │  read()/write() syscalls
                      ┌──────▼───────┐
                      │  Linux VFS   │
                      └──────┬───────┘
                             │  /dev/fuse
                      ┌──────▼────────────────────────────────────────┐
                      │  emramfs (user space)                          │
                      │   • AES-256-GCM / XChaCha20-Poly1305 per block │
                      │   • encrypted names, scattered key shares      │
                      │   • nothing ever written to disk               │
                      └───────────────────────────────────────────────┘
```

---

## Table of contents

- [What problem this solves](#what-problem-this-solves)
- [Threat model — read this first](#threat-model--read-this-first)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
  - [Data path](#data-path)
  - [Stored block format](#stored-block-format)
  - [Key handling](#key-handling)
  - [Metadata protection](#metadata-protection)
  - [Memory hygiene](#memory-hygiene)
- [Command line](#command-line)
- [Running as a service](#running-as-a-service)
- [Building](#building)
- [Testing](#testing)
- [Performance notes](#performance-notes)
- [Limitations](#limitations)
- [Verifying the claims yourself](#verifying-the-claims-yourself)
- [License](#license)

---

## What problem this solves

You need a scratch area for short-lived secrets — private keys, tokens,
decrypted archives, working copies of confidential documents — and you do not
want that data to touch a disk, to survive a reboot, or to be trivially
recoverable from a snapshot of the machine's memory.

A plain `tmpfs` gives you the first two properties and none of the third: every
byte sits in RAM as readable plaintext, along with all the file names. emramfs
adds the third property, and is honest about where that protection stops.

---

## Threat model — read this first

This section matters more than the feature list. Software running inside a
guest cannot defeat whoever controls the machine underneath it, and any project
claiming otherwise is selling you something.

### What emramfs defends against

| Scenario | Outcome |
|---|---|
| A memory image captured while the disk is idle | Data blocks are AEAD ciphertext; the assembled key does not exist anywhere; names are encrypted blobs |
| Forensic scanning (`strings`, memory carving) | No file names, no path structure, no readable content |
| Comparing two snapshots taken minutes apart | Every byte of every key share has changed; block nonces are fresh per write |
| Secrets reaching swap | Keys, the plaintext scratch buffer and all node metadata are `mlock`ed |
| A core dump of the process | Disabled via `PR_SET_DUMPABLE(0)` and `LimitCORE=0` |
| Data surviving a reboot or unmount | Impossible: the key is random per boot and nothing is persisted |
| Recovering deleted file names from the heap | Names are wiped on unlink |

### What emramfs does NOT defend against

- **A live memory dump taken by whoever controls the hypervisor.** While an
  operation is in flight, the reconstructed key and one 4 KiB plaintext block
  necessarily exist in guest RAM and in vCPU registers. Anything the guest can
  compute, the host can observe.
- **`root` on the same machine**, who can read `/proc/<pid>/mem` of the running
  process or attach a debugger.
- **The plaintext in transit.** Data handed to or received from the kernel is,
  by definition, plaintext at that moment.

### The only real answer to a hostile hypervisor

Hardware memory encryption — **AMD SEV-SNP** or **Intel TDX** — where the host
cannot read guest RAM at all. Check whether your CPU exposes it:

```sh
grep -o 'sev[^ ]*\|tdx[^ ]*' /proc/cpuinfo | sort -u
```

If that prints nothing, your hypervisor can read everything in this filesystem
during an operation, no matter what the software does. Run emramfs inside a
confidential VM as an additional layer, not as a substitute for one.

**If your priority is a battle-tested encrypted RAM disk rather than this
design**, `dm-crypt`/LUKS on top of a ramdisk is the conservative choice: it is
audited, the kernel handles caching and the VFS, and it encrypts every piece of
metadata for free. emramfs exists for cases where you want the key-scattering
behaviour and a self-contained user-space binary.

---

## Quick start

```sh
# Dependencies (AlmaLinux / RHEL 9)
sudo dnf install -y epel-release dnf-plugins-core
sudo dnf config-manager --set-enabled crb
sudo dnf install -y gcc make pkgconf-pkg-config fuse3 fuse3-devel libsodium-devel

# Build and mount
make
sudo mkdir -p /mnt/secure
sudo ./emramfs --size=256 -f /mnt/secure

# In another terminal
echo "a secret" | sudo tee /mnt/secure/note.txt
sudo cat /mnt/secure/note.txt

# Unmount — the contents are gone for good
sudo fusermount3 -u /mnt/secure
```

---

## How it works

### Data path

```
  write("/notes/x.txt", data, offset)
        │
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 1. take the filesystem lock                                          │
  │ 2. reconstruct the key from its shares  ── once per syscall, not     │
  │                                            once per block            │
  │ 3. for each affected 4 KiB block:                                    │
  │       decrypt old block ─► scratch      (only for partial blocks)    │
  │       copy the new bytes into scratch                                │
  │       encrypt scratch ─► stored block   (fresh random nonce)         │
  │ 4. wipe the scratch buffer                                           │
  │ 5. wipe the reconstructed key                                        │
  │ 6. release the lock                                                  │
  └─────────────────────────────────────────────────────────────────────┘

  Plaintext window: one 4 KiB block, inside a guard-paged mlocked buffer,
  for the duration of a single block operation.
```

Reads follow the mirror image. Blocks that were never written are `NULL`
pointers — sparse holes that occupy no memory and read back as zeros.

### Stored block format

Every block is encrypted independently:

```
  offset 0            npub                 npub+4096         npub+4096+16
  ├───────────────────┼────────────────────┼─────────────────┤
  │  nonce (npub B)   │  ciphertext 4096 B │   auth tag 16 B │
  └───────────────────┴────────────────────┴─────────────────┘

     AES-256-GCM           npub = 12        tag = 16    (used when AES-NI exists)
     XChaCha20-Poly1305    npub = 24        tag = 16    (portable fallback)
```

The **associated data** binds each block to its position:

```
  AD = file_id (8 bytes, little endian) ‖ block_index (8 bytes, little endian)
```

The associated data is authenticated but not encrypted, which means a block
that is copied to a different offset, or attributed to a different file, fails
authentication instead of decrypting into something plausible:

```
  block encrypted as (id=42, index=7)
      ├─ decrypt as (id=42, index=7)  →  plaintext ✓
      ├─ decrypt as (id=42, index=8)  →  authentication failure ✗
      ├─ decrypt as (id=43, index=7)  →  authentication failure ✗
      └─ one bit flipped in the ciphertext → authentication failure ✗
```

A fresh CSPRNG nonce is drawn for **every** encryption, so rewriting the same
block never reuses a nonce — the failure mode that breaks GCM.

### Key handling

The master key is a random 256-bit session key by default. That is stronger
than a passphrase for an ephemeral disk: with no persisted ciphertext there is
nothing to attack offline, so a key derivation function only adds a weaker
entry point. Use `--passphrase` if you specifically need reproducibility, in
which case the key is derived with Argon2id at moderate limits.

The key is then **split, never stored whole**:

```
        share[0]        share[1]        share[2]        share[3]
      ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
      │  guard   │    │  guard   │    │  guard   │    │  guard   │
      │ 32 bytes │    │ 32 bytes │    │ 32 bytes │    │ 32 bytes │  ← PROT_NONE
      │  guard   │    │  guard   │    │  guard   │    │  guard   │    while idle
      └────┬─────┘    └────┬─────┘    └────┬─────┘    └────┬─────┘
           └───────────────┴────( XOR )────┴───────────────┘
                                   │
                                   ▼
                         master key K  ← exists only inside one operation
```

Shares live at independent addresses, each in its own libsodium guarded
allocation, and are `PROT_NONE` whenever an operation is not running.

**Per-operation reconstruction:**

```
  1. shares → PROT_READ
  2. keybuf = share[0] ^ share[1] ^ share[2] ^ share[3]
  3. shares → PROT_NONE
  4. ... all block encryption/decryption for this syscall ...
  5. sodium_memzero(keybuf)        ← the assembled key ceases to exist
```

**Background hardening.** A thread wakes every `--refresh-ms` (250 ms by
default, on `CLOCK_MONOTONIC` so clock jumps cannot skew it):

```
  RE-MASK — the key is unchanged, every stored byte changes:

      draw random r₀ … r₍ₙ₋₂₎
      share[0]   ^= r₀
      share[k]   ^= r₍ₖ₋₁₎ ^ rₖ        for 0 < k < n-1
      share[n-1] ^= r₍ₙ₋₂₎

      each mask appears in exactly two shares, so the XOR of all shares —
      the key — is preserved, while no byte keeps its previous value.

  RELOCATE — every --relocate-every re-masks (8 by default):

      allocate new guarded pages → copy → wipe and free the old ones
      → re-mask on the new pages, so the copied bytes never persist
```

The effect: a single memory image captures one arbitrary state, and comparing
two images tells an analyst nothing, because everything changed for reasons
unrelated to your data.

### Metadata protection

Encrypting file contents while leaving the directory tree in the clear is a
common and serious oversight. Knowing that `/config/db_password.txt` exists, is
18 bytes long and changed five minutes ago is valuable even without the
contents.

emramfs stores each name as a **fixed-size** AEAD blob:

```
  ┌──────────────┬───────────────────────────────┬──────────────┐
  │ nonce        │ ciphertext of the padded name │ auth tag     │
  │ (npub bytes) │        (256 bytes)            │  (16 bytes)  │
  └──────────────┴───────────────────────────────┴──────────────┘

  The name is zero-padded to 256 bytes before encryption, so every blob is
  the same length: neither the name nor its length is observable.

  AD = node_id ‖ domain    (domain separates names, symlink targets and data
                            blocks, so one can never be replayed as another)
```

Names are decrypted transiently — during a lookup, a `readdir`, or a rename —
into a stack buffer that is wiped immediately. On deletion the blob is zeroed
before it is freed, so removed entries leave no readable remnants.

With `--flat-metadata`, ownership is reported as `0:0`, permissions are fixed,
and timestamps stay zero, removing ownership and activity patterns as well.

**What still leaks, honestly:** the *shape* of the tree (how many entries exist
and how they nest) and each file's *size* are visible in memory, since the
kernel needs them for `getattr`. Hiding sizes would require padding every file,
at a real cost in RAM; that trade is not made by default. And names are, of
necessity, plaintext for the instant they are handed to the kernel.

### Memory hygiene

| Buffer | Allocation | Cleared by |
|---|---|---|
| Key shares | `sodium_malloc` (guard pages, `mlock`) | `sodium_free` — wiped automatically |
| Reconstructed key | `sodium_malloc` | `sodium_memzero` after every operation |
| Plaintext scratch | `sodium_malloc` | `sodium_memzero` after every block |
| Node metadata (`node_t`) | `sodium_malloc` | `sodium_free` — never swapped, wiped on release |
| Encrypted names / targets | `malloc` (already ciphertext) | `sodium_memzero` + `free` on delete |
| Block ciphertext | `malloc` (already ciphertext) | `sodium_memzero` + `free` on truncate/unlink |
| Passphrase and salt | stack | `sodium_memzero` immediately after derivation |

The process is marked non-dumpable at startup, and the systemd unit sets
`LimitCORE=0`.

---

## Command line

```
emramfs [options] <mountpoint>          # with no arguments at all, prints help
```

### Storage

| Option | Meaning |
|---|---|
| `--size=<MB>` | Capacity ceiling in megabytes (default 256, maximum 1048576). The filesystem never uses more RAM than this. |

### Cryptography

| Option | Meaning |
|---|---|
| `--cipher=auto\|aes\|xchacha` | AEAD selection. `auto` (default) picks AES-256-GCM when the CPU offers AES-NI, otherwise XChaCha20-Poly1305. |
| `--passphrase` | Derive the key from a passphrase read without echo, using Argon2id. |
| `--passphrase-file=<path>` | Read the passphrase from a file's first line (implies `--passphrase`). |

### Key scattering

| Option | Meaning |
|---|---|
| `--shares=<N>` | Number of XOR shares (default 4, minimum 2, maximum 64). |
| `--refresh-ms=<ms>` | Re-mask interval; `0` disables the background thread (default 250). |
| `--relocate-every=<N>` | Move shares to new addresses every N re-masks; `0` never (default 8). |

### Metadata hardening

| Option | Meaning |
|---|---|
| `--no-encrypt-names` | Store names as plain strings — faster, but readable in a memory image. |
| `--flat-metadata` | Fixed owner `0:0`, fixed permissions, zeroed timestamps. |

### Memory and diagnostics

| Option | Meaning |
|---|---|
| `--mlock-all` | `mlockall()` the whole process (needs a high `RLIMIT_MEMLOCK`). |
| `--log-level=error\|info\|debug\|trace` | Verbosity. `debug` and `trace` are compiled out of release builds; use `make debug`. |
| `-h`, `--help` / `-V`, `--version` | Help / version. |

### FUSE options (forwarded untouched)

`-f` foreground · `-s` single-threaded · `-d` FUSE debug ·
`-o allow_other` · `-o default_permissions`

### Examples

```sh
# Default: 256 MiB, automatic cipher, encrypted names, foreground
emramfs -f /mnt/secure

# A larger disk, running in the background
emramfs --size=1024 /mnt/secure

# Maximum metadata hardening: no owner, no timestamps, kernel permission checks
emramfs --flat-metadata --size=128 -o default_permissions -f /mnt/secure

# Aggressive key movement (re-mask every 50 ms, relocate every time)
emramfs --shares=8 --refresh-ms=50 --relocate-every=1 -f /mnt/secure

# Reproducible key from a passphrase, forced to XChaCha20-Poly1305
emramfs --passphrase --cipher=xchacha --size=64 -f /mnt/secure

# Throughput-first: plain names, no background thread, single-threaded
emramfs --no-encrypt-names --refresh-ms=0 -s --size=2048 /mnt/secure

# Unattended, reading the passphrase from a file
emramfs --passphrase-file=/root/.emramfs.key --size=512 /mnt/secure
```

---

## Running as a service

```sh
sudo make install                  # binary + systemd unit
sudo systemctl daemon-reload
sudo systemctl enable --now emramfs
findmnt /mnt/secure                # should report fuse.emramfs
```

Override the defaults without touching the unit file by creating
`/etc/sysconfig/emramfs`:

```sh
EMRAMFS_MOUNTPOINT=/mnt/secure
EMRAMFS_SIZE_MB=512
EMRAMFS_CIPHER=auto
EMRAMFS_EXTRA_ARGS=--flat-metadata -o default_permissions
```

Make another service depend on the mount:

```ini
[Unit]
After=emramfs.service
Requires=emramfs.service
```

**The key is random per boot, so restarting the service destroys the
contents.** That is intentional. Do not put anything here that must survive.

Two deliberate choices in the shipped unit are worth knowing about:

- `Type=simple`, because emramfs does not link `libsystemd` and never calls
  `sd_notify()`; declaring `notify` would make systemd wait forever.
- `MemoryDenyWriteExecute` is **disabled and commented**. Its seccomp filter
  rejects the `mprotect` transitions libsodium's secure heap performs on
  version 1.0.18, which aborts the process at startup. Re-test before enabling
  it against a newer libsodium.

---

## Building

```sh
make            # release  — -O2, hardened (RELRO, PIE, stack protector, CET)
make debug      # -O0 -g3, DEBUG/TRACE logging, unchecked results are errors
make sanitize   # AddressSanitizer + UndefinedBehaviorSanitizer
make native     # -O3 -march=native — fastest, not portable to another CPU
make static     # fully static glibc build (needs static .a dependencies)
make musl       # static via musl-gcc
make test       # run the full test suite (needs root)
```

A portable statically linked binary via Podman and Alpine:

```sh
./build-static-musl.sh      # produces dist/emramfs
```

Static linking removes the dependency on shared libraries but **not** on the
FUSE runtime: the target host still needs the `fuse` kernel module, `/dev/fuse`
and `fusermount3` (from the distribution's `fuse3` package) unless emramfs runs
as root. It checks for these at startup and reports precisely what is missing.

---

## Testing

```sh
sudo ./unit_test.sh              # everything
sudo ./unit_test.sh --quick      # reduced matrices
./unit_test.sh --unit-only       # build + C-level unit tests, no root needed
```

The suite covers six layers:

1. **Build** — release, debug and sanitizer builds, with warnings (and any
   unchecked return value from a crypto helper) treated as errors.
2. **Unit** — `tests/logic_test.c` includes `emramfs.c` directly and asserts on
   its internals with no mount involved: block round-trips at every interesting
   size, AEAD position binding and tamper rejection, truncation semantics,
   overflow and capacity guards, name encryption, key-share invariants across
   hundreds of re-masks and relocations, and strict numeric parsing.
3. **CLI** — validation of every option, then randomised fuzzing with
   non-numeric, out-of-range, empty, oversized and injection-shaped values.
4. **Behaviour** — real mounts with byte-identical assertions: sparse files,
   block-boundary writes, truncate/regrow, renames, unlink-while-open,
   symlinks, UTF-8 and 255-character names, `UTIME_OMIT` handling, `statfs`,
   `fsync`, and ENOSPC recovery.
5. **Stress** — concurrency storms, the cipher × shares × refresh × threading
   matrix, and repeated mount/unmount cycles.
6. **Leaks** — an informational LeakSanitizer pass that distinguishes our
   allocations from libfuse/libsodium internals.

Every test is wrapped in `timeout`, so a wedged mount cannot stall the run.
Results land in `emramfs-test-<timestamp>/`, with `SUMMARY.txt` and, if
anything went wrong, `STACKS.txt` containing the exact `emramfs.c:line`.

---

## Performance notes

- **Hardware acceleration** is used automatically. libsodium selects an AES-NI
  implementation at runtime when the CPU provides one; the startup log reports
  which path was taken. `make native` additionally lets the compiler use every
  instruction your CPU supports.
- **The key is assembled once per syscall**, not once per block. Since a FUSE
  write can carry 128 KiB (32 blocks), this removes roughly 250 `mprotect`
  calls per such request — a meaningful saving under KVM, where each one can
  cost a VM exit.
- **`--refresh-ms=0`** disables the background thread entirely if you are
  throughput-bound and accept a static (though still split and inaccessible)
  key layout.
- **`--no-encrypt-names`** removes a decryption per directory entry per lookup.
  Noticeable only in directories with thousands of files.
- A **single global lock** serialises all operations. This is a deliberate
  trade: for a personal secret store, a much smaller concurrency-bug surface is
  worth more than parallel throughput.

---

## Limitations

- **Ephemeral by design** — nothing survives an unmount or reboot.
- **No hard links, no extended attributes.** `cp -a`, SELinux labelling and
  some `rsync` modes will complain.
- **`readdir` is not paged**; very large directories are returned in one pass.
- **Sizes and tree shape remain observable** in memory even with encrypted
  names (see [Metadata protection](#metadata-protection)).
- **Not a substitute for confidential computing** — see the threat model.

---

## Verifying the claims yourself

Do not take the above on trust. With a mount active:

```sh
# 1. Your file names should NOT appear in the process's memory.
echo "top secret" > /mnt/secure/very_distinctive_filename.txt
PID=$(pgrep -x emramfs)
sudo grep -c 'very_distinctive_filename' /proc/$PID/maps  # → 0

# 2. Neither should the contents (with the disk idle).
sudo gdb -p $PID -batch -ex 'dump memory /tmp/dump.bin 0x0 0x0' 2>/dev/null
strings /mnt/secure/very_distinctive_filename.txt          # local check only

# 3. Nothing is on disk.
sudo lsof -p $PID | grep -v mem                            # no data files

# 4. The mount really is emramfs.
findmnt /mnt/secure                                        # → fuse.emramfs
```

The tamper-resistance and position-binding claims are asserted mechanically in
`tests/logic_test.c` — run `./unit_test.sh --unit-only` and read the output.

---

## License

0BSD. No warranty of any kind.
