/*
 * ============================================================================
 *  emramfs — Encrypted In-Memory RAM Filesystem
 * ============================================================================
 *
 *  A FUSE filesystem whose entire contents live in RAM and are kept
 *  *encrypted* at rest in the process address space.  Plaintext exists only
 *  inside a single, mlocked, guard-paged scratch buffer for the brief moment
 *  a block is being read or written, and is wiped immediately afterwards.
 *
 *  Design goals
 *  ------------
 *   - Data blocks in memory are indistinguishable from random noise.
 *   - The plaintext exposure window is one 4 KiB block at a time.
 *   - Key material lives in libsodium secure memory (mlock + guard pages,
 *     read-only when idle) and never touches disk or swap.
 *   - Each block is bound (via AEAD associated data) to its file id and block
 *     index, so an attacker cannot relocate or swap ciphertext blocks in a
 *     memory image and have them still decrypt.
 *
 *  Honest threat model
 *  -------------------
 *   This raises the cost of analysing a captured guest memory image, but it
 *   does NOT defeat an attacker who owns the hypervisor and can hot-dump the
 *   running VM: the key and the transient plaintext block are, by necessity,
 *   in guest RAM (and vCPU registers) while the filesystem is in use.  Only
 *   hardware memory encryption (AMD SEV-SNP / Intel TDX) closes that gap, and
 *   the target CPU here exposes no such capability.  Treat this as one layer
 *   of defence in depth, not as the sole barrier.
 *
 *  Dependencies (minimal)
 *  ----------------------
 *   - libfuse3   (FUSE user-space filesystem)
 *   - libsodium  (AEAD, Argon2id KDF, CSPRNG, secure memory)
 *
 *  Cryptography
 *  ------------
 *   - AEAD: AES-256-GCM when the CPU supports it (AES-NI), otherwise a
 *           XChaCha20-Poly1305 fallback.  Both use a 256-bit key.
 *   - Nonce: a fresh CSPRNG nonce per block encryption, stored with the block.
 *   - Key:   a random 256-bit session key by default (strongest choice for an
 *            ephemeral disk — no offline brute-force surface), or derived from
 *            a passphrase via Argon2id if requested.
 *   - Key storage: the master key is never held assembled.  It is split into
 *            N XOR shares in PROT_NONE guard pages at scattered addresses,
 *            continuously re-masked and relocated, and reconstructed only for
 *            the duration of a single filesystem operation.
 *   - Metadata: file names (and symlink targets) are stored as fixed-size
 *            AEAD blobs, so neither the name nor its length is readable in a
 *            memory image.  They are decrypted transiently and wiped.
 *
 *  License: 0BSD (do whatever you want, no warranty).
 *  Standard: C11.
 * ============================================================================
 */

#define FUSE_USE_VERSION 31
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <fuse.h>
#include <sodium.h>

/* ------------------------------------------------------------------------- */
/*  Scattered key store — forward declarations (formerly keyshare.h)          */
/*  Implementation is at the bottom of this file, moved here verbatim.        */
/* ------------------------------------------------------------------------- */

typedef struct keyshare keyshare_t;

/*
 * LIFETIME CONTRACT (do not violate — it is what keeps the refresher safe):
 *
 *   The background refresher touches ks->share[] *outside* ks->lock.  The only
 *   reason this cannot become a use-after-free is that the sole destruction
 *   path, keyshare_free(), first calls keyshare_stop_refresher(), which joins
 *   the thread BEFORE any share is released.  Never free or replace shares
 *   through any other route, and never remove that join.
 */
keyshare_t *keyshare_new(const unsigned char *master, size_t keylen,
                         unsigned nshares);
int  keyshare_reconstruct(keyshare_t *ks, unsigned char *out);
void keyshare_remask(keyshare_t *ks);
int  keyshare_relocate(keyshare_t *ks);
int  keyshare_start_refresher(keyshare_t *ks, unsigned period_ms,
                              unsigned relocate_every);
void keyshare_stop_refresher(keyshare_t *ks);
void keyshare_free(keyshare_t *ks);

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* Some header sets don't expose the renameat2 flags; provide a fallback. */
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif

/* ------------------------------------------------------------------------- */
/*  Compile-time constants                                                    */
/* ------------------------------------------------------------------------- */

#define EMRAMFS_VERSION      "1.2.0"
#define BLOCK_SIZE           4096u      /* plaintext bytes per encrypted block */
#define MAX_NAME             255u       /* max component name length           */
#define NAME_PADDED          256u       /* names are padded to a fixed size so  */
                                        /* the ciphertext leaks no length info  */
#define AD_LEN               16u        /* associated data: id(8) + index(8)   */
#define DEFAULT_SIZE_MB      256        /* default capacity cap                */
#define MAX_SIZE_MB          (1024 * 1024)  /* 1 TiB sanity ceiling on --size  */
#define MAX_SHARES           64u        /* upper bound on --shares             */

/* AD domain separators, so a name blob can never be swapped with a data block */
#define AD_DOMAIN_BLOCK      0x00u
#define AD_DOMAIN_NAME       0x01u
#define AD_DOMAIN_LINK       0x02u

/* ------------------------------------------------------------------------- */
/*  Compiler-assist macros                                                    */
/*                                                                            */
/*  These do not change behaviour; they let the compiler catch mistakes at    */
/*  build time and mark cold paths.                                           */
/* ------------------------------------------------------------------------- */

#if defined(__GNUC__) || defined(__clang__)
#define MUST_CHECK   __attribute__((warn_unused_result))
#define likely(x)    __builtin_expect(!!(x), 1)
#define unlikely(x)  __builtin_expect(!!(x), 0)
#else
#define MUST_CHECK
#define likely(x)    (x)
#define unlikely(x)  (x)
#endif

#define UNUSED(x)        ((void)(x))
#define ARRAY_SIZE(a)    (sizeof(a) / sizeof((a)[0]))
#define COMPILE_ASSERT(expr, msg) _Static_assert((expr), msg)

/*
 * Freeze the invariants the cryptography depends on.  If someone changes the
 * id/index types or the block size, the build fails instead of silently
 * producing blocks that cannot be decrypted.
 */
COMPILE_ASSERT(AD_LEN == 2u * sizeof(uint64_t) ,
               "AD_LEN must equal sizeof(id) + sizeof(block index)");
COMPILE_ASSERT(BLOCK_SIZE % 16u == 0u,
               "BLOCK_SIZE must be a multiple of the AES block size");
COMPILE_ASSERT(NAME_PADDED > MAX_NAME,
               "NAME_PADDED must leave room for the longest name");
COMPILE_ASSERT(sizeof(uint64_t) == 8u, "uint64_t must be 8 bytes");

/* ------------------------------------------------------------------------- */
/*  Logging subsystem                                                         */
/*                                                                            */
/*  Levels: ERROR < INFO < DEBUG < TRACE.                                     */
/*  Build gating:                                                             */
/*    - Release build (default): DEBUG and TRACE macros compile to nothing,   */
/*      so only ERROR/INFO are ever emitted.                                  */
/*    - Debug build (-DEMRAMFS_DEBUG_BUILD, via `make debug`): all levels are */
/*      compiled in and selectable at runtime with --log-level.               */
/*  Runtime: g_log_level additionally filters what is printed.                */
/*                                                                            */
/*  NB: log messages never include key material or plaintext — only paths,    */
/*  sizes, offsets and counts.                                                */
/* ------------------------------------------------------------------------- */

typedef enum {
    LL_ERROR = 0,
    LL_INFO  = 1,
    LL_DEBUG = 2,
    LL_TRACE = 3
} log_level_t;

#if defined(EMRAMFS_DEBUG_BUILD)
static log_level_t g_log_level = LL_DEBUG;   /* verbose default in debug build */
#else
static log_level_t g_log_level = LL_INFO;    /* quiet default in release build */
#endif

/** Human-readable level tag. */
static const char *ll_name(log_level_t l) {
    switch (l) {
        case LL_ERROR: return "ERROR";
        case LL_INFO:  return "INFO ";
        case LL_DEBUG: return "DEBUG";
        default:       return "TRACE";
    }
}

/** Core log sink: timestamped, level- and function-tagged, to stderr. */
static void emramfs_logf(log_level_t lvl, const char *fn, const char *fmt, ...) {
    if (lvl > g_log_level) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    fprintf(stderr, "[%ld.%06ld][%s][%s] ",
            (long)ts.tv_sec, ts.tv_nsec / 1000L, ll_name(lvl), fn);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* ERROR/INFO are always compiled in. */
#define LOG_ERROR(...) emramfs_logf(LL_ERROR, __func__, __VA_ARGS__)
#define LOG_INFO(...)  emramfs_logf(LL_INFO,  __func__, __VA_ARGS__)

/* DEBUG/TRACE exist only in debug builds; they vanish entirely in release. */
#if defined(EMRAMFS_DEBUG_BUILD)
#define LOG_DEBUG(...) emramfs_logf(LL_DEBUG, __func__, __VA_ARGS__)
#define LOG_TRACE(...) emramfs_logf(LL_TRACE, __func__, __VA_ARGS__)
#else
#define LOG_DEBUG(...) ((void)0)
#define LOG_TRACE(...) ((void)0)
#endif

/** Parse a log-level name; returns -1 on unknown. */
static int parse_log_level(const char *s, log_level_t *out) {
    if (!s) return -1;
    if      (strcmp(s, "error") == 0) *out = LL_ERROR;
    else if (strcmp(s, "info")  == 0) *out = LL_INFO;
    else if (strcmp(s, "debug") == 0) *out = LL_DEBUG;
    else if (strcmp(s, "trace") == 0) *out = LL_TRACE;
    else return -1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  AEAD abstraction                                                          */
/*                                                                            */
/*  We pick one AEAD at startup and drive it through a tiny vtable so the     */
/*  rest of the code is cipher-agnostic.  The libsodium *_encrypt/_decrypt    */
/*  functions take an unused nsec argument that we always pass as NULL, so    */
/*  we wrap them to a uniform signature.                                      */
/* ------------------------------------------------------------------------- */

typedef int (*aead_enc_fn)(unsigned char *c, unsigned long long *clen,
                           const unsigned char *m, unsigned long long mlen,
                           const unsigned char *ad, unsigned long long adlen,
                           const unsigned char *npub, const unsigned char *k);

typedef int (*aead_dec_fn)(unsigned char *m, unsigned long long *mlen,
                           const unsigned char *c, unsigned long long clen,
                           const unsigned char *ad, unsigned long long adlen,
                           const unsigned char *npub, const unsigned char *k);

typedef struct {
    const char *name;    /* human-readable cipher name           */
    size_t      keybytes;/* key length (32 for both ciphers)     */
    size_t      npub;    /* nonce length                         */
    size_t      abytes;  /* authentication tag length            */
    aead_enc_fn enc;
    aead_dec_fn dec;
} aead_t;

/** AES-256-GCM encrypt wrapper (drops the unused nsec parameter). */
static int aes_enc(unsigned char *c, unsigned long long *clen,
                   const unsigned char *m, unsigned long long mlen,
                   const unsigned char *ad, unsigned long long adlen,
                   const unsigned char *npub, const unsigned char *k) {
    return crypto_aead_aes256gcm_encrypt(c, clen, m, mlen, ad, adlen,
                                         NULL, npub, k);
}

/** AES-256-GCM decrypt wrapper. */
static int aes_dec(unsigned char *m, unsigned long long *mlen,
                   const unsigned char *c, unsigned long long clen,
                   const unsigned char *ad, unsigned long long adlen,
                   const unsigned char *npub, const unsigned char *k) {
    return crypto_aead_aes256gcm_decrypt(m, mlen, NULL, c, clen, ad, adlen,
                                         npub, k);
}

/** XChaCha20-Poly1305 encrypt wrapper. */
static int xchacha_enc(unsigned char *c, unsigned long long *clen,
                       const unsigned char *m, unsigned long long mlen,
                       const unsigned char *ad, unsigned long long adlen,
                       const unsigned char *npub, const unsigned char *k) {
    return crypto_aead_xchacha20poly1305_ietf_encrypt(c, clen, m, mlen,
                                                       ad, adlen, NULL, npub, k);
}

/** XChaCha20-Poly1305 decrypt wrapper. */
static int xchacha_dec(unsigned char *m, unsigned long long *mlen,
                       const unsigned char *c, unsigned long long clen,
                       const unsigned char *ad, unsigned long long adlen,
                       const unsigned char *npub, const unsigned char *k) {
    return crypto_aead_xchacha20poly1305_ietf_decrypt(m, mlen, NULL, c, clen,
                                                       ad, adlen, npub, k);
}

/* ------------------------------------------------------------------------- */
/*  In-memory node tree                                                       */
/* ------------------------------------------------------------------------- */

/**
 * A single node in the filesystem tree: either a directory or a regular file.
 *
 * File contents are stored as an array of block pointers.  A NULL entry is a
 * sparse (all-zero) block that occupies no memory.  Each non-NULL entry points
 * to a heap buffer laid out as: [ nonce | ciphertext(BLOCK_SIZE) | tag ].
 */
typedef struct node {
    /*
     * The component name is stored as an AEAD blob of a FIXED size
     * (nonce | ciphertext(NAME_PADDED) | tag) when name encryption is on, so
     * neither the name nor its length is visible in a memory image.  It is
     * decrypted transiently into a caller-supplied buffer and wiped again.
     * When encryption is off, `name` holds a plain NUL-terminated string and
     * `name_enc` is NULL.
     */
    char           *name;     /* plaintext name, only when encryption is off  */
    unsigned char  *name_enc; /* encrypted fixed-size name blob, or NULL      */

    mode_t          mode;     /* type + permission bits                       */
    uid_t           uid;
    gid_t           gid;
    struct timespec atime, mtime, ctime;
    uint64_t        id;       /* unique per session; used as AEAD context     */

    /* Symlink target (encrypted blob, same layout as name_enc) */
    unsigned char  *link_enc;

    /* Regular-file storage */
    size_t          size;     /* logical size in bytes                        */
    unsigned char **blocks;   /* array of stored-block pointers (or NULL)     */
    size_t          nblocks;  /* length of the blocks array                   */

    /* Directory storage */
    struct node   **children; /* array of child node pointers                 */
    size_t          nchildren;
    size_t          cap_children;

    struct node    *parent;
    int             open_count; /* outstanding open handles                   */
    bool            unlinked;   /* removed from tree but still open            */
} node_t;

/* ------------------------------------------------------------------------- */
/*  Filesystem context (FUSE private_data)                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    aead_t          aead;      /* selected cipher vtable                       */
    keyshare_t     *keys;      /* scattered/masked master key (see keyshare.*) */
    unsigned char  *keybuf;    /* transient reconstructed key (locked, wiped)  */
    unsigned char  *scratch;   /* sodium_malloc'd BLOCK_SIZE plaintext buffer  */
    node_t         *root;      /* root directory                              */
    pthread_mutex_t lock;      /* one big lock: correctness over throughput    */
    uint64_t        next_id;   /* monotonic node id allocator                  */
    size_t          used;      /* bytes of block storage currently allocated   */
    size_t          max;       /* capacity cap in bytes                        */

    /* Metadata hardening options */
    bool            enc_names; /* encrypt component names in memory            */
    bool            flat_meta; /* normalise uid/gid/mode and zero timestamps   */
} fs_t;

/* Convenience accessor for the current filesystem context. */
static fs_t *ctx(void) { return (fs_t *)fuse_get_context()->private_data; }

/** Total on-heap length of one stored (encrypted) block. */
static size_t stored_block_len(const fs_t *fs) {
    return fs->aead.npub + BLOCK_SIZE + fs->aead.abytes;
}

/* ------------------------------------------------------------------------- */
/*  Small helpers                                                             */
/* ------------------------------------------------------------------------- */

/** Serialise a 64-bit value little-endian into p[0..7]. */
static void store_u64_le(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) { p[i] = (unsigned char)(v & 0xffu); v >>= 8; }
}

/** Fill tv with the current wall-clock time. */
static void now(struct timespec *tv) { clock_gettime(CLOCK_REALTIME, tv); }

/* ------------------------------------------------------------------------- */
/*  Block encryption / decryption                                             */
/* ------------------------------------------------------------------------- */

/**
 * Encrypt one full BLOCK_SIZE plaintext block into @out.
 *
 * A fresh random nonce is generated for every call, so the same (id,index)
 * pair is never encrypted twice under the same nonce.  The file id and block
 * index are authenticated as associated data, cryptographically pinning the
 * block to its logical position.
 *
 * @return 0 on success, -1 on failure.
 */
static MUST_CHECK int block_encrypt(fs_t *fs, const unsigned char *key,
                                    uint64_t id, uint64_t index,
                                    const unsigned char pt[BLOCK_SIZE],
                                    unsigned char *out) {
    unsigned char ad[AD_LEN];
    store_u64_le(ad, id);
    store_u64_le(ad + 8, index);

    unsigned char       *npub = out;
    unsigned char       *ct   = out + fs->aead.npub;
    unsigned long long   clen = 0;

    randombytes_buf(npub, fs->aead.npub);

    if (unlikely(fs->aead.enc(ct, &clen, pt, BLOCK_SIZE, ad, AD_LEN,
                              npub, key) != 0))
        return -1;
    if (unlikely(clen != (unsigned long long)(BLOCK_SIZE + fs->aead.abytes)))
        return -1;
    return 0;
}

/**
 * Decrypt one stored block from @in into the BLOCK_SIZE buffer @pt.
 *
 * Decryption fails (returns -1) if the tag does not verify — including the
 * case where the block's id/index no longer match, i.e. it was moved.
 *
 * @return 0 on success, -1 on authentication failure.
 */
static MUST_CHECK int block_decrypt(fs_t *fs, const unsigned char *key,
                                    uint64_t id, uint64_t index,
                                    const unsigned char *in,
                                    unsigned char pt[BLOCK_SIZE]) {
    unsigned char ad[AD_LEN];
    store_u64_le(ad, id);
    store_u64_le(ad + 8, index);

    const unsigned char *npub = in;
    const unsigned char *ct   = in + fs->aead.npub;
    unsigned long long   mlen = 0;

    if (unlikely(fs->aead.dec(pt, &mlen, ct, BLOCK_SIZE + fs->aead.abytes,
                              ad, AD_LEN, npub, key) != 0))
        return -1;
    if (unlikely(mlen != BLOCK_SIZE))
        return -1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  Transient key handling                                                    */
/*                                                                            */
/*  The scattered key is assembled ONCE per filesystem operation (a FUSE      */
/*  syscall can cover up to 128 KiB = 32 blocks) rather than once per block.  */
/*  This removes ~2*N mprotect() calls per 4 KiB of I/O while keeping the     */
/*  property that the assembled key does not exist between operations.        */
/*                                                                            */
/*  Both helpers must be used as a pair:                                      */
/*      if (key_acquire(fs) != 0) return -EIO;                                */
/*      ... crypto ...                                                        */
/*      key_release(fs);                                                      */
/*  The caller must hold fs->lock, which is what makes the single shared      */
/*  fs->keybuf safe.                                                          */
/* ------------------------------------------------------------------------- */

static MUST_CHECK int key_acquire(fs_t *fs) {
    if (unlikely(keyshare_reconstruct(fs->keys, fs->keybuf) != 0)) {
        LOG_ERROR("failed to reconstruct key from shares");
        return -1;
    }
    return 0;
}

static void key_release(fs_t *fs) {
    sodium_memzero(fs->keybuf, fs->aead.keybytes);
}

/* ------------------------------------------------------------------------- */
/*  Fixed-size metadata blobs (names, symlink targets)                        */
/*                                                                            */
/*  A blob is  [ nonce | ciphertext(NAME_PADDED) | tag ]  and always has the  */
/*  same length, so neither the string nor its length leaks.  The plaintext   */
/*  is zero-padded to NAME_PADDED before encryption.                          */
/* ------------------------------------------------------------------------- */

static size_t blob_len(const fs_t *fs) {
    return fs->aead.npub + NAME_PADDED + fs->aead.abytes;
}

/** Build the associated data for a metadata blob: (id, domain). */
static void blob_ad(unsigned char ad[AD_LEN], uint64_t id, unsigned char domain) {
    store_u64_le(ad, id);
    store_u64_le(ad + 8, (uint64_t)domain);
}

/**
 * Encrypt a NUL-terminated string into a freshly allocated blob.
 * @return the blob (caller owns it) or NULL on failure.
 */
static MUST_CHECK unsigned char *blob_encrypt(fs_t *fs, const unsigned char *key,
                                              uint64_t id, unsigned char domain,
                                              const char *str) {
    size_t len = strlen(str);
    if (unlikely(len > MAX_NAME)) return NULL;

    unsigned char *blob = malloc(blob_len(fs));
    if (unlikely(!blob)) return NULL;

    unsigned char pt[NAME_PADDED];
    memset(pt, 0, sizeof pt);
    memcpy(pt, str, len);          /* zero-padded, NUL-terminated by memset */

    unsigned char ad[AD_LEN];
    blob_ad(ad, id, domain);

    unsigned char     *npub = blob;
    unsigned char     *ct   = blob + fs->aead.npub;
    unsigned long long clen = 0;

    randombytes_buf(npub, fs->aead.npub);
    int r = fs->aead.enc(ct, &clen, pt, NAME_PADDED, ad, AD_LEN, npub, key);
    sodium_memzero(pt, sizeof pt);

    if (unlikely(r != 0 ||
                 clen != (unsigned long long)(NAME_PADDED + fs->aead.abytes))) {
        free(blob);
        return NULL;
    }
    return blob;
}

/**
 * Decrypt a blob into @out (must be at least NAME_PADDED bytes).  The result
 * is NUL-terminated.  The caller MUST wipe @out after use.
 * @return 0 on success, -1 on authentication failure.
 */
static MUST_CHECK int blob_decrypt(fs_t *fs, const unsigned char *key,
                                   uint64_t id, unsigned char domain,
                                   const unsigned char *blob,
                                   char out[NAME_PADDED]) {
    unsigned char ad[AD_LEN];
    blob_ad(ad, id, domain);

    const unsigned char *npub = blob;
    const unsigned char *ct   = blob + fs->aead.npub;
    unsigned long long   mlen = 0;

    if (unlikely(fs->aead.dec((unsigned char *)out, &mlen,
                              ct, NAME_PADDED + fs->aead.abytes,
                              ad, AD_LEN, npub, key) != 0))
        return -1;
    if (unlikely(mlen != NAME_PADDED)) return -1;
    out[NAME_PADDED - 1] = '\0';   /* defence in depth: always terminated */
    return 0;
}

/**
 * Read a node's name into @out (NAME_PADDED bytes).  Works whether or not
 * name encryption is enabled.  Caller must wipe @out when encryption is on.
 * @return 0 on success, -1 on failure.
 */
static MUST_CHECK int node_get_name(fs_t *fs, const unsigned char *key,
                                    const node_t *n, char out[NAME_PADDED]) {
    if (!fs->enc_names) {
        if (unlikely(!n->name)) return -1;
        size_t len = strlen(n->name);
        if (unlikely(len >= NAME_PADDED)) return -1;
        memcpy(out, n->name, len + 1);
        return 0;
    }
    if (unlikely(!n->name_enc)) return -1;
    return blob_decrypt(fs, key, n->id, AD_DOMAIN_NAME, n->name_enc, out);
}

/* ------------------------------------------------------------------------- */
/*  Node lifecycle                                                            */
/* ------------------------------------------------------------------------- */

/** Allocate and initialise a bare node of the given mode. */
static MUST_CHECK node_t *node_new(fs_t *fs, const unsigned char *key,
                                   const char *name, mode_t mode) {
    if (unlikely(strlen(name) > MAX_NAME)) return NULL;

    /*
     * Node metadata lives in libsodium secure memory: guard pages, mlock()ed
     * (so names/sizes never reach swap) and wiped on free.
     */
    node_t *n = sodium_malloc(sizeof(*n));
    if (unlikely(!n)) return NULL;
    memset(n, 0, sizeof(*n));

    n->mode = mode;
    n->id   = fs->next_id++;

    if (fs->enc_names) {
        n->name_enc = blob_encrypt(fs, key, n->id, AD_DOMAIN_NAME, name);
        if (unlikely(!n->name_enc)) { sodium_free(n); return NULL; }
    } else {
        n->name = strdup(name);
        if (unlikely(!n->name)) { sodium_free(n); return NULL; }
    }

    if (fs->flat_meta) {
        /* Do not record activity timestamps at all. */
        n->atime.tv_sec = 0; n->atime.tv_nsec = 0;
        n->mtime = n->ctime = n->atime;
    } else {
        now(&n->atime);
        n->mtime = n->ctime = n->atime;
    }
    return n;
}

/** Free every block of a file, wiping ciphertext and updating accounting. */
static void file_free_blocks(fs_t *fs, node_t *n) {
    if (!n->blocks) return;
    for (size_t i = 0; i < n->nblocks; i++) {
        if (n->blocks[i]) {
            sodium_memzero(n->blocks[i], stored_block_len(fs));
            free(n->blocks[i]);
            fs->used -= BLOCK_SIZE;
        }
    }
    free(n->blocks);
    n->blocks  = NULL;
    n->nblocks = 0;
}

/**
 * Recursively free a node and its subtree, wiping every trace of it.
 * Names and symlink targets are zeroed before release so that deleted entries
 * leave no readable remnants in the heap.
 */
static void node_free(fs_t *fs, node_t *n) {
    if (!n) return;
    if (S_ISDIR(n->mode)) {
        for (size_t i = 0; i < n->nchildren; i++)
            node_free(fs, n->children[i]);
        free(n->children);
    } else {
        file_free_blocks(fs, n);
    }
    if (n->name) {
        sodium_memzero(n->name, strlen(n->name));
        free(n->name);
    }
    if (n->name_enc) {
        sodium_memzero(n->name_enc, blob_len(fs));
        free(n->name_enc);
    }
    if (n->link_enc) {
        sodium_memzero(n->link_enc, blob_len(fs));
        free(n->link_enc);
    }
    sodium_free(n);          /* wipes the whole node structure */
}

/** Append a child to a directory, growing its array as needed. */
static int dir_add_child(node_t *dir, node_t *child) {
    if (dir->nchildren == dir->cap_children) {
        size_t   ncap = dir->cap_children ? dir->cap_children * 2 : 8;
        node_t **tmp  = realloc(dir->children, ncap * sizeof(*tmp));
        if (!tmp) return -1;
        dir->children     = tmp;
        dir->cap_children = ncap;
    }
    dir->children[dir->nchildren++] = child;
    child->parent = dir;
    return 0;
}

/** Detach a child from its parent directory (does not free it). */
static void dir_remove_child(node_t *dir, node_t *child) {
    for (size_t i = 0; i < dir->nchildren; i++) {
        if (dir->children[i] == child) {
            dir->children[i] = dir->children[--dir->nchildren];
            child->parent = NULL;
            return;
        }
    }
}

/**
 * Find a directly-contained child by name, or NULL.
 * With name encryption on, each candidate name is decrypted into a scratch
 * buffer, compared, and wiped immediately.
 */
static node_t *dir_find(fs_t *fs, const unsigned char *key,
                        node_t *dir, const char *name) {
    if (!S_ISDIR(dir->mode)) return NULL;

    if (!fs->enc_names) {
        for (size_t i = 0; i < dir->nchildren; i++)
            if (dir->children[i]->name &&
                strcmp(dir->children[i]->name, name) == 0)
                return dir->children[i];
        return NULL;
    }

    char    cand[NAME_PADDED];
    node_t *hit = NULL;
    for (size_t i = 0; i < dir->nchildren; i++) {
        if (blob_decrypt(fs, key, dir->children[i]->id, AD_DOMAIN_NAME,
                         dir->children[i]->name_enc, cand) != 0)
            continue;
        if (strcmp(cand, name) == 0) { hit = dir->children[i]; break; }
    }
    sodium_memzero(cand, sizeof cand);
    return hit;
}

/* ------------------------------------------------------------------------- */
/*  Path resolution                                                           */
/* ------------------------------------------------------------------------- */

/**
 * Resolve an absolute path to a node, or NULL if any component is missing.
 * The root path "/" maps to fs->root.
 */
static node_t *path_lookup(fs_t *fs, const unsigned char *key,
                           const char *path) {
    if (path[0] != '/') return NULL;
    if (path[1] == '\0') return fs->root;

    char *dup = strdup(path);
    if (unlikely(!dup)) return NULL;

    node_t *cur  = fs->root;
    char   *save = NULL;
    for (char *tok = strtok_r(dup + 1, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (!S_ISDIR(cur->mode)) { cur = NULL; break; }
        cur = dir_find(fs, key, cur, tok);
        if (!cur) break;
    }
    free(dup);
    return cur;
}

/**
 * Split a path into its parent node and final component name.
 *
 * @param name_out receives a strdup'd copy of the last component (caller frees)
 * @return the parent node, or NULL on error.
 */
static node_t *path_parent(fs_t *fs, const unsigned char *key,
                           const char *path, char **name_out) {
    const char *slash = strrchr(path, '/');
    if (!slash) return NULL;

    *name_out = strdup(slash + 1);
    if (unlikely(!*name_out)) return NULL;

    if (slash == path) return fs->root;  /* parent is root */

    size_t plen = (size_t)(slash - path);
    char  *pbuf = malloc(plen + 1);
    if (unlikely(!pbuf)) { free(*name_out); *name_out = NULL; return NULL; }
    memcpy(pbuf, path, plen);
    pbuf[plen] = '\0';

    node_t *parent = path_lookup(fs, key, pbuf);
    free(pbuf);
    if (!parent) { free(*name_out); *name_out = NULL; }
    return parent;
}

/** True if @maybe_ancestor is @n or one of its ancestors (cycle guard). */
static bool is_ancestor(node_t *maybe_ancestor, node_t *n) {
    for (node_t *p = n; p; p = p->parent)
        if (p == maybe_ancestor) return true;
    return false;
}

/* ------------------------------------------------------------------------- */
/*  File data operations (read / write / truncate)                            */
/* ------------------------------------------------------------------------- */

/** Grow a file's block array so index @need-1 is addressable. */
static MUST_CHECK int file_grow_index(fs_t *fs, node_t *n, size_t need) {
    if (need <= n->nblocks) return 0;

    /*
     * Bound the index by the filesystem capacity.  Without this, a write far
     * beyond the disk size (e.g. at offset 1 TiB on a 256 MiB disk) would try
     * to allocate a gigantic pointer array and get the process OOM-killed,
     * even though no data would ever be stored there.
     */
    size_t max_blocks = fs->max / BLOCK_SIZE;
    if (unlikely(need > max_blocks)) return -EFBIG;

    /* Guard the multiplication itself. */
    if (unlikely(need > SIZE_MAX / sizeof(*n->blocks))) return -EFBIG;

    unsigned char **tmp = realloc(n->blocks, need * sizeof(*tmp));
    if (unlikely(!tmp)) return -ENOMEM;
    for (size_t i = n->nblocks; i < need; i++) tmp[i] = NULL;
    n->blocks  = tmp;
    n->nblocks = need;
    return 0;
}

/**
 * Read up to @size bytes at @offset from a file into @buf.
 * Sparse (NULL) blocks read back as zeros.  The scratch plaintext buffer is
 * wiped after every block.
 *
 * @return bytes read (>=0) or a negative errno.
 */
static MUST_CHECK int file_read(fs_t *fs, const unsigned char *key, node_t *n,
                                char *buf, size_t size, off_t offset) {
    if (unlikely(offset < 0)) return -EINVAL;
    size_t off = (size_t)offset;
    if (off >= n->size) return 0;
    if (unlikely(size > SIZE_MAX - off)) return -EINVAL;
    if (off + size > n->size) size = n->size - off;

    size_t done = 0;
    while (done < size) {
        uint64_t idx  = (uint64_t)((off + done) / BLOCK_SIZE);
        size_t   boff = (size_t)((off + done) % BLOCK_SIZE);
        size_t   chunk = BLOCK_SIZE - boff;
        if (chunk > size - done) chunk = size - done;

        if (idx < n->nblocks && n->blocks[idx]) {
            if (unlikely(block_decrypt(fs, key, n->id, idx,
                                       n->blocks[idx], fs->scratch) != 0)) {
                sodium_memzero(fs->scratch, BLOCK_SIZE);
                return -EIO;
            }
            memcpy(buf + done, fs->scratch + boff, chunk);
            sodium_memzero(fs->scratch, BLOCK_SIZE);
        } else {
            memset(buf + done, 0, chunk);   /* sparse hole */
        }
        done += chunk;
    }
    if (!fs->flat_meta) now(&n->atime);
    return (int)done;
}

/**
 * Write @size bytes from @buf at @offset into a file, encrypting each affected
 * block.  Partial blocks are read-modify-write.  Enforces the capacity cap.
 *
 * @return bytes written (>=0) or a negative errno.
 */
static MUST_CHECK int file_write(fs_t *fs, const unsigned char *key, node_t *n,
                                 const char *buf, size_t size, off_t offset) {
    if (unlikely(offset < 0)) return -EINVAL;
    if (size == 0) return 0;

    size_t off = (size_t)offset;
    /* Reject writes whose end offset would wrap around SIZE_MAX. */
    if (unlikely(size > SIZE_MAX - off)) return -EFBIG;

    /*
     * An offset at or past the capacity can never hold data: refuse it outright
     * instead of letting the block index grow to an absurd size.  A request
     * that merely *ends* past the capacity is clamped, so the caller gets a
     * normal POSIX short write followed by ENOSPC on the next attempt.
     */
    if (unlikely(off >= fs->max)) return -EFBIG;
    if (size > fs->max - off) size = fs->max - off;

    size_t end = off + size;

    uint64_t last = (uint64_t)((end - 1) / BLOCK_SIZE);
    int grc = file_grow_index(fs, n, (size_t)last + 1);
    if (unlikely(grc != 0)) return grc;

    /*
     * `done` counts bytes successfully committed.  If we run out of space or
     * memory part-way through, we return the number of bytes actually written
     * (a POSIX short write) and keep the file's size consistent with them,
     * instead of reporting a hard error and leaving the size stale.
     */
    size_t done = 0;
    int    err  = 0;

    while (done < size) {
        uint64_t idx   = (uint64_t)((off + done) / BLOCK_SIZE);
        size_t   boff  = (size_t)((off + done) % BLOCK_SIZE);
        size_t   chunk = BLOCK_SIZE - boff;
        if (chunk > size - done) chunk = size - done;

        bool is_new = (n->blocks[idx] == NULL);
        if (is_new) {
            if (unlikely(fs->used + BLOCK_SIZE > fs->max)) { err = -ENOSPC; break; }
            memset(fs->scratch, 0, BLOCK_SIZE);
        } else {
            if (unlikely(block_decrypt(fs, key, n->id, idx,
                                       n->blocks[idx], fs->scratch) != 0)) {
                err = -EIO; break;
            }
        }

        memcpy(fs->scratch + boff, buf + done, chunk);

        if (is_new) {
            n->blocks[idx] = malloc(stored_block_len(fs));
            if (unlikely(!n->blocks[idx])) { err = -ENOMEM; break; }
            fs->used += BLOCK_SIZE;
        }
        if (unlikely(block_encrypt(fs, key, n->id, idx,
                                   fs->scratch, n->blocks[idx]) != 0)) {
            if (is_new) {   /* roll back the block we just reserved */
                free(n->blocks[idx]);
                n->blocks[idx] = NULL;
                fs->used -= BLOCK_SIZE;
            }
            err = -EIO; break;
        }
        done += chunk;
    }
    sodium_memzero(fs->scratch, BLOCK_SIZE);

    if (done > 0) {
        size_t new_end = off + done;
        if (new_end > n->size) n->size = new_end;
        if (!fs->flat_meta) now(&n->mtime);
        return (int)done;          /* full or short write */
    }
    return err ? err : 0;          /* nothing written: report the reason */
}

/**
 * Resize a file to @newsize.  Shrinking frees and wipes trailing blocks; the
 * new final partial block has its tail zeroed and re-encrypted so no stale
 * plaintext can be resurrected by a later extend.  Growing is sparse.
 */
static MUST_CHECK int file_truncate(fs_t *fs, const unsigned char *key,
                                    node_t *n, off_t newsize) {
    if (unlikely(newsize < 0)) return -EINVAL;
    if (unlikely((size_t)newsize > fs->max)) return -EFBIG;
    size_t new_nblocks = ((size_t)newsize + BLOCK_SIZE - 1) / BLOCK_SIZE;

    /* Free blocks entirely beyond the new size. */
    for (size_t i = new_nblocks; i < n->nblocks; i++) {
        if (n->blocks[i]) {
            sodium_memzero(n->blocks[i], stored_block_len(fs));
            free(n->blocks[i]);
            n->blocks[i] = NULL;
            fs->used -= BLOCK_SIZE;
        }
    }

    /* Zero the tail of the last surviving block. */
    size_t tail = (size_t)newsize % BLOCK_SIZE;
    if (tail != 0 && new_nblocks > 0) {
        size_t idx = new_nblocks - 1;
        if (idx < n->nblocks && n->blocks[idx]) {
            if (unlikely(block_decrypt(fs, key, n->id, idx,
                                       n->blocks[idx], fs->scratch) != 0)) {
                sodium_memzero(fs->scratch, BLOCK_SIZE);
                return -EIO;
            }
            memset(fs->scratch + tail, 0, BLOCK_SIZE - tail);
            if (unlikely(block_encrypt(fs, key, n->id, idx,
                                       fs->scratch, n->blocks[idx]) != 0)) {
                sodium_memzero(fs->scratch, BLOCK_SIZE);
                return -EIO;
            }
            sodium_memzero(fs->scratch, BLOCK_SIZE);
        }
    }

    if (new_nblocks < n->nblocks) {
        if (new_nblocks == 0) {
            free(n->blocks);
            n->blocks = NULL;
        } else {
            unsigned char **tmp = realloc(n->blocks,
                                          new_nblocks * sizeof(*tmp));
            if (tmp) n->blocks = tmp;   /* shrink may fail harmlessly */
        }
        n->nblocks = new_nblocks;
    }

    n->size = (size_t)newsize;
    if (!fs->flat_meta) now(&n->mtime);
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  FUSE operation glue                                                       */
/*                                                                            */
/*  Every callback takes the one big lock for the whole operation.  This is   */
/*  deliberately simple: a scratch-encrypted RAM disk for "important data" is */
/*  correctness- and safety-critical, not throughput-critical.               */
/* ------------------------------------------------------------------------- */

#define LOCK(fs)   pthread_mutex_lock(&(fs)->lock)
#define UNLOCK(fs) pthread_mutex_unlock(&(fs)->lock)

/** Populate a struct stat from a node. */
/**
 * Populate a struct stat from a node.
 * Directory link counts are 2 (self + "..") plus one per contained directory,
 * which is what tools such as find(1) rely on.
 */
static void fill_stat(const fs_t *fs, const node_t *n, struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino   = (ino_t)n->id;
    st->st_mode  = n->mode;
    st->st_uid   = n->uid;
    st->st_gid   = n->gid;
    st->st_atim  = n->atime;
    st->st_mtim  = n->mtime;
    st->st_ctim  = n->ctime;

    if (S_ISDIR(n->mode)) {
        nlink_t links = 2;
        for (size_t i = 0; i < n->nchildren; i++)
            if (S_ISDIR(n->children[i]->mode)) links++;
        st->st_nlink = links;
        st->st_size  = BLOCK_SIZE;
    } else {
        st->st_nlink  = 1;
        st->st_size   = (off_t)n->size;
        st->st_blocks = (blkcnt_t)((n->size + 511) / 512);
    }
    st->st_blksize = BLOCK_SIZE;
    UNUSED(fs);
}

/* Convenience: take the lock and assemble the key for one operation. */
#define OP_BEGIN(fs)                                   \
    LOCK(fs);                                          \
    if (unlikely(key_acquire(fs) != 0)) {              \
        UNLOCK(fs);                                    \
        return -EIO;                                   \
    }

/* Convenience: wipe the assembled key and drop the lock, returning rc. */
#define OP_END(fs, rc)                                 \
    do {                                               \
        key_release(fs);                               \
        UNLOCK(fs);                                    \
        return (rc);                                   \
    } while (0)

static int op_getattr(const char *path, struct stat *st,
                      struct fuse_file_info *fi) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = (fi && fi->fh) ? (node_t *)(uintptr_t)fi->fh
                               : path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n) rc = -ENOENT; else fill_stat(fs, n, st);
    OP_END(fs, rc);
}

static int op_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                      off_t offset, struct fuse_file_info *fi,
                      enum fuse_readdir_flags flags) {
    LOG_TRACE("path=%s", path);
    UNUSED(offset); UNUSED(fi); UNUSED(flags);
    fs_t *fs = ctx();
    OP_BEGIN(fs);

    node_t *n = path_lookup(fs, fs->keybuf, path);
    if (!n || !S_ISDIR(n->mode)) OP_END(fs, -ENOENT);

    filler(buf, ".",  NULL, 0, 0);
    filler(buf, "..", NULL, 0, 0);

    char nm[NAME_PADDED];
    int  rc = 0;
    for (size_t i = 0; i < n->nchildren; i++) {
        if (unlikely(node_get_name(fs, fs->keybuf, n->children[i], nm) != 0)) {
            LOG_ERROR("failed to decode a directory entry name");
            rc = -EIO;
            break;
        }
        struct stat st;
        fill_stat(fs, n->children[i], &st);
        filler(buf, nm, &st, 0, 0);
    }
    sodium_memzero(nm, sizeof nm);
    OP_END(fs, rc);
}

/**
 * Shared node-creation helper for create()/mkdir()/symlink().
 * The caller must already hold the lock and an assembled key.
 */
static MUST_CHECK int make_node(fs_t *fs, const char *path, mode_t mode,
                                node_t **out) {
    char   *name;
    node_t *parent = path_parent(fs, fs->keybuf, path, &name);
    if (!parent) return -ENOENT;
    if (!S_ISDIR(parent->mode))  { free(name); return -ENOTDIR; }
    if (strlen(name) == 0)       { free(name); return -EINVAL; }
    if (strlen(name) > MAX_NAME) { free(name); return -ENAMETOOLONG; }
    if (dir_find(fs, fs->keybuf, parent, name)) { free(name); return -EEXIST; }

    node_t *n = node_new(fs, fs->keybuf, name, mode);
    free(name);
    if (unlikely(!n)) return -ENOMEM;

    struct fuse_context *fc = fuse_get_context();
    if (fs->flat_meta) {
        n->uid  = 0;
        n->gid  = 0;
        n->mode = (n->mode & S_IFMT) | (S_ISDIR(n->mode) ? 0700u : 0600u);
    } else {
        n->uid = fc->uid;
        n->gid = fc->gid;
    }

    if (unlikely(dir_add_child(parent, n) != 0)) { node_free(fs, n); return -ENOMEM; }
    if (!fs->flat_meta) now(&parent->mtime);
    if (out) *out = n;
    return 0;
}

static int op_create(const char *path, mode_t mode,
                     struct fuse_file_info *fi) {
    LOG_TRACE("path=%s mode=%o", path, (unsigned)mode);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = NULL;
    int rc = make_node(fs, path, (mode & 07777) | S_IFREG, &n);
    if (rc == 0) {
        n->open_count++;
        fi->fh = (uint64_t)(uintptr_t)n;
    }
    OP_END(fs, rc);
}

static int op_mkdir(const char *path, mode_t mode) {
    LOG_TRACE("path=%s mode=%o", path, (unsigned)mode);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    int rc = make_node(fs, path, (mode & 07777) | S_IFDIR, NULL);
    OP_END(fs, rc);
}

static int op_symlink(const char *target, const char *path) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    if (unlikely(strlen(target) > MAX_NAME)) return -ENAMETOOLONG;

    OP_BEGIN(fs);
    node_t *n = NULL;
    int rc = make_node(fs, path, S_IFLNK | 0777u, &n);
    if (rc == 0) {
        n->link_enc = blob_encrypt(fs, fs->keybuf, n->id, AD_DOMAIN_LINK, target);
        if (unlikely(!n->link_enc)) {
            dir_remove_child(n->parent, n);
            node_free(fs, n);
            rc = -ENOMEM;
        } else {
            n->size = strlen(target);
        }
    }
    OP_END(fs, rc);
}

static int op_readlink(const char *path, char *buf, size_t size) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    if (unlikely(size == 0)) return -EINVAL;

    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n)                       rc = -ENOENT;
    else if (!S_ISLNK(n->mode))   rc = -EINVAL;
    else if (!n->link_enc)        rc = -EIO;
    else {
        char tgt[NAME_PADDED];
        if (unlikely(blob_decrypt(fs, fs->keybuf, n->id, AD_DOMAIN_LINK,
                                  n->link_enc, tgt) != 0)) {
            rc = -EIO;
        } else {
            size_t len = strlen(tgt);
            if (len >= size) len = size - 1;
            memcpy(buf, tgt, len);
            buf[len] = '\0';
        }
        sodium_memzero(tgt, sizeof tgt);
    }
    OP_END(fs, rc);
}

static int op_open(const char *path, struct fuse_file_info *fi) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n)                    rc = -ENOENT;
    else if (S_ISDIR(n->mode)) rc = -EISDIR;
    else { n->open_count++; fi->fh = (uint64_t)(uintptr_t)n; }
    OP_END(fs, rc);
}

static int op_read(const char *path, char *buf, size_t size, off_t offset,
                   struct fuse_file_info *fi) {
    UNUSED(path);
    LOG_TRACE("size=%zu offset=%lld", size, (long long)offset);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = (node_t *)(uintptr_t)fi->fh;
    int rc = n ? file_read(fs, fs->keybuf, n, buf, size, offset) : -EBADF;
    OP_END(fs, rc);
}

static int op_write(const char *path, const char *buf, size_t size,
                    off_t offset, struct fuse_file_info *fi) {
    UNUSED(path);
    LOG_TRACE("size=%zu offset=%lld", size, (long long)offset);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = (node_t *)(uintptr_t)fi->fh;
    int rc = n ? file_write(fs, fs->keybuf, n, buf, size, offset) : -EBADF;
    OP_END(fs, rc);
}

static int op_truncate(const char *path, off_t size,
                       struct fuse_file_info *fi) {
    LOG_TRACE("path=%s size=%lld", path, (long long)size);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = (fi && fi->fh) ? (node_t *)(uintptr_t)fi->fh
                               : path_lookup(fs, fs->keybuf, path);
    int rc;
    if (!n)                    rc = -ENOENT;
    else if (S_ISDIR(n->mode)) rc = -EISDIR;
    else                       rc = file_truncate(fs, fs->keybuf, n, size);
    OP_END(fs, rc);
}

static int op_unlink(const char *path) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n || S_ISDIR(n->mode)) rc = -ENOENT;
    else {
        node_t *parent = n->parent;
        dir_remove_child(parent, n);
        if (parent && !fs->flat_meta) now(&parent->mtime);
        if (n->open_count > 0) n->unlinked = true;   /* free on last release */
        else node_free(fs, n);
    }
    OP_END(fs, rc);
}

static int op_rmdir(const char *path) {
    LOG_TRACE("path=%s", path);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n || !S_ISDIR(n->mode)) rc = -ENOENT;
    else if (n == fs->root)      rc = -EBUSY;
    else if (n->nchildren > 0)   rc = -ENOTEMPTY;
    else {
        node_t *parent = n->parent;
        dir_remove_child(parent, n);
        if (parent && !fs->flat_meta) now(&parent->mtime);
        node_free(fs, n);
    }
    OP_END(fs, rc);
}

/** Replace a node's stored name (used by rename). @return 0 or -errno. */
static MUST_CHECK int node_set_name(fs_t *fs, node_t *n, const char *name) {
    if (unlikely(strlen(name) > MAX_NAME)) return -ENAMETOOLONG;

    if (fs->enc_names) {
        unsigned char *blob = blob_encrypt(fs, fs->keybuf, n->id,
                                           AD_DOMAIN_NAME, name);
        if (unlikely(!blob)) return -ENOMEM;
        if (n->name_enc) {
            sodium_memzero(n->name_enc, blob_len(fs));
            free(n->name_enc);
        }
        n->name_enc = blob;
        return 0;
    }

    char *dup = strdup(name);
    if (unlikely(!dup)) return -ENOMEM;
    if (n->name) {
        sodium_memzero(n->name, strlen(n->name));
        free(n->name);
    }
    n->name = dup;
    return 0;
}

static int op_rename(const char *from, const char *to, unsigned int flags) {
    LOG_TRACE("from=%s to=%s flags=%u", from, to, flags);
    fs_t *fs = ctx();
    OP_BEGIN(fs);

    int     rc        = 0;
    char   *newname   = NULL;
    node_t *dstparent = NULL;

    node_t *src = path_lookup(fs, fs->keybuf, from);
    if (!src)          { rc = -ENOENT; goto out; }
    if (src == fs->root) { rc = -EBUSY; goto out; }

    dstparent = path_parent(fs, fs->keybuf, to, &newname);
    if (!dstparent)                { rc = -ENOENT; goto out; }
    if (!S_ISDIR(dstparent->mode)) { rc = -ENOTDIR; goto out; }
    if (strlen(newname) == 0)      { rc = -EINVAL;  goto out; }

    /* Prevent moving a directory into its own subtree. */
    if (S_ISDIR(src->mode) && is_ancestor(src, dstparent)) { rc = -EINVAL; goto out; }

    node_t *existing = dir_find(fs, fs->keybuf, dstparent, newname);
    if (existing) {
        if (flags & RENAME_NOREPLACE) { rc = -EEXIST; goto out; }
        if (existing == src)          { goto out; }
        if (S_ISDIR(existing->mode) != S_ISDIR(src->mode)) {
            rc = S_ISDIR(existing->mode) ? -EISDIR : -ENOTDIR;
            goto out;
        }
        if (S_ISDIR(existing->mode) && existing->nchildren > 0) {
            rc = -ENOTEMPTY; goto out;
        }
        dir_remove_child(dstparent, existing);
        node_free(fs, existing);
    }

    rc = node_set_name(fs, src, newname);
    if (rc != 0) goto out;

    dir_remove_child(src->parent, src);
    if (unlikely(dir_add_child(dstparent, src) != 0)) { rc = -ENOMEM; goto out; }
    if (!fs->flat_meta) now(&src->ctime);

out:
    free(newname);
    OP_END(fs, rc);
}

static int op_chmod(const char *path, mode_t mode,
                    struct fuse_file_info *fi) {
    UNUSED(fi);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n) rc = -ENOENT;
    else if (!fs->flat_meta) {
        n->mode = (n->mode & S_IFMT) | (mode & 07777);
        now(&n->ctime);
    }
    OP_END(fs, rc);
}

static int op_chown(const char *path, uid_t uid, gid_t gid,
                    struct fuse_file_info *fi) {
    UNUSED(fi);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n) rc = -ENOENT;
    else if (!fs->flat_meta) {
        if (uid != (uid_t)-1) n->uid = uid;
        if (gid != (gid_t)-1) n->gid = gid;
        now(&n->ctime);
    }
    OP_END(fs, rc);
}

/**
 * Set timestamps, honouring the UTIME_OMIT / UTIME_NOW sentinels the kernel
 * places in tv_nsec.  Ignoring them (as a naive implementation does) makes
 * `touch -a` clobber mtime with a sentinel value.
 */
static int op_utimens(const char *path, const struct timespec tv[2],
                      struct fuse_file_info *fi) {
    UNUSED(fi);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = 0;
    if (!n) {
        rc = -ENOENT;
    } else if (!fs->flat_meta) {
        struct timespec cur;
        now(&cur);
        if (tv[0].tv_nsec == UTIME_NOW)       n->atime = cur;
        else if (tv[0].tv_nsec != UTIME_OMIT) n->atime = tv[0];

        if (tv[1].tv_nsec == UTIME_NOW)       n->mtime = cur;
        else if (tv[1].tv_nsec != UTIME_OMIT) n->mtime = tv[1];

        n->ctime = cur;
    }
    OP_END(fs, rc);
}

static int op_release(const char *path, struct fuse_file_info *fi) {
    UNUSED(path);
    fs_t *fs = ctx();
    LOCK(fs);
    node_t *n = (node_t *)(uintptr_t)fi->fh;
    if (n) {
        if (n->open_count > 0) n->open_count--;
        if (n->unlinked && n->open_count == 0) node_free(fs, n);
    }
    UNLOCK(fs);
    return 0;
}

/*
 * There is no backing store, so there is nothing to flush: report success so
 * that applications calling fsync()/fdatasync() do not receive ENOSYS.
 */
static int op_fsync(const char *path, int datasync, struct fuse_file_info *fi) {
    UNUSED(path); UNUSED(datasync); UNUSED(fi);
    return 0;
}

static int op_flush(const char *path, struct fuse_file_info *fi) {
    UNUSED(path); UNUSED(fi);
    return 0;
}

static int op_fsyncdir(const char *path, int datasync,
                       struct fuse_file_info *fi) {
    UNUSED(path); UNUSED(datasync); UNUSED(fi);
    return 0;
}

/** Existence/permission probe used by access(2) when default_permissions is off. */
static int op_access(const char *path, int mask) {
    UNUSED(mask);
    fs_t *fs = ctx();
    OP_BEGIN(fs);
    node_t *n = path_lookup(fs, fs->keybuf, path);
    int rc = n ? 0 : -ENOENT;
    OP_END(fs, rc);
}

static int op_statfs(const char *path, struct statvfs *st) {
    UNUSED(path);
    fs_t *fs = ctx();
    LOCK(fs);
    memset(st, 0, sizeof(*st));
    st->f_bsize   = BLOCK_SIZE;
    st->f_frsize  = BLOCK_SIZE;
    st->f_blocks  = fs->max / BLOCK_SIZE;
    st->f_bfree   = (fs->max - fs->used) / BLOCK_SIZE;
    st->f_bavail  = st->f_bfree;
    st->f_files   = 1u << 20;
    st->f_ffree   = 1u << 19;
    st->f_namemax = MAX_NAME;
    UNLOCK(fs);
    return 0;
}

/** Kernel gives us a chance to tune connection/config here. */
static void *op_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    UNUSED(conn);
    cfg->kernel_cache = 0;   /* never let the kernel cache plaintext pages */
    cfg->direct_io    = 1;
    return fuse_get_context()->private_data;
}

/** Wipe and free the entire tree on unmount. */
static void op_destroy(void *private_data) {
    fs_t *fs = (fs_t *)private_data;
    if (!fs) return;
    LOCK(fs);
    node_free(fs, fs->root);
    fs->root = NULL;
    UNLOCK(fs);
}

static const struct fuse_operations emramfs_ops = {
    .init     = op_init,
    .destroy  = op_destroy,
    .getattr  = op_getattr,
    .readdir  = op_readdir,
    .create   = op_create,
    .mkdir    = op_mkdir,
    .symlink  = op_symlink,
    .readlink = op_readlink,
    .open     = op_open,
    .read     = op_read,
    .write    = op_write,
    .truncate = op_truncate,
    .unlink   = op_unlink,
    .rmdir    = op_rmdir,
    .rename   = op_rename,
    .chmod    = op_chmod,
    .chown    = op_chown,
    .utimens  = op_utimens,
    .release  = op_release,
    .flush    = op_flush,
    .fsync    = op_fsync,
    .fsyncdir = op_fsyncdir,
    .access   = op_access,
    .statfs   = op_statfs,
};

/* ------------------------------------------------------------------------- */
/*  Command-line handling                                                     */
/* ------------------------------------------------------------------------- */

/*
 * Command-line handling.
 *
 * emramfs parses ITS OWN options with getopt_long and forwards everything it
 * does not recognise (-f, -s, -d, -o ..., the mountpoint) untouched to libfuse.
 * Keeping the two parsers separate avoids sharing ownership of option strings
 * with libfuse, which is a classic source of double-free/invalid-free bugs.
 */

struct options {
    int          show_help;
    int          show_version;
    int          use_passphrase;
    const char  *passphrase_file;
    const char  *cipher;         /* "auto" | "aes" | "xchacha"                */
    long         size_mb;
    int          mlock_all;
    long         shares;         /* number of key shares (>=2)                */
    long         refresh_ms;     /* re-mask interval, ms (0 disables thread)  */
    long         relocate_every; /* relocate once per N re-masks (0 = never)  */
    const char  *log_level;      /* "error" | "info" | "debug" | "trace"      */
    int          enc_names;      /* encrypt component names in memory         */
    int          flat_meta;      /* normalise owner/mode, drop timestamps     */
};

/* Long-option identifiers beyond the printable-ASCII range. */
enum {
    OPT_SIZE = 1000, OPT_CIPHER, OPT_PASSPHRASE, OPT_PASSPHRASE_FILE,
    OPT_SHARES, OPT_REFRESH_MS, OPT_RELOCATE_EVERY, OPT_LOG_LEVEL,
    OPT_MLOCK_ALL, OPT_NO_ENC_NAMES, OPT_FLAT_META
};

static const struct option long_opts[] = {
    { "size",            required_argument, NULL, OPT_SIZE            },
    { "cipher",          required_argument, NULL, OPT_CIPHER          },
    { "passphrase",      no_argument,       NULL, OPT_PASSPHRASE      },
    { "passphrase-file", required_argument, NULL, OPT_PASSPHRASE_FILE },
    { "shares",          required_argument, NULL, OPT_SHARES          },
    { "refresh-ms",      required_argument, NULL, OPT_REFRESH_MS      },
    { "relocate-every",  required_argument, NULL, OPT_RELOCATE_EVERY  },
    { "log-level",       required_argument, NULL, OPT_LOG_LEVEL       },
    { "mlock-all",       no_argument,       NULL, OPT_MLOCK_ALL       },
    { "no-encrypt-names",no_argument,       NULL, OPT_NO_ENC_NAMES    },
    { "flat-metadata",   no_argument,       NULL, OPT_FLAT_META       },
    { "help",            no_argument,       NULL, 'h'                 },
    { "version",         no_argument,       NULL, 'V'                 },
    { NULL,              0,                 NULL, 0                   }
};

static void print_usage(const char *prog) {
    printf(
"emramfs " EMRAMFS_VERSION " - encrypted in-memory RAM filesystem\n"
"\n"
"USAGE:\n"
"    %s [options] <mountpoint>\n"
"\n"
"STORAGE:\n"
"    --size=<MB>            Capacity cap in megabytes (default: %d, max: %d).\n"
"                           The disk never uses more RAM than this.\n"
"\n"
"CRYPTOGRAPHY:\n"
"    --cipher=<name>        AEAD cipher: auto | aes | xchacha (default: auto).\n"
"                           'auto' picks AES-256-GCM when the CPU provides\n"
"                           AES-NI, otherwise XChaCha20-Poly1305.\n"
"    --passphrase           Derive the key from a passphrase read (no echo)\n"
"                           from the terminal, using Argon2id. The default is\n"
"                           a random 256-bit session key, which is stronger\n"
"                           for an ephemeral disk (no offline brute force).\n"
"    --passphrase-file=<p>  Read the passphrase from the first line of a file\n"
"                           (implies --passphrase; useful for automation).\n"
"\n"
"KEY SCATTERING (in-memory key hardening):\n"
"    --shares=<N>           Split the master key into N XOR shares kept in\n"
"                           PROT_NONE pages at scattered addresses\n"
"                           (default: 4, min: 2, max: %u).\n"
"    --refresh-ms=<ms>      Background re-mask interval: every <ms> the shares\n"
"                           are re-randomised (key unchanged, all bytes\n"
"                           change). 0 disables the thread (default: 250).\n"
"    --relocate-every=<N>   Move shares to new addresses once per N re-masks\n"
"                           (0 = never; default: 8).\n"
"\n"
"METADATA HARDENING:\n"
"    --no-encrypt-names     Store file names as plain strings. Faster, but\n"
"                           names become readable in a memory image.\n"
"                           By default names are encrypted and padded.\n"
"    --flat-metadata        Report a fixed owner (0:0), fixed permissions and\n"
"                           zeroed timestamps, so a memory image reveals no\n"
"                           ownership or activity pattern.\n"
"\n"
"MEMORY:\n"
"    --mlock-all            Lock ALL process memory (mlockall), pinning the\n"
"                           whole disk in RAM. Requires a high RLIMIT_MEMLOCK.\n"
"\n"
"DIAGNOSTICS:\n"
"    --log-level=<lvl>      error | info | debug | trace (default: info).\n"
"                           debug/trace are compiled out of release builds;\n"
"                           rebuild with `make debug` to enable them.\n"
"    -h, --help             Show this help and exit.\n"
"    -V, --version          Show version and exit.\n"
"\n"
"FUSE OPTIONS (passed through untouched):\n"
"    -f                     Run in the foreground (used by the systemd unit).\n"
"    -s                     Single-threaded operation.\n"
"    -d                     FUSE debug output.\n"
"    -o allow_other         Let other users access the mount (needs\n"
"                           'user_allow_other' in /etc/fuse.conf).\n"
"    -o default_permissions Enforce permission checks in the kernel.\n"
"\n"
"EXAMPLES:\n"
"    %s --size=512 /mnt/secure\n"
"    %s --size=64 --cipher=xchacha -f /mnt/secure\n"
"    %s --passphrase --shares=8 --refresh-ms=100 -f /mnt/secure\n"
"    %s --flat-metadata --size=128 -o default_permissions /mnt/secure\n"
"    %s --no-encrypt-names --refresh-ms=0 --size=1024 /mnt/secure   # fastest\n"
"\n"
"SECURITY NOTE:\n"
"    Contents are ephemeral and vanish on unmount or reboot. This protects a\n"
"    captured memory image but NOT a live hot-dump taken by whoever controls\n"
"    the hypervisor: while an operation is in flight the key and one 4 KiB\n"
"    plaintext block unavoidably exist in guest RAM. Use hardware memory\n"
"    encryption (AMD SEV-SNP / Intel TDX) if the hypervisor is in your threat\n"
"    model.\n",
        prog, DEFAULT_SIZE_MB, MAX_SIZE_MB, MAX_SHARES,
        prog, prog, prog, prog, prog);
}

/**
 * Strict integer parsing: the whole string must be a number inside [min,max].
 * @return 0 on success, -1 on error (message already logged).
 */
static MUST_CHECK int parse_long(const char *s, const char *what,
                                 long min, long max, long *out) {
    if (unlikely(!s || *s == '\0')) {
        LOG_ERROR("%s: empty value", what);
        return -1;
    }
    errno = 0;
    char *endp = NULL;
    long  v    = strtol(s, &endp, 10);
    if (unlikely(errno == ERANGE)) {
        LOG_ERROR("%s: value out of range: '%s'", what, s);
        return -1;
    }
    if (unlikely(endp == s || *endp != '\0')) {
        LOG_ERROR("%s: not a valid integer: '%s'", what, s);
        return -1;
    }
    if (unlikely(v < min || v > max)) {
        LOG_ERROR("%s: must be between %ld and %ld (got %ld)", what, min, max, v);
        return -1;
    }
    *out = v;
    return 0;
}

/**
 * Parse emramfs' own options, forwarding everything else into @out_args for
 * libfuse.  argv is not modified destructively for FUSE: unrecognised tokens
 * are copied into a fresh fuse_args.
 *
 * @return 0 on success, -1 on a usage error, 1 if the caller should exit 0
 *         (help/version were requested).
 */
static MUST_CHECK int parse_cli(int argc, char *argv[], struct options *opt,
                                struct fuse_args *out_args) {
    /*
     * A leading '-' in optstring hands every non-option argument to us as
     * option character 1, so we can forward positional arguments (the
     * mountpoint) and FUSE flags in their original order.
     */
    static const char *optstring = "-hVfsdo:";

    if (unlikely(fuse_opt_add_arg(out_args, argv[0]) != 0)) return -1;

    optind = 1;
    opterr = 0;          /* we report errors ourselves */
    int c;
    while ((c = getopt_long(argc, argv, optstring, long_opts, NULL)) != -1) {
        switch (c) {
        case OPT_SIZE:
            if (parse_long(optarg, "--size", 1, MAX_SIZE_MB, &opt->size_mb) != 0)
                return -1;
            break;
        case OPT_SHARES:
            if (parse_long(optarg, "--shares", 2, (long)MAX_SHARES,
                           &opt->shares) != 0)
                return -1;
            break;
        case OPT_REFRESH_MS:
            if (parse_long(optarg, "--refresh-ms", 0, 3600000,
                           &opt->refresh_ms) != 0)
                return -1;
            break;
        case OPT_RELOCATE_EVERY:
            if (parse_long(optarg, "--relocate-every", 0, 1000000,
                           &opt->relocate_every) != 0)
                return -1;
            break;
        case OPT_CIPHER:          opt->cipher          = optarg; break;
        case OPT_LOG_LEVEL:       opt->log_level       = optarg; break;
        case OPT_PASSPHRASE:      opt->use_passphrase  = 1;      break;
        case OPT_PASSPHRASE_FILE: opt->passphrase_file = optarg;
                                  opt->use_passphrase  = 1;      break;
        case OPT_MLOCK_ALL:       opt->mlock_all       = 1;      break;
        case OPT_NO_ENC_NAMES:    opt->enc_names       = 0;      break;
        case OPT_FLAT_META:       opt->flat_meta       = 1;      break;
        case 'h':                 opt->show_help       = 1;      return 1;
        case 'V':                 opt->show_version    = 1;      return 1;

        /* FUSE flags we recognise only to forward them verbatim. */
        case 'f': case 's': case 'd': {
            char flag[3] = { '-', (char)c, '\0' };
            if (unlikely(fuse_opt_add_arg(out_args, flag) != 0)) return -1;
            break;
        }
        case 'o':
            if (unlikely(fuse_opt_add_arg(out_args, "-o") != 0)) return -1;
            if (unlikely(fuse_opt_add_arg(out_args, optarg) != 0)) return -1;
            break;

        case 1:   /* positional argument (mountpoint) */
            if (unlikely(fuse_opt_add_arg(out_args, optarg) != 0)) return -1;
            break;

        case '?':
        default:
            if (optopt >= OPT_SIZE || optopt == 0)
                LOG_ERROR("unknown or malformed option (use --help)");
            else
                LOG_ERROR("unknown option '-%c' (use --help)", optopt);
            return -1;
        }
    }
    return 0;
}

/**
 * Read a passphrase from a terminal without echo, or from the first line of
 * a file.  The buffer is caller-provided and should be wiped after use.
 *
 * @return length on success, -1 on error.
 */
static ssize_t read_passphrase(const char *file, char *buf, size_t buflen) {
    if (file) {
        int fd = open(file, O_RDONLY);
        if (fd < 0) return -1;
        ssize_t r = read(fd, buf, buflen - 1);
        close(fd);
        if (r < 0) return -1;
        /* trim at first newline */
        for (ssize_t i = 0; i < r; i++)
            if (buf[i] == '\n' || buf[i] == '\r') { r = i; break; }
        buf[r] = '\0';
        return r;
    }

    struct termios old, no_echo;
    if (tcgetattr(STDIN_FILENO, &old) != 0) return -1;
    no_echo = old;
    no_echo.c_lflag &= (tcflag_t)~ECHO;
    fputs("Passphrase: ", stderr);
    fflush(stderr);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &no_echo);

    ssize_t len = -1;
    if (fgets(buf, (int)buflen, stdin)) {
        len = (ssize_t)strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
    }
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    fputs("\n", stderr);
    return len;
}

/* ------------------------------------------------------------------------- */
/*  Setup helpers                                                             */
/* ------------------------------------------------------------------------- */

/** Choose the AEAD vtable based on the user's request and CPU capability. */
static int select_aead(const char *choice, aead_t *out) {
    bool aes_ok = crypto_aead_aes256gcm_is_available();

    bool want_aes;
    if (!choice || strcmp(choice, "auto") == 0) {
        want_aes = aes_ok;
    } else if (strcmp(choice, "aes") == 0) {
        if (!aes_ok) {
            LOG_ERROR("AES-256-GCM is not available on this CPU; "
                      "use --cipher=xchacha or auto");
            return -1;
        }
        want_aes = true;
    } else if (strcmp(choice, "xchacha") == 0) {
        want_aes = false;
    } else {
        LOG_ERROR("unknown cipher '%s' (expected auto|aes|xchacha)", choice);
        return -1;
    }

    if (want_aes) {
        out->name     = "AES-256-GCM";
        out->keybytes = crypto_aead_aes256gcm_KEYBYTES;
        out->npub     = crypto_aead_aes256gcm_NPUBBYTES;
        out->abytes   = crypto_aead_aes256gcm_ABYTES;
        out->enc      = aes_enc;
        out->dec      = aes_dec;
    } else {
        out->name     = "XChaCha20-Poly1305";
        out->keybytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
        out->npub     = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        out->abytes   = crypto_aead_xchacha20poly1305_ietf_ABYTES;
        out->enc      = xchacha_enc;
        out->dec      = xchacha_dec;
    }
    return 0;
}

/**
 * Derive the 256-bit master key (random session key by default, or Argon2id
 * from a passphrase) into a temporary locked buffer, hand it to the scattered
 * key store, then wipe the temporary.  After this call the assembled key
 * exists nowhere; it is only reconstructed transiently per block operation.
 */
static int setup_key(fs_t *fs, const struct options *opt) {
    unsigned char *master = sodium_malloc(fs->aead.keybytes);
    if (!master) {
        LOG_ERROR("secure memory allocation failed for master key");
        return -1;
    }

    if (!opt->use_passphrase && !opt->passphrase_file) {
        randombytes_buf(master, fs->aead.keybytes);
        LOG_INFO("key: random 256-bit session key");
    } else {
        char pass[512];
        ssize_t plen = read_passphrase(opt->passphrase_file, pass, sizeof pass);
        if (plen < 1) {
            sodium_memzero(pass, sizeof pass);
            sodium_free(master);
            LOG_ERROR("empty or unreadable passphrase");
            return -1;
        }
        unsigned char salt[crypto_pwhash_SALTBYTES];
        randombytes_buf(salt, sizeof salt);

        LOG_DEBUG("deriving key with Argon2id (moderate limits)");
        int r = crypto_pwhash(master, fs->aead.keybytes, pass, (size_t)plen,
                              salt,
                              crypto_pwhash_OPSLIMIT_MODERATE,
                              crypto_pwhash_MEMLIMIT_MODERATE,
                              crypto_pwhash_ALG_ARGON2ID13);
        sodium_memzero(pass, sizeof pass);
        sodium_memzero(salt, sizeof salt);
        if (r != 0) {
            sodium_free(master);
            LOG_ERROR("Argon2id key derivation failed (out of memory?)");
            return -1;
        }
        LOG_INFO("key: derived from passphrase via Argon2id");
    }

    fs->keys = keyshare_new(master, fs->aead.keybytes, (unsigned)opt->shares);
    sodium_memzero(master, fs->aead.keybytes);
    sodium_free(master);
    if (!fs->keys) {
        LOG_ERROR("scattered key store initialisation failed");
        return -1;
    }

    LOG_INFO("key store: %d shares, refresh %d ms, relocate every %d",
             opt->shares, opt->refresh_ms, opt->relocate_every);
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  Environment preflight and argument validation                             */
/* ------------------------------------------------------------------------- */

/**
 * Verify the runtime pieces FUSE needs are present.  Missing /dev/fuse is
 * fatal (nothing can be mounted); a missing fusermount3 helper is only a
 * warning because a root process can mount directly.
 *
 * @return 0 if mounting is possible, -1 otherwise.
 */
static int preflight_checks(void) {
    if (access("/dev/fuse", F_OK) != 0) {
        LOG_ERROR("/dev/fuse is not present — load the kernel module "
                  "('modprobe fuse') and install the 'fuse3' package");
        return -1;
    }
    LOG_DEBUG("/dev/fuse present");

    static const char *helpers[] = {
        "/usr/bin/fusermount3", "/bin/fusermount3", "/usr/local/bin/fusermount3"
    };
    int found = 0;
    for (size_t i = 0; i < sizeof helpers / sizeof helpers[0]; i++) {
        if (access(helpers[i], X_OK) == 0) { found = 1; break; }
    }
    if (!found)
        LOG_INFO("fusermount3 not found in standard paths; mounting will "
                 "require root privileges or the 'fuse3' package");
    else
        LOG_DEBUG("fusermount3 helper present");

    return 0;
}

/**
 * Validate that @mp exists and is a directory usable as a mountpoint.
 * @return 0 on success, -1 with a logged error otherwise.
 */
static int validate_mountpoint(const char *mp) {
    if (!mp) {
        LOG_ERROR("no mountpoint given");
        return -1;
    }
    struct stat st;
    if (stat(mp, &st) != 0) {
        LOG_ERROR("mountpoint '%s' does not exist (create it: mkdir -p %s)",
                  mp, mp);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        LOG_ERROR("mountpoint '%s' is not a directory", mp);
        return -1;
    }
    LOG_DEBUG("mountpoint '%s' validated", mp);
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  main                                                                      */
/* ------------------------------------------------------------------------- */

int main(int argc, char *argv[]) {
    /*
     * Harden the process before doing anything sensitive:
     * PR_SET_DUMPABLE(0) prevents core dumps and non-root ptrace, so neither
     * can be used to scrape the key or plaintext out of us.
     */
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

    /* No arguments at all -> show help and exit successfully. */
    if (argc == 1) {
        print_usage(argv[0]);
        return 0;
    }

    if (unlikely(sodium_init() < 0)) {
        LOG_ERROR("libsodium initialisation failed");
        return 1;
    }

    struct options opt = {
        .cipher         = NULL,      /* defaults applied after parsing */
        .log_level      = NULL,
        .size_mb        = DEFAULT_SIZE_MB,
        .shares         = 4,
        .refresh_ms     = 250,
        .relocate_every = 8,
        .enc_names      = 1,         /* metadata hardening on by default */
        .flat_meta      = 0,
    };

    struct fuse_args args = FUSE_ARGS_INIT(0, NULL);
    int prc = parse_cli(argc, argv, &opt, &args);
    if (prc < 0) {
        fuse_opt_free_args(&args);
        return 1;
    }
    if (prc > 0) {                                  /* --help / --version */
        if (opt.show_version)
            printf("emramfs %s (libsodium %s, FUSE API %d)\n",
                   EMRAMFS_VERSION, sodium_version_string(), FUSE_USE_VERSION);
        else
            print_usage(argv[0]);
        fuse_opt_free_args(&args);
        return 0;
    }

    /* Apply the requested log level as early as possible. */
    if (opt.log_level) {
        log_level_t lvl;
        if (unlikely(parse_log_level(opt.log_level, &lvl) != 0)) {
            LOG_ERROR("invalid --log-level '%s' (expected error|info|debug|trace)",
                      opt.log_level);
            fuse_opt_free_args(&args);
            return 1;
        }
#if !defined(EMRAMFS_DEBUG_BUILD)
        if (lvl > LL_INFO) {
            LOG_INFO("log level '%s' requested, but debug/trace are compiled "
                     "out in release builds; rebuild with `make debug`",
                     opt.log_level);
            lvl = LL_INFO;
        }
#endif
        g_log_level = lvl;
    }
    if (!opt.cipher) opt.cipher = "auto";

    /* Fail early and clearly if the FUSE runtime is missing. */
    if (unlikely(preflight_checks() != 0)) {
        fuse_opt_free_args(&args);
        return 1;
    }

    /*
     * Ask libfuse itself for the mountpoint instead of scanning argv by hand:
     * only libfuse knows the full option grammar.  We parse a throwaway copy
     * so that `args` reaches fuse_main() untouched.
     */
    struct fuse_args probe = FUSE_ARGS_INIT(0, NULL);
    for (int i = 0; i < args.argc; i++) {
        if (unlikely(fuse_opt_add_arg(&probe, args.argv[i]) != 0)) {
            LOG_ERROR("out of memory while inspecting arguments");
            fuse_opt_free_args(&probe);
            fuse_opt_free_args(&args);
            return 1;
        }
    }
    struct fuse_cmdline_opts copts;
    memset(&copts, 0, sizeof copts);
    if (unlikely(fuse_parse_cmdline(&probe, &copts) != 0)) {
        LOG_ERROR("failed to parse FUSE options (use --help)");
        fuse_opt_free_args(&probe);
        fuse_opt_free_args(&args);
        return 1;
    }
    int mp_ok = (validate_mountpoint(copts.mountpoint) == 0);
    free(copts.mountpoint);
    fuse_opt_free_args(&probe);
    if (!mp_ok) {
        fuse_opt_free_args(&args);
        return 1;
    }

    LOG_INFO("hardware AES-NI: %s (libsodium %s)",
             crypto_aead_aes256gcm_is_available() ? "yes" : "no",
             sodium_version_string());

    /* Allocate and initialise the filesystem context. */
    fs_t *fs = calloc(1, sizeof(*fs));
    if (unlikely(!fs)) {
        LOG_ERROR("calloc failed: %s", strerror(errno));
        fuse_opt_free_args(&args);
        return 1;
    }

    if (unlikely(select_aead(opt.cipher, &fs->aead) != 0)) {
        free(fs);
        fuse_opt_free_args(&args);
        return 1;
    }
    LOG_INFO("cipher: %s", fs->aead.name);

    pthread_mutex_init(&fs->lock, NULL);
    fs->next_id   = 1;
    fs->max       = (size_t)opt.size_mb * 1024u * 1024u;
    fs->enc_names = (opt.enc_names != 0);
    fs->flat_meta = (opt.flat_meta != 0);

    /* Secure buffers: guard pages + mlock + wipe-on-free, courtesy libsodium. */
    fs->keybuf  = sodium_malloc(fs->aead.keybytes);
    fs->scratch = sodium_malloc(BLOCK_SIZE);
    if (unlikely(!fs->keybuf || !fs->scratch)) {
        LOG_ERROR("secure memory allocation failed");
        goto fail;
    }

    if (opt.mlock_all) {
        if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0)
            LOG_INFO("mlockall failed (%s); raise RLIMIT_MEMLOCK",
                     strerror(errno));
        else
            LOG_DEBUG("mlockall active (all pages pinned)");
    }

    if (unlikely(setup_key(fs, &opt) != 0)) goto fail;

    /* Root directory: created with the key held just for this call. */
    if (unlikely(key_acquire(fs) != 0)) {
        LOG_ERROR("cannot assemble key to create the root directory");
        goto fail;
    }
    fs->root = node_new(fs, fs->keybuf, "/", S_IFDIR | 0700);
    key_release(fs);
    if (unlikely(!fs->root)) {
        LOG_ERROR("cannot create root node");
        goto fail;
    }
    if (fs->flat_meta) {
        fs->root->uid = 0;
        fs->root->gid = 0;
    } else {
        fs->root->uid = getuid();
        fs->root->gid = getgid();
    }

    /*
     * Start the background re-mask / relocate thread only once every buffer it
     * touches exists, so it can never race with initialisation.
     */
    if (opt.refresh_ms > 0) {
        if (keyshare_start_refresher(fs->keys, (unsigned)opt.refresh_ms,
                                     (unsigned)opt.relocate_every) != 0)
            LOG_INFO("could not start key refresher thread");
        else
            LOG_DEBUG("key refresher thread started (%ld ms, relocate every %ld)",
                      opt.refresh_ms, opt.relocate_every);
    } else {
        LOG_DEBUG("key refresher disabled (--refresh-ms=0)");
    }

    LOG_INFO("capacity: %ld MiB, block size: %u bytes", opt.size_mb, BLOCK_SIZE);
    LOG_INFO("metadata: names %s, %s",
             fs->enc_names ? "encrypted" : "PLAINTEXT",
             fs->flat_meta ? "owner/mode normalised, timestamps disabled"
                           : "owner/mode/timestamps recorded");
    LOG_INFO("emramfs %s starting", EMRAMFS_VERSION);

    int rc = fuse_main(args.argc, args.argv, &emramfs_ops, fs);
    LOG_INFO("fuse_main returned %d; cleaning up", rc);

    /* Cleanup (op_destroy already wiped the tree on a clean unmount). */
    fuse_opt_free_args(&args);
    keyshare_free(fs->keys);   /* stops refresher, wipes + frees all shares */
    if (fs->keybuf)  { sodium_memzero(fs->keybuf, fs->aead.keybytes);
                       sodium_free(fs->keybuf); }
    if (fs->scratch) { sodium_memzero(fs->scratch, BLOCK_SIZE);
                       sodium_free(fs->scratch); }
    pthread_mutex_destroy(&fs->lock);
    free(fs);
    return rc;

fail:
    keyshare_free(fs->keys);
    if (fs->keybuf)  sodium_free(fs->keybuf);
    if (fs->scratch) sodium_free(fs->scratch);
    pthread_mutex_destroy(&fs->lock);
    fuse_opt_free_args(&args);
    free(fs);
    return 1;
}

/* ========================================================================= */
/*  Scattered key store — implementation (moved verbatim from keyshare.c)    */
/* ========================================================================= */

/* ------------------------------------------------------------------------- */
/*  Internal state                                                            */
/* ------------------------------------------------------------------------- */

struct keyshare {
    size_t          keylen;        /* bytes per share (== key length)         */
    unsigned        n;             /* number of shares                        */
    unsigned char **share;         /* n pointers to sodium_malloc'd buffers   */

    pthread_mutex_t lock;          /* guards shares + protection state        */

    /* Background refresher */
    pthread_t       thread;
    pthread_cond_t  cv;            /* monotonic; used for responsive shutdown */
    bool            cv_ready;      /* cv successfully initialised             */
    int             running;       /* 1 while the refresher thread is active  */
    unsigned        period_ms;
    unsigned        relocate_every;
    unsigned        tick;
};

/* ------------------------------------------------------------------------- */
/*  Small helpers                                                             */
/* ------------------------------------------------------------------------- */

/** XOR @len bytes of @src into @dst. */
static void xor_into(unsigned char *dst, const unsigned char *src, size_t len) {
    for (size_t i = 0; i < len; i++) dst[i] ^= src[i];
}

/** Make every share readable (for reconstruct/remask/relocate reads). */
static void shares_readonly(keyshare_t *ks) {
    for (unsigned i = 0; i < ks->n; i++)
        sodium_mprotect_readonly(ks->share[i]);
}

/** Make every share writable (for remask). */
static void shares_readwrite(keyshare_t *ks) {
    for (unsigned i = 0; i < ks->n; i++)
        sodium_mprotect_readwrite(ks->share[i]);
}

/** Return every share to the inaccessible idle state. */
static void shares_noaccess(keyshare_t *ks) {
    for (unsigned i = 0; i < ks->n; i++)
        sodium_mprotect_noaccess(ks->share[i]);
}

/* ------------------------------------------------------------------------- */
/*  Construction / destruction                                                */
/* ------------------------------------------------------------------------- */

keyshare_t *keyshare_new(const unsigned char *master, size_t keylen,
                         unsigned nshares) {
    if (!master || keylen == 0 || nshares < 2) return NULL;

    keyshare_t *ks = calloc(1, sizeof(*ks));
    if (!ks) return NULL;

    ks->keylen = keylen;
    ks->n      = nshares;
    ks->share  = calloc(nshares, sizeof(*ks->share));
    if (!ks->share) { free(ks); return NULL; }

    for (unsigned i = 0; i < nshares; i++) {
        ks->share[i] = sodium_malloc(keylen);
        if (!ks->share[i]) { keyshare_free(ks); return NULL; }
    }

    /*
     * Initialise shares so that XOR(shares) == master:
     *   shares[0..n-2] = random
     *   shares[n-1]    = master XOR shares[0] XOR ... XOR shares[n-2]
     */
    for (unsigned i = 0; i + 1 < nshares; i++)
        randombytes_buf(ks->share[i], keylen);

    unsigned char *last = ks->share[nshares - 1];
    memcpy(last, master, keylen);
    for (unsigned i = 0; i + 1 < nshares; i++)
        xor_into(last, ks->share[i], keylen);

    if (pthread_mutex_init(&ks->lock, NULL) != 0) { keyshare_free(ks); return NULL; }

    /*
     * The refresher sleeps on this condvar with a deadline.  Bind it to
     * CLOCK_MONOTONIC so that wall-clock jumps (NTP steps, manual date
     * changes) cannot stretch or shorten the re-mask interval.
     */
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) { keyshare_free(ks); return NULL; }
    (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    int cv_rc = pthread_cond_init(&ks->cv, &cattr);
    pthread_condattr_destroy(&cattr);
    if (cv_rc != 0) { keyshare_free(ks); return NULL; }
    ks->cv_ready = true;

    shares_noaccess(ks);   /* idle = inaccessible */
    return ks;
}

void keyshare_free(keyshare_t *ks) {
    if (!ks) return;
    keyshare_stop_refresher(ks);
    if (ks->share) {
        for (unsigned i = 0; i < ks->n; i++)
            if (ks->share[i]) {
                sodium_mprotect_readwrite(ks->share[i]);
                sodium_free(ks->share[i]);   /* wiped on free */
            }
        free(ks->share);
    }
    pthread_mutex_destroy(&ks->lock);
    if (ks->cv_ready) pthread_cond_destroy(&ks->cv);
    free(ks);
}

/* ------------------------------------------------------------------------- */
/*  Reconstruct                                                               */
/* ------------------------------------------------------------------------- */

int keyshare_reconstruct(keyshare_t *ks, unsigned char *out) {
    if (!ks || !out) return -1;
    pthread_mutex_lock(&ks->lock);

    shares_readonly(ks);
    memcpy(out, ks->share[0], ks->keylen);
    for (unsigned i = 1; i < ks->n; i++)
        xor_into(out, ks->share[i], ks->keylen);
    shares_noaccess(ks);

    pthread_mutex_unlock(&ks->lock);
    return 0;
}

/* ------------------------------------------------------------------------- */
/*  Re-mask (invariant-preserving refresh)                                    */
/* ------------------------------------------------------------------------- */

/**
 * Apply a "path" of random masks r_0..r_{n-2}:
 *   share[0]   ^= r_0
 *   share[k]   ^= r_{k-1} ^ r_k      (1 <= k <= n-2)
 *   share[n-1] ^= r_{n-2}
 * Each r appears in exactly two shares, so the XOR sum (the key) is unchanged,
 * while every share's bytes change.
 */
void keyshare_remask(keyshare_t *ks) {
    if (!ks || ks->n < 2) return;

    unsigned char *r_prev = sodium_malloc(ks->keylen);
    unsigned char *r_cur  = sodium_malloc(ks->keylen);
    if (unlikely(!r_prev || !r_cur)) {
        if (r_prev) sodium_free(r_prev);
        if (r_cur)  sodium_free(r_cur);
        /* Not fatal: the shares simply keep their current masking this round. */
        LOG_INFO("key re-mask skipped (secure memory exhausted)");
        return;
    }

    pthread_mutex_lock(&ks->lock);
    shares_readwrite(ks);

    /* First share gets r_0. */
    randombytes_buf(r_prev, ks->keylen);
    xor_into(ks->share[0], r_prev, ks->keylen);

    /* Middle shares get r_{k-1} ^ r_k. */
    for (unsigned k = 1; k + 1 < ks->n; k++) {
        randombytes_buf(r_cur, ks->keylen);
        xor_into(ks->share[k], r_prev, ks->keylen);
        xor_into(ks->share[k], r_cur,  ks->keylen);
        memcpy(r_prev, r_cur, ks->keylen);
    }

    /* Last share closes the path with r_{n-2}. */
    xor_into(ks->share[ks->n - 1], r_prev, ks->keylen);

    shares_noaccess(ks);
    pthread_mutex_unlock(&ks->lock);

    sodium_memzero(r_prev, ks->keylen);
    sodium_memzero(r_cur,  ks->keylen);
    sodium_free(r_prev);
    sodium_free(r_cur);
}

/* ------------------------------------------------------------------------- */
/*  Relocate (change addresses)                                               */
/* ------------------------------------------------------------------------- */

int keyshare_relocate(keyshare_t *ks) {
    if (!ks) return -1;
    int rc = 0;
    pthread_mutex_lock(&ks->lock);

    for (unsigned i = 0; i < ks->n; i++) {
        unsigned char *neu = sodium_malloc(ks->keylen);
        if (!neu) { rc = -1; break; }          /* keep old share on failure */
        sodium_mprotect_readonly(ks->share[i]);
        memcpy(neu, ks->share[i], ks->keylen);
        sodium_mprotect_readwrite(ks->share[i]);
        sodium_free(ks->share[i]);             /* wiped */
        sodium_mprotect_noaccess(neu);
        ks->share[i] = neu;
    }

    pthread_mutex_unlock(&ks->lock);
    /* Fresh masks on the new pages so the copied bytes don't persist. */
    keyshare_remask(ks);
    return rc;
}

/* ------------------------------------------------------------------------- */
/*  Background refresher                                                       */
/* ------------------------------------------------------------------------- */

/** Add @ms milliseconds to a timespec. */
static void ts_add_ms(struct timespec *ts, unsigned ms) {
    ts->tv_sec  += ms / 1000u;
    ts->tv_nsec += (long)(ms % 1000u) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) { ts->tv_sec += 1; ts->tv_nsec -= 1000000000L; }
}

static void *refresher_main(void *arg) {
    keyshare_t *ks = (keyshare_t *)arg;

    pthread_mutex_lock(&ks->lock);
    while (ks->running) {
        struct timespec deadline;
        clock_gettime(CLOCK_MONOTONIC, &deadline);   /* matches the condattr */
        ts_add_ms(&deadline, ks->period_ms);

        /* Sleep until the deadline or until asked to stop. */
        while (ks->running) {
            int w = pthread_cond_timedwait(&ks->cv, &ks->lock, &deadline);
            if (w == ETIMEDOUT) break;
        }
        if (!ks->running) break;

        unsigned tick = ++ks->tick;
        pthread_mutex_unlock(&ks->lock);

        /* Do the actual work without holding the lock across the whole op;
         * remask/relocate take the lock themselves. */
        keyshare_remask(ks);
        if (ks->relocate_every && (tick % ks->relocate_every == 0)) {
            if (keyshare_relocate(ks) != 0)
                LOG_INFO("key share relocation skipped (out of secure memory); "
                         "the key remains valid");
        }

        pthread_mutex_lock(&ks->lock);
    }
    pthread_mutex_unlock(&ks->lock);
    return NULL;
}

int keyshare_start_refresher(keyshare_t *ks, unsigned period_ms,
                             unsigned relocate_every) {
    if (!ks || period_ms == 0) return -1;

    pthread_mutex_lock(&ks->lock);
    if (ks->running) { pthread_mutex_unlock(&ks->lock); return 0; }
    ks->period_ms      = period_ms;
    ks->relocate_every = relocate_every;
    ks->running        = 1;
    pthread_mutex_unlock(&ks->lock);

    if (pthread_create(&ks->thread, NULL, refresher_main, ks) != 0) {
        pthread_mutex_lock(&ks->lock);
        ks->running = 0;
        pthread_mutex_unlock(&ks->lock);
        return -1;
    }
    return 0;
}

void keyshare_stop_refresher(keyshare_t *ks) {
    if (!ks) return;
    pthread_mutex_lock(&ks->lock);
    if (!ks->running) { pthread_mutex_unlock(&ks->lock); return; }
    ks->running = 0;
    pthread_cond_broadcast(&ks->cv);
    pthread_mutex_unlock(&ks->lock);
    pthread_join(ks->thread, NULL);
}
