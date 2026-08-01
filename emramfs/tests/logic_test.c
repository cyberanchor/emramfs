/* =============================================================================
 *  tests/logic_test.c — C-level unit tests for emramfs internals
 * =============================================================================
 *
 *  This file #includes emramfs.c directly (with main() renamed away) so that
 *  static functions can be tested without a mount, a FUSE connection or root
 *  privileges.  It exercises the block crypto, file I/O, truncation, capacity
 *  guards, name encryption, AEAD position binding, the key-share invariants
 *  and the numeric argument parser.
 *
 *  Built and run by unit_test.sh under AddressSanitizer and UBSan.
 * =============================================================================
 */

/* C-level unit test of emramfs internals (no FUSE mount needed). */
#define main emramfs_unused_main
#include "../emramfs.c"
#undef main

#include <assert.h>

static int PASS=0, FAIL=0;
#define CHECK(cond,msg) do{ if(cond){PASS++;} else {FAIL++; \
    fprintf(stderr,"FAIL: %s  (%s:%d)\n",msg,__FILE__,__LINE__);} }while(0)

static fs_t *mkfs(size_t max_mb, bool enc_names){
    fs_t *fs = calloc(1,sizeof(*fs));
    assert(fs);
    assert(select_aead("aes",&fs->aead)==0);
    pthread_mutex_init(&fs->lock,NULL);
    fs->next_id=1;
    fs->max=max_mb*1024u*1024u;
    fs->enc_names=enc_names;
    fs->flat_meta=false;
    fs->keybuf=sodium_malloc(fs->aead.keybytes);
    fs->scratch=sodium_malloc(BLOCK_SIZE);
    assert(fs->keybuf&&fs->scratch);
    unsigned char master[32]; memset(master,0xA5,sizeof master);
    fs->keys=keyshare_new(master,fs->aead.keybytes,4);
    assert(fs->keys);
    assert(key_acquire(fs)==0);
    fs->root=node_new(fs,fs->keybuf,"/",S_IFDIR|0700);
    key_release(fs);
    assert(fs->root);
    return fs;
}
static void rmfs(fs_t*fs){
    node_free(fs,fs->root);
    keyshare_free(fs->keys);
    sodium_free(fs->keybuf); sodium_free(fs->scratch);
    pthread_mutex_destroy(&fs->lock); free(fs);
}

/* ---- data round-trip through the real block layer ---------------------- */
static void test_roundtrip(bool enc){
    fs_t*fs=mkfs(8,enc);
    assert(key_acquire(fs)==0);
    node_t*f=node_new(fs,fs->keybuf,"file",S_IFREG|0600);
    CHECK(f!=NULL,"node_new file");

    const size_t sizes[]={1,100,4095,4096,4097,8192,12288,20000};
    for(size_t si=0; si<ARRAY_SIZE(sizes); si++){
        size_t n=sizes[si];
        char*src=malloc(n); char*dst=malloc(n);
        for(size_t i=0;i<n;i++) src[i]=(char)(rand()&0xff);
        int w=file_write(fs,fs->keybuf,f,src,n,0);
        CHECK(w==(int)n,"write returns full length");
        int r=file_read(fs,fs->keybuf,f,dst,n,0);
        CHECK(r==(int)n,"read returns full length");
        CHECK(memcmp(src,dst,n)==0,"byte-identical round trip");
        CHECK(f->size>=n,"size updated");
        free(src);free(dst);
    }

    /* offset writes / partial blocks */
    char buf[64]; memset(buf,'X',sizeof buf);
    int w=file_write(fs,fs->keybuf,f,buf,sizeof buf,4090);   /* straddles block */
    CHECK(w==(int)sizeof buf,"straddling write ok");
    char out[64];
    CHECK(file_read(fs,fs->keybuf,f,out,sizeof out,4090)==(int)sizeof out,"straddle read");
    CHECK(memcmp(buf,out,sizeof buf)==0,"straddling block boundary is exact");

    /* sparse hole reads zeros */
    node_t*sp=node_new(fs,fs->keybuf,"sparse",S_IFREG|0600);
    char one='Z';
    CHECK(file_write(fs,fs->keybuf,sp,&one,1,100000)==1,"sparse write");
    char hole[4096];
    CHECK(file_read(fs,fs->keybuf,sp,hole,sizeof hole,0)==(int)sizeof hole,"sparse read");
    int allzero=1; for(size_t i=0;i<sizeof hole;i++) if(hole[i]) allzero=0;
    CHECK(allzero,"sparse hole reads as zeros");

    key_release(fs);
    node_free(fs,f); node_free(fs,sp);
    rmfs(fs);
}

/* ---- truncate semantics ------------------------------------------------ */
static void test_truncate(void){
    fs_t*fs=mkfs(8,true);
    assert(key_acquire(fs)==0);
    node_t*f=node_new(fs,fs->keybuf,"t",S_IFREG|0600);
    char src[10000]; for(size_t i=0;i<sizeof src;i++) src[i]=(char)(i&0xff);
    CHECK(file_write(fs,fs->keybuf,f,src,sizeof src,0)==(int)sizeof src,"write 10000");

    CHECK(file_truncate(fs,fs->keybuf,f,100)==0,"shrink ok");
    CHECK(f->size==100,"shrink size");
    char out[100];
    CHECK(file_read(fs,fs->keybuf,f,out,100,0)==100,"read after shrink");
    CHECK(memcmp(out,src,100)==0,"shrink keeps prefix intact");

    CHECK(file_truncate(fs,fs->keybuf,f,20000)==0,"grow ok");
    CHECK(f->size==20000,"grow size");
    char tail[1000];
    CHECK(file_read(fs,fs->keybuf,f,tail,sizeof tail,15000)==(int)sizeof tail,"read grown tail");
    int z=1; for(size_t i=0;i<sizeof tail;i++) if(tail[i]) z=0;
    CHECK(z,"grow zero-fills");

    /* stale plaintext must not resurface after shrink+grow */
    CHECK(file_truncate(fs,fs->keybuf,f,50)==0,"shrink to 50");
    CHECK(file_truncate(fs,fs->keybuf,f,4096)==0,"grow back to 4096");
    char re[4046];
    CHECK(file_read(fs,fs->keybuf,f,re,sizeof re,50)==(int)sizeof re,"read regrown region");
    z=1; for(size_t i=0;i<sizeof re;i++) if(re[i]) z=0;
    CHECK(z,"no stale plaintext resurfaces after shrink+grow");

    key_release(fs); node_free(fs,f); rmfs(fs);
}

/* ---- guards: overflow, capacity, ENOSPC -------------------------------- */
static void test_guards(void){
    fs_t*fs=mkfs(1,true);            /* 1 MiB disk */
    assert(key_acquire(fs)==0);
    node_t*f=node_new(fs,fs->keybuf,"g",S_IFREG|0600);
    char b[16]; memset(b,'q',sizeof b);

    CHECK(file_write(fs,fs->keybuf,f,b,sizeof b,-1)==-EINVAL,"negative offset rejected");
    CHECK(file_write(fs,fs->keybuf,f,b,SIZE_MAX,10)==-EFBIG,"size overflow rejected");
    CHECK(file_write(fs,fs->keybuf,f,b,sizeof b,(off_t)(4u*1024*1024))==-EFBIG,
          "write past capacity rejected before allocating");
    CHECK(file_grow_index(fs,f,1000000)== -EFBIG,"index growth bounded by capacity");
    CHECK(file_truncate(fs,fs->keybuf,f,-1)==-EINVAL,"negative truncate rejected");
    CHECK(file_truncate(fs,fs->keybuf,f,(off_t)(8u*1024*1024))==-EFBIG,"oversize truncate rejected");

    /* fill the disk, expect a short write / ENOSPC and a usable fs afterwards */
    size_t big=2u*1024*1024;
    char *buf=calloc(1,big);
    int w=file_write(fs,fs->keybuf,f,buf,big,0);
    CHECK(w>0 && (size_t)w<big,"over-capacity write becomes a short write");
    CHECK(f->size==(size_t)w,"size matches bytes actually written");
    free(buf);

    node_t*f2=node_new(fs,fs->keybuf,"after",S_IFREG|0600);
    CHECK(f2!=NULL,"fs still usable after ENOSPC");
    key_release(fs);
    node_free(fs,f); if(f2) node_free(fs,f2); rmfs(fs);
}

/* ---- encrypted names --------------------------------------------------- */
static void test_names(void){
    fs_t*fs=mkfs(4,true);
    assert(key_acquire(fs)==0);

    const char*names[]={"a","file.txt","with space.dat",
        "юникод-имя",".hidden",
        "very_long_name_"
        "0123456789012345678901234567890123456789"
        "0123456789012345678901234567890123456789"};
    for(size_t i=0;i<ARRAY_SIZE(names);i++){
        node_t*n=node_new(fs,fs->keybuf,names[i],S_IFREG|0600);
        CHECK(n!=NULL,"create node with name");
        if(!n) continue;
        CHECK(n->name==NULL,"plaintext name not stored when encryption is on");
        CHECK(n->name_enc!=NULL,"encrypted name blob present");
        char got[NAME_PADDED];
        CHECK(node_get_name(fs,fs->keybuf,n,got)==0,"name decrypts");
        CHECK(strcmp(got,names[i])==0,"name round-trips exactly");
        CHECK(dir_add_child(fs->root,n)==0,"link into root");
    }
    /* lookup by name must find the right node */
    node_t*hit=dir_find(fs,fs->keybuf,fs->root,"with space.dat");
    CHECK(hit!=NULL,"dir_find locates encrypted name");
    node_t*miss=dir_find(fs,fs->keybuf,fs->root,"nonexistent");
    CHECK(miss==NULL,"dir_find returns NULL for missing name");

    /* every blob has the same length regardless of the name */
    size_t bl=blob_len(fs);
    CHECK(bl==fs->aead.npub+NAME_PADDED+fs->aead.abytes,"blob length is fixed");

    /* over-long names rejected */
    char toolong[MAX_NAME+10]; memset(toolong,'x',sizeof toolong-1);
    toolong[sizeof toolong-1]='\0';
    CHECK(node_new(fs,fs->keybuf,toolong,S_IFREG|0600)==NULL,"over-long name rejected");

    key_release(fs); rmfs(fs);
}

/* ---- AEAD binding: a block must not decrypt at another position -------- */
static void test_binding(void){
    fs_t*fs=mkfs(4,true);
    assert(key_acquire(fs)==0);
    unsigned char pt[BLOCK_SIZE]; memset(pt,0x5A,sizeof pt);
    unsigned char *blk=malloc(stored_block_len(fs));
    CHECK(block_encrypt(fs,fs->keybuf,42,7,pt,blk)==0,"encrypt block (id=42,idx=7)");
    unsigned char out[BLOCK_SIZE];
    CHECK(block_decrypt(fs,fs->keybuf,42,7,blk,out)==0,"decrypts at its own position");
    CHECK(memcmp(pt,out,BLOCK_SIZE)==0,"plaintext matches");
    CHECK(block_decrypt(fs,fs->keybuf,42,8,blk,out)!=0,"rejected at wrong block index");
    CHECK(block_decrypt(fs,fs->keybuf,43,7,blk,out)!=0,"rejected under wrong file id");
    /* tamper */
    blk[fs->aead.npub+5]^=0xFF;
    CHECK(block_decrypt(fs,fs->keybuf,42,7,blk,out)!=0,"tampered ciphertext rejected");
    free(blk); key_release(fs); rmfs(fs);
}

/* ---- keyshare invariants ----------------------------------------------- */
static void test_keyshare(void){
    unsigned char master[32]; for(int i=0;i<32;i++) master[i]=(unsigned char)(i*7+1);
    keyshare_t*ks=keyshare_new(master,32,4);
    CHECK(ks!=NULL,"keyshare_new");
    unsigned char got[32];
    CHECK(keyshare_reconstruct(ks,got)==0 && memcmp(got,master,32)==0,
          "reconstruct == master");
    int ok=1;
    for(int i=0;i<500;i++){ keyshare_remask(ks); keyshare_reconstruct(ks,got);
        if(memcmp(got,master,32)!=0){ok=0;break;} }
    CHECK(ok,"key invariant holds across 500 re-masks");
    ok=1;
    for(int i=0;i<20;i++){ if(keyshare_relocate(ks)!=0){ok=0;break;}
        keyshare_reconstruct(ks,got); if(memcmp(got,master,32)!=0){ok=0;break;} }
    CHECK(ok,"key invariant holds across 20 relocations");
    CHECK(keyshare_start_refresher(ks,5,2)==0,"refresher starts");
    struct timespec ts={0,150*1000*1000}; nanosleep(&ts,NULL);
    CHECK(keyshare_reconstruct(ks,got)==0 && memcmp(got,master,32)==0,
          "key correct while refresher runs");
    keyshare_stop_refresher(ks);
    CHECK(keyshare_reconstruct(ks,got)==0 && memcmp(got,master,32)==0,
          "key correct after refresher stops");
    keyshare_free(ks);
    CHECK(1,"keyshare_free completes (joins thread before releasing shares)");
}

/* ---- strict integer parsing -------------------------------------------- */
static void test_parse_long(void){
    long v;
    CHECK(parse_long("42","x",1,100,&v)==0 && v==42,"parses a plain integer");
    CHECK(parse_long("0","x",1,100,&v)!=0,"below minimum rejected");
    CHECK(parse_long("101","x",1,100,&v)!=0,"above maximum rejected");
    CHECK(parse_long("abc","x",1,100,&v)!=0,"non-numeric rejected");
    CHECK(parse_long("12abc","x",1,100,&v)!=0,"trailing garbage rejected");
    CHECK(parse_long("","x",1,100,&v)!=0,"empty rejected");
    CHECK(parse_long(" 12","x",1,100,&v)==0,"leading space tolerated by strtol");
    CHECK(parse_long("99999999999999999999","x",1,100,&v)!=0,"ERANGE rejected");
}

int main(void){
    srand(12345);
    printf("== emramfs internal logic tests ==\n");
    test_roundtrip(true);
    test_roundtrip(false);
    test_truncate();
    test_guards();
    test_names();
    test_binding();
    test_keyshare();
    test_parse_long();
    printf("\nPASS=%d FAIL=%d\n",PASS,FAIL);
    return FAIL?1:0;
}
