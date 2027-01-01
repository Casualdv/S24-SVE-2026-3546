#include "bundle_expected.h"
#include "lzma_dec.h"
#include "../loader_profile.h"

/* Build-time safety mode:
   0=probe (default), 1=read-only verify, 2=apply, 3=read-only OTP probe. */
#ifndef LOADER_MODE
#define LOADER_MODE 0
#endif

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

#define MAGIC 0x42333541U
#define PIT_MAGIC 0x12349876U
#define PIT_HEADER 0x1CU
#define PIT_ENTRY 0x84U
#define PIT_TRAILER 0x310U
#define PIT_SHIFT 12U
#define CHUNK 0x100000U
#ifndef OTP_SMC_ID
#define OTP_SMC_ID 0xC2001014U
#endif
#ifndef OTP_KEY2_WRITE
#define OTP_KEY2_WRITE 0x16U
#endif
#ifndef OTP_KEY2_USE
#define OTP_KEY2_USE 0x17U
#endif
/* KEY2 read/check selectors; 0x100/0x101 are the factory KEY1 commands. */
#ifndef OTP_KEY2_CHECK
#define OTP_KEY2_CHECK 0x114U
#endif
#ifndef OTP_KEY2_USE_READ
#define OTP_KEY2_USE_READ 0x115U
#endif
#ifndef OTP_KEY2_NOT_PROGRAMMED
#define OTP_KEY2_NOT_PROGRAMMED 0xD5D30214U
#endif
#ifndef OTP_KEY2_INVALID_KEY
#define OTP_KEY2_INVALID_KEY 0xD5D30213U
#endif
#ifndef OTP_KEY2_STRUCT_SIZE
#define OTP_KEY2_STRUCT_SIZE 0xA0U
#endif
#define SMC_OTP_CONTROL OTP_SMC_ID
#define OTP_WRITE_KEY2 OTP_KEY2_WRITE
#define OTP_USE_KEY2 OTP_KEY2_USE
#define OTP_KEY2_CRC 0x8C53BDC3U
#define WHITE 0xFFFFFFU
#define GREEN 0x40FF40U
#define RED 0xFF3030U

#define bread ((int (*)(void *, int, u32, u32))BLK_BREAD)
#define bwrite ((int (*)(const void *, int, u32, u32))BLK_BWRITE)
#define sha256 ((int (*)(const void *, u32, void *))SHA256)
#ifndef LOADER_TAKEOVER_V2
#define send_response ((u32 (*)(void *, u32))SEND_CALLBACK_DEFAULT)
#endif
#define screen_cursor ((u32 (*)(void))SCREEN_CURSOR)
#define screen_printf ((void (*)(u32, u32, u32, u32, const char *, ...))SCREEN_PRINTF)
#define display_update ((void (*)(void))DISPLAY_UPDATE)

#define bundle_start ((const u8 *)BUNDLE_ADDRESS)

struct header {
    u32 magic;
    u16 version;
    u16 header_size;
    u32 total_size;
    u32 count;
    u32 entry_size;
    u32 data_offset;
    u32 pit_index;
    u32 dictionary_size;
    u8 hash[32];
} __attribute__((packed));

struct entry {
    char file[32];
    u32 offset;
    u32 packed_size;
    u32 raw_size;
    u32 flags;
    u8 hash[32];
    u8 reserved[48];
} __attribute__((packed));

struct pit_entry {
    u32 binary_type;
    u32 device_type;
    u32 identifier;
    u32 attributes;
    u32 update_attributes;
    u32 block_start;
    u32 block_count;
    u32 lun;
    u32 reserved;
    char name[32];
    char flash_file[32];
    char fota_file[32];
} __attribute__((packed));

struct otp_data {
    u8 key[128];
    u32 key_len;
    u32 checksum;
    u64 reserved[3];
} __attribute__((packed, aligned(64)));

static int same32(const void *left, const void *right)
{
    const volatile u8 *a = left;
    const volatile u8 *b = right;
    u8 value = 0;
    for (u32 index = 0; index != 32; ++index)
        value |= a[index] ^ b[index];
    return !value;
}

static void cache(void *pointer, u32 size)
{
    u64 ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    u64 line = 4ULL << ((ctr >> 16) & 15);
    u64 end = (u64)pointer + size;
    u64 address = (u64)pointer & -line;
    while (address < end) {
        __asm__ volatile("dc civac, %0" : : "r"(address) : "memory");
        address += line;
    }
    __asm__ volatile("dsb sy\nisb" : : : "memory");
}

__attribute__((noinline)) static void show(u32 *line, u32 color, const char *text)
{
    screen_printf(20, *line, color, 0, text);
    display_update();
    *line += 32;
}

#if LOADER_MODE == 2 || LOADER_MODE == 3
__attribute__((used, noinline, section(".text.keep")))
static u64 otp_smc(u64 selector, u64 argument, u64 *value)
{
    register u64 x0 __asm__("x0") = SMC_OTP_CONTROL;
    register u64 x1 __asm__("x1") = selector;
    register u64 x2 __asm__("x2") = argument;
    register u64 x3 __asm__("x3") = 0;
    __asm__ volatile("smc 0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     : : "memory");
    u64 out = x2;
    if (value)
        *value = out;
    return x0;
}

static const u8 key2[32] __attribute__((aligned(64))) = {
    0x43, 0xC8, 0x8A, 0xB6, 0xAA, 0x58, 0x35, 0xC0,
    0x03, 0x72, 0xEA, 0x35, 0x15, 0x47, 0x8B, 0x06,
    0x55, 0x85, 0x4B, 0x69, 0x38, 0xC9, 0x82, 0x61,
    0x02, 0xE3, 0x31, 0x39, 0xD5, 0x15, 0xB6, 0x12,
};

static void prepare_otp(struct otp_data *data)
{
    u8 *bytes = (void *)data;
    for (u32 index = 0; index != sizeof(*data); ++index)
        bytes[index] = 0;
    for (u32 index = 0; index != sizeof(key2); ++index)
        data->key[index] = key2[index];
    data->key_len = sizeof(key2);
    data->checksum = OTP_KEY2_CRC;
    cache(data, sizeof(*data));
}
#endif

#if LOADER_MODE == 2
static u32 fuse_key2(u32 *line)
{
    struct otp_data data;
    prepare_otp(&data);
    u64 result = otp_smc(OTP_WRITE_KEY2, (u64)&data, 0);
    if (result)
        return result;
    show(line, GREEN, "KEY FUSED");
    return otp_smc(OTP_USE_KEY2, 0, 0);
}
#endif

#if LOADER_MODE == 3
static u32 otp_probe(u32 *line)
{
    struct otp_data data;
    prepare_otp(&data);
    u64 key_state = otp_smc(OTP_KEY2_CHECK, (u64)&data, 0);
    u64 use_value = 0;
    u64 use_status = otp_smc(OTP_KEY2_USE_READ, 0, &use_value);
    u32 result = 0;

    if (key_state == OTP_KEY2_NOT_PROGRAMMED)
        show(line, GREEN, "OTP KEY BLANK");
    else if (key_state == 0) {
        show(line, RED, "OTP KEY MATCH");
        result = 6;
    } else if (key_state == OTP_KEY2_INVALID_KEY) {
        show(line, RED, "OTP KEY DIFF");
        result = 6;
    } else {
        show(line, RED, "OTP KEY FAIL");
        result = 6;
    }

    if (use_status) {
        show(line, RED, "OTP USE FAIL");
        result = 6;
    } else if (use_value) {
        show(line, RED, "OTP USE SET");
        result = 6;
    } else {
        show(line, GREEN, "OTP USE 0");
    }

    if (result)
        show(line, RED, "OTP PROBE FAIL");
    else
        show(line, GREEN, "OTP PROBE OK");
    return result;
}
#endif

static int hash_ok(const void *data, u32 size, const u8 expected[32])
{
    u8 digest[32];
    return !sha256(data, size, digest) && same32(digest, expected);
}

static const struct entry *entry(const struct header *header, u32 index)
{
    return (const void *)(bundle_start + sizeof(*header) +
                          index * sizeof(struct entry));
}

static int check_bundle(const struct header *header)
{
    if (header->magic != MAGIC || header->version != 1 ||
        header->header_size != sizeof(*header) ||
        header->total_size != BUNDLE_SIZE ||
        header->count != BUNDLE_EXPECTED_COUNT ||
        header->entry_size != sizeof(struct entry) ||
        header->pit_index != BUNDLE_PIT_INDEX ||
        header->dictionary_size != BUNDLE_DICTIONARY_SIZE ||
        !hash_ok(bundle_start + sizeof(*header),
                 header->total_size - sizeof(*header), header->hash))
        return 1;
    return 0;
}

static int decode(const struct header *header, u32 index, void *output)
{
    const struct entry *item = entry(header, index);
    return lzma_decode(output, item->raw_size,
                       bundle_start + item->offset, item->packed_size,
                       (void *)LZMA_WORKSPACE_ADDRESS,
                       LZMA_WORKSPACE_CAPACITY) ||
           !hash_ok(output, item->raw_size, item->hash);
}

static const struct pit_entry *partition(const u8 *pit, u32 size,
                                         const char file[32], int pit_target)
{
    if (size < PIT_HEADER + PIT_TRAILER || *(const u32 *)pit != PIT_MAGIC)
        return 0;
    u32 count = *(const u32 *)(pit + 4);
    if (!count || count > 128 || PIT_HEADER + count * PIT_ENTRY + PIT_TRAILER != size)
        return 0;
    const struct pit_entry *found = 0;
    for (u32 index = 0; index != count; ++index) {
        const struct pit_entry *item = (const void *)(pit + PIT_HEADER + index * PIT_ENTRY);
        int match = pit_target ? *(const u32 *)item->name == 0x00544950U
                               : same32(item->flash_file, file);
        if (match) {
            if (found)
                return 0;
            found = item;
        }
    }
    return found;
}

static int text_match32(const u8 *field, const char *expected)
{
    for (u32 index = 0; index != 32; ++index) {
        u8 want = (u8)expected[index];
        if (!want)
            return field[index] == 0;
        if (field[index] != want)
            return 0;
    }
    return 0;
}

/* Validate the signed PIT's embedded CodeSigner identity and rollback
   against the values captured by loader/bundle.py from the re-signed BL. */
static int pit_identity_ok(const u8 *pit, u32 size)
{
    static const char marker[12] = "SignerVer03";
    if (size < PIT_TRAILER)
        return 0;
    const u8 *info = pit + size - PIT_TRAILER;
    for (u32 index = 0; index != 11; ++index)
        if (info[index] != (u8)marker[index])
            return 0;
    const u8 *footer = pit + size - 0x210;
    if (*(const u32 *)footer != BUNDLE_ROLLBACK)
        return 0;
    return text_match32(info + 0x20, BUNDLE_FIRMWARE) &&
           text_match32(info + 0x50, BUNDLE_PRODUCT) &&
           text_match32(info + 0x70, BUNDLE_KEYSET);
}

static int valid_partition(const struct pit_entry *part, u32 size)
{
    return part && !part->binary_type && part->device_type == 8 &&
           part->lun <= 7 && part->block_count &&
           (u64)part->block_count * 0x1000 >= size;
}

#if LOADER_MODE == 2
static int flash(const struct pit_entry *part, const void *data,
                 u32 size, const u8 hash[32])
{
    u8 *readback = (void *)READBACK_ADDRESS;
    u32 done = 0;
    while (done != size) {
        u32 count = size - done;
        if (count > CHUNK)
            count = CHUNK;
        cache((u8 *)data + done, count);
        if (bwrite((const u8 *)data + done, part->lun,
                   (part->block_start << (PIT_SHIFT - BLK_SHIFT)) +
                       (done >> BLK_SHIFT), count))
            return 1;
        cache(readback + done, count);
        if (bread(readback + done, part->lun,
                  (part->block_start << (PIT_SHIFT - BLK_SHIFT)) +
                      (done >> BLK_SHIFT), count))
            return 1;
        cache(readback + done, count);
        done += count;
    }
    return !hash_ok(readback, size, hash);
}
#endif

#if LOADER_MODE == 1
static int verify_partition(const struct pit_entry *part,
                            const u8 hash[32], u32 size)
{
    u8 *readback = (void *)READBACK_ADDRESS;
    u32 done = 0;
    while (done != size) {
        u32 count = size - done;
        if (count > CHUNK)
            count = CHUNK;
        if (bread(readback + done, part->lun,
                  (part->block_start << (PIT_SHIFT - BLK_SHIFT)) +
                      (done >> BLK_SHIFT), count))
            return 1;
        cache(readback + done, count);
        done += count;
    }
    return !hash_ok(readback, size, hash);
}
#endif

static int flash_all(u32 *line)
{
    const struct header *header = (const void *)bundle_start;
    int result = 1;
#if LOADER_MODE == 2
    u32 arena = 0;
#endif
    if (check_bundle(header))
        goto integrity_fail;
    const struct entry *pit_item = entry(header, header->pit_index);
    if (decode(header, header->pit_index, (void *)PIT_ADDRESS)) {
        result = 2;
        goto integrity_fail;
    }
    const u8 *pit = (const void *)PIT_ADDRESS;
    if (pit_item->flags != 1 || !pit_identity_ok(pit, pit_item->raw_size)) {
#if LOADER_MODE == 2
        result = 2;
        goto integrity_fail;
#else
        show(line, RED, "PIT IDENTITY FAIL");
        return 2;
#endif
    }
    if (!valid_partition(partition(pit, pit_item->raw_size,
                                   pit_item->file, 1),
                         pit_item->raw_size)) {
        result = 3;
        goto integrity_fail;
    }

    for (u32 index = 0; index != header->count; ++index) {
        if (index == header->pit_index)
            continue;
        const struct entry *item = entry(header, index);
        void *output = (void *)DECOMPRESS_ADDRESS;
#if LOADER_MODE == 2
        /* Mode 2 predecodes every image once into a packed arena before the
           irreversible fuse; post-fuse work is then only block I/O. */
        if (item->raw_size > DECOMPRESS_CAPACITY - arena) {
            result = 3;
            goto integrity_fail;
        }
        output = (void *)(DECOMPRESS_ADDRESS + arena);
#endif
        if (decode(header, index, output) ||
            !valid_partition(partition(pit, pit_item->raw_size,
                                       item->file, 0),
                             item->raw_size)) {
            result = 3;
            goto integrity_fail;
        }
#if LOADER_MODE == 2
        u32 aligned = (item->raw_size + 15U) & ~15U;
        if (aligned < item->raw_size ||
            aligned > DECOMPRESS_CAPACITY - arena) {
            result = 3;
            goto integrity_fail;
        }
        arena += aligned;
#endif
    }

#if LOADER_MODE == 0 || LOADER_MODE == 1 || LOADER_MODE == 3
    show(line, GREEN, "ALL HASH MATCH");
#endif

#if LOADER_MODE == 1
    /* Read-only device verification: compare every target partition with
       the signed bundle hashes; never writes and never invokes OTP SMC. */
    for (u32 index = 0; index != header->count; ++index) {
        const struct entry *item = entry(header, index);
        if (index == header->pit_index)
            continue;
        if (verify_partition(partition(pit, pit_item->raw_size,
                                       item->file, 0),
                             item->hash, item->raw_size)) {
            show(line, RED, "VERIFY FAIL");
            return 4;
        }
    }
    show(line, GREEN, "VERIFY OK");
    return 0;
#elif LOADER_MODE == 2
    /* Shortened post-fuse flow: all images were decoded and validated above
       and remain packed in DECOMPRESS_ADDRESS.  After the fuse only block
       writes and readback hash checks run; no LZMA decode occurs post-fuse. */
    result = fuse_key2(line);
    if (result) {
        show(line, RED, "FLASH FAIL");
        return result;
    }
    arena = 0;
    for (u32 index = 0; index != header->count; ++index) {
        const struct entry *item = entry(header, index);
        if (index == header->pit_index)
            continue;
        if (flash(partition(pit, pit_item->raw_size, item->file, 0),
                  (const void *)(DECOMPRESS_ADDRESS + arena),
                  item->raw_size, item->hash)) {
            result = 4;
            goto flash_done;
        }
        arena += (item->raw_size + 15U) & ~15U;
    }

    result = flash(partition(pit, pit_item->raw_size, pit_item->file, 1),
                   pit, pit_item->raw_size, pit_item->hash);
    if (result)
        result = 5;
flash_done:
    show(line, result ? RED : GREEN, result ? "FLASH FAIL" : "FLASH DONE");
    return result;
#elif LOADER_MODE == 3
    return otp_probe(line);
#else
    show(line, GREEN, "PROBE OK");
    return 0;
#endif

integrity_fail:
    show(line, RED, "PAYLOAD INTEGRITY FAIL");
    return result;
}

#ifdef LOADER_TAKEOVER_V2
/* Entry ABI for the s5e9945 worker's post-copy call:
   x0=job descriptor, x1=dest buffer, x2=accumulated total, w3=last flag.
   A zero return takes the worker's reset path at 0xf48ccd60; returning the
   staging base 0x880010000 selects its clean static-buffer completion. */
__attribute__((used, noinline)) u64 start_impl(void *job, void *dest,
                                               u64 total, u32 last)
{
    (void)job; (void)dest; (void)total; (void)last;
    u32 line = screen_cursor();
    u32 result = flash_all(&line);
    return result ? (u64)result : 0x880010000ULL;
}
#else
__attribute__((used)) u32 start_impl(void *response, u32 response_size)
{
    *(volatile u64 *)SEND_CALLBACK = SEND_CALLBACK_DEFAULT;
    u32 line = screen_cursor();
    u32 result = flash_all(&line);
    ((u32 *)response)[1] = result ? 0xE0000000U | result : RESULT_OK;
    cache(response, response_size);
    return send_response(response, response_size);
}
#endif

_Static_assert(sizeof(struct header) == 64, "bundle header");
_Static_assert(sizeof(struct entry) == 128, "bundle entry");
_Static_assert(sizeof(struct pit_entry) == PIT_ENTRY, "PIT entry");
_Static_assert(sizeof(struct otp_data) == 192, "OTP data");
_Static_assert(OTP_KEY2_STRUCT_SIZE == 0xA0, "OTP buffer size");
_Static_assert(LOADER_SOC_ID == BUNDLE_SOC_ID, "SoC mismatch");
_Static_assert(sizeof(BUNDLE_FIRMWARE) <= 32, "firmware identity too long");
_Static_assert(sizeof(BUNDLE_PRODUCT) <= 32, "product identity too long");
_Static_assert(sizeof(BUNDLE_KEYSET) <= 32, "keyset identity too long");
_Static_assert(BUNDLE_DICTIONARY_SIZE == LZMA_DICTIONARY_SIZE,
               "LZMA dictionary");
_Static_assert(LZMA_WORKSPACE_CAPACITY >= LZMA_WORKSPACE_REQUIRED,
               "LZMA workspace");
_Static_assert(DECOMPRESS_CAPACITY >= LZMA_DICTIONARY_SIZE,
               "LZMA output history");
_Static_assert(READBACK_CAPACITY >= DECOMPRESS_CAPACITY,
               "readback capacity");
