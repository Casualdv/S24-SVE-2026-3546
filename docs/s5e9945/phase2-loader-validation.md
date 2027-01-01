# Phase 2 — s5e9945 LK loader, OTP ABI, preflight and offline validation

> **2026-12-29 superseding update:** `0xf4800100` is LK EL1 RX **read-only**, so
> the old cave write faulted on hardware. The loader now links/executes at
> `0x880010100` (`CODE_MAX=0xf000`; sizes mode0 3,141 B / mode1 3,486 B /
> mode2 3,936 B / mode3 3,744 B) and the bundle sits at `0x880020000`, both
> DMA'd by the `cmd102:2(0x2000001)` static-NC pre-phase (`0x880010000`, PTE
> `0x701` Normal NC RWX). The worker stream is 16 jobs (13 prefill + 2 PARAM
> skips + BSS callback trigger `0xf4f318f8 = 0x880010100`); no LK text/cache
> write. Read-only KEY2 OTP probe (mode 3) uses SMC selectors `0x114`/`0x115`; mode 2
> predecodes images once into the `DECOMPRESS` arena before fusing, shortening
> post-fuse work to block I/O. Recovery set: re-signed CSC_OXM now embeds
> re-signed PIT, plus new re-signed HOME_CSC_OXM (`work/recovery/VERIFY.md`).
> Old cave/20-job details below are historical. See `STATUS.md`/`HANDOFF.md`.

Target build: `S921BXXUHEZIF` (RP17). Everything here is offline except the
optional, explicitly gated read-only PIT capture command (not run during this
work). No write, erase, fuse or flash operation was sent to the device.

## 1. New older-build corpus

The added BL archives bring the corpus to **39 builds**:

- S24 `S921B`: 11 builds (`UEDZDR` through `SKEZL1`/`UHEZIF`/`UIEZJD`)
- S24 FE `S721B`: 10 builds (`UBDZDP` through `SGEZK1`/`UFEZJ6`)
- S24+ `S926B`: 9 builds (`UEDZDR` through `UIEZJB`)
- S25 FE `S731B`: 9 builds (`U6BZDP` through `UACZJC`), sliced from
  `sboot+0x4000..+0x404000`

All 39 builds still fail the legacy `comp_output` and `send_info` heuristics;
the older One UI 8.5/8 builds do not restore the old Gabriel callback-walk
primitive. The `last=0` accumulated-write primitive in the v3_smp worker
remains the route for EZIF.

## 2. Verified s5e9945 KEY2 OTP ABI (corrected after KEY1/KEY2 audit)

Disassembly of the OTP wrappers in the LK slice (`bootload.bin`) found the
shared SMC ABI, but the four LK wrappers are the production **KEY1**
wrappers, not KEY2:

- SMC function ID in `x0`: **`0xC2001014`**
- KEY1 (factory Samsung key, what LK exposes):
  - write `ROM_SECURE_BOOT_KEY1`: `x1 = 1`, `x2 = pointer to 0xa0-byte struct`
    (function at file offset `0x24220`; verifies key length 32, computes CRC32
    with polynomial `0xEDB88320`, stores `key_len` at `+0x80` and CRC at
    `+0x84`, and calls `dc cvac` on the buffer before `smc #0`).
  - use `USE_ROM_SEC_BOOT_KEY1`: `x1 = 2`, `x2 = x3 = 0` (function at
    `0x24670`).
  - check `CMD_C_ROM_SEC_BOOT_KEY1`: `x1 = 0x100` (`0xd5d30214` = not
    programmed, `0xd5d30213` = invalid/different, `0` = matching).
  - read use `CMD_R_USE_ROM_SEC_BOOT_KEY1`: `x1 = 0x101`; value in `x2`.
- KEY2 (custom-key slot; Exynos OTP command table, CVE-2024-56426 README):
  - write `CMD_W_ROM_SEC_BOOT_KEY2`: `x1 = 0x16`
  - use `CMD_W_USE_ROM_SEC_BOOT_KEY2`: `x1 = 0x17`
  - check `CMD_C_ROM_SEC_BOOT_KEY2`: `x1 = 0x114`
  - read use `CMD_R_USE_ROM_SEC_BOOT_KEY2`: `x1 = 0x115`
- The original upstream payload's selectors `0x16/0x17` are correct for
  KEY2; an earlier local port change mistakenly mapped the LK KEY1 wrapper
  selectors (`1/2/0x100/0x101`) onto `OTP_KEY2_*`. That made the first Stage
  2 probe read factory KEY1 (already fused/Samsung-owned on retail devices)
  instead of the custom KEY2 slot.
- `struct otp_data` layout and CRC are unchanged: `key[0:32]`, zero to offset
  `0x80`, `key_len=32`, `crc32(key)`. The hardcoded key in `payload.c` was
  verified against the repo ST1/HMAC derivation and its CRC equals
  `0x8C53BDC3`.

`resolve.py` locates all four LK wrappers by string references and verifies
the KEY1 command numbers, check status codes, USE-read ABI and struct
(`otp_key2()`), then emits the KEY2 command numbers (`0x16/0x17/0x114/0x115`)
into `offsets.py` / `loader_profile.h`; a changed wrapper layout fails the
build. Rebuilt mode 2/3 binaries: mode 2 `19bb3181…e40a`, mode 3
`b9d33942…7b5c`.

## 3. Resolver/build changes for the new callback path

`resolve.py --soc s5e9945` now emits a v2 profile (`LOADER_TAKEOVER_V2`):

- `TAKEOVER_ENTRY = 0xf486e12c` — retained as a diagnostic reference only;
  the current path does not overwrite text.
- `CODE_ADDR = 0xf4800100` (`CODE_MAX = 0xf00`) — loader is placed in LK's
  zero-padding cave before the exception vector page. The worker's BSS
  post-job callback slot `0xf4f318f8` is rewritten with the 8-byte loader
  address by a final mode-0 `BOOT` job; no trampoline is needed.
- `CALLBACK_SLOT = 0xf4f318f8`, `BUNDLE_WRITE_LENGTH = 0x700000`,
  `LOADER_WRITE_LENGTH = 0x100000` for the data-pointer stream.
- `BLK_SHIFT = 9` — derived from the block-layer read/write methods at
  `0x11f0a0`/`0x11f46c`: the block device argument is a 512-byte sector number
  (`lsr w?, w8, #9` and `lsr x?, block_size, #9`).
- Work buffers after the first skip target (`0xed312000`), before LK base:
  - `BUNDLE_ADDRESS = 0xee000000`, capacity 16 MiB (7 MiB write window)
  - `DECOMPRESS_ADDRESS = 0xf0000000`, capacity 32 MiB
  - `READBACK_ADDRESS = 0xf2000000`, capacity 32 MiB
  - `LZMA_WORKSPACE_ADDRESS = 0xf4000000`, capacity 0x4000
  - `PIT_ADDRESS = 0xf4010000`, capacity 0x4000
- OTP macros emitted into `loader_profile.h`:
  `OTP_SMC_ID=0xC2001014`, `OTP_KEY2_WRITE=0x16`, `OTP_KEY2_USE=0x17`,
  `OTP_KEY2_CHECK=0x114`, `OTP_KEY2_USE_READ=0x115`,
  `OTP_KEY2_STRUCT_SIZE=0xa0`.

`loader/bundle.py` now fails closed unless the BL and PIT are already
re-signed with the repo keys (`signer.check(..., keys)` and PIT ST2
verification with the repo REE key). It also emits expected identity macros
from the signed PIT/BL (`BUNDLE_FIRMWARE`, `BUNDLE_PRODUCT`, `BUNDLE_KEYSET`,
`BUNDLE_ROLLBACK`). Stock-signed BL/PIT is rejected (verified: `ST1 public
keys do not match the selected keys`).

The loader (`loader/payload.c`) has three compile-time modes:

| `LOADER_MODE` | Behavior | Size |
|---|---|---|
| 0 (default) | decode/verify bundle, PIT identity and all hashes; print `ALL HASH MATCH`, `PROBE OK`; no SMC, no flash I/O | 3,141 bytes |
| 1 | additionally read every target partition and compare hashes; print `ALL HASH MATCH`, `VERIFY OK`; no SMC/writes | 3,486 bytes |
| 2 | verify, then SMC KEY2 program/use, flash predecoded images with readback hash checks, write PIT last; `KEY FUSED` then `FLASH DONE` | 3,936 bytes |
| 3 | read-only KEY2 OTP probe: validate bundle, call SMC `0xC2001014` selectors `0x114`/`0x115`, report `OTP KEY BLANK` / `OTP USE 0` / `OTP PROBE OK` (or `OTP PROBE FAIL`, result 6); no flash I/O | 3,744 bytes |

Mode 2 build requires `I_UNDERSTAND_FUSE=1`; modes 0/1 contain no `smc #0`
instruction, while mode 3 contains exactly one read-only SMC site (checked by
preflight). Mode 2 predecodes every image once into a packed `DECOMPRESS`
arena before the fuse (total `0x1856d40` fits `0x2000000`), so post-fuse work is
only block writes and readback hashes; KEY2 use-selector (0x17) failure prints
`FLASH FAIL` and stops before flash I/O. The loader validates the PIT CodeSigner
identity/firmware/product/keyset and rollback (17) before any fuse/write or OTP
read.

## 4. Offline Unicorn loader validation

`emu/loader_harness.py` stubs `blk_bread`/`blk_bwrite` (sparse 512-byte-sector
flash model), `sha256`, screen/display helpers, and OTP write/read SMC selector
paths (`1`/`2`/`0x100`/`0x101`). It verifies the OTP struct key_len/CRC/key
bytes, models the key/USE state, and can inject SMC/flash/readback failures.
`emu/run_loader_tests.py` passes **all checks (0 failures)**:

- resolver invariants, relocated ELF `_start` base, loader sizes, static-stage
  payload execution from `0x880010100`, and static staging offsets;
- probe success (`ALL HASH MATCH`, `PROBE OK`), no SMC/flash I/O;
- real `lzma_decode` execution on the PIT entry (no LZMA stub);
- the full 13-entry bundle was also run separately through the real LZMA
  decoder in Unicorn (~114 s) and returned `PROBE OK`;
- corrupt bundle/entry, wrong PIT rollback (`PIT IDENTITY FAIL`), verify
  success and corrupt partition failure;
- OTP probe mode 3: exact selector sequence `(0x114),(0x115)`, selector `0x114`
  struct ABI, safe `OTP PROBE OK` plus five fail-closed states (key matches,
  different key, key SMC error, USE set, USE read SMC error), no SMC on bad
  bundle, no flash I/O;
- apply mode: exact OTP call sequence `(0xC2001014,0x16)` then `(0xC2001014,0x17)`,
  all 12 image partitions + PIT written to the expected PIT offsets, readback
  matches the signed bundle, PIT written last; shortened flow decodes each
  entry exactly once (13 calls), all before the fuse SMC, packed arena matches
  all images;
- failure paths: KEY2 write (0x16) and use (0x17) failure stop before flash and print
  `FLASH FAIL`; bwrite/bread failure/readback corruption returns cleanly to
  HALT without writing PIT; bad PIT identity/bad image never invoke SMC and
  never write.

`emu/payload_stream.py` builds the data-pointer stream manifest from the stock
LK slice, loader binary and bundle: 20 jobs (15 mode-5 LZ4, four mode-0
`PARAM` skips, one mode-0 trigger), total `0x2cf318f8`, loader at
`0xf4800100+0xbf1`, bundle at `0xee000000+0x65034d`, callback slot
`0xf4f318f8`. `emu/run_skip_tests.py` validates the schedule and skip-copy
bounds; `transport_v2.py` dry-runs the host command/data plan.

## 5. Fail-closed preflight

`preflight.py` is dry-run/offline by default and checks:

- loader mode detected from binary strings (0/1/2/3), size <= `CODE_MAX`, SMC
  count (`0` for modes 0/1, `1` for apply and OTP probe), no fuse/flash markers
  in mode 3, resolver layout and OTP write/read selectors;
- BL includes re-signed images under the repo keys; build/firmware identity
  `S921BXXUHEZIF`; PIT ST2 verification, product/keyset/firmware match, RB17;
- PIT partition count/layout and optional exact equality against the reference
  PIT (`E1S_EUR_OPENX.pit`);
- bundle header/hash/count/dict/PIT index, and exact equality of every decoded
  bundle image/PIT with the re-signed BL/PIT; every bundle image has a unique
  PIT mapping with enough capacity;
- optional `getprop` snapshot: `SM-S921B`, `e1s`, `s5e9945`, bootloader
  `S921BXXUHEZIF`, `ro.boot.rp=17`, locked/green/warranty0;
- optional captured live PIT dump: entries equal the EZIF layout, product
  matches, live rollback <= replacement rollback. The known live PIT is an
  older trailer (`S921BXXS5AYB2`, keyset `SRPWG24A005`, RB5) and passes this
  check against the new RB17/keyset `24A017` signed PIT.

Tested negative cases: stock BL/PIT rejected by bundle build, wrong device
model fails preflight, wrong expected bootloader build fails preflight.

A live read-only PIT capture mode exists in `preflight.py` but is NOT run by
default and requires both `--live-readonly-pit` and
`--i-understand-readonly-usb`; it only sends handshake/cmd100/cmd101 reads.

## 6. 2026-12-28 resolution — carveout skips and data-pointer takeover

The DTS hole (`e0000000-e0100000`) and the high reserved ranges in the running
Android `iomem` view (`e7cae000-e7ffdfff`, `e7ffe000-e7ffffff`,
`ed310000-ed311fff`) are bypassed. The lower range `dadb0000-dfffffff` **is
written through**, but it is a Linux-only dynamic audio/DP reservation and is
ordinary RAM in Download mode:

- DTS arithmetic: `abox-dbg` `0x2900000` + `abox-slog` `0x2800000` +
  `abox-rdma-compr` `0x50000` + `dpado-rmem` `0x100000` = `0x5250000`;
  `0xe0000000 - 0x5250000 = 0xdadb0000`. All four use
  `alloc-ranges = <0x00 0xc0000000 0x20000000>`, none has `no-map`, and the
  LK binary has no `abox`/`dp_ado` strings and no `0xdadb0000`, `0xdfffffff`
  or `0x5250000` literals.
- LK MMU audit: EL1 init `0xf482d0a0` sets `MAIR_EL1=0xFF44`, maps table
  `0xf49f6d30` (file `0x1f6d30`); entry 4 `0xf49f6dd0` (`RAM`) is
  `0x80000000..0xf47fffff`, flags `0x20000000000745` (valid block, AttrIndx 1
  = normal WB cacheable, AP RW, AF=1, SH=inner-shareable, PXN=1/UXN=0). This
  covers `0xc8000000..0xf47fffff` including `dadb0000-dfffffff`; no later
  mapping entry overlaps it. The `0xf482cea4` helper writes block descriptors
  as `phys + index*block_size | flags` for addresses below `0xf4800000`.
- 13 LZ4 jobs fill `0xc8000000..0xdec00000`.
- Four mode-0 `PARAM` jobs advance the accumulated total across
  `0xdec00000 -> 0xed312000 -> 0xee000000 -> 0xf4800100 -> 0xf4f318f8`.
  Each skip copies to the next parallel ring slot
  (`0xd1800000 + i*0x1e00000`) and ends below `0xe0000000`; PARAM's empty PIT
  filename makes `_pit_flash_binary` return `-0x7e` before any block write.
- The bundle is written at `0xee000000`; the loader is written in the 1 MiB
  LK text restore window at `0xf4800100`; the final 8-byte write sets BSS
  callback slot `0xf4f318f8` to the loader address. No LK text is modified.
- All jobs use `last=0`; no flash completion path is invoked. The CD_SMP
  thread self-loops after the first skip error, while the v3_smp worker keeps
  running and the remaining skip requests stay below the 4-entry queue limit.
- Offline validation: `run_skip_tests.py` 0 failures, `run_loader_tests.py`
  32/32 checks, full real-LZMA probe `PROBE OK`, `preflight.py` 0 failures,
  and `transport_v2.py` dry-runs for loader modes 0/1/2.
- Still `[unverified-hardware]`: cold-I-cache/D-cache-eviction behavior of
  the `0xf4800100` cave and the four-skip parallel/request-queue behavior;
  these require the approved fuse-free Stage 1 probe.
