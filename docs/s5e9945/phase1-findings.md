# Phase 1 — s5e9945 / S921BXXUHEZIF findings (as of 2026-12-22)

Labels: `[static-verified]`, `[emulated]`, `[unverified-hardware]`, `[blocked]`.

## Firmware artifacts unpacked
- BL tar: `BL_S921BXXUHEZIF_S921BXXUHEZIF_MQB115064366_REV00_user_low_ship_MULTI_CERT.tar.md5`
  - 13 images, sizes/SHA-256 recorded in `work/bl_split` and shell history:
    - `fld.bin` 0x2c330, `sboot.bin` 0x899330 (sha256 `4d1a6358...`),
      `harx.bin` 0x200310, `keystorage.bin` 0x4314, `ldfw.img` 0x166310,
      `tzsw.img` 0x180310, `tzar.img` 0x580310, `uh.bin` 0x68400,
      `up_param.bin` 0x2ebb10, `dtp.bin` 0x300000, `svm.bin` 0x100000,
      `ssp.img` 0xbc000, `vbmeta.img` 0x2390.
  - CodeSigner info: product `SM-S921B_EUR_XX_EKEY0`, keyset `SRPWG24A017`,
    firmware `S921BXXUHEZIF`, all ST2 rollback 17.
- PIT extracted from CSC tar: `E1S_EUR_OPENX.pit` (7280 bytes, sha256 `f2481bc3...`).
  Product/keyset match BL. PIT has 49 entries; UL_KEYS has blocks=0, scratch layout
  needs analysis.
- Existing local partition dumps (`~/s24-backup/2026-12-15/partitions/`) verified 30/30
  against SHA256SUMS; usable for offline up_param/AVB tests.

## What now works offline
- `s5e9945.json` profile added; **stock BL signature verification passes all 13 images**
  on the stock tar/unpacked set (ST1 on `fld/pspbl1.bin`, ST2 for all signed parts,
  nested sboot parts, whole-image signatures).
- Extended `signer/layout.py` + `signer/signer.py` to support **nested parts**:
  `sboot.bin -> bootload.bin -> bootload_part1/spkg1/pad/spkg2/bootload_part2`.
- Fixed `signer/cs.py` `provision_fw_key()` rejecting valid keystorage with multiple
  AVB key entries sharing one public-key CRC (S24 keystorage has 8 AVB slots).
- Fixed `patches.py` function-frame detection for **PAC prologues** (`pacibsp` before
  the usual `stp x29,x30`): frame/next_frame now return the true entry point.
- `sign_bl.py --soc s5e9945` **succeeds offline end-to-end** for the real BL tar + PIT:
  D2 patch applies at LK+0x6c8c0, PIT is re-signed, BL_RESIGNED.tar.md5 and
  E1S_EUR_OPENX_RESIGNED.pit verify offline (`signer.check` with repo keys).
- KEY2 OTP constants derivation verified `[local]`:
  `digest = HMAC-SHA512(hmac_key, st1_pub_blob[:136])[:32]`,
  `efuse = digest XOR hmac_key`, `crc = CRC32(efuse)` reproduces payload.c hardcoded
  key and `0x8C53BDC3` exactly for repo demo keys. `[unverified-hardware]` for s5e9945
  SMC selector/layout.
- Resolver heuristics already fixed for s5e9945:
  - `image_map`: PASS -> base `0xf4800000`, end `0xf6000000`,
    bss `0xf4c73000..0xf50b83e0` (runtime addresses; file-offset bss
    `0x473000..0x8b83e0`).
  - `control_fns`: PASS -> restore `0xf49488e0`, MMU disable `0xf48289e4`,
    MMU enable `0xf482898c`.
  - `input_map`: fixed slot-register/heuristic -> `(0x890010000, 0x8000000, 0x2000000)`
    (4 x 32 MB V3 slots).
  - `parallel`: fixed slot-register/sanity bound -> `(0xd1800000, 0x7e00000, 0x1e00000)`
    (base differs from s5e8825/9925's 0xce800000; matches local code).
  - Still FAIL: `l2_table`, `comp_output`, `send_info`, `sha256_fn`, `screen_fns`.

## Why the remaining resolver heuristics fail (One UI 9 LK refactor)
`s5e9945` LK is compiled with PAC (`pacibsp`/`autibsp`) and the download/Odin code was
refactored. This matches the public findings in Gabriel2392/SVE-2026-3546 issue #14
for s5e8845 (Galaxy A55, Oct 2026) and s5e8835 (A35): same base 0xf4800000, same
input/parallel maps, old 10-instruction `comp_output` sequence absent.

### `send_info` / callback-hijack path is (statically) absent or changed
- The Odin session setter analog is at **0x6d8e8** (called from 0xcbed0 inside cmd 101
  handler 0xcbb30). It writes:
  - `[0x4d49f8] = size` (`zr` second), `[0x4d4a08] = round_up(size, chunk)`,
    `[0x4d4a10] = 1`
  - `[0x4d4a20] = x0` (reply/packet buffer pointer)
  - `[0x4d4a28] = x1` (second pointer, 8 bytes later; **never loaded or called** in
    the whole code range by base-tracking scan)
  - `[0x4d4a40] = x1`, `[0x4d4a48] = min(size, chunk)`
- Odin packet handler `process_dn_rx` = **0x6d950**; cmd 100..106 dispatcher is at
  `0xca0b0` (jump table `0x1aa7d0`):
  - cmd 100 -> 0xcad84
  - cmd 101 -> 0xcbb30
  - cmd 102 -> 0xcb358 (subcmd bitmasks: {0,1,5} -> 0xcb4dc, {2,6} -> 0xcb554,
    {3,7} -> 0xcb3dc; sub 4 invalid)
  - cmd 103 -> 0xca150, 104 -> error/0xca888, 105 -> 0xca1cc, 106 -> 0xca2e8
- Response path in `process_dn_rx` (0x6dc84) reads `[0x4d4a20]` and calls
  **0x16914** directly (USB send wrapper); there is no `ldr; blr` through
  `0x4d4a28` or any Odin reply callback global.
- The packet copy at 0x6de28 is **bounded**: `ldrb w1,[packet,#8];
  cmp w1,#0x3f; b.lo ...; len = w1*16 + 0x20` -> max 0x400 into a 0x400 buffer
  (matches the retraction in issue #14 #12 for s5e8845).
- `0x4d49f8` struct fields, other indirect callbacks (58/37 BSS-pointer `blr` sites)
  were scanned; none are a host-writable callback slot comparable to the old s5e8825
  `SEND_CALLBACK` (runtime `write`/callback global).

### `comp_output` / compressed walk
- The old `resolve.comp_output` instruction sequence does not exist.
- Candidate compressed-download worker: **0xcc908** (`cd_v3_smp_thread_handler`).
  It parses a 32-bit block header from input buffer `0x898010000`, masks
  `0x7fffffff`, **checks `<= 0x100000`**, and on bit31 set copies that many bytes
  from `0x898010000+off+4` to output buffer `0x89a010000+cursor`; repeated
  `0x100000` immediates exist there. Another buffer `0xc8000000` appears in the
  cmd-102 handler (0xcb974 memcpy before transfer) and in 0xcc908's alternate
  path (`csel x25, 0xc8000000, 0x89e010000, eq`).
- `[unverified]` whether these paths provide the old accumulator-walk primitive
  at all. They do not obviously give a BSS callback target (walking upward from
  high DRAM addresses does not reach BSS at 0xf4c7xxxx..0xf50bxxxx).

## SVE-2026-3546 leg 1 (unsigned partition write) — CONFIRMED in S24 EZIF LK `[static]`
- `check_signature` function = **0x989e8**. It walks the 28-entry table at
  **0x1a97c8** (names verified; same 28 names as UnsignedChad writeup, including
  `BOOTLOADER LDFW PIT NAD_FW NAD_CP NAD_REFER KEYSTORAGE BOOT RECOVERY DTBO
  VBMETA VBMETA_SYSTEM UH EDTBO TZSW TZAR BLCMD RADIO ESC_RADIO RADIO2 MISC HARX
  DPM VENDOR_BOOT VDDCAL_FW FLD INIT_BOOT SVM`).
- On no match it executes `mov w20, wzr` at **0x98a34** and returns 0 =
  signature "verified" -> **fail-open**. `UP_PARAM` is not in the allowlist.
  So the unsigned-write primitive is present on SM-S921B S921BXXUHEZIF.
- PIT/PARAM-only dispatcher guard still to be verified precisely on this build
  (`PARAM` strings at 0x153c8e / 0x169534; refs to 0x169531).
- The `"sboot,mz"` reservation string is referenced by function **0x8a8b0**
  (DTB magic `0xd00dfeed`, buffer base `0xfb600000`, size check at +4); this is
  the same area as the S731U1 writeup's JPEG decode buffer (0xfb600000/0x1000).
  The `"JPEG image is bigger than LCD"` string exists at 0x1703ff; no direct
  ADRP xref found yet (likely via pointer table) — the UP_PARAM decoder OOB
  still needs exact function/offset derivation.

## Bottom line / risk
- The profile + signer port for s5e9945 is working offline, and leg 1 (unsigned
  flash) is genuinely present in this build.
- The **Gabriel2392 chain's code-execution step** (Odin reply callback overwrite
  via compressed-download cursor walk) does **not** appear to exist in this
  One UI 9 LK as-is; this agrees with public issue #14 (s5e8845/s5e8835) and
  MocLG's S25 FE/s5e9945 note. Porting only `s5e9945.json` + resolver offsets
  would be misleading; the execution primitive must be re-derived for this LK
  generation (or use another path such as the UP_PARAM decoder OOB from
  UnsignedChad's writeup, proven on s5e9945 S25 FE hardware by the reporter).
- No hardware was touched; nothing ran against USB.

## Suggested next work
1. Verify the cmd-102 PARAM guard/UP_PARAM acceptance on S24 LK (static).
2. Disassemble the UP_PARAM logo decoder (`drawimg`/`GdDecodeImage` equivalents)
   and memory map around 0xfb600000; assess whether its OOB can be turned into a
   controlled write/execution on S921BXXUHEZIF (research, not yet a chain).
3. Trace the new `v3_smp`/`cd_v3_smp` download state machine for any host-controlled
   pointer/cursor corruption (the old `comp_output`/`send_info` semantics moved).
4. Only if a working execution primitive is found, build the fuse-free probe and
   Unicorn validation harness, then volunteer docs.
