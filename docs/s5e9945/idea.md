# idea.md — SM-S921B / s5e9945 SVE-2026-3546 working notes

**Project:** CVE-2026-21155 / SVE-2026-3546 port to Samsung Galaxy S24
(`SM-S921B`, `e1s`, Exynos `s5e9945`, firmware `S921BXXUHEZIF`, Android 17 /
One UI 9 / RP17)
**Working tree:** `/home/casual/s24-sve`
**Repo:** `/home/casual/s24-sve/SVE-2026-3546` (`s5e9945` branch, uncommitted
changes on top of `a3dcf5f`)
**Last updated:** 2026-12-30

Labels used throughout:

- `[static-verified]` — proven from the local firmware/LK disassembly
- `[emulated]` — proven in Unicorn/offline harnesses
- `[unverified-hardware]` — not yet proven on silicon
- `[hardware observation]` — observed on the volunteer SM-S921B
- `[blocked]` — waiting on an artifact or hardware run

**Safety status:** No KEY2 fuse, no bootloader/PIT flash, no partition erase,
no EUB/ISP attempt has been run on the device. All hardware tests below were
fuse-free and flash-free diagnostic payloads. Every device stage needs separate
explicit approval.

---

## 1. Executive summary

The goal is to take a locked, green, warranty-0 `SM-S921B` running
`S921BXXUHEZIF` and:

1. Get code execution inside Download-mode LK using CVE-2026-21155 /
   SVE-2026-3546.
2. Program a custom `KEY2` in OTP (irreversible), flash a re-signed bootloader
   and PIT, and verify readback.
3. Recover with a complete matching custom-signed firmware set.

Offline tooling, loaders, recovery firmware, transport, preflight and tests are
built and green. The current unresolved blocker is **executing code in the
Download-mode LK** on real hardware.

The current design stages loader+bundle into LK's static high-RAM Non-cacheable
window `0x880010000` and redirects the worker's BSS callback pointer
`0xf4f318f8` to `0x880010100`. Hardware diagnostics have proven the stream,
trigger, BSS write and callback call work when the callback returns **nonzero**,
but every callback returning `0` — and the static-NC smoke payload that also
calls the screen helpers — reset the phone. A minimal static-NC stub returning
`1` without screen calls is built and ready to run next.

---

## 2. Target device and captured state

From `/home/casual/projects/samsung-fw/S24-device-state/shareable/getprop-all.txt`:

- `ro.product.model = SM-S921B`
- `ro.product.device = e1s`
- `ro.boot.hardware = s5e9945`, `ro.hardware = s5e9945`
- `ro.boot.bootloader = ro.bootloader = S921BXXUHEZIF`
- `ro.build.display.id = CP2A.260605.016.S921BXXUHEZIF`
- `ro.build.version.security_patch = 2026-09-05`
- Android 17 / One UI 9 (SDK 37)
- `ro.boot.rp = 17`
- `ro.boot.flash.locked = 1`
- `ro.boot.verifiedbootstate = green`
- `ro.boot.warranty_bit = 0`
- `ro.boot.kg = 0x4`
- Kernel 6.1

Earlier read-only live PIT capture: 8192 bytes, 49 entries matching the
`E1S_EUR_OPENX.pit` layout, trailing bytes zero. Trailer from older firmware
`S921BXXS5AYB2`, keyset `SRPWG24A005`, rollback 5. Product
`SM-S921B_EUR_XX_EKEY0` matches the replacement. Preflight accepts live
rollback <= replacement rollback (5 <= 17).

Current device state after Stage 1a tests: the phone has been resetting back to
Android **Maintenance Mode** after failed prompts, with ADB visible but
`/storage/emulated/0` empty and `/data/media/0` permission-denied (Maintenance
Mode hides user storage). The phone got hot during repeated tests and was left
to cool. A normal Android data backup cannot be done from Maintenance Mode;
it needs a normal boot/unlock.

---

## 3. Vulnerability background and prior art

### 3.1 CVE-2026-21155 / SVE-2026-3546

Reported by UnsignedChad on Galaxy S25 FE `SM-S731U1`, `S731U1UES7BZE1`:

- **Leg 1 — fail-open signature allowlist `[static-verified]`:**
  `check_signature` walks a fixed 28-entry allowlist (no `PARAM`, no
  `UP_PARAM`, etc.). When it reaches the end without a match it returns
  success (`mov w20, wzr`). `UP_PARAM` is therefore writeable unsigned on a
  locked device, and 28 partitions sit behind the fail-open gap.
- **Leg 2 — boot-logo JPEG decoder OOB `[static-verified]`/proven on S25 FE:**
  `UP_PARAM` holds boot logos. The JPEG decoder uses attacker-controlled SOF
  width/height with no destination capacity check. On the tested S25 FE a
  1080×2340 logo writes 7,581,600 bytes into a 4096-byte `sboot,mz`
  reservation (`0xfb600000`), i.e. 7,577,504 bytes past the reservation,
  before AVB. The S25 FE hardware test proved unsigned logo write and the
  decoder consuming it; Android still booted green because stock logos also
  overflow that extent.

References:
- <https://github.com/UnsignedChad/CVE-2026-21155-SVE-2026-3546>
- <https://github.com/UnsignedChad/CVE-2026-21155-SVE-2026-3546/blob/main/poc>
- <https://security.samsungmobile.com/securityUpdate.smsb>

### 3.2 Gabriel2392 original exploit (s5e8825 / s5e9925)

`SVE-2026-3546` "Unsigned code loading for S-LK":

- Handshake `ODIN`/`LOKE`, read PIT via cmd 101.
- Pick scratch partitions (`UL_KEYS`, `BOOT`).
- Stage bundle/loader in scratch partitions.
- Walk the compressed-download output accumulator with `put_comp` jobs.
- Final control structure overwrites an Odin reply object's callback pointer;
  next dispatch calls staged code.
- Staged code fuses KEY2 via SMC `0xC2001014` and flashes re-signed firmware.
- Returns sentinel `0x8825EACE` to prove execution.

References:
- <https://github.com/Gabriel2392/SVE-2026-3546>
- Public issues: #1, #8, #14, #27 (s5e8845/s5e8835/s5e9945 resolution gaps),
  #30 (missing live PIT/BL preflight in the upstream tool)

On the S24 `s5e9945` LK the old `comp_output` / `send_info` patterns are
absent in all 39 locally available builds (S24/S24 FE/S24+/S25 FE), even older
One UI 8/8.5 builds. The download-mode code was refactored and PAC-compiled.
The old route therefore does not port directly.

### 3.3 Other related Exynos research

- **UnsignedChad S24-relevant UP_PARAM map** `[static-verified]`:
  S24 has the same decoder path: wrapper `0xf4856478` → `__drawimg`
  `0xf485648c` → decoder/draw routine `0xf4856878`. Output base is
  `0xfb600000` (`sboot,mz`, 0x1000 reservation). The row loop at
  `0x56d68..0x56d98` has no bounds check; `stride * row` is 32-bit zero-extended
  and forward-only. On S24 the LK/heap/framebuffer are below `0xfb600000`;
  ~74 MiB above the reservation is not described by the reservation table.
  A code-execution conversion of this OOB on S24 has not been established.
- **Quarkslab Samsung bootchain** (`CVE-2024-20832` and related): LK JPEG
  parser heap overflow, etc.
- **Older Exynos BootROM/S-Boot work**: `frederic/exynos-usbdl`
  (older SoCs), SVE-2020-16712 / `chipmunkmc/osmium`, Hex Detective S-Boot
  JPEG overflows. These are different pre-S-LK/older-generation surfaces.
- **henr1kas/Exynos** split scripts and **bitiza/m356b-key2-research** OTP/SMC
  analysis provided useful ABI/split references.

### 3.4 S24-specific SVE-2026-3546 leg 1

`[static-verified]` on `S921BXXUHEZIF` LK:

- `check_signature` = `0x989e8`; allowlist table = `0x1a97c8` (runtime
  `0xf49a97c8`); 28 names; fail-open tail `mov w20, wzr` at `0x98a34`.
- `UP_PARAM` is not in the allowlist, so the unsigned-write primitive exists
  on S24 too.
- PIT scratch partitions exist (`UL_KEYS` has blocks=0 in stock PIT; needs
  care), `BOOT` is a valid linear target.
- The old Gabriel callback-overwrite route is missing; our data-pointer v2
  route was developed instead.

---

## 4. S24 LK reverse-engineering facts

Runtime base `0xf4800000`; image mapped `0xf4800000..0xf6000000`; BSS range
`0xf4c73000..0xf50b83e0`.

Key resolved functions/globals:

| Item | Address | Notes |
|---|---:|---|
| `cmd_dispatch` | `0xf48ca0b0` | op 100..106 jump table `0xf49aa7d0` |
| op 102 handler | `0xf48cb358` | download/transfer state machine |
| `process_dn_rx` | `0xf486d950` | LOKE bulk/command receive |
| session state | `0xf4cd49f8` | total/cursor/armed/dest/chunk |
| session globals | `0xf4cd4a00..0xf4cd4a48` | dest cursor, armed, chunk, etc. |
| `cd_v3_smp_thread_handler` | `0xf48cc908` | persistent download worker |
| worker callback slot | `0xf4f318f8` | `ldr x9,[..,#0x8f8]; blr x9` at `0xf48ccd5c` |
| descriptor pointer slot | `0xf4f31910` | load at `0xf48ccd48`; passed as x0 |
| static staging destination | `0x880010000` | selected when declared size >= `0x2000001` |
| static staging transfer size | `0x2020000` | rounded from `0x2000001` to 0x20000 |
| input ring slots | `0x890010000` ×4 × `0x2000000` | compressed input path |
| parallel slots | `0xd1800000` ×4 × `0x1e00000` | mode-0 skip path |
| accumulator base | `0xc8000000` | worker last=0 linear output |
| BSS callback target | `0xf4f318f8` | current takeover slot |
| old text-overwrite target | `0xf486e12c` | historical, retired |
| `blk_bread` / `blk_bwrite` | `0xf4850ef8` / `0xf48510f4` | block I/O vtable |
| block shift | 9 | 512-byte sector addressing |
| `sha256` | `0xf486ee38` | hash helper |
| `screen_cursor` | `0xf48554a0` | returns current display line |
| `screen_printf` | `0xf4855e58` | screen text helper |
| `display_update` | `0xf48090bc` | display refresh |
| OTP SMC ID | `0xC2001014` | OTP control SMC |
| KEY2 write/use selectors | `0x16` / `0x17` | program custom KEY2 / set USE2 |
| KEY2 read selectors | `0x114` / `0x115` | check KEY2 / read USE2 |
| KEY1 production selectors | `0x1` / `0x2`, `0x100` / `0x101` | factory Samsung key slot (what LK wrappers call) |
| key-check status | `0xd5d30214` / `0xd5d30213` / `0` | not programmed / invalid-different / matching |
| OTP struct | 0xa0 bytes | `key[0:32]`, zeros to `0x80`, `key_len=32`, `crc32(key)` |
| OTP key CRC | `0x8C53BDC3` | verified from ST1/HMAC derivation |

### 4.1 Download worker behavior

- `cmd102` sub 0/1/5 sets mode byte; sub 2/6 declares/arms transfer; sub 3/7
  commits a job.
- Declared size `>= 0x2000001` selects static destination `0x880010000`.
- v3 worker `f48cc908` processes queued jobs. `last=0` jobs copy output to
  `dest + accumulated_total` with no bounds check on EZIF (checked in later
  `SKEZL1` build). Accumulated total can be advanced arbitrarily; jobs must
  stay within individual/job bounds (`< 0x1e00001`, block `<= 0x100000`).
- A mode-0 job with `PARAM` (empty PIT flash filename) is rejected with
  `0xFFFFFF82` before block I/O, allowing "skip" jobs that advance the total
  without writing main RAM.
- Worker calls `x9 = [0xf4f318f8]` with `x0 = [0xf4f31910]` after job copy.
  Original getter `0xf486e238` returns a nonzero pointer. **Returning 0 takes
  the `0xf48ccd84` `[CD_SMP] Error in completing(...)` branch and resets on
  hardware; returning nonzero stays in Download mode.**

### 4.2 Original text-overwrite route (retired)

- Earlier design wrote a loader to `0xf4800100` in LK text and called it via
  `0xf4f318f8`. Hardware Stage 1 reset: `0xf4800000..0xf4950fff` is mapped
  EL1 RX read-only (`0x7c7` PTE), so the 1 MiB write faulted. Retired.
- Historical emulation proved the linear-write primitive and callback
  overwrite; do not use the old `0xf4800100` cave on hardware.

### 4.3 Static-NC staged takeover (current)

- Pre-phase (no commit): `cmd102:0`, `cmd102:2(0x2000001)`, then `0x2020000`
  bytes in `0x20000` chunks → USB DMA into `0x880010000`.
- Loader linked/staged at `0x880010100` (page offset `0x100`); bundle at
  `0x880020000` (+`0x10000`).
- 16-job stream (all `last=0`):
  - 13 linear mode-5 LZ4 jobs fill `0xc8000000..0xdec00000` (zeros)
  - skip 0 `PARAM`: `0xdec00000 -> 0xed312000` length `0xe712000`
  - skip 1 `PARAM`: `0xed312000 -> 0xf4f318f8` length `0x7c1f8f8`
  - final mode-0 BOOT trigger writes 8 bytes `0x880010100` to `0xf4f318f8`
- Total accumulated length `0x2cf318f8`; 36 commands / 273 chunks /
  `0x2220000` wire bytes for full stream (with trigger; 34/272/0x2200000
  without trigger; same with custom callback target except 8-byte value).
- Two parallel slots only; skip copy destinations stay below `0xe0000000`.

---

## 5. Current offline tooling and artifacts

### 5.1 Files

- `SVE-2026-3546/resolve.py` — resolves s5e9945 LK offsets, static-NC layout,
  OTP write/read wrappers/selectors/status constants, emits `offsets.py`,
  `loader_profile.h`, `link.ld`.
- `SVE-2026-3546/preflight.py` — fail-closed offline/live-read-only preflight;
  detects modes 0/1/2/3; validates static-NC layout, skip bounds, bundle/PIT/BL,
  getprop/live-PIT snapshots, OTP selectors; mode 3 requires one SMC site and no
  fuse/flash markers.
- `SVE-2026-3546/transport_v2.py` — safe-by-default host transport; dry-run
  without `--execute`; execute requires `--i-understand-usb-write`; apply
  requires `--i-understand-fuse`; supports `--mode probe|verify|apply|otp|smoke`,
  `--omit-trigger` (smoke only), `--callback-address` (smoke only).
- `SVE-2026-3546/emu/payload_stream.py` — static stage payload + 16-job
  manifest builder; supports `--callback-address`.
- `SVE-2026-3546/emu/cmd102_harness.py` — Unicorn LOKE cmd-102 state machine
  and worker harness (70/70 self-test).
- `SVE-2026-3546/emu/loader_harness.py` — Unicorn loader harness with stubbed
  SMC, block I/O, SHA-256, screen helpers, failure injection, OTP struct
  verification, LZMA call counting.
- `SVE-2026-3546/emu/run_loader_tests.py` — 55-check loader suite.
- `SVE-2026-3546/emu/run_skip_tests.py` — skip/static-staging/stream suite.
- `SVE-2026-3546/loader/payload.c` — mode 0/1/2/3 loader.
- `SVE-2026-3546/loader/smoke.c` — display smoke stub returning nonzero.
- `SVE-2026-3546/loader/smoke_min.c` — minimal return-0 stub with marker.
- `SVE-2026-3546/loader/smoke_ret1.c` — minimal static return-1 stub (no
  screen calls, no SMC, no flash I/O) — next hardware test.
- `SVE-2026-3546/build_loader.sh`, `build_smoke.sh` — build scripts.
- `docs/hardware-stage1a-diagnostics.md` — Stage 1a hardware findings and
  revised approach.

### 5.2 Loader modes

| `LOADER_MODE` | Behavior | Size | SHA-256 |
|---|---|---:|---|
| 0 probe | decode/validate bundle/PIT/hashes, print `ALL HASH MATCH`/`PROBE OK`; no SMC/flash I/O | 3,141 B (`0xc45`) | `0c7ee3d6…44e6` |
| 1 verify | additionally read all target partitions and compare hashes; print `VERIFY OK`; no SMC/writes | 3,486 B (`0xd9e`) | `8595e776…7ee1` |
| 2 apply | validate, predecode all images once before fuse, SMC KEY2 program/use (`0x16`/`0x17`), flash predecoded images + readback hashes, PIT last; `KEY FUSED`/`FLASH DONE` | 3,936 B (`0xf60`) | `19bb3181…e40a` (corrected KEY2 build) |
| 3 OTP probe | read-only: validate bundle/PIT, call SMC KEY2 selectors `0x114`/`0x115`, print `OTP KEY BLANK`/`OTP USE 0`/`OTP PROBE OK` or `OTP PROBE FAIL`; result 6 on unsafe state; no writes | 3,744 B (`0xea0`) | `b9d33942…7b5c` (corrected KEY2 build) |

Bundle unchanged: SHA-256 `1b53ce7fa9562d2de371c9f874214912e87239533fb5c05db5fc904bed6b5b41`, size `0x65034d`.

Smoke artifacts:

- `loader_smoke.bin`: 91 B, returns nonzero, prints `STAGE1A OK`; SHA-256
  `fff91868…cbc`
- `loader_smoke_ret1.bin`: 24 B, no screen calls, returns 1; SHA-256
  `14a02d0c…c445` (prepared, not yet tested on hardware)
- `loader_smoke_min.bin`: 24 B, no screen calls, returns 0 (was used for
  diagnostics; returns 0 and resets on hardware)

### 5.3 Mode 2 shortening and KEY2-use behavior

- Before fuse, mode 2 decodes/validates every image once into a packed arena at
  `DECOMPRESS_ADDRESS` (`0xf0000000`, capacity `0x2000000`) using 16-byte
  alignment. Total raw images `0x1856d40` fits.
- After fuse only `blk_bwrite` + `blk_bread` + readback SHA-256 run; no second
  LZMA decode. Decode count dropped from 26 to 13.
- The loader calls KEY2 write selector `0x16` then USE selector `0x17`
  (corrected from the earlier erroneous KEY1 selectors `1`/`2`). Write or
  use failure both stop before flash and display `FLASH FAIL`; use failure
  happens after `KEY FUSED` (key is irreversibly fused; no flash follows).
  Source defaults and resolver output both use `0x16`/`0x17`; mode 2/3
  binaries were rebuilt offline with the corrected selectors.

### 5.4 Stage 2 OTP probe

- Mode 3 validates bundle/PIT, then calls SMC `0xC2001014`:
  - KEY2 check selector `0x114` with 0xa0-byte candidate-key struct:
    `0xd5d30214` = not programmed, `0xd5d30213` = invalid/different,
    `0` = matching key.
  - KEY2 use-read selector `0x115` with x2=x3=0; reads USE2 value from x2.
- Safe pre-fuse state requires KEY2 check `0xd5d30214` and USE2 status 0/value 0.
- Corrected offline: the earlier Stage 2 probe used `0x100`/`0x101`, which
  are the factory **KEY1** selectors; retail devices normally have KEY1 fused
  with Samsung's key and USE1=1, so that probe result says nothing about KEY2.
- Modes 0/1 have no SMC; mode 2 has one SMC site (write/use helper); mode 3 has
  one SMC site (read-only helper).
- EL3 behavior of KEY2 selectors `0x114`/`0x115` and `0x16`/`0x17` remains
  `[unverified-hardware]` on s5e9945; do not fuse based only on static
  understanding.

### 5.5 Recovery firmware and backups

`work/recovery/` (hashes in `work/recovery/VERIFY.md`):

- `AP_S921BXXUHEZIF_RESIGNED.tar.md5` — SHA-256 `91ca209b…0057`
- `BL_S921BXXUHEZIF_RESIGNED.tar.md5` — SHA-256 `78158cdd…59d1`
- `CP_S921BXXUHEZIF_RESIGNED.tar.md5` — SHA-256 `b807ea20…29ad`
- `CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` — SHA-256
  `8cc1b534bd494b6697b86729027a4cfb6f2a9f73b6de8eacde47935624d2ac02`
  (re-signed PIT embedded; stock PIT member replaced)
- `HOME_CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` — SHA-256
  `b167fe7bc499d86292fdd77f5bf3127706c299f58bedb301150e05b27c2d3611`
  (data-preserving; no PIT member; re-signed prism/optics; stock cache and
  download-list preserved)
- Re-signed PIT `work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit` — SHA-256
  `281612e1d35584924b91d74b4526e6ff29ef8125ba091a3d049bc6e99dbbbc11`
- All Odin TAR MD5 trailers recomputed/validated offline; CodeSigner ST2/AVB
  verified offline.

Backups under `/home/casual/s24-sve/backups/`:

- `2026-12-29-pre-stage0-test/` (20 GiB recovery archives not duplicated)
- `2026-12-29-pre-static-nc/`
- `2026-12-29-pre-otp-probe/`
- `2026-12-29-pre-hardware-diagnostics/` (code/docs/smoke binaries/manifests,
  signer keys, bundle, re-signed PIT, recovery notes; `SHA256SUMS` verified)

**No stock rollback after Stage 3:** KEY2 and `USE_ROM_SEC_BOOT_KEY` are OTP
fuses; once programmed, only matching custom-signed firmware can boot. Keep
signing keys and recovery set safe. No verified EUB/ISP recovery path exists.

---

## 6. Offline validation (current)

All green `[emulated]`/offline:

- `cmd102_harness.py --selftest`: **70/70**
- `run_loader_tests.py`: **55 checks, 0 failures**
  - relocated loader base `0x880010100`, static-stage payload execution
  - static staging offset markers
  - probe/verify/apply success and negative paths
  - OTP mode 3 success + selector struct ABI + 5 fail-closed states + bad
    bundle never calls SMC
  - selector-2 failure reports `FLASH FAIL`, stops before flash
  - shortened flow: 13 LZMA decodes total, all before fuse SMC, no post-fuse
    LZMA, predecoded arena contents, PIT last
- `run_skip_tests.py`: **0 failures** (PARAM rejection, skip/parallel ring,
  callback trigger, static staging arm/receive/next-arm, stream/manifest
  bounds)
- `preflight.py`: **0 failures for loader modes 0/1/2/3**
- `transport_v2.py` dry-runs: modes `probe`/`verify`/`apply`/`otp` pass with
  per-mode manifests; 36 commands / 273 chunks / `0x2220000`; cross-mode
  manifest rejected
- Full real-LZMA mode-0 probe: `PROBE OK`, 114.4 s, result 0, no SMC/IO
- Offline `loader_smoke_ret1` build + manifest dry-run passed; real LZMA etc.

---

## 7. Hardware testing log (SM-S921B, fuse-free)

Phone was in Download mode `04e8:685d` for each test; no fuse/flash happened.

| # | Test | Data sent | Result |
|---:|---|---|---|
| 1 | Stage 1a smoke v1: static stub prints `STAGE1A OK`, returns 0 | full static stage + 16 jobs + trigger to `0x880010100` | no text; USB disappeared; rebooted to Maintenance Mode |
| 2 | Stage 1a smoke retry | same | progress bar ~5–10%; no text; reboot to Maintenance Mode |
| 3 | Minimal static stub `mov w0,wzr; ret` (returns 0, no screen) | same stream, callback `0x880010100` | reboot |
| 4 | No-trigger diagnostic (staged smoke_min loader but omitted trigger) | static stage + 13 prefill + 2 skips; 34 cmds / 272 chunks | **stayed in Download mode**; bar ~5–10%; no reboot |
| 4b | Callback-gadget test attempt | same, target `0xf489128c` | timed out during initial handshake on reused Download session; no plan sent |
| 5 | Callback to LK mid-function `0xf489128c` (`mov w0,wzr; ret`, returns 0) | full stream, trigger writes callback slot | reboot |
| 6 | Callback to proper LK function `0xf4801bfc` (`pacibsp; mov w0,wzr; autibsp; ret`, returns 0) | full stream | reboot |
| 7 | Callback to original getter `0xf486e238` (returns nonzero pointer) | full stream, trigger writes original value | **stayed in Download mode** |
| 8 | Callback to LK function `0xf48180bc` (`pacibsp; mov w0,#1; autibsp; ret`, returns 1) | full stream | **stayed in Download mode** |
| 9 | Static-NC smoke returns 1 **with screen calls** (`STAGE1A OK`) | full stream, callback `0x880010100`, `loader_smoke_nz.bin` | reboot (no text observed) |
| 10 | Minimal static return-1 no screen calls (`loader_smoke_ret1.bin`) | full static stream, callback `0x880010100` | USB disappeared / reboot (reset) |
| 11 | RO-PTE stream (`--stage-readonly`, rewrites `0xf4a44000` to `0x880000781`) + `loader_smoke_ret1.bin` | 18 jobs / 40 cmds / 275 chunks / `0x2260000` | USB disappeared / reboot (reset) |
| 12 | Read/DMA landing probe (`--read-probe`): fake descriptor at `0x880010000`, canary `0x880010000` at `+0x20`, original getter callback, trigger writes descriptor slot `0xf4f31910` | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, 32-byte trigger | **stayed in Download mode** (`04e8:685d` still visible after trigger) |
| 13 | Zero-canary confirmation (`--read-probe --read-probe-canary 0`), manifest `07956b94…28f4d` | same 16-job stream, canary `0` in stage and trigger | **USB disappeared / reboot (reset)** — confirms test 12 was real landing, not an unlanded-nonzero false positive |
| 14 | LK-chain smoke (`--lk-chain`, manifest `471e40ac…e556`): RO-PTE + restore/TLBI/IC chain + eret to `loader_smoke_ret1` | 18 jobs / 40 cmds / 275 chunks / `0x2260000` | **USB disappeared / reboot (reset)**; phone returned to Android MTP `04e8:6860` |
| 15 | LK-chain screen smoke (`--lk-chain`, manifest `7dad7108…e270`): same chain, `loader_smoke` prints `STAGE1A OK` then returns to park loop | same 18-job stream, USB polled every 100 ms | USB `04e8:685d` **stayed visible ~6.7 s after the trigger**, then disappeared (USB watcher transition at t=9.72 s from launch; trigger at ~3 s); phone later back in Android MTP. Timing indicates the chain did not fault immediately at the trigger; consistent with loader reaching the park loop and a watchdog reset during the 10 s settle. Retest 2026-12-30T17:13:07Z reproduced the same timing: USB disappeared 9.62 s after launch (~6.6 s after trigger). Screen observation pending. |
| 16 | No-PTE MMU-off chain screen smoke (`--lk-chain-mmu-off`, manifest `0da19574…4c10`): IC helper → bridge → `mmu_disable` → bridge → loader | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, USB polled 25 s | **USB `04e8:685d` stayed connected for the entire 25 s watcher and beyond** (device still `04e8:685d`, no reset). Unlike all PTE-job runs; **screen confirmed `STAGE1A OK`** (photo), so the context-restore/IC/mmu_disable/bridge staged loader path works. Stage 1a hardware execution achieved. |
| 17 | Stage 1b mode-0 probe via `--lk-chain-mmu-off` (manifest `d66bab58…0dd4`, `loader_mode0.bin`) | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, 60 s settle | **PASS on hardware**: USB stayed `04e8:685d`, screen shows `ALL HASH MATCH` and `PROBE OK` (photo). Stage 1b passed; no SMC/flash I/O. |
| 18 | Stage 2 read-only OTP probe via `--lk-chain-mmu-off` (manifest `2b984846…f944`, `loader_mode3.bin`) | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, 30 s settle | **Probe executed read-only; screen shows `ALL HASH MATCH` (green), `OTP KEY DIFF` (red), `OTP USE SET` (red), `OTP PROBE FAIL` (red)**. Selector 0x100 returned `0xd5d30213`, selector 0x101 returned status 0 with nonzero USE value. USB stayed `04e8:685d`; no fuse/flash I/O. **Correction (offline audit): this run used the factory KEY1 selectors 0x100/0x101, not KEY2 (0x114/0x115); KEY1 being fused/used is normal on a retail Samsung device and does not show KEY2 state. Re-probe KEY2 before deciding Stage 3.** |
| 19 | Stage 2 corrected KEY2 read-only probe via `--lk-chain-mmu-off` (manifest `a40e8adf…aca0`, `loader_mode3.bin` `b9d33942…7b5c`) | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, 30 s settle | **PASS**: USB stayed `04e8:685d`; screen shows `ALL HASH MATCH`, `OTP KEY BLANK`, `OTP USE 0`, `OTP PROBE OK` (all green; photo). KEY2 selectors `0x114`/`0x115` work; custom KEY2 slot unfused and USE2=0. No fuse/flash I/O. Stage 3 potentially viable. |
| 20 | Stage 2 mode-1 read-only partition verify via `--lk-chain-mmu-off` (manifest `b83b79ff…d8fd`, `loader_mode1.bin` `8e690b3e…a894d`) | 16 jobs / 36 cmds / 273 chunks / `0x2220000`, 60 s settle | **USB `04e8:685d` stayed connected; screen shows `ALL HASH MATCH` (green), `VERIFY FAIL` (red)**. Expected on unmodified stock device: bundle contains re-signed images while live partitions are stock-signed; mode-1 is for post-write/matching images, not a pre-write fault. No SMC/flash writes. |

Read-probe interpretation: the worker called the original getter `0xf486e238` with
`x0 = 0x880010000`; getter returned a nonzero value (`ldr x0, [x0, #0x20]`).
The only clean-branch value is the exact canary `0x880010000`, so this is strong
evidence that the staging DMA landed and the CPU can read `0x880010000`. Caveat:
any nonzero value keeps the worker alive (other nonzero goes to `0xf48ccda4`),
so a false positive from unlanded nonzero DRAM is ruled out by a confirmation run
with the canary set to `0`: landed → getter returns 0 → reset; unlanded nonzero →
stays alive.

Observations/notes:

- The download UI progress bar commonly showed ~5–10% before a reset or during
  the waiting/no-trigger state; it is not a reliable success indicator.
- Reusing the same Download-mode session after a completed/failed run can make
  the next handshake time out (30s) before sending a plan; always reboot to
  Maintenance and enter fresh Download mode between tests.
- The phone got hot after repeated runs; stop tests and let it cool.
- No fuse, flash, erase, write to user partitions or user data occurred.

---

## 8. Root-cause analysis and open problems

### 8.1 Proven: returning 0 from callback resets

`[hardware observation]` + `[static-verified]`:

- Worker at `0xf48ccd5c` calls `x9 = [0xf4f318f8]` with `x0 = [0xf4f31910]`.
- If return `x0 == 0`, it branches to `0xf48ccd84`, logs
  `"[CD_SMP][%s(%d)]: Error in completing(%d)\n"` (`decomp_data_from_v3_smp_layer`),
  then loops. On hardware this path resets the phone. Returning a nonzero value
  (original getter pointer or 1) stays alive in Download mode.
- Consequence: all earlier smoke stubs returning 0 were not valid execution
  probes; only tests returning nonzero can be interpreted.

### 8.2 Static-NC execution vs screen calls still ambiguous

Last static smoke (`loader_smoke_nz.bin`) returned 1 but called
`screen_cursor` → `screen_printf` → `display_update` before returning; it reset
with no text. It could be:

1. Execution at `0x880010100` faulted before screen calls (page permission/WXN
   or staged data absent/corrupt), or
2. Execution and basic stub ran but one of the screen/display helpers faulted.

`loader_smoke_ret1.bin` (24 B, branch over marker to `mov w0,#1; ret`, **no
screen calls**) was run on hardware and **reset**, as did the RO-PTE stream
(descriptor `0x880000781`) with the same stub. That rules out screen helper
calls and WXN-as-sole-cause.

The read/DMA landing probe (fake descriptor at `0x880010000` with canary at
`+0x20`, original getter callback, descriptor pointer slot repointed) **stayed
in Download mode**, proving staging DMA landing and CPU readability. The
zero-canary confirmation run **reset**, ruling out the unlanded-nonzero false
positive. The remaining blocker for static-NC execution is therefore execute
permission (stale TLB/walk-cache from the initial `0x745` PXN mapping, WXN, or
the PTE rewrite not taking effect), not landing. Next route: LK-text ROP/JOP
with data/chain in low RAM (or the staged readable page), avoiding execution
from writable memory.

### 8.3 Page-table audit for `0x880010000`

`[static-verified]` / `[emulated]`:

- Static map table at `0xf49f6d30`; CPDN entries at `0xf49f6f10`:
  - `0x898010000..0x89a010000` flags `0x705` (`CPDN_CACHE`)
  - `0x880010000..0x898010000` flags `0x701` (`CPDN_NONCACHE`)
  - `0x890010000..0x898010000` flags `0x705` (`CPDN_USB_BUF`)
- `mmu_map_cpdn` at `0xf482d2f0` called from `sbl_usb_init` at `0xf486cf50`
  (single direct caller), before Download-mode USB transfers. It disables
  M/C, maps the three CPDN entries via `0xf482cea4`, executes `dsb sy`,
  re-enables M/C, runs `ic iallu; isb`.
- Emulating `0xf482cea4` for `0x880010000..0x898010000` with
  `TCR_EL1=0x00000011b51c351c` produced 2 MiB block descriptors starting
  `0x880000701`; for address `0x880010000`, flags `0x701`:
  - valid block, AF=1, SH=inner shareable, AttrIdx=0 (MAIR byte0 `0x44` =
    Normal Non-cacheable), AP[2:1]=00 (EL1 RW, EL0 no access),
    **UXN=0, PXN=0** → executable in the page tables.
- `SCTLR_EL1.WXN` bit 19: if set, any region writable at EL1 is XN at EL1.
  Neither LK nor `bl2.bin` clears WXN in the code audited; LK only toggles
  M/C/I bits; BL2 only ORs I-cache bit. Architectural warm-reset WXN value is
  UNKNOWN; BootROM/BL2 runtime value is `[unverified-hardware]`. This is a
  live suspect if the minimal static return-1 test resets.
- Linux/Arm baselines with WXN=0 use `0x30d00800 | M|C|I` (e.g.
  `0x34d50838`), but live `SCTLR_EL1` has not been read on the device.

### 8.4 USB DMA / static landing audit

`[static-verified]` / `[emulated]`:

- `process_dn_rx` (`0xf486d950`) armed bulk path does not copy bytes in LK; it
  advances cursor and calls `0xf4816998(dest_cur, chunk)` to arm the next
  transfer.
- `0xf4816998` stores `dest` at `[0xf4c79000+0x3cc+0xb4]`, length at `+0xbc`,
  and calls `0xf4845178(controller, dest, len, 0xc0000)`.
- `0xf4845178` dispatches through USB ops struct at `0xf4a031d8`, offset
  `+0x38` → `0xf4848e58` → `0xf4847bb4`.
- `0xf4847bb4` builds the transfer descriptor and stores the full 64-bit buffer
  address low/high at descriptor `+0`/`+4` (`stp w10, w11, [x0]` at
  `0xf4847cd4`, with `x11 = x10 >> 32`). No bounce buffer or 32-bit truncation
  visible in this path.
- So LK arms USB DMA directly at `0x880010000`; CPU mapping is Normal NC so no
  data-cache maintenance is needed. Actual DMA landing remains
  `[unverified-hardware]` because the Unicorn harness writes stage bytes in
  Python (`stage_receive`), not through USB DMA.

### 8.5 Root cause of RO-PTE / LK-chain resets: page table is read-only

`[static-verified]`:

- LK's own memory-map setup (`0xf482d0a0`, table at `0xf49f6d30`, mapper
  `0xf482cea4`) maps the image range `0xf4800000..0xf6000000` with 4 KiB pages.
  The page-table region `0xf4a21000..0xf4a62000` is mapped with descriptor
  `0x200000000007c5`: valid page, AttrIdx=1, AP[2:1]=11 (EL1 read-only),
  **PXN=1** (non-executable).
- The staging L2 descriptor slot `0xf4a44000` lies inside that read-only page.
  The worker's 8-byte mode-0 write to `0xf4a44000` therefore raises a data
  abort before the trigger job is processed. That matches LK `mmu_map_cpdn`
  disabling the MMU via `0xf48289e4` around its own page-table writes and
  re-enabling via `0xf482898c`.
- Consequence: hardware tests 11, 14, and 15 (all streams with the `pte` job)
  never reached the callback/chain; the ~6.6 s USB lifetime was the worker
  fault/watchdog path. The earlier RO-PTE and LK-chain resets do not prove
  anything about TLBI/WXN.

### 8.6 New no-PTE LK chain (`--lk-chain-mmu-off`)

`[offline-validated, unverified-hardware]`:

- Removes the page-table write entirely (16-job static stage: 13 linear,
  2 skips, 32-byte trigger, `0x2220000` wire bytes).
- Context 0 erets to `ic iallu` helper `0xf48283f8`, bridges via
  `0xf4830330` to context 1; context 1 erets to `mmu_disable` `0xf48289e4`
  (clears `SCTLR_EL1.M/C`, identity-mapped LK/high RAM), whose `ret` enters
  the bridge with `x9 = loader` (`0x880010100`) and `x23 = loader arg`, so
  the staged loader runs with the MMU off, bypassing WXN, TLB and page
  permissions.
- Screen-smoke manifest:
  `/tmp/opencode/manifest_smoke_screen_mmuoff.json`
  SHA-256 `0da195747ff60eca1ea5cbd0ddaf934a7f3f08b7b90f96c98685ad362c8e4c10`,
  loader `/tmp/opencode/loader_smoke_screen.bin`
  (`fff91868…facdbc`). Dry-run passes (16 jobs/36 cmds/273 chunks); skip tests
  remain 0 failures.

### 8.5 Other open questions

- `[unverified-hardware]` KEY2 read selectors `0x114`/`0x115` behavior under
  EL3 (Stage 2; corrected build not yet run).
- `[unverified-hardware]` KEY2 write/use selectors `0x16`/`0x17` fuse
  programming semantics and post-fuse boot behavior (Stage 3; irreversible).
- `[unverified-hardware]` two-skip parallel path on real hardware (no-trigger
  test kept device alive through both skips, which is good evidence the stream
  itself works, but full callback path still blocked by static entry issue).
- `[unverified-hardware]` screen helper call path from a callback/stub.
- `[unverified-hardware]` recovery flashing/power-loss behavior.
- Live PIT capture, fresh getprop, and optional OTP probe remain to be done on
  device during Stage 2 with approval.

---

## 9. Alternative exploit paths if static-NC execution fails

1. **LK callback ROP/JOP in executable LK text** `[implemented offline,
   unverified-hardware]`:
   - Callback call is proven with x0 = `[0xf4f31910]`. Trigger job currently
     writes callback slot `0xf4f318f8`; it can be extended/combined to also
     write pointer slot `0xf4f31910` (adjacent +0x18) with a controlled
     pointer into data staged in low RAM (worker linear writes to `0xc8000000`
     work in hardware no-trigger test) or static staging.
   - Point callback at an existing executable LK text function/gadget; use fake
     data/ROP stack in low RAM. LK text is executable; data pages do not need
     execute permission, bypassing WXN/NX on writable memory.
   - Candidate requires careful ABI/gadget audit (PAC/BTI landing pads not yet
     verified; original getter starts with `cbz` before `pacibsp` and is called
     indirectly, suggesting BTI is not enforced or landing-pad rules differ).
   - Implemented route `--lk-chain`: RO-PTE write + trigger installs
     callback `0xf49488e0` (vendor context-restore trampoline) and descriptor
     pointer to context 0 at `0x880018000`; contexts at
     `0x880018000/0x880019000/0x88001a000`, stack `0xc8800000`. Context 0
     erets to TLBI helper `0xf48283dc`, returns through bridge `0xf4830330`
     (`mov x0, x23; br x9`, re-enters restore with context 1), context 1
     erets to `ic iallu` helper `0xf48283f8`, bridge to context 2, context 2
     erets to loader `0x880010100` with `x30 = 0xf48cce2c` (`b .`) park.
     This handles both WXN=1 (RO page) and stale TLB (TLBI) without touching
     SCTLR. Offline: `run_skip_tests.py` validates the 18-job plan and
     emulates the full restore/TLBI/IC/loader sequence. Manifests:
     `/tmp/opencode/manifest_smoke_ret1_lkchain.json` (SHA-256 `5a80c776…`)
     and `/tmp/opencode/manifest_mode0_lkchain.json` (`6fb31426…`), awaiting
     operator approval and a fresh Download-mode session.
2. **Clear/avoid WXN via existing LK code** `[proposed]`:
   - LK has `msr sctlr_el1, x0; ret` helper at `0xf4828070` and existing MMU
     helpers. Blindly calling these is dangerous; only after a safe control
     flow proof / known SCTLR value. Not attempted.
3. **UP_PARAM unsigned write + boot-logo JPEG decoder OOB**:
   - Leg 1 unsigned write is present on S24; leg 2 decoder OOB is present and
     forward-only from `0xfb600000`. Could be researched for a target above
     `0xfb600000` or redirected write; no S24 code-execution chain known.
4. **Revisit LK text overwrite at `0xf486e12c`**:
   - Historical emulated path; needs solution for LK text RO page (`0x7c7`
     PTE) and I-cache coherence. Not currently favored.

---

### 8.7 Stage 2 hardware result and corrected KEY1/KEY2 audit (2026-12-30)

`[hardware observation]` + `[offline audit correction]`:

- Test 18's mode-3 probe called SMC `0xC2001014` read-only selectors
  `0x100`/`0x101` and displayed `OTP KEY DIFF`, `OTP USE SET`,
  `OTP PROBE FAIL` (result 6, no writes).
- **Those selectors are KEY1, not KEY2.** Disassembly of LK wrappers
  `0xf4824220`/`0xf4824414`/`0xf4824670`/`0xf4824718` and public Exynos OTP
  ABI (CVE-2024-56426 README, `otp_v20.h`) show:
  - KEY1 (factory Samsung): write `0x001`, use `0x002`, check `0x100`,
    read-use `0x101`
  - KEY2 (custom-key slot): write `0x016`, use `0x017`, check `0x114`,
    read-use `0x115`
- LK only has wrappers for KEY1, so the earlier resolver extracted KEY1
  selectors and wrote them into `loader_profile.h` as `OTP_KEY2_*`. The
  original upstream `payload.c` correctly used `0x16`/`0x17`; the local port
  overwrote them with `1`/`2` and `0x100`/`0x101`, and the tested
  `loader_mode3.bin` therefore probed KEY1, not KEY2.
- A retail SM-S921B is expected to have KEY1 fused with Samsung's factory key
  and USE1 set, so `OTP KEY DIFF`/`OTP USE SET` on KEY1 is normal and does
  not establish that the custom KEY2 slot is fused. Stage 3 is **not** proven
  blocked; it is blocked pending a corrected read-only KEY2 probe.
- Offline fix applied: `resolve.otp_key2()` verifies the LK KEY1 wrappers
  (still checks struct/CRC/status ABI) but emits KEY2 selectors
  `0x16`/`0x17`/`0x114`/`0x115`; `loader/payload.c` defaults updated to
  `0x114`/`0x115` for read/check; loader modes 2 and 3 rebuilt with new
  hashes (mode0 `772376a0…7dc1`, mode1 `8e690b3e…a894d` unchanged; mode2
  `19bb3181…e40a`, mode3 `b9d33942…7b5c`). Corrected mode-3 manifest:
  `/tmp/opencode/manifest_mode3_mmuoff.json` (SHA-256
  `a40e8adf…aca0`, 16 jobs / 36 cmds / 273 chunks / `0x2220000`). The new
  probe calls `0x114`/`0x115` read-only: it should show `OTP KEY BLANK` /
  `OTP USE 0` if the custom KEY2 slot is still available, or `OTP KEY DIFF` /
  `OTP USE SET` if KEY2 itself is already fused. Do **not** run mode 2 until
  that corrected probe is approved and observed.

## 10. Next steps

1. **Wait for phone to cool; fresh Download-mode session.**
2. **Run minimal static return-1 test** (requires explicit user approval):
   - Manifest `/tmp/opencode/manifest_smoke_ret1.json`
   - Loader `/tmp/opencode/loader_smoke_ret1.bin`
   - Command:
     ```sh
     PY=/home/casual/s24-sve/venv/bin/python
     $PY transport_v2.py --manifest /tmp/opencode/manifest_smoke_ret1.json \
       --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
       --loader /tmp/opencode/loader_smoke_ret1.bin \
       --bundle /tmp/opencode/bundle_latest.bin \
       --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
       --mode smoke --execute --i-understand-usb-write --settle-seconds 10
     ```
   - Outcome A: stays in Download mode → static-NC DMA/execution works; fault
     is in screen helper calls. Then fix/avoid screen calls and proceed to
     mode-0 full probe.
   - Outcome B: resets → static-NC execution/permission (likely WXN) or landing
     is fault. Move to LK-text callback ROP/JOP route before spending more
     cycles on static RWX.
3. **If static execution works:** adapt mode-0 loader callback return to a
   nonzero value (currently `flash_all` returns 0 on success; that would hit
   the reset path); verify display messages, then Stage 1b full mode-0 probe.
4. **Stage 2 (separate approval):** live read-only PIT capture, fresh getprop,
   `preflight.py`, optional mode-3 OTP probe (`OTP KEY BLANK`/`OTP USE 0`/
   `OTP PROBE OK`).
5. **Stage 3 (separate, irreversible approval):** only on dedicated sacrificial
   device with backups, re-signed recovery set, power stability; KEY2 fuse +
   BL/PIT flash; no stock rollback after fuse.

---

## 11. Useful commands / checks

```sh
# Build loaders (modes 0/1/3; mode 2 requires explicit fuse flag)
cd /home/casual/s24-sve/SVE-2026-3546
PY=/home/casual/s24-sve/venv/bin/python
PYTHON=$PY LOADER_MODE=0 ./build_loader.sh --soc s5e9945 \
  /home/casual/s24-sve/work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5 \
  /home/casual/s24-sve/work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit
PYTHON=$PY LOADER_MODE=2 I_UNDERSTAND_FUSE=1 ./build_loader.sh --soc s5e9945 \
  /home/casual/s24-sve/work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5 \
  /home/casual/s24-sve/work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit

# Offline tests
$PY emu/cmd102_harness.py \
  /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
  --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit --selftest
$PY emu/run_loader_tests.py \
  --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
  --loader-dir /tmp/opencode \
  --bundle /tmp/opencode/bundle_latest.bin
$PY emu/run_skip_tests.py \
  --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
  --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
  --loader /tmp/opencode/loader_mode0.bin \
  --bundle /tmp/opencode/bundle_latest.bin

# Preflight
$PY preflight.py \
  --bl /home/casual/s24-sve/work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5 \
  --pit /home/casual/s24-sve/work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit \
  --bundle loader/bundle.bin --loader /tmp/opencode/loader_mode0.bin \
  --layout-pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
  --props /home/casual/projects/samsung-fw/S24-device-state/shareable/getprop-all.txt \
  --loader-mode 0
```

Stage 2/3 gating reminders:

- Default `transport_v2.py` is dry-run only.
- `--execute` requires `--i-understand-usb-write`.
- `--mode apply` additionally requires `--i-understand-fuse`.
- Never run mode 2 on a non-sacrificial device; no stock rollback exists after
  the KEY2 fuse.
