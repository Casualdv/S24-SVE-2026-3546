# s24-sve — Technical Handoff

**Project:** SVE-2026-3546 / CVE-2026-21155 port to Samsung Galaxy S24
(`SM-S921B`, Exynos `s5e9945`, firmware `S921BXXUHEZIF`, RP17)
**Working tree:** `/home/casual/s24-sve`
**Last updated:** 2026-12-29 (Stage 2 read-only OTP probe + shortened apply flow implemented offline)
**State:** offline analysis, loader, stream, emulation, transport dry-run, preflight
and recovery firmware were updated on 2026-12-29 for static-NC staging, the
read-only OTP probe (mode 3) and the shortened post-fuse apply flow (mode 2).
**No exploit, fuse, flash, erase, Heimdall or EUB operation has been run against
the device.** Only earlier explicitly authorized read-only USB/PIT captures were
performed. Every device stage requires separate explicit approval.

> **2026-12-29 superseding design — static-NC staged takeover.**
> The first hardware Stage 1 probe reset because the old loader write targeted
> `0xf4800100`, which LK maps RX read-only. The new design stages loader+bundle
> by USB DMA into LK's static destination `0x880010000` (declared size
> `0x2000001`, transfer `0x2020000` bytes, no commit), mapped Normal
> Non-cacheable/RW/executable (`0x701`; MAIR byte0 `0x44`). Loader is linked
> and executed at `0x880010100` (page offset `0x100`); bundle is at
> `0x880020000`. The worker stream is **16 jobs** (13 prefill + 2 PARAM skips
> + 8-byte callback trigger), total `0x2cf318f8`, all `last=0`; it writes only
> the BSS callback slot `0xf4f318f8 = 0x880010100`. Transport dry-run = 36
> commands / 273 chunks / `0x2220000` wire bytes. `WXN=0` and actual static-NC
> execution remain `[unverified-hardware]`. Recovery set now has a re-signed
> PIT inside re-signed `CSC_OXM` and a new re-signed `HOME_CSC_OXM`; see
> `work/recovery/VERIFY.md`. Read-only OTP selectors `0x100/0x101` are now
> implemented as `LOADER_MODE=3` (`transport_v2.py --mode otp`): selector
> `0x100` checks the KEY2 candidate struct, selector `0x101` reads the USE flag
> from `x2`; safe result prints `OTP KEY BLANK` / `OTP USE 0` / `OTP PROBE OK`,
> unsafe/error states print `OTP PROBE FAIL` and return 6 without flash I/O.
> Apply mode 2 now predecodes all images once into a packed `DECOMPRESS_ADDRESS`
> arena before the fuse (total `0x1856d40` fits `0x2000000`), so post-fuse work
> is only block writes/readback (no LZMA); selector-2 failure prints
> `FLASH FAIL` and stops. KEY2/USE OTP fuses remain irreversible.
> Offline validation after these changes: `cmd102_harness --selftest` 70/70;
> `run_loader_tests` 0 failures; `run_skip_tests` 0 failures (including
> static staging arm/receive/next-arm and stage offset markers); preflight
> modes 0/1/2/3 0 failures; transport dry-runs modes `probe`/`verify`/`apply`/
> `otp` 36 commands / 273 chunks / `0x2220000`; relocated full real-LZMA probe
> `PROBE OK` (114.4 s, result 0, no SMC/IO).
> Rebuilt loader hashes: mode0 `0c7ee3d6…44e6` (3,141 B), mode1
> `8595e776…7ee1` (3,486 B), mode2 `cd226c05…4f96` (3,936 B), mode3
> `a6972bfb…3d4e` (3,744 B); bundle unchanged `1b53ce7f…5b41`. Recovery
> CSC_OXM hash `8cc1b534…ac02`; HOME_CSC_OXM hash `b167fe7b…3611`.
> Backups: `backups/2026-12-29-pre-static-nc/` and
> `backups/2026-12-29-pre-otp-probe/`.

---

## 1. Current status at a glance

The objective is to make the locked S24 accept custom-signed bootloader/PIT
firmware:

1. Get code execution inside Download-mode LK via the op102 compressed-download
   worker bug.
2. From that loader, program a custom KEY2 in the phone's OTP (irreversible),
   flash the re-signed bootloader and PIT, and verify readback.
3. Recover with a complete custom-signed firmware set after the fuse.

### Completed offline (as of 2026-12-28)

- **Data-pointer v2 route replaces the old text overwrite.** No LK text is
  modified. The loader lives at `0xf4800100` in the zero padding before the
  exception vector page (`CODE_MAX = 0xf00`), and a final BSS write redirects
  the v3_smp callback slot `0xf4f318f8` to it.
- **Old 747 MB linear span is replaced by 20 jobs** with four mode-0 `PARAM`
  skip jobs that advance the accumulated total without writing main RAM over
  the hole/Teegris region:
  13 prefill LZ4 jobs `0xc8000000..0xdec00000` → skip to `0xed312000` →
  skip to `0xee000000` (bundle) → skip to `0xf4800100` (loader cave) →
  skip to `0xf4f318f8` (BSS callback) → 8-byte trigger write.
- **Compact stream:** 20 jobs total (`15` mode-5 LZ4/linear + `4` mode-0 skips
  + `1` mode-0 trigger), total `0x2cf318f8`, all `last=0`.
  `emu/payload_stream.py` builds the manifest.
- **Host transport:** `transport_v2.py` dry-run plan for mode 0/1/2 =
  46 commands, 75 chunks, `0x960000` wire bytes (9,830,400 bytes). Safe by
  default (no USB import unless `--execute`).
- **Loader:** `loader.bin` mode 0 = 3,057 B; mode 1 = 3,422 B; mode 2 = 3,808 B.
  Built with `-Oz -flto`, no BSS, fits `0xf00` cave. See §7.
- **Bundle:** `loader/bundle.bin` rebuilt against the final recovery BL and
  re-signed PIT; size `0x65034d`, SHA-256
  `1b53ce7fa9562d2de371c9f874214912e87239533fb5c05db5fc904bed6b5b41`.
- **Recovery firmware:** complete re-signed AP/CP/CSC/BL set in
  `/home/casual/s24-sve/work/recovery/` plus re-signed PIT in
  `work/sign_bl/`; verified offline (see §3.4 and `work/recovery/VERIFY.md`).
- **Offline tests re-verified 2026-12-29 (all green; backup taken first):**
  - `emu/cmd102_harness.py --selftest` — **70/70** checks pass.
  - `emu/run_loader_tests.py` — **32/32** checks, 0 failures.
  - `emu/run_skip_tests.py` — 0 failures.
  - `preflight.py` against final recovery BL/PIT/bundle/getprop — 0 failures
    for loader modes 0, 1 and 2.
  - `transport_v2.py` dry-runs — modes probe/verify/apply pass with their
    **matching per-mode manifest**: 20 jobs, 46 commands, 75 chunks,
    `0x960000` wire bytes. A mode-0 manifest is correctly rejected for modes
    1/2 (`manifest does not match rebuilt stream`).
  - Full real-LZMA probe — `PROBE OK` (~59.9 s), `result=0`, no SMC, no flash
    I/O (`writes=0`).
  - Manifest generation is byte-reproducible (`dc33eeab...`), and the final
    loader/bundle/recovery/PIT SHA-256s match §3.2/§3.4 and
    `work/recovery/VERIFY.md`.
  - Rollback backup: `/home/casual/s24-sve/backups/2026-12-29-pre-stage0-test/`
    (see §3.6).

### Remaining before any device stage

- **Hardware-only assumptions:**
  1. cold-cache / D-cache-eviction behavior of the `0xf4800100` cave on real
     silicon (`[unverified-hardware]`);
  2. four-skip parallel/request-queue behavior on real silicon
     (`[unverified-hardware]`).
- **Low reserved range audited (2026-12-29):** the new prefill and two
  parallel-ring copies do write through parts of `dadb0000-dfffffff`, but that
  range is a Linux-only dynamic audio/DisplayPort reservation and is ordinary
  RW RAM in Download mode. The four skips specifically bypass the
  `e0000000-e0100000` hole, `e7cae000-e7ffdfff`, `e7ffe000-e7ffffff` and the
  Teegris reservation `ed310000-ed311fff`. See §8.2 for the DTS arithmetic and
  LK MMU audit. No schedule change is needed.
  (`c3000000-c309ffff` and `c5000000-c618ffff` are below the `0xc8000000`
  stream start and are not touched.)
- **Stage 1 fuse-free probe requires explicit approval.** No device action is
  authorized by this document.
- Repo changes remain uncommitted on branch `s5e9945`.

---

## 2. Target device

Verified from
`/home/casual/projects/samsung-fw/S24-device-state/shareable/getprop-all.txt`:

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

Useful read-only snapshots:

- `/home/casual/projects/samsung-fw/S24-device-state/shareable/getprop-all.txt`
- `/home/casual/projects/samsung-fw/S24-device-state/shareable/iomem.txt`
- `/home/casual/projects/samsung-fw/S24-device-state/shareable/s24-runtime.dts`
- `/home/casual/projects/samsung-fw/S24-device-state/shareable/s24-runtime.dtb`
- `by-name.txt`, `partitions.txt`

Earlier live read-only PIT snapshot (ephemeral path
`/tmp/opencode/s24-pit-dump.bin`; `/tmp` may be cleaned):

- 8192 bytes, 49 PIT entries matching the EZIF layout, trailing bytes zero.
- Trailer is from older firmware: `S921BXXS5AYB2`, keyset `SRPWG24A005`,
  rollback `5`.
- Product `SM-S921B_EUR_XX_EKEY0` matches the replacement.
- Preflight accepts live rollback <= replacement rollback (5 <= 17).

---

## 3. Repository, artifacts and tooling

### 3.1 Git/repo state

- Main repo: `/home/casual/s24-sve/SVE-2026-3546`
- Branch `s5e9945`, base commit `a3dcf5f`
- Modified:
  - `android-resigner/src/bin/android_resigner.rs`
  - `android-resigner/src/resign/mod.rs`
  - `android-resigner/src/resign/templates.rs`
  - `build_loader.sh`
  - `loader/bundle.py`
  - `loader/lzma_dec.c`, `loader/lzma_dec.h`
  - `loader/payload.c`
  - `resolve.py`
- Untracked:
  - `android-resigner/config/s5e9945.json`
  - `emu/`
  - `preflight.py`
  - `transport_v2.py`
- Generated/gitignored: `offsets.py`, `loader_profile.h`, `link.ld`,
  `loader.bin`, `loader.elf`, `loader/bundle.bin`,
  `loader/bundle_expected.h`.
- No commit or push was made.

### 3.2 Current artifact hashes

| Artifact | Path | Size | SHA-256 |
|---|---|---:|---|
| Stock LK slice | `/home/casual/s24-sve/work/bl_split/sboot/bootload.bin` | `0x400000` | `c5dda61d313d82f0211e67122673d60467607803e512fbbdc4a68ee5afedf433` |
| Stock PIT | `firmware/stock/pit/E1S_EUR_OPENX.pit` | `0x1c70` | `f2481bc3afbe711588bbfd99ef46235823adfb6054beeda8821670f34d3deed0` |
| Re-signed PIT | `work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit` | `0x1c70` | `281612e1d35584924b91d74b4526e6ff29ef8125ba091a3d049bc6e99dbbbc11` |
| Final probe loader (mode 0) | `SVE-2026-3546/loader.bin` | 3,057 (`0xbf1`) | `cb44e4090a4cc7b6c6e50c70ebffa79be57fad7d4daeb8f00192363a87ca1a56` |
| Final bundle | `SVE-2026-3546/loader/bundle.bin` | `0x65034d` | `1b53ce7fa9562d2de371c9f874214912e87239533fb5c05db5fc904bed6b5b41` |
| Final recovery BL | `work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5` | 11,264,064 | `78158cdda474e836f6d56c9672011795dc762f81824be2a9a5b3ffd41e8b59d1` |

The older `work/sign_bl/BL_S921BXXUHEZIF_RESIGNED.tar.md5`
(`6bebe47e...`) was the BL before the Android recovery step. The final
recovery set is under `work/recovery/`.

### 3.3 Loader sizes

| `LOADER_MODE` | Purpose | Size |
|---|---|---:|
| 0 | probe (no SMC, no flash I/O) | 3,057 B (`0xbf1`) |
| 1 | read-only partition verify (no SMC, no writes) | 3,422 B (`0xd5e`) |
| 2 | KEY2 fuse + flash (requires `I_UNDERSTAND_FUSE=1`) | 3,808 B (`0xee0`) |

`CODE_MAX = 0xf00` (3,840 B); all modes fit the cave before `0xf4801000`.
Mode 2 has exactly one `smc #0` instruction site; modes 0/1 have none.

### 3.4 Recovery firmware set

Built with local `android-resigner` (Rust 1.101.0 installed via
`mise use -g rust@stable`; `s5e9945` config added; split
`--cp-output`/`--csc-output`; S24 keystorage duplicate-index handling added).
Outputs in `/home/casual/s24-sve/work/recovery/`:

| File | Bytes | SHA-256 |
|---|---:|---|
| `AP_S921BXXUHEZIF_RESIGNED.tar.md5` | 20,202,127,424 | `91ca209bef57d3df819a56a8b6927b966f37b8462a04ca98130c1b9eff2b0057` |
| `BL_S921BXXUHEZIF_RESIGNED.tar.md5` | 11,264,064 | `78158cdda474e836f6d56c9672011795dc762f81824be2a9a5b3ffd41e8b59d1` |
| `CP_S921BXXUHEZIF_RESIGNED.tar.md5` | 42,700,864 | `b807ea2009e968fbedf3185486e95b7a34ba6c272790b34e3183f5da3ed229ad` |
| `CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` | 344,903,749 | `274e6345a2ad67d4e12de4e45bf9b1788e4e561178404022af3b2f5b986f6e5b` |

Verified offline (details in `work/recovery/VERIFY.md`):

- Odin TAR MD5 trailers recomputed and matched for all four.
- Normal CodeSigner ST2 (P-384) signatures verified for every rebuilt
  non-sparse image (boot, init_boot, recovery, vendor_boot, dtbo, misc,
  modem, vbmeta, vbmeta_system) and re-signed BL members.
- Sparse CodeSigner signatures verified for `super.img`, `prism.img`,
  `optics.img`, `omr.img` (key type 1/REE, key index `0x3fbd5ba3`,
  rollback 17; sparse block size 4096).
- `vbmeta.img` / `vbmeta_system.img` AVB RSA-4096 signatures verified with the
  repo AVB public key; descriptors cover boot/init_boot/recovery/vendor_boot,
  logical partitions (system, product, system_dlkm, vendor, odm,
  vendor_dlkm), and chain partitions dtbo/prism/optics.
- Sparse images use the repo's Samsung `sparse` rule; generic
  `avbtool verify_image` reports the expected stock-style hashtree mismatch
  because the first sparse raw block carries the CodeSigner seed.
- Re-signed BL/PIT identity: `S921BXXUHEZIF`, product
  `SM-S921B_EUR_XX_EKEY0`, keyset `SRPWG24A017`, rollback 17.

### 3.5 Pinned sources/tools

- `SVE-2026-3546` upstream pinned at
  `555de0e8025d8e6fbf940fa949e3446cc11a7e06`, local in
  `/home/casual/s24-sve/SVE-2026-3546`.
- `CVE-2026-21155-SVE-2026-3546` at
  `f241ed992eb2192b0f861265c8038adfdf99c50b`.
- Python venv: `/home/casual/s24-sve/venv`.
- `clang`, `ld.lld`, `llvm-objcopy`, `python3`, `avbtool`, Rust/cargo via mise.

### 3.6 Rollback backup (2026-12-29)

Taken before the final Stage 0 offline test run:

`/home/casual/s24-sve/backups/2026-12-29-pre-stage0-test/` (116 MiB, all files
verified with `sha256sum -c SHA256SUMS`):

- `SVE-2026-3546.tar.gz` — full repo working tree (including uncommitted
  changes, generated loader files and build artifacts).
- `docs-status-handoff.tar.gz` — pre-test `HANDOFF.md`, `STATUS.md`, `docs/`.
- `work-small.tar.gz` — `work/sign_bl/`, `work/bl_split/sboot/bootload.bin`,
  and `work/recovery/VERIFY.md`.
- `loader_mode{0,1,2}.bin`, `bundle_latest.bin`, `manifest.json` — copied
  `/tmp/opencode` test inputs.
- `SVE-2026-3546.patch`, `git-status.txt`, `git-head.txt` — exact base state
  (`a3dcf5f2f1c90d432d057b2e319768bea513d6c3`, branch `s5e9945`).
- `README.txt` — restore commands.

The 20 GiB `work/recovery/` firmware binaries were not duplicated (their
SHA-256s are recorded in §3.4 and `VERIFY.md`, and they were not modified).
Restore examples from `/home/casual/s24-sve`:

```sh
tar -xzf backups/2026-12-29-pre-stage0-test/SVE-2026-3546.tar.gz
tar -xzf backups/2026-12-29-pre-stage0-test/docs-status-handoff.tar.gz
tar -xzf backups/2026-12-29-pre-stage0-test/work-small.tar.gz
```

---

## 4. Vulnerability and v2 exploit chain

### 4.1 High level

1. Host talks ODIN/LOKE on USB `04e8:685d` (interface 1, endpoints `0x01`
   out / `0x81` in), handshake `ODIN` → `LOKE`.
2. Host uses op102 subcommands (`0/5` mode, `2/6` declare/stage, `3/7` commit)
   to feed the v3_smp worker. Linear LZ4 jobs use mode 5; skip/trigger jobs use
   mode 0.
3. The v3_smp worker keeps an accumulated output total (`x23`) across jobs and
   copies linear decoded output to `dest + total` without a bounds check.
4. All jobs are `last=0`. Linear mode-5 jobs accumulate into low RAM; four
   mode-0 `PARAM` jobs advance the total without writing main RAM by taking the
   parallel-ring skip path.
5. The stream writes:
   - zero prefill at `0xc8000000..0xdec00000`;
   - bundle at `0xee000000` (7 MiB window; bundle is `0x65034d` bytes);
   - 1 MiB stock-byte restore window at `0xf4800100..0xf4900100` with the
     loader overlaid at `0xf4800100`;
   - final 8 bytes `0xf4800100` at BSS callback slot `0xf4f318f8`.
6. When the worker reloads the callback from BSS, it calls the loader directly
   at `0xf4800100`. No LK text overwrite or trampoline is used.
7. Loader ABI from worker: `x0 = job descriptor`, `x1 = dest buffer`,
   `x2 = accumulated total`, `w3 = last flag`; it returns 0 in `w0` for normal
   completion.

### 4.2 Address convention

LK is linked at **`0xf4800000`**, shipped slice `0x400000` bytes (4 MiB):

```
runtime address = 0xf4800000 + file_offset
file_offset     = runtime address - 0xf4800000
```

Bare six-digit addresses in older analysis (e.g. `0x8f66c`) are LK file
offsets; runtime is `0xf488f66c`.

### 4.3 Important LK functions/addresses

| Item | Runtime | File/LK offset | Notes |
|---|---:|---:|---|
| LK base | `0xf4800000` | `0x0` | 4 MiB slice |
| Image/reserved map end | `0xf6000000` | — | `image_map` result |
| BSS range | `0xf4c73000..0xf50b83e0` | `0x473000..0x8b83e0` | callback slot lies inside |
| ODIN dispatcher | `0xf48ca0b0` | `0xca0b0` | opcodes 100..106 |
| Jump table | `0xf49aa7d0` | `0x1aa7d0` | halfword table |
| op100 | `0xf48cad84` | `0xcad84` | handshake/setup |
| op101 | `0xf48cbb30` | `0xcbb30` | PIT read/apply |
| op102 | `0xf48cb358` | `0xcb358` | download state machine |
| op103 | `0xf48ca150` | `0xca150` | reset/switch |
| op104 | `0xf48ca888` | `0xca888` | error path |
| op105 | `0xf48ca1cc` | `0xca1cc` | |
| op106 | `0xf48ca2e8` | `0xca2e8` | |
| Session setter | `0xf486d8e8` | `0x6d8e8` | no indirect call |
| `process_dn_rx` | `0xf48cd950` | `0x6d950` | USB DMA accounting, not copy |
| Job producer | `0xf486e4d8` | `0x6e4d8` | builds 0x40-byte job |
| Enqueue helper | `0xf48cc7f0` | `0xcc7f0` | queue enqueue + response pop |
| Ring-slot getter | `0xf486e4a8` | `0x6e4a8` | calls `0xf48cc728` |
| Worker | `0xf48cc908` | `0xcc908` | persistent thread loop |
| Worker loop return | `0xf48cc9a8` | `0xcc9a8` | top of loop |
| Worker text callback target | `0xf486e12c` | `0x6e12c` | legacy diagnostic only; not overwritten |
| **BSS callback slot** | **`0xf4f318f8`** | — | **current takeover target** |
| Default callback getter | `0xf486e238` | `0x6e238` | `*(u64 *)(x0 + 0x20)` |
| v3_smp init | `0xf48cce9c` | `0xcce9c` | writes callback/descriptor slots |
| `blk_bread` wrapper | `0xf4850ef8` | `0x50ef8` | block-layer read |
| `blk_bwrite` wrapper | `0xf48510f4` | `0x510f4` | block-layer write |
| Block-layer methods | — | `0x11f0a0` / `0x11f46c` | source of `BLK_SHIFT=9` |
| SHA-256 | `0xf486ee38` | `0x6ee38` | `sha256(data,size,digest)` |
| Screen cursor | `0xf48554a0` | `0x554a0` | `screen_cursor()` |
| Screen printf | `0xf4855e58` | `0x55e58` | `screen_printf(x,y,color,0,fmt,...)` |
| Display update | `0xf48090bc` | `0x90bc` | `display_update()` |
| `_pit_flash_binary` | `0xf488f66c` | `0x8f66c` | PARAM no-filename rejection |
| PARAM reject return | `0xf488f984` | `0x8f984` | returns `-0x7e` |
| CD_SMP self-loop | `0xf48cc468` | `0xcc468` | after skip error (see §4.7) |
| Loader code cave | `0xf4800100` | `0x100` | `CODE_MAX=0xf00`; vector page at `0xf4801000` |
| Loader 1 MiB restore | `0xf4800100` | `0x100` | writes stock LK bytes + loader overlay |
| UP_PARAM `__drawimg` | `0xf485648c` | `0x5648c` | alternate leg-2 path |
| UP_PARAM decoder | `0xf4856878` | `0x56878` | unbounded row loop `0x56d68..0x56d98` |
| UP_PARAM output buffer | `0xfb600000` | — | `sboot,mz` 0x1000 reservation |
| `check_signature` leg 1 | `0xf48989e8` | `0x989e8` | 28-entry allowlist fail-open |
| Allowlist table | `0xf49a97c8` | `0x1a97c8` | no `PARAM`/`UP_PARAM` |
| D2 patch site | `0xf486c8c0` | `0x6c8c0` | used by `sign_bl.py` |

### 4.4 ODIN/LOKE command map

Handshake: `ODIN` → expect `LOKE`. Cmd100:0 expects `0x00028000`.
`transport_v2.py` also sends cmd100:2(`0x7fffffff`).
Read-only PIT: cmd101:1 returns size; cmd101:2(index) reads 500-byte chunks.

Op102:

| sub | Behaviour |
|---:|---|
| 0, 1, 5 | Set `ctx+4` mode; sub5 = compressed mode (`0xf4f316d0 = 1`). Reply `{102, 0}`. |
| 2, 6 | Declare/arm: `arg0` size; mode 0 or 5; rejects `>= 0x9800001`; stores size at `0xf4f316cc`, compressed flag at `0xf4f316d0`; destination `< 0x2000001` uses small/ring path, `>= 0x2000001` uses static `0x880010000`; stores dest `ctx+0x48`; arms via `0xc9d70`. |
| 3, 7 | Commit: `arg0=0` → `0xc9dd0`; `arg0=1` → `0xc9e8c` (unexercised); others error. |
| 4 | Rejected (`0xffffffff`). |

Commit packet args at `packet+0xc` for `arg0=0`:

```
+0x00 arg1  size            (linear output length for linear job; skip length for skip)
+0x04 arg2  must be 0
+0x08 arg3  device_type
+0x0c arg4  PIT identifier
+0x10 arg5  last flag       (all v2 jobs use 0)
```

`0xc9dd0` looks up via `0xf488f1d8` (count `0xf4cd8650`, entries
`0xf4cd8668`, stride `0x84`) and calls
`0xf486e4d8(name, dest, arg1_size, last, mode_flag, declared_size)`.

`process_dn_rx` only accounts for USB DMA, advances the cursor, re-arms the
next transfer, and sends chunk replies; it does not copy payload bytes.
Chunk granularity `0xf4a1c378`, default `0x20000`.

### 4.5 Key state addresses

| Address | Size | Role |
|---|---:|---|
| `0xf4f31486` | ctx | +4 mode; +0x40 reply ptr; +0x48 chosen dest |
| `0xf4f316cc` | u32 | declared size |
| `0xf4f316d0` | u32 | compressed-mode flag |
| `0xf4f316d4` | u32 | worker shared state |
| `0xf4f316dc` | u32 | cursor added to dest when arming |
| `0xf4f316f0` | u32 | v3_smp handshake flag |
| `0xf4f31800` | struct | request queue (cap 4, item 0x40) |
| `0xf4f31848` | struct | response queue (cap 4, item 8) |
| `0xf4f318b8` | struct | v3_smp config block; callback ptr at +0x40 |
| `0xf4f318f8` | u64 | v3_smp callback slot (normally getter; overwritten to `0xf4800100`) |
| `0xf4f31910` | u64 | malloc'd 0x40-byte descriptor pointer |
| `0xf4f31920` | u64 | response buffer pointer |
| `0xf4a1c378` | u64 | chunk granularity, default `0x20000` |
| `0xf4cd49f8` | 0x38 session | total/cursor/rounded/armed/dest/chunk |
| `0xf4cd4a4c` | flag | parallel-download fallback flag (see §4.7) |
| `0xf4cd8650` | u32 | partition count |
| `0xf4cd8668` | array | PIT-like entries, `0x84` bytes each |
| `0xd1800000` | ring | parallel-download ring base (4 slots × `0x1e00000`) |

### 4.6 v3_smp worker and block stream

0x40-byte job built by `0xf486e4d8`:

| Offset | Meaning |
|---:|---|
| `+0x00` | 32-byte partition name |
| `+0x20` | source/staging buffer pointer |
| `+0x28` | declared size |
| `+0x30` | `last` flag |
| `+0x38` | compressed-mode flag |
| `+0x3c` | transfer size (`arg1`) |

- V3 input ring: base `0x890010000`, 4 × 32 MiB slots
  (`0x890010000 + index * 0x2000000`).
- Static staging for declared size >= `0x2000001`: `0x880010000`.
- Worker copies source to `0x898010000`, decodes blocks to `0x89a010000`.
- Each block has a u32 header: `size = header & 0x7fffffff`; `size <= 0x100000`.
  Bit31 set → raw memcpy of `size` bytes; bit31 clear → LZ4 block decode; the
  decompressor's consumed length is checked against the header.
- The alternate destination after a `last=1` job is `0x89e010000`; all v2 jobs are `last=0`, so the selector stays at `0xc8000000`.
- The copy at worker offsets `0xccca4..0xcccc8` writes to `dest + old_total`
  without an accumulated-size bounds check in EZIF.

### 4.7 PARAM skip mechanism (`last=0`, mode 0)

The four skip jobs use mode 0 and partition `PARAM`:

- In the PIT, `PARAM` has `binary_type = 0` and an **empty filename**.
- `_pit_flash_binary` (`0xf488f66c`, file `0x8f66c`) rejects it with
  **`-0x7e`** at `0xf488f984` before any `blk_bwrite`; the harness confirms no
  block I/O and a logged "No Filename exist" error.
- The error path (`sendpkt` with parallel buffer) copies `skip_length` bytes to
  the parallel-download ring at **`0xd1800000 + slot * 0x1e00000`** and
  advances the v3_smp accumulated total without writing main RAM (`[emulated]`).
  Each skip consumes one parallel slot (4 slots total).
- Mode-0 skip source is a 32 MiB V3 input-ring slot;
  `payload_stream.py` uses `IN_BASE + (index % 4) * IN_SLOT` as the forward
  source pointer. The longest read ends below `0xb00000000` (valid DRAM).
- `emu/run_skip_tests.py` verifies:
  - PARAM entry has empty filename; `_pit_flash_binary` returns `-0x7e`; no
    block I/O; logs "No Filename exist".
  - skip job is non-compressed `PARAM`, calls `sendpkt` with parallel buffer
    `0xd1800000`, length `skip_len`, last=0, returns to worker loop, consumes
    one parallel ring slot.
  - following mode-0 linear `BOOT` job lands at `base + skip_length`; no
    `sendpkt`.
- **Skip/transfer caveat `[static-verified]`:** after the first skip error the
  CD_SMP thread self-loops at `0xf48cc468` (file `0xcc468`) while the v3_smp
  worker keeps running. At most three later skip requests remain queued,
  below the 4-entry request queue capacity. If the parallel fallback flag
  (`0xf4cd4a4c`) is set, errors return synchronously in the worker instead.
  This path is covered offline but is one of the two remaining hardware-only
  assumptions.
- Every parallel-ring copy destination ends below `0xe0000000`; this is
  checked by `payload_stream.py`, `preflight.py`, and `run_skip_tests.py`.
  See §8.2 for the remaining low-reserved-range note.

### 4.8 Hardening comparison: `SKEZL1` (RP20) vs `S921BXXUHEZIF` (RP17)

`SKEZL1` adds the missing checks:

- op102 handler (`0xcbe44`): accumulated cursor + declared size checked against
  `0x2000000`/`0x10000000` (normal) and `0x1e00000`/`0x9800000` (fallback).
- `cd_v3_smp_thread_handler` (`0xcd958`, `0xcd914`): cumulative write bounded
  by `0x9800000` (dest `0xc8000000`) or `0x7e00000` (dest `0x89e010000`),
  plus per-job bound.
- `job+0x28 >= 0x2000001` rejected at `0xcd70c`.
- Buffer-slot and invalid-pointer checks; `verify_v3_sp` config hash
  (`0xcc9ac`, `0xcd474`); UP_PARAM JPEG dimension checks (`0x56c70`); extra
  OTP/PIT validation.

EZIF has none of these. `SKEZL1` is reference only; target remains
`S921BXXUHEZIF`.

### 4.9 Cross-build corpus (39 builds)

- S24 `S921B`: 11 builds (`UEDZDR` .. `SKEZL1`/`UHEZIF`/`UIEZJD`)
- S24 FE `S721B`: 10 builds (`UBDZDP` .. `SGEZK1`/`UFEZJ6`)
- S24+ `S926B`: 9 builds (`UEDZDR` .. `UIEZJB`)
- S25 FE `S731B`: 9 builds (`U6BZDP` .. `UACZJC`); LK sliced from
  `sboot+0x4000..+0x404000`; others `sboot+0x219000..+0x619000`.

All 39 lack the old `comp_output`/`send_info` heuristics; even UI 8/8.5 builds
are refactored. Leg 1 allowlist fail-open is present in all 39. Same-model RP17
builds `SHDZH3`/`SHDZI1` have identical Odin handler layouts to EZIF.

---

## 5. v2 stream schedule, loader cave and takeover

### 5.1 Exact 20-job schedule

All jobs have `last=0`. Total accumulated length = `0xf4f318f8 - 0xc8000000`
= **`0x2cf318f8`**.

| # | Kind | Mode | Partition | Data | Addr | Length | Notes |
|---:|---|---:|---|---|---:|---:|---|
| 1–12 | linear | 5 | BOOT | zeros | `0xc8000000` .. `0xdca00000` | `0x1e00000` each | 30 MiB each, LZ4 zeros |
| 13 | linear | 5 | BOOT | zeros | `0xde800000` | `0x400000` | completes prefill to `0xdec00000` |
| 14 | skip | 0 | PARAM | — | `0xdec00000` → `0xed312000` | `0xe712000` | slot 0 `d1800000..dff12000` |
| 15 | skip | 0 | PARAM | — | `0xed312000` → `0xee000000` | `0xcee000` | slot 1 `d3600000..d42ee000` |
| 16 | linear | 5 | BOOT | bundle | `0xee000000` | `0x700000` | bundle at start, zero padded |
| 17 | skip | 0 | PARAM | — | `0xee700000` → `0xf4800100` | `0x6100100` | slot 2 `d5400000..db500100` |
| 18 | linear | 5 | BOOT | loader | `0xf4800100` | `0x100000` | stock LK bytes + loader at `0xf4800100` |
| 19 | skip | 0 | PARAM | — | `0xf4900100` → `0xf4f318f8` | `0x6317f8` | slot 3 `d7200000..d78317f8` |
| 20 | trigger | 0 | BOOT | callback | `0xf4f318f8` | 8 | writes `<u64 0xf4800100>` |

Manifest result:

```
total=0x2cf318f8 jobs=20
loader=0xf4800100+0xbf1
bundle=0xee000000+0x65034d
callback=0xf4f318f8<-0xf4800100 skips=4
```

`transport_v2.py` plan stats for loader mode 0: **46 commands, 75 chunks,
`0x960000` wire bytes**, 15 linear jobs, 4 skip jobs, 1 trigger, 6 mode
switches. Dry-run validated for modes 0/1/2.

### 5.2 Loader cave and invocation

- Loader address: **`0xf4800100`** (file offset `0x100`), cave before the
  exception vector page at `0xf4801000`.
- `CODE_MAX = 0xf00` (3,840 B); mode 0 `0xbf1`, mode 1 `0xd5e`, mode 2 `0xee0`.
- The 1 MiB linear job #18 at `0xf4800100..0xf4900100` writes the stock LK
  bytes from file offset `0x100..0x100100` with the loader overlaid at the
  start. This restores every non-loader byte and overwrites the old D-cache
  line with stock bytes.
- Final trigger job #20 writes exactly 8 bytes (`0xf4800100`) to BSS slot
  `0xf4f318f8`. The worker reloads the callback from BSS and calls the loader
  directly; no `last=1`, no text patch, no trampoline, no `0xf486e12c` write.
- **I-cache rationale:** the old text-overwrite plan is retired. The loader
  cave is cold I-cache by construction; the 1 MiB stock-byte restore write
  evicts the loader D-cache line. Actual cold-cache/eviction behavior on real
  silicon remains `[unverified-hardware]`.
- The old text-overwrite (`0xf486e12c`, 24 jobs) and BSS-snapshot callback
  (`0xf4f318f8`, 25 jobs) experiments in `emu/takeover_chain.py` remain
  historical primitive proofs only. Do not use those old streams on hardware.

### 5.3 Harness validation

- `emu/cmd102_harness.py --selftest`: **70/70**.
- `emu/run_skip_tests.py`: **0 failures** (PARAM rejection, skip path,
  callback trigger, mixed LZ4 raw job, full 20-job schedule, transport stats).
- `emu/run_loader_tests.py`: **0 failures**.
- Full real-LZMA probe: `PROBE OK` (~60 s), no SMC, no flash I/O (reported by
  last validation run).

---

## 6. KEY2 OTP ABI and key derivation

Statically verified in LK OTP wrappers at file `0x24220` / `0x24670`:

- SMC ID in `x0`: **`0xC2001014`**
- **Selector 1** (`x1=1`): program `ROM_SECURE_BOOT_KEY`; `x2` = pointer to
  0xa0-byte struct; `x3=0`.
- **Selector 2** (`x1=2`): program `USE_ROM_SEC_BOOT_KEY`; `x2=x3=0`.
- Readback/check selectors `0x100`/`0x101` are not used by the loader.
- Old `0x16/0x17` selectors are wrong for s5e9945.

OTP struct (192 bytes):

```
+0x00  key[128]     (only first 32 bytes used; rest zeroed)
+0x80  u32 key_len  = 0x20
+0x84  u32 checksum = CRC32(key, 32)
+0x88  reserved[3]  (to 0xa0)
```

- CRC32 polynomial `0xEDB88320`; hardcoded key CRC = **`0x8C53BDC3`**.
- Key bytes in `payload.c`:

```
43 C8 8A B6 AA 58 35 C0 03 72 EA 35 15 47 8B 06
55 85 4B 69 38 C9 82 61 02 E3 31 39 D5 15 B6 12
```

- Wrapper validates key length, computes CRC, `dc cvac` before `smc #0`.
  Loader `cache()` uses `dc civac` over the struct plus `dsb sy; isb`.
- Key derivation (CodeSigner type 4, verified against repo demo keys):

```
digest = HMAC-SHA512(hmac_key, st1_pub_blob[:136])[:32]
efuse  = digest XOR hmac_key
crc32  = zlib.crc32(efuse) & 0xffffffff
```

`resolve.py` `otp_key2()` checks the wrapper strings, SMC ID, selectors,
`cmp w1,#0x20`, `mov w2,#0xa0`, and CRC constants; build fails if layout moves.
Hardware effect remains `[unverified-hardware]`.

---

## 7. Loader, bundle, PIT and flash path

### 7.1 Loader modes and messages

| Mode | Behaviour | Messages |
|---:|---|---|
| 0 probe | Validate bundle, decode all entries, PIT identity/rollback/capacity, hashes. No SMC, no flash I/O. | `ALL HASH MATCH`, `PROBE OK` |
| 1 verify | Mode 0 plus read each target partition via `blk_bread` and compare hashes. No SMC, no writes. | `ALL HASH MATCH`, `VERIFY OK` (or `VERIFY FAIL`) |
| 2 apply | Mode 0 validation, then SMC KEY2 program/use, flash all images with readback hash, flash PIT last. | `KEY FUSED` (after selector 1), final `FLASH DONE` / `FLASH FAIL` |

Mode 2 build requires `I_UNDERSTAND_FUSE=1`; preflight requires exactly one
`smc #0` in mode 2 and zero in modes 0/1. Messages removed in the compact
build: `FLASH BEGIN`, `USE KEY FUSED`, `LOADER FAIL`; mode 2 does not print
`ALL HASH MATCH`. Other failures show `PAYLOAD INTEGRITY FAIL`,
`PIT IDENTITY FAIL` (modes <2), `VERIFY FAIL`, `FLASH FAIL`.

### 7.2 Resolver memory layout

| Region | Base | Capacity | Notes |
|---|---:|---:|---|
| bundle | `0xee000000` | `0x1000000` | placed in 7 MiB write window (`0x700000`) |
| decompress | `0xf0000000` | `0x2000000` | per-entry decode output |
| readback | `0xf2000000` | `0x2000000` | flash readback |
| LZMA workspace | `0xf4000000` | `0x4000` | |
| PIT | `0xf4010000` | `0x4000` | decoded PIT |
| loader | `0xf4800100` | `0xf00` | linked, no BSS; vector page at `0xf4801000` |
| BSS callback slot | `0xf4f318f8` | 8 | overwritten by final trigger |

Resolver enforces work regions are after `SKIP_TARGET_ADDRESS` (`0xed312000`),
inside `..0xf4800000`, disjoint, and loader fits its cave. Linker asserts no
BSS and `<= 0xf00` bytes. Build flags include `-Oz -flto`.

### 7.3 Bundle format

Header, 64 bytes (`<IHH6I32s>`):

```
+0x00 u32 magic           = 0x42333541 ("B3UA")
+0x04 u16 version         = 1
+0x06 u16 header_size     = 64
+0x08 u32 total_size      = 0x65034d
+0x0c u32 count           = 13
+0x10 u32 entry_size      = 128
+0x14 u32 data_offset     = 0x1000
+0x18 u32 pit_index       = 12
+0x1c u32 dictionary_size = 0x200000
+0x20 u8  hash[32]        = SHA-256 of bytes [64:]
```

Entry, 128 bytes (`<32sIIII32s48s>`):

```
+0x00 char file[32]
+0x20 u32 offset
+0x24 u32 packed_size
+0x28 u32 raw_size
+0x2c u32 flags        (0 image, 1 PIT)
+0x30 u8  hash[32]     (SHA-256 raw)
+0x50 u8  reserved[48]
```

Raw LZMA1 (`lc=3, lp=0, pb=2`, dictionary `0x200000`). Current entries remain
13: `fld.bin`, `harx.bin`, `keystorage.bin`, `ldfw.img`, `sboot.bin`,
`tzar.img`, `tzsw.img`, `dtp.bin`, `svm.bin`, `uh.bin`, `ssp.img`,
`vbmeta.img` (flags 0), and `E1S_EUR_OPENX_RESIGNED.pit` at index 12 (flags 1).
`loader/bundle_expected.h`:

```
BUNDLE_SOC_ID 9945
BUNDLE_EXPECTED_COUNT 13
BUNDLE_PIT_INDEX 12
BUNDLE_DICTIONARY_SIZE 0x200000
BUNDLE_SIZE 0x65034d
BUNDLE_FIRMWARE "S921BXXUHEZIF"
BUNDLE_PRODUCT "SM-S921B_EUR_XX_EKEY0"
BUNDLE_KEYSET "SRPWG24A017"
BUNDLE_ROLLBACK 17
```

`loader/bundle.py` fails closed unless BL/PIT are already re-signed with repo
keys and their product/keyset/firmware match.

### 7.4 PIT format

- Magic `0x12349876` at 0; count at 4; header `0x1c`; entries `0x84`:
  `0x00 binary_type, 0x04 device_type, 0x08 identifier, 0x0c attributes,
  0x10 update_attributes, 0x14 block_start, 0x18 block_count, 0x1c lun,
  0x20 reserved, 0x24 name[32], 0x44 flash_file[32], 0x64 fota_file[32]`.
- Trailer `0x310` at end: `SignerVer03` at start; firmware at `+0x20`,
  product at `+0x50`, keyset at `+0x70`; rollback u32 at trailer `+0x100`
  (`pit+size-0x210`).
- `PIT_SHIFT=12` (4 KiB blocks); `BLK_SHIFT=9` (512-byte sectors), so
  sector = `(block_start << 3) + (done >> 9)`.
- Loader requires `binary_type==0`, `device_type==8`, `lun<=7`,
  `block_count != 0`, capacity `block_count*0x1000 >= raw_size`.
- `PARAM` is unique, `binary_type=0`, empty filename (safe skip selector).
- `BOOT` is unique (linear job partition).
- Re-signed PIT has 49 entries, product `SM-S921B_EUR_XX_EKEY0`, keyset
  `SRPWG24A017`, firmware `S921BXXUHEZIF`, rollback 17. Relevant mappings:
  FLD/fld.bin LUN1 start0 blocks0x400; PIT LUN0 start6 blocks2;
  BOOTLOADER/sboot.bin LUN0 start0x2800 blocks0xa00;
  KEYSTORAGE LUN0 start0x4200 blocks0x80;
  HARX LUN0 start0x8080 blocks0x300;
  DRM_PLUGIN/dtp.bin LUN0 start0x8380 blocks0x400;
  UH LUN0 start0x8780 blocks0x200;
  VBMETA LUN0 start0x1e090 blocks0x10;
  LDFW LUN4 start0 blocks0x600;
  TZSW LUN4 start0x600 blocks0x200;
  TZAR LUN4 start0x800 blocks0x600;
  SSP LUN4 start0xe00 blocks0x100;
  SVM LUN4 start0xf00 blocks0x200.

### 7.5 Loader validation and apply flow

Common:

1. Verify bundle header, sizes/count/pit_index/dict and SHA-256 of body.
2. Decode PIT entry (index 12) to `0xf4010000`; flags == 1; hash match.
3. Verify PIT identity (`SignerVer03`, firmware/product/keyset/rollback 17).
4. Decode every entry to `0xf0000000` (PIT stays at `0xf4010000`), hash match,
   unique PIT partition mapping/capacity.
5. Then mode-specific.

Mode 0: print `ALL HASH MATCH`, `PROBE OK`, return 0.

Mode 1: read each non-PIT target partition via `blk_bread`, compare SHA-256;
print `VERIFY OK` or `VERIFY FAIL`.

Mode 2:

- `fuse_key2()`: build/zero 0xa0 struct, key, `key_len=0x20`, checksum
  `0x8C53BDC3`, D-cache flush, SMC selector 1; print `KEY FUSED`; SMC selector
  2; stop on failure before flash.
- For each non-PIT image: decode and flash in 1 MiB chunks with
  `blk_bwrite` + `blk_bread`; cache maintenance around buffers; final full
  SHA-256 compare.
- Flash PIT last via the `PIT` entry; print `FLASH DONE` or `FLASH FAIL`.

Tested failure paths (`run_loader_tests.py` 0 failures): corrupt bundle/entry,
wrong PIT rollback/identity, corrupt partition verify, bad OTP selector-1 stop
before flash, bwrite/bread failure/readback mismatch stops without PIT write,
bad PIT/bad image never fuses/writes.

---

## 8. Memory map: what the v2 skips solve and what remains to confirm

### 8.1 Runtime/DTS map and old blocker

From runtime DTS:

- `memory@c2b00000`: `0xc2b00000..0xdeffffff` (size `0x1d500000`)
- **hole:** `0xe0000000..0xe00fffff` (1 MiB; no memory node)
- `memory@e0100000`: `0xe0100000..0xffffffff`

Running-Android `iomem` reservations inside the old path:

```
c2b00000-dfffffff : System RAM
  c3000000-c309ffff : reserved        (seclog_mem, 0xa0000; below stream start)
  c5000000-c618ffff : reserved        (s2mpu_table, 0x1190000; below stream start)
  dadb0000-dfffffff : reserved        (0x5250000)
e0100000-e7cadfff : System RAM
e7cae000-e7ffdfff : reserved          (0x350000)
e7ffe000-fc8fffff : System RAM
  e7ffe000-e7ffffff : reserved        (0x2000)
  ed310000-ed311fff : reserved        (Teegris, 0x2000)
  f7400000-fbffffff : reserved        (above endpoint)
```

The old 24-job linear stream wrote every byte `0xc8000000..0xf486e13c`,
including the 1 MiB hole, Teegris and all reserved ranges. That is retired.

### 8.2 What the v2 schedule actually crosses

The v2 skips bridge the high hole/Teegris region:

- prefill ends at `0xdec00000`;
- skip 0 goes to `0xed312000` (immediately after Teegris
  `0xed310000..0xed311fff`), skipping:
  - `0xe0000000-e0100000` hole,
  - `e7cae000-e7ffdfff`,
  - `e7ffe000-e7ffffff`,
  - `ed310000-ed311fff`;
- remaining skips move to `0xee000000` (bundle), `0xf4800100` (loader cave),
  and `0xf4f318f8` (callback slot).

Parallel-ring destinations for the four skips (all end below `0xe0000000`):

| Skip | Destination ring range | Length |
|---:|---|---:|
| 0 | `0xd1800000..0xdff12000` | `0xe712000` |
| 1 | `0xd3600000..0xd42ee000` | `0xcee000` |
| 2 | `0xd5400000..0xdb500100` | `0x6100100` |
| 3 | `0xd7200000..0xd78317f8` | `0x6317f8` |

**Resolution — low range `dadb0000-dfffffff` is written through, but it is a
Linux-only dynamic audio/DP reservation and is ordinary RAM in Download mode
(2026-12-29 audit):**

- The schedule writes through parts of `dadb0000-dfffffff`:
  - prefill `0xc8000000..0xdec00000` crosses `dadb0000..dec00000`
    (length `0x3e50000`, 62.3 MiB of the range);
  - skip 0 parallel copy `d1800000..dff12000` crosses `dadb0000..dff12000`
    (length `0x5162000`, 81.4 MiB of the range);
  - skip 2 parallel copy `d5400000..db500100` crosses `dadb0000..db500100`
    (length `0x750100`, 7.3 MiB of the range);
  - skip 1 (`..d42ee000`) and skip 3 (`..d78317f8`) stay below `dadb0000`.
- **DTS arithmetic match (`s24-runtime.dts`):** `dadb0000-dfffffff` has size
  `0x5250000`, exactly the sum of four dynamic Linux reserved-memory nodes:
  - `abox-dbg` `0x2900000`
  - `abox-slog` `0x2800000`
  - `abox-rdma-compr` `0x50000`
  - `dpado-rmem` `0x100000`

  `0x2900000 + 0x2800000 + 0x50000 + 0x100000 = 0x5250000`, and
  `0xe0000000 - 0x5250000 = 0xdadb0000`. All four use
  `alloc-ranges = <0x00 0xc0000000 0x20000000>` and none has `no-map`; they
  are Linux kernel audio/DisplayPort buffers, not LK/TZ/secure reservations.
- **LK binary evidence:** no literal `0xdadb0000`, `0xdfffffff` or `0x5250000`
  bytes; no `abox` / `dp_ado` strings. LK's `alloc_fdt` reservation table does
  not list this range.
- **LK MMU/page-table audit (static, `bootload.bin`):**
  - EL1 MMU init at runtime `0xf482d0a0` (file `0x2d0a0`) sets
    `MAIR_EL1 = 0xFF44` (`0xf482d0c0`, again `0xf482d108`) and
    `TCR_EL1 = 0x00000011b51c351c` (`0xf482d0e4..f0`, 4 KiB granule).
    `TTBR0_EL1`/`TTBR1_EL1` use root table `0xf4a21000` with L2 tables at
    `0xf4a22000 + i*0x1000`.
  - It maps 12 static `{start,end,phys,flags,name}` entries (stride `0x28`)
    from runtime `0xf49f6d30` (file `0x1f6d30`) through helper `0xf482cea4`.
  - Entry index 4 at runtime `0xf49f6dd0` (file `0x1f6dd0`, name `RAM`) is:
    `start=0x80000000`, `end=0xf47fffff`, `phys=0x80000000`,
    `flags=0x20000000000745`. This covers the whole
    `0xc8000000..0xf47fffff` range, including `dadb0000-dfffffff`.
  - For addresses below `0xf4800000`, helper `0xf482cea4` writes the block
    descriptor as `phys + index*block_size | flags`
    (`madd x6,x11,x8,x1; orr x6,x6,x19; str x6,[x3]` at
    `0xf482cf98..0xf482cfa4`).
  - Decode of `0x745` with `MAIR_EL1=0xFF44`:
    - bits `[1:0]=01` valid block descriptor;
    - `AttrIndx=(0x745>>2)&7=1`; MAIR byte 1 = `0xFF` = normal memory,
      inner/outer write-back cacheable, RA/WA;
    - `AP[2:1]=(0x745>>6)&3=01` → `AP[2]=0` (read/write), `AP[1]=1`
      (EL0/EL1 accessible);
    - `AF=1`, `SH=3` (inner shareable), `NS=0`;
    - `PXN=1`, `UXN=0` (data non-executable at EL1, irrelevant for writes).
  - The later table (runtime `0xf49f6f10`, file `0x1f6f10`) only maps the
    high CPDN ranges (`0x880010000..0x89a010000`); no later entry remaps the
    low range. LK entry 5 (`f4800000..f6000000`, flags `0x745`) covers the
    loader cave and BSS callback; entry 9/10 (`0x91200000..0x913fffff`,
    `0xfc900000..0xfcafffff`) do not overlap `dadb..dfff`.
- Conclusion: `0xc8000000..0xf47fffff` is normal cacheable writable
  inner-shareable RAM in LK, and `dadb0000-dfffffff` is ordinary RAM in
  Download mode. The **notes saying this range is “not written through” are
  corrected**: it *is* written through, but only as part of the Linux-only
  dynamic audio/DP reservation and not an LK/TZ carveout. No schedule change
  is required.

### 8.3 LK/S-Boot reservation table (static)

From `alloc_fdt` (`0xf488acc8`):

| reservation | base | size | end |
|---|---:|---:|---:|
| `sboot,rmem` (heap/LK region) | `0xf4800000` | `0x1800000` | `0xf6000000` |
| `sboot,framebuffer` | `0xfa200000` | `0x9a4000` | `0xfaba4000` |
| `sboot,mz` (UP_PARAM JPEG output) | `0xfb600000` | `0x1000` | `0xfb601000` |
| `el2,uh` | `0xc1400000` | `0x200000` | `0xc1600000` |
| `kernel-kaslr` | `0x8ffff000` | `0x1000` | `0x90000000` |

This S-Boot `alloc_fdt` reservation table is separate from the EL1 page tables
audited above and contains no entry for `dadb0000-dfffffff`. The low-RAM EL1
mapping is now traced statically (§8.2); an EL3/stage-2/S2MPU dump is not
available from this static artifact, but the DTS has no `no-map`/secure node
for `dadb0000-dfffffff` and the range is a Linux-only dynamic reservation.

### 8.4 Other open risks

- **Cold I-cache/D-cache behavior** of the `0xf4800100` cave on silicon is
  covered only by static reasoning and offline emulation.
- **Four-skip parallel/request-queue behavior** is emulated; after first skip
  error CD_SMP self-loops at `0xf48cc468`, worker keeps running, queue depth is
  within 4; fallback flag `0xf4cd4a4c` path is not hardware-tested.
- **Executable staging/page permissions:** the new route executes from the LK
  text cave (`0xf4800100`), not staged high-RAM code, so the old
  staging-executable question is less critical. The low-RAM EL1 entry
  (`0x80000000..0xf47fffff`, flags `0x745`) decodes as PXN=1 (non-executable
  privileged data), which is fine for the data buffers; the LK region entry
  (`0xf4800000..0xf6000000`) uses the LK mapping path and holds the code cave
  and BSS callback. That LK code-mapping path is separate from the low-RAM
  audit.
- **UP_PARAM alternate path** (leg 2) remains mapped statically only: output
  base `0xfb600000`, 0x1000 reservation, unbounded row loop at
  `0x56d68..0x56d98`, forward-only write with no obvious target above it. Not
  the current route.

---

## 9. Offline tests and commands

### Verified 2026-12-29 (full Stage 0 offline run)

All commands below were run offline after taking the §3.6 backup; **no USB
device was opened and no USB/device command was executed**.

```sh
cd /home/casual/s24-sve/SVE-2026-3546
PY=/home/casual/s24-sve/venv/bin/python
LK=/home/casual/s24-sve/work/bl_split/sboot/bootload.bin
PIT_STOCK=/home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit
PIT_RESIGNED=/home/casual/s24-sve/work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit
BL=/home/casual/s24-sve/work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5
PROPS=/home/casual/projects/samsung-fw/S24-device-state/shareable/getprop-all.txt

$PY emu/cmd102_harness.py "$LK" --pit "$PIT_STOCK" --selftest
$PY emu/run_loader_tests.py --lk "$LK" \
  --loader-dir /tmp/opencode --bundle /tmp/opencode/bundle_latest.bin
$PY emu/run_skip_tests.py --lk "$LK" --pit "$PIT_STOCK" \
  --loader /tmp/opencode/loader_mode0.bin \
  --bundle /tmp/opencode/bundle_latest.bin

for m in 0 1 2; do
  case $m in 0) name=probe;; 1) name=verify;; 2) name=apply;; esac
  $PY emu/payload_stream.py --lk "$LK" \
    --loader /tmp/opencode/loader_mode${m}.bin \
    --bundle /tmp/opencode/bundle_latest.bin \
    --manifest /tmp/opencode/test_manifest_m${m}.json
  $PY transport_v2.py --manifest /tmp/opencode/test_manifest_m${m}.json \
    --lk "$LK" --loader /tmp/opencode/loader_mode${m}.bin \
    --bundle /tmp/opencode/bundle_latest.bin \
    --pit "$PIT_STOCK" --mode "$name"                 # dry-run only
  $PY preflight.py --bl "$BL" --pit "$PIT_RESIGNED" \
    --bundle loader/bundle.bin --loader /tmp/opencode/loader_mode${m}.bin \
    --layout-pit "$PIT_STOCK" --props "$PROPS" --loader-mode "$m"
done

# Real-LZMA probe: LoaderHarness(..., mode=0, fast_lzma=False).run(count=4_000_000_000)
```

Results:

- `cmd102_harness.py --selftest`: **70/70** checks pass.
- `run_loader_tests.py`: **32/32** checks, **0 failures**.
- `run_skip_tests.py`: **0 failures** (PARAM no-write, skip total/ring bounds,
  trigger value, payload decode, wire-size and transport plan checks).
- `preflight.py`: **0 failures** for modes 0, 1 and 2.
- `transport_v2.py`: modes probe/verify/apply all pass dry-run with
  **matching per-mode manifests**:
  `jobs=20 (linear=15 skips=4 trigger=1) commands=46 chunks=75 wire_bytes=0x960000`.
  Each manifest is mode-specific because the embedded loader bytes/length
  differ; reusing the mode-0 manifest for mode 1/2 is correctly rejected with
  `manifest does not match rebuilt stream`.
- Real-LZMA probe: `result=0x0`, `messages=['ALL HASH MATCH', 'PROBE OK']`,
  `smc=[]`, `writes=0`, elapsed `59.9 s`.
- Manifest reproducibility: regenerated mode-0 manifest byte-identical
  (`sha256 dc33eeabee8370f253f9802f8ff83aaf7f599e17741e473ecfe2f339b5728d80`).
- Recovery file SHA-256s matched §3.4/`VERIFY.md`; re-signed PIT SHA-256
  matched §3.2.
- Backup `sha256sum -c SHA256SUMS` passed for all files in §3.6.

`/tmp/opencode` contains `loader_mode{0,1,2}.bin/.elf`, `bundle_latest.bin`
and `manifest.json`; these are ephemeral and can be rebuilt with
`build_loader.sh` (modes 0/1; mode 2 requires `I_UNDERSTAND_FUSE=1`). The repo
`loader.bin` is mode 0 and matches `loader/bundle.bin`.

`preflight.py --live-readonly-pit` exists but is NOT run by default; it only
sends handshake/cmd100/cmd101 reads and requires both
`--live-readonly-pit` and `--i-understand-readonly-usb`.

---

## 10. Device test plan and gates

No stage is authorized by this document.

### Stage 1 — fuse-free probe (requires explicit approval)

- Loader mode 0, no SMC, no flash writes.
- Expected screen: `ALL HASH MATCH`, then `PROBE OK`.
- Reboot clears RAM; verify stock Android and Download mode still boot.
- This is the first hardware test of the two remaining assumptions: cold
  cache behavior at `0xf4800100` and the four-skip parallel/request queue path.
- Stop immediately on hang/fault/unexpected reboot; do not retry blindly.

### Stage 2 — read-only / verification checks (separate approval)

- Optional live read-only PIT capture via `preflight.py --live-readonly-pit
  --i-understand-readonly-usb --write-dump ...`.
- Fresh `getprop` snapshot and preflight.
- Mode 1 `VERIFY OK` is a read-only partition verifier; on unmodified stock it
  will fail against the re-signed bundle (expected), and is for post-write
  readback verification, not stock precheck.

### Stage 3 — apply/fuse (irreversible; separate explicit approval)

- `LOADER_MODE=2 I_UNDERSTAND_FUSE=1`; preflight must detect mode 2 (`FLASH
  DONE`, one `smc #0`) and pass all checks.
- Loader fuses KEY2 (selector 1 then 2), flashes 12 images with readback
  SHA-256, writes PIT last.
- Once KEY2 is programmed, stock Samsung-signed BL will not verify. Recovery
  set in `work/recovery/` must be ready and verified.
- Keep phone charged; record screen/log output; do not disconnect/retry blindly.

---

## 11. Quick file map

Docs:

- `s24-sve/HANDOFF.md` — this file
- `s24-sve/STATUS.md` — latest status + historical phases
- `docs/phase0-architecture.md` — upstream architecture
- `docs/phase1-findings.md` — s5e9945 port, signer, leg-1 allowlist
- `docs/phase2-state-machine.md` — op102/v3_smp state machine
- `docs/phase2-takeover-emulation.md` — harness + historical takeover proofs;
  top note points to v2 route
- `docs/phase2-cross-build-diff.md` — 39-build diff, SKEZL1 hardening
- `docs/phase2-loader-validation.md` — OTP ABI, loader, validation; top note
  supersedes older addresses/stream
- `docs/phase2-up_param-decoder.md` — alternate UP_PARAM JPEG OOB map
- `docs/device-test-plan.md` — gated Stage 0–3 plan (updated for v2)
- `work/recovery/VERIFY.md` — recovery image hashes and verification summary

Code/harnesses:

- `SVE-2026-3546/resolve.py` — v2 resolver; emits cave/callback/skip layout,
  `otp_key2()`, `takeover_entry()` (diagnostic), `BLK_SHIFT=9`
- `SVE-2026-3546/loader/payload.c` — mode-gated loader, OTP fuse, PIT
  identity/rollback, flash/readback
- `SVE-2026-3546/loader/bundle.py` — re-signed-only bundle + identity macros
- `SVE-2026-3546/build_loader.sh` — clang/lld build, `-Oz -flto`, mode gate
- `SVE-2026-3546/preflight.py` — fail-closed offline/live-read-only preflight
- `SVE-2026-3546/transport_v2.py` — dry-run/live-gated transport (v2)
- `SVE-2026-3546/emu/cmd102_harness.py` — 70/70 op102/worker Unicorn harness
- `SVE-2026-3546/emu/payload_stream.py` — 20-job compact stream/manifest
- `SVE-2026-3546/emu/run_skip_tests.py` — PARAM skip/v2 stream tests
- `SVE-2026-3546/emu/takeover_chain.py` — old text/callback proofs (historical)
- `SVE-2026-3546/emu/loader_harness.py` — loader SMC/flash/SHA/screen harness
- `SVE-2026-3546/emu/run_loader_tests.py` — loader suite
- `SVE-2026-3546/android-resigner/` — s5e9945 config and changes

Generated/local (not committed):

- `loader_profile.h`, `offsets.py`, `link.ld`, `loader.bin`, `loader.elf`,
  `loader/bundle.bin`, `loader/bundle_expected.h`
- `/home/casual/s24-sve/work/bl_split/sboot/bootload.bin`
- `/home/casual/s24-sve/work/sign_bl/BL_S921BXXUHEZIF_RESIGNED.tar.md5`
  (pre-Android base) and `E1S_EUR_OPENX_RESIGNED.pit`
- `/home/casual/s24-sve/work/recovery/{AP,BL,CP,CSC...}_RESIGNED.tar.md5`

---

## 12. Next steps

1. **Low-range audit is complete** (2026-12-29): `dadb0000-dfffffff` is written
   through but is a Linux-only dynamic audio/DP reservation and is ordinary RAM
   in Download mode; LK maps `0x80000000..0xf47fffff` normal cacheable RW. No
   schedule change is needed. See §8.2.
2. **Stage 0 offline gates are complete and re-run green** (2026-12-29): see
   §9; backup at `backups/2026-12-29-pre-stage0-test/`. Repo changes remain
   uncommitted on branch `s5e9945` (base `a3dcf5f`); commit/freeze the tested
   state if desired before hardware.
3. With explicit approval, run **Stage 1** fuse-free probe
   (mode 0, probe manifest). Observe screen messages `ALL HASH MATCH` /
   `PROBE OK`, then verify stock reboot/Download mode.
4. If Stage 1 passes, request separate approval for read-only Stage 2 checks.
5. Only after Stage 1/2 and with separate explicit approval, build/use mode 2
   apply/fuse with the complete recovery set ready.
6. No device write/flash/fuse/EUB without explicit per-step approval.
