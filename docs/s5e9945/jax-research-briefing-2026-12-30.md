# Jax research briefing — SVE-2026-3546 on SM-S921B (2026-12-30)

Source of truth for project state: `../idea.md`, `hardware-stage1a-diagnostics.md`,
`../work/recovery/VERIFY.md`, and the uncommitted `SVE-2026-3546` tree on
branch `s5e9945` (base `a3dcf5f`). Everything below was re-read or re-run on
2026-12-30; nothing was sent to the phone.

## 1. What this is

A port of Gabriel2392's SVE-2026-3546 ("unsigned code loading for S-LK") to
the Galaxy S24 `SM-S921B` (`e1s`, Exynos `s5e9945`) on firmware
`S921BXXUHEZIF` (Android 17 / One UI 9 / RP17). The end goal is a clean,
re-signed boot chain on a locked green phone:

1. Execute code inside Download-mode LK through the Op-102 / `v3_smp`
   download state machine (CVE-2026-21155 / SVE-2026-3546).
2. Program a custom Secure Boot KEY2 in OTP (irreversible), flash the
   re-signed bootloader and PIT, verify readback.
3. Recover with the matching custom-signed firmware set (AP/BL/CP/CSC or
   HOME_CSC) in `work/recovery/`.

It is not the UnsignedChad `UP_PARAM` boot-logo JPEG overflow route. That
route's leg 1 (fail-open signature allowlist, unsigned `UP_PARAM`) exists on
this LK, but no S24 code-execution chain from the forward-only JPEG OOB at
`0xfb600000` is established. The active chain is the download-worker
accumulator-write primitive, which this port has already driven to a
callback-pointer overwrite on hardware.

## 2. How the chain works on this firmware

### 2.1 The bug being used

`cmd_dispatch` (`0xf48ca0b0`) op 102 is the download state machine:

- `cmd102:0/1/5` set the mode (0 = raw, 5 = LZ4-block compressed).
- `cmd102:2/6(size)` declares a transfer. A size >= `0x2000001` selects the
  static destination `0x880010000` instead of a ring slot; smaller sizes go
  to the `v3_smp` input rings (`0x890010000` + n*`0x2000000`).
- `cmd102:3/7` commits a job to the persistent `cd_v3_smp_thread_handler`
  worker at `0xf48cc908`, which accumulates output at
  `0xc8000000 + accumulated_total` (or `0x89e010000 + total` after the
  alternate destination is selected). With `last=0` the worker keeps the
  total and invokes the callback slot at `0xf4f318f8` with
  `x0 = [0xf4f31910]`; there is no bounds check tying the accumulated total
  to the intended buffer. That unchecked total is the write-anywhere
  primitive.

The old Gabriel2392 route (walking `comp_output` into an Odin reply object)
does not exist in this PAC-compiled, refactored LK; the same is true across
all 39 local S4/S24FE/S24+/S25FE builds that were checked. The port's
replacement is to steer the worker's own total with zero-cost "skip" jobs.

### 2.2 The takeover as built

Current stream (16 jobs, all `last=0`, 36 commands / 273 chunks /
`0x2220000` wire bytes):

1. Pre-phase, no commit: `cmd102:0`, `cmd102:2(0x2000001)`, then `0x2020000`
   bytes of stage payload over USB in `0x20000` chunks. LK's USB DMA arms
   directly at `0x880010000` (64-bit descriptor in `0xf4847bb4`). Loader is
   at `0x880010100` (`CODE_OFF = 0x100`), bundle at `0x880020000`.
2. 13 compressed mode-5 jobs fill `0xc8000000..0xdec00000` with zeros
   (LZ4 blocks), advancing the total by `0x16c00000`.
3. Skip 0: mode-0 `PARAM` job with empty PIT filename. `PARAM`'s empty file
   makes `_pit_flash_binary` (`0xf486e12c`) return `-0x7e` (`0xffffff82`)
   before any block I/O, but the worker has already computed the new total:
   `0xdec00000 -> 0xed312000`, length `0xe712000`. This jumps the `0xe0000000`
   hole and the Teegris reservation.
4. Skip 1: same trick `0xed312000 -> 0xf4f318f8`, length `0x7c1f8f8`. This
   jumps over LK text and page tables.
5. Trigger: mode-0 `BOOT` 8-byte write of `0x880010100` to `0xf4f318f8`.
   `BOOT` is on the worker's short-list of partition names that skip the
   `_pit_flash_binary` path, so the 8 bytes go to main RAM, then the worker
   loads `x9 = [0xf4f318f8]` and executes `blr x9` with `x0 = [0xf4f31910]`.

The `x0 == 0` follow-up path at `0xf48ccd60` logs and on hardware resets; a
nonzero return stays in Download mode. That explains the early "reset"
results for smoke stubs returning 0. Tests 7 and 8 (callback to the original
getter and to an LK function returning 1) stayed alive, proving the stream,
the BSS write and the indirect call itself work.

### 2.3 Why the static-NC entry still resets

The loader is linked and staged at `0x880010100` in the `CPDN_NONCACHE`
window (`0x880010000..0x898010000`). Its 2 MiB L2 block descriptor is at
`0xf4a44000` and equals `0x880000701`:

- bit 0 valid, AF=1, SH=inner shareable, AttrIdx=0 -> MAIR byte 0 (`0x44`)
  Normal Non-cacheable;
- AP[2:1]=00 -> EL1 read/write;
- PXN=0, UXN=0 -> executable at EL1 in the page table.

`mmu_map_cpdn` (`0xf482d2f0`) is called unconditionally from `sbl_usb_init`
(`0xf486cf50`) before transfers; init only mapped entries 0..11 (high RAM
entry 11 is `0x745`, PXN=1), and USB init remaps the three CPDN entries on
top. So the mapping exists and is intended to be executable.

The unresolved variable is `SCTLR_EL1.WXN` (bit 19). With WXN=1, *every*
writable EL1 region is forced XN regardless of PXN/UXN. LK never touches
WXN; `bl2.bin` only ORs `I` (bit 12) into SCTLR_EL1; EPBL is encrypted.
Architecturally the WXN reset value is UNKNOWN/implementation-defined; the
usual `0x30D0xxxx` RES1 pattern has WXN=0, and LK/BL2 only toggle M/C/I, so
WXN=0 is plausible. But EPBL/BootROM is encrypted, and neither we nor the
operator have read live `SCTLR_EL1`.

The other candidate is DMA landing: the USB adapter stores the full 64-bit
buffer address, but the Unicorn harness writes stage bytes in Python, so
real DMA landing at `0x880010000` is still `[unverified-hardware]`.
Samsung's firmware itself selects this destination for large downloads,
which is evidence it works, but not proof on this device.

## 3. The concrete fix: make the staged page read-only (implemented, opt-in)

Instead of betting on WXN=0, remove the WXN dependence entirely with the
write primitive already proven:

- WXN only forces *writable* mappings to XN. A read-only EL1 mapping with
  UXN=PXN=0 stays executable when WXN=1.
- Change the 2 MiB block descriptor at `0xf4a44000` from
  `0x880000701` (AP=00, RW) to `0x880000781` (AP[2]=1, EL1 RO, EL0 no
  access). Every other bit stays the same: still Normal NC, AF=1, SH=3,
  UXN=PXN=0.
- `0xf4a44000` is in the LK image mapping (`0x745`, RW, PXN=1), so the
  worker's `memcpy` can write it. The descriptor address is deterministic:
  `mmu_map` computes `0xf4a22000 + (0x880010000 >> 21) * 8 = 0xf4a44000`,
  which matches the existing Unicorn emulation result in
  `hardware-stage1a-diagnostics.md` §2.

Schedule with `--stage-readonly` (18 jobs, 3 skips):

| Step | Action | Target / length |
|---|---|---|
| 13 linear | mode-5 zeros | `0xc8000000..0xdec00000` |
| Skip A | mode-0 PARAM | `0xdec00000 -> 0xed312000`, `0xe712000` |
| Skip B | mode-0 PARAM | `0xed312000 -> 0xf4a44000`, `0x7732000` |
| PTE write | mode-0 BOOT, 8 bytes | value `0x880000781` -> `0xf4a44000` |
| Skip C | mode-0 PARAM | `0xf4a44008 -> 0xf4f318f8`, `0x4ed8f0` |
| Trigger | mode-0 BOOT, 8 bytes | value `0x880010100` -> `0xf4f318f8` |

Then the trigger writes the callback slot and the worker calls the loader
with the page now read-only executable. This should work whether WXN is 0 or
1, and it requires no ROP, no stack pivot, and no knowledge of live SCTLR.

Implementation status in the repo:

- `emu/payload_stream.py` gained `readonly_stage=True` / `--stage-readonly`;
  `transport_v2.py` accepts the same flag, checks the PTE job, and reports
  `pte=1`. Default stream is unchanged (16 jobs, 2 skips).
- `loader/payload.c` `start_impl` now returns `u64`: success returns
  `0x880010000` (the worker's clean static-buffer branch at `0xf48ccd64`),
  failures keep their nonzero codes. This fixes the "success returns 0 ->
  reset" trap noted in `idea.md` §10 step 3. `emu/loader_harness.py` now
  captures the full 64-bit x0, and `run_loader_tests.py` expects the clean
  value.
- Rebuilt modes: 0 = 3153 B (`772376a0...7dc1`), 1 = 3494 B
  (`8e690b3e...a894d`), 2 = 3936 B (`4b972b5d...b4156`), 3 = 3744 B
  (`1eeded96...f958c`). Bundle unchanged `1b53ce7f...b41`.

Checks done:

- Descriptor arithmetic reproduced: the map function's block size is 2 MiB
  (`table[TG0] = 0x1000`, multiplied by `table>>3` = `0x200` -> `0x200000`),
  so `0xf4a44000` is the right slot and `0x880000701` is the RW descriptor.
- The real `Cmd102Harness` worker ran a mode-0 `BOOT` 8-byte job at
  accumulated total `0xf4a44000 - 0xc8000000`; it wrote `0x880000781` to
  `0xf4a44000` and returned to the loop cleanly
  (`/tmp/opencode/pte_write_test.py`, and now `run_skip_tests.py` §7).
- All three skips fit the existing bounds: parallel slots 0/1/2 end at
  `0xdf912000`, `0xdad32000`, `0xd58ed8f0` (all < `0xe0000000`); worst-case
  ring source ends below `0xb00000000`; skip count 3 <= 4.
- Offline suite after the changes: `cmd102_harness --selftest` 70/70,
  `run_skip_tests.py` 0 failures (includes the RO-PTE plan and worker
  check), `run_loader_tests.py` 0 failures, `preflight.py` 0 failures for
  modes 0/1/2/3, and transport dry-runs pass for default and RO streams in
  every mode (`smoke_ret1` default: 36 cmds/273 chunks/`0x2220000`, RO:
  40 cmds/275 chunks/`0x2260000`).

Residual risks, in order:

1. **Stale TLB/walk-cache entry** for `0x880010000` from the init high-RAM
   mapping (`0x745`, PXN=1). `mmu_map_cpdn` does not issue `tlbi`, so if
   that VA was ever accessed before USB init, the old PXN=1 translation
   could persist. The VA should be untouched before USB init, so this is
   unlikely, but it is the one failure mode the RO trick does not cover.
2. If the static reset is a **DMA landing** failure, neither the RO write nor
   any page-permission fix helps. The read-barrier test below separates it.
3. The loader return trap is fixed in source and binaries; nothing else in
   the loader is hardware-validated.

### 3.0 Hardware results (2026-12-30, from the operator)

- Plain `loader_smoke_ret1.bin` on the 16-job stream: reset after the trigger,
  device dropped off USB.
- RO-PTE smoke (`--stage-readonly`, 18-job stream): also reset after the
  trigger, device dropped off USB. No fuse or flash I/O.
- Read/DMA landing probe (`--read-probe`, canary `0x880010000`): **stayed in
  Download mode** (`04e8:685d` still visible after trigger).
- Zero-canary confirmation (`--read-probe --read-probe-canary 0`): **reset**
  after trigger.

The canary pair confirms the fake descriptor staged at `0x880010000` landed
via USB DMA and is readable by the CPU; the earlier stay-alive was not an
unlanded-nonzero DRAM false positive. The static-NC blocker is therefore
execution permission, not DMA landing: candidates are `SCTLR_EL1.WXN=1`, a
stale TLB entry from the original RW/PXN=0 mapping, or the RO-PTE write not
taking effect. No fuse or flash I/O occurred.

### 3.1 Isolation tests, in order

1. **Static ret-1, current stream** — run, reset after trigger.
2. **Static ret-1, RO-PTE stream** — run, reset after trigger.
3. **CPU read / DMA landing probe (prepared, awaiting approval + fresh
   Download-mode session):** `--read-probe` in `emu/payload_stream.py` and
   `transport_v2.py` builds the probe; manifest
   `/tmp/opencode/manifest_readprobe.json`. It stages a fake 0x40-byte
   descriptor at `0x880010000` with qword `0x880010000` at `+0x20`; the
   16-job stream stays unchanged except the final trigger is a 0x20-byte
   mode-0 `BOOT` write at `0xf4f318f8` encoding:

   ```
     +0x00 0xf486e238  original getter (callback slot)
     +0x08 0xf486e0ec  original companion
     +0x10 0            0xf4f31908 (unused)
     +0x18 0x880010000  descriptor-pointer slot 0xf4f31910
   ```

   The worker then calls the original getter with `x0 = 0x880010000`, which
   returns `*(u64 *)(0x880010000 + 0x20)`. If DMA landed and the page is
   readable, it returns `0x880010000` and takes the clean static-buffer
   branch (`0xf48ccd64` -> stay alive). If the stage is zero/absent, it
   returns 0 -> reset. Offline: `run_skip_tests.py` now checks the probe
   plan, stage canary, trigger contents, and emulates the landed case
   (getter returns canary, worker returns cleanly to its loop).

   Caveat: stay-alive could be a false positive if unlanded DRAM at
   `0x880010020` happens to be nonzero (the worker then takes its ring-scan
   error-log branch, still alive). A confirmation run with the canary set
   to zero would invert the result if needed: landed -> getter returns 0 ->
   reset; unlanded nonzero -> alive.
4. **LK-text context chain (`--lk-chain`, prepared offline, awaiting
   approval + fresh Download-mode session):** combines the RO-PTE write,
   a full TLB invalidate (`tlbi vmalle1is`), and an I-cache invalidate
   before entering the loader, using only executable LK text and a data
   context in the readable staging page. Three 0x110-byte restore contexts
   live at stage offsets `0x8000`/`0x9000`/`0xa000` (`0x880018000`,
   `0x880019000`, `0x88001a000`). The 32-byte trigger writes callback
   `0xf4f318f8 = 0xf49488e0` (vendor context-restore trampoline) and
   descriptor-pointer `0xf4f31910 = 0x880018000`:

   - context 0: `eret` to `0xf48283dc` (`dsb ishst; tlbi vmalle1is;
     dsb ish; ret`), x30 = bridge;
   - bridge `0xf4830330` (`mov x0, x23; br x9`) with x23 = context 1 and
     x9 = restore trampoline re-enters restore with x0 = context 1;
   - context 1: `eret` to `0xf48283f8` (`ic iallu; isb; ret`), bridge to
     context 2;
   - context 2: `eret` to loader `0x880010100`, SP = `0xc8800000` in the
     zero-filled low-RAM window, x30 = `0xf48cce2c` (`b .`) so the loader
     runs once and parks instead of returning to a clobbered worker stack.

   This avoids reading or rewriting `SCTLR_EL1`; the RO mapping is
   executable even under WXN=1, and the TLBI removes any stale translation.
   Offline: `run_skip_tests.py` §9 checks the 18-job/40-command/275-chunk
   plan, contexts, trigger, and emulates the full restore → TLBI → bridge →
   restore → IC → bridge → restore → loader sequence in Unicorn (ends at
   loader with SP=`0xc8800000`, x0=`-1`). Manifests generated:
   `/tmp/opencode/manifest_smoke_ret1_lkchain.json` (SHA-256
   `5a80c776…210c`, smoke ret-1 loader) and
   `/tmp/opencode/manifest_mode0_lkchain.json` (SHA-256 `6fb31426…cd9f`,
   mode-0 probe loader). Run smoke ret-1 first: if the chain works it should
   park without resetting/USB disappearing; then run mode-0 for visible
   `ALL HASH MATCH`/`PROBE OK` screen output.
5. **Loader mode 0** after static execution is proven (manifest
   `/tmp/opencode/manifest_mode0_lkchain.json` with `--lk-chain`); expect
   `ALL HASH MATCH` / `PROBE OK` on the screen before it parks.

## 4. Tooling inventory (what each piece does)

- `resolve.py` — derives LK layout, callback slot, staging geometry, OTP
  wrappers/selectors/status values; emits `offsets.py`,
  `loader_profile.h`, `link.ld`. `BLK_SHIFT=9`.
- `loader/bundle.py` — builds `bundle.bin` (LZMA1 images + re-signed PIT)
  from the re-signed BL/PIT and emits expected identity macros.
- `loader/payload.c` — modes 0 probe / 1 verify / 2 apply-fuse / 3 OTP
  probe. Mode 2 predecodes all images once before the fuse; post-fuse work
  is block writes/readback only. Mode 2 uses KEY2 write/use `0x16`/`0x17`;
  mode 3 only reads KEY2 selectors `0x114`/`0x115`.
- `preflight.py` — fail-closed offline/live-read-only checks (loader mode,
  sizes, SMC count, BL/PIT/bundle identity, partition fit, optional getprop
  and live PIT).
- `transport_v2.py` — dry-run by default; USB execution gated by
  `--execute --i-understand-usb-write` (apply adds `--i-understand-fuse`).
- `emu/cmd102_harness.py` — 70/70 self-test, op102 state machine + worker.
- `emu/payload_stream.py` — 16-job default stream/manifest plus the
  optional 18-job `--stage-readonly` stream, the 16-job `--read-probe`
  stream (fake descriptor canary, 0x20-byte getter trigger), and the
  18-job `--lk-chain` stream (RO-PTE + restore/TLBI/I-cache contexts);
  `--callback-address` override for smoke.
- `emu/run_skip_tests.py` — 0 failures; schedule/bounds/static staging plus
  RO-PTE plan/worker write, read-probe checks, and LK-chain checks +
  Unicorn restore/TLBI/IC sequence to loader.
- `emu/loader_harness.py` + `emu/run_loader_tests.py` — 0 failures;
  relocated loader (64-bit success return), OTP ABI, flash/readback,
  shortened mode 2.
- `docs/hardware-stage1a-diagnostics.md` — hardware evidence ledger.

Re-run on 2026-12-30 after adding `--lk-chain`: `cmd102_harness`
70/70, `run_skip_tests.py` 0 failures (RO-PTE, read-probe, and LK-chain
checks including the Unicorn restore/TLBI/IC sequence), `run_loader_tests.py`
0 failures, preflight mode 0 0 failures, transport dry-runs pass for the
read probe (16 jobs, 36 cmds / 273 chunks / `0x2220000`) and LK-chain
smoke/mode-0 manifests (18 jobs, 40 cmds / 275 chunks / `0x2260000`).
`/tmp/opencode` holds rebuilt `loader_mode{0,1,2,3}.bin/.elf`,
`bundle_latest.bin`, `loader_smoke_ret1.bin/.elf`, default/RO/read-probe
manifests, `manifest_smoke_ret1_lkchain.json`, and
`manifest_mode0_lkchain.json`. Bundle hash unchanged; ret1 hash matches
idea.md; loader hashes changed because of the return-value fix (see §3).

## 5. Stage map and remaining unknown flags

- **Stage 1a** (static entry) — **PASSED on hardware** (2026-12-30): no-PTE
  `--lk-chain-mmu-off` context-restore/IC/mmu_disable chain reached staged
  loader and displayed `STAGE1A OK`.
- **Stage 1b** (mode 0 probe) — **PASSED on hardware**: `ALL HASH MATCH` /
  `PROBE OK`, no reset, no SMC/flash I/O.
- **Stage 2** — mode-3 probe was run, but its selectors `0x100`/`0x101` were
  factory KEY1 (already fused/used on retail devices), not custom KEY2.
  Corrected offline to KEY2 selectors `0x114`/`0x115`; a new read-only KEY2
  probe is needed before Stage 3 decisions. Status codes
  `0xd5d30214`/`0xd5d30213` remain static-verified from LK wrappers; KEY2 EL3
  behavior is `[unverified-hardware]`.
- **Stage 3** — irreversible KEY2 program (`0x16`) + USE (`0x17`), BL/PIT
  flash, readback; not yet approved/run.
  No stock rollback after the fuse. Recovery set in `work/recovery/` is
  built and offline-verified; keep it and the signing keys safe.
- **Other open flags**: mode-2 selector semantics on silicon; post-fuse
  boot behavior; screen-helper call path from a worker callback; recovery
  flashing/power-loss; three-skip behavior if the RO-PTE stream is used.

## 6. Questions for the operator

1. Approve the LK-text context-chain smoke test on the SM-S921B from a fresh
   Download-mode session (phone currently back in Android after the
   zero-canary reset):
   ```sh
   PY=/home/casual/s24-sve/venv/bin/python
   cd /home/casual/s24-sve/SVE-2026-3546
   $PY transport_v2.py \
     --manifest /tmp/opencode/manifest_smoke_ret1_lkchain.json \
     --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
     --loader /tmp/opencode/loader_smoke_ret1.bin \
     --bundle /tmp/opencode/bundle_latest.bin \
     --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
     --mode smoke --lk-chain --execute --i-understand-usb-write \
     --settle-seconds 10
   ```
   Success = no USB disappearance/reset after the trigger (the stub returns
   1 to the park loop; the device stops servicing USB but stays connected).
   Follow-up with `/tmp/opencode/manifest_mode0_lkchain.json` and
   `loader_mode0.bin` (`--mode probe --lk-chain`) for visible screen output.
2. If the LK-chain smoke still resets, the next offline step is to use the
   same restore-context mechanism to read live `SCTLR_EL1` / `TTBR0_EL1` and
   the L2 descriptor, or to execute a pure LK-text JOP chain without entering
   the staged page.

## 7. 2026-12-30 stage advancement and KEY1/KEY2 correction

- **Stage 1a/1b/2 hardware**: no-PTE `--lk-chain-mmu-off` chain works on the
  SM-S921B: `STAGE1A OK`, mode-0 `ALL HASH MATCH`/`PROBE OK`, mode-3 ran
  read-only without reset. No fuse/flash I/O.
- **Mode-3 result corrected**: the tested mode-3 loader had been built with
  `OTP_KEY2_CHECK=0x100`/`OTP_KEY2_USE_READ=0x101` because `resolve.py`
  derived selectors from LK's `[OTP] ROM_SECURE_BOOT_KEY ...` wrappers. Those
  wrappers are factory **KEY1** commands:
  - KEY1: write `0x1`, use `0x2`, check `0x100`, read-use `0x101`
  - KEY2: write `0x16`, use `0x17`, check `0x114`, read-use `0x115`
  (Exynos OTP ABI; confirmed by Exynos9830 CVE-2024-56426 README and
  `otp_v20.h`, and by the original SVE-2026-3546 payload using `0x16/0x17`).
  Therefore `OTP KEY DIFF`/`OTP USE SET` observed in test 18 describes KEY1
  (Samsung factory key slot), which is expected on a retail device and says
  nothing about the custom KEY2 slot. Stage 3 is not proven blocked.
- **Offline fix applied**: `resolve.otp_key2()` still verifies the LK KEY1
  wrapper ABI/status/CRC but now emits KEY2 selectors `0x16/0x17/0x114/0x115`;
  `loader/payload.c` defaults updated to `0x114/0x115`; tests/preflight/
  docs updated. Rebuilt loaders: mode0 `772376a0…7dc1`, mode1
  `8e690b3e…a894d` unchanged; mode2 `19bb3181…e40a`; mode3
  `b9d33942…7b5c`. Corrected mode-3 mmuoff manifest:
  `/tmp/opencode/manifest_mode3_mmuoff.json` SHA-256 `a40e8adf…aca0`
  (16 jobs / 36 cmds / 273 chunks / `0x2220000`); mode2 mmuoff manifest
  `/tmp/opencode/manifest_mode2_mmuoff.json` SHA-256 `c894d006…e3efb`.
  Offline suites: `run_loader_tests.py` 0 failures, `run_skip_tests.py`
  0 failures, `cmd102_harness` 70/70, preflight modes 0-3 0 failures,
  transport dry-runs pass for corrected mode 2/3.
- **EL3 monitor audit**: `el3_mon.bin` is encrypted over file offsets
  `0x6c0..0x21000` (AES-CBC area declared by header at `0x42c`:
  src/dst `0xbff00000`, start `0xbff006c0`, end `0xbff21000`, SHA-256 at
  `0x440`); EPBL (`el3_mon.bin` loader) contains "[EL3 ENC]" /
  "EL3 Monitor Decryption" strings and decrypts it via the secure hardware
  path. No plaintext key/IV exists in the local boot artifacts; known
  s5e9810 key/IV and header-derived candidates do not decrypt it. Direct
  disassembly of the EL3 OTP handler remains blocked without that key or a
  hardware read.
- **Next**: approve corrected read-only KEY2 probe (mode 3, selectors
  `0x114`/`0x115`, fresh Download-mode session) before any Stage 3 decision.
  If it reports KEY2 blank (`0xd5d30214`, USE2=0), Stage 3 is potentially
  viable but remains a high-risk irreversible single-session fuse+flash;
  if KEY2 itself is already fused, OTP is one-time and no rewrite path is
  known, so this device would not be a viable Stage 3 target.
