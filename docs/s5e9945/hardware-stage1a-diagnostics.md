# Stage 1a hardware diagnostics — findings and revised approach

Date: 2026-12-29. Target: SM-S921B (`s5e9945`, `S921BXXUHEZIF`).
All device runs were fuse-free/flash-free smoke/diagnostic payloads; no
partition writes or OTP SMC calls were made.

## 1. Hardware test log (observed)

| Test | Callback target / payload | Result |
|---|---|---|
| Stage 1a smoke v1 | static-NC `0x880010100`, prints `STAGE1A OK`, returns 0 | no text, reset to Maintenance Mode |
| Stage 1a smoke retry | same | no text; progress bar 5–10%, reset |
| minimal static stub | `mov w0, wzr; ret` (returns 0, no screen calls) | reset |
| no-trigger diagnostic | 13 prefill + 2 skips, **no** trigger commit | **stays in Download mode** (bar 5–10%) |
| callback to LK gadget | `0xf489128c` (`mov w0, wzr; ret`, returns 0) | reset |
| callback to LK function | `0xf4801bfc` (`pacibsp; mov w0,wzr; autibsp; ret`, returns 0) | reset |
| callback to original getter | `0xf486e238` (returns nonzero pointer) | **stays in Download mode** |
| callback to LK function ret 1 | `0xf48180bc` (`pacibsp; mov w0,#1; autibsp; ret`) | **stays in Download mode** |
| static-NC smoke ret 1 | `0x880010100`, prints `STAGE1A OK`, returns 1 | reset (no text observed) |

Conclusions `[emulated]` + `[hardware observation]`:

- Static staging pre-phase, 13 prefill jobs, and both skip jobs do not reset.
- Final trigger commit, BSS callback slot write, and indirect callback call all
  work (original getter and LK function returning 1 both stay alive).
- Returning **0** from the callback takes the worker's `x0 == 0` path
  (`0xf48ccd60` → `0xf48ccd84`) and resets on hardware; a nonzero return stays
  in Download mode. This explains the earlier reboots and means all old smoke
  stubs returning 0 were not valid tests of entry.
- The static-NC ret-1 smoke still reset, but it also called the screen helpers
  (`screen_cursor`, `screen_printf`, `display_update`). A minimal static stub
  with **no screen calls and return 1** is prepared as the next isolation test.

## 2. #1 executable mapping audit

`[static-verified]` / `[emulated]`

- The 15-entry static map table begins at runtime `0xf49f6d30` (file `0x1f6d30`);
  entries 12–14 at `0xf49f6f10` are the three CPDN regions:
  - `0x898010000..0x89a010000` `0x705` (`CPDN_CACHE`)
  - `0x880010000..0x898010000` `0x701` (`CPDN_NONCACHE`)
  - `0x890010000..0x898010000` `0x705` (`CPDN_USB_BUF`)
- `mmu_map_cpdn` at `0xf482d2f0` is called from `sbl_usb_init` at
  `0xf486cf50` (single direct caller) before Download-mode transfers. It
  disables MMU/caches (`0xf48289e4`), maps the three CPDN entries via
  `0xf482cea4`, executes `dsb sy`, re-enables M/C (`0xf482898c`), then runs
  `ic iallu; isb` (`0xf48283f8`).
- Emulating `0xf482cea4(start=0x880010000, end=0x898010000,
  phys=0x880010000, flags=0x701)` with `TCR_EL1=0x00000011b51c351c` produced
  2 MiB block descriptors starting `0x880000701` at table `0xf4a44000`.
  For VA `0x880010000` that is block `0x880000701`:
  - valid block; `AF=1`; `SH=3` (inner shareable);
  - `AttrIndx=0` → MAIR byte 0 `0x44` Normal Non-cacheable;
  - `AP[2:1]=00` → EL1 RW (EL0 no access);
  - `UXN=0`, `PXN=0` → executable at EL1.
- LK never changes `SCTLR_EL1.WXN` (bit 19); the only SCTLR updates in LK are
  M/C/I toggles. `bl2.bin` only ORs bit 12 (I-cache) and does not clear WXN.
  Architectural WXN reset value is UNKNOWN; `[unverified-hardware]` whether
  BootROM/BL2 leaves WXN=1. If WXN=1, the writable CPDN block is forced XN at
  EL1, which would produce exactly the observed reset. A known baseline with
  WXN=0 is `0x30d00800 | M|C|I` (e.g. Linux `0x34d50838`), but current live
  `SCTLR_EL1` has not been read.
- No `msr sctlr_el1` write was found in `el3_mon.bin`/`epbl.bin`; `bl2.bin` has
  only the two I-cache-set sites.

## 3. #2 USB DMA / static staging audit

`[static]` / `[emulated]`

- In `process_dn_rx` (`0xf486d950`) armed path, no bulk copy exists in LK: it
  advances the cursor and arms the next transfer via `0xf4816998(dest_cur,
  chunk)`.
- `0xf4816998` stores `dest` at `[0xf4c79000+0x3cc+0xb4]` and length at
  `+0xbc`, then calls `0xf4845178(controller, dest, len, 0xc0000)`.
- `0xf4845178` dispatches through the USB ops table at `0xf4a031d8`
  (`+0x38` = `0xf4848e58` → `0xf4847bb4`).
- `0xf4847bb4` builds the hardware transfer descriptor and stores the **full
  64-bit** buffer address low/high at descriptor `+0`/`+4`
  (`stp w10, w11, [x0]` at `0xf4847cd4`, with `x10 = dest + offset` and
  `x11 = x10 >> 32`). There is no bounce buffer or 32-bit truncation in this
  path.
- Static staging therefore arms USB DMA directly at `0x880010000`; the CPU
  mapping is NC so no data-cache maintenance is needed. Real DMA landing is
  still `[unverified-hardware]` because the Unicorn harness writes stage bytes
  from Python.

## 4. External / alternative research

- **Gabriel2392 SVE-2026-3546 (s5e8825/s5e9925)**: download-mode compressed
  `put_comp` walk corrupts a reply/callback object (`send_info` /
  `comp_output`), stages loader in `UL_KEYS`/`BOOT`, and fuses KEY2. This route
  is absent in the refactored s5e9945 LK (`resolve.py` `comp_output` and
  `send_info` fail on all 39 local builds; public issues #1/#8/#14 and #27).
- **Our s5e9945 adaptation**: data-pointer v2 worker accumulation (`last=0`)
  writes from `0xc8000000` upward; current target avoids LK text (RX RO) by
  BSS callback slot `0xf4f318f8` → static-NC staging `0x880010000`.
  Alternative historical target was overwriting LK text at `0xf486e12c`, which
  requires cache/RO work and was retired after the first hardware reset.
- **UnsignedChad CVE-2026-21155**: leg 1 is the fail-open signature allowlist
  (28 named partitions; `UP_PARAM` not allowed), allowing unsigned `UP_PARAM`
  write on locked devices. Leg 2 is the boot-logo JPEG decoder overflow: on S24
  the output base is `0xfb600000` (`sboot,mz`, 0x1000 reservation), forward
  write only (`stride*row` 32-bit zero-extended), with ~74 MiB unreserved above
  before 4 GiB. It is proven on S25 FE hardware as an unsigned-write/overrun
  primitive; a code-execution chain on S24 is not established and LK/TZ sit
  below the write range.
- **Other Exynos work**: Quarkslab Samsung bootchain (`CVE-2024-20832` LK JPEG
  heap overflow); older S-Boot JPEG overflows (CVE-2024-22012 / SVE-2020-16712,
  Exynos 5433/7420 era); Exynos BootROM USB loader (`frederic/exynos-usbdl`,
  older SoCs); `henr1kas/Exynos` split scripts and `bitiza/m356b-key2-research`
  for OTP/SMC ABI details. None directly bypass the S24 S-LK restrictions
  without a working download-mode code-execution target.

## 5. Revised approach

1. **Run the minimal static return-1 stub first** (prepared:
   `/tmp/opencode/loader_smoke_ret1.bin`, 24 B, no screen calls, returns 1).
   - Stays in Download mode → static-NC DMA + executable mapping work; the
     failure is the screen helper call path in the previous smoke.
   - Resets → static-NC execution/permission (likely WXN) or DMA landing is
     confirmed as the fault.
2. **If static execution fails**, avoid RWX execution:
   - Use the already-proven callback primitive (`x0 = [0xf4f31910]`, `blr
     x9`) with an existing LK text function or ROP/JOP chain; put only data
     (fake descriptor/stack/ROP chain) in low RAM via worker `last=0` writes
     or static staging. LK text is executable; data pages need not be.
   - Or target a future test that clears `SCTLR_EL1.WXN` through an existing
     LK text gadget only after a safe control-flow proof; do not blindly write
     `SCTLR_EL1`.
   - Or revisit the static-NC `CPDN_NONCACHE` mapping and read live SCTLR/TTBR
     only through a proven LK callback gadget.
3. **If static execution works**, fix/avoid the screen helper fault and use the
   existing mode-0 loader with callback return nonzero; then proceed to Stage 1b
   and Stage 2.
