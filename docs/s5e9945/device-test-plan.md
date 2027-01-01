# s5e9945 device test plan (gated; no stage is authorized by this document)

Target: `SM-S921B` / `s5e9945`, currently `S921BXXUHEZIF`, RP17.

**No exploit, flash, fuse, USB write, or EUB attempt is performed by the
offline tooling. Every device stage below requires explicit per-step approval
from the owner. Stage 3 is irreversible.**

## Stage 0 — offline gates (required before any USB action)

1. Build the intended loader mode against the **final re-signed BL + PIT**
   (`work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5` and
   `work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit`):
   - probe: `PYTHON=~/s24-sve/venv/bin/python LOADER_MODE=0 ./build_loader.sh --soc s5e9945 BL_RESIGNED PIT_RESIGNED`
   - verify: `LOADER_MODE=1 ...`
   - OTP probe: `LOADER_MODE=3 ...` (read-only; no fuse flag)
   - apply: only later, and only after the earlier stages (`LOADER_MODE=2 I_UNDERSTAND_FUSE=1`).
2. Run the offline suite:
   ```sh
   PY=~/s24-sve/venv/bin/python
   $PY emu/run_loader_tests.py --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
     --loader-dir /tmp/opencode --bundle /tmp/opencode/bundle_latest.bin
   $PY emu/run_skip_tests.py --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
     --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
     --loader /tmp/opencode/loader_mode0.bin --bundle /tmp/opencode/bundle_latest.bin
   $PY emu/payload_stream.py --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
     --loader /tmp/opencode/loader_mode0.bin --bundle /tmp/opencode/bundle_latest.bin \
     --manifest /tmp/opencode/manifest.json
   $PY transport_v2.py --manifest /tmp/opencode/manifest.json \
     --lk /home/casual/s24-sve/work/bl_split/sboot/bootload.bin \
     --loader /tmp/opencode/loader_mode0.bin --bundle /tmp/opencode/bundle_latest.bin \
     --pit /home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit --mode probe
   ```
   Required: 0 failures, 70/70 harness self-test, loader checks 0 failures
   (includes relocated loader/static-staging, OTP read checks, selector-2
   failure and shortened post-fuse flow), skip-schedule checks pass, and full
   real-LZMA probe finishes with `PROBE OK`. The transport command must remain
   dry-run until the separately approved Stage 1.
3. Run `preflight.py` offline with the signed BL/PIT, bundle, loader, stock
   `E1S_EUR_OPENX.pit` as layout reference, current `getprop-all.txt`, and the
   previously captured read-only PIT dump. Required: 0 failures.
4. **Static-NC staged takeover (2026-12-29) — supersedes the old
   `0xf4800100` cave/20-job stream:** `0xf4800100` is LK RX read-only text.
   New pre-phase: `cmd102:0`, `cmd102:2(0x2000001)`, `0x2020000` data bytes
   (no commit) DMA loader at `0x880010100` and bundle at `0x880020000` into
   the static staging window `0x880010000` (Normal NC, RW, executable `0x701`
   PTE; MAIR byte0 `0x44`). Worker stream is **16 jobs**:
   13 prefill LZ4 zeros `0xc8000000..0xdec00000`, skip 0
   `0xdec00000 -> 0xed312000` (`0xe712000`), skip 1
   `0xed312000 -> 0xf4f318f8` (`0x7c1f8f8`), final 8-byte trigger writing
   `0x880010100` to `0xf4f318f8`. Total `0x2cf318f8`, all `last=0`, only
   two parallel slots; no writes to LK text/page tables or `0xee000000`.
   Dry-run: 36 commands / 273 chunks / `0x2220000` wire bytes (~34 MiB).
5. **Relocation-aware layout:** loader is linked at `0x880010100` (page
   offset `0x100`, `CODE_MAX=0xf000`) and ends before bundle at
   `0x880020000`; `link.ld` and `loader_profile.h` must match. Preflight
   checks the static layout, two-skip bounds, profile/linker addresses and
   loader/bundle fit. `WXN=0` on `s5e9945` remains `[unverified-hardware]`
   (Arm reset values indicate `0x30D50838` → LK `0x30D5183D`, WXN=0);
   `[unverified-hardware]` also includes actual static-NC execution.
6. **Transport is static-staged:** `emu/payload_stream.py` builds the
   `0x2020000` stage payload and 16-job manifest; `transport_v2.py` sends
   static pre-phase before jobs. Manifest embeds loader bytes, so generate a
   **separate manifest for each loader mode**; cross-mode reuse is rejected.
7. **Complete recovery firmware is built and verified offline**
   (`/home/casual/s24-sve/work/recovery/`; see `VERIFY.md`):
   - original stock `SAMFW.COM_SM-S921B_EUX_S921BXXUHEZIF_fac.zip` archived;
   - re-signed BL + PIT from `sign_bl.py`;
   - re-signed AP/CP/CSC from `android-resigner`; 2026-12-29 repaired:
     `CSC_OXM` now embeds the re-signed PIT (not stock), and re-signed
     `HOME_CSC_OXM` added for data-preserving recovery;
   - Odin MD5 trailers, normal CodeSigner ST2/AVB signatures, sparse
     CodeSigner signatures, and vbmeta descriptors verified offline.

## Stage 1 — non-destructive execution sentinel / probe loader (mode 0)

Purpose: prove the worker takeover and loader execution path from Download
mode; no partition writes and no OTP SMC.

- Build `LOADER_MODE=0` (probe) against the static-NC layout. The loader only
  decodes the bundle at `0x880020000`, validates the signed PIT identity
  (firmware/product/keyset/rollback) and hashes, and displays:
  `ALL HASH MATCH`, then `PROBE OK`.
- Optional first smoke sub-step (separate approval): static-NC stage a tiny
  `mov w0,#0; ret`/marker stub at `0x880010100` to confirm WXN=0, NC execution,
  and BSS callback before running the full loader/bundle probe.
- The loader returns `w0=0` to the worker so the worker completes its normal
  path and returns to the loop (`0xcc9a8`). No response packet is sent by the
  loader in this prototype; success is observed on the device screen.
- Expected state after test: device remains on stock EZIF; rebooting clears
  RAM. Recovery check: reboot to Android and re-enter Download mode; verify
  stock boot still works.
- Stop immediately if the screen hangs, the worker faults, or the device
  reboots unexpectedly; re-run offline checks before any retry.

## Stage 2 — read-only / verification checks

1. **Live PIT capture (read-only)**: only with separate approval, run
   `preflight.py --live-readonly-pit --i-understand-readonly-usb --write-dump
   /tmp/opencode/live-pit.bin ...` plus the rest of the preflight arguments.
   This sends only ODIN/LOKE handshake, cmd100:0 and cmd101 reads; no write
   path exists in that function. Compare captured entries with the expected
   49-entry layout and check live rollback <= 17.
2. Collect a fresh `getprop` snapshot while booted in Android and pass it to
   `preflight.py --props` to confirm model/build/RP/locked state.
3. Loader mode 1 (`VERIFY OK`) is a **read-only partition hash verifier**
   intended for readback verification against the signed bundle (e.g.,
   post-write or against matching images). On an unmodified stock device it
   will fail because stock-signed images do not equal the re-signed bundle;
   do not treat that as a device fault. Use Stage 0/2 preflight for pre-write
   checks instead.
4. **Read-only OTP state probe (separate approval, recommended before
   Stage 3):** implemented as `LOADER_MODE=3` and dry-run/executed with
   `transport_v2.py --mode otp` (its own manifest; `--execute
   --i-understand-usb-write` only after approval). The loader validates the
   bundle, then calls only SMC `0xC2001014` KEY2 selector `0x114` (candidate
   KEY2 struct; `0xd5d30214` = not programmed, `0xd5d30213` =
   invalid/different, `0` = matching) and KEY2 selector `0x115` (read
   `USE2` value from `x2`). Safe pre-fuse state displays
   `ALL HASH MATCH`, `OTP KEY BLANK`, `OTP USE 0`, `OTP PROBE OK`; any fused/
   different/SMC-error/USE-set state displays `OTP PROBE FAIL`, returns 6, and
   performs no flash I/O. No KEY2 write/use calls (`0x16`/`0x17`) exist in
   this mode. Note: selectors `0x100`/`0x101` are the factory KEY1 slot
   (already fused/used on retail Samsung devices) and are not used here.
   EL3 behavior of KEY2 read/check selectors remains `[unverified-hardware]`.

## Stage 3 — apply: KEY2 fuse + bootloader/PIT flash (irreversible)

Only after Stage 0-2 pass and with explicit, separate approval:

- Build `LOADER_MODE=2 I_UNDERSTAND_FUSE=1`.
- Preflight must identify the apply loader (`FLASH DONE` string, exactly one
  `smc #0`) and pass all checks.
- The loader will:
  1. verify bundle, PIT identity, partition capacity and all image hashes;
     it predecodes every image once into the packed `DECOMPRESS_ADDRESS` arena
     (`0x1856d40` total fits `0x2000000`) before the fuse;
  2. call `SMC 0xC2001014` with KEY2 selector `0x16` and the 0xa0 OTP struct
     (`key[32]`, `key_len=0x20`, `crc32(key)`), then KEY2 selector `0x17`; use
     failure displays `FLASH FAIL` and stops before any block I/O;
  3. after the fuse, perform only block writes/readback SHA-256 on the
     predecoded arena (shortened post-fuse window; no LZMA decode);
  4. flash PIT last and display `FLASH DONE` (or `FLASH FAIL`).
- **No reversibility:** KEY2 and USE_ROM_SEC_BOOT_KEY2 OTP fuses are one-time
  programmable; stock Samsung-signed BL/PIT/One UI cannot be restored after
  the fuse. Recovery is only to matching custom-signed firmware if a valid
  custom BL/Download mode or external recovery path exists. Keep exact custom
  key material backed up offline.
- Keep the phone charged and powered; avoid disconnecting during apply, and do
  not retry blindly. Record screen messages/logs. Use a dedicated sacrificial
  `SM-S921B`.
- After Stage 3 success: reboot to the custom BL Download mode and flash
  re-signed AP + CP + **HOME_CSC_OXM** (data-preserving) or CSC_OXM (wipes
  data) from `work/recovery/`; verify all hashes from `VERIFY.md` first.

## Current blockers (do not advance to hardware yet)

1. **No device stage has explicit approval.** Stage 1 remains fuse-free
   probe only; Stage 3 remains irreversible and requires separate approval.
2. Remaining hardware-only unknowns: `SCTLR_EL1.WXN=0`, actual USB DMA into
   static-NC `0x880010000`, execution from `0x880010100`, and the two-skip
   parallel path. All offline gates pass for the static-NC redesign (2026-12-29:
   70/70 harness, loader tests 0 failures including relocated/static-stage,
   OTP read checks, selector-2 failure and shortened post-fuse flow, skip/static
   tests 0 failures, preflight modes 0/1/2/3 0 failures, per-mode transport
   dry-runs pass, relocated full real-LZMA probe `PROBE OK` in 114.4 s).
   Stage 1 smoke/full probe is the next hardware step after approval.
3. Optional read-only live-PIT recapture if the earlier snapshot is needed
   again.
4. Backups:
   `/home/casual/s24-sve/backups/2026-12-29-pre-stage0-test/`,
   `/home/casual/s24-sve/backups/2026-12-29-pre-static-nc/`, and
   `/home/casual/s24-sve/backups/2026-12-29-pre-otp-probe/`.
