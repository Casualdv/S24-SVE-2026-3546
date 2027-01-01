# Phase 2 — cross-build LK diff (S24 / S24 FE / S24+ / S25 FE)

> **2026-12-28 note:** the text-overwrite / 747 MiB linear-span proofs below
> are historical. The current device route uses the 20-job data-pointer and
> four-skip stream in `emu/payload_stream.py`; see `STATUS.md`,
> `docs/phase2-loader-validation.md`, and `docs/device-test-plan.md`.

Target: s5e9945 bootloaders from the local firmware corpus. Offline only; no USB,
no flashing, no device changes.

## 1. Corpus covered (39 builds, includes older UI 8/8.5 builds)

Extracted `sboot.bin` from every available BL package, decompressed LZ4, and
sliced the 4 MiB LK (`bootload.bin`) image:

- S24 (`SM-S921B`): 11 builds — `UEDZDR`, `SFDZE1`, `SFDZF2`, `SGDZG1`,
  `SHDZH3`, `SHDZI1`, `SIEZJ1`, `SJEZK1`, `SKEZL1` (Dec 2026, RP20),
  `UHEZIF` (stock Sep 2026), `UIEZJD`.
- S24 FE (`SM-S721B`): 10 builds — `UBDZDP`, `SBDZE1`, `SCDZF3`, `SDDZG1`,
  `SEDZH9`, `SEDZI1`, `SFEZJ1`, `SGEZK1`, `UEEZIF`, `UFEZJ6`.
- S24+ (`SM-S926B`): 9 builds — `UEDZDR`, `SFDZE1`, `SFDZF2`, `SGDZG1`,
  `SHDZH3`, `SHDZI1`, `SIEZJ1`, `UHEZIF`, `UIEZJB`.
- S25 FE (`SM-S731B`): 9 builds — `U6BZDP`, `S6AZCH`, `S6BZE2`, `S7BZF3`,
  `S8BZG1`, `S9BZH1`, `S9CZJ2`, `U9CZIF`, `UACZJC`.

Note: S731B `sboot.bin` (6,832,944 bytes) has a different container layout
(`sld.bin` carries BL2; LK starts at `sboot+0x4000`, 4 MiB). All other models
use the `sboot+0x219000..+0x619000` LK slice. All build IDs/rollback revisions
were read from the sboot ST2 footer and version strings.

## 2. Results common to all 39 builds

- **The older One UI 8/8.5 builds (`UEDZDR`, `UBDZDP`, `U6BZDP`, etc.) were
  added and still have the refactored One UI 9-style LK; they do not restore
  the legacy primitive.** `resolve.py --diagnose` still fails `comp_output`
  and `send_info` on every one of the 39 builds.
- **SVE-2026-3546 leg 1 is present in every build.** `check_signature` has the
  same 28-entry allowlist (`BOOTLOADER`, `LDFW`, `PIT`, ... `SVM`; no `PARAM`,
  no `UP_PARAM`) and the same fail-open tail (loop bound `0xe0`, `mov w20,wrzr`,
  returns 0). Function offsets move slightly per build; the logic is identical.
- **The old s5e8825/s5e9925 `send_info` / `comp_output` patterns are absent in
  every build** (`resolve.py --diagnose`: both FAIL on all 39). Even the older
  One UI 8/8.5 releases use the refactored design, not the old LK.
- Among the 26 later builds previously compared (all except S921B `SKEZL1`),
  the Odin handler suite has exactly the same instruction mnemonic layout:

  | function | instruction count (all 26) |
  |---|---|
  | session setter | 26 (0 indirect calls) |
  | `process_dn_rx` | 473 (0 indirect calls, packet[8] `< 0x3f` bound) |
  | `process_packet` + inline op103..106 | 825 (S731B 844, board/reset tail only) |
  | op100 handler | 363 (SKEZL1 only: 399) |
  | op101 handler | 259 (S731B 267, SKEZL1 278) |
  | op102 handler | 502 (SKEZL1 only: 661) |
  | `cd_v3_smp_thread_handler` (worker) | 357 (SKEZL1 only: 520) |

  The differences among the 26 are string constants, helper addresses, BSS
  offsets and (for S731B) a small board-specific path in op101/op106; control
  flow and validations match.
- **Rollback compatibility on the RP17 device:** only S921B `SHDZH3`/`SHDZI1`
  (RP17) and `UHEZIF` (RP17) are potential same-model flash targets. `ZH3`/`ZI1`
  are instruction-for-instruction identical in the Odin handlers to `EZIF`
  (only globals/strings/relocated helpers differ), so no downgrade opportunity.

## 3. S921B `SKEZL1` (RP20, built 2026-12-07) is a security-hardening build

`SKEZL1` is the only structurally different LK generation in the corpus. Its
new strings and code show a broad hardening pass over exactly the download
paths we have been auditing:

- `[SECURITY] Accumulated size %u exceeds buffer limit %u or integer overflow detected!`
  — in op102 handler at `0xcbe44`; checks accumulated cursor + declared size
  against destination buffer capacity (`0x2000000` / `0x10000000` normal,
  `0x1e00000` / `0x9800000` fallback) before arming a transfer.
- `[CD_SMP][%s(%d)]: [SECURITY ERROR] Out of bounds write blocked: totallen %zu, writelen %zu, max %zu`
  and `... writelen %zu, max %zu` — in `cd_v3_smp_thread_handler` (`0xcd958`
  and `0xcd914`); checks cumulative write length and per-job write length
  against `0x9800000` (dest `0xc8000000`) or `0x7e00000` (dest `0x89e010000`).
- `[CD_SMP][%s(%d)]: Error, comp size overflowed. (%lu/%d)` — at `0xcd70c`,
  rejects `job+0x28 >= 0x2000001` before copying into the 32 MiB intermediate
  buffer `0x898010000`.
- `[V3_SMP]/[CD_SMP] [SECURITY ERROR] buffer slot %d corrupted: %p` —
  validation in `get_new_buffer_from_v3smp` / `cd_get_new_buffer_from_v3smp`
  (`0xcc718` / `0xcd254`).
- `[SECURITY ERROR] Invalid buffer pointer detected: %p` — validation in the
  `push_data_to_v3smp_layer` paths (`0xcc854`, `0xcce58`, `0xcd3a8`, `0xcdcf4`).
- `verify_v3_sp` (`0xcc9ac`, `0xcd474`): hashes the 0x50-byte v3_smp config
  block and compares against a stored hash; logs `v3_sp has been tampered with`.
  The worker also hashes the config inline before its `blr x8` callback.
- `[ERR] %s: Invalid or oversized JPEG detected! Dimensions: %ux%u, Required: %zu, Max: %zu`
  — at `0x56c70`, validates UP_PARAM JPEG dimensions before the decode loop.
- PIT count/pointer validation (`count` bounds, NULL PIT/devinfo pointers) and
  extra OTP KEY2 program/read error logging.

## 4. Missing check in EZIF — concrete code-execution primitive

The most important pre-`SKEZL1` gap is in `cd_v3_smp_thread_handler`
`0xf48cc908` (file `0xcc908`) of S921B `UHEZIF` and every other pre-Dec build:

- The worker keeps an accumulated output total in `x23`. A job with
  `job+0x30` (`last` flag) == 0 copies its output and **keeps** the total; a
  job with `last` != 0 copies its output, calls `0xf486e12c`, toggles the
  destination selector (`w24 ^= 1`: `0xc8000000` <-> `0x89e010000`), and
  resets the total to zero. Accumulation therefore uses repeated `last=0`
  jobs, not `last=1`.
- At `0xccca4..0xcccc8` it copies the decoded job output to
  `dest + old_total` with `memcpy` **without any check** that
  `old_total + job_output_len` fits in the destination buffer.
- The `SKEZL1` fix adds exactly that check (`totallen + writelen <= max`,
  max `0x9800000` for `0xc8000000` and `0x7e00000` for `0x89e010000`) plus a
  per-job `<= 0x2000000` check. Pre-`SKEZL1` builds have neither.
- Per-job output is bounded by `job+0x3c` (arg1 size) `< 0x1e00001` (~30 MiB)
  and block headers `<= 0x100000`; a job can produce up to ~30 MiB of output
  from a small compressed payload. Repeating `last=0` jobs grows the total
  without bound, producing a contiguous linear write from `0xc8000000`
  upward. The destination selector only flips after a `last=1` finalizing job,
  which resets the total, so alternating destinations cannot be used to skip
  over LK text.
- SKEZL1's `verify_v3_sp` hash check is not present in EZIF, and the config
  block at `0xf4f318b8` contains the callback pointer `0xf4f318f8` (loaded at
  `0xccd4c`, called with `blr x9` at `0xccd5c`). However reaching that slot
  from `0xc8000000` crosses mutable LK BSS (`0xf4c73000..0xf50b83e0`).
- A device-oriented target that avoids BSS is the LK text function
  `0xf486e12c` (far before BSS), which is called by the worker only after the
  final copy; overwriting it with staged code restores all preceding immutable
  LK image bytes and executes a sentinel.

### Offline verification (corrected Unicorn harness)

The earlier summary here was wrong (`last=1` does not accumulate, and the
"alternating destination gap" does not exist). The corrected harness now
drives the real `process_dn_rx` op102 sub 5 -> sub 6 -> bulk receive -> sub 7
-> persistent worker chain. A 70/70 self-test covers accumulation, toggle, and
the alternate `0x89e010000` window. End-to-end takeover proofs are in
`docs/phase2-takeover-emulation.md`:

1. `--mode text`: 24 jobs, `0x2c86e14c` bytes written, immutable LK text
   preserved and `0xf486e12c` replaced with a 32-byte sentinel; the worker
   jumps to it, writes `0xdeadbeef`, and returns cleanly to `0xcc9a8`.
2. `--mode callback`: 25 jobs reach `0xf4f318f8`; the callback slot is changed
   to staged shellcode and `blr x9` at `0xccd5c` executes it, but the final
   job has to write back a live BSS snapshot, so this is a primitive proof,
   not a device-viable chain.

No device interaction was performed; all of this is static diff + Unicorn.

## 5. Next steps

1. Resolve I-cache coherence for the text-overwrite target (or find a
   data-pointer/cache-maintenance route) and audit the real TTBR/page tables
   plus low-RAM contiguity for the 747 MiB linear write.
2. Build a compact LZ4-block payload (the emulation currently uses raw blocks)
   and validate the full worker decompression path over the multi-job chain.
3. Keep the RP17 constraint in mind: `SKEZL1` is only for patch-diff reference;
   the target remains `S921BXXUHEZIF`.
