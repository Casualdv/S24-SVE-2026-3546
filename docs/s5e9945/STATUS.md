# S24 (SM-S921B / s5e9945) SVE-2026-3546 port — status

Last updated: 2026-12-29 (Stage 2 read-only OTP probe + shortened apply flow implemented offline; no device tests)
Working dir: `/home/casual/s24-sve`

## Phase 2 — offline state-machine + decoder analysis (IN PROGRESS)

Offline only; no USB, no device. Branch `s5e9945` in `SVE-2026-3546`
(uncommitted working-tree changes on top of `a3dcf5f`):

- **2026-12-29 — Stage 2 OTP probe + shortened apply flow + expanded Unicorn tests (offline):**
  - `LOADER_MODE=3` is a read-only OTP probe: it validates the bundle/PIT as
    before, then calls only `SMC 0xC2001014` selector `0x100` (KEY2 candidate
    check with the 0xa0-byte struct) and selector `0x101` (USE flag value from
    `x2`). Safe result: `OTP KEY BLANK`, `OTP USE 0`, `OTP PROBE OK`. It fails
    closed with result 6 / `OTP PROBE FAIL` for matching key, different key,
    SMC error, or USE set; no flash I/O and no write-selector calls.
  - `resolve.py` statically verifies the read wrappers/selectors
    `0x100`/`0x101`, status codes `0xd5d30213`/`0xd5d30214`, and emits the new
    offsets/profile macros. `build_loader.sh` accepts mode 3 (no fuse flag);
    `preflight.py` and `transport_v2.py --mode otp` detect and validate it
    (exactly one SMC site, no fuse/flash markers).
  - Mode 2 shortened post-fuse flow: all images are decoded/validated once
    into a packed arena at `DECOMPRESS_ADDRESS` before the fuse (total
    `0x1856d40` fits `0x2000000`); after the fuse only block writes/readback
    hashes run (no LZMA decode). Selector-2 failure now displays `FLASH FAIL`
    and stops before flash I/O. 13 decodes total instead of 26.
  - Expanded Unicorn tests: relocated ELF base + static-stage payload
    execution; static staging offset markers; OTP read success/5 failure
    states + selector `0x100` struct ABI; selector-2 failure; shortened flow
    (single decode per entry, all pre-fuse, arena contents, PIT last).
  - Offline validation: `cmd102_harness --selftest` 70/70;
    `run_loader_tests` 0 failures; `run_skip_tests` 0 failures; preflight
    modes 0/1/2/3 0 failures; transport dry-runs modes
    `probe`/`verify`/`apply`/`otp` pass (36 commands / 273 chunks /
    `0x2220000` each with per-mode manifest); relocated full real-LZMA probe
    `PROBE OK` (114.4 s, result 0, no SMC/IO).
  - Rebuilt loaders: mode0 `0xc45` (3,141 B, sha256
    `0c7ee3d6…44e6`), mode1 `0xd9e` (3,486 B, `8595e776…7ee1`), mode2 `0xf60`
    (3,936 B, `cd226c05…4f96`), mode3 `0xea0` (3,744 B, `a6972bfb…3d4e`).
    Bundle unchanged `1b53ce7f…5b41`. Backup before edits:
    `/home/casual/s24-sve/backups/2026-12-29-pre-otp-probe/`.

- **2026-12-29 — static-NC staged takeover implemented offline (supersedes
  the 0xf4800100 cave / 20-job stream; no device action):**
  - Stage 1 hardware probe failure root cause `[static-verified]`/`[emulated]`:
    `0xf4800100` is in LK EL1 RX **read-only** text; the 1 MiB loader write
    takes a permission fault. Backup before edits:
    `/home/casual/s24-sve/backups/2026-12-29-pre-static-nc/`.
  - New target: LK static staging `0x880010000` (`cmd102:2(>=0x2000001)`), mapped
    Normal Non-cacheable, RW, executable (`0x701` PTE; MAIR byte0 `0x44`).
    Loader linked/staged at `0x880010100` (page offset `0x100`), bundle at
    `0x880020000`; no LK text/page-table write and no cache maintenance needed.
  - `resolve.py` emits static-NC layout (`CODE_MAX=0xf000`); `payload_stream.py`
    emits static staging payload + **16-job** stream: 13 prefill LZ4 jobs,
    2 `PARAM` skips (`0xdec00000->0xed312000`, `0xed312000->0xf4f318f8`),
    1 mode-0 BOOT callback trigger (`0x880010100`), total `0x2cf318f8`,
    all `last=0`; 2 parallel slots only.
  - `transport_v2.py` adds the no-commit static staging pre-phase:
    `cmd102:0`, `cmd102:2(0x2000001)`, `0x2020000` data bytes in 0x20000
    chunks. Dry-run plan: 36 commands / 273 chunks / `0x2220000` wire bytes
    (modes 0/1/2 with per-mode manifests; cross-mode manifest rejected).
  - `preflight.py` now enforces static-NC/relocation-aware layout:
    `CODE_ADDR==0x880010100`, loader fits before bundle, bundle fits the
    `0x2020000` staging transfer, profile/link.ld addresses match, and
    two-skip bounds stay below `0xe0000000` / `0xb00000000`.
  - Rebuilt loaders (still mode-gated): mode0 `0xc01` (3,073 B,
    sha256 `1264242c…6a27d`), mode1 `0xd72` (3,442 B,
    `f09b0fc6…b9314`), mode2 `0xee0` (3,808 B,
    `e0824f36…884f`). Bundle unchanged `1b53ce7f…5b41`.
  - Recovery firmware repaired offline: re-signed `CSC_OXM` now embeds the
    re-signed PIT (`281612e1…`) instead of stock PIT; added re-signed
    `HOME_CSC_OXM` (`b167fe7b…`) for data-preserving recovery; updated
    `work/recovery/VERIFY.md` hashes.
  - Stage 2 research `[static-verified]`: LK OTP wrappers expose read-only
    SMC selectors `0x100` (check ROM_SECURE_BOOT_KEY candidate; return
    `0xd5d30214` = not programmed, `0xd5d30213` = invalid, `0` = valid) and
    `0x101` (read USE_ROM_SEC_BOOT_KEY) via `0xf4824414`/`0xf4824718`; useful
    for a separate read-only pre-Stage-3 probe.
  - Stage 3 reversibility research: KEY2/USE_ROM_SEC_BOOT_KEY OTP fuses are
    irreversible; no stock rollback after fuse. Mitigations: OTP pre-check,
    exact key backup, complete matching recovery set, reduced post-fuse time,
    dedicated sacrificial device. WXN=0 is strongly indicated by Arm reset
    values (`0x30D50838` -> LK `0x30D5183D`) but remains `[unverified-hardware]`.
  - Offline validation of static-NC changes: `cmd102_harness --selftest`
    70/70; `run_loader_tests` 0 failures; `run_skip_tests` 0 failures
    (includes static staging arm/receive/next-arm test); preflight modes
    0/1/2 0 failures; transport dry-runs modes 0/1/2 pass; relocated full
    real-LZMA probe `PROBE OK` (184.7 s, result 0, smc=[], reads/writes 0).

- **2026-12-29 — full Stage 0 offline test run (all green, no device action):**
  - Backup taken first and `SHA256SUMS` verified:
    `/home/casual/s24-sve/backups/2026-12-29-pre-stage0-test/` (repo/docs/work
    snapshots, loader modes 0/1/2, bundle, manifest, patch; 20 GiB recovery
    archives not duplicated).
  - `cmd102_harness.py --selftest`: 70/70; `run_loader_tests.py`: 32/32,
    0 failures; `run_skip_tests.py`: 0 failures; `preflight.py`: 0 failures
    for loader modes 0/1/2; real-LZMA probe: `PROBE OK` (~59.9 s), no SMC,
    `writes=0`.
  - `transport_v2.py` dry-runs pass for modes 0/1/2 using **separate
    per-mode manifests** (20 jobs, 46 commands, 75 chunks, `0x960000` wire
    bytes). A mode-0 manifest is correctly rejected for modes 1/2 because the
    embedded loader bytes/length differ.
  - `HANDOFF.md` and `docs/device-test-plan.md` updated with the results,
    backup location and per-mode manifest requirement.
- **2026-12-28 — data-pointer takeover, compact v2 stream, recovery set (offline):**
  - **High-memory carveouts solved:** four mode-0 `PARAM` jobs advance the
    v3_smp total without main-RAM writes (PARAM's empty PIT filename makes
    `_pit_flash_binary` return `-0x7e` before any block I/O; the skip job
    copies to parallel-ring slots and every slot copy stays below
    `0xe0000000`). New schedule: 13 pre-fill LZ4 jobs
    `0xc8000000..0xdec00000`, then skips to `0xed312000`, `0xee000000`
    (bundle), `0xf4800100` (loader cave), and `0xf4f318f8` (BSS callback).
  - **Low `dadb0000-dfffffff` range audited (2026-12-29):** prefill and skip 0/2
    still write parts of `dadb0000-dfffffff`, but DTS arithmetic shows it is
    the exact sum of four dynamic Linux audio/DP reserved-memory nodes
    (`abox-dbg` 0x2900000 + `abox-slog` 0x2800000 + `abox-rdma-compr` 0x50000
    + `dpado-rmem` 0x100000 = 0x5250000; `0xe0000000 - 0x5250000 = 0xdadb0000`).
    They use `alloc-ranges c0000000..dfffffff`, have no `no-map`, and are not
    LK/TZ reservations (LK has no abox/dp_ado strings or `dadb`/`0x5250000`
    literals). Static LK MMU audit: EL1 init at `0xf482d0a0` sets
    `MAIR_EL1=0xFF44` and maps `0x80000000..0xf47fffff` via table entry 4 at
    `0xf49f6dd0` (file `0x1f6dd0`) with flags `0x20000000000745`; AttrIndx 1
    = normal WB cacheable, AP RW, AF=1, SH inner-shareable (PXN=1 only).
    Conclusion: written through, but Linux-only dynamic audio/DP reservation —
    ordinary RW RAM in Download mode. No schedule change required.
  - **I-cache issue avoided:** no LK text is overwritten. A final mode-0
    `BOOT` job writes 8 bytes (`0xf4800100`) to BSS callback slot
    `0xf4f318f8`; the worker reloads it from BSS and calls the loader.
    Loader lives at `0xf4800100` in zero padding before the exception vector
    page (`CODE_MAX=0xf00`, sizes mode0 3057 / mode1 3422 / mode2 3808 bytes).
    The 1 MiB stock-byte restore write evicts the loader D-cache line; the
    cave I-cache line is cold by construction `[static-verified]`; cold-cache
    behavior on real silicon remains `[unverified-hardware]`.
  - **Skip/transfer caveat `[static-verified]`:** four skip jobs use four
    parallel slots; after the first skip error the CD_SMP thread self-loops
    (`0xcc468`), while the v3_smp worker keeps running. Remaining skip
    requests stay below the 4-entry request queue capacity. If the parallel
    fallback flag is set, errors return synchronously in the worker instead.
  - **Stream/transport:** `emu/payload_stream.py` now emits 20 jobs
    (`13` pre-fill LZ4 + `4` skips + bundle LZ4 + loader LZ4 + trigger),
    total `0x2cf318f8`, no `last=1`; `transport_v2.py` dry-run plan = 46
    commands / 75 chunks / `0x960000` wire bytes (`loader_mode=0/1/2` all
    validated). `emu/run_skip_tests.py` passes; `preflight.py` passes 0
    failures; `emu/run_loader_tests.py` passes 0 failures and full real-LZMA
    probe returns `PROBE OK` in ~60 s; no SMC/block I/O in probe.
  - **Recovery set built and verified offline:** Rust 1.101 installed via
    `mise use -g rust@stable`; `android-resigner` extended with
    `s5e9945` config and split `--cp-output`/`--csc-output` outputs (and
    keystorage duplicate-index fix). Re-signed outputs in
    `/home/casual/s24-sve/work/recovery/`:
    `AP_S921BXXUHEZIF_RESIGNED.tar.md5`,
    `BL_S921BXXUHEZIF_RESIGNED.tar.md5`,
    `CP_S921BXXUHEZIF_RESIGNED.tar.md5`,
    `CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` (full hashes in `VERIFY.md`).
    Odin MD5 trailers, normal ST2/AVB signatures,
    sparse CodeSigner signatures, and vbmeta descriptors verified; see
    `work/recovery/VERIFY.md`. No device writes were performed.

- **Cross-build diff (39 builds: S24/S24 FE/S24+/S25 FE) completed** — see
  `docs/phase2-cross-build-diff.md`. All 39 have leg-1 fail-open; none contain
  the old `send_info`/`comp_output` patterns. Older builds back to UI 8/8.5
  were added and also use the refactored design. All except S921B `SKEZL1`,
  Dec 2026 RP20) share the same Odin/worker code structure; `SKEZL1` adds
  security checks. **Write primitive:** EZIF `cd_v3_smp_thread_handler`
  (`0xcc908`) lacks the accumulated-total bounds check added in `SKEZL1`
  (`Out of bounds write blocked`, max `0x9800000` / `0x7e00000`). `last=0`
  jobs accumulate the output total across jobs and copy to
  `0xc8000000 + total` (or `0x89e010000 + total` after a finalizing job);
  `last=1` sends completion, toggles the destination selector and resets the
  total. EZIF has no `verify_v3_sp` hash.
- **Offline end-to-end takeover emulation completed** — see
  `docs/phase2-takeover-emulation.md`. Real `process_dn_rx -> sub5 -> sub6 -> receive -> sub7 -> persistent worker`
  chain runs in Unicorn. `--mode text` (24 jobs,
  747 MiB linear write) restores immutable LK text and overwrites
  `0xf486e12c` with a sentinel; the worker calls it after the final copy and
  `0xdeadbeef` is set, returning cleanly to the worker loop (`0xcc9a8`).
  `--mode callback` (25 jobs) also overwrites the callback slot `0xf4f318f8`
  and succeeds via `blr x9` at `0xccd5c`, but requires writing a live BSS
  snapshot (not device-viable without BSS preservation). Remaining device
  unknowns: I-cache maintenance for text overwrite, full TTBR/executable audit,
  and whether the 747 MiB low-RAM span is safely contiguous on hardware.

- **Older firmware added:** corpus is now **39 builds** (S24 11, S24 FE 10,
  S24+ 9, S25 FE 9, with S25 FE correctly sliced from `sboot+0x4000`). All 39
  still lack the legacy `send_info`/`comp_output` pattern; the older One UI
  8.5/8 builds do not restore the old callback-walk primitive.
- **s5e9945 OTP KEY2 ABI verified statically:** LK OTP wrappers call
  `SMC 0xC2001014` with selector **1** = program `ROM_SECURE_BOOT_KEY`
  (`x2` -> 0xa0-byte struct: 32-byte key, key_len=0x20 at +0x80, CRC32 at
  +0x84) and selector **2** = program `USE_ROM_SEC_BOOT_KEY` (`x2=x3=0`).
  The old 0x16/0x17 selectors are wrong for s5e9945; the key/CRC layout was
  already right (CRC32 0x8c53bdc3 matches the repo-derived key).
- **Loader/validation (updated 2026-12-28):** `resolve_v2` now emits
  `CODE_ADDR=0xf4800100`, `CODE_MAX=0xf00`, `CALLBACK_SLOT=0xf4f318f8`,
  `BUNDLE_WRITE_LENGTH=0x700000`, `LOADER_WRITE_LENGTH=0x100000`; `takeover_entry`
  remains a diagnostic reference only. Loader modes: 0 probe 3,057 B, 1 verify
  3,422 B, 2 apply 3,808 B (all fit the cave; mode 2 requires
  `I_UNDERSTAND_FUSE=1`). `loader/bundle.py` rejects stock-signed BL/PIT and
  emits firmware/product/keyset/rollback identity macros.
  `emu/run_loader_tests.py` passes 0 failures; full real-LZMA probe returns
  `PROBE OK` (~60 s); `emu/run_skip_tests.py` passes 0 failures; `preflight.py`
  passes 0 failures.
- **Earlier device blockers now solved offline:** the high `e0000000` hole and
  Teegris/secure reservations are skipped by the four mode-0 `PARAM` jobs; the
  low `dadb0000-dfffffff` range is written through but audited as a Linux-only
  dynamic audio/DP reservation (ordinary RAM in Download mode); text overwrite
  is replaced by the BSS callback/data-pointer loader takeover; the compact
  LZ4 stream and `transport_v2.py` transport are built; AP/CP/CSC + BL recovery
  firmware is built and verified in `work/recovery/` (see `VERIFY.md`).
- Unicorn harness: `SVE-2026-3546/emu/cmd102_harness.py`; 70/70 selftest
  checks pass, now including the real `0xf486e4d8` job producer (the old
  "flash boundary" stub was wrong), simulated USB DMA + real `process_dn_rx`
  accounting, persistent worker context across jobs, and integrated
  `sub5 -> sub6 -> receive -> sub7 -> worker` accumulation/finalization.
  `SVE-2026-3546/emu/takeover_chain.py` runs the 24/25-job takeover proofs.
  Docs: `docs/phase2-state-machine.md`, `docs/phase2-takeover-emulation.md`.
- Audit closed: `0xf4f318f8` is written only by `v3_smp_post_init`
  (`0xcce9c`) with fixed getter `0xf486e238` (returns `*(u64*)(desc+0x20)`);
  `0xf4f31910` is a `malloc(0x40)` scratch buffer filled by dequeuing one
  0x40-byte job from queue `0xf4f31800` (`0xf4948204`); jobs come from
  `0xf486e4d8` → `0xf48cc7f0`. No host-controlled callback pointer.
- `process_dn_rx` (`0x6d950`) emulated: command path dispatches via
  `0xf48ca0a0`, records op/sub, arms first receive `0xf4816998(dest,chunk)`;
  armed data path advances cursor `0xf4cd4a00`, rearms destination pointer
  `0xf4cd4a40`, sends progress/completion via `0xf4816914`, clears session at
  rounded total. It does not copy payload bytes itself.
- v3_smp worker (`0xcc908`) emulated for one job: dequeues 0x40-byte job into
  `0xf4f31910`, stages from `0x880010000` → `0x898010000`, decodes raw block
  (`header 0x80000004`) → `0x89a010000`, emits to `0xc8000000`, calls
  `0xf486e12c`, increments `0xf4f316d4`, releases queue. Real LZMA and
  synchronous `0xf48cc7f0` paths are now validated (see the 2026-12-28
  update above).
- UP_PARAM decoder mapped statically: call chain `0xf4856478` -> `__drawimg`
  `0xf485648c` -> `GdDrawImage/GdDecodeImage` `0xf4856878`; output buffer
  `0xfb600000` (pointer at file `0x203cf0`); unbounded row loop at
  `0x56d68..0x56d98`; reservation map from `alloc_fdt` `0xf488acc8` shows
  `sboot,mz` is the highest reservation and no entry describes the ~74 MiB
  above it up to 4 GiB. Docs: `docs/phase2-up_param-decoder.md`.
- Next: no device stage without separate explicit approval. Remaining
  hardware-only unknowns are cold-I-cache/D-cache behavior of the `0xf4800100`
  cave takeover and the four-skip parallel-queue behavior; they are addressed
  by static/emulated checks and should first be exercised by an approved
  Stage 1 fuse-free probe. The stock `SAMFW...zip` remains archived.

## Phase 1 — s5e9945 port (PARTIAL; important blocker found)

Firmware artifacts arrived: `~/s24-sve/firmware/stock/extracted/` has full BL/AP/CP/CSC
for S921BXXUHEZIF; PIT extracted from CSC to `~/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit`.

Completed and committed on branch `s5e9945` in `SVE-2026-3546`:
- `s5e9945.json` profile; stock BL verifies (all 13 images, nested sboot parts).
- nested-part support in `signer/layout.py` + `signer/signer.py`.
- `signer/cs.py` `provision_fw_key` duplicate-AVB-key fix.
- PAC-aware function frames in `patches.py`; D2 patch works (LK+0x6c8c0).
- `sign_bl.py --soc s5e9945` succeeds end-to-end offline on BL tar + PIT.
- Resolver: `image_map`, `control_fns`, fixed `input_map` and `parallel` pass; still
  failing `comp_output`, `send_info`, `sha256_fn`, `screen_fns`, `l2_table`.
- SVE-2026-3546 leg 1 (check_signature allowlist fail-open at 0x989e8 / table 0x1a97c8)
  is **present** in S24 EZIF LK.

Critical blocker: the old Odin callback-overwrite / compressed-cursor code-execution
primitive is not present in the apparent form in S24 One UI 9 LK (session setter at
0x6d8e8 stores reply ptr at 0x4d4a20 and second ptr at 0x4d4a28, but nothing calls
through 0x4d4a28; response sender 0x16914 is called directly; packet copy is bounded
by `packet[8] < 0x3f`). This matches public issue #14 findings for s5e8845/s5e8835.
Porting offsets alone will not produce a working exploit; execution primitive must be
re-derived (or pivot to the UP_PARAM decoder OOB path). Details in
`docs/phase1-findings.md`.

## Previous Phase 0 summary (kept for history)

### Pinned sources
- Gabriel2392/SVE-2026-3546 @ `555de0e8025d8e6fbf940fa949e3446cc11a7e06` (2026-11-14)
  - local: `~/s24-sve/SVE-2026-3546` (full history fetched)
- UnsignedChad/CVE-2026-21155-SVE-2026-3546 @ `f241ed992eb2192b0f861265c8038adfdf99c50b` (2026-11-18)
  - local: `~/s24-sve/CVE-2026-21155-SVE-2026-3546`
- Python venv: `~/s24-sve/venv` (cryptography, lz4, pyusb, capstone, unicorn)
- Tooling present: `python3`, `clang`, `avbtool`. Missing: `aarch64-linux-gnu-*` binutils, `cargo`
  (needed for assembly/linking loader and building android-resigner; not installed yet).

### Target verified from backup getprop (`~/s24-backup/2026-12-15/device-state/getprop.txt`)
- `ro.product.device=e1s`, `ro.product.model=SM-S921B`, `ro.csc.sales_code=EUX`
- `ro.boot.hardware=s5e9945`
- `ro.bootloader=S921BXXUHEZIF`
- `ro.build.display.id=CP2A.260605.016.S921BXXUHEZIF`
- `ro.build.version.security_patch=2026-09-05`, One UI 90000 / Android 17 (SDK 37)
- `ro.boot.flash.locked=1`, `ro.boot.verifiedbootstate=green`, `ro.boot.warranty_bit=0`
- `ro.kernel.version=6.1`

### Local artifacts already useful
- `~/s24-backup/2026-12-15/partitions/` — 30 partition dumps, all SHA256SUMS OK:
  `up_param.img` (valid tar, 27 members incl. `logo.jpg`), `boot.img`, `init_boot.img`,
  `vendor_boot.img`, `recovery.img`, `dtbo.img`, `vbmeta.img`, `vbmeta_system.img`,
  `efs.img`, `sec_efs.img`, `cpefs.img`, `param.img`, `keystorage.img`, `epbl.img`,
  `blcmd.img`, `uh.img`, `uhcfg.img`, `harx.img`, `drm_plugin.img`, `radio.img`, `optics.img`,
  `prism.img`, `omr.img`, `bota.img`, `pvmfw.img`, `reserved.img`, `steady.img`, `persistent.img`,
  `misc.img`, `nad_refer.img`.
  `epbl.img` contains `v2.8(release):FEB1-250630-Android14-6.1-PT105682-s5e9945` strings.
- These are enough for up_param/tar tests, AVB/vbmeta resigner tests, and some EPBL/SMC static analysis.

### BLOCKERS — missing artifacts (cannot start Phase 1 without them)
1. **BL tar for S921BXXUHEZIF** (`BL_S921BXXUHEZIF_*.tar.md5`, EUX) -> contains `sboot.bin`,
   `fld.bin`, `harx.bin`, `keystorage.bin`, `ldfw.img`, `tzsw.img`, `tzar.img`, `uh.bin`,
   `dtp.bin`, `ssp.img`, `svm.bin`, `modem.bin`, `up_param.bin`, `vbmeta.img`, etc.
   Put in `~/s24-sve/firmware/stock/` (do NOT commit; do not redistribute).
2. **PIT for SM-S921B** (`*.pit` / `device.pit`). Needed for `sign_bl.py` identity/keyset checks and
   `bundle.py` partition mapping. Not in the partition dumps. If not obtainable offline, we can
   proceed with static resolver work once BL exists and defer PIT-dependent tests.
3. Optional: **AP / CP / CSC tar for S921BXXUHEZIF** (full firmware) to exercise `android-resigner`
   end-to-end (the existing partition dumps cover boot/dtbo/recovery/vendor_boot/vbmeta but not
   `super`/system). Not needed for Phase 1 static analysis.

No `sboot.bin`, `BL_*.tar*`, or `*.pit` exists anywhere under home, /tmp, /mnt, /run/media.

### Key Phase 0 discovery
`loader/payload.c` hardcodes the 32-byte KEY2 OTP digest and its CRC32. Verified formula
(cross-checked against `henr1kas/Exynos` `get_efuse_data`, sign type 4):

```
digest = HMAC-SHA512(hmac_key, st1_pub_blob[:136])[:32]
efuse  = digest XOR hmac_key
crc32  = zlib.crc32(efuse) & 0xffffffff
```

For repo demo keys this reproduces the hardcoded key and `0x8C53BDC3` exactly. This answers the
core of upstream issue #27. Still [unverified-hardware] whether `SMC_OTP_CONTROL=0xC2001014`,
selectors `0x16/0x17`, and `struct otp_data` layout are identical on s5e9945.

### Upstream/prior-art notes
- Upstream has only `s5e8825.json` (loader code_area `download`) and `s5e9925.json`
  (loader code_area `alias`, alias_base `0xbda000000`). No s5e9945 profile.
- `henr1kas/Exynos` has `scripts/soc/s5e9945.py` with a full s5e9945 BL image split (sboot ->
  `epbl, icm, bl2, pad, dpm, pad2, bootload(part1/spkg1/pad/spkg2/part2), el3_mon, smap_and_tail`;
  fld -> `pspbl1, dbgc, hostbl1, tail`). Issue #1 says it is Aonly and needs changes for S731B's
  `sld.bin`/bl2 layout; S921B layout must be derived from our own `sboot.bin`.
- `MocLG/SVE-2026-3546` has a WIP `s5e9945.json` for S25 FE ("uncompleted"), schema-incompatible
  with upstream `layout.py` (extra `signing_type` field) — reference only, not trustworthy.
- Upstream issues #14/#8 show how other Exynos SoCs hit resolver heuristics (some pass after small
  fixes). Need to run/instrument `resolve.py` against real S921B LK.
- Issue #30 documents missing live preflight/dry-run in `flash_and_fuse.py`; our port should add
  fail-closed gating + dry-run as part of Phase 2/3 safety requirements.

## Next (blocked on BL tar)
- Phase 1: extract/verify `sboot.bin`; derive SM-S921B s5e9945 layout/profile; test resolver
  heuristics on LK; verify SMC OTP selector usage; A/B PIT & vbmeta handling.

## Artifacts/notes
- `docs/phase0-architecture.md` — detailed architecture, tool pipeline, unknowns, plan.
- Upstream repos are unmodified currently; work will go on a branch in `SVE-2026-3546`.
