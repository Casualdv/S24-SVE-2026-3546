# Phase 0 — Architecture note (SVE-2026-3546 / CVE-2026-21155 on S24 s5e9945)

Labels: `[static]` read/derived from source, `[local]` verified against local artifacts,
`[emulated]` run offline, `[unverified-hardware]` not tested on a phone, `[blocked]` waiting on input.

## 1. Vulnerability primitives

### 1.1 Unsigned flash via download-mode signature allowlist fail-open `[static]`
From UnsignedChad's writeup (SM-S731U1, S25 FE, also s5e9945):
- S-Boot's download-mode `check_signature` walks a fixed 28-entry partition-name allowlist
  (`0x1ad068` on S731U1, `FUN_000a0034`) and **returns success (0) for any name not in the list**
  after exhausting the table (`cmp x22,#0xe0; b.ne; mov w20,wzr`).
- `_pit_flash_binary` (`FUN_00096594`) only blocks the exact name `PARAM`, not `UP_PARAM`.
- `UP_PARAM` / `UP_PARAM_A` is therefore writable unsigned over USB in Odin/LOKE download mode on
  a locked retail device. `UP_PARAM` holds boot-logo JPEGs; `drawimg` (`FUN_0005c11c`) ->
  `GdDecodeImage` (`FUN_0005c51c`) decodes a JPEG with attacker-controlled SOF width/height into a
  4096-byte reservation (`sboot,mz` at `0xfb600000` on S731U1) with no bounds check.
- The same fail-open also exposes other unsigned-writable partitions (`UL_KEYS`, `BOOT`, etc.),
  which is what the SVE-2026-3546 chain stages into.

For SM-S921B we must re-derive these addresses/functions from `sboot.bin` of
`S921BXXUHEZIF`; the S731U1 addresses are only a sibling reference. `[blocked: needs sboot.bin]`

### 1.2 Staged code execution via compressed-download accounting (SVE-2026-3546) `[static]`
Gabriel's chain attacks the Odin compressed download state machine:
- Host handshake: `ODIN` / `LOKE` on USB `04e8:685d`; cmd 100 identity; cmd 101 PIT read; cmd 102
  download ops.
- Scratch partitions: `part(pit, b"UL_KEYS")` and `part(pit, b"BOOT")` (on s5e8825; must map for
  S24 PIT).
- Staging: bundle (LZMA1-packed BL images + signed PIT, header magic `0x42333541` "B3UA") placed
  in one scratch partition behind `RESERVE`; loader code in the other at `CODE_OFF=0x100` in the
  last V3 input slot. For alias profiles (s5e9925) an L2 PTE maps the code slot at `alias_base`
  (e.g. `0xbda000000`) as executable/priv-RO and a trampoline restores context/MMU on entry.
- `put_comp` (Odin cmd 102:6/7) sends block header `size | 0x80000000` with a 4-byte dummy body.
  Each submission advances the decompression output cursor without real output, walking it across
  LK memory. A final `put_comp` carries a control struct: `REPLY_ADDR` at offset 0, staged code
  address at `CB_OFF` (callback pointer inside the Odin reply object) -> next dispatch calls it.
- Loader returns sentinel `0x8825EACE` (`RESULT_OK`) via the send callback to prove execution.

## 2. Tooling pipeline (upstream `SVE-2026-3546`)

### 2.1 `sign_bl.py` + `signer/` `[static]`
- Inputs: stock BL tar.md5 (LZ4-compressed `.lz4` members) + PIT; `--soc` selects `s5eXXXX.json`.
- Profile schema (`signer/layout.py`): exact top-level keys `soc, signing, key_image, vbmeta_image,
  lk, loader, images`; signing keys `codesigner_type, st2_tee_key, st2_ree_key, avb_private_key,
  avb_public_key`. Extra keys (e.g. `signing_type`) are rejected.
- Each image has optional `avb` label, `bundle`, `version`, `preserve`, and parts with
  `start/end/stage/key/header/avb_keys`.
- `load_stock` verifies image coverage, firmware version strings, and CodeSigner signatures:
  `fld.bin` ST1 gives stock TEE/REE keys (`cs.stock_keys`); verify ST2 on parts/images.
- Signing: ST1 re-sign (`fld` first part), ST2 re-sign per part with repo P-384 keys
  (`signer/keys/4/st1.pem`, `st2t.pem`, `st2r.pem`; `hmac.bin`), keystorage AVB key replacement
  and `fw_key` provisioning, AVB hash/footer wrap + top `vbmeta.img` update with RSA-4096
  (`signer/keys/avb.pem`), PIT ST2 re-sign with identity (product/keyset) match check.
- `patches.py`: replaces OEM tag string and patches the LK D2 download-mode flow
  (`check_otp_input` / `display_dmc_screen`) to a consistent state; verified with `check_lk`.

### 2.2 `resolve.py` `[static]`
Loads LK slice (`lk.bin`) from re-signed sboot (or `--raw-lk`) and resolves by instruction patterns:
- `image_map`: find LK map/BSS -> sets `LK_BASE`, BSS range.
- `input_map`: `compressed_download_init` layout -> in_base, total, slot size (V3 slots).
- `parallel`: `parallel_download_init` layout -> parallel buffer base/total/slot.
- `comp_output`: compressed output accumulator base + block size.
- `send_info`: Odin setter pair, default send callback, reply address/base, callback address;
  derives `CB_OFF = callback - reply`, `WALK_LEN = write - out_base`, `CTL_LEN`.
- `l2_table`, `control_fns` (restore/MMU disable/enable), `named_fn` (`blk_bread`/`blk_bwrite`),
  `io_shift`, `sha256_fn`, `screen_fns` (cursor/printf/update).
- Generates `offsets.py`, `loader_profile.h`, `link.ld` with all addresses and buffer capacities.
- Requires unique pattern matches; many SoC-specific instruction patterns. Likely needs fixes for
  s5e9945 (cf. issues #14/#8). `[blocked: needs sboot.bin]`

### 2.3 `loader/bundle.py` + `build_loader.sh` `[static]`
- `bundle.py`: reads signed PIT, checks ST2 + BL/PIT product/keyset match, builds LZMA1 bundle of
  all `bundle: true` profile images + PIT; validates each image fits its PIT partition and
  `PACK_MAX`; emits `loader/bundle.bin` and `bundle_expected.h`.
- `build_loader.sh`: runs resolve + bundle, compiles `payload.c`, `lzma_dec.c`, `start.S` at
  `CODE_ADDR` with code cap `0xEE0`, no BSS, aarch64-none-elf, ld script.
- `payload.c`: checks bundle magic/size/count/hash; decompresses all entries and validates hashes +
  PIT partition mapping/sizes; then `fuse_key2()`:
  - SMC `0xC2001014` selector `0x16` with `otp_data { key[128], key_len, checksum, reserved[3] }`
  - selector `0x17` to enable KEY2.
  - Decodes and writes every image via `blk_bwrite` at PIT block_start (LUN aware), reads back
    and SHA-256 verifies, writes PIT last.
- Key2 data: hardcoded 32-byte key + CRC `0x8C53BDC3`. **Verified derivation** `[local]`:
  for CodeSigner type 4:
  `digest = HMAC-SHA512(hmac_key, pub_blob(st1)[:136])[:32]`;
  `efuse = digest XOR hmac_key`; `crc = CRC32(efuse)`.
  Reproduces the repo's hardcoded values exactly using `signer/keys`. So custom keys can be
  auto-derived (answer to issue #27's first question). `[unverified-hardware]` for SMC selector
  and struct layout on s5e9945; we can check SMC dispatch code in EPBL/sboot/Kernel but not prove
  silicon behavior.

### 2.4 `flash_and_fuse.py` `[static — DO NOT RUN HERE]`
- Opens USB `04e8:685d`, handshake, reads PIT, stages bundle/loader in UL_KEYS/BOOT, walks output
  cursor `WALK_LEN`, triggers via control struct, expects `0x8825EACE`.
- At pinned commit there is **no dry-run/preflight** for live PIT/BL identity/build (issue #30).
  Our port will add fail-closed gating and a dry-run/offline mode; never executed in this project
  without an explicit volunteer device and separate phase.

## 3. s5e9945 / SM-S921B-specific gaps and prior art

- `s5e9945` is listed in the repo README as "possible to easily fuse KEY2", but no profile exists.
- `henr1kas/Exynos` has a richer s5e9945 BL split:
  - `fld.bin`: `pspbl1.bin` (st1), `dbgc.bin`, `hostbl1.bin`, `tail.bin`
  - `sboot.bin`: `epbl.bin` (header), `icm.bin` (unsigned), `bl2.bin`, `pad.bin`, `dpm.img`,
    `pad2.bin`, `bootload.bin` = `bootload_part1.bin + spkg1.bin + pad.bin + spkg2.bin +
    bootload_part2.bin`, `el3_mon.bin`, `smap_and_tail.bin`
  - other images: `dtp.bin`, `harx.bin`, `keystorage.bin`, `ldfw.img`, `modem.bin`, `sboot.bin`,
    `ssp.img`, `svm.bin`, `tzar.img`, `tzsw.img`, `uh.bin`, `up_param.bin`
  This is a starting hypothesis only; S921B may differ (S731B note: bl2 inside `sld.bin`). Need
  actual `S921BXXUHEZIF` sboot.bin and fld.bin, and derive exact part boundaries from CodeSigner
  metadata + `smap`/FDT structures, not guesses.
- `MocLG/SVE-2026-3546` WIP `s5e9945.json` (S25 FE) is not upstream-schema-valid and uncompleted;
  treat as a lead only. Their comment on issue #1 says the s5e8825 Odin entry primitive looked
  absent in the S25 FE build they examined — possible blocker to investigate on S24 sboot.
- Resolver heuristic fragility on new SoCs is documented (issue #14 for s5e8845, issue #8 for
  s5e8835). Expect to instrument each stage separately.
- S24 is A/B seamless (`boot_a/_b`, `_a` active in backup likely). Must verify PIT mapping for
  bundle images, slot suffixes in Odin flash, and re-signed AP/vbmeta/AVB handling via
  `android-resigner` (Rust; config includes `android` section for system/vendor/etc.). Existing
  `s5e9925.json` android-resigner config is the closest base (ST2 key type 1, RSA-4096, vbmeta
  list, etc.) but needs validation against S24's `vbmeta*.img` dumps and One UI 9 layout.
- Rooted partition dumps let us test `up_param` tar builder (27 members verified), AVB/vbmeta
  parsing, keystorage parsing, and some EPBL static checks without a phone.

## 4. Safety / scope for this port
- Never access `/dev/bus/usb`, run adb/heimdall/Thor/Odin or phone-facing scripts in this work.
- Default built artifact for any volunteer will be a **fuse-free probe** (no OTP SMC calls, no
  persistent partition writes) that only returns a sentinel; real fuse build behind explicit flag
  + second confirmation. Tests will assert the default cannot fuse.
- All tests offline (static validators, Unicorn emulation, synthetic PIT/images, fuzzers).
- No Samsung firmware in git; stock files under `~/s24-sve/firmware/stock/` (gitignored).

## 5. Concrete Phase 1 plan (after BL tar + PIT arrive)
1. Extract `sboot.bin`, `fld.bin`, others; record sizes/SHA256, CodeSigner info (product, keyset,
   firmware, rollback/type), parse LZ4 tar; compare against S921B partition dumps (`epbl.img`).
2. Derive exact s5e9945 profile from S921B image structures; create schema-valid `s5e9945.json`
   and android-resigner config; pass `signer.check` on stock (round-trip sign/verify offline).
3. Instrument `resolve.py` per heuristic on raw LK slice; fix patterns for s5e9945 and record
   evidence for every offset (compare S731U1 writeup addresses where architecture matches).
4. Check KEY2 OTP: search EPBL/sboot for SMC `0xC2001014` callers/selectors 0x16/0x17; derive
   payload constants from selected keys; test formula & CRC in unit tests.
5. A/B + AVB: test android-resigner on `boot.img`, `vendor_boot.img`, `dtbo.img`, `recovery.img`,
   `vbmeta.img`, `vbmeta_system.img` dumps (synthetic stock tar wrappers) and fix slot/suffix
   handling; verify with avbtool.
6. Build Unicorn emulation harness for payload/bundle/PIT/flash/fuse logic, with SMC stub and
   no-device assertion; fuzz parsers; add safety-gate tests; generate fuse-free probe build.
7. Only then draft volunteer testing docs + upstream PR (pending real hardware).

## 6. Open questions to resolve with artifacts/volunteers
- Exact S921B sboot layout and whether LK is a part of sboot (epbl/bl2/bootload/el3 vs fdt+lk).
- Whether the s5e8825 Odin callback-overwrite primitive is present in S921B S-LK and which
  code_area (`download` vs `alias`) applies.
- PIT A/B mapping, product/keyset strings, scratch partitions (`UL_KEYS`/`BOOT` equivalents).
- SMC OTP selector/layout on s5e9945 (static + eventually volunteer probe).
- A/B AP resigning/VBMETA details for One UI 9 / Android 17.
