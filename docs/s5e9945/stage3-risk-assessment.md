# Stage 3 risk assessment — KEY2 fuse + re-signed BL/PIT (2026-12-30)

Status: **offline assessment only; no Stage 3 action taken.**
Device state: KEY2 OTP slot blank (`OTP KEY BLANK`), USE2=0, KEY1 factory
fused (normal). Stage 1a/1b and Stage 2 passed.

## 1. What Stage 3 would actually write

Mode-2 bundle (`loader/bundle.bin`, 6.6 MB packed, ~25.5 MB raw) contains
12 re-signed BL/TEE partitions + PIT, flashed through PIT mappings:

- `fld.bin` (ST1 key image + parts), `harx.bin`, `keystorage.bin` (AVB keys
  replaced), `ldfw.img`, `sboot.bin` (EPBL/BL2/LK/EL3 re-signed), `tzar.img`,
  `tzsw.img`, `dtp.bin`, `svm.bin`, `uh.bin`, `ssp.img`, `vbmeta.img`
- `E1S_EUR_OPENX_RESIGNED.pit` (PIT written last)

It does **not** write AP (`boot/recovery/super/...`), CP/modem,
CSC/userdata, EFS or other partitions. Those require the separate re-signed
recovery set under `work/recovery/` (`AP`, `CP`, `CSC_OXM` wipe or
`HOME_CSC_OXM` data-preserving, BL), verified offline in `VERIFY.md`.

Loader mode-2 order:
1. validate bundle + PIT identity/rollback, predecode all 12 images into a
   packed RAM arena (before any fuse)
2. SMC `0xC2001014` selector `0x16` = program KEY2 (`otp_data` 0xa0 bytes,
   `key_len=32`, CRC `0x8C53BDC3`); show `KEY FUSED`
3. SMC selector `0x17` = set USE2
4. write every predecoded image with `blk_bwrite`, read back each image and
   compare SHA-256; PIT last; show `FLASH DONE`
5. return `0x880010000` (worker clean branch) and stay in Download mode.

## 2. Irreversibility

- KEY2 and USE2 are OTP/eFuse bits: physically one-time programmable.
  There is no software un-fuse; only SoC/mainboard replacement could restore
  the original state.
- Public CVE-2024-56426 documentation (Creeeeger USER_GUIDE.md) states:
  "Fusing cannot be reversed. Flashing stock does not remove the custom trust
  root. A custom-key-fused phone must continue using images compatible with
  the exact fused key bundle."
- After custom KEY2 + USE2, stock Samsung-signed BL/PIT/AP are no longer
  compatible with the boot trust root. Official stock firmware / OTA cannot be
  restored as-is. Recovery is only "stock software re-signed with the exact
  fused key" (the `work/recovery/` set).
- `bitiza/m356b-key2-research` M35 real fuse attempt ended as a **hard brick**
  (no power/USB/Download-mode after power cycle); EUB/ISP also enforces the
  fused key, so no stock-chain restoration.
- No verified EUB/ISP recovery path exists for our s5e9945 unit.

## 3. Things that can go wrong in Stage 3

1. **OTP write/use semantics unverified on this s5e9945 EL3**
   - Read selectors `0x114`/`0x115` work, but selectors `0x16`/`0x17` have
     not been exercised. They could return an error, be blocked, or fail
     after partial programming.
   - `USE2` failure after KEY2 write stops at `FLASH FAIL` before flash; the
     old stock BL would remain while OTP may already trust custom KEY2 →
     next boot can fail.
2. **Power loss/USB failure/watchdog during or after fuse**
   - Fuse without complete matching BL/PIT flash leaves the device unable to
     boot and possibly unable to reach Download mode.
3. **Flash write path not hardware-verified yet**
   - Mode-1 proved `blk_bread`/SHA verify; `blk_bwrite` has only been
     emulated. The first real flash writes happen *after* the irrevocable
     fuse. A wrong ABI/offset/count/length or UFS error could cause partial
     flash/readback failure.
4. **Any flash/readback/PIT error after fuse**
   - Loader stops with `FLASH FAIL`, but KEY2 may already be fused and images
     partially written. PIT written last: failure in BL images/PIT can make
     the partition map or boot chain unbootable.
5. **Wrong key / image / rollback / signing mismatch**
   - KEY2 must exactly match the ST1 HMAC key used for the re-signed BL/AP
     images; if lost or mismatched, no image can be signed/booted in future.
   - Recovery set must remain this exact S921BXXUHEZIF RP17 family; other
     rollback/product/keyset images fail.
6. **Post-Stage-3 AP/system incompatibility**
   - Stage 3 only flashes BL/PIT + custom `vbmeta`. Reboot after fuse without
     flashing the matching re-signed AP/CP/CSC (or HOME_CSC) will fail AVB or
     not boot Android. You need a second Odin flash of the re-signed recovery
     set; interruption/error there also risks an unbootable device.
7. **Userdata/encryption/keystorage uncertainty**
   - Existing `/data` is device-encrypted and KeyMint/keystore/RPMB-backed.
     Replacing keystorage/AVB keys and TEE/BL signatures may invalidate
     existing keys/metadata; `HOME_CSC_OXM` is the data-preserving option but
     is **not hardware-tested**. Public custom-ROM guides require wiping
     `data`, `keystorage`, `keyrefuge`, `metadata` before booting and locking.
   - Samsung services/Knox/attestation/Secure Folder/Pay may degrade or fail
     under a custom trust root.
8. **No backup / no second chance**
   - Once fused, there is no stock rollback. Losing signing keys or recovery
     images makes the device permanently unrecoverable.

## 4. "Copy stock One UI exactly with all data" — feasibility

- The recovery set is a **re-signed copy of the exact stock S921BXXUHEZIF
  firmware**: One UI content is preserved, but CodeSigner ST1/ST2, AVB
  vbmeta/keystorage keys, and boot/TEE images are re-signed with repo keys.
- Keeping `/data` is attempted via `HOME_CSC_OXM` (preserves cache/data
  metadata; no PIT; re-signed prism/optics). It is the least destructive
  option, but success is **not guaranteed** because of TEE/keystorage/AVB and
  verified-boot changes. Assume a data wipe may be required and back up all
  user data first.
- "Keeping Samsung keys": KEY1 (factory Samsung) is already fused and remains
  untouched, but after KEY2/USE2 custom enrollment the phone must boot images
  compatible with the custom key; we do not possess Samsung private keys to
  co-sign. Stock Samsung boot chain cannot be kept as a fallback. You cannot
  have a stock fallback and a custom-signed boot chain simultaneously.

## 5. Preconditions before any Stage 3 approval

- Full userdata backup and confirmation of how much data can be lost.
- Verify all recovery hashes (`work/recovery/VERIFY.md`) and back up signing
  keys in multiple places.
- Charge battery to high level, keep phone cool, stable USB cable/port, avoid
  interruptions; keep host connected through completion.
- Preferably validate `blk_bwrite` + readback on a harmless/restorable target
  first, and verify exact Stage 3 sequence end-to-end offline (/tmp/opencode
  manifests and loader hashes).
- Separate explicit approval for the irreversible one-session fuse + flash.

## 6. Sources consulted

- `work/recovery/VERIFY.md`
- `docs/device-test-plan.md`, `docs/phase2-loader-validation.md`,
  `docs/jax-research-briefing-2026-12-30.md`, `idea.md`
- Public CVE-2024-56426 material:
  - Creeeeger/CVE-2024-56426 `USER_GUIDE.md`: irreversibility, recovery table,
    mandatory wipes, custom trust root warnings
  - bitiza/m356b-key2-research `KEY2_FUSE_ANALYSIS.md`: KEY2 HMAC/ST1 design,
    fuse/flash ordering, MMU-off payload findings
  - bitiza/m356b-key2-research `M35_FUSE_ATTEMPT_1.md`: real fuse attempt
    ended in hard brick, no Download/EUB recovery
