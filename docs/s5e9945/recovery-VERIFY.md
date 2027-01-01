# SM-S921B (s5e9945) re-signed recovery firmware — 2026-12-28 (updated 2026-12-29)

Inputs:

- Stock AP/CP/CSC from `firmware/stock/extracted/` (S921BXXUHEZIF, RP17).
- Re-signed BL base: `work/sign_bl/BL_S921BXXUHEZIF_RESIGNED.tar.md5`
- Re-signed PIT: `work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit`
  (SHA-256 `281612e1d35584924b91d74b4526e6ff29ef8125ba091a3d049bc6e99dbbbc11`).

Outputs (generated with local `android-resigner`, `--soc s5e9945`, custom keys):

| File | SHA-256 |
|---|---|
| `AP_S921BXXUHEZIF_RESIGNED.tar.md5` | `91ca209bef57d3df819a56a8b6927b966f37b8462a04ca98130c1b9eff2b0057` |
| `BL_S921BXXUHEZIF_RESIGNED.tar.md5` | `78158cdda474e836f6d56c9672011795dc762f81824be2a9a5b3ffd41e8b59d1` |
| `CP_S921BXXUHEZIF_RESIGNED.tar.md5` | `b807ea2009e968fbedf3185486e95b7a34ba6c272790b34e3183f5da3ed229ad` |
| `CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` | `8cc1b534bd494b6697b86729027a4cfb6f2a9f73b6de8eacde47935624d2ac02` |
| `HOME_CSC_OXM_S921BOXMHEZIF_RESIGNED.tar.md5` | `b167fe7bc499d86292fdd77f5bf3127706c299f58bedb301150e05b27c2d3611` |

Repacked members:

- AP: `boot.img`, `recovery.img`, `init_boot.img`, `vendor_boot.img`,
  `dtbo.img`, `super.img`, `misc.bin`, `vbmeta.img`, `vbmeta_system.img`
  (plus `android-resigner.json`; unmodified `userdata.img.lz4`,
  `meta-data/fota.zip` preserved).
- BL: `vbmeta.img` (was the only member rebuilt by the Android step; original
  BL was already re-signed by `sign_bl.py`).
- CP: `modem.bin` (`modem_debug.bin.lz4` preserved).
- CSC: `omr.img`, `prism.img`, `optics.img`; the `E1S_EUR_OPENX.pit` member
  was replaced with the re-signed PIT (`281612e1...b11`) so CSC cannot restore
  the stock PIT; cache and meta-data/fota.zip preserved unchanged.
- HOME_CSC: built from stock HOME_CSC with only `prism.img.lz4` and
  `optics.img.lz4` replaced by the verified re-signed CSC members; stock
  `cache.img.lz4` and `meta-data/download-list.txt` preserved; no PIT member.
  (Data-preserving recovery option; use instead of non-HOME CSC when keeping
  userdata is desired.)

Offline verification performed:

- Odin TAR MD5 trailers independently recomputed and matched (`md5_ok=True`
  for all five, and trailer filenames match).
- CSC/HOME_CSC rechecked after the 2026-12-29 repair: CSC PIT member SHA-256 is
  the re-signed PIT `281612e1...b11`; HOME_CSC prism/optics member hashes match
  the verified re-signed CSC members (`953ba735...`, `225e3ac4...`).
- Normal CodeSigner ST2 (P-384) signatures verified for every rebuilt
  non-sparse image (boot, init_boot, recovery, vendor_boot, dtbo, misc,
  modem, vbmeta, vbmeta_system) and for the re-signed BL members.
- Sparse CodeSigner signatures verified for `super.img`, `prism.img`,
  `optics.img`, `omr.img` (key type 1/REE, key index `0x3fbd5ba3`, rollback
  17; sparse block-size 4096).
- `vbmeta.img` and `vbmeta_system.img` AVB RSA-4096 signatures verified with
  the repo AVB public key; descriptors cover boot/init_boot/recovery/
  vendor_boot, logical partitions (system, product, system_dlkm, vendor, odm,
  vendor_dlkm), and chain partitions dtbo/prism/optics.
- Sparse images were built with the repo's Samsung `sparse` rule; generic
  `avbtool verify_image` reports the expected stock-style hashtree mismatch
  because the first sparse raw block carries the CodeSigner seed (stock
  images behave the same way).

- The final probe `loader/bundle.bin` (sha256
  `1b53ce7fa9562d2de371c9f874214912e87239533fb5c05db5fc904bed6b5b41`) was
  rebuilt from `BL_S921BXXUHEZIF_RESIGNED.tar.md5` in this directory and
  `E1S_EUR_OPENX_RESIGNED.pit`; current static-NC loader binaries are mode 0
  3,141 B (`0c7ee3d6...`), mode 1 3,486 B (`8595e776...`), mode 2 3,936 B
  (`cd226c05...`), mode 3 read-only OTP probe 3,744 B (`a6972bfb...`).

Not hardware-tested: no file in this directory has been flashed, and no OTP
fuse operation has been performed.
