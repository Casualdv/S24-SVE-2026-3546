# SVE-2026-3546 - Unsigned code loading for S-LK

This PoC uses it to fuse Secure Boot KEY2 and flash re-signed bootloader files on s5e8825 and s5e9925.

## Exynos SoCs where it is possible to easily fuse KEY2 with this SVE:

- s5e8365
- s5e8535
- s5e8825 (Implemented in this repo)
- s5e8835
- s5e8845
- s5e8855
- s5e9830
- s5e9840
- s5e9925 (Implemented in this repo)
- s5e9945
- s5e9955
- Probably more

## Possible but not straight forward:
- s5e8865
- s5e9965

## Demo

![Demo](AUTH-preview.gif)

## Requirements

- Python 3
- `clang`
- `aarch64-linux-gnu` binutils
- libusb access to the phone

Install the Python packages:

```sh
python3 -m pip install -r requirements.txt
```

Build the Android resigner:

```sh
cargo build --release --manifest-path android-resigner/Cargo.toml
```

Android signer commands: [android-resigner/README.md](android-resigner/README.md).

## s5e9945 (Galaxy S24, SM-S921B) port and findings

The complete S24 research, hardware logs, recovery verification and Stage 3
risk assessment are under [docs/s5e9945/](docs/s5e9945/):
- [idea.md](docs/s5e9945/idea.md) — consolidated findings, tests, hardware log
- [device-test-plan.md](docs/s5e9945/device-test-plan.md) — staged test plan/gates
- [hardware-stage1a-diagnostics.md](docs/s5e9945/hardware-stage1a-diagnostics.md)
- [phase2-loader-validation.md](docs/s5e9945/phase2-loader-validation.md)
- [stage3-risk-assessment.md](docs/s5e9945/stage3-risk-assessment.md)
- [recovery-VERIFY.md](docs/s5e9945/recovery-VERIFY.md)

### What is implemented on s5e9945

- Static-NC staging via `cmd102:2(0x2000001)` + `0x2020000` bytes into
  `0x880010000`; loader at `0x880010100`, bundle at `0x880020000`.
- The v3_smp worker's `last=0` accumulator writes the BSS callback slot
  `0xf4f318f8` (and descriptor-pointer slot `0xf4f31910`) through two PARAM
  skip jobs; 16-job stream = 13 linear prefill + 2 skips + 32-byte trigger
  (`0x2220000` wire bytes). Hardware-verified DMA landing/readability with
  `--read-probe` (canary stayed alive, zero canary reset).
- **Working execution chain: `--lk-chain-mmu-off`** (no page-table write).
  The trigger installs the vendor context-restore trampoline `0xf49488e0`
  pointing at contexts in the staged page:
  context 0 `eret`s to `ic iallu` helper `0xf48283f8` -> bridge `0xf4830330`
  (`mov x0, x23; br x9`) -> context 1 `eret`s to `mmu_disable` `0xf48289e4`
  (clears `SCTLR_EL1.M/C`; LK/high RAM are identity-mapped) -> bridge ->
  staged loader `0x880010100` with SP `0xc8800000`.
  This bypasses the read-only LK page-table mapping and needs no PTE write.
- **Retired chain variants:** `--stage-readonly` and `--lk-chain` write the
  staging L2 descriptor at `0xf4a44000`, but LK maps its page-table region
  `0xf4a21000..0xf4a62000` EL1 read-only (`0x200000000007c5`, PXN=1). That
  worker write data-aborts and resets the phone before the trigger; do not use
  those streams on hardware.
- Loaders (`LOADER_MODE`): 0 probe, 1 read-only verify, 2 apply/fuse (requires
  `I_UNDERSTAND_FUSE=1`), 3 read-only KEY2 OTP probe.
- Corrected OTP ABI: KEY1 factory commands are `0x001/0x002/0x100/0x101`;
  custom KEY2 commands are `0x16/0x17/0x114/0x115`. LK wrappers expose KEY1
  only, but `resolve.py` verifies that ABI and emits the KEY2 selectors.
- `preflight.py` (fail-closed offline/live read-only preflight) and
  `transport_v2.py` (dry-run by default; `--execute --i-understand-usb-write`
  required for USB; apply additionally requires `--i-understand-fuse`).
- Offline harnesses/tests under `emu/` (`cmd102_harness.py`,
  `loader_harness.py`, `run_loader_tests.py`, `run_skip_tests.py`,
  `payload_stream.py`).

### Hardware results on SM-S921B `S921BXXUHEZIF` (fuse-free tests)

- Stage 1a: `STAGE1A OK` on screen via `--lk-chain-mmu-off` (code execution
  proven).
- Stage 1b: mode-0 probe displays `ALL HASH MATCH` / `PROBE OK`.
- Stage 2: corrected KEY2 OTP probe displays `OTP KEY BLANK`, `OTP USE 0`,
  `OTP PROBE OK` (KEY2 unfused/USE2=0). KEY1 `DIFF`/`USE SET` is normal
  factory state. Mode-1 verify on an unmodified stock device displays
  `ALL HASH MATCH` / `VERIFY FAIL` — expected because live stock partitions do
  not match the re-signed bundle; it is intended for post-write verification.
- **Stage 3 (irreversible KEY2 fuse + re-signed BL/PIT flash) has NOT been
  run.** Read [stage3-risk-assessment.md](docs/s5e9945/stage3-risk-assessment.md)
  and `docs/s5e9945/device-test-plan.md` first.

Example offline build + dry-run (paths are workspace-local; adjust as needed):

```sh
PY=/home/casual/s24-sve/venv/bin/python
LK=/home/casual/s24-sve/work/bl_split/sboot/bootload.bin
PIT=/home/casual/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit
BL=/home/casual/s24-sve/work/recovery/BL_S921BXXUHEZIF_RESIGNED.tar.md5
RPIT=/home/casual/s24-sve/work/sign_bl/E1S_EUR_OPENX_RESIGNED.pit

PYTHON=$PY LOADER_MODE=0 ./build_loader.sh --soc s5e9945 "$BL" "$RPIT"
cp loader.bin /tmp/opencode/loader_mode0.bin
cp loader/bundle.bin /tmp/opencode/bundle_latest.bin
$PY emu/payload_stream.py --lk "$LK" --loader /tmp/opencode/loader_mode0.bin \
  --bundle /tmp/opencode/bundle_latest.bin --lk-chain-mmu-off \
  --manifest /tmp/opencode/manifest_mode0_mmuoff.json
$PY transport_v2.py --manifest /tmp/opencode/manifest_mode0_mmuoff.json \
  --lk "$LK" --loader /tmp/opencode/loader_mode0.bin \
  --bundle /tmp/opencode/bundle_latest.bin --pit "$PIT" \
  --mode probe --lk-chain-mmu-off
```

Hardware safety: `--mode apply` is irreversible; the loader predecodes
all images before the SMC KEY2 fuse (`0x16`), sets USE2 (`0x17`), writes with
readback SHA-256, and writes PIT last. Fusing without a complete matching BL
flash leaves the device unbootable; no stock rollback exists after KEY2/USE2.

## 1. Sign BL and PIT

```sh
./sign_bl.py --soc s5e9925 BL.tar.md5 device.pit
```

Outputs:

```text
BL_RESIGNED.tar.md5
device_RESIGNED.pit
```

## 2. Find offsets

```sh
./resolve.py --soc s5e9925 BL_RESIGNED.tar.md5
```

## 3. Build the loader

```sh
./build_loader.sh --soc s5e9925 BL_RESIGNED.tar.md5 device_RESIGNED.pit
```

Outputs:

```text
loader.bin
loader.elf
loader/bundle.bin
```

## 4. Run

```sh
./flash_and_fuse.py --soc s5e9925
```

## Disclaimer

This repo is for research purposes. No one else than you is responsible for what you do to your phone, especially if you're modifying it with LLMs.
