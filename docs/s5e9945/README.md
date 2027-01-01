# s5e9945 (SM-S921B / Galaxy S24) port — findings index

Target: `S921BXXUHEZIF` (One UI 9 / Android 17 / RP17), Exynos 2400.

## Current hardware status

- Stage 1a code execution: **passed** (`STAGE1A OK` via `--lk-chain-mmu-off`).
- Stage 1b bundle/PIT validation: **passed** (`ALL HASH MATCH` / `PROBE OK`).
- Stage 2 KEY2 OTP probe: **passed** (`OTP KEY BLANK`, `OTP USE 0`,
  `OTP PROBE OK`; KEY2 selectors `0x114`/`0x115`).
- Mode-1 partition verify on stock: `ALL HASH MATCH` / `VERIFY FAIL` is
  expected because live partitions are stock-signed while the bundle contains
  re-signed images.
- Stage 3 (KEY2 fuse + re-signed BL/PIT flash): **not run**; irreversible.
  Read `stage3-risk-assessment.md` before considering it.

## Documents

- `idea.md` — consolidated technical findings, tooling, hardware log and next steps.
- `device-test-plan.md` — staged test plan and approval gates.
- `hardware-stage1a-diagnostics.md` — reset diagnosis and DMA/PTE/WXN findings.
- `phase0-architecture.md`, `phase1-findings.md`, `phase2-state-machine.md`,
  `phase2-takeover-emulation.md`, `phase2-loader-validation.md`,
  `phase2-cross-build-diff.md`, `phase2-up_param-decoder.md` — phase reports.
- `jax-research-briefing-2026-12-30.md` — RO-PTE/read-probe/LK-chain history
  (superseded by the page-table read-only finding and `--lk-chain-mmu-off`).
- `stage3-risk-assessment.md` — Stage 3 failure modes, irreversibility and
  research notes.
- `recovery-VERIFY.md` — offline verification of the re-signed recovery set.

## Key working chain

`--lk-chain-mmu-off` (16-job stream, no PTE write): context restore `0xf49488e0`
-> `ic iallu` `0xf48283f8` -> bridge `0xf4830330` -> `mmu_disable` `0xf48289e4`
-> bridge -> staged loader `0x880010100`. Superseded variants
`--stage-readonly` / `--lk-chain` fail because `0xf4a44000` is mapped EL1
read-only by LK.
