# Phase 2 — offline op102 multi-job write + takeover emulation

> **2026-12-29 superseding route:** the device path is now the 16-job
> static-NC staged stream in `emu/payload_stream.py`: `cmd102:2(0x2000001)` +
> `0x2020000` DMA bytes place loader+bundle at `0x880010100`/`0x880020000` in
> the Normal-NC RWX window `0x880010000`; 13 prefill jobs, two `PARAM` skips
> (`0xdec00000->0xed312000->0xf4f318f8`), and one 8-byte BSS callback write
> (`0xf4f318f8 = 0x880010100`) invoke the loader. The old `0xf4800100` cave is
> RX read-only and must not be written. Text-overwrite proofs below remain
> historical `/emulated` worker-primitive proofs only. See `STATUS.md`,
> `HANDOFF.md`, and `docs/device-test-plan.md`.

Target: stock `S921BXXUHEZIF` (RP17) `bootload.bin` at `0xf4800000`.
All work is offline (Unicorn + static analysis); no USB, no flashing, no device
interaction.

## 1. Corrections to the earlier harness model

The previous harness intercepted the wrong function and did not model several
parts of the real path. These are now fixed in `SVE-2026-3546/emu/cmd102_harness.py`:

- **`0xf486e4d8` is not a flash boundary.** It is the v3_smp job producer
  called by `c9dd0` (op102 sub 3/7). It builds the 0x40-byte job and calls
  `0xcc7f0` (enqueue request, non-blocking response pop). The old "flash" stub
  was removed so the real function executes.
- **`process_dn_rx` armed mode does not copy payload bytes itself.** The USB
  endpoint writes into the currently armed buffer (`0xf4cd4a40`, chunk size at
  `0xf4cd4a48`); `process_dn_rx` only accounts for the received length, advances
  the cursor, and arms the next transfer. The harness now emulates that DMA
  before calling the real function (`stage_receive`).
- **`last=0` jobs accumulate; `last=1` jobs finalize.** In
  `cd_v3_smp_thread_handler`:
  - `last=0`: copy output to `dest + total`, keep `total`, do **not** call
    `0xf486e12c`, do **not** toggle destination, do **not** enqueue a response.
  - `last=1`: call `0xf486e12c(job, dest, new_total, 1)`, toggle the destination
    selector (`w24 ^= 1`), reset `total` to zero, then invoke the callback.
- **Ring buffer source.** `get_new_buffer_from_v3smp` (`0xf486e4a8` -> `0xcc728`)
  returns the next ring slot, `0x890010000 + index * 0x2000000` (four 32 MiB
  slots). The worker releases the slot after the callback returns its pointer.
- **Persistent worker state.** The accumulated total (`x23`) and destination
  selector (`w24`) live in worker registers across jobs. Restarting the worker
  per job reset them; the harness now boots the worker once, saves its Unicorn
  context at the top-of-loop (`0xcc9a8`), and restores it around each host
  protocol sequence.
- **Large contiguous mappings.** The harness maps the 0xc8000000..0xf4800000
  window and the V3/ring buffers in large regions up front. Mapping/poking 4 KiB
  pages lazily made Unicorn's region lookup quadratic on 30 MiB writes.

The harness self-test is now **70/70 checks**, including the real
`sub5 -> sub6 -> bulk receive -> sub7 -> worker` path, three accumulating jobs,
a `last=1` final job, destination toggle, and the alternate `0x89e010000`
window.

## 2. Item 1 — real multi-job op102 chain

Command:

```sh
~/s24-sve/venv/bin/python ~/s24-sve/SVE-2026-3546/emu/takeover_chain.py \
  --pit ~/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
  --mode both /tmp/opencode/bootloads_clean/S921BXXUHEZIF.bin
```

For each job the script drives:

1. `odin_command(102, 5)` once (compressed mode).
2. `odin_command(102, 6, (declared,))` with a raw-block stream length padded to
   the 0x20000 USB chunk boundary; the handler selects the ring slot and arms
   `process_dn_rx`.
3. `stage_receive(payload)` in 0x20000 chunks (DMA into the armed buffer plus
   real `process_dn_rx` accounting).
4. `odin_command(102, 7, (0, output_size, 0, BOOT_device_type, BOOT_ident, last))`
   which runs `c9dd0 -> e4d8 -> cc7f0` and enqueues the real job.
5. `step_v3_worker()` to run the persistent worker through that job.

Raw v3_smp block stream: each block is `header(0x80000000 | len) + data`, max
1 MiB per block, so 30 MiB of output is 30 blocks with a 0x1e00078-byte raw
payload (padded to 0x1e20000, still below the 32 MiB ring-slot / 0x2000001
selection boundary). The normal worker path reaches `0xccc5c..0xcccc8` and
copies to `dest + accumulated_total` without a bounds check.

### Measured offline results

- `last=0` jobs write sequentially: offsets 0, 4, 8, 12 at
  `0xc8000000`, preserve the total, and emit no send-completion call.
- A `last=1` job calls `0xf486e12c` with the final range and toggles the
  destination selector; the following job lands at `0x89e010000`.

## 3. Item 2 — takeover proofs

### 3a. Direct LK-text overwrite (`--mode text`) — practical candidate

Target: **`0xf486e12c`** (file offset `0x6e12c`), the function called by the
worker after copying a `last=1` job. It is not called by any earlier job in
this flow, and it is before all mutable BSS.

- Jobs needed: 24 (23 x 30 MiB + remaining 0x166e14c bytes).
- Total written from `0xc8000000`: `0x2c86e14c`.
- Contents written:
  - `0xc8000000..0xf4800000`: filler (zero).
  - `0xf4800000..0xf486e12c`: exact immutable LK image bytes from the target
    build (harness uses its PAC-patched image; hardware would use the raw
    image bytes).
  - at `0xf486e12c`: 32-byte AArch64 sentinel payload (literal pool included).
- No BSS is touched, no executable staging is required, and no pointer needs
  to be guessed from live state.
- Before the final worker step, the `sendpkt` stub at `0xf486e12c` is removed
  so the overwritten text actually executes when the worker calls it.
- Sentinel payload stores `0xdeadbeef` to `0x8e1000000`, returns `w0=0`, and
  returns cleanly. The worker then completes its `last=1` path and returns to
  the top-of-loop.

Result:

```
text takeover: jobs=24 total=0x2c86e14c time=3.71s sentinel=0xdeadbeef pc=0xcc9a8 ok=True
```

### 3b. Callback-slot overwrite (`--mode callback`) — primitive proof

Target: **`0xf4f318f8`**, the v3_smp callback slot loaded at `0xccd4c` and
called with `blr x9` at `0xccd5c`.

- Jobs needed: 25.
  - 23 x 30 MiB jobs + one 26 MiB job reach `0xf4c00000` exactly (end of the
    4 MiB LK image), preserving the LK image bytes on the way.
  - The final job writes `0x331900` bytes over the BSS window
    `0xf4c00000..0xf4f318f8+8`, with the callback slot set to
    `0x880020000` (staged shellcode address).
- Because the linear write crosses mutable BSS, the final job writes back a
  **live snapshot** of that window with only the callback slot changed. The
  snapshot is taken after the final job is enqueued (same declared size), and
  the final raw-block payload is substituted into the staged ring slot before
  the worker dequeues it.
- Sentinel payload at `0x880020000`: stores `0xdeadbeef`, then performs the
  original getter work (`ldr x0, [x0, #0x20]`) so the worker sees its expected
  source pointer, and returns.
- The worker reaches `0xccd5c`, executes `blr x9` into the staged shellcode,
  gets the job's source pointer back, releases the ring buffer, and returns to
  the top-of-loop.

Result:

```
callback takeover: jobs=25 bss_len=0x331900 time=3.83s sentinel=0xdeadbeef cb=0x880020000 pc=0xcc9a8 ok=True
```

**Device caveat:** 3b proves the primitive can reach and control the callback
slot, but it depends on knowing/preserving the live BSS window. On a real
device, blindly rewriting BSS would corrupt queues, heap pointers, and other
runtime state. 3a is the device-oriented path because it never crosses BSS.

## 4. MMU / executable-memory notes (still incomplete)

- `resolve.py --soc s5e9945 --diagnose --raw-lk` reports:
  - `image_map` `(0xf4800000, 0xf6000000)`, BSS `0xf4c73000..0xf50b83e0`
  - `input_map` `(0x890010000, 0x8000000, 0x2000000)` (four 32 MiB slots)
  - `control_fns` `(restore 0xf49488e0, MMU disable 0xf48289e4, MMU enable 0xf482898c)`
  - `l2_table` skipped for the `download` code-area profile.
- LK's static memory map table (12 low/high RAM entries at file `0x1f6d30`,
  plus 3 CPDN entries at file `0x1f6f10`) uses
  `{start,end,phys,flags,name_ptr}` with stride `0x28`. Correct low/high
  entries from the 2026-12-29 audit:
  - `RAM`: `0x80000000..0xf47fffff`, flags `0x20000000000745`
  - `LK`: `0xf4800000..0xf6000000`, flags `0x20000000000745`
  - `RAM`: `0xf6000000..0xfa200000`, flags `0x20000000000745`
  - `FB`: `0xfa200000..0xfb5fffff`, flags `0x701`
  - high RAM: `0x880000000..0xaffffffff`, flags `0x20000000000745`
  - CPDN entries: `0x898010000..0x89a010000` `0x705`,
    `0x880010000..0x898010000` `0x701`, `0x890010000..0x898010000` `0x705`
- The EL1 TTBR walk for low RAM is now traced in
  `docs/phase2-loader-validation.md` §6: `MAIR_EL1=0xFF44`, entry 4 at
  `0xf49f6dd0` maps `0x80000000..0xf47fffff` as normal WB cacheable RW
  (`flags 0x745`, PXN=1). The v2 loader executes from the LK text cave
  (`0xf4800100`), so high-RAM staging executability is not required.
- The text-overwrite proof (3a) is historical and does not need staging to be
  executable.

## 5. Remaining hardware risks / next work

1. **I-cache coherence for 3a.** On hardware, overwriting text with `memcpy`
   requires instruction-cache maintenance. `0xf486e12c` is unused by our
   earlier jobs, so its I-cache line should be cold, but this is not guaranteed.
   Need either a device-viable cache maintenance path (LK has `ic iallu` /
   `ic ivau` helpers around 0x283ec/0x28404 and `dc` helpers around 0x2e08) or
   a takeover target/data-pointer route that avoids self-modifying code.
2. **Contiguous low-RAM write.** The chain writes 747 MiB from `0xc8000000` up
   to LK. The intended CPDN buffer is only 126 MiB (`0x7e00000`) / 152 MiB
   (`0x9800000`); intermediate RAM may contain reserved/secure/DMA regions.
   Need audit LK's page tables and device reserved-memory map for the full
   `0xc8000000..0xf4800000` window.
3. **Compact payload.** The emulation uses raw blocks (747 MiB over USB). Real
   use should use LZ4 blocks (mostly zeros + the 4 MiB LK image), reducing USB
   traffic dramatically; the real LZ4 path is already exercised by the
   harness's decompressor test.
4. **Callback-slot reach without BSS.** If a way to snapshot/restore or avoid
   BSS is found, 3b becomes useful; otherwise 3a (or another pre-BSS target)
   is the practical route.
