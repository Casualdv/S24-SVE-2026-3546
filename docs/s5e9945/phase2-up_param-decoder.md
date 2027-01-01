# Phase 2 — s5e9945 `UP_PARAM` boot-logo decoder map (offline)

Target: `sboot.bin` → `bootload.bin` (4 MiB LK slice), runtime base
`0xf4800000`, firmware `S921BXXUHEZIF`. Labels: `[static]`, `[emulated]`.
This maps the UnsignedChad "leg 2" path on the S24 build; no hardware was used.

## 1. Call chain

`[static]`

- **Wrapper `0xf4856478` (file `0x56478`)**: normalises `w2` (`-1` → `0`) and
  tail-branches to `__drawimg` at `0xf485648c`.
  18 call sites: `0x28cc0, 0x28fe0, 0x2c238, 0x2c280, 0x2c298, 0x2c2cc,
  0x2db38, 0x2fe08, 0x6c9c8, 0x6ca10, 0x6ca90, 0x6cb68, 0x8c314, 0x8c36c,
  0x974e4, 0xa4d78, 0xa4db8, 0xa4de8` (multiple boot/display paths).
- **`__drawimg` `0xf485648c` (file `0x5648c`)**:
  - `0xf485a31c(0x100000)` — allocates a **1 MiB** file buffer;
  - zeroes it with `0xf486589c`;
  - builds a `SUD_%d.jpg` name (format string at `0xf498464b`) or chooses an
    existing image entry;
  - `0xf4869110(name, buffer, 0x100000)` — reads the JPEG from `UP_PARAM`;
  - calls `0xf4856878` with `(w0..w4 geometry, x5=buffer, w6=read_len,
    x7=callback)`.

## 2. Decoder / draw routine `0xf4856878` (file `0x56878`)

`__func__` strings inside this one function reference both `GdDecodeImage`
(`0xf495cd1d`, used at `0x56ae4` and `0x56dc0`) and `GdDrawImage` (`0xf497041e`,
used at `0x56cac`) — the two paths are inlined together.

`[static]` Key steps:

1. Allocates a **0x38-byte context** via `0xf485a31c(0x38)` (`x21`).
   Initialises `[x21+0x20] = -1`, `[x21+0x28..0x2f] = 0`.
2. Parses JPEG markers from the input buffer (checks `FF D8`, loops markers).
   From the SOF marker it obtains dimensions/components into the context:
   - `+0x00` / `+0x04`: width / height,
   - `+0x10`: stride (computed from component count; matches
     `(width * components + 3) & ~3` for the common 1/3/4-component cases),
   - `+0x18` / `+0x1c`: additional size fields,
   - `+0x30`: **output base pointer**,
   - `+0x28`: zero.
3. **Output base is `0xfb600000`** — loaded from the file-initialised qword at
   file offset **`0x203cf0`** (runtime `0xf4a03cf0`), value
   `00 00 60 fb 00 00 00 00`, stored at `[x21+0x30]` at `0x56d38`.
4. Bounds warning at `0x56ad8` uses the string at `0xf49703f4`
   (`"[WARN] %s: JPEG image is bigger than LCD\n"`, file `0x1703f4`).
   It only recentres the later display blit (`csel w22, wzr, w22, hi` at
   `0x56af0`); it does **not** clamp the decode loop height.
5. **Row loop `0x56d68..0x56d98`**:
   ```asm
   56d68: ldr  w9,  [x21, #0x10]   ; stride
   56d6c: ldr  x10, [x21, #0x30]   ; base = 0xfb600000
   56d78: mul  w8,  w9, w8         ; 32-bit stride * row
   56d7c: add  x8,  x10, x8        ; dest = base + zero-extended w8
   56d80: mov  w2,  #1
   56d84: str  x8,  [sp, #0x50]
   56d88: bl   0xf492c4a4          ; decode one scanline into dest
   56d8c: ldr  w8,  [sp, #0x1a8]   ; current row
   56d90: ldr  w9,  [sp, #0x18c]   ; height from SOF
   56d94: cmp  w8,  w9
   56d98: b.lo 0x56d68
   ```
   The only loop bound is the attacker-supplied SOF height. No comparison with
   the 4096-byte reservation exists in the loop or before it.

`[static]` The standard 1080×2340 RGB case gives stride 3240 and
`3240 × 2340 = 7,581,600` bytes decoded into a 4,096-byte reservation, i.e.
**7,577,504 bytes past the reservation**.

## 3. Reservation map from `alloc_fdt` `0xf488acc8` (file `0x8acc8`)

The function registers reserved-memory nodes; the `sboot,mz` entry is added at
`0x8ad40..0x8ad60` with name `mz_zeroisation`, compatible `sboot,mz`, base
`-0x4a00000` (`0xfb600000`) and size `0x1000`.

| reservation | base | size | end |
|---|---|---|---|
| `sboot,rmem` (heap) | `0xf4800000` | `0x1800000` | `0xf6000000` |
| `sboot,framebuffer` | `0xfa200000` | `0x9a4000` | `0xfaba4000` |
| **`sboot,mz` (JPEG output)** | **`0xfb600000`** | **`0x1000`** | **`0xfb601000`** |
| `el2,uh` | `0xc1400000` | `0x200000` | `0xc1600000` |
| `el2_earlymem` | from SMC `0x83000004` | dynamic | unresolved statically |
| `kernel-kaslr` | `0x8ffff000` | `0x1000` | `0x90000000` |

Also resolved at runtime: `bootloader_fb`, `video-rmem` (`--` existing nodes).

### What lies above `0xfb601000`

- `sboot,mz` is the **highest explicit reservation** in this table.
- Between `0xfb601000` and the 4 GiB boundary (`0x1_0000_0000`) there is
  **`0x49ff000` bytes (~74 MiB) with no reservation entry**.
- All LK code/data (`0xf4800000..0xf50c0000`), the heap (`0xf4800000..0xf6000000`)
  and the framebuffer (`0xfa200000..0xfaba4000`) sit **below** the decode buffer.
- High DRAM staging windows used by download mode (`0x880010000..`) are far
  outside the forward reach of this write.

### Reachable range of the overflow

The destination is `0xfb600000 + (stride * row)` where `stride` and `row` are
32-bit and `mul w8, w9, w8` truncates to 32 bits, then zero-extends. Therefore:

- writes are **forward only** and never below `0xfb600000`;
- offsets span `0..0xffffffff`, so the maximum destination is `0x1fb5fffff`
  (about 8 GiB) if such RAM is mapped;
- overflow extent beyond 4 GiB is plausible if the device maps RAM there, but
  the region immediately above `0xfb601000` is not described by S-Boot's
  reservation table.

This means the old `bnuuyloader` heap-overflow approach (decode buffer adjacent
to S-Boot allocator metadata on Exynos 5433) does not transfer directly: on S24
the decode buffer is above the heap/BSS/framebuffer, not below it. A useful
target must either exist in the memory above `0xfb600000` or the write must be
redirected.

## 4. Immediate offline follow-ups

1. Determine what is mapped above `0xfb601000` on S24 (from the boot DTB/memory
   node, or by probing reads in emulation); look for any S-Boot/kernel/TZ
   structure or code page in `0xfb601000..0x1fb600000`.
2. Emulate `0x56878`'s decode loop in Unicorn with crafted SOF dimensions and
   track exact write destinations/rows to find a controllable target.
3. Audit `0xf492c4a4` (`read_scanline`) for side effects beyond the row write
   and the marker parser for other length/pointer arithmetic (not just the
   known height loop).
4. Check whether any `UP_PARAM` path besides the logo reaches a different
   decoder output base (e.g. `download.jpg`, `android_logo.jpg`, `setting_logo.jpg`).

## 5. Harness status for this path

Not yet added: the current Unicorn harness (`SVE-2026-3546/emu/cmd102_harness.py`) targets the
cmd-102 state machine. The decoder map above is `[static]`; the next harness
should map the 0x38-byte context, stub `0xf485a31c`/`0xf486589c`/`0xf485a444`,
and call `0xf4856878` directly with a synthetic JPEG buffer to trace the row
writes.
