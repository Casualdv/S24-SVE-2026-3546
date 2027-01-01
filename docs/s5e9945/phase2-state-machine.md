# Phase 2 — s5e9945 LOKE cmd-102 / v3_smp state machine (offline)

Target: `sboot.bin` → `bootload.bin` (4 MiB LK slice) from `S921BXXUHEZIF`,
runtime base `0xf4800000`. All findings are static or Unicorn-emulated; no USB,
no device. Labels: `[static]`, `[emulated]`.

## 1. Packet entry and opcode map

`cmd_dispatch` at **0xf48ca0b0** (file `0xca0b0`) copies a 0x400-byte packet to
the stack, reads the opcode from `packet[0]`, accepts 100..106, and jumps via the
halfword table at `0xf49aa7d0` (file `0x1aa7d0`).

| op | handler (runtime) | file offset | notes |
|---|---|---|---|
| 100 | `0xf48cad84` | `0xcad84` | handshake/setup; case 5 writes chunk global `0xf4a1c378` |
| 101 | `0xf48cbb30` | `0xcbb30` | PIT transfer/apply path |
| 102 | `0xf48cb358` | `0xcb358` | download/transfer state machine (below) |
| 103 | `0xf48ca150` | `0xca150` | protocol switch / reset |
| 104 | `0xf48ca888` | `0xca888` | error path |
| 105 | `0xf48ca1cc` | `0xca1cc` | |
| 106 | `0xf48ca2e8` | `0xca2e8` | |

## 2. Op 102 handler (`0xf48cb358`)

Packet layout (little-endian `u32` words):

```
+0x00 op = 102
+0x04 subcommand
+0x08 arg0, arg1, arg2, arg3, arg4, arg5  (the six words used by put/put_comp)
```

Subcommand dispatch is a `1 << sub` bitmask test:

| sub | branch | behaviour `[static]` | `[emulated]` |
|---|---|---|---|
| 0, 1, 5 | `0xcb4dc` | writes the subcommand value into `ctx+4` (mode byte), replies `{102, 0}` via `0xc9bb8` | 31/31 harness checks confirm mode 0/5 and reply |
| 2, 6 | `0xcb554` | declares/arms a transfer: `arg0` = size; requires current mode (`ctx+4`) in `{0,5}`; requires size `< 0x9800001`; writes `0xf4f316d0 = (mode == 5)`, `0xf4f316cc = size`; selects destination; stores it at `ctx+0x48`; arms session via `0xc9d70(dest + cursor, size)` | confirms declared size/flag, small vs static destination, session fields |
| 3, 7 | `0xcb3dc` | commit path: requires mode in `{0,5}`; `arg0` selects variant (`0` → `0xc9dd0`, `1` → `0xc9e8c`, anything else error) | `arg0=0` reaches partition lookup and the flash boundary with the expected arguments |
| 4 | — | rejected | returns `0xffffffff`, reply `{0xffffffff, 0}` |

### Destination selection by declared size (sub 2/6)

- size `< 0x2000001` (32 MiB): destination comes from `0xf486e4a8()` (preallocated
  buffer path; the exact ring/queue is still to map).
- size `>= 0x2000001`: destination is the static address **`0x880010000`**
  (loaded as the literal `0x8_80010000` at `0xcb798`), written to `ctx+0x48`.
- the armed destination is `selected_dest + *(u32 *)0xf4f316dc` (the cursor word),
  then passed to `0xc9d70`.

This matches the public A55 observation (issue #14 comment #6) that the host
chooses the staging window with the declared size rather than supplying a raw
pointer.

### Commit path (sub 3/7, `arg0 = 0`) — `0xc9dd0`

Input struct pointer is `packet+0xc`:

```
+0x00 arg1  size
+0x04 arg2  must be 0 (otherwise returns 0 without work)
+0x08 arg3  device_type (from PIT entry)
+0x0c arg4  partition identifier (looked up)
+0x10 arg5  last flag
```

`0xc9dd0(dest, struct)`:

1. Rejects `arg2 != 0`.
2. Looks up the partition by `arg4` through `0xf488f1d8` (table count at
   `0xf4cd8650`, entries at `0xf4cd8668`, stride `0x84`, matching the PIT layout).
3. Copies the partition name and checks the flag at `0xf4f3148e`.
4. Reads mode flag `0xf4f316d0` and declared size `0xf4f316cc`.
5. Calls `0xf486e4d8(partition_name, dest, arg1_size, last, mode_flag, declared_size)`.

In the harness `0xf486e4d8` is stubbed as the flash boundary; it records the
call and returns success. With the real `E1S_EUR_OPENX.pit` loaded into the
emulated partition table, the emulated sub 3 and sub 7 calls produce:

```
flash(name="UL_KEYS", buf=small_buf, size=declared_size, mode=1, declared=...)
```

The `arg0 = 1` variant (`0xc9e8c`) is a second commit path; it reads a partition
id at `packet+0x20` and calls `0xf486e4d8` with different argument wiring. It is
not exercised by `flash_and_fuse.py` and is left as an audit item.

## 3. State addresses

| address | type | role |
|---|---|---|
| `0xf4f31486` | ctx | `+4` mode byte; `+8` flag; `+0x40` 48-bit reply/buffer pointer; `+0x48` chosen staging pointer |
| `0xf4f314c6` | 6-byte ptr | reply buffer pointer assembled by `0xc9bb8`/`0xc9d70` |
| `0xf4f314ce` | 6-byte ptr | second (0x400) buffer pointer used when `w0 == -1` |
| `0xf4f316cc` | u32 | declared size from sub 2/6 |
| `0xf4f316d0` | u32 | compressed-mode flag (`ctx.mode == 5`) |
| `0xf4f316d4` | u32 | shared state word read by v3_smp (`x28` base) |
| `0xf4f316dc` | u32 | cursor added to the destination when arming |
| `0xf4f316f0` | u32 | v3_smp thread handshake flag |
| `0xf4f318f8` | u64 | v3_smp indirect callback slot (`blr x9` at `0xccd5c`) |
| `0xf4f31910` | u64 | v3_smp descriptor pointer |
| `0xf4f31800` | struct | work/queue object used by `0xf4948158`/`0xf4948204` |
| `0xf4f3189c` | u32 | v3_smp busy flag |
| `0xf4f31920` | u64 | saved pointer/value at worker start |
| `0xf4a1c378` | u64 | chunk granularity, default **0x20000** (initialised in file); op 100 case 5 overwrites it (`str x8,[x11,#0x378]` at `0xcb2b8`) |
| `0xf4cd49f8` | session | `+0x00` total; `+0x08` cursor (zeroed); `+0x10` round-up(total, chunk); `+0x18` armed=1; `+0x28` arg0; `+0x30` dest; `+0x48` dest copy; `+0x50` chunk=min(chunk,total) |
| `0xf4cd8650` | u32 | partition table count |
| `0xf4cd8668` | array | partition entries (0x84 bytes each) |

### Helper summary

- `0xc9ba4` → returns fixed ctx pointer `0xf4f31486`.
- `0xc9bb8(w0, w1)` → writes `{w0, w1}` to the pointer at `ctx+0x40` and calls
  trampoline `0xf4817450` (initialised by `0x17478` to `0x174a4`); when
  `w0 == -1` also forwards a 0x400-byte buffer through `0xf4817464` (`0x174c4`).
  This is the reply path used by op 102; it is a direct call, not a callback.
- `0xc9d70(dest, size)` → loads the pointer at `ctx+0x40` and tail-calls the
  session setter `0xf486d8e8(reply_ptr, dest, size)`.
- Session setter `0xf486d8e8`: stores total, cursor=0, rounded total,
  armed=1, `[0xf4cd4a20]=arg0`, `[0xf4cd4a28]=arg1`, `[0xf4cd4a40]=arg1`,
  `[0xf4cd4a48]=min(chunk,arg2)`. No indirect branch exists in this setter.

## 4. v3_smp worker (`0xf48cc908`, file `0xcc908`)

`[static]` The worker is a thread-style loop around the descriptor at
`*(u64 *)0xf4f31910`:

- Sets `0xf4f316f0 = 1` and spin-waits on it; calls `0xf48cd89c(0x2710)`.
- Reads descriptor pointer `x26 = *(u64 *)0xf4f31910`; uses queue helpers
  `0xf4948158`/`0xf4948204` on `0xf4f31800`.
- Descriptor fields observed: `+0x20` source/input pointer, `+0x38` flag,
  `+0x3c` size/selector, `+0x30` mode flag. The worker compares `+0x20` with
  `0x880010000` and alternates `send_packet_with_usbbuf` /
  `send_packet_with_normalbuf` (strings at `0xf498c274` / `0xf4981690`).
- Block processing from **`0x898010000`** to **`0x89a010000`**:
  - read `u32 header` at `src + offset`;
  - `size = header & 0x7fffffff`;
  - **bounds check: `size <= 0x100000`** (1 MiB) at `0xccaa4`; larger values
    log `decompress_packet` and abort the path;
  - header bit 31 set → `memcpy(output + cursor, src + 4, size)` at `0xcca48`;
  - otherwise → call `0xf49470f8(...)` (decompressor) at `0xccb10`; return value
    is compared with the original header word.
- Other buffers referenced: static `0xc8000000` and `0x880010000`.
- One indirect call exists: `blr x9` at **`0xccd5c`**, where
  `x9 = *(u64 *)0xf4f318f8` and `x0 = *(u64 *)0xf4f31910`. The audit below
  shows this is a fixed getter, not a host-writable dispatch pointer.
- String anchors: `decompress_packet` (`0xf4987d3d`),
  `decomp_data_from_v3_smp_layer` (`0xf496a554`),
  `cd_release_buffer_in_v3_smp` (`0xf4983612`).

## 4a. Writer/provenance audit of `0xf4f318f8` and `0xf4f31910`

Full-image cross-reference scan (ADRP tracking + `ldr/str/ldp/stp/stur`
decoding) gives exactly six references to these two slots:

| target | access | site | what it does |
|---|---|---|---|
| `0xf4f31910` | READ | `0xcc9bc` | worker loads descriptor pointer into `x22` for queue wait |
| `0xf4f31910` | READ | `0xcc9d8` | worker reloads descriptor pointer into `x26` |
| `0xf4f31910` | READ | `0xccd48` | worker reloads descriptor pointer for the `blr` call |
| `0xf4f318f8` | READ | `0xccd4c` | worker loads callback pointer and `blr x9` at `0xccd5c` |
| `0xf4f318f8` | WRITE | `0xccf00` (`stp x11,x12,[x8,#0x40]`, `x8=0xf4f318b8`) | `v3_smp_post_init` writes `0xf4f318f8` and `0xf4f31900` |
| `0xf4f31910` | WRITE | `0xccf08` (`str x0,[x8,#0x910]`) | `v3_smp_post_init` stores `malloc(0x40)` result |

No protocol path writes either slot.

### `0xf4f318f8` provenance

- Only writer: **`v3_smp_post_init` at `0xcce9c`**, which copies an initializer
  struct passed in `x0` into the global block at `0xf4f318b8`:
  - `x0+0x30/+0x38` → `0xf4f318e8/f0` (`0xf486e2cc`, `0xf486e36c`)
  - `x0+0x40/+0x48` → `0xf4f318f8/900` (`0xf486e238`, `0xf486e0ec`)
  - `x0+0x00/+0x08` → `0xf4f318b8/c0` (`0x890010000`, `0x8000000`)
  - `x0+0x10/+0x18` → `0xf4f318c8/d0` (`0x40`, `8`)
  - `x0+0x20/+0x28` → `0xf4f318d8/e0` (`0x2000000`, `0xf4947fb4`)
- Only caller of `v3_smp_post_init`: **`compressed_download_init` at `0x6e600`**,
  which builds that stack initializer with static constants:
  `x0+0x40 = 0xf486e238`, `x0+0x48 = 0xf486e0ec` (`0x6e664`/`0x6e668`).
- The function at `0xf486e238` is a two-instruction getter:
  `if (x0) return *(u64 *)(x0 + 0x20); return 0;`
  (the companion `0xf486e0ec` returns `*(u32 *)(x0 + 0x28)`).
- Therefore the `blr x9` at `0xccd5c` is `get_desc_field_0x20(desc)` — it reads
  the descriptor's source/buffer pointer, not a host-controlled callback.

### `0xf4f31910` provenance and descriptor contents

- `v3_smp_post_init` allocates `0x40` bytes (`malloc(0x40)`) and stores the
  pointer at `0xf4f31910` (`0xccf08`). It also allocates `8` bytes and stores
  it at `0xf4f31920` (response buffer), and builds the ring of 4 slots at
  `0xf4f31890` with backing arrays (`0xf4f318a0/a8/b0`).
- Request and response queues are created by `0xf49480f0`:
  - request queue `0xf4f31800`: capacity 4, item size **0x40**, buffer
    `0xf4f318a0`
  - response queue `0xf4f31848`: capacity 4, item size **8**, buffer
    `0xf4f318a8`
- Worker fills `0xf4f31910`'s contents with `0xf4948204(0xf4f31800, desc)` at
  `0xcc9c4`–`0xcc9cc`: a queue pop of one 0x40-byte job.
- Job producer: `0xf48cc7f0` enqueues (`0xf4948170(0xf4f31800, job)`) and then
  pops the matching response from `0xf4f31848`. It is called from
  **`0xf486e4d8`**, the commit handler invoked by op 102 sub 3/7 (`0xc9dd0`),
  which builds the 0x40-byte job from:

| job offset | source |
|---|---|
| `+0x00` | 32-byte partition name (resolved from PIT identifier) |
| `+0x20` | staging/destination buffer (`x1` from `c9dd0`) |
| `+0x28` | declared size (compressed mode) or transfer size |
| `+0x30` | `last` flag (`arg5`) |
| `+0x38` | compressed-mode flag (`0xf4f316d0`) |
| `+0x3c` | transfer size (`arg1`) |

So the descriptor fields are host-influenced through the normal op 102 commit
arguments, but the pointer at `0xf4f31910` and the code pointer at
`0xf4f318f8` are both fixed/init-only. This closes the "callback slot" question:
there is no host-writable function pointer there.

No host-controlled pointer write was observed in op 102: the protocol writes
`ctx+4`, `ctx+0x48`, the globals above, and through the fixed send/reply
buffers. The By-size selection (`0x880010000`) is the only static staging
address reached by op 102.

## 5. Harness

`SVE-2026-3546/emu/cmd102_harness.py` loads the 4 MiB slice at `0xf4800000`, maps BSS/stack/
packet/scratch, patches `pacibsp`/`autibsp` to NOPs, and invokes the op 102
handler directly.

```sh
~/s24-sve/venv/bin/python ~/s24-sve/SVE-2026-3546/emu/cmd102_harness.py \
  --pit ~/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
  --selftest ~/s24-sve/work/bl_split/sboot/bootload.bin
```

`[emulated]` 67/67 checks pass. The original 31 op-102 checks still cover:

- sub 0/5 sets mode byte and emits `{102, 0}` reply;
- sub 2(0x1000): declared size `0x1000`, mode flag `1`, small buffer selected,
  session total `0x1000`, rounded `0x20000`, armed `1`, chunk `0x1000`;
- sub 3/7: reaches the flash boundary with partition `UL_KEYS` and expected
  sizes/mode/declared values;
- sub 2(0x2000001): selects static destination `0x880010000`;
- sub 6(0x200)/sub 7(8): compressed-mode path with declared `0x200`;
- sub 4: rejected with `0xffffffff`.

Added `[emulated]` checks for `process_dn_rx` (`0x6d950`) and the v3_smp worker:

**`process_dn_rx` data path** (`process_dn_rx()` in the harness):

- With `0xf4cd4a3c=1`, `0xf4cd4a10=0`, a complete 0x400-byte op-102 packet is
  dispatched through `0xf48ca0a0`; op/sub are recorded at `0xf4cd4a34/a38`.
- When the handler arms a session, `0x6dd08` calls `0xf4816998(dest, chunk)`;
  the harness stubs this as `usb_xfer`. For sub 2 size `0x30000` with chunk
  `0x20000`, it records `usb_xfer(small_buf, 0x20000)`.
- On bulk chunks, `0xf4cd4a00` cursor advances by `len`; chunk 1 sets
  `dest2 = dest + 0x20000` and arms `usb_xfer(dest+0x20000, 0x20000)`; when the
  cursor crosses a chunk multiple it sends an 8-byte progress reply through
  `0xf4816914`.
- Once cursor reaches the rounded total (`0x40000`), `0x6dc84` sends the final
  8-byte reply via `0xf4816914` and clears the session (`memset 0xf4cd49f8,
  0, 0x38`).
- In the armed path this routine does **not** copy the incoming bytes; it only
  tracks the cursor and arms the next USB transfer with the destination pointer.
  Data placement is owned by the `0xf4816998` transfer path (stubbed here).

**v3_smp worker** (`run_v3_worker()` in the harness):

- Queue/thread stubs model the request/response queues in Python:
  pop 0x40-byte request job into `*(0xf4f31910)`, push 8-byte response to
  `0xf4f31848`, release, delay, send-packet.
- The worker's start handshake (`0xf4f316f0` spin) is cleared by a hook at
  `0xcc950`; the loop is stopped after the configured number of jobs at
  `0xcc9a8` (loop hit 2 = one job processed).
- Feed a compressed-path job with source `0x880010000` containing one raw block
  (`header=0x80000004`, `data=44 33 22 11`), source length 8, last=1, flag=1,
  size=8:
  - worker dequeues the 0x40-byte job into `0xf4f31910`;
  - copies 8 bytes `0x880010000 → 0x898010000`;
  - decodes the bit31-set block into `0x89a010000`;
  - copies 4 bytes to `0xc8000000` and calls
    `0xf486e12c(desc, 0xc8000000, 4, 1)`;
  - increments `0xf4f316d4` and releases the request queue (`0xf4948274`).
- On success the callback/getter at `0xf4f318f8` returns `desc+0x20`
  (`0x880010000`), so the worker takes the `usb`-buffer release branch.

**Real decompressor `0xf49470f8`** (no longer stubbed):

- `0xf49470f8` is a thunk to `0xf4946d9c`, an **LZ4 block-format decoder**:
  `(x0=src, x1=dst, w2=dst_capacity)`. It parses the token/literal/match
  stream (`token >> 4` literal length, 2-byte match offset, match length+4),
  writes until `dst + capacity`, and returns the number of **input bytes
  consumed**.
- The worker calls it with `x2 = 0x100000` for non-last blocks (or the last
  chunk size) and checks the return value equals the block header when bit 31
  is clear. Bit-31-set headers take the raw `memcpy` branch instead.
- Verified two ways: direct call with an `lz4.block.compress(..., store_size=False)`
  block (input 16 bytes, return == compressed length, output matches), and a
  full worker job with a real compressed 1 MiB block (`0x100000` output bytes
  match a 1 MiB repeating pattern; `sendpkt` gets `len=0x100000`).
- The previous synthetic decompressor stub is gone; `0xf48656b0` is now stubbed
  as `memmove` (used by the decoder's trailing literal copy).

**Synchronous `0xf486e4d8` → `0xf48cc7f0` → queue → worker → response**:

- With the flash stub disabled, real `0xf486e4d8` was called with
  `(name="BOOT", buffer, size=8, last=1, mode=0, declared=0)`; it built the
  0x40-byte job and `0xf48cc7f0` enqueued it into request queue `0xf4f31800`.
- The worker consumed that job, used `send_result=1` to take the error path,
  wrote the 8-byte response to `0xf4f31920`, and pushed it into response queue
  `0xf4f31848`.
- A second `0xf48cc7f0` call then popped the queued response into the caller's
  buffer, called `0xf4948274` to release the response queue, and returned 1.
- This exercises both queue directions and verifies the response bytes and the
  `q8274` release event end-to-end.

Standalone single-step form:

```sh
~/s24-sve/venv/bin/python ~/s24-sve/SVE-2026-3546/emu/cmd102_harness.py \
  --pit ~/s24-sve/firmware/stock/pit/E1S_EUR_OPENX.pit \
  --sub 2 --args 0x1000 ~/s24-sve/work/bl_split/sboot/bootload.bin
```

Still not modelled: the partial command-accumulation branch for command packets
arriving in pieces, the real hardware/transfer semantics behind `0xf4816998`,
and the `arg0=1` commit variant (`0xc9e8c`).

## 6. Open research questions for Path 2

Closed by the audit/harness in this revision:

1. ~~Who writes `0xf4f318f8`?~~ Only `v3_smp_post_init` (`0xcce9c`), from the
   static initializer in `compressed_download_init`; value is the fixed getter
   `0xf486e238`. Not reachable from the protocol.
2. ~~Who fills the `0xf4f31910` descriptor?~~ It is a malloc'd 0x40-byte scratch
   buffer filled by a 0x40-byte queue pop (`0xf4948204`) from queue
   `0xf4f31800`; jobs are enqueued by `0xf48cc7f0` from `0xf486e4d8` (op 102
   sub 3/7). Fields are host-influenced only as listed in the table above.
4. ~~What does `process_dn_rx` do with the cursor / bulk buffer?~~ It advances
   `0xf4cd4a00`, arms the next transfer with `0xf4816998(dest+cursor, chunk)`,
   emits chunk progress/completion replies via `0xf4816914`, and clears the
   session on completion. It does not copy data itself.

Still open:

3. Can the 32-bit `size` or block-count arithmetic in the v3_smp loop be made to
   disagree with the `0x100000` check (e.g. offset/cursor wraparound across
   repeated headers)?
5. Audit the unexercised `arg0=1` commit path (`0xc9e8c`).
6. Model the partial command-packet accumulation path in `process_dn_rx` and the
   hardware-level `0xf4816998` transfer semantics.

Closed in the latest harness revision: real `0xf49470f8` LZ4 decompressor path
(direct + 1 MiB worker job) and the full `0xf486e4d8` → `0xf48cc7f0` →
request/response queue → worker round trip. See section 5.

## 7. Addendum (2026-12-28): corrections and takeover emulation

The earlier sections were written before the harness was corrected. Important
updates:

- **`0xf486e4d8` is the v3_smp job producer, not a flash boundary.** It is
  called by `0xc9dd0` (op 102 sub 3/7), builds the 0x40-byte job, and calls
  `0xf48cc7f0`. The harness no longer stubs it.
- **`process_dn_rx` armed mode only accounts for bytes; USB DMA places them in
  the armed buffer** (`0xf4cd4a40`, chunk size `0xf4cd4a48`). The harness now
  simulates that DMA before invoking the real function.
- **Accumulation semantics in `0xcc908`:** `last=0` (job `+0x30`) keeps the
  accumulated total and copies to `dest + total` without toggling destination
  or sending a completion; `last=1` calls `0xf486e12c`, toggles the destination
  selector (`w24 ^= 1`), and resets the total to zero. Thus accumulation uses
  `last=0`, not `last=1`.
- **Takeover proofs:** the unchecked write reaches both `0xf4f318f8`
  (callback slot, 25 jobs, live BSS snapshot required) and `0xf486e12c`
  (pre-BSS text overwrite, 24 jobs, no BSS touched). Both execute a sentinel
  shellcode and return cleanly to the worker loop `0xcc9a8`. See
  `docs/phase2-takeover-emulation.md` for commands, sizes, caveats, and
  remaining hardware risks (I-cache coherence, page-table audit, low-RAM
  contiguity).
- **Superseded for device use (2026-12-28):** the current route uses four
  mode-0 `PARAM` skip jobs to land on `0xf4f318f8` without writing BSS
  elsewhere: `0xc8000000..0xdec00000` LZ4 fill, skips to
  `0xed312000/0xee000000/0xf4800100/0xf4f318f8`, bundle/loader writes, and a
  final 8-byte mode-0 BOOT write to the callback slot. All jobs use `last=0`;
  the loader lives at `0xf4800100` and no LK text is overwritten.
