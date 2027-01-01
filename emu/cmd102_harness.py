#!/usr/bin/env python3
"""Unicorn harness for the s5e9945 (SM-S921B EZIF) LOKE cmd-102 state machine.

Target: stock LK slice from BL/ sboot.bin -> bootload.bin (4 MiB, linked at
0xf4800000).  Only offline emulation; nothing here touches USB or a device.

The harness loads the slice at its runtime address, patches PAC prologue/epilogue
instructions to NOPs (they are not what is being studied), stubs host/log/memory
helpers and flash I/O, and invokes the cmd-102 handler directly (0xcb358).
"""
import argparse
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X30, UC_ARM64_REG_SP,
    UC_ARM64_REG_PC,
)

LK_BASE = 0xF4800000
LK_SIZE = 0x400000
MAP_END = 0xF50C0000

HANDLER_CMD102 = LK_BASE + 0xCB358

CTX = 0xF4F31486                     # cmd-102 session context (0xc9ba4)
CTX_REPLY_PTR = CTX + 0x40           # 48-bit pointer used by 0xc9bb8 / 0xc9d70
CTX_DEST_PTR = CTX + 0x48            # selected staging/destination pointer

G_DECLARED_SIZE = 0xF4F316CC         # u32, arg0 of sub 2/6
G_MODE_FLAG = 0xF4F316D0             # u32, (ctx mode == 5)
G_AUX_CURSOR = 0xF4F316DC            # u32 added to destination when arming
G_CHUNK = 0xF4A1C378                 # u64, default 0x20000

SESSION = 0xF4CD49F8
S_TOTAL = SESSION + 0x00            # u64 total size
S_CURSOR = SESSION + 0x08           # u64 cursor (zeroed by setter)
S_ROUNDED = SESSION + 0x10          # u64 round_up(total, chunk)
S_ARMED = SESSION + 0x18            # u32 armed flag
S_REPLY = SESSION + 0x28            # u64 arg0 passed to setter
S_DEST = SESSION + 0x30             # u64 arg1/destination pointer
S_DEST2 = SESSION + 0x48            # u64 destination copy
S_CHUNK = SESSION + 0x50            # u32 min(chunk, total)

PIT_COUNT = 0xF4CD8650               # u32 number of partition table entries
PIT_ENTRIES = 0xF4CD8668             # entries, stride 0x84 (matches PIT layout)
PIT_ENTRY_SIZE = 0x84

STACK = 0x8F0000000
STACK_SIZE = 0x200000
HOST_STACK_TOP = STACK + 0x100000
WORKER_STACK_TOP = STACK + STACK_SIZE - 0x1000
PACKET = 0x8F1000000
HALT = 0x8F2000000
SCRATCH = 0x8E0000000
SCRATCH_SIZE = 0x80000
SMALL_BUF = SCRATCH + 0x20000
DATA_ADDR = SCRATCH + 0x40000
V3_DESC_BUF = SCRATCH + 0x60000
V3_RESP_BUF = SCRATCH + 0x60080
V3_RING_BUF = SCRATCH + 0x61000

# process_dn_rx globals
P_ACTIVE = 0xF4CD4A3C
P_ARMED = 0xF4CD4A10
P_ACCUM = 0xF4CD4A30
P_OP = 0xF4CD4A34
P_SUB = 0xF4CD4A38
P_DEST_CUR = 0xF4CD4A40
P_CHUNK_CUR = 0xF4CD4A48

# v3_smp / worker globals
V3_CB = 0xF4F318F8
V3_DESC_PTR = 0xF4F31910
V3_RESP_PTR = 0xF4F31920
V3_REQ_QUEUE = 0xF4F31800
V3_RESP_QUEUE = 0xF4F31848
V3_RING = 0xF4F31890
V3_RING_ENTRIES = 0xF4F318B0
V3_CONFIG = 0xF4F318B8
V3_TASK_COUNT = 0xF4F316D4
V3_ONLINE = 0xF4F3189C
V3_INIT_FLAG = 0xF4F316E8          # compressed-download/v3_smp init flag
V3_RING_INDEX = 0xF4F31894
CD_FALLBACK_FLAG = 0xF4CD4A4C      # set when parallel_download_init falls back

WORKER_ENTRY = LK_BASE + 0xCC908
WORKER_SPIN = LK_BASE + 0xCC950
WORKER_LOOP = LK_BASE + 0xCC9A8

PAC_WORDS = (0xD503237F, 0xD50323FF, 0xD503233F, 0xD50323BF)
NOP = 0xD503201F

STUB_LOG = LK_BASE + 0x64998
STUB_MEMCPY = LK_BASE + 0x655AC
STUB_MEMMOVE = LK_BASE + 0x656B0
STUB_MEMSET = LK_BASE + 0x6589C
STUB_STRCMP = LK_BASE + 0x659EC
STUB_STRLEN = LK_BASE + 0x65AF8
STUB_STRNCMP = LK_BASE + 0x65B78
STUB_SEND8 = LK_BASE + 0xC9BB8
STUB_GETFLAG = LK_BASE + 0x6E0B4
STUB_GETBUF = LK_BASE + 0x6E4A8
STUB_FLASH = LK_BASE + 0x6E4D8
STUB_USB8 = LK_BASE + 0x16914
STUB_USB_XFER = LK_BASE + 0x16998
STUB_DELAY = LK_BASE + 0xCD89C
STUB_SENDPKT = LK_BASE + 0x6E12C
STUB_DECOMP = LK_BASE + 0x1470F8
STUB_Q8204 = LK_BASE + 0x148204
STUB_Q8170 = LK_BASE + 0x148170
STUB_Q8274 = LK_BASE + 0x148274
STUB_Q8158 = LK_BASE + 0x148158
STUB_Q82E4 = LK_BASE + 0x1482E4
STUB_Q82C0 = LK_BASE + 0x1482C0
STUB_Q80F0 = LK_BASE + 0x1480F0

STUB_NAMES = {
    STUB_LOG: "log",
    STUB_MEMCPY: "memcpy",
    STUB_MEMMOVE: "memmove",
    STUB_MEMSET: "memset",
    STUB_STRCMP: "strcmp",
    STUB_STRLEN: "strlen",
    STUB_STRNCMP: "strncmp",
    STUB_SEND8: "send8",
    STUB_GETFLAG: "getflag",
    STUB_GETBUF: "getbuf",
    STUB_USB8: "usb8",
    STUB_USB_XFER: "usb_xfer",
    STUB_DELAY: "delay",
    STUB_SENDPKT: "sendpkt",
    STUB_Q8204: "q8204",
    STUB_Q8170: "q8170",
    STUB_Q8274: "q8274",
    STUB_Q8158: "q8158",
    STUB_Q82E4: "q82e4",
    STUB_Q82C0: "q82c0",
    STUB_Q80F0: "q80f0",
}


def packet(op, sub=0, args=()):
    values = [op, sub, *args]
    if len(values) > 256:
        raise ValueError("packet too large")
    return struct.pack("<256I", *(values + [0] * (256 - len(values))))


class Cmd102Harness:
    def __init__(self, lk_path, pit_path=None, trace=False):
        self.lk_path = Path(lk_path)
        self.trace = trace
        raw = bytearray(self.lk_path.read_bytes())
        if len(raw) != LK_SIZE:
            raise ValueError(f"expected {LK_SIZE:#x} byte LK slice, got {len(raw):#x}")
        for off in range(0, len(raw), 4):
            if struct.unpack_from("<I", raw, off)[0] in PAC_WORDS:
                struct.pack_into("<I", raw, off, NOP)
        self.raw = bytes(raw)

        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(LK_BASE, MAP_END - LK_BASE, UC_PROT_ALL)
        self.uc.mem_write(LK_BASE, self.raw)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(PACKET, 0x1000)
        self.uc.mem_map(HALT, 0x1000)
        self.uc.mem_map(SCRATCH, SCRATCH_SIZE)
        self.uc.mem_write(HALT, struct.pack("<I", 0x14000000))  # b .

        self.stub_hooks = {}
        for address, name in STUB_NAMES.items():
            handle = self.uc.hook_add(
                UC_HOOK_CODE, self._hook, user_data=name,
                begin=address, end=address,
            )
            self.stub_hooks[name] = handle
        self.uc.hook_add(
            UC_HOOK_CODE, self._hook, user_data="worker_spin",
            begin=WORKER_SPIN, end=WORKER_SPIN,
        )
        self.uc.hook_add(
            UC_HOOK_CODE, self._hook, user_data="worker_loop",
            begin=WORKER_LOOP, end=WORKER_LOOP,
        )
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)

        self.events = []
        self.lazy_maps = []
        self.busy = 0
        self.request_queue = []
        self.response_queue = []
        self.send_result = 0
        self.worker_loop_hits = 0
        self.worker_max_jobs = 0
        self.worker_running = False
        self.worker_ctx = None
        self.worker_booted = False
        self.worker_job_popped = False
        self.stub_flash = True
        self.trace_memcpy = False
        self._legacy_getbuf = True
        self.seed()
        if pit_path is not None:
            self.load_pit(Path(pit_path).read_bytes())
        else:
            self.load_synthetic_partition()

    def disable_stub(self, name):
        """Remove a stubbed LK helper so the real image executes there."""
        handle = self.stub_hooks.pop(name, None)
        if handle is not None:
            self.uc.hook_del(handle)

    def enable_stub(self, name, address=None):
        """Re-install a previously removed helper hook."""
        if name in self.stub_hooks:
            return
        if address is None:
            for addr, stub_name in STUB_NAMES.items():
                if stub_name == name:
                    address = addr
                    break
        if address is None:
            raise KeyError(name)
        self.stub_hooks[name] = self.uc.hook_add(
            UC_HOOK_CODE, self._hook, user_data=name,
            begin=address, end=address,
        )

    # ---- setup / state -------------------------------------------------
    def seed(self):
        # ctx+0x40 is the 48-bit reply-buffer pointer used by 0xc9bb8/0xc9d70.
        # ctx+0x48 is filled by op102 sub 2/6; seed a reasonable buffer too.
        self.uc.mem_write(CTX_REPLY_PTR, struct.pack("<Q", SCRATCH))
        self.uc.mem_write(CTX_DEST_PTR, struct.pack("<Q", SMALL_BUF))
        # keep the default chunk granularity from the file image (0x20000)

    def load_pit(self, pit):
        if len(pit) < 0x1C or struct.unpack_from("<I", pit)[0] != 0x12349876:
            raise ValueError("bad PIT")
        count = struct.unpack_from("<I", pit, 4)[0]
        if not 0 < count <= 128 or 0x1C + count * 0x84 + 0x310 != len(pit):
            raise ValueError("unsupported PIT layout")
        self.uc.mem_write(PIT_COUNT, struct.pack("<I", count))
        self.uc.mem_write(PIT_ENTRIES, pit[0x1C:0x1C + count * 0x84])

    def load_synthetic_partition(self, name="UL_KEYS", ident=100):
        entry = bytearray(PIT_ENTRY_SIZE)
        struct.pack_into("<I", entry, 4, 8)          # device_type
        struct.pack_into("<I", entry, 8, ident)      # identifier
        entry[0x24:0x24 + len(name)] = name.encode()
        self.uc.mem_write(PIT_COUNT, struct.pack("<I", 1))
        self.uc.mem_write(PIT_ENTRIES, bytes(entry))

    def partition(self, name):
        count = self.u32(PIT_COUNT)
        for index in range(count):
            base = PIT_ENTRIES + index * PIT_ENTRY_SIZE
            ent = bytes(self.uc.mem_read(base, PIT_ENTRY_SIZE))
            if ent[0x24:0x44].split(b"\0", 1)[0] == name.encode():
                return struct.unpack_from("<II", ent, 4)
        raise KeyError(name)

    # ---- memory helpers ------------------------------------------------
    def u32(self, addr):
        return struct.unpack("<I", bytes(self.uc.mem_read(addr, 4)))[0]

    def u64(self, addr):
        return struct.unpack("<Q", bytes(self.uc.mem_read(addr, 8)))[0]

    def w32(self, addr, value):
        self.uc.mem_write(addr, struct.pack("<I", value & 0xFFFFFFFF))

    def w64(self, addr, value):
        self.uc.mem_write(addr, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def map_region(self, addr, size):
        start = addr & ~0xFFF
        end = (addr + size + 0xFFF) & ~0xFFF
        try:
            self.uc.mem_map(start, end - start, UC_PROT_ALL)
        except Exception:
            pass

    def ensure_mapped(self, addr, size):
        start = addr & ~0xFFF
        end = (addr + size + 0xFFF) & ~0xFFF
        for page in range(start, end, 0x1000):
            try:
                self.uc.mem_read(page, 1)
            except Exception:
                try:
                    self.uc.mem_map(page, 0x1000, UC_PROT_ALL)
                    self.lazy_maps.append(page)
                except Exception:
                    pass

    def cstr(self, addr, limit=256):
        if not addr:
            return None
        out = bytearray()
        for index in range(limit):
            try:
                byte = self.uc.mem_read(addr + index, 1)[0]
            except Exception:
                break
            if byte == 0:
                break
            out.append(byte)
        return out.decode("ascii", "replace")

    def state(self):
        return {
            "mode": self.u32(CTX + 4),
            "declared": self.u32(G_DECLARED_SIZE),
            "mode_flag": self.u32(G_MODE_FLAG),
            "aux_cursor": self.u32(G_AUX_CURSOR),
            "ctx_reply_ptr": self.u64(CTX_REPLY_PTR),
            "ctx_dest_ptr": self.u64(CTX_DEST_PTR),
            "session_total": self.u64(S_TOTAL),
            "session_cursor": self.u64(S_CURSOR),
            "session_rounded": self.u64(S_ROUNDED),
            "session_armed": self.u32(S_ARMED),
            "session_arg0": self.u64(S_REPLY),
            "session_dest": self.u64(S_DEST),
            "session_dest2": self.u64(S_DEST2),
            "session_chunk": self.u32(S_CHUNK),
            "chunk_global": self.u64(G_CHUNK),
        }

    # ---- hooks ---------------------------------------------------------
    def _ret(self, value=0):
        self.uc.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_X30))

    def _hook(self, uc, address, size, name):
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        if name == "log":
            self.events.append(("log", self.cstr(x0), self.cstr(x1), x2 & 0xFFFFFFFF))
            self._ret(0)
        elif name == "memcpy":
            if self.trace_memcpy:
                self.events.append(("memcpy", x0, x1, x2))
            if x2:
                self.ensure_mapped(x0, x2)
                data = bytes(uc.mem_read(x1, x2))
                uc.mem_write(x0, data)
            self._ret(x0)
        elif name == "memmove":
            if x2:
                data = bytes(uc.mem_read(x1, x2))
                self.ensure_mapped(x0, x2)
                uc.mem_write(x0, data)
            self._ret(x0)
        elif name == "memset":
            if x2:
                self.ensure_mapped(x0, x2)
                uc.mem_write(x0, bytes([x1 & 0xFF]) * x2)
            self._ret(x0)
        elif name == "strlen":
            self._ret(len(self.cstr(x0) or ""))
        elif name == "strcmp":
            left = self.cstr(x0) or ""
            right = self.cstr(x1) or ""
            self._ret(0 if left == right else (1 if left > right else -1))
        elif name == "strncmp":
            # 0x65b78 is a bounded C-string compare: stops at NUL and at x2.
            # Compare the full 32-bit register so the signed high bit matches
            # unsigned zero-extension of the caller's byte loads.
            n = x2 & 0xFFFFFFFF
            diff = 0
            if n:
                while True:
                    a = uc.mem_read(x0, 1)[0]
                    b = uc.mem_read(x1, 1)[0]
                    diff = a - b
                    if diff & 0xFF:
                        break
                    if a == 0:
                        diff = 0
                        break
                    n -= 1
                    if n == 0:
                        break
                    x0 += 1
                    x1 += 1
            value = diff & 0xFF
            if value & 0x80:
                value -= 0x100
            self._ret(value & 0xFFFFFFFF)
        elif name == "send8":
            first = x0 & 0xFFFFFFFF
            second = x1 & 0xFFFFFFFF
            self.events.append(("send8", first, second))
            ptr = self.u64(CTX_REPLY_PTR)
            if ptr:
                try:
                    uc.mem_write(ptr, struct.pack("<II", first, second))
                except Exception:
                    pass
            self._ret(0)
        elif name == "getflag":
            # 0xf486e0b4: returns the parallel-download fallback flag.
            self._ret(self.busy | self.u32(CD_FALLBACK_FLAG))
        elif name == "getbuf":
            # 0xf486e4a8: in v3_smp mode, pop the next ring slot pointer.
            if self.u32(CD_FALLBACK_FLAG):
                self._ret(0xFFFFFFFFD1800000)
            elif self.u32(V3_INIT_FLAG) != 1:
                # original image would return NULL before compressed init
                self._ret(SMALL_BUF if self._legacy_getbuf else 0)
            else:
                count = self.u32(V3_RING)
                entries = self.u64(V3_RING_ENTRIES)
                if count <= 0 or not entries:
                    self._ret(0)
                else:
                    index = self.u32(V3_RING_INDEX) % count
                    ptr = self.u64(entries + index * 0x18 + 0x10)
                    self.w32(V3_RING_INDEX, (index + 1) % count)
                    self.events.append(("getbuf", ptr, index))
                    self._ret(ptr)
        elif name == "usb8":
            try:
                data = bytes(uc.mem_read(x0, x1))
            except Exception:
                data = b""
            self.events.append(("usb8", x0, x1, data.hex()))
            self._ret(0)
        elif name == "usb_xfer":
            self.events.append(("usb_xfer", x0, x1))
            self._ret(0)
        elif name == "delay":
            self.events.append(("delay", x0))
            self._ret(0)
        elif name == "sendpkt":
            mode = uc.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
            self.events.append(("sendpkt", x0, x1, x2 & 0xFFFFFFFF, mode))
            self._ret(self.send_result)
        elif name == "decomp":
            header = self.u32(x0 - 4)
            size = header & 0x7FFFFFFF
            if size and x2:
                length = min(size, x2)
                data = bytes(uc.mem_read(x0, length))
                self.ensure_mapped(x1, length)
                uc.mem_write(x1, data)
            self.events.append(("decomp", x0, x1, x2 & 0xFFFFFFFF, header))
            self._ret(size)
        elif name == "q8204":
            queue = (self.response_queue if x0 == V3_RESP_QUEUE
                     else self.request_queue)
            if not queue:
                self.events.append(("q8204", x0, "empty"))
                self._ret(-2)
            else:
                item = queue.pop(0)
                self.ensure_mapped(x1, len(item))
                uc.mem_write(x1, item)
                if x0 == V3_REQ_QUEUE:
                    self.worker_job_popped = True
                self.events.append(("q8204", x0, len(item)))
                self._ret(0)
        elif name == "q8170":
            blob = bytes(uc.mem_read(x1, 8))
            self.events.append(("q8170", x0, x1, blob.hex()))
            if x0 == V3_RESP_QUEUE:
                self.response_queue.append(blob)
            elif x0 == V3_REQ_QUEUE:
                self.request_queue.append(bytes(uc.mem_read(x1, 0x40)))
            self._ret(0)
        elif name == "q8274":
            self.events.append(("q8274", x0))
            self._ret(0)
        elif name == "q8158":
            queue = (self.response_queue if x0 == V3_RESP_QUEUE
                     else self.request_queue)
            self._ret(1 if not queue else 0)
        elif name == "q82e4":
            self.events.append(("q82e4", x0))
            self._ret(0)
        elif name == "q82c0":
            self._ret(0)
        elif name == "q80f0":
            self._ret(0)
        elif name == "worker_spin":
            # post_init clears this handshake flag once the thread starts
            self.w32(0xF4F316F0, 0)
        elif name == "worker_loop":
            self.worker_loop_hits += 1
            if self.worker_running:
                limit = self.worker_max_jobs
                stop = self.worker_loop_hits > limit
                # When resuming exactly at the loop PC the hook fires once
                # before the loop body; do not treat that as a completed job.
                if (self.worker_booted and limit > 0
                        and self.worker_loop_hits == 1
                        and not self.worker_job_popped):
                    stop = False
                if stop:
                    self.events.append(("worker_stop", self.worker_loop_hits))
                    self.uc.emu_stop()
        else:
            raise RuntimeError(f"unhandled stub {name}")

    def _unmapped(self, uc, access, address, size, value, _user):
        page = address & ~0xFFF
        if access == 21:  # UC_MEM_FETCH_UNMAPPED
            return False
        allowed = (0x80000000 <= address < 0x100000000
                   or 0x800000000 <= address < 0x900000000)
        if not allowed:
            return False
        try:
            uc.mem_map(page, 0x1000, UC_PROT_ALL)
        except Exception:
            return False
        self.lazy_maps.append(page)
        return True

    # ---- execution -----------------------------------------------------
    def call(self, offset, op, sub=0, args=(), count=2_000_000):
        self.uc.mem_write(PACKET, packet(op, sub, args))
        self.uc.reg_write(UC_ARM64_REG_SP, HOST_STACK_TOP)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        self.uc.reg_write(UC_ARM64_REG_X0, PACKET)
        self.events = []
        self.uc.emu_start(LK_BASE + offset, HALT, count=count)
        return self.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    def cmd102(self, sub, args=(), count=2_000_000):
        return self.call(0xCB358, 102, sub, args, count)

    def process_dn_rx(self, data, count=3_000_000, reset=True):
        self.ensure_mapped(DATA_ADDR, len(data))
        self.uc.mem_write(DATA_ADDR, data)
        self.uc.reg_write(UC_ARM64_REG_SP, HOST_STACK_TOP)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        self.uc.reg_write(UC_ARM64_REG_X0, DATA_ADDR)
        self.uc.reg_write(UC_ARM64_REG_X1, len(data))
        if reset:
            self.events = []
        self.uc.emu_start(LK_BASE + 0x6D950, HALT, count=count)
        return self.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    def init_odin_session(self):
        """Reset the process_dn_rx command/bulk-download session state."""
        self.uc.mem_write(SESSION, b"\0" * 0x60)
        self.w32(P_ACTIVE, 1)
        self.w32(P_ARMED, 0)
        self.w32(P_ACCUM, 0)
        self.w32(P_OP, 0)
        self.w32(P_SUB, 0)
        self.w64(P_DEST_CUR, 0)
        self.w32(P_CHUNK_CUR, 0)
        self.w32(G_DECLARED_SIZE, 0)
        self.w32(G_MODE_FLAG, 0)
        self.w32(G_AUX_CURSOR, 0)
        self.w32(CD_FALLBACK_FLAG, 0)

    def odin_command(self, op, sub, args=()):
        """Deliver a 0x400-byte command packet through process_dn_rx."""
        if self.u32(P_ARMED) != 0:
            raise RuntimeError("cannot send command while bulk receive is armed")
        return self.process_dn_rx(packet(op, sub, args), reset=False)

    def stage_receive(self, data, chunk=None):
        """Emulate USB bulk DMA into the currently armed destination buffer.

        LK's process_dn_rx only accounts for bytes in armed mode; the endpoint
        DMA is what places them in the destination buffer.  We reproduce that
        DMA in Python and then run the real accounting/state machine.
        """
        if chunk is None:
            chunk = self.u64(G_CHUNK) or 0x20000
        off = 0
        while off < len(data):
            if self.u32(P_ARMED) == 0:
                raise RuntimeError(f"receive not armed at offset {off:#x}")
            dest = self.u64(P_DEST_CUR)
            if not dest:
                raise RuntimeError("armed destination is NULL")
            part = data[off:off + chunk]
            self.ensure_mapped(dest, len(part))
            self.uc.mem_write(dest, part)
            self.process_dn_rx(part, reset=False)
            off += len(part)

    def call_addr(self, offset, x0=0, x1=0, x2=0, x3=0, x4=0, x5=0,
                  count=3_000_000):
        self.uc.reg_write(UC_ARM64_REG_SP, HOST_STACK_TOP)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        for reg, value in ((UC_ARM64_REG_X0, x0), (UC_ARM64_REG_X1, x1),
                           (UC_ARM64_REG_X2, x2), (UC_ARM64_REG_X3, x3),
                           (UC_ARM64_REG_X4, x4), (UC_ARM64_REG_X5, x5)):
            self.uc.reg_write(reg, value)
        self.events = []
        self.uc.emu_start(LK_BASE + offset, HALT, count=count)
        return self.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    # ---- v3_smp worker -------------------------------------------------
    def seed_v3smp(self):
        # Map large contiguous windows once.  Mapping thousands of individual
        # 4 KiB pages makes Unicorn's region lookup quadratic during long
        # sequential writes, so allocate whole buffers up front.
        for base, size in (
            (0x880010000, 0x2000000),   # static compressed staging (32 MiB)
            (0x890010000, 0xC000000),   # 4 ring slots + 0x898/0x89a staging
            (0x89E010000, 0x2000000),   # alternate output window
            (0xC8000000, 0x2C800000),   # linear write window up to LK base
        ):
            self.map_region(base, size)
        fields = (
            0x890010000, 0x8000000, 0x40, 8, 0x2000000,
            LK_BASE + 0x147FB4, LK_BASE + 0x6E2CC, LK_BASE + 0x6E36C,
            LK_BASE + 0x6E238, LK_BASE + 0x6E0EC,
        )
        self.uc.mem_write(
            V3_CONFIG, b"".join(struct.pack("<Q", value) for value in fields)
        )
        self.w64(0xF4F318E0, LK_BASE + 0x147FB4)
        self.w64(0xF4F318E8, LK_BASE + 0x6E2CC)
        self.w64(0xF4F318F0, LK_BASE + 0x6E36C)
        self.w64(V3_CB, LK_BASE + 0x6E238)
        self.w64(0xF4F31900, LK_BASE + 0x6E0EC)
        self.w32(V3_RING, 4)
        self.w64(V3_RING_ENTRIES, V3_RING_BUF)
        for index in range(4):
            self.w64(V3_RING_BUF + index * 0x18 + 0x10,
                     0x890010000 + index * 0x2000000)
        self.map_region(SCRATCH + 0x70000, 0x10000)
        self.w64(V3_DESC_PTR, V3_DESC_BUF)
        self.w64(V3_RESP_PTR, V3_RESP_BUF)
        self.uc.mem_write(V3_DESC_BUF, b"\0" * 0x40)
        self.uc.mem_write(V3_RESP_BUF, b"\0" * 8)
        self.w32(V3_ONLINE, 0)
        self.w32(V3_TASK_COUNT, 0)
        self.w32(0xF4F316F0, 0)
        self.w32(0xF4F31928, 0)
        self.w32(V3_INIT_FLAG, 1)
        self.w32(V3_RING_INDEX, 0)
        self.w32(CD_FALLBACK_FLAG, 0)
        self.request_queue = []
        self.response_queue = []
        self.send_result = 0

    def seed_parallel_v3smp(self):
        """Seed the normal-download parallel ring state set by v3_smp init.

        v3_smp_post_init copies a base/stride descriptor and marks the ring
        online; the first normal-path job then takes slot 0 at 0xd1800000.
        """
        self.uc.mem_write(0xF4F316E4, b"\x01")
        meta = SCRATCH + 0x7C000
        self.uc.mem_write(meta, b"\0" * 0x1000)
        for index in range(4):
            self.w64(meta + index * 0x18 + 0x10,
                     0xD1800000 + index * 0x1E00000)
        self.w32(0xF4F31788, 4)       # ring count
        self.w32(0xF4F3178C, 0)       # ring index
        self.w64(0xF4F317A8, meta)    # ring entry array
        return meta

    @staticmethod
    def make_v3_job(name="BOOT", src=0x880010000, src_len=8,
                    last=1, compressed=1, size=8):
        job = bytearray(0x40)
        raw = name.encode("ascii")[:31]
        job[:len(raw)] = raw
        struct.pack_into("<Q", job, 0x20, src)
        struct.pack_into("<Q", job, 0x28, src_len)
        struct.pack_into("<I", job, 0x30, last)
        struct.pack_into("<I", job, 0x38, compressed)
        struct.pack_into("<I", job, 0x3C, size)
        return bytes(job)

    def run_v3_worker(self, max_jobs=1, count=5_000_000):
        self.worker_loop_hits = 0
        self.worker_max_jobs = max_jobs
        self.worker_running = True
        self.worker_job_popped = False
        self.worker_booted = False
        self.worker_ctx = None
        self.events = []
        self.uc.reg_write(UC_ARM64_REG_SP, WORKER_STACK_TOP)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        self.uc.reg_write(UC_ARM64_REG_X0, 0)
        try:
            self.uc.emu_start(WORKER_ENTRY, HALT, count=count)
        finally:
            self.worker_running = False
        return self.worker_loop_hits

    def boot_v3_worker(self, count=2_000_000):
        """Initialize the persistent worker and stop at top-of-loop."""
        self.worker_loop_hits = 0
        self.worker_max_jobs = 0
        self.worker_running = True
        self.worker_job_popped = False
        self.worker_booted = False
        self.worker_ctx = None
        self.events = []
        self.uc.reg_write(UC_ARM64_REG_SP, WORKER_STACK_TOP)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        self.uc.reg_write(UC_ARM64_REG_X0, 0)
        try:
            self.uc.emu_start(WORKER_ENTRY, HALT, count=count)
        finally:
            self.worker_running = False
        self.worker_ctx = self.uc.context_save()
        self.worker_booted = True
        return self.worker_loop_hits

    def step_v3_worker(self, count=12_000_000):
        """Run the persistent worker through exactly one queued job."""
        if not self.worker_booted:
            raise RuntimeError("worker not booted")
        if not self.request_queue:
            raise RuntimeError("request queue is empty")
        self.uc.context_restore(self.worker_ctx)
        self.worker_loop_hits = 0
        self.worker_max_jobs = 1
        self.worker_running = True
        self.worker_job_popped = False
        try:
            pc = self.uc.reg_read(UC_ARM64_REG_PC)
            self.uc.emu_start(pc, HALT, count=count)
        finally:
            self.worker_running = False
        self.worker_ctx = self.uc.context_save()
        return self.worker_job_popped

    # ---- self-test -----------------------------------------------------
    def selftest(self):
        checks = []

        def check(name, condition, detail=""):
            checks.append((name, condition, detail))

        result = self.cmd102(0)
        st = self.state()
        check("sub0 returns 0", result == 0)
        check("sub0 mode byte", st["mode"] == 0)
        check("sub0 reply", ("send8", 102, 0) in self.events, repr(self.events))

        result = self.cmd102(5)
        st = self.state()
        check("sub5 sets mode 5", result == 0 and st["mode"] == 5)
        check("sub5 reply", ("send8", 102, 0) in self.events, repr(self.events))

        result = self.cmd102(2, (0x1000,))
        st = self.state()
        check("sub2 returns 0", result == 0)
        check("sub2 declared size", st["declared"] == 0x1000, str(st))
        check("sub2 mode flag", st["mode_flag"] == 1, str(st))
        check("sub2 selected small buffer", st["ctx_dest_ptr"] == SMALL_BUF, str(st))
        check("session total", st["session_total"] == 0x1000, str(st))
        check("session rounded", st["session_rounded"] == 0x20000, str(st))
        check("session armed", st["session_armed"] == 1, str(st))
        check("session dest", st["session_dest"] == SMALL_BUF, str(st))
        check("session chunk", st["session_chunk"] == 0x1000, str(st))

        device_type, ident = self.partition("UL_KEYS")
        result = self.cmd102(3, (0, 0x1000, 0, device_type, ident, 0))
        check("sub3 returns 0", result == 0)
        # 0xf486e4d8 is the v3_smp job producer, not a flash helper.  Before
        # compressed_download_init it refuses to enqueue anything.
        check("sub3 no job before v3_smp init",
              len(self.request_queue) == 0, repr(self.events))

        result = self.cmd102(2, (0x2000001,))
        st = self.state()
        check("large sub2 returns 0", result == 0)
        check("large sub2 static destination",
              st["ctx_dest_ptr"] == 0x880010000, str(st))
        check("large session destination",
              st["session_dest"] == 0x880010000, str(st))

        result = self.cmd102(6, (0x200,))
        st = self.state()
        check("sub6 returns 0", result == 0)
        check("sub6 declared", st["declared"] == 0x200, str(st))
        check("sub6 selects small buffer", st["ctx_dest_ptr"] == SMALL_BUF, str(st))

        result = self.cmd102(7, (0, 8, 0, device_type, ident, 0))
        check("sub7 returns 0", result == 0)
        check("sub7 no job before v3_smp init",
              len(self.request_queue) == 0, repr(self.events))

        result = self.cmd102(4)
        check("sub4 rejected", result == 0xFFFFFFFF, hex(result))

        # ---- process_dn_rx: command dispatch and armed data path ----
        self.uc.mem_write(SESSION, b"\0" * 0x60)
        self.w32(P_ACTIVE, 1)
        self.w32(P_ARMED, 0)
        self.w32(P_ACCUM, 0)
        self.w32(P_OP, 0)
        self.w32(P_SUB, 0)
        self.w64(P_DEST_CUR, 0)
        self.w32(P_CHUNK_CUR, 0)
        self.w32(G_DECLARED_SIZE, 0)
        self.w32(G_MODE_FLAG, 0)
        self.w32(G_AUX_CURSOR, 0)

        self.process_dn_rx(packet(102, 5))
        st = self.state()
        check("dn_rx cmd dispatch sub5", st["mode"] == 5, str(st["mode"]))
        check("dn_rx cmd reply",
              any(e[0] == "send8" and e[1] == 102 and e[2] == 0
                  for e in self.events), repr(self.events))

        self.process_dn_rx(packet(102, 2, (0x30000,)))
        st = self.state()
        check("dn_rx sub2 declared", st["declared"] == 0x30000, str(st))
        check("dn_rx sub2 armed", st["session_armed"] == 1, str(st))
        check("dn_rx sub2 rounded", st["session_rounded"] == 0x40000, str(st))
        check("dn_rx sub2 first receive arm",
              any(e[0] == "usb_xfer" and e[1] == SMALL_BUF and e[2] == 0x20000
                  for e in self.events), repr(self.events))

        self.process_dn_rx(bytes(0x20000))
        st = self.state()
        check("dn_rx chunk1 cursor", st["session_cursor"] == 0x20000, str(st))
        check("dn_rx chunk1 next dest",
              st["session_dest2"] == SMALL_BUF + 0x20000, str(st))
        check("dn_rx chunk1 next receive arm",
              any(e[0] == "usb_xfer" and e[1] == SMALL_BUF + 0x20000
                  and e[2] == 0x20000 for e in self.events), repr(self.events))
        check("dn_rx chunk1 progress reply",
              any(e[0] == "usb8" and e[2] == 8 for e in self.events),
              repr(self.events))

        self.process_dn_rx(bytes(0x20000))
        st = self.state()
        check("dn_rx final disarms", st["session_armed"] == 0
              and st["session_total"] == 0, str(st))
        check("dn_rx final reply",
              any(e[0] == "usb8" and e[2] == 8 for e in self.events),
              repr(self.events))

        # ---- v3_smp worker: one queued raw-block job ----
        self.seed_v3smp()
        self.uc.mem_write(0x880010000,
                          struct.pack("<I", 0x80000004) + b"\x44\x33\x22\x11")
        job = self.make_v3_job(name="BOOT", src=0x880010000, src_len=8,
                               last=1, compressed=1, size=8)
        self.request_queue = [job]
        hits = self.run_v3_worker(max_jobs=1)
        events = list(self.events)
        check("worker stops after one job", hits == 2, str(hits))
        check("worker dequeues 0x40 job",
              any(e[0] == "q8204" and e[1] == V3_REQ_QUEUE and e[2] == 0x40
                  for e in events), repr(events))
        check("worker copies source into staging",
              bytes(self.uc.mem_read(0x898010000, 8))
              == struct.pack("<I", 0x80000004) + b"\x44\x33\x22\x11")
        check("worker decodes raw block",
              bytes(self.uc.mem_read(0x89A010000, 4)) == b"\x44\x33\x22\x11")
        check("worker emits to 0xc8000000",
              bytes(self.uc.mem_read(0xC8000000, 4)) == b"\x44\x33\x22\x11")
        check("worker sendpkt call",
              any(e[0] == "sendpkt" and e[1] == V3_DESC_BUF
                  and e[2] == 0xC8000000 and e[3] == 4 and e[4] == 1
                  for e in events), repr(events))
        check("worker task counter", self.u32(V3_TASK_COUNT) == 1,
              hex(self.u32(V3_TASK_COUNT)))
        check("worker releases queue",
              any(e[0] == "q8274" and e[1] == V3_REQ_QUEUE for e in events),
              repr(events))

        # ---- real 0xf49470f8 LZ4-block decompressor ----
        import lz4.block

        self.seed_v3smp()
        sample = b"ABCD" * 4
        packed = lz4.block.compress(sample, store_size=False)
        self.uc.mem_write(0x880010000, packed)
        self.uc.mem_write(0x89A010000, b"\0" * len(sample))
        result = self.call_addr(0x1470F8, x0=0x880010000,
                                x1=0x89A010000, x2=len(sample))
        check("real decompressor return", result == len(packed),
              f"{result} vs {len(packed)}")
        check("real decompressor output",
              bytes(self.uc.mem_read(0x89A010000, len(sample))) == sample)

        # ---- worker with a real compressed 1 MiB block ----
        self.seed_v3smp()
        big = bytes(range(256)) * 4096
        big_packed = lz4.block.compress(big, store_size=False)
        self.uc.mem_write(0x880010000,
                          struct.pack("<I", len(big_packed)) + big_packed)
        job = self.make_v3_job(name="BOOT", src=0x880010000,
                               src_len=4 + len(big_packed),
                               last=1, compressed=1, size=0x100000)
        self.request_queue = [job]
        hits = self.run_v3_worker(max_jobs=1, count=8_000_000)
        events = list(self.events)
        check("worker real-decompress loop", hits == 2, str(hits))
        check("worker real-decompress output",
              bytes(self.uc.mem_read(0x89A010000, 0x100000)) == big)
        check("worker real-decompress sendpkt",
              any(e[0] == "sendpkt" and e[3] == 0x100000 for e in events),
              repr([e for e in events if e[0] == "sendpkt"]))

        # ---- full synchronous e4d8 -> cc7f0 -> queue -> worker -> response ----
        self.seed_v3smp()
        self.w32(0xF4F316E8, 1)  # v3_smp online flag checked by 0xcc7f0
        name_addr = SCRATCH + 0x70000
        payload_addr = SCRATCH + 0x71000
        job_addr = SCRATCH + 0x72000
        out_addr = SCRATCH + 0x73000
        self.uc.mem_write(name_addr, b"BOOT\0")
        self.uc.mem_write(payload_addr, b"\x11\x22\x33\x44\x55\x66\x77\x88")
        self.uc.mem_write(job_addr, bytes(0x40))

        self.stub_flash = False
        try:
            result = self.call_addr(0x6E4D8, x0=name_addr, x1=payload_addr,
                                    x2=8, x3=1, x4=0, x5=0)
        finally:
            self.stub_flash = True
        check("e4d8 enqueue returns 0", result == 0, hex(result))
        check("e4d8 built one request", len(self.request_queue) == 1,
              str(len(self.request_queue)))
        if self.request_queue:
            queued = self.request_queue[0]
            check("e4d8 job name", queued[:4] == b"BOOT")
            check("e4d8 job buffer",
                  struct.unpack_from("<Q", queued, 0x20)[0] == payload_addr)
            check("e4d8 job size",
                  struct.unpack_from("<Q", queued, 0x28)[0] == 8)
            check("e4d8 job flags",
                  struct.unpack_from("<I", queued, 0x30)[0] == 1 and
                  struct.unpack_from("<I", queued, 0x38)[0] == 0 and
                  struct.unpack_from("<I", queued, 0x3C)[0] == 8)

        self.send_result = 1  # make worker enqueue a response
        hits = self.run_v3_worker(max_jobs=1)
        check("roundtrip worker processed", hits == 2, str(hits))
        check("roundtrip response queued", len(self.response_queue) == 1,
              repr(self.response_queue))
        expected_response = self.response_queue[0] if self.response_queue else b""

        self.uc.mem_write(out_addr, b"\0" * 8)
        result = self.call_addr(0xCC7F0, x0=job_addr, x1=out_addr)
        check("cc7f0 pop returns 1", result == 1, hex(result))
        check("cc7f0 delivered response",
              bytes(self.uc.mem_read(out_addr, 8)) == expected_response,
              bytes(self.uc.mem_read(out_addr, 8)).hex()
              + " vs " + expected_response.hex())
        check("cc7f0 released response queue",
              any(e[0] == "q8274" and e[1] == V3_RESP_QUEUE
                  for e in self.events))
        self.send_result = 0

        # ---- integrated op102 sub5/sub6/receive/sub7 + persistent worker ----
        self.seed_v3smp()
        self.init_odin_session()
        self._legacy_getbuf = False
        self.boot_v3_worker()
        boot_dev, boot_ident = self.partition("BOOT")
        self.odin_command(102, 5)

        def raw_job(data, last):
            raw = struct.pack("<I", 0x80000000 | len(data)) + data
            declared = (len(raw) + 0x1FFFF) & ~0x1FFFF
            raw = raw.ljust(declared, b"\0")
            self.odin_command(102, 6, (declared,))
            self.stage_receive(raw)
            self.odin_command(102, 7, (0, len(data), 0, boot_dev,
                                       boot_ident, last))
            self.events = []
            return self.step_v3_worker(count=20_000_000)

        checks.append(("protocol job1", raw_job(b"AAAA", 0),
                       "worker did not consume"))
        checks.append(("protocol job2", raw_job(b"BBBB", 0),
                       "worker did not consume"))
        checks.append(("protocol job3", raw_job(b"CCCC", 0),
                       "worker did not consume"))
        checks.append(("protocol accumulated writes",
                       bytes(self.uc.mem_read(0xC8000000, 12)) ==
                       b"AAAABBBBCCCC",
                       bytes(self.uc.mem_read(0xC8000000, 12)).hex()))
        checks.append(("protocol last=0 keeps total/toggle off",
                       not any(e[0] == "sendpkt" for e in self.events), ""))
        checks.append(("protocol job4 final", raw_job(b"DDDD", 1),
                       "worker did not consume"))
        checks.append(("protocol final sendpkt range",
                       any(e[0] == "sendpkt" and e[2] == 0xC8000000
                           and e[3] == 0x10 for e in self.events),
                       repr([e for e in self.events if e[0] == "sendpkt"])))
        checks.append(("protocol job5 alternate dest", raw_job(b"EEEE", 0),
                       "worker did not consume"))
        checks.append(("protocol alternate write 0x89e010000",
                       bytes(self.uc.mem_read(0x89E010000, 4)) == b"EEEE",
                       bytes(self.uc.mem_read(0x89E010000, 4)).hex()))

        failed = [item for item in checks if not item[1]]
        for name, condition, detail in checks:
            print(f"[{'PASS' if condition else 'FAIL'}] {name}"
                  + (f"  {detail}" if not condition and detail else ""))
        print(f"{len(checks) - len(failed)}/{len(checks)} checks pass")
        return not failed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("lk", type=Path, help="4 MiB LK slice (bootload.bin)")
    ap.add_argument("--pit", type=Path, help="signed PIT for the partition table")
    ap.add_argument("--selftest", action="store_true",
                    help="run the built-in op102 state-machine checks")
    ap.add_argument("--sub", type=int, help="run one cmd102 subcommand")
    ap.add_argument("--args", default="",
                    help="comma-separated u32 packet arguments for --sub")
    a = ap.parse_args()

    harness = Cmd102Harness(a.lk, a.pit)
    if a.selftest or a.sub is None:
        raise SystemExit(0 if harness.selftest() else 1)
    args = tuple(int(value, 0) for value in a.args.split(",") if value)
    result = harness.cmd102(a.sub, args)
    print(f"result={result:#x}")
    print("events:", harness.events)
    for key, value in harness.state().items():
        print(f"{key} = {value:#x}")


if __name__ == "__main__":
    sys.exit(main())
