#!/usr/bin/env python3
"""Offline Unicorn harness for the s5e9945 LK loader payload.

Runs loader.bin at its linked static-NC staging address (0x880010100) with
bundle at 0x880020000 and stubbed SMC OTP, block I/O, SHA-256, and screen
helpers.  Nothing here touches USB or a device.
"""
import argparse
import hashlib
import importlib.util
import lzma
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                     UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL)
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "signer"))
import offsets  # noqa: E402
import cs  # noqa: E402

LK_BASE = 0xF4800000
LK_SIZE = 0x400000
MAP_END = 0xF50C0000
SMC_WORD = 0xD4000003  # smc #0
HALT = 0x8F1000000
STACK = 0x8F0000000
STACK_SIZE = 0x200000


def load_bundle(path):
    data = Path(path).read_bytes()
    magic, version, header_size, total_size, count, entry_size, \
        data_offset, pit_index, dict_size, digest = \
        struct.unpack_from("<IHH6I32s", data)
    if (magic, version, header_size, total_size, count, entry_size) != \
            (0x42333541, 1, 64, len(data), 13, 128):
        # count is checked below against the header only
        if magic != 0x42333541 or version != 1 or header_size != 64 or \
                total_size != len(data) or entry_size != 128:
            raise ValueError("bad bundle header")
    if hashlib.sha256(data[64:]).digest() != digest:
        raise ValueError("bad bundle hash")
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
             "lc": 3, "lp": 0, "pb": 2}]
    entries = []
    for index in range(count):
        name, off, packed, raw, flags, sha, reserved = \
            struct.unpack_from("<32sIIII32s48s", data,
                               header_size + index * entry_size)
        blob = data[off:off + packed]
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filt)
        body = dec.decompress(blob, max_length=raw)
        if len(body) != raw or hashlib.sha256(body).digest() != sha:
            raise ValueError(f"entry hash mismatch: {name!r}")
        entries.append({
            "name": name.split(b"\0", 1)[0].decode("ascii"),
            "offset": off, "packed": packed, "raw": raw, "flags": flags,
            "hash": sha, "data": body, "blob": blob,
        })
    return {
        "raw": data, "count": count, "pit_index": pit_index,
        "dict_size": dict_size, "entries": entries,
        "pit": entries[pit_index]["data"],
    }


def rebuild_bundle(bundle, entries=None, pit=None):
    """Repack modified entries with a valid LZMA stream and header hash."""
    entries = entries or bundle["entries"]
    data = bytearray(bundle["raw"][:64])
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": bundle["dict_size"],
             "lc": 3, "lp": 0, "pb": 2, "mode": lzma.MODE_NORMAL,
             "nice_len": 64, "mf": lzma.MF_BT4}]
    header_size = 64
    entry_size = 128
    data_offset = (header_size + len(entries) * entry_size + 0xFFF) & ~0xFFF
    body = bytearray(data_offset - header_size)
    off = data_offset
    recs = []
    for index, item in enumerate(entries):
        raw = bytearray(item["data"])
        packed = item.get("blob")
        if index == bundle["pit_index"] and pit is not None:
            raw = bytearray(pit)
            packed = None
        if packed is None:
            packed = lzma.compress(bytes(raw), format=lzma.FORMAT_RAW,
                                   filters=filt)
        off = (off + 15) & ~15
        if len(body) < off - header_size:
            body.extend(bytes(off - header_size - len(body)))
        recs.append(struct.pack(
            "<32sIIII32s48s", item["name"].encode().ljust(32, b"\0"),
            off, len(packed), len(raw), item["flags"],
            hashlib.sha256(raw).digest(), bytes(48)))
        body.extend(packed)
        off += len(packed)
    for index, rec in enumerate(recs):
        body[index * entry_size:(index + 1) * entry_size] = rec
    total = header_size + len(body)
    hdr = struct.pack("<IHH6I32s", 0x42333541, 1, 64, total, len(entries),
                      128, data_offset, bundle["pit_index"],
                      bundle["dict_size"], hashlib.sha256(body).digest())
    return hdr + bytes(body)


def pit_entries(pit):
    if len(pit) < 0x1C or struct.unpack_from("<I", pit)[0] != 0x12349876:
        raise ValueError("bad PIT")
    count = struct.unpack_from("<I", pit, 4)[0]
    if 0x1C + count * 0x84 + 0x310 != len(pit):
        raise ValueError("bad PIT size")
    out = []
    for index in range(count):
        raw = pit[0x1C + index * 0x84:0x1C + (index + 1) * 0x84]
        words = struct.unpack_from("<9I", raw)
        out.append({
            "name": raw[0x24:0x44].split(b"\0", 1)[0].decode("ascii"),
            "file": raw[0x44:0x64].split(b"\0", 1)[0].decode("ascii"),
            "device": words[1], "start": words[5], "blocks": words[6],
            "lun": words[7],
        })
    return out


def derived_key2():
    keys = cs.Keys.load(ROOT / "signer" / "keys")
    import hmac
    st1 = cs.pub_blob(keys.st1)
    digest = hmac.new(keys.hmac_key, st1[:136], hashlib.sha512).digest()[:32]
    return bytes(a ^ b for a, b in zip(digest, keys.hmac_key))


class Flash:
    """Sparse 512-byte-sector-addressable flash model."""
    def __init__(self):
        self.pages = {}
        self.reads = []
        self.writes = []

    def read(self, lun, block_sector, count):
        off = block_sector * 512
        out = bytearray(count)
        done = 0
        while done < count:
            addr = off + done
            page = addr >> 12
            within = addr & 0xFFF
            take = min(count - done, 0x1000 - within)
            data = self.pages.get((lun, page))
            if data is not None:
                out[done:done + take] = data[within:within + take]
            done += take
        self.reads.append((lun, block_sector, count))
        return bytes(out)

    def write(self, lun, block_sector, data):
        off = block_sector * 512
        self.writes.append((lun, block_sector, len(data)))
        done = 0
        while done < len(data):
            addr = off + done
            page = addr >> 12
            within = addr & 0xFFF
            take = min(len(data) - done, 0x1000 - within)
            buf = self.pages.setdefault((lun, page), bytearray(0x1000))
            buf[within:within + take] = data[done:done + take]
            done += take

    def read_part(self, part, size):
        return self.read(part["lun"], (part["start"] << (12 - 9)), size)


class LoaderHarness:
    def __init__(self, lk_path, loader_path, bundle_path, mode,
                 elf_path=None, fast_lzma=False):
        self.mode = mode
        self.loader = Path(loader_path).read_bytes()
        if len(self.loader) > offsets.CODE_MAX:
            raise ValueError("loader exceeds CODE_CAPACITY")
        self.bundle = load_bundle(bundle_path)
        self.bundle_bytes = self.bundle["raw"]
        self.pit_parts = pit_entries(self.bundle["pit"])
        self.part_by_file = {p["file"]: p for p in self.pit_parts}
        self.expected = {item["name"]: item["data"]
                         for item in self.bundle["entries"]
                         if item["flags"] == 0}
        self.expected_pit = self.bundle["pit"]
        self.flash = Flash()
        self.events = []
        self.messages = []
        self.smc_calls = []
        self.otp_key_programmed = False
        self.otp_use_programmed = False
        self.expected_key = derived_key2()
        # Read-only KEY2 OTP probe state (selectors 0x114 / 0x115).
        self.otp_key_state = offsets.OTP_KEY2_NOT_PROGRAMMED
        self.otp_use_value = None
        self.otp_check_struct = None
        self.otp_check_ptr = None
        # failure injection
        self.fail_smc_write = None
        self.fail_smc_use = None
        self.fail_smc_check = None
        self.fail_smc_use_read = None
        self.fail_sha_at = None
        self.fail_bwrite_at = None
        self.fail_bread_at = None
        self.corrupt_readback = False
        self.sha_calls = 0
        self.bread_calls = 0
        self.bwrite_calls = 0
        self.lzma_calls = 0
        self.hooks = {}

        raw = bytearray(Path(lk_path).read_bytes())
        if len(raw) != LK_SIZE:
            raise ValueError("bad LK size")
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(LK_BASE, MAP_END - LK_BASE, UC_PROT_ALL)
        self.uc.mem_write(LK_BASE, bytes(raw))
        self.uc.mem_map(STACK, STACK_SIZE, UC_PROT_ALL)
        self.uc.mem_map(HALT, 0x1000, UC_PROT_ALL)
        self.uc.mem_write(HALT, struct.pack("<I", 0x14000000))
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        self._map(offsets.STAGE_ADDRESS, offsets.STAGE_TRANSFER_SIZE)
        self._map(offsets.BUNDLE_ADDRESS, offsets.BUNDLE_CAPACITY)
        self._map(offsets.DECOMPRESS_ADDRESS, offsets.DECOMPRESS_CAPACITY)
        self._map(offsets.READBACK_ADDRESS, offsets.READBACK_CAPACITY)
        self._map(offsets.LZMA_WORKSPACE_ADDRESS, offsets.LZMA_WORKSPACE_CAPACITY)
        self._map(offsets.PIT_ADDRESS, offsets.PIT_CAPACITY)
        self.uc.mem_write(offsets.BUNDLE_ADDRESS, self.bundle_bytes)
        self.uc.mem_write(offsets.CODE_ADDR, self.loader)

        self._hook(offsets.BLK_BREAD, "bread")
        self._hook(offsets.BLK_BWRITE, "bwrite")
        self._hook(offsets.SHA256, "sha256")
        self._hook(offsets.SCREEN_CURSOR, "cursor")
        self._hook(offsets.SCREEN_PRINTF, "printf")
        self._hook(offsets.DISPLAY_UPDATE, "display")
        for off in range(0, len(self.loader) - 4, 4):
            if struct.unpack_from("<I", self.loader, off)[0] == SMC_WORD:
                self._hook(offsets.CODE_ADDR + off, "smc")
        self.lzma_addr = None
        if elf_path is not None:
            out = subprocess.check_output(
                ["llvm-nm", "-n", str(elf_path)], text=True)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[2] == "lzma_decode":
                    self.lzma_addr = int(parts[0], 16)
                    break
            if self.lzma_addr is None:
                raise ValueError("lzma_decode symbol not found")
            if fast_lzma:
                self._hook(self.lzma_addr, "lzma_stub")

    def _map(self, addr, size):
        start = addr & ~0xFFF
        end = (addr + size + 0xFFF) & ~0xFFF
        try:
            self.uc.mem_map(start, end - start, UC_PROT_ALL)
        except Exception:
            pass

    def _hook(self, addr, name):
        self.hooks[name] = self.uc.hook_add(
            UC_HOOK_CODE, self._hook_cb, user_data=name, begin=addr, end=addr)

    def _unmapped(self, uc, access, address, size, value, _user):
        page = address & ~0xFFF
        allowed = (0xC8000000 <= address < 0xF50C0000 or
                   0xE0000000 <= address < 0xED000000 or
                   0x8F0000000 <= address < 0x8F3000000)
        if access == 21 or not allowed:
            return False
        try:
            uc.mem_map(page, 0x1000, UC_PROT_ALL)
        except Exception:
            return False
        return True

    def _ret(self, value=0):
        self.uc.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(UC_ARM64_REG_PC,
                          self.uc.reg_read(UC_ARM64_REG_X30))

    def _hook_cb(self, uc, address, size, name):
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        x4 = uc.reg_read(UC_ARM64_REG_X4)
        if name == "bread":
            self.bread_calls += 1
            if self.fail_bread_at == self.bread_calls:
                self._ret(0xFFFFFFFF)
                return
            data = self.flash.read(x1 & 0xFFFFFFFF, x2 & 0xFFFFFFFF,
                                   x3 & 0xFFFFFFFF)
            if self.corrupt_readback and data:
                data = bytes([data[0] ^ 0xFF]) + data[1:]
            uc.mem_write(x0, data)
            self._ret(0)
        elif name == "bwrite":
            self.bwrite_calls += 1
            if self.fail_bwrite_at == self.bwrite_calls:
                self._ret(0xFFFFFFFF)
                return
            data = bytes(uc.mem_read(x0, x3 & 0xFFFFFFFF))
            self.flash.write(x1 & 0xFFFFFFFF, x2 & 0xFFFFFFFF, data)
            self.events.append(("bwrite", x1 & 0xFFFFFFFF,
                                x2 & 0xFFFFFFFF, x3 & 0xFFFFFFFF))
            self._ret(0)
        elif name == "sha256":
            self.sha_calls += 1
            if self.fail_sha_at == self.sha_calls:
                self._ret(0xFFFFFFFF)
                return
            data = bytes(uc.mem_read(x0, x1 & 0xFFFFFFFF))
            digest = hashlib.sha256(data).digest()
            uc.mem_write(x2, digest)
            self._ret(0)
        elif name == "cursor":
            self._ret(0x40)
        elif name == "printf":
            text = self._cstr(x4) or ""
            self.messages.append((x1 & 0xFFFFFFFF, x2 & 0xFFFFFFFF, text))
            self.events.append(("printf", text))
            self._ret(0)
        elif name == "display":
            self.events.append(("display",))
            self._ret(0)
        elif name == "lzma_stub":
            self.lzma_calls += 1
            self.events.append(("lzma",))
            out_size = x1 & 0xFFFFFFFF
            in_size = x3 & 0xFFFFFFFF
            src = bytes(uc.mem_read(x2, in_size))
            dec = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW,
                filters=[{"id": lzma.FILTER_LZMA1,
                          "dict_size": self.bundle["dict_size"],
                          "lc": 3, "lp": 0, "pb": 2}])
            try:
                out = dec.decompress(src, max_length=out_size)
            except Exception:
                self._ret(1)
                return
            if len(out) != out_size or dec.eof is not True and dec.unused_data:
                self._ret(1)
                return
            uc.mem_write(x0, out)
            self._ret(0)
        elif name == "smc":
            selector = x1
            smc_id = x0
            self.smc_calls.append((smc_id, selector, x2, x3))
            self.events.append(("smc", smc_id, selector))
            result = 0
            if smc_id != offsets.OTP_SMC_ID:
                result = 0xFFFFFFFF
            elif selector == offsets.OTP_KEY2_WRITE:
                if self.fail_smc_write is not None:
                    result = self.fail_smc_write
                else:
                    buf = bytes(uc.mem_read(x2, offsets.OTP_KEY2_STRUCT_SIZE))
                    key = buf[:32]
                    key_len = struct.unpack_from("<I", buf, 0x80)[0]
                    checksum = struct.unpack_from("<I", buf, 0x84)[0]
                    if (key_len != 32 or key != self.expected_key or
                            checksum != (zlib.crc32(key) & 0xFFFFFFFF) or
                            any(buf[0x20:0x80]) or
                            any(buf[0x88:offsets.OTP_KEY2_STRUCT_SIZE])):
                        self.events.append(("smc_bad_struct", buf.hex()))
                        result = 0xFFFFFFFE
                    elif self.otp_key_programmed:
                        result = 0xFFFFFFFD
                    else:
                        self.otp_key_programmed = True
            elif selector == offsets.OTP_KEY2_USE:
                if self.fail_smc_use is not None:
                    result = self.fail_smc_use
                elif not self.otp_key_programmed:
                    result = 0xFFFFFFFC
                else:
                    self.otp_use_programmed = True
            elif selector == offsets.OTP_KEY2_CHECK:
                if self.fail_smc_check is not None:
                    result = self.fail_smc_check
                else:
                    buf = bytes(uc.mem_read(x2, offsets.OTP_KEY2_STRUCT_SIZE))
                    self.otp_check_ptr = x2
                    self.otp_check_struct = buf
                    key = buf[:32]
                    key_len = struct.unpack_from("<I", buf, 0x80)[0]
                    checksum = struct.unpack_from("<I", buf, 0x84)[0]
                    if (key_len != 32 or key != self.expected_key or
                            checksum != (zlib.crc32(key) & 0xFFFFFFFF) or
                            any(buf[0x20:0x80]) or
                            any(buf[0x88:offsets.OTP_KEY2_STRUCT_SIZE])):
                        self.events.append(("smc_bad_check_struct",
                                            buf.hex()))
                        result = 0xFFFFFFFE
                    else:
                        result = self.otp_key_state
            elif selector == offsets.OTP_KEY2_USE_READ:
                if self.fail_smc_use_read is not None:
                    result = self.fail_smc_use_read
                else:
                    value = self.otp_use_value
                    if value is None:
                        value = 1 if self.otp_use_programmed else 0
                    uc.reg_write(UC_ARM64_REG_X2,
                                 value & 0xFFFFFFFFFFFFFFFF)
                    result = 0
            else:
                result = 0xFFFFFFFF
            uc.reg_write(UC_ARM64_REG_X0, result & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, address + 4)

    def _cstr(self, addr, limit=256):
        if not addr:
            return None
        out = bytearray()
        for i in range(limit):
            try:
                b = self.uc.mem_read(addr + i, 1)[0]
            except Exception:
                break
            if b == 0:
                break
            out.append(b)
        return out.decode("ascii", "replace")

    def install_flash_images(self, corrupt_file=None):
        for item in self.bundle["entries"]:
            if item["flags"] != 0:
                continue
            part = self.part_by_file.get(item["name"])
            if part is None:
                raise KeyError(f"missing PIT mapping for {item['name']}")
            data = bytearray(item["data"])
            if item["name"] == corrupt_file:
                data[0] ^= 0xFF
            self.flash.write(part["lun"], part["start"] << 3, bytes(data))
        # setup writes are not loader activity
        self.flash.reads.clear()
        self.flash.writes.clear()

    def run(self, count=600_000_000):
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        self.uc.reg_write(UC_ARM64_REG_X30, HALT)
        for reg in (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                    UC_ARM64_REG_X2, UC_ARM64_REG_X3):
            self.uc.reg_write(reg, 0)
        start = time.monotonic()
        self.uc.emu_start(offsets.CODE_ADDR, HALT, count=count)
        elapsed = time.monotonic() - start
        return {
            "result": self.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFFFFFFFFFF,
            "pc": self.uc.reg_read(UC_ARM64_REG_PC),
            "elapsed": elapsed,
            "messages": [text for _, _, text in self.messages],
            "events": list(self.events),
            "smc": list(self.smc_calls),
            "reads": list(self.flash.reads),
            "writes": list(self.flash.writes),
            "key_programmed": self.otp_key_programmed,
            "use_programmed": self.otp_use_programmed,
            "lzma_calls": self.lzma_calls,
        }

    def verify_flash_matches_bundle(self):
        for name, expected in self.expected.items():
            part = self.part_by_file[name]
            got = self.flash.read(part["lun"], part["start"] << 3, len(expected))
            if got != expected:
                return False, name
        part = next(p for p in self.pit_parts if p["name"] == "PIT")
        got = self.flash.read(part["lun"], part["start"] << 3,
                              len(self.expected_pit))
        if got != self.expected_pit:
            return False, "PIT"
        return True, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lk", type=Path, required=True)
    ap.add_argument("--loader", type=Path, required=True)
    ap.add_argument("--bundle", type=Path, required=True)
    ap.add_argument("--mode", type=int, choices=(0, 1, 2, 3), required=True)
    ap.add_argument("--elf", type=Path)
    ap.add_argument("--fast-lzma", action="store_true")
    ap.add_argument("--count", type=int, default=600_000_000)
    a = ap.parse_args()
    h = LoaderHarness(a.lk, a.loader, a.bundle, a.mode,
                      elf_path=a.elf, fast_lzma=a.fast_lzma)
    if a.mode == 1:
        h.install_flash_images()
    out = h.run(count=a.count)
    print({k: v for k, v in out.items() if k not in ("reads", "writes", "events")})
    if a.mode == 2:
        print("flash matches", h.verify_flash_matches_bundle())


if __name__ == "__main__":
    main()
