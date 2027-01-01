#!/usr/bin/env python3
"""Offline loader validation suite (Unicorn SMC/flash/SHA/screen stubs)."""
import argparse
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "emu"))
sys.path.insert(0, str(ROOT))
import offsets  # noqa: E402
from loader_harness import (LoaderHarness, load_bundle, rebuild_bundle,  # noqa: E402
                            HALT, derived_key2)
from payload_stream import PayloadStream  # noqa: E402

FAILS = []
# Worker clean-completion value (x0 == 0x880010000 at 0xf48ccd60); success
# must be nonzero or the worker resets.
TAKEOVER_OK = 0x880010000


def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" +
          (f"  {detail}" if not cond and detail else ""))
    if not cond:
        FAILS.append(name)


def new_harness(args, mode, fast_lzma=True, inject_bundle=None):
    loader = Path(args.loader_dir) / f"loader_mode{mode}.bin"
    elf = Path(args.loader_dir) / f"loader_mode{mode}.elf"
    h = LoaderHarness(args.lk, loader, args.bundle, mode,
                      elf_path=elf, fast_lzma=fast_lzma)
    if inject_bundle is not None:
        h.uc.mem_write(offsets.BUNDLE_ADDRESS, inject_bundle)
        h.bundle_bytes = inject_bundle
    return h


def elf_symbol(elf_path, name):
    out = subprocess.check_output(["llvm-nm", "-n", str(elf_path)], text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == name:
            return int(parts[0], 16)
    raise ValueError(f"{name} not found in {elf_path}")


def corrupt_entry_hash_bundle(h):
    raw = bytearray(h.bundle_bytes)
    item = h.bundle["entries"][0]
    raw[item["offset"] + 4] ^= 0x5A
    raw[64:] = hashlib_sha256(raw[64:])
    # recompute header hash at offset 32
    raw[32:64] = hashlib_sha256(raw[64:])
    return bytes(raw)


def hashlib_sha256(data):
    import hashlib
    return hashlib.sha256(data).digest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lk", type=Path, required=True)
    ap.add_argument("--loader-dir", type=Path,
                    default=Path("/tmp/opencode"))
    ap.add_argument("--bundle", type=Path,
                    default=Path("/tmp/opencode/bundle_latest.bin"))
    args = ap.parse_args()

    # Resolver / build invariants
    check("resolver BLK_SHIFT=9", offsets.BLK_SHIFT == 9, str(offsets.BLK_SHIFT))
    check("resolver takeover entry", offsets.TAKEOVER_ENTRY == 0xF486E12C,
          hex(offsets.TAKEOVER_ENTRY))
    check("resolver static-NC code region", offsets.CODE_ADDR == 0x880010100 and
          offsets.STAGE_ADDRESS == 0x880010000 and
          offsets.CODE_MAX == 0xF000 and
          offsets.BUNDLE_ADDRESS == 0x880020000 and
          offsets.CALLBACK_SLOT == 0xF4F318F8,
          f"{offsets.CODE_ADDR:#x}+{offsets.CODE_MAX:#x}")
    check("verified KEY2 write/read selectors",
          (offsets.OTP_KEY2_WRITE, offsets.OTP_KEY2_USE,
           offsets.OTP_KEY2_CHECK, offsets.OTP_KEY2_USE_READ,
           offsets.OTP_KEY2_NOT_PROGRAMMED,
           offsets.OTP_KEY2_INVALID_KEY) ==
          (0x16, 0x17, 0x114, 0x115, 0xD5D30214, 0xD5D30213),
          str((offsets.OTP_KEY2_WRITE, offsets.OTP_KEY2_USE,
               offsets.OTP_KEY2_CHECK, offsets.OTP_KEY2_USE_READ)))
    for mode in (0, 1, 2, 3):
        p = args.loader_dir / f"loader_mode{mode}.bin"
        check(f"loader mode{mode} fits region",
              p.is_file() and p.stat().st_size <= offsets.CODE_MAX,
              f"{p} {p.stat().st_size if p.is_file() else 'missing'}")
        elf = args.loader_dir / f"loader_mode{mode}.elf"
        check(f"loader mode{mode} relocated ELF base",
              elf.is_file() and
              elf_symbol(elf, "_start") == offsets.CODE_ADDR and
              offsets.CODE_ADDR < elf_symbol(elf, "start_impl") <
              offsets.CODE_ADDR + offsets.CODE_MAX,
              f"_start={elf_symbol(elf, '_start') if elf.is_file() else 'missing'} "
              f"start_impl={elf_symbol(elf, 'start_impl') if elf.is_file() else 'missing'}")

    # Probe success (fast LZMA stub)
    h = new_harness(args, 0)
    out = h.run(count=200_000_000)
    check("probe result=worker clean value",
          out["result"] == TAKEOVER_OK, hex(out["result"]))
    check("probe reached HALT", out["pc"] == HALT, hex(out["pc"]))
    check("probe messages", out["messages"][-2:] ==
          ["ALL HASH MATCH", "PROBE OK"], repr(out["messages"]))
    check("probe no SMC", out["smc"] == [])
    check("probe no flash I/O", not out["reads"] and not out["writes"])

    # Static-NC integration: fill the whole 0x2020000 staging window with the
    # real stage payload, then execute the relocated loader at 0x880010100.
    stream = PayloadStream(args.lk, args.loader_dir / "loader_mode0.bin",
                           args.bundle)
    stage = stream.stage_payload()
    h = new_harness(args, 0)
    h.uc.mem_write(offsets.STAGE_ADDRESS, stage)
    out = h.run(count=200_000_000)
    check("staged relocated loader executes from static-NC window",
          out["result"] == TAKEOVER_OK and out["pc"] == HALT and
          out["messages"][-2:] == ["ALL HASH MATCH", "PROBE OK"] and
          stage[offsets.STAGE_LOADER_OFFSET:
                offsets.STAGE_LOADER_OFFSET + len(h.loader)] == h.loader and
          stage[offsets.STAGE_BUNDLE_OFFSET:
                offsets.STAGE_BUNDLE_OFFSET + len(h.bundle_bytes)] ==
          h.bundle_bytes,
          f"res={out['result']:#x} pc={out['pc']:#x}")

    # Probe real LZMA decoder on the smallest entry (PIT)
    item = h.bundle["entries"][h.bundle["pit_index"]]
    h2 = new_harness(args, 0, fast_lzma=False)
    out_buf = offsets.DECOMPRESS_ADDRESS
    in_buf = offsets.BUNDLE_ADDRESS + 0x800000  # scratch within mapped bundle
    h2.uc.mem_write(in_buf, item["blob"])
    h2.uc.reg_write(11, 0)  # dummy
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
        UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4,
        UC_ARM64_REG_X5, UC_ARM64_REG_X30, UC_ARM64_REG_SP)
    sp = 0x8F01F0000
    h2.uc.reg_write(UC_ARM64_REG_SP, sp)
    h2.uc.reg_write(UC_ARM64_REG_X30, HALT)
    h2.uc.reg_write(UC_ARM64_REG_X0, out_buf)
    h2.uc.reg_write(UC_ARM64_REG_X1, item["raw"])
    h2.uc.reg_write(UC_ARM64_REG_X2, in_buf)
    h2.uc.reg_write(UC_ARM64_REG_X3, item["packed"])
    h2.uc.reg_write(UC_ARM64_REG_X4, offsets.LZMA_WORKSPACE_ADDRESS)
    h2.uc.reg_write(UC_ARM64_REG_X5, offsets.LZMA_WORKSPACE_CAPACITY)
    h2.uc.emu_start(h2.lzma_addr, HALT, count=200_000_000)
    got = bytes(h2.uc.mem_read(out_buf, item["raw"]))
    check("real LZMA decoder on PIT", got == item["data"] and
          (h2.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0,
          f"ret={h2.uc.reg_read(UC_ARM64_REG_X0):#x}")

    # Probe negative paths
    bad_hash = corrupt_entry_hash_bundle(h)
    h = new_harness(args, 0, inject_bundle=bad_hash)
    out = h.run(count=200_000_000)
    check("probe corrupt entry fails closed",
          out["result"] != 0 and "PAYLOAD INTEGRITY FAIL" in out["messages"]
          and not out["smc"] and not out["writes"], repr(out["messages"]))

    h = new_harness(args, 0)
    raw = bytearray(h.bundle_bytes)
    raw[100] ^= 1  # in body, header hash no longer matches
    h.uc.mem_write(offsets.BUNDLE_ADDRESS, bytes(raw))
    out = h.run(count=200_000_000)
    check("probe corrupt bundle hash fails closed",
          out["result"] == 1 and "PAYLOAD INTEGRITY FAIL" in out["messages"]
          and not out["smc"] and not out["writes"], hex(out["result"]))

    bad_pit = bytearray(h.bundle["pit"])
    pit_rb_off = len(bad_pit) - 0x210
    struct.pack_into("<I", bad_pit, pit_rb_off, 16)
    bad_pit_bundle = rebuild_bundle(h.bundle, pit=bytes(bad_pit))
    h = new_harness(args, 0, inject_bundle=bad_pit_bundle)
    out = h.run(count=200_000_000)
    check("probe PIT rollback/identity fails closed",
          out["result"] == 2 and "PIT IDENTITY FAIL" in out["messages"]
          and not out["smc"] and not out["writes"], repr(out["messages"]))

    # Read-only OTP probe (mode 3 / Stage 2)
    h = new_harness(args, 3)
    out = h.run(count=200_000_000)
    check("otp probe result=worker clean value",
          out["result"] == TAKEOVER_OK, hex(out["result"]))
    check("otp probe reached HALT", out["pc"] == HALT, hex(out["pc"]))
    check("otp probe messages", out["messages"][-4:] ==
          ["ALL HASH MATCH", "OTP KEY BLANK", "OTP USE 0", "OTP PROBE OK"],
          repr(out["messages"]))
    check("otp probe read-only SMC sequence",
          [(s[0], s[1]) for s in out["smc"]] ==
          [(offsets.OTP_SMC_ID, offsets.OTP_KEY2_CHECK),
           (offsets.OTP_SMC_ID, offsets.OTP_KEY2_USE_READ)] and
          out["smc"][1][2] == 0 and out["smc"][1][3] == 0,
          repr(out["smc"]))
    struct_ok = h.otp_check_struct is not None
    if struct_ok:
        buf = h.otp_check_struct
        struct_ok = (
            buf[:32] == h.expected_key and
            struct.unpack_from("<I", buf, 0x80)[0] == 32 and
            struct.unpack_from("<I", buf, 0x84)[0] ==
            (zlib.crc32(h.expected_key) & 0xFFFFFFFF) and
            not any(buf[0x20:0x80]) and
            not any(buf[0x88:offsets.OTP_KEY2_STRUCT_SIZE]))
    check("otp probe selector 0x114 struct matches KEY2 ABI", struct_ok,
          repr(h.otp_check_struct[:32] if h.otp_check_struct else None))
    check("otp probe no flash writes or fuse programming",
          not out["reads"] and not out["writes"] and
          not out["key_programmed"] and not out["use_programmed"])

    for label, setup, expected_msgs in (
        ("key already matches",
         lambda hh: setattr(hh, "otp_key_state", 0),
         ["OTP KEY MATCH", "OTP USE 0", "OTP PROBE FAIL"]),
        ("different key programmed",
         lambda hh: setattr(hh, "otp_key_state",
                            offsets.OTP_KEY2_INVALID_KEY),
         ["OTP KEY DIFF", "OTP USE 0", "OTP PROBE FAIL"]),
        ("key check SMC error",
         lambda hh: setattr(hh, "fail_smc_check", 0xFFFFFFFF),
         ["OTP KEY FAIL", "OTP USE 0", "OTP PROBE FAIL"]),
        ("use flag set",
         lambda hh: setattr(hh, "otp_use_value", 1),
         ["OTP KEY BLANK", "OTP USE SET", "OTP PROBE FAIL"]),
        ("use read SMC error",
         lambda hh: setattr(hh, "fail_smc_use_read", 0xFFFFFFFF),
         ["OTP KEY BLANK", "OTP USE FAIL", "OTP PROBE FAIL"]),
    ):
        h = new_harness(args, 3)
        setup(h)
        out = h.run(count=200_000_000)
        check(f"otp probe fails closed: {label}",
              out["result"] == 6 and out["pc"] == HALT and
              out["messages"][-4:] ==
              ["ALL HASH MATCH", *expected_msgs] and
              len(out["smc"]) == 2 and not out["writes"] and
              not out["key_programmed"] and not out["use_programmed"],
              f"res={out['result']:#x} msgs={out['messages']} "
              f"smc={len(out['smc'])}")

    h = new_harness(args, 3, inject_bundle=bad_hash)
    out = h.run(count=200_000_000)
    check("otp probe bad bundle never invokes SMC",
          out["result"] != 0 and not out["smc"] and not out["writes"],
          f"res={out['result']:#x} smc={out['smc']}")

    # Verify mode success + corruption
    h = new_harness(args, 1)
    h.install_flash_images()
    out = h.run(count=200_000_000)
    check("verify result=worker clean value",
          out["result"] == TAKEOVER_OK, hex(out["result"]))
    check("verify messages", out["messages"][-2:] ==
          ["ALL HASH MATCH", "VERIFY OK"], repr(out["messages"]))
    check("verify read-only", out["reads"] and not out["writes"] and
          not out["smc"])

    h = new_harness(args, 1)
    h.install_flash_images(corrupt_file="fld.bin")
    out = h.run(count=200_000_000)
    check("verify corrupt partition fails closed",
          out["result"] == 4 and "VERIFY FAIL" in out["messages"]
          and not out["writes"] and not out["smc"], repr(out["messages"]))

    # Apply mode success
    h = new_harness(args, 2)
    out = h.run(count=200_000_000)
    # flash verify emits bread events; don't mutate by verify function?
    # verify_flash_matches_bundle uses Flash.read directly (no simulation hook).
    flash_ok, bad_name = h.verify_flash_matches_bundle()
    check("apply result=worker clean value",
          out["result"] == TAKEOVER_OK, hex(out["result"]))
    check("apply messages", all(x in out["messages"] for x in
          ["KEY FUSED", "FLASH DONE"]), repr(out["messages"]))
    check("apply OTP sequence",
          [(s[0], s[1]) for s in out["smc"]] ==
          [(offsets.OTP_SMC_ID, offsets.OTP_KEY2_WRITE),
           (offsets.OTP_SMC_ID, offsets.OTP_KEY2_USE)] and
          out["smc"][1][2] == 0, repr(out["smc"]))
    check("apply key/use programmed",
          out["key_programmed"] and out["use_programmed"])
    check("apply flash matches signed bundle", flash_ok, str(bad_name))
    pit_part = next(p for p in h.pit_parts if p["name"] == "PIT")
    last_write = h.flash.writes[-1]
    check("apply PIT written last", last_write[0] == pit_part["lun"] and
          last_write[1] == (pit_part["start"] << 3),
          f"{last_write} vs {pit_part}")

    # Shortened post-fuse flow: one decode per bundle entry, all before the
    # fuse SMC, packed predecoded images in the DECOMPRESS arena.
    check("apply predecodes each bundle entry exactly once",
          out["lzma_calls"] == h.bundle["count"],
          f"{out['lzma_calls']} vs {h.bundle['count']}")
    events = out["events"]
    lzma_pos = [i for i, e in enumerate(events) if e[0] == "lzma"]
    smc_pos = [i for i, e in enumerate(events) if e[0] == "smc"]
    check("apply all LZMA decode completes before fuse SMC",
          len(lzma_pos) == h.bundle["count"] and bool(smc_pos) and
          max(lzma_pos) < min(smc_pos),
          f"lzma={len(lzma_pos)} smc={smc_pos[:2]}")
    check("apply no LZMA decode after fuse SMC",
          bool(smc_pos) and
          not any(e[0] == "lzma" for e in events[min(smc_pos):]),
          f"smc={smc_pos[:2]} lzma={len(lzma_pos)}")
    arena = 0
    arena_ok = True
    for index, item in enumerate(h.bundle["entries"]):
        if index == h.bundle["pit_index"]:
            continue
        got = bytes(h.uc.mem_read(offsets.DECOMPRESS_ADDRESS + arena,
                                  item["raw"]))
        if got != item["data"]:
            arena_ok = False
        arena = (arena + item["raw"] + 15) & ~15
    check("apply predecoded image arena holds all bundle images",
          arena_ok and arena <= offsets.DECOMPRESS_CAPACITY,
          f"arena={arena:#x} cap={offsets.DECOMPRESS_CAPACITY:#x}")

    # Apply failure injection: OTP write fails -> no flash writes
    h = new_harness(args, 2)
    h.fail_smc_write = 0xFFFFFFFF
    out = h.run(count=200_000_000)
    check("apply OTP failure stops before flash",
          out["result"] != 0 and not out["writes"] and
          out["messages"][-1] == "FLASH FAIL" and
          [(s[0], s[1]) for s in out["smc"]] ==
          [(offsets.OTP_SMC_ID, offsets.OTP_KEY2_WRITE)],
          f"res={out['result']:#x} smc={out['smc']} writes={len(out['writes'])}")

    # KEY2 use-selector (0x17) failure: key write succeeded, but loader must
    # display FLASH FAIL, stop before any flash I/O, and return.
    h = new_harness(args, 2)
    h.fail_smc_use = 0xFFFFFFFF
    out = h.run(count=200_000_000)
    check("apply KEY2 use failure reports FLASH FAIL and stops",
          out["result"] != 0 and out["pc"] == HALT and
          [(s[0], s[1]) for s in out["smc"]] ==
          [(offsets.OTP_SMC_ID, offsets.OTP_KEY2_WRITE),
           (offsets.OTP_SMC_ID, offsets.OTP_KEY2_USE)] and
          out["key_programmed"] and not out["use_programmed"] and
          "KEY FUSED" in out["messages"] and
          out["messages"][-1] == "FLASH FAIL" and
          not out["writes"] and not out["reads"],
          f"res={out['result']:#x} msgs={out['messages']} "
          f"writes={len(out['writes'])}")

    h = new_harness(args, 2)
    h.fail_bwrite_at = 2
    out = h.run(count=200_000_000)
    check("apply bwrite failure stops and returns",
          out["result"] != 0 and out["pc"] == HALT and
          len(out["writes"]) == 1 and out["key_programmed"],
          f"res={out['result']:#x} writes={len(out['writes'])} pc={out['pc']:#x}")

    h = new_harness(args, 2)
    h.fail_bread_at = 1
    out = h.run(count=200_000_000)
    check("apply bread failure stops and returns",
          out["result"] != 0 and out["pc"] == HALT and
          len(out["writes"]) == 1, f"res={out['result']:#x}")

    h = new_harness(args, 2)
    h.corrupt_readback = True
    out = h.run(count=200_000_000)
    check("apply readback hash mismatch fails closed",
          out["result"] != 0 and out["pc"] == HALT and
          len(out["writes"]) == 1, f"res={out['result']:#x}")

    # Apply bad bundle/PIT/image: no fuse, no writes
    h = new_harness(args, 2, inject_bundle=bad_pit_bundle)
    out = h.run(count=200_000_000)
    check("apply bad PIT identity never fuses",
          out["result"] == 2 and not out["smc"] and not out["writes"],
          f"res={out['result']:#x}")

    bad_hash = corrupt_entry_hash_bundle(new_harness(args, 2))
    h = new_harness(args, 2, inject_bundle=bad_hash)
    out = h.run(count=200_000_000)
    check("apply bad image never fuses",
          out["result"] != 0 and not out["smc"] and not out["writes"],
          f"res={out['result']:#x}")

    print(f"\n{len(FAILS)} failures")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
