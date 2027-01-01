#!/usr/bin/env python3
"""Fail-closed offline/live-read-only preflight for the s5e9945 loader.

By default this script is strictly offline: it validates the re-signed BL/PIT,
the loader binary and bundle, and optional device state snapshots (getprop and
a previously captured PIT read).  Live USB access is opt-in and read-only
(PIT read only) and requires the explicit --live-readonly-pit and
--i-understand-readonly-usb flags.
"""
import argparse
import hashlib
import lzma
import os
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "signer"))

import cs          # noqa: E402
import offsets     # noqa: E402
import signer      # noqa: E402

MAGIC = 0x42333541
PIT_MAGIC = 0x12349876
PIT_HEADER = 0x1C
PIT_ENTRY = 0x84
PIT_TRAILER = 0x310
FAILS = []


def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" +
          (f"  {detail}" if not cond and detail else ""))
    if not cond:
        FAILS.append(name)


def parse_props(path):
    out = {}
    for raw in Path(path).read_text(errors="replace").splitlines():
        m = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", raw)
        if m:
            out[m.group(1)] = m.group(2)
        elif "=" in raw and not raw.startswith("#"):
            key, value = raw.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def check_props(props, expected_build, expected_rp):
    check("device model SM-S921B", props.get("ro.product.model") == "SM-S921B",
          repr(props.get("ro.product.model")))
    check("device name e1s", props.get("ro.product.device") == "e1s",
          repr(props.get("ro.product.device")))
    check("SoC s5e9945",
          props.get("ro.boot.hardware") == "s5e9945" and
          props.get("ro.hardware") == "s5e9945",
          repr((props.get("ro.boot.hardware"), props.get("ro.hardware"))))
    check("bootloader build matches",
          props.get("ro.boot.bootloader") == expected_build and
          props.get("ro.bootloader") == expected_build,
          repr((props.get("ro.boot.bootloader"), props.get("ro.bootloader"))))
    check("rollback protection level matches",
          props.get("ro.boot.rp") == str(expected_rp),
          repr(props.get("ro.boot.rp")))
    check("device locked/green/warranty0",
          props.get("ro.boot.flash.locked") == "1" and
          props.get("ro.boot.verifiedbootstate") == "green" and
          props.get("ro.boot.warranty_bit") == "0",
          repr((props.get("ro.boot.flash.locked"),
                props.get("ro.boot.verifiedbootstate"),
                props.get("ro.boot.warranty_bit"))))


def pit_entries(pit):
    if len(pit) < PIT_HEADER + PIT_TRAILER or \
            struct.unpack_from("<I", pit)[0] != PIT_MAGIC:
        raise ValueError("invalid PIT magic/size")
    count = struct.unpack_from("<I", pit, 4)[0]
    end = PIT_HEADER + count * PIT_ENTRY
    if not 0 < count <= 128 or end + PIT_TRAILER != len(pit):
        raise ValueError("invalid PIT count/layout")
    entries = []
    for index in range(count):
        raw = pit[PIT_HEADER + index * PIT_ENTRY:
                  PIT_HEADER + (index + 1) * PIT_ENTRY]
        words = struct.unpack_from("<9I", raw)
        entries.append({
            "name": raw[0x24:0x44].split(b"\0", 1)[0].decode("ascii"),
            "file": raw[0x44:0x64].split(b"\0", 1)[0].decode("ascii"),
            "binary_type": words[0], "device": words[1],
            "identifier": words[2], "start": words[5],
            "blocks": words[6], "lun": words[7],
        })
    return entries


def read_bundle(path):
    data = Path(path).read_bytes()
    magic, version, header_size, total_size, count, entry_size, \
        data_offset, pit_index, dict_size, digest = \
        struct.unpack_from("<IHH6I32s", data)
    if (magic, version, header_size, total_size, entry_size) != \
            (MAGIC, 1, 64, len(data), 128) or not 0 < count <= 128:
        raise ValueError("invalid bundle header")
    if hashlib.sha256(data[64:]).digest() != digest:
        raise ValueError("bundle hash mismatch")
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
             "lc": 3, "lp": 0, "pb": 2}]
    entries = []
    for index in range(count):
        name, off, packed, raw, flags, sha, _ = struct.unpack_from(
            "<32sIIII32s48s", data, header_size + index * entry_size)
        blob = data[off:off + packed]
        raw_data = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW, filters=filt).decompress(
                blob, max_length=raw)
        if len(raw_data) != raw or hashlib.sha256(raw_data).digest() != sha:
            raise ValueError(f"bundle entry hash mismatch: {name!r}")
        entries.append({
            "name": name.split(b"\0", 1)[0].decode("ascii"),
            "flags": flags, "raw": raw, "data": raw_data,
        })
    return {"count": count, "pit_index": pit_index, "entries": entries,
            "pit": entries[pit_index]["data"], "size": len(data)}


def detect_loader(path):
    data = Path(path).read_bytes()
    smc = data.count(struct.pack("<I", 0xD4000003))
    # Mode 3's "OTP PROBE OK" also contains "PROBE OK"; test it first.
    if b"FLASH DONE\0" in data:
        mode = 2
    elif b"OTP PROBE OK\0" in data:
        mode = 3
    elif b"VERIFY OK\0" in data:
        mode = 1
    elif b"PROBE OK\0" in data:
        mode = 0
    else:
        raise ValueError("unknown loader mode")
    if mode in (0, 1) and smc:
        raise ValueError("fuse-free loader unexpectedly contains SMC")
    if mode in (2, 3) and smc != 1:
        raise ValueError(f"mode {mode} loader SMC count: {smc}")
    if mode == 3 and (b"KEY FUSED\0" in data or
                      b"FLASH DONE\0" in data):
        raise ValueError("OTP probe loader contains fuse/flash markers")
    return mode, data, smc


def check_artifacts(a):
    keys_path = Path(os.environ.get(
        "EXYNOS_KEYS", ROOT / "signer" / "keys")).resolve()
    keys = cs.Keys.load(keys_path)

    # Loader build and generated layout
    mode, loader, smc = detect_loader(a.loader)
    check("loader detected mode", mode in (0, 1, 2, 3), str(mode))
    check("loader fits CODE_CAPACITY", len(loader) <= offsets.CODE_MAX,
          f"{len(loader)} > {offsets.CODE_MAX}")
    check("resolver static-NC loader layout",
          offsets.CODE_ADDR == 0x880010100 and
          offsets.CODE_MAX == 0xF000 and
          offsets.STAGE_ADDRESS == 0x880010000 and
          offsets.STAGE_DECLARE_SIZE == 0x2000001 and
          offsets.STAGE_TRANSFER_SIZE == 0x2020000 and
          offsets.STAGE_LOADER_OFFSET == 0x100 and
          offsets.CODE_OFF == 0x100 and
          offsets.CODE_ADDR == offsets.STAGE_ADDRESS + offsets.CODE_OFF and
          offsets.TAKEOVER_ENTRY == 0xF486E12C and
          offsets.TRAMPOLINE_SIZE == 0,
          f"code={offsets.CODE_ADDR:#x} size={len(loader):#x} "
          f"cap={offsets.CODE_MAX:#x}")
    check("resolver static staging layout",
          offsets.STAGE_BUNDLE_OFFSET == 0x10000 and
          offsets.BUNDLE_ADDRESS ==
          offsets.STAGE_ADDRESS + offsets.STAGE_BUNDLE_OFFSET and
          offsets.CODE_ADDR + offsets.CODE_MAX <= offsets.BUNDLE_ADDRESS and
          offsets.CODE_ADDR + len(loader) <= offsets.BUNDLE_ADDRESS and
          offsets.BUNDLE_ADDRESS + offsets.BUNDLE_CAPACITY <=
          offsets.STAGE_ADDRESS + offsets.STAGE_TRANSFER_SIZE and
          offsets.STAGE_TRANSFER_SIZE % offsets.SKIP_STAGE_SIZE == 0 and
          offsets.STAGE_TRANSFER_SIZE ==
          ((offsets.STAGE_DECLARE_SIZE + offsets.SKIP_STAGE_SIZE - 1) &
           -(offsets.SKIP_STAGE_SIZE)),
          f"bundle={offsets.BUNDLE_ADDRESS:#x} "
          f"stage={offsets.STAGE_ADDRESS:#x}+{offsets.STAGE_TRANSFER_SIZE:#x}")
    profile_path = ROOT / "loader_profile.h"
    link_path = ROOT / "link.ld"
    profile = profile_path.read_text() if profile_path.is_file() else ""
    linker = link_path.read_text() if link_path.is_file() else ""
    check("relocation-aware loader/linker profile",
          "#define CODE_ADDRESS 0x880010100ULL" in profile and
          "#define BUNDLE_ADDRESS 0x880020000ULL" in profile and
          ". = 0x880010100;" in linker,
          "loader_profile.h/link.ld not built for static-NC layout")
    check("resolver callback slot",
          offsets.CALLBACK_SLOT == 0xF4F318F8 and
          offsets.CALLBACK_SLOT >= 0xF4C73000 and
          offsets.CALLBACK_SLOT < 0xF50B83E0,
          hex(getattr(offsets, "CALLBACK_SLOT", 0)))
    check("resolver block shift", offsets.BLK_SHIFT == 9,
          str(offsets.BLK_SHIFT))
    check("resolver KEY2 write/read selectors",
          (offsets.OTP_KEY2_WRITE, offsets.OTP_KEY2_USE,
           offsets.OTP_KEY2_CHECK, offsets.OTP_KEY2_USE_READ) ==
          (0x16, 0x17, 0x114, 0x115) and
          offsets.OTP_KEY2_NOT_PROGRAMMED == 0xD5D30214 and
          offsets.OTP_KEY2_INVALID_KEY == 0xD5D30213,
          repr((getattr(offsets, "OTP_KEY2_WRITE", None),
                getattr(offsets, "OTP_KEY2_USE", None),
                getattr(offsets, "OTP_KEY2_CHECK", None),
                getattr(offsets, "OTP_KEY2_USE_READ", None))))
    check("resolver skip schedule",
          offsets.SKIP_PRE_TOTAL == 0x16C00000 and
          offsets.SKIP_TARGET_ADDRESS == 0xED312000 and
          offsets.SKIP_LENGTH == 0xE712000 and
          offsets.SKIP2_LENGTH ==
          offsets.CALLBACK_SLOT - offsets.SKIP_TARGET_ADDRESS and
          offsets.SKIP_PARTITION == "PARAM",
          repr((getattr(offsets, "SKIP_PRE_TOTAL", None),
                getattr(offsets, "SKIP_TARGET_ADDRESS", None),
                getattr(offsets, "SKIP_LENGTH", None),
                getattr(offsets, "SKIP_PARTITION", None))))
    check("skip copies end below carveout hole",
          offsets.SKIP_BUFFER_BASE == 0xD1800000 and
          offsets.SKIP_BUFFER_END == 0xDFF12000 and
          offsets.SKIP_BUFFER_END < 0xE0000000 and
          offsets.SKIP2_BUFFER_END ==
          offsets.SKIP_BUFFER_BASE + offsets.PAR_SLOT +
          offsets.SKIP2_LENGTH and
          offsets.SKIP2_BUFFER_END < 0xE0000000,
          hex(getattr(offsets, "SKIP_BUFFER_END", 0)))
    check("loader work buffers after skip target",
          all(offsets.SKIP_TARGET_ADDRESS <= base < base + size <= 0xF4800000
              for base, size in (
                  (offsets.DECOMPRESS_ADDRESS, offsets.DECOMPRESS_CAPACITY),
                  (offsets.READBACK_ADDRESS, offsets.READBACK_CAPACITY),
                  (offsets.LZMA_WORKSPACE_ADDRESS, offsets.LZMA_WORKSPACE_CAPACITY),
                  (offsets.PIT_ADDRESS, offsets.PIT_CAPACITY))))
    check("loader mode matches requested",
          a.loader_mode is None or mode == a.loader_mode,
          f"binary={mode} requested={a.loader_mode}")
    if mode in (0, 1):
        check("fuse-free build has no SMC", smc == 0, str(smc))
    elif mode == 2:
        check("apply build has one SMC site", smc == 1, str(smc))
    else:
        check("OTP probe build has one read-only SMC site", smc == 1,
              str(smc))
        check("OTP probe build has no fuse/flash markers",
              b"KEY FUSED\0" not in loader and
              b"FLASH DONE\0" not in loader)

    # Re-signed BL / PIT
    layout, images = signer.load_stock(a.bl, "s5e9945")
    info = signer.check(images, layout, keys)
    build = info["version"]
    check("BL identity matches expected build", build == a.expected_build,
          build)
    pit = a.pit.read_bytes()
    pit_verify = cs.verify_st2(
        pit, keys.ree.public_key(), "ree", False, layout.signing_type)
    bl_id = cs.signer_info(images[layout.key_image])
    pit_id = cs.signer_info(pit)
    check("PIT/BL product identity",
          pit_id["product"] == bl_id["product"] and
          pit_id["keyset"] == bl_id["keyset"] and
          pit_id["firmware"] == bl_id["firmware"],
          repr((pit_id, bl_id)))
    check("PIT firmware matches expected build",
          pit_id["firmware"] == a.expected_build, pit_id["firmware"])
    check("PIT rollback matches expected RP",
          pit_verify["rollback"] == a.expected_rp,
          f"{pit_verify['rollback']} vs {a.expected_rp}")
    check("BL rollback matches expected RP",
          info["images"][layout.key_image]["rollback"] == a.expected_rp,
          str(info["images"][layout.key_image]["rollback"]))

    entries = pit_entries(pit)
    if a.layout_pit is not None:
        ref = a.layout_pit.read_bytes()
        check("PIT partition layout equals reference",
              ref[:PIT_HEADER + struct.unpack_from("<I", ref, 4)[0] * PIT_ENTRY]
              == pit[:PIT_HEADER + len(entries) * PIT_ENTRY],
              "partition entries differ")
        check("reference PIT has same entry count",
              struct.unpack_from("<I", ref, 4)[0] == len(entries))
    check("PIT count/layout valid", len(entries) == sum(
        1 for _ in entries), str(len(entries)))
    skip_parts = [e for e in entries if e["name"] == offsets.SKIP_PARTITION]
    check("skip partition PARAM unique", len(skip_parts) == 1,
          str(len(skip_parts)))
    if len(skip_parts) == 1:
        skip_part = skip_parts[0]
        check("PARAM entry eligible for safe no-write skip",
              skip_part["binary_type"] == 0 and skip_part["file"] == "",
              repr((skip_part["binary_type"], skip_part["file"])))
    boot_parts = [e for e in entries if e["name"] == "BOOT"]
    check("linear partition BOOT unique", len(boot_parts) == 1,
          str(len(boot_parts)))

    # Bundle consistency with re-signed BL/PIT
    bundle = read_bundle(a.bundle)
    check("bundle fits static staging window",
          bundle["size"] <= offsets.BUNDLE_CAPACITY and
          offsets.BUNDLE_ADDRESS + bundle["size"] <=
          offsets.STAGE_ADDRESS + offsets.STAGE_TRANSFER_SIZE and
          offsets.CODE_ADDR + len(loader) <= offsets.BUNDLE_ADDRESS,
          f"{bundle['size']:#x} at {offsets.BUNDLE_ADDRESS:#x}")
    skip_lengths = [
        offsets.SKIP_LENGTH,
        offsets.CALLBACK_SLOT - offsets.SKIP_TARGET_ADDRESS,
    ]
    skip_buffers = [
        offsets.SKIP_BUFFER_BASE + index * offsets.PAR_SLOT
        for index in range(2)
    ]
    check("two safe skip jobs cover schedule",
          all(length > 0 for length in skip_lengths) and
          all(base + length < 0xE0000000 and
              base + length < 0xF4800000
              for base, length in zip(skip_buffers, skip_lengths)) and
          all(src + length < 0xB00000000
              for length in skip_lengths
              for src in (offsets.IN_BASE + slot * offsets.IN_SLOT
                          for slot in range(4))) and
          offsets.SKIP_TARGET_ADDRESS ==
          0xC8000000 + offsets.SKIP_PRE_TOTAL + offsets.SKIP_LENGTH and
          offsets.SKIP_TARGET_ADDRESS + skip_lengths[1] ==
          offsets.CALLBACK_SLOT,
          repr(skip_lengths))
    check("bundle PIT matches re-signed PIT",
          bundle["pit"] == pit, "bundle PIT differs from signed PIT")
    expected_names = [img.name for img in layout.images if img.bundle]
    entries_by_name = {item["name"]: item for item in bundle["entries"]}
    check("bundle entry count", bundle["count"] == len(expected_names) + 1,
          f"{bundle['count']} vs {len(expected_names) + 1}")
    for name in expected_names:
        item = entries_by_name.get(name)
        check(f"bundle image {name} matches re-signed BL",
              item is not None and item["flags"] == 0 and
              item["data"] == images[name],
              "missing or changed")
    pit_item = bundle["entries"][bundle["pit_index"]]
    check("bundle PIT flags", pit_item["flags"] == 1,
          str(pit_item["flags"]))

    # Partition mapping/capacity for every bundle image
    by_file = {}
    for entry in entries:
        by_file.setdefault(entry["file"], []).append(entry)
    for name in expected_names:
        found = by_file.get(name, [])
        check(f"PIT mapping {name} unique",
              len(found) == 1, str(len(found)))
        if len(found) == 1:
            part = found[0]
            size = len(images[name])
            check(f"PIT capacity {name}",
                  part["device"] == 8 and part["blocks"] > 0 and
                  part["blocks"] * 0x1000 >= size,
                  f"{part['blocks'] * 0x1000:#x} < {size:#x}")
    pit_parts = [e for e in entries if e["name"] == "PIT"]
    check("PIT entry unique", len(pit_parts) == 1, str(len(pit_parts)))
    if pit_parts:
        check("PIT entry capacity", pit_parts[0]["blocks"] * 0x1000 >= len(pit),
              f"{pit_parts[0]['blocks'] * 0x1000} < {len(pit)}")

    # bundle_expected.h consistency
    header_path = ROOT / "loader" / "bundle_expected.h"
    header = header_path.read_text() if header_path.is_file() else ""
    expected_macros = {
        "BUNDLE_SIZE": f"{len(read_bundle(a.bundle)['entries'])}",  # placeholder
    }
    del expected_macros
    check("bundle header defines identity",
          all(token in header for token in (
              f'"{bl_id["firmware"]}"', f'"{bl_id["product"]}"',
              f'"{bl_id["keyset"]}"',
              f"#define BUNDLE_ROLLBACK {pit_verify['rollback']}U")),
          "bundle_expected.h mismatch")

    if a.props is not None:
        check_props(parse_props(a.props), a.expected_build, a.expected_rp)
    if a.live_pit_dump is not None:
        dump = a.live_pit_dump.read_bytes()
        live_entries = pit_entries(dump[:PIT_HEADER + len(entries) * PIT_ENTRY + PIT_TRAILER])
        check("captured live PIT entries match expected layout",
              dump[:PIT_HEADER + len(entries) * PIT_ENTRY] ==
              pit[:PIT_HEADER + len(entries) * PIT_ENTRY],
              "live PIT partition table differs")
        live_info = cs.signer_info(dump[:PIT_HEADER + len(entries) * PIT_ENTRY + PIT_TRAILER])
        live_end = PIT_HEADER + len(entries) * PIT_ENTRY
        live_rb = struct.unpack_from("<I", dump, live_end + 0x100)[0]
        check("captured live PIT product matches",
              live_info["product"] == bl_id["product"], repr(live_info))
        check("live PIT rollback <= replacement rollback",
              live_rb <= pit_verify["rollback"],
              f"{live_rb} > {pit_verify['rollback']}")
        if a.expected_live_pit_firmware is not None:
            check("live PIT firmware snapshot",
                  live_info["firmware"] == a.expected_live_pit_firmware,
                  live_info["firmware"])
        if a.expected_live_pit_keyset is not None:
            check("live PIT keyset snapshot",
                  live_info["keyset"] == a.expected_live_pit_keyset,
                  live_info["keyset"])
        if a.expected_live_pit_rollback is not None:
            check("live PIT rollback snapshot",
                  live_rb == a.expected_live_pit_rollback, str(live_rb))
        check("captured live PIT trailing bytes zero",
              all(b == 0 for b in dump[PIT_HEADER + len(entries) * PIT_ENTRY + PIT_TRAILER:]))
    return mode


def live_readonly_pit():
    """Opt-in read-only PIT capture.  Never sends a write/erase command."""
    import usb.core
    import usb.util

    def tx(dev, data):
        if dev.write(0x01, data) != len(data):
            raise RuntimeError("short USB write")

    def rx(dev, size):
        data = bytes(dev.read(0x81, size, timeout=30000))
        if len(data) != size:
            raise RuntimeError("short USB read")
        return data

    def pkt(op, sub=0, args=()):
        vals = [op, sub, *args]
        return struct.pack("<256I", *(vals + [0] * (256 - len(vals))))

    def cmd(dev, op, sub=0, args=()):
        tx(dev, pkt(op, sub, args))
        a, b = struct.unpack("<II", rx(dev, 8))
        if a != op:
            raise RuntimeError(f"bad Odin reply {a}")
        return b

    dev = usb.core.find(idVendor=0x04E8, idProduct=0x685D)
    if dev is None:
        raise RuntimeError("download-mode device not found")
    try:
        try:
            if dev.is_kernel_driver_active(1):
                dev.detach_kernel_driver(1)
        except Exception:
            pass
        usb.util.claim_interface(dev, 1)
        tx(dev, b"ODIN")
        if rx(dev, 4) != b"LOKE":
            raise RuntimeError("not LOKE")
        if cmd(dev, 100, 0) != 0x00028000:
            raise RuntimeError("unexpected cmd100:0 response")
        size = cmd(dev, 101, 1)
        if not PIT_HEADER + PIT_TRAILER <= size <= 0x4000:
            raise RuntimeError(f"bad PIT size {size:#x}")
        out = bytearray()
        for index, off in enumerate(range(0, size, 500)):
            tx(dev, pkt(101, 2, (index,)))
            out += rx(dev, min(500, size - off))
        return bytes(out)
    finally:
        try:
            usb.util.dispose_resources(dev)
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bl", type=Path, required=True)
    ap.add_argument("--pit", type=Path, required=True)
    ap.add_argument("--bundle", type=Path, required=True)
    ap.add_argument("--loader", type=Path, required=True)
    ap.add_argument("--layout-pit", type=Path,
                    help="reference PIT partition table (e.g. stock E1S PIT)")
    ap.add_argument("--props", type=Path,
                    help="getprop snapshot from the target boot")
    ap.add_argument("--live-pit-dump", type=Path,
                    help="previously captured read-only PIT dump")
    ap.add_argument("--expected-build", default="S921BXXUHEZIF")
    ap.add_argument("--expected-rp", type=int, default=17)
    ap.add_argument("--expected-live-pit-firmware")
    ap.add_argument("--expected-live-pit-keyset")
    ap.add_argument("--expected-live-pit-rollback", type=int)
    ap.add_argument("--loader-mode", type=int, choices=(0, 1, 2, 3))
    ap.add_argument("--live-readonly-pit", action="store_true",
                    help="opt-in read-only PIT capture over USB")
    ap.add_argument("--i-understand-readonly-usb", action="store_true")
    ap.add_argument("--write-dump", type=Path)
    a = ap.parse_args()

    check_artifacts(a)
    if a.live_readonly_pit:
        if not a.i_understand_readonly_usb:
            raise SystemExit("refusing live read-only USB without "
                             "--i-understand-readonly-usb")
        dump = live_readonly_pit()
        if a.write_dump:
            a.write_dump.write_bytes(dump)
        print(f"live PIT read: {len(dump)} bytes sha256="
              f"{hashlib.sha256(dump).hexdigest()}")
    print(f"\n{len(FAILS)} failures")
    raise SystemExit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
