#!/usr/bin/env python3
"""Host-side LOKE/Odin transport for the s5e9945 data-pointer v2 stream.

Safe by default: without --execute this only validates the rebuilt manifest
and prints the packet/data/chunk plan; it never imports or opens USB.

Live execution is explicitly gated:
  --execute --i-understand-usb-write
and apply/fuse mode additionally requires --i-understand-fuse.  The Stage 2
read-only OTP probe is --mode otp (LOADER_MODE=3).

The plan is:
  * handshake ODIN/LOKE, cmd100:0 (expected 0x00028000), cmd100:2;
  * static-NC staging pre-phase (no commit): cmd102:0, cmd102:2(0x2000001),
    then 0x2020000 bytes of loader+bundle payload in 0x20000 chunks (one
    8-byte reply per chunk); this selects LK's static destination
    0x880010000 without creating a worker job;
  * switch cmd102 mode (5 = LZ4-block linear job, 0 = mode-0 job);
  * linear mode-5 prefill jobs: cmd102:6(declared), LZ4-block payload in
    0x20000 chunks, commit cmd102:7(0, output_len, 0, BOOT dev, BOOT id, 0);
  * mode-0 skip jobs: PARAM stage with cmd102:2(0x20000), 0x20000 zero
    bytes, commit cmd102:7(0, skip_len, 0, PARAM dev, PARAM id, 0);
  * final mode-0 trigger job: BOOT stage with cmd102:2(0x20000), 8-byte
    loader address padded to 0x20000, commit cmd102:7(0, 8, 0, BOOT dev,
    BOOT id, 0).  Every job has last=0; the trigger callback pointer is
    overwritten by this exact 8-byte linear write.
"""
import argparse
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "emu"))
import offsets  # noqa: E402
from payload_stream import (CHUNK, LK_CHAIN_TRIGGER_LENGTH,  # noqa: E402
                            PayloadStream, READ_PROBE_BLOCK,
                            READ_PROBE_LENGTH, SKIP_PARTITION,
                            STAGE_PTE_LENGTH, STAGE_PTE_RO)

PIT_MAGIC = 0x12349876
PIT_ENTRY = 0x84


def parse_pit(data):
    if len(data) < 0x1C or struct.unpack_from("<I", data)[0] != PIT_MAGIC:
        raise ValueError("bad PIT")
    count = struct.unpack_from("<I", data, 4)[0]
    if not 0 < count <= 128 or 0x1C + count * PIT_ENTRY > len(data):
        raise ValueError("bad PIT count/layout")
    parts = {}
    for index in range(count):
        raw = data[0x1C + index * PIT_ENTRY:
                   0x1C + (index + 1) * PIT_ENTRY]
        words = struct.unpack_from("<9I", raw)
        name = raw[0x24:0x44].split(b"\0", 1)[0].decode("ascii",
                                                         "replace")
        file_name = raw[0x44:0x64].split(b"\0", 1)[0].decode("ascii",
                                                             "replace")
        parts[name] = {
            "binary_type": words[0], "device": words[1],
            "identifier": words[2], "name": name, "file": file_name,
        }
    return parts


def require_partition(parts, name, empty_file=False):
    try:
        part = parts[name]
    except KeyError:
        raise ValueError(f"PIT missing partition {name!r}")
    if empty_file:
        if part["binary_type"] != 0 or part["file"] != "":
            raise ValueError(
                f"partition {name!r} is not an empty-filename type-0 entry")
    return part["device"], part["identifier"]


def detect_loader_mode(data):
    smc = data.count(struct.pack("<I", 0xD4000003))
    # Mode 3's "OTP PROBE OK" also contains "PROBE OK"; test it first.
    if b"FLASH DONE\0" in data:
        return 2, smc
    if b"OTP PROBE OK\0" in data:
        return 3, smc
    if b"VERIFY OK\0" in data:
        return 1, smc
    if b"STAGE1A OK\0" in data:
        return 4, smc
    if b"PROBE OK\0" in data:
        return 0, smc
    raise ValueError("unknown loader mode in binary")


def build_plan(stream, parts, chunk=CHUNK, include_trigger=True):
    """Return (steps, stats).  No hardware or network I/O."""
    steps = []
    stats = {"jobs": 0, "linear_jobs": 0, "skip_jobs": 0,
             "pte_jobs": 0, "trigger_jobs": 0, "commands": 0, "chunks": 0,
             "wire_bytes": 0, "mode_switches": 0,
             "stage_bytes": 0, "stage_declare_size": 0}
    mode = None
    boot_dev, boot_id = require_partition(parts, "BOOT")
    skip_dev, skip_id = require_partition(parts, SKIP_PARTITION,
                                          empty_file=True)

    # Static-NC staging pre-phase.  No cmd102:7 commit is sent: the receive
    # session completes on its own and leaves the staged bytes in NC RAM.
    stage = stream.stage_payload()
    if (len(stage) != offsets.STAGE_TRANSFER_SIZE or
            len(stage) % chunk or
            offsets.STAGE_DECLARE_SIZE < 0x2000001):
        raise ValueError("bad static staging geometry")
    steps.append(("cmd", 102, 0, ()))
    stats["mode_switches"] += 1
    mode = 0
    steps.append(("cmd", 102, 2, (offsets.STAGE_DECLARE_SIZE,)))
    steps.append(("data", stage, chunk))
    stats["stage_bytes"] = len(stage)
    stats["stage_declare_size"] = offsets.STAGE_DECLARE_SIZE

    for job in stream.jobs():
        if job["kind"] == "trigger" and not include_trigger:
            continue
        stats["jobs"] += 1
        jmode = job["mode"]
        if jmode not in (0, 5):
            raise ValueError(f"unexpected job mode {jmode}")
        if mode != jmode:
            steps.append(("cmd", 102, jmode, ()))
            stats["mode_switches"] += 1
            mode = jmode
        enc = stream.encode_job(job)
        declared = enc["declared"]
        if jmode == 0:
            stage = enc["stage_data"]
            stage_size = job["stage_size"]
            if stage_size % chunk or len(stage) != stage_size:
                raise ValueError(
                    f"job {job['index']} stage not chunk aligned")
            steps.append(("cmd", 102, 2, (stage_size,)))
            steps.append(("data", stage, chunk))
            if job["kind"] == "skip":
                dev, ident = skip_dev, skip_id
                stats["skip_jobs"] += 1
            elif job["kind"] == "pagetable":
                dev, ident = boot_dev, boot_id
                if job["length"] != STAGE_PTE_LENGTH or job["last"] != 0:
                    raise ValueError("bad page-table job geometry")
                if not stage.startswith(struct.pack("<Q", STAGE_PTE_RO)):
                    raise ValueError(
                        "page-table stage does not encode the RO descriptor")
                stats["pte_jobs"] += 1
            elif job["kind"] == "trigger":
                dev, ident = boot_dev, boot_id
                if stream.lk_chain:
                    expected_length = LK_CHAIN_TRIGGER_LENGTH
                    expected_prefix = stream.lk_chain_block()
                elif stream.read_probe:
                    expected_length = READ_PROBE_LENGTH
                    expected_prefix = stream.read_probe_block()
                else:
                    expected_length = 8
                    expected_prefix = struct.pack(
                        "<Q", stream.callback_value)
                if job["length"] != expected_length or job["last"] != 0:
                    raise ValueError("bad trigger job geometry")
                if not stage.startswith(expected_prefix):
                    raise ValueError(
                        "trigger stage does not encode expected payload")
                stats["trigger_jobs"] += 1
            else:
                raise ValueError(f"unexpected mode-0 job {job['kind']}")
            steps.append(("cmd", 102, 7,
                          (0, job["length"], 0, dev, ident, job["last"])))
        else:
            payload = enc["payload"]
            if len(payload) != declared or declared % chunk:
                raise ValueError(
                    f"job {job['index']} payload not chunk aligned")
            steps.append(("cmd", 102, 6, (declared,)))
            steps.append(("data", payload, chunk))
            steps.append(("cmd", 102, 7,
                          (0, job["length"], 0, boot_dev, boot_id,
                           job["last"])))
            stats["linear_jobs"] += 1
    # Compute counters from the concrete plan.
    stats["commands"] = sum(1 for step in steps if step[0] == "cmd")
    stats["chunks"] = sum(
        len(step[1]) // step[2] for step in steps if step[0] == "data")
    stats["wire_bytes"] = sum(
        len(step[1]) for step in steps if step[0] == "data")
    if stats["skip_jobs"] != len(stream.manifest()["skips"]):
        raise ValueError("skip job count mismatch")
    if stats["pte_jobs"] != (1 if stream.readonly_stage else 0):
        raise ValueError("page-table job count mismatch")
    if include_trigger:
        if stats["trigger_jobs"] != 1:
            raise ValueError("plan must contain exactly one trigger job")
        if not steps or steps[-1][0] != "cmd" or steps[-1][1:3] != (102, 7):
            raise ValueError("plan must end with the trigger commit")
        if stream.lk_chain:
            expected_trigger_length = LK_CHAIN_TRIGGER_LENGTH
        elif stream.read_probe:
            expected_trigger_length = READ_PROBE_LENGTH
        else:
            expected_trigger_length = 8
        if (steps[-1][3][-1] != 0 or
                steps[-1][3][1] != expected_trigger_length):
            raise ValueError("last commit is not the expected last=0 trigger")
    else:
        if stats["trigger_jobs"] != 0:
            raise ValueError("no-trigger plan must not contain a trigger")
        if not steps or steps[-1][0] != "cmd" or steps[-1][1:3] != (102, 7):
            raise ValueError("no-trigger plan must end with a skip commit")
        if steps[-1][3][-1] != 0:
            raise ValueError("no-trigger final skip is not last=0")
    if stats["skip_jobs"] > 4:
        raise ValueError("more than four skip jobs exceed parallel/request ring")
    if any(step[0] == "cmd" and step[1] == 102 and step[2] == 7 and
           step[3][-1] != 0 for step in steps):
        raise ValueError("unexpected last=1 job in data-pointer plan")
    return steps, stats


def pkt(op, sub=0, args=()):
    vals = [op, sub, *args]
    if len(vals) > 256:
        raise ValueError("packet too large")
    return struct.pack("<256I", *(vals + [0] * (256 - len(vals))))


class UsbLink:
    def __init__(self, timeout_ms=30000):
        import usb.core
        import usb.util
        self.usb = usb
        self.timeout_ms = timeout_ms
        self.dev = usb.core.find(idVendor=0x04E8, idProduct=0x685D)
        if self.dev is None:
            raise RuntimeError("download-mode device not found")
        try:
            if self.dev.is_kernel_driver_active(1):
                self.dev.detach_kernel_driver(1)
        except Exception:
            pass
        usb.util.claim_interface(self.dev, 1)

    def close(self):
        try:
            self.usb.util.dispose_resources(self.dev)
        except Exception:
            pass

    def tx(self, data):
        if self.dev.write(0x01, data, timeout=self.timeout_ms) != len(data):
            raise RuntimeError("short USB write")

    def rx(self, size):
        data = bytes(self.dev.read(0x81, size, timeout=self.timeout_ms))
        if len(data) != size:
            raise RuntimeError(f"short USB read {len(data):#x}/{size:#x}")
        return data

    def cmd(self, op, sub=0, args=()):
        self.tx(pkt(op, sub, args))
        req, ret = struct.unpack("<II", self.rx(8))
        if req != op:
            raise RuntimeError(f"bad Odin reply op={req} expected={op}")
        return ret

    def handshake(self):
        self.tx(b"ODIN")
        if self.rx(4) != b"LOKE":
            raise RuntimeError("device did not reply LOKE")
        ret = self.cmd(100, 0)
        if ret != 0x00028000:
            raise RuntimeError(f"unexpected cmd100:0 reply {ret:#x}")
        self.cmd(100, 2, (0x7FFFFFFF,))


def execute_plan(link, steps, chunk):
    for step in steps:
        if step[0] == "cmd":
            _, op, sub, args = step
            link.cmd(op, sub, args)
        elif step[0] == "data":
            _, payload, _ = step
            for off in range(0, len(payload), chunk):
                link.tx(payload[off:off + chunk])
                link.rx(8)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--lk", type=Path, required=True)
    ap.add_argument("--loader", type=Path, required=True)
    ap.add_argument("--bundle", type=Path, required=True)
    ap.add_argument("--pit", type=Path, required=True,
                    help="PIT table whose BOOT/PARAM entries drive commits")
    ap.add_argument("--mode",
                    choices=("probe", "verify", "apply", "otp", "smoke"),
                    default="probe")
    ap.add_argument("--chunk", type=lambda s: int(s, 0), default=CHUNK)
    ap.add_argument("--settle-seconds", type=float, default=5.0)
    ap.add_argument("--omit-trigger", action="store_true",
                    help="smoke diagnostic: send jobs but omit final callback")
    ap.add_argument("--callback-address", type=lambda s: int(s, 0),
                    help="smoke diagnostic: override trigger callback target")
    ap.add_argument("--stage-readonly", action="store_true",
                    help="use the stream that rewrites the staging L2 "
                         "descriptor to EL1 RO before the trigger")
    ap.add_argument("--read-probe", action="store_true",
                    help="smoke diagnostic: stage a fake descriptor at "
                         "0x880010000 and trigger the original getter "
                         "against it (USB DMA landing test)")
    ap.add_argument("--read-probe-canary", type=lambda s: int(s, 0),
                    default=None,
                    help="override the read-probe descriptor canary")
    ap.add_argument("--lk-chain", action="store_true",
                    help="use the RO-PTE stream that invokes the LK-text "
                         "context-restore/TLBI/I-cache chain and erets to "
                         "the staged loader")
    ap.add_argument("--lk-chain-mmu-off", action="store_true",
                    help="use the no-PTE LK context chain that calls "
                         "mmu_disable and runs the staged loader with the "
                         "MMU off")
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--i-understand-usb-write", action="store_true")
    ap.add_argument("--i-understand-fuse", action="store_true")
    args = ap.parse_args()
    if args.omit_trigger and args.mode != "smoke":
        raise SystemExit("--omit-trigger is only supported with --mode smoke")
    if args.callback_address is not None and args.mode != "smoke":
        raise SystemExit(
            "--callback-address is only supported with --mode smoke")
    if args.omit_trigger and args.callback_address is not None:
        raise SystemExit(
            "--omit-trigger and --callback-address are mutually exclusive")
    if args.read_probe:
        if args.mode != "smoke":
            raise SystemExit("--read-probe is only supported with --mode smoke")
        if args.stage_readonly:
            raise SystemExit(
                "--read-probe and --stage-readonly are mutually exclusive")
        if args.callback_address is not None:
            raise SystemExit(
                "--read-probe and --callback-address are mutually exclusive")
    if args.read_probe_canary is not None and not args.read_probe:
        raise SystemExit("--read-probe-canary requires --read-probe")
    if args.lk_chain and args.lk_chain_mmu_off:
        raise SystemExit(
            "--lk-chain and --lk-chain-mmu-off are mutually exclusive")
    if args.lk_chain or args.lk_chain_mmu_off:
        if args.read_probe:
            raise SystemExit("--lk-chain and --read-probe are mutually exclusive")
        if args.callback_address is not None:
            raise SystemExit(
                "--lk-chain and --callback-address are mutually exclusive")
        if args.stage_readonly:
            raise SystemExit(
                "--lk-chain and --stage-readonly are mutually exclusive")

    stream_kwargs = {}
    if args.read_probe_canary is not None:
        stream_kwargs["read_probe_canary"] = args.read_probe_canary
    stream = PayloadStream(args.lk, args.loader, args.bundle,
                           callback_value=args.callback_address,
                           readonly_stage=args.stage_readonly,
                           read_probe=args.read_probe,
                           lk_chain=args.lk_chain,
                           lk_chain_mmu_off=args.lk_chain_mmu_off,
                           **stream_kwargs)
    manifest = stream.manifest()
    given = json.loads(args.manifest.read_text())
    if given != manifest:
        raise SystemExit("manifest does not match rebuilt stream")
    loader_mode, smc = detect_loader_mode(args.loader.read_bytes())
    expected_mode = {"probe": 0, "verify": 1, "apply": 2, "otp": 3,
                     "smoke": 4}[args.mode]
    if loader_mode != expected_mode:
        raise SystemExit(f"loader is mode {loader_mode}, requested {args.mode}")
    if loader_mode in (0, 1, 4) and smc:
        raise SystemExit("fuse-free loader unexpectedly contains SMC")
    if loader_mode == 2 and smc != 1:
        raise SystemExit("apply loader must contain exactly one SMC")
    if loader_mode == 3 and smc != 1:
        raise SystemExit("OTP probe loader must contain exactly one SMC")
    if loader_mode == 3 and (
            b"KEY FUSED\0" in args.loader.read_bytes() or
            b"FLASH DONE\0" in args.loader.read_bytes()):
        raise SystemExit("OTP probe loader contains fuse/flash markers")
    if loader_mode == 4 and (
            b"KEY FUSED\0" in args.loader.read_bytes() or
            b"FLASH DONE\0" in args.loader.read_bytes()):
        raise SystemExit("smoke loader contains fuse/flash markers")

    parts = parse_pit(args.pit.read_bytes())
    steps, stats = build_plan(stream, parts, args.chunk,
                              include_trigger=not args.omit_trigger)
    print(f"manifest ok: jobs={stats['jobs']} "
          f"(linear={stats['linear_jobs']} skips={stats['skip_jobs']} "
          f"pte={stats['pte_jobs']} trigger={stats['trigger_jobs']}) "
          f"commands={stats['commands']} chunks={stats['chunks']} "
          f"wire_bytes={stats['wire_bytes']:#x} "
          f"stage_readonly={stream.readonly_stage} "
          f"read_probe={stream.read_probe} "
          f"lk_chain={stream.lk_chain} "
          f"lk_chain_mmu_off={stream.lk_chain_mmu_off} "
          f"loader_mode={loader_mode}")

    if not args.execute:
        print("dry-run only: no USB imported or opened")
        return
    if not args.i_understand_usb_write:
        raise SystemExit("refusing USB writes without --i-understand-usb-write")
    if args.mode == "apply" and not args.i_understand_fuse:
        raise SystemExit("refusing apply without --i-understand-fuse")

    link = UsbLink()
    try:
        link.handshake()
        print("handshake ok; sending plan", flush=True)
        execute_plan(link, steps, args.chunk)
        if args.omit_trigger:
            print(f"jobs sent without callback trigger; waiting "
                  f"{args.settle_seconds:g}s and observing device",
                  flush=True)
        else:
            print(f"final trigger sent; waiting {args.settle_seconds:g}s "
                  "and observing device screen", flush=True)
        time.sleep(max(0.0, args.settle_seconds))
    finally:
        link.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(f"error: {exc}")
