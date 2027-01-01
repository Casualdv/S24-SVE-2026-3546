#!/usr/bin/env python3
"""Offline tests for the carveout-skip and data-pointer takeover stream."""
import argparse
import random
import struct
import sys
from pathlib import Path

import lz4.block

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "emu"))
sys.path.insert(0, str(ROOT))
import offsets  # noqa: E402
import payload_stream as ps  # noqa: E402
import transport_v2  # noqa: E402
from cmd102_harness import (  # noqa: E402
    Cmd102Harness, DATA_ADDR, PIT_COUNT, PIT_ENTRIES, PIT_ENTRY_SIZE,
    SCRATCH, LK_BASE, P_ARMED, P_DEST_CUR, G_DECLARED_SIZE, G_MODE_FLAG,
)
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
    UC_ARM64_REG_X23, UC_ARM64_REG_X30,
)

FAILS = []


def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" +
          (f"  {detail}" if not cond else ""))
    if not cond:
        FAILS.append(name)


def pit_entry_addr(h, name):
    count = h.u32(PIT_COUNT)
    for index in range(count):
        base = PIT_ENTRIES + index * PIT_ENTRY_SIZE
        ent = bytes(h.uc.mem_read(base, PIT_ENTRY_SIZE))
        if ent[0x24:0x44].split(b"\0", 1)[0] == name.encode():
            return base, base + 0x24, ent
    raise KeyError(name)


def decode_linear_job(data, job):
    total = job["length"]
    blocks = (total + 0x100000 - 1) // 0x100000
    pos = 0
    out = bytearray()
    for index in range(blocks):
        header = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        length = header & 0x7FFFFFFF
        block = data[pos:pos + length]
        pos += length
        if header & 0x80000000:
            out += block
        else:
            if job["last"] and index == blocks - 1:
                rem = total % 0x100000
                cap = rem if rem else 0x100000
            else:
                cap = 0x100000
            out += lz4.block.decompress(block, uncompressed_size=cap)
    return bytes(out)


def new_worker(args):
    h = Cmd102Harness(args.lk, args.pit)
    h.seed_v3smp()
    h.seed_parallel_v3smp()
    h.init_odin_session()
    h._legacy_getbuf = False
    h.boot_v3_worker()
    return h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lk", type=Path, required=True)
    ap.add_argument("--pit", type=Path, required=True)
    ap.add_argument("--loader", type=Path, default=ROOT / "loader.bin")
    ap.add_argument("--bundle", type=Path, default=ROOT / "loader" / "bundle.bin")
    args = ap.parse_args()

    # 1. PARAM (empty filename in PIT) is rejected before block I/O.
    h = Cmd102Harness(args.lk, args.pit)
    base, name_addr, ent = pit_entry_addr(h, "PARAM")
    check("PARAM PIT entry has empty filename",
          struct.unpack_from("<I", ent, 0)[0] == 0 and
          ent[0x44:0x64].split(b"\0", 1)[0] == b"")
    block_hits = []
    for target in (0x50EF4, 0x510F0):
        h.uc.hook_add(
            UC_HOOK_CODE,
            lambda uc, addr, size, user_data: block_hits.append(addr),
            begin=LK_BASE + target, end=LK_BASE + target,
        )
    res = h.call_addr(0x8F66C, x0=name_addr, x1=SCRATCH + 0x20000,
                      x2=0x1000, x3=0)
    signed = struct.unpack("<i", struct.pack("<I", res))[0]
    check("pit_flash_binary rejects PARAM with -0x7e", signed == -0x7E,
          hex(res))
    check("PARAM rejection performs no block I/O", not block_hits,
          repr(block_hits))
    check("PARAM rejection logged no-filename",
          any("No Filename exist" in (e[1] or "")
              for e in h.events if e[0] == "log"), repr(h.events))

    # 2. Worker non-compressed normal-path skip advances accumulated total.
    h = new_worker(args)
    dev, ident = h.partition("PARAM")
    skip_len = 0x200000
    h.odin_command(102, 0)                       # non-compressed mode
    stage = 0x20000
    h.odin_command(102, 2, (stage,))
    h.stage_receive(bytes(stage))
    h.odin_command(102, 7, (0, skip_len, 0, dev, ident, 0))
    check("skip job enqueued", len(h.request_queue) == 1)
    job = h.request_queue[0]
    check("skip job is non-compressed PARAM",
          job[:32].split(b"\0", 1)[0] == b"PARAM" and
          struct.unpack_from("<I", job, 0x38)[0] == 0 and
          struct.unpack_from("<Q", job, 0x28)[0] == skip_len)
    h.send_result = 0xFFFFFF82                # model DN_FAIL_NO_FILENAME
    h.events = []
    h.step_v3_worker(count=50_000_000)
    sent = [e for e in h.events if e[0] == "sendpkt"]
    check("skip job called sendpkt with parallel buffer",
          len(sent) == 1 and sent[0][2] == 0xD1800000 and
          sent[0][3] == skip_len and sent[0][4] == 0, repr(sent))
    check("error path returned to worker loop",
          any(e[0] == "worker_stop" for e in h.events), repr(h.events))
    check("parallel ring consumed one slot", h.u32(0xF4F3178C) == 1)

    # A following mode-0 BOOT job is a linear last=0 write (no sendpkt) and
    # calls the callback after writing its exact length.
    dev_boot, ident_boot = h.partition("BOOT")
    pattern = bytes(range(256)) * 16
    h.odin_command(102, 2, (stage,))
    h.stage_receive(pattern + bytes(stage - len(pattern)))
    h.odin_command(102, 7, (0, len(pattern), 0, dev_boot, ident_boot, 0))
    h.events = []
    h.step_v3_worker(count=20_000_000)
    got = bytes(h.uc.mem_read(0xC8000000 + skip_len, len(pattern)))
    check("exact mode-0 linear write lands at base + skip length",
          got == pattern)
    check("mode-0 linear last=0 does not call sendpkt",
          not any(e[0] == "sendpkt" for e in h.events), repr(h.events))

    # 3. Exact callback-slot write triggers the callback target from BSS.
    h = new_worker(args)
    callback_total = offsets.CALLBACK_SLOT - 0xC8000000
    h.uc.context_restore(h.worker_ctx)
    h.uc.reg_write(UC_ARM64_REG_X23, callback_total)
    h.worker_ctx = h.uc.context_save()
    hits = []

    def sentinel(uc, address, size, user_data):
        hits.append(address)
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

    h.uc.hook_add(UC_HOOK_CODE, sentinel,
                  begin=offsets.CODE_ADDR, end=offsets.CODE_ADDR)
    dev_boot, ident_boot = h.partition("BOOT")
    h.odin_command(102, 0)
    h.odin_command(102, 2, (stage,))
    data = struct.pack("<Q", offsets.CODE_ADDR) + bytes(stage - 8)
    h.stage_receive(data)
    h.odin_command(102, 7, (0, 8, 0, dev_boot, ident_boot, 0))
    h.events = []
    h.step_v3_worker(count=20_000_000)
    check("trigger job writes loader address to callback slot",
          h.u64(offsets.CALLBACK_SLOT) == offsets.CODE_ADDR,
          hex(h.u64(offsets.CALLBACK_SLOT)))
    check("worker calls callback loaded from BSS", hits == [offsets.CODE_ADDR],
          repr(hits))
    check("trigger job does not call sendpkt",
          not any(e[0] == "sendpkt" for e in h.events), repr(h.events))

    # 4. Real worker decodes a mixed raw/LZ4 non-last 1 MiB-aligned job.
    h = new_worker(args)
    rng = random.Random(123)
    data = rng.randbytes(0x100000) + bytes(0x100000)
    stream = ps.encode_lz4_job(data, last=0)
    payload, declared = ps.pad_usb_chunk(stream)
    src = 0x8E1000000
    h.map_region(src, len(payload))
    h.uc.mem_write(src, payload)
    job = bytearray(0x40)
    job[:4] = b"BOOT"
    struct.pack_into("<Q", job, 0x20, src)
    struct.pack_into("<Q", job, 0x28, declared)
    struct.pack_into("<I", job, 0x30, 0)
    struct.pack_into("<I", job, 0x38, 1)
    struct.pack_into("<I", job, 0x3C, len(data))
    h.request_queue.append(bytes(job))
    h.events = []
    h.step_v3_worker(count=200_000_000)
    out = bytes(h.uc.mem_read(0xC8000000, len(data)))
    check("worker decodes mixed raw/LZ4 non-last terminal block", out == data)

    # 5. Static-NC staging pre-phase: declared >= 0x2000001 selects the
    # static destination 0x880010000, completes without commit, and preserves
    # staged bytes across the next small transfer arm.
    h = new_worker(args)
    h.odin_command(102, 0)
    h.odin_command(102, 2, (offsets.STAGE_DECLARE_SIZE,))
    check("static staging selects 0x880010000",
          h.u32(P_ARMED) == 1 and
          h.u64(P_DEST_CUR) == offsets.STAGE_ADDRESS and
          h.u32(G_DECLARED_SIZE) == offsets.STAGE_DECLARE_SIZE and
          h.u32(G_MODE_FLAG) == 0,
          f"dest={h.u64(P_DEST_CUR):#x} armed={h.u32(P_ARMED)}")
    marker = b"STATIC-STAGE-OK\0"
    loader_marker = b"STATIC-LOADER-AT-0x100\0"
    bundle_marker = b"STATIC-BUNDLE-AT-0x10000\0"
    data = bytearray(offsets.STAGE_TRANSFER_SIZE)
    data[:len(marker)] = marker
    data[offsets.STAGE_LOADER_OFFSET:
         offsets.STAGE_LOADER_OFFSET + len(loader_marker)] = loader_marker
    data[offsets.STAGE_BUNDLE_OFFSET:
         offsets.STAGE_BUNDLE_OFFSET + len(bundle_marker)] = bundle_marker
    h.stage_receive(bytes(data))
    preserved = bytes(h.uc.mem_read(offsets.STAGE_ADDRESS, len(marker)))
    loader_got = bytes(h.uc.mem_read(
        offsets.STAGE_ADDRESS + offsets.STAGE_LOADER_OFFSET,
        len(loader_marker)))
    bundle_got = bytes(h.uc.mem_read(
        offsets.STAGE_ADDRESS + offsets.STAGE_BUNDLE_OFFSET,
        len(bundle_marker)))
    check("static staging completes without commit",
          h.u32(P_ARMED) == 0 and
          preserved == marker and loader_got == loader_marker and
          bundle_got == bundle_marker,
          f"armed={h.u32(P_ARMED)} marker={preserved!r} "
          f"loader={loader_got!r} bundle={bundle_got!r}")
    h.odin_command(102, 2, (0x20000,))
    check("small transfer follows static staging intact",
          h.u32(P_ARMED) == 1 and
          h.u64(P_DEST_CUR) == 0x890010000 and
          bytes(h.uc.mem_read(offsets.STAGE_ADDRESS, len(marker))) ==
          marker and
          bytes(h.uc.mem_read(
              offsets.STAGE_ADDRESS + offsets.STAGE_LOADER_OFFSET,
              len(loader_marker))) == loader_marker)

    # 6. Final static-NC schedule and all payloads round-trip.
    stream = ps.PayloadStream(args.lk, args.loader, args.bundle)
    manifest = stream.manifest()
    jobs = manifest["jobs"]
    skips = [j for j in jobs if j["kind"] == "skip"]
    triggers = [j for j in jobs if j["kind"] == "trigger"]
    check("stream total/job counts",
          manifest["total_length"] == 0x2CF318F8 and
          len(jobs) == 16 and len(skips) == 2 and len(triggers) == 1 and
          all(j["last"] == 0 for j in jobs),
          f"{manifest['total_length']:#x} jobs={len(jobs)} "
          f"skips={len(skips)}")
    check("static-NC loader/profile values",
          offsets.CODE_ADDR == 0x880010100 and
          offsets.STAGE_ADDRESS == 0x880010000 and
          offsets.BUNDLE_ADDRESS == 0x880020000 and
          offsets.CODE_MAX == 0xF000 and
          len(stream.loader) <= offsets.CODE_MAX and
          offsets.CODE_ADDR + len(stream.loader) <= offsets.BUNDLE_ADDRESS and
          offsets.CALLBACK_SLOT == 0xF4F318F8)
    stage = stream.stage_payload()
    check("static staging payload layout",
          len(stage) == offsets.STAGE_TRANSFER_SIZE and
          stage[offsets.STAGE_LOADER_OFFSET:
                offsets.STAGE_LOADER_OFFSET + len(stream.loader)] ==
          stream.loader and
          stage[offsets.STAGE_BUNDLE_OFFSET:
                offsets.STAGE_BUNDLE_OFFSET + len(stream.bundle)] ==
          stream.bundle and
          not any(stage[offsets.STAGE_BUNDLE_OFFSET + len(stream.bundle):]) and
          manifest["stage_sha256"] ==
          __import__("hashlib").sha256(stage).hexdigest(),
          f"stage={len(stage):#x}")
    trigger_data = stream.job_data(triggers[0])
    check("trigger stage encodes loader address",
          len(trigger_data) == ps.SKIP_STAGE_SIZE and
          trigger_data[:8] == struct.pack("<Q", offsets.CODE_ADDR) and
          not any(trigger_data[8:]))
    check("two skips cover schedule safely",
          all(s["length"] > 0 and s["copy_dst_end"] < 0xE0000000 and
              s["copy_dst_end"] < 0xF4800000 for s in manifest["skips"]) and
          len(manifest["skips"]) == 2 and
          manifest["skips"][0]["from_addr"] == 0xDEC00000 and
          manifest["skips"][0]["to_addr"] == 0xED312000 and
          manifest["skips"][1]["from_addr"] == 0xED312000 and
          manifest["skips"][1]["to_addr"] == 0xF4F318F8,
          repr(manifest["skips"]))
    linear_ok = True
    for job in jobs:
        enc = stream.encode_job(job)
        if job["mode"] == 5:
            if decode_linear_job(enc["payload"], job) != stream.job_data(job):
                linear_ok = False
                break
            if enc["declared"] >= 0x2000001:
                linear_ok = False
                break
    check("all linear payloads decode to expected schedule data", linear_ok)

    parts = transport_v2.parse_pit(args.pit.read_bytes())
    steps, stats = transport_v2.build_plan(stream, parts)
    check("transport plan stats",
          stats["jobs"] == 16 and stats["linear_jobs"] == 13 and
          stats["skip_jobs"] == 2 and stats["trigger_jobs"] == 1 and
          stats["mode_switches"] == 3 and
          stats["stage_bytes"] == offsets.STAGE_TRANSFER_SIZE and
          stats["stage_declare_size"] == offsets.STAGE_DECLARE_SIZE and
          steps[0] == ("cmd", 102, 0, ()) and
          steps[1] == ("cmd", 102, 2, (offsets.STAGE_DECLARE_SIZE,)) and
          steps[2][0] == "data" and
          len(steps[2][1]) == offsets.STAGE_TRANSFER_SIZE and
          steps[-1][0:3] == ("cmd", 102, 7) and
          steps[-1][3][1] == 8 and steps[-1][3][-1] == 0,
          repr(stats))

    # 7. Optional RO-PTE stream: writes 0x880000781 to the staging L2 block
    # descriptor before the trigger so SCTLR_EL1.WXN cannot force it XN.
    ro = ps.PayloadStream(args.lk, args.loader, args.bundle,
                          readonly_stage=True)
    ro_manifest = ro.manifest()
    ro_jobs = ro_manifest["jobs"]
    ro_skips = [j for j in ro_jobs if j["kind"] == "skip"]
    ro_pte = [j for j in ro_jobs if j["kind"] == "pagetable"]
    ro_triggers = [j for j in ro_jobs if j["kind"] == "trigger"]
    check("RO-PTE stream shape",
          ro_manifest["stage_readonly"] is True and
          ro_manifest["total_length"] == 0x2CF318F8 and
          len(ro_jobs) == 18 and len(ro_skips) == 3 and
          len(ro_pte) == 1 and len(ro_triggers) == 1,
          f"jobs={len(ro_jobs)} skips={len(ro_skips)} pte={len(ro_pte)}")
    check("RO-PTE schedule addresses",
          ro_skips[0]["addr"] == 0xDEC00000 and
          ro_skips[0]["length"] == 0xE712000 and
          ro_skips[1]["addr"] == 0xED312000 and
          ro_skips[1]["length"] == ps.STAGE_PTE_SLOT - 0xED312000 and
          ro_pte[0]["addr"] == ps.STAGE_PTE_SLOT and
          ro_pte[0]["length"] == 8 and
          ro_skips[2]["addr"] == ps.STAGE_PTE_SLOT + 8 and
          ro_skips[2]["length"] ==
          offsets.CALLBACK_SLOT - ps.STAGE_PTE_SLOT - 8 and
          ro_triggers[0]["addr"] == offsets.CALLBACK_SLOT and
          ro_manifest["skips"][1]["to_addr"] == ps.STAGE_PTE_SLOT and
          ro_manifest["skips"][2]["from_addr"] == ps.STAGE_PTE_SLOT + 8,
          repr(ro_manifest["skips"]))
    pte_stage = ro.job_data(ro_pte[0])
    check("RO-PTE job encodes RO descriptor",
          ps.STAGE_PTE_RW == 0x880000701 and
          ps.STAGE_PTE_RO == 0x880000781 and
          len(pte_stage) == ps.SKIP_STAGE_SIZE and
          pte_stage[:8] == struct.pack("<Q", ps.STAGE_PTE_RO) and
          not any(pte_stage[8:]))
    ro_steps, ro_stats = transport_v2.build_plan(ro, parts)
    check("RO-PTE transport plan",
          ro_stats["jobs"] == 18 and ro_stats["linear_jobs"] == 13 and
          ro_stats["skip_jobs"] == 3 and ro_stats["pte_jobs"] == 1 and
          ro_stats["trigger_jobs"] == 1 and
          ro_stats["mode_switches"] == 3 and
          ro_stats["commands"] == 40 and ro_stats["chunks"] == 275 and
          ro_steps[-1][0:3] == ("cmd", 102, 7) and
          ro_steps[-1][3][1] == 8 and ro_steps[-1][3][-1] == 0,
          repr(ro_stats))
    # Emulate the page-table write through the real worker.
    h = new_worker(args)
    h.uc.context_restore(h.worker_ctx)
    h.uc.reg_write(UC_ARM64_REG_X23, ps.STAGE_PTE_SLOT - ps.DEST_BASE)
    h.worker_ctx = h.uc.context_save()
    h.uc.mem_write(ps.STAGE_PTE_SLOT, b"\0" * 8)
    dev_boot, ident_boot = h.partition("BOOT")
    h.odin_command(102, 0)
    h.odin_command(102, 2, (ps.SKIP_STAGE_SIZE,))
    h.stage_receive(pte_stage)
    h.odin_command(102, 7, (0, 8, 0, dev_boot, ident_boot, 0))
    h.events = []
    h.step_v3_worker(count=20_000_000)
    check("worker writes RO descriptor to staging L2 slot",
          h.u64(ps.STAGE_PTE_SLOT) == ps.STAGE_PTE_RO,
          hex(h.u64(ps.STAGE_PTE_SLOT)))

    # 8. Read/DMA landing probe: classic 16-job schedule, fake descriptor at
    # 0x880010000 (+0x20 = canary 0x880010000), original getter retained in
    # the callback slot, descriptor-pointer slot pointed at the staged page.
    rp = ps.PayloadStream(args.lk, args.loader, args.bundle,
                          read_probe=True)
    rp_manifest = rp.manifest()
    rp_jobs = rp_manifest["jobs"]
    rp_trigger = [j for j in rp_jobs if j["kind"] == "trigger"]
    rp_stage = rp.stage_payload()
    rp_trigger_data = rp.job_data(rp_trigger[0])
    check("read-probe stream shape",
          rp_manifest["read_probe"] is True and
          rp_manifest["stage_readonly"] is False and
          len(rp_jobs) == 16 and len(rp_trigger) == 1 and
          rp_trigger[0]["length"] == ps.READ_PROBE_LENGTH and
          rp_manifest["trigger_length"] == ps.READ_PROBE_LENGTH and
          rp_manifest["read_probe_canary"] == offsets.STAGE_ADDRESS,
          f"jobs={len(rp_jobs)} trigger={rp_trigger}")
    check("read-probe stage carries fake descriptor canary",
          rp_stage[0x20:0x28] == struct.pack("<Q", offsets.STAGE_ADDRESS) and
          not any(rp_stage[:0x20]) and
          not any(rp_stage[0x28:ps.LOADER_OFFSET]) and
          rp_stage[ps.LOADER_OFFSET:
                   ps.LOADER_OFFSET + len(rp.loader)] == rp.loader)
    check("read-probe trigger restores getter and sets descriptor slot",
          rp_trigger_data[:32] == struct.pack(
              "<QQQQ", 0xF486E238, 0xF486E0EC, 0,
              offsets.STAGE_ADDRESS) and
          not any(rp_trigger_data[32:]))
    rp_steps, rp_stats = transport_v2.build_plan(rp, parts)
    check("read-probe transport plan",
          rp_stats["jobs"] == 16 and rp_stats["linear_jobs"] == 13 and
          rp_stats["skip_jobs"] == 2 and rp_stats["pte_jobs"] == 0 and
          rp_stats["trigger_jobs"] == 1 and
          rp_stats["commands"] == 36 and rp_stats["chunks"] == 273 and
          rp_steps[-1][0:3] == ("cmd", 102, 7) and
          rp_steps[-1][3][1] == ps.READ_PROBE_LENGTH and
          rp_steps[-1][3][-1] == 0,
          repr(rp_stats))
    # Emulate the landed case: getter reads +0x20 and returns the canary,
    # which selects the worker's clean static-buffer branch.
    h = new_worker(args)
    h.uc.mem_write(offsets.STAGE_ADDRESS, bytes(0x40))
    h.uc.mem_write(offsets.STAGE_ADDRESS + 0x20,
                   struct.pack("<Q", offsets.STAGE_ADDRESS))
    h.uc.context_restore(h.worker_ctx)
    h.uc.reg_write(UC_ARM64_REG_X23,
                   offsets.CALLBACK_SLOT - ps.DEST_BASE)
    h.worker_ctx = h.uc.context_save()
    dev_boot, ident_boot = h.partition("BOOT")
    h.odin_command(102, 0)
    h.odin_command(102, 2, (ps.SKIP_STAGE_SIZE,))
    h.stage_receive(rp_trigger_data)
    h.odin_command(102, 7, (0, ps.READ_PROBE_LENGTH, 0,
                            dev_boot, ident_boot, 0))
    h.events = []
    h.step_v3_worker(count=20_000_000)
    check("read-probe trigger preserves getter and repoints descriptor slot",
          h.u64(offsets.CALLBACK_SLOT) == 0xF486E238 and
          h.u64(0xF4F31910) == offsets.STAGE_ADDRESS,
          f"cb={h.u64(offsets.CALLBACK_SLOT):#x} "
          f"slot={h.u64(0xF4F31910):#x}")
    check("read-probe landed canary returns cleanly to worker loop",
          any(e[0] == "worker_stop" for e in h.events) and
          not any(e[0] == "log" and "Error" in str(e[1] or "")
                  for e in h.events),
          repr(h.events[-6:]))

    # 9. LK-text context chain: RO-PTE page, context-restore trampoline,
    # TLBI + I-cache invalidate, then eret to the staged loader.
    lc = ps.PayloadStream(args.lk, args.loader, args.bundle, lk_chain=True)
    lc_manifest = lc.manifest()
    lc_jobs = lc_manifest["jobs"]
    lc_trigger = [j for j in lc_jobs if j["kind"] == "trigger"]
    lc_stage = lc.stage_payload()
    lc_trigger_data = lc.job_data(lc_trigger[0])
    check("lk-chain stream shape",
          lc_manifest["lk_chain"] is True and
          lc_manifest["stage_readonly"] is True and
          lc_manifest["read_probe"] is False and
          lc_manifest["stage_readonly"] is True and
          len(lc_jobs) == 18 and len(lc_trigger) == 1 and
          lc_trigger[0]["length"] == ps.LK_CHAIN_TRIGGER_LENGTH and
          lc_manifest["trigger_length"] == ps.LK_CHAIN_TRIGGER_LENGTH and
          [j["kind"] for j in lc_jobs].count("pagetable") == 1 and
          lc_manifest["lk_chain_contexts"] ==
          list(ps.LK_CHAIN_CONTEXT_ADDRS) and
          lc_manifest["lk_chain_stack"] == ps.LK_CHAIN_STACK,
          f"jobs={len(lc_jobs)} trigger={lc_trigger}")
    contexts = []
    for off in ps.LK_CHAIN_CONTEXT_OFFSETS:
        contexts.append(lc_stage[off:off + ps.LK_CHAIN_CONTEXT_SIZE])
    p0, p1, p2 = ps.LK_CHAIN_CONTEXT_ADDRS
    def ctx_q(ctx, off):
        return struct.unpack_from("<Q", ctx, off)[0]
    check("lk-chain stage embeds three restore contexts",
          all(len(c) == ps.LK_CHAIN_CONTEXT_SIZE for c in contexts) and
          all(ctx_q(c, 0x48) == ps.CONTEXT_RESTORE for c in contexts) and
          ctx_q(contexts[0], 0xB8) == p1 and
          ctx_q(contexts[1], 0xB8) == p2 and
          ctx_q(contexts[2], 0xB8) == 0 and
          ctx_q(contexts[0], 0x100) == ps.TLBI_VMALLE1IS_HELPER and
          ctx_q(contexts[1], 0x100) == ps.IC_IALLU_HELPER and
          ctx_q(contexts[2], 0x100) == offsets.CODE_ADDR and
          ctx_q(contexts[0], 0xF0) == ps.LK_X0_BRIDGE and
          ctx_q(contexts[1], 0xF0) == ps.LK_X0_BRIDGE and
          ctx_q(contexts[2], 0xF0) == ps.LK_PARK_LOOP and
          all(ctx_q(c, 0xF8) == ps.LK_CHAIN_STACK for c in contexts) and
          all(ctx_q(c, 0x108) == ps.LK_CHAIN_SPSR for c in contexts),
          f"p0={p0:#x} p1={p1:#x} p2={p2:#x}")
    check("lk-chain stage keeps loader and bundle intact",
          lc_stage[ps.LOADER_OFFSET:
                   ps.LOADER_OFFSET + len(lc.loader)] == lc.loader and
          lc_stage[ps.BUNDLE_OFFSET:
                   ps.BUNDLE_OFFSET + len(lc.bundle)] == lc.bundle and
          ps.LOADER_OFFSET + len(lc.loader) <= ps.LK_CHAIN_CONTEXT_OFFSETS[0] and
          ps.LK_CHAIN_CONTEXT_OFFSETS[-1] + ps.LK_CHAIN_CONTEXT_SIZE <=
          ps.BUNDLE_OFFSET)
    check("lk-chain trigger installs restore callback and context ptr",
          lc_trigger_data[:32] == struct.pack(
              "<QQQQ", ps.CONTEXT_RESTORE, 0xF486E0EC, 0, p0) and
          not any(lc_trigger_data[32:]))
    lc_steps, lc_stats = transport_v2.build_plan(lc, parts)
    check("lk-chain transport plan",
          lc_stats["jobs"] == 18 and lc_stats["linear_jobs"] == 13 and
          lc_stats["skip_jobs"] == 3 and lc_stats["pte_jobs"] == 1 and
          lc_stats["trigger_jobs"] == 1 and
          lc_stats["commands"] == 40 and lc_stats["chunks"] == 275 and
          lc_stats["wire_bytes"] == 0x2260000 and
          lc_steps[-1][0:3] == ("cmd", 102, 7) and
          lc_steps[-1][3][1] == ps.LK_CHAIN_TRIGGER_LENGTH and
          lc_steps[-1][3][-1] == 0,
          repr(lc_stats))
    # Emulate the restore chain in Unicorn and stop at the loader entry.
    h = new_worker(args)
    for off, addr in zip(ps.LK_CHAIN_CONTEXT_OFFSETS,
                         ps.LK_CHAIN_CONTEXT_ADDRS):
        h.uc.mem_write(addr, lc_stage[off:off + ps.LK_CHAIN_CONTEXT_SIZE])
    chain_pcs = []
    def chain_hook(uc, address, size, user_data):
        chain_pcs.append(address)
        if address == offsets.CODE_ADDR:
            uc.emu_stop()
    chain_handle = h.uc.hook_add(UC_HOOK_CODE, chain_hook)
    h.uc.reg_write(UC_ARM64_REG_X0, p0)
    h.uc.reg_write(UC_ARM64_REG_X30, 0xDEADBEEF)
    try:
        h.uc.emu_start(ps.CONTEXT_RESTORE, 0, count=2000)
    finally:
        h.uc.hook_del(chain_handle)
    markers = [a for a in chain_pcs if a in (
        ps.CONTEXT_RESTORE, ps.TLBI_VMALLE1IS_HELPER, ps.IC_IALLU_HELPER,
        ps.LK_X0_BRIDGE, offsets.CODE_ADDR)]
    want = [ps.CONTEXT_RESTORE, ps.TLBI_VMALLE1IS_HELPER, ps.LK_X0_BRIDGE,
            ps.CONTEXT_RESTORE, ps.IC_IALLU_HELPER, ps.LK_X0_BRIDGE,
            ps.CONTEXT_RESTORE, offsets.CODE_ADDR]
    check("lk-chain restore/TLBI/IC sequence reaches loader",
          markers == want and
          h.uc.reg_read(UC_ARM64_REG_PC) == offsets.CODE_ADDR and
          h.uc.reg_read(UC_ARM64_REG_SP) == ps.LK_CHAIN_STACK and
          h.uc.reg_read(UC_ARM64_REG_X0) == 0xFFFFFFFFFFFFFFFF,
          f"markers={[hex(x) for x in markers]} "
          f"pc={h.uc.reg_read(UC_ARM64_REG_PC):#x} "
          f"sp={h.uc.reg_read(UC_ARM64_REG_SP):#x}")

    print(f"\n{len(FAILS)} failures")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
