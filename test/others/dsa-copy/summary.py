#!/usr/bin/env python3
"""Check DSA-Copy counters, then average full and incremental dumps separately."""

import argparse
import json
from collections import defaultdict
from statistics import mean

STAGES = "ABCDEFGHIJKLM"
SMAPS_COUNTS = ("smaps_targets", "smaps_used", "smaps_bytes")
SMAPS_TIMES = ("smaps_read", "smaps_net", "smaps_overlap", "smaps_wait")
SMAPS_METRICS = SMAPS_COUNTS + tuple(k + "_ns" for k in SMAPS_TIMES)
SMAPS_FIELDS = ("smaps_prefetch", "smaps_cpu") + SMAPS_METRICS
WORKER_COUNTS = ("blocks", "pages", "present", "parent", "runs")
SCAN_GROUP = ("host_scan", "scan_workers", "scan_active")
SCAN_COUNTS = ("scan_pools", "scan_started", "scan_serial_pages") + tuple("scan_" + k for k in WORKER_COUNTS)
SCAN_FIELDS = SCAN_GROUP + SCAN_COUNTS
EDGES = ("frozen", "entry", "ready", "submit", "thaw")
EDGE_COUNTS = ("range_pages", "regions", "pread_pages")
EARLY_COUNTS = ("covered", "reused", "rescan", "early_regions", "early_blocks", "unmatched", "unsafe",
                "full", "stopped", "early_error")
L2_COUNTS = ("l2_candidate_pages", "l2_hit_pages", "l2_unstable_pages")
EARLY_FIELDS = EARLY_COUNTS + ("early_cpu", "early_begin", "early_end", "reason",
                               "read_begin", "read_end", "net_begin", "net_end")


def check_scan(row):
    workers = row.get("scan_worker_stats", [])
    if not workers and not any(k in row for k in SCAN_FIELDS):
        return  # No evidence about host scanning in older logs.
    if any(k not in row or row[k] < 0 for k in SCAN_FIELDS):
        raise ValueError("missing or negative host scan counters")
    count, pools = row["scan_workers"], row["scan_pools"]
    if row["host_scan"] != int(count > 0) or count > 8:
        raise ValueError("invalid host scan configuration")
    if row["scan_started"] != count * pools or pools > row["scan_blocks"]:
        raise ValueError("inconsistent scan pool or thread count")
    # A worker index aggregates the same slot across address-space pools.
    if [w["index"] for w in workers] != list(range(count if pools else 0)):
        raise ValueError("duplicate or missing scan worker")
    if row["scan_active"] != sum(w["blocks"] > 0 for w in workers):
        raise ValueError("incorrect active worker count")
    for w in workers:
        if w["cpu"] < -1 or any(w[k] < 0 for k in WORKER_COUNTS):
            raise ValueError("invalid scan worker counters")
        if not w["runs"] <= w["present"] + w["parent"] <= w["pages"]:
            raise ValueError("invalid scan worker page counts")
        if w["blocks"] > w["pages"] or bool(w["blocks"]) != bool(w["pages"]):
            raise ValueError("invalid scan worker coverage")
    if any(row["scan_" + k] != sum(w[k] for w in workers) for k in WORKER_COUNTS):
        raise ValueError("scan totals differ from worker counters")
    if row["scan_present"] * 4096 > row["bytes"] or row["scan_parent"] * 4096 > row["parent_bytes"]:
        raise ValueError("worker pages exceed the image or parent references")


def check_smaps(row):
    if not any(k in row for k in SMAPS_FIELDS):
        return  # Older builds did not report the prefetch policy.
    if not all(k in row for k in SMAPS_FIELDS):
        raise ValueError("incomplete smaps prefetch record")
    if row["smaps_prefetch"] == 0:
        if row["smaps_cpu"] != -1 or any(row[k] for k in SMAPS_METRICS):
            raise ValueError("smaps activity with prefetch disabled")
        return
    if row["smaps_prefetch"] != 1 or row["smaps_cpu"] < 0:
        raise ValueError("invalid smaps prefetch mode or reader CPU")
    if not 0 < row["smaps_targets"] == row["smaps_used"] or row["smaps_bytes"] <= 0:
        raise ValueError("prefetched smaps not consumed for every target")
    max_overlap = min(row["smaps_read_ns"], row["smaps_net_ns"])
    if row["smaps_wait_ns"] < 0 or not 0 <= row["smaps_overlap_ns"] <= max_overlap:
        raise ValueError("invalid smaps prefetch timing")


PIPE_FIELDS = """dump_pid generation epoch image requested active reason trace resident host_cpu parasite_cpu
    scan_begin scan_end scan_close_end first_publish last_publish publish_count first_tasks first_bytes last_bytes blocks_after_start
    rpc_start parasite_ready first_submit capture_done sync_begin rpc_sync_end wait_host_ns wait_count
    max_wait_ns task_count bytes copy_wd submissions retries fault_resubmits""".split()
PIPE_KEY = ("dump_pid", "generation", "epoch")


INIT_EDGE = ("parasite_enter", "fd_received", "arena_mapped", "window_begin", "window_mapped")
WQ_EDGE = tuple(f"wq_{op}_end_{i}" for i in range(4) for op in ("open", "map"))
INIT_FIELDS = INIT_EDGE + WQ_EDGE + ("private_begin", "call_end", "fd_sent", "first_wait_ns")


def check_initialization(p, previous, wqs):
    early = p.get("init_early", 0)
    if not any(k in p for k in INIT_FIELDS + ("init_early", "host_ready_seen")):
        return  # Before the startup probes.
    if (any(k not in p for k in INIT_FIELDS) or early not in (0, 1) or
            ("init_early" in p) != ("host_ready_seen" in p)):
        raise ValueError("incomplete initialization trace")
    private, begin = p["private_begin"], p["scan_begin"]
    start, ready, seen = p["rpc_start"], p["parasite_ready"], p.get("host_ready_seen", 0)
    used = min(wqs, 4) * 2
    timeline = [start, *(p[k] for k in INIT_EDGE + WQ_EDGE[:used]), ready]
    if (not previous <= private <= begin or timeline != sorted(timeline) or
            any(p[k] for k in WQ_EDGE[used:]) or
            not start <= p["call_end"] <= p["fd_sent"] <= p["sync_begin"] or
            p["first_wait_ns"] > p["max_wait_ns"]):
        raise ValueError("invalid RPC startup edges")
    if early:
        if not (p["active"] and private <= start <= ready <= seen <= begin and p["fd_sent"] <= seen):
            raise ValueError("scan began before initialization")
    elif seen or p["first_wait_ns"]:
        raise ValueError("unexpected host ready observation or wait for the first prefix")


def check_stream(p, row):
    early = p.get("init_early", 0)
    first, last = p["first_publish"], p["last_publish"]
    begin, end = p["scan_begin"], p["scan_end"]
    if not (p["requested"] and not row["batch"] and p["reason"] == "streaming" and
            end <= last <= p["scan_close_end"] and
            p["max_wait_ns"] <= p["wait_host_ns"] <= p["rpc_sync_end"] - p["parasite_ready"] and
            (p["wait_count"] or not p["wait_host_ns"])):
        raise ValueError("invalid streaming publication")
    if not p["bytes"]:
        if not early or any(p[k] for k in ("publish_count", "first_publish", "first_bytes", "last_bytes",
                                           "first_tasks", "blocks_after_start")):
            raise ValueError("unexpected publication on empty image")
        return
    if not (0 < p["publish_count"] <= p["task_count"] and 0 < p["first_tasks"] <= p["task_count"] and
            p["first_tasks"] * 4096 <= p["first_bytes"] <= p["bytes"] and
            p["first_bytes"] % 4096 == p["last_bytes"] % 4096 == 0 and
            (p["publish_count"] == 1) == (p["first_bytes"] == p["bytes"]) and
            p["publish_count"] <= 1 + p["blocks_after_start"] and begin <= first <= p["first_submit"]):
        raise ValueError("invalid first capture prefix")
    if p["first_tasks"] < row["window"] and p["first_bytes"] < row["window"] * row["move_max"]:
        if not (early and first == last and p["publish_count"] == 1 and p["first_tasks"] == p["task_count"]
                and p["first_bytes"] == p["last_bytes"] == p["bytes"] and not p["blocks_after_start"]):
            raise ValueError("invalid below-threshold DONE")
    elif (first > end or p["first_bytes"] + p["last_bytes"] > p["bytes"] or
          (not early and not first <= p["rpc_start"] <= end)):
        raise ValueError("invalid threshold publication")


WINDOW_KEYS = ("windows", "batch_windows", "short_windows")
BAL_KEYS = ("bal_windows", "bal_changed", "bal_swaps", "bal_before", "bal_after")


def check_schedule(p, row, private):
    """Legacy records have no schedule. Fixed Batch may combine retries."""
    if "copy_sched" not in row:
        if "copy_sched" in p or any(k in p for k in WINDOW_KEYS + BAL_KEYS):
            raise ValueError("unpaired copy schedule")
        return
    sched = row["copy_sched"]
    if (sched not in (0, 1, 2) or (sched and row["batch"]) or p.get("copy_sched") != sched or
            not all(k in p for k in (*WINDOW_KEYS, "batch_wd"))):
        raise ValueError("invalid copy schedule")
    active = not private or p["active"]
    effective = sched if active else 0
    if effective == 2 and row["wqs"] != 4:
        effective = 1
    if private and p.get("copy_effective") != effective:
        raise ValueError("incorrect private strategy")
    n, grouped, short = (p[k] for k in WINDOW_KEYS)
    if sched == 2 or any(k in p for k in BAL_KEYS):
        if not all(k in p for k in BAL_KEYS):
            raise ValueError("missing balance counters")
        eligible, changed, swaps, before, after = (p[k] for k in BAL_KEYS)
        if not (0 <= changed <= eligible <= n and changed <= swaps <= 4 * changed and
                0 <= after <= before <= p["bytes"] and after >= eligible * 8192 and
                before % 4096 == after % 4096 == 0 and (eligible or not before) and
                (effective == 2 or not eligible) and (changed or before == after)):
            raise ValueError("invalid balance counters")
    w, s, g, r = (p[k] for k in ("copy_wd", "submissions", "batch_wd", "fault_resubmits"))
    if not (0 <= grouped <= n and 0 <= short <= n and 0 <= g <= s <= w and 0 <= r <= w):
        raise ValueError("invalid copy counter")
    if private:
        full = (n - short) * row["window"]
        if active and not full + short <= w - r <= full + short * (row["window"] - 1):
            raise ValueError("bad private window accounting")
        if not active and n:
            raise ValueError("serial RPC counted as streaming")
    if not row["batch"]:
        if ((not effective and (g or grouped)) or bool(grouped) != bool(g) or
                grouped > g or s - g < r or not 2*g <= w - s + g <= g * row["batch_max"]):
            raise ValueError("invalid dynamic batches")
    elif grouped or not 2*g <= w - s + g <= g * row["batch_max"]:
        raise ValueError("invalid fixed batches")


def check_pipeline(row):
    images = row["pipeline"]
    if len(images) != row.get("pipeline_images", len(images)) or not images:
        raise ValueError("missing private capture record")
    previous = row["entry"]
    seen = set()
    for p in images:
        if not all(k in p for k in PIPE_FIELDS) or any(v < 0 for k, v in p.items() if k != "reason"):
            raise ValueError("invalid pipeline fields")
        if p["image"] in seen or any(p[k] != images[0][k] for k in PIPE_KEY + ("requested", "resident")):
            raise ValueError("inconsistent private capture identity")
        check_schedule(p, row, True)
        check_initialization(p, previous, row["wqs"])
        if p.get("init_early", 0) != images[0].get("init_early", 0):
            raise ValueError("mixed startup modes")
        seen.add(p["image"])
        if p["trace"] != 1 or p["resident"] > 1 or p["requested"] > 1 or p["active"] > 1:
            raise ValueError("invalid pipeline mode")
        begin, end, close = p["scan_begin"], p["scan_end"], p["scan_close_end"]
        start, ready, submit, done = p["rpc_start"], p["parasite_ready"], p["first_submit"], p["capture_done"]
        sync, finish = p["sync_begin"], p["rpc_sync_end"]
        if not (previous <= begin <= end <= close <= sync <= finish <= row["thaw"] and
                start <= ready <= finish and start <= sync):
            raise ValueError("unordered private scan or RPC")
        previous = finish
        if p["bytes"]:
            copies = p["copy_wd"] - p["fault_resubmits"]
            if not (0 < p["task_count"] <= copies and copies * 4096 <= p["bytes"] <= copies * row["move_max"]
                    and p["bytes"] % 4096 == 0 and ready <= submit <= done <= finish
                    and 0 < p["submissions"] <= p["copy_wd"] and
                    (row["batch"] or p.get("copy_effective") or p["submissions"] == p["copy_wd"])):
                raise ValueError("inconsistent private copy or completion")
        elif any(p[k] for k in ("task_count", "first_submit", "capture_done", "copy_wd",
                                "submissions", "fault_resubmits", "retries")):
            raise ValueError("activity on an empty image")
        if p["active"]:
            check_stream(p, row)
        else:
            expected = ("serial" if not p["requested"] else "batch" if row["batch"] else
                        "below_threshold" if p["bytes"] else "empty")
            if p["reason"] != expected or start < close or any(p.get(k) for k in (
                    "first_publish", "last_publish", "publish_count", "first_tasks", "first_bytes", "last_bytes",
                    "blocks_after_start", "wait_host_ns", "wait_count", "max_wait_ns")):
                raise ValueError("invalid serial capture")
            if expected == "below_threshold" and (p["task_count"] >= row["window"] or
                                                  p["bytes"] >= row["window"] * row["move_max"]):
                raise ValueError("missed pipeline threshold")
    if row["ready"] != images[0]["scan_end"] or row["submit"] != next(
            (p["first_submit"] for p in images if p["first_submit"]), 0):
        raise ValueError("private scan and checkpoint edges disagree")
    if "copy_sched" in row:
        if any(sum(p[k] for p in images) != row[k] for k in WINDOW_KEYS):
            raise ValueError("inconsistent window totals")
        if any(k in row or any(k in p for p in images) for k in BAL_KEYS):
            if any(k not in row or any(k not in p for p in images) or
                   sum(p[k] for p in images) != row[k] for k in BAL_KEYS):
                raise ValueError("inconsistent balance totals")
        if not row["batch"] and sum(p["batch_wd"] for p in images) != row["batch_wd"]:
            raise ValueError("dynamic Batch outside private stream")
    # Host shmem is counted in the dump but is not a private RPC.
    for k in ("task_count", "bytes", "copy_wd", "submissions", "retries", "fault_resubmits"):
        if sum(p[k] for p in images) > row["tasks" if k == "task_count" else k]:
            raise ValueError("private capture exceeds dump totals")


def check_edges(row):
    if row["mode"] != "copy" or not row.get("host_scan") or row["phase_timing"] != 0:
        raise ValueError("invalid fixed scan mode")
    if not 0 < row["frozen"] <= row["entry"] <= row["ready"] <= row["thaw"] or row["frozen"] == row["thaw"]:
        raise ValueError("unordered scan timestamps")
    if "pipeline" in row:
        check_pipeline(row)
    elif bool(row["submit"]) != bool(row["submissions"]) or (
            row["submit"] and not row["ready"] <= row["submit"] <= row["thaw"]):
        raise ValueError("invalid first submission")
    if any(row[k] < 0 for k in EDGE_COUNTS) or row["regions"] > row["range_pages"] or (
            row["range_pages"] + row["pread_pages"] > row["scan_pages"]):
        raise ValueError("invalid range coverage")
    if row["prefault"] != 1 - row["incremental"] or row["cpu_ns"] or row["prefault_ns"]:
        raise ValueError("invalid fixed scan accounting")
    if "early_begin" not in row:
        return
    if any(row[k] < 0 for k in EARLY_COUNTS) or row["reused"] > row["covered"] or (
            row["rescan"] + row["reused"] != row["scan_pages"]):
        raise ValueError("invalid prescan coverage")
    if "l2_candidate_pages" in row:
        candidates, hits, unstable = (row[k] for k in L2_COUNTS)
        if not (0 <= hits <= row["reused"] and 0 <= unstable <= candidates - hits <= row["unsafe"]
                and candidates <= row["covered"] and (row["incremental"] or not candidates)):
            raise ValueError("invalid second-level coverage")
    if row["early_begin"]:
        if not row["incremental"] or row["early_cpu"] < 0 or not (
                row["frozen"] <= row["early_begin"] <= row["early_end"] <= row["entry"]):
            raise ValueError("invalid prescan interval")
    elif row["early_end"] or row["covered"] or row["early_cpu"] != -1:
        raise ValueError("prescan activity without a start")


def check(row):
    if row["incremental"] and row.get("fallback"):
        raise ValueError("fallback must be a full dump")
    if "phase_timing" in row:
        check_edges(row)
    elif not 0 < row["freeze"] <= row["total"]:
        raise ValueError("invalid freeze or total duration")
    elif not 0 <= row["thaw_to_publish"] <= row["total"] - row["freeze"]:
        raise ValueError("publication outside post-thaw interval")
    if row["bytes"] % 4096:
        raise ValueError("partial page")
    if row["mode"] == "native":
        return
    check_smaps(row)
    check_scan(row)
    cpu = row.get("cpu_ns", 0)
    if "phase_timing" not in row:
        if row["freeze_delta"] or row["total_delta"]:
            raise ValueError("nonzero accounting delta")
        if cpu < 0 or (row["mode"] != "cpu" and cpu):
            raise ValueError("unexpected CPU copy time")
        prefault = row.get("prefault_ns", 0)
        if prefault < 0 or row["freeze"] != sum(row[k] for k in "BCDEFGHIJ") + cpu + prefault:
            raise ValueError("overlap or gap during freeze")
        if row["total"] != row["freeze"] + sum(row[k] for k in "AKLM"):
            raise ValueError("overlap or gap outside freeze")
    if row["parent_bytes"] % 4096 or (not row["incremental"] and row["parent_bytes"]):
        raise ValueError("invalid parent reference")
    recovered = row.get("fault_resubmits", 0)
    if row["mode"] == "cpu":
        if recovered:
            raise ValueError("unexpected CPU fault resubmission")
        if any(row[k] for k in ("batch", "wqs", "window", "move_max", "batch_max", "copy_wd",
                                "batch_wd", "submissions", "retries", "G", "H", "I")):
            raise ValueError("CPU capture reported DSA activity")
        if row["bytes"] and not (cpu and 0 < row["tasks"] <= row["bytes"] // 4096):
            raise ValueError("invalid CPU capture")
        return
    if row["mode"] != "copy":
        raise ValueError("unknown capture mode")
    copies, groups, submits = (row[k] for k in ("copy_wd", "batch_wd", "submissions"))
    original = copies - recovered
    if recovered < 0 or not row["tasks"] <= original or not original * 4096 <= row["bytes"] <= original * row["move_max"]:
        raise ValueError("inconsistent copy lengths")
    check_schedule(row, row, False)
    if row["batch"] == 0 and not row.get("copy_sched"):
        if groups or submits != copies:
            raise ValueError("inconsistent single submissions")
    else:
        singles = submits - groups
        if singles < 0 or not 2 * groups <= copies - singles <= groups * row["batch_max"]:
            raise ValueError("inconsistent batch sizes")


def rows(log):
    pending = edges = early = post = None
    workers = []
    images = []
    for line in log:
        for name in ("DSA_PIPELINE", "DSA_PRE_SCAN", "DSA_POST_THAW", "DSA_SCAN_EARLY", "DSA_SCAN_WORKER",
                     "DSA_SCAN_EDGES", "DSA_COPY_RESULT", "DSA_COPY_NS", "DSA_NATIVE_NS"):
            if name + " " in line:
                break
        else:
            continue
        parts = line.split(name + " ", 1)[1].split()
        if name in ("DSA_PRE_SCAN", "DSA_POST_THAW"):
            if name == "DSA_POST_THAW" and "fg_backend=" in line:
                if post is not None:
                    raise ValueError("duplicate post-thaw record")
                post = {k:int(v) for k,v in (token.split("=",1) for token in parts)}
            if images:
                record = dict(token.split("=", 1) for token in parts)
                fields = PIPE_KEY + (("resident", "trace") if name == "DSA_POST_THAW" else ())
                if any(int(record.get(k, -1)) != images[0].get(k) for k in fields):
                    raise ValueError("pipeline and host trace identity differ")
            continue
        entry = {k: v if k in ("mode", "reason") else int(v)
                 for k, v in (token.split("=", 1) for token in parts)}
        if len(entry) != len(parts):
            raise ValueError(f"duplicate field in {name}")
        if name == "DSA_PIPELINE":
            if pending or workers or early or edges:
                raise ValueError("misplaced pipeline record")
            images.append(entry)
            continue
        if any(k in entry for k in L2_COUNTS) and (
                name != "DSA_SCAN_EARLY" or not all(k in entry for k in L2_COUNTS)):
            raise ValueError("misplaced or incomplete second-level counts")
        if name == "DSA_SCAN_EARLY":
            if pending or workers or early or edges or not all(k in entry for k in EARLY_FIELDS):
                raise ValueError("misplaced or incomplete prescan record")
            early = entry
            continue
        if name == "DSA_SCAN_EDGES":
            fields = EDGES + EDGE_COUNTS + ("main_cpu", "prefault", "phase_timing")
            if pending or edges or not all(k in entry for k in fields):
                raise ValueError("misplaced or incomplete scan edges")
            edges = entry
            continue
        if name == "DSA_SCAN_WORKER":
            if pending is not None or edges or not all(k in entry for k in ("index", "cpu") + WORKER_COUNTS):
                raise ValueError("misplaced or incomplete scan worker record")
            workers.append(entry)
            continue
        if name == "DSA_COPY_RESULT":
            if pending is not None:
                raise ValueError("missing timing record")
            if workers or "host_scan" in entry:
                entry["scan_worker_stats"] = sorted(workers, key=lambda w: w["index"])
                workers = []
            # Fixed timestamps precede the final counters. No A-M record follows.
            if edges:
                if entry.keys() & edges.keys() or (early and early.keys() & (entry.keys() | edges.keys())):
                    raise ValueError("duplicate scan field")
                entry.update(edges)
                entry.update(early or {})
                if images or "pipeline_images" in edges:
                    entry["pipeline"], images = images, []
                edges = early = None
                if post is not None:
                    backend, idx = post["fg_backend"], post["fg_index_bytes"]
                    if (backend not in range(4) or idx % 24 or
                        post["whole_bytes"] + idx // 24 * 4096 != entry["bytes"] or
                        post["whole_bytes"] + idx + post["fg_data_bytes"] != post["page_bytes"] or
                        (idx and not (backend and entry["incremental"] and
                            post["ranges_end_ns"] <= post["compare_send_ns"] <=
                            post["compare_return_ns"] <= post["images_begin_ns"])) or
                        (not idx and (post["compare_send_ns"] or post["compare_return_ns"]))):
                        raise ValueError("invalid post-thaw Compare or encoded bytes")
                    entry["fg_backend"] = backend
                    post = None
                check(entry)
                yield entry
            elif early or images:
                raise ValueError("missing scan edges")
            else:
                pending = entry
            continue
        if early or edges or images:
            raise ValueError("mixed timing records")
        if any(k in entry for k in SMAPS_FIELDS + SCAN_FIELDS):
            raise ValueError("prefetch and scan counters must be in DSA_COPY_RESULT")
        if name == "DSA_COPY_NS":
            if pending is None:
                raise ValueError("missing counter record")
            entry.update(pending)
            pending = None
        else:
            if workers or pending is not None:
                raise ValueError("native record inside a copy dump")
            entry["mode"] = "native"
        check(entry)
        yield entry
    if pending is not None or workers or early or edges or images or post is not None:
        raise ValueError("truncated log")


def summarize(group):
    first = group[0]
    ns = ["freeze", "total", "thaw_to_publish"]
    counts = ["bytes"]
    result = {"mode": first["mode"], "incremental": first["incremental"],
              "fallback": first.get("fallback", 0), "samples": len(group)}
    if "copy_sched" in first:
        result["copy_sched"] = first["copy_sched"]
        counts.extend(WINDOW_KEYS)
        if first["copy_sched"] == 2:
            counts.extend(BAL_KEYS)
            before = sum(r["bal_before"] for r in group)
            result["max_load_reduction"] = 1 - sum(r["bal_after"] for r in group) / before if before else None
    if any(r.get(k) != first.get(k) for r in group for k in SCAN_GROUP):
        raise ValueError("mixed host scan configurations or participation")
    result.update({k: first.get(k) for k in SCAN_GROUP})
    if "host_scan" in first:
        counts.extend(SCAN_COUNTS)
        result["scan_worker_stats"] = [
            {"index": i, "cpus": sorted({w["cpu"] for w in slot}),
             **{k: mean(w[k] for w in slot) for k in WORKER_COUNTS}}
            for i, slot in enumerate(zip(*(r["scan_worker_stats"] for r in group)))
        ]
    else:
        result.update(dict.fromkeys(SCAN_COUNTS + ("scan_worker_stats",)))
    result["smaps_prefetch"] = first.get("smaps_prefetch")
    if any(r.get("smaps_prefetch") != result["smaps_prefetch"] for r in group):
        raise ValueError("mixed smaps prefetch settings")
    if "smaps_prefetch" in first:
        result["smaps_cpus"] = sorted({r["smaps_cpu"] for r in group if r["smaps_cpu"] >= 0})
        counts.extend(SMAPS_COUNTS)
        # These intervals overlap existing freeze stages and are diagnostic only.
        result.update({k + "_ms": mean(r[k + "_ns"] for r in group) / 1e6 for k in SMAPS_TIMES})
    else:
        result["smaps_cpus"] = None
        result.update(dict.fromkeys(SMAPS_COUNTS))
        result.update(dict.fromkeys(k + "_ms" for k in SMAPS_TIMES))
    if "phase_timing" in first:
        if "pipeline" in first:
            images = [p for r in group for p in r["pipeline"]]
            result.update(pipeline_requested=images[0]["requested"], private_images=len(images),
                          init_early=images[0].get("init_early", 0),
                          pipeline_active=sum(p["active"] for p in images),
                          early_submit=sum(0 < p["first_submit"] < p["scan_end"] for p in images),
                          early_with_more_blocks=sum(p["active"] and p["blocks_after_start"] > 0 and
                                                     0 < p["first_submit"] < p["scan_end"] for p in images))
        counts.extend(EDGE_COUNTS + ("tasks", "parent_bytes", "copy_wd", "batch_wd", "submissions",
                                     "retries", "fault_resubmits"))
        result.update({k: first[k] for k in ("phase_timing", "prefault", "batch", "window", "move_max",
                                             "batch_max", "wqs")})
        if "early_begin" in first:
            counts.extend(EARLY_COUNTS)
            if "l2_candidate_pages" in first:
                counts.extend(L2_COUNTS)
            result["prescan_reasons"] = sorted({r["reason"] for r in group})
        for label, start, end in (("freeze", "frozen", "thaw"), ("to_entry", "frozen", "entry"),
                                  ("entry_to_ready", "entry", "ready"), ("to_ready", "frozen", "ready")):
            result[label + "_ms"] = mean(r[end] - r[start] for r in group) / 1e6
        result.update({k: mean(r[k] for r in group) for k in counts})
        return result
    if "prefault_ns" in first:
        result["prefault_ms"] = mean(r["prefault_ns"] for r in group) / 1e6
    if first["mode"] == "cpu":
        ns.extend(STAGES)
        counts.extend(("tasks", "parent_bytes", "submissions", "wqs"))
        result["cpu_copy_ms"] = mean(r["cpu_ns"] for r in group) / 1e6
        result["rpc_with_cpu_ms"] = mean(r["F"] + r["cpu_ns"] for r in group) / 1e6
    if first["mode"] == "copy":
        result["fault_resubmits"] = mean(r.get("fault_resubmits", 0) for r in group)
        for k in ("batch", "window", "move_max", "batch_max", "wqs"):
            result[k] = first[k]
        ns.extend(STAGES)
        counts.extend(("tasks", "parent_bytes", "copy_wd", "batch_wd", "submissions", "retries"))
        for stages in ("CD", "EG", "GH", "HI", "FGHI", "KL", "KLM"):
            result[stages + "_ms"] = mean(sum(r[k] for k in stages) for r in group) / 1e6
        for stages, base in (("CDEG", "freeze"), ("CDEGH", "freeze"), ("K", "total"), ("KL", "total")):
            result[stages + "_pct_" + base] = mean(100 * sum(r[k] for k in stages) / r[base] for r in group)
    result.update({k + "_ms": mean(r[k] for r in group) / 1e6 for k in ns})
    result.update({k: mean(r[k] for r in group) for k in counts})
    result["max_native_clock_delta_ns"] = max(abs(r["freeze"] - 1000 * r["native_frozen_us"]) for r in group)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-smaps-prefetch", type=int, choices=(0, 1),
                        help="reject records with a missing or different smaps prefetch setting")
    parser.add_argument("--expect-scan-workers", type=int, choices=range(9),
                        help="require this many configured and active host scan workers (0 requires serial scan)")
    parser.add_argument("--expect-l2", action="store_true", help="require R3 second-level counters")
    parser.add_argument("logs", nargs="+", type=argparse.FileType("r", errors="replace"))
    args = parser.parse_args()
    groups = defaultdict(list)
    for log in args.logs:
        records = list(rows(log))
        if not records:
            parser.error("no successful dumps in " + log.name)
        for r in records:
            if args.expect_l2 and "l2_candidate_pages" not in r:
                parser.error(f"{log.name}: missing R3 counters")
            expected = args.expect_scan_workers
            if expected is not None and (r.get("scan_workers") != expected or r.get("scan_active") != expected):
                parser.error(f"{log.name}: expected {expected} scan workers, "
                             f"got configured={r.get('scan_workers')}, active={r.get('scan_active')}")
            if args.expect_smaps_prefetch is not None and r.get("smaps_prefetch") != args.expect_smaps_prefetch:
                parser.error(f"{log.name}: expected smaps_prefetch={args.expect_smaps_prefetch}, "
                             f"got {r.get('smaps_prefetch', 'missing')}")
            keys = ("mode", "incremental", "fallback", "batch", "window", "move_max", "batch_max", "wqs",
                    "smaps_prefetch", "fg_backend", "copy_sched") + SCAN_GROUP
            requested = r["pipeline"][0]["requested"] if "pipeline" in r else None
            init_early = r["pipeline"][0].get("init_early", 0) if "pipeline" in r else 0
            groups[tuple(r.get(k) for k in keys), requested, init_early, "prefault_ns" in r,
                   "phase_timing" in r, "early_begin" in r, "l2_candidate_pages" in r].append(r)
    print(json.dumps([summarize(group) for group in groups.values()], indent=2))


if __name__ == "__main__":
    main()
