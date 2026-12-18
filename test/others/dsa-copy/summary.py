#!/usr/bin/env python3
"""Check serial DSA-Copy counters, then average full and incremental dumps separately."""

import argparse
import json
from collections import defaultdict
from statistics import mean

STAGES = "ABCDEFGHIJKLM"


def check(row):
    if row["incremental"] and row.get("fallback"):
        raise ValueError("fallback must be a full dump")
    if not 0 < row["freeze"] <= row["total"]:
        raise ValueError("invalid freeze or total duration")
    if not 0 <= row["thaw_to_publish"] <= row["total"] - row["freeze"]:
        raise ValueError("publication outside post-thaw interval")
    if row["bytes"] % 4096:
        raise ValueError("partial page")
    if row["mode"] == "native":
        return
    if row["freeze_delta"] or row["total_delta"]:
        raise ValueError("nonzero accounting delta")
    cpu = row.get("cpu_ns", 0)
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
    if row["batch"] == 0:
        if groups or submits != copies:
            raise ValueError("inconsistent single submissions")
    else:
        singles = submits - groups
        if singles < 0 or not 2 * groups <= copies - singles <= groups * row["batch_max"]:
            raise ValueError("inconsistent batch sizes")


def rows(log):
    pending = None
    for line in log:
        for name in ("DSA_COPY_RESULT", "DSA_COPY_NS", "DSA_NATIVE_NS"):
            if name + " " in line:
                break
        else:
            continue
        parts = line.split(name + " ", 1)[1].split()
        entry = {k: v if k == "mode" else int(v)
                 for k, v in (token.split("=", 1) for token in parts)}
        if name == "DSA_COPY_RESULT":
            if pending is not None:
                raise ValueError("missing timing record")
            pending = entry
            continue
        if name == "DSA_COPY_NS":
            if pending is None:
                raise ValueError("missing counter record")
            entry.update(pending)
            pending = None
        else:
            entry["mode"] = "native"
        check(entry)
        yield entry
    if pending is not None:
        raise ValueError("truncated log")


def summarize(group):
    first = group[0]
    ns = ["freeze", "total", "thaw_to_publish"]
    counts = ["bytes"]
    result = {"mode": first["mode"], "incremental": first["incremental"],
              "fallback": first.get("fallback", 0), "samples": len(group)}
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
    parser.add_argument("logs", nargs="+", type=argparse.FileType("r", errors="replace"))
    args = parser.parse_args()
    groups = defaultdict(list)
    for log in args.logs:
        records = list(rows(log))
        if not records:
            parser.error("no successful dumps in " + log.name)
        for r in records:
            keys = ("mode", "incremental", "fallback", "batch", "window", "move_max", "batch_max", "wqs")
            groups[tuple(r.get(k) for k in keys), "prefault_ns" in r].append(r)
    print(json.dumps([summarize(group) for group in groups.values()], indent=2))


if __name__ == "__main__":
    main()
