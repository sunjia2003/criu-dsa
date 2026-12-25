"""Log contract for private capture, including overlap and shmem-only submissions."""
import unittest

import summary


def trace(*images, submit=31, count=None):
    lines = ["DSA_PIPELINE " + " ".join(f"{k}={v}" for k, v in p.items()) for p in images]
    extra = f" pipeline_images={count if count is not None else len(images)}" if images or count else ""
    lines += [
        f"DSA_SCAN_EDGES frozen=1 entry=10 ready=30 submit={submit} thaw=100 range_pages=0 "
        f"regions=0 pread_pages=0 main_cpu=1 prefault=1 phase_timing=0{extra}",
        "DSA_COPY_RESULT mode=copy incremental=0 fallback=0 batch=0 batch_max=32 wqs=4 window=128 move_max=131072 "
        "cpu_ns=0 prefault_ns=0 host_scan=1 scan_workers=2 scan_started=0 scan_pools=0 "
        "scan_active=0 scan_blocks=0 scan_pages=0 scan_serial_pages=4096 scan_present=0 "
        "scan_parent=0 scan_runs=0 bytes=16777216 tasks=1 parent_bytes=0 copy_wd=128 "
        "batch_wd=0 submissions=128 retries=0 fault_resubmits=0",
    ]
    return list(summary.rows(lines))[0]


SERIAL = dict.fromkeys(summary.PIPE_FIELDS, 0)
SERIAL.update(reason="serial", dump_pid=12, generation=1, epoch=900, image=4, trace=1, resident=1,
              scan_begin=11, scan_end=30, scan_close_end=30, rpc_start=30, parasite_ready=31,
              first_submit=31, capture_done=39, sync_begin=31, rpc_sync_end=40, task_count=1,
              copy_wd=128, submissions=128, bytes=16777216)
STREAM = dict(SERIAL, requested=1, active=1, reason="streaming", first_publish=13, last_publish=30,
              publish_count=1, first_bytes=16777216, first_tasks=1, rpc_start=14, parasite_ready=15,
              first_submit=16, capture_done=28, blocks_after_start=2, wait_count=1, wait_host_ns=2, max_wait_ns=2)
EMPTY = dict(SERIAL, requested=1, reason="empty", task_count=0, bytes=0, submissions=0,
             copy_wd=0, first_submit=0, capture_done=0)


def startup(p, early=1):
    q = dict(p, private_begin=10, init_early=early, host_ready_seen=14 if early else 0,
             first_wait_ns=0, call_end=11, fd_sent=14, rpc_start=11, parasite_ready=13, scan_begin=15)
    q.update(dict.fromkeys(summary.INIT_EDGE + summary.WQ_EDGE, 12))
    return q


class TestPipeline(unittest.TestCase):
    def test_balanced(self):
        row = trace(STREAM, submit=16)
        p = row["pipeline"][0]
        counters = dict(copy_sched=2, windows=1, short_windows=0, batch_windows=1,
                        batch_wd=4, submissions=4, bytes=576*1024, bal_windows=1,
                        bal_changed=1, bal_swaps=3, bal_before=192*1024, bal_after=144*1024)
        row.update(**counters, tasks=128)
        p.update(**counters, copy_effective=2, task_count=128, first_tasks=128, first_bytes=row["bytes"])
        summary.check(row)
        self.assertEqual(summary.summarize([row])["max_load_reduction"], .25)
        for patch in [dict(copy_sched=3), dict(copy_effective=1), dict(bal_windows=0),
                      dict(bal_changed=2), dict(bal_swaps=5), dict(bal_swaps=2),
                      dict(bal_after=196*1024), dict(bal_after=123)]:
            with self.assertRaises(ValueError):
                summary.check(dict(row, pipeline=[dict(p, **patch)]))
        with self.assertRaises(ValueError):
            summary.check(dict(row, batch=1))
        del p["bal_after"]
        with self.assertRaises(ValueError):
            summary.check(row)
        # Without four queues, retain the request and report the actual policy.
        row["wqs"] = 3
        p.update(copy_effective=1)
        for item in (p, row):
            item.update(dict.fromkeys(summary.BAL_KEYS, 0))
        summary.check(row)
        self.assertIsNone(summary.summarize([row])["max_load_reduction"])
        p["copy_effective"] = 2
        with self.assertRaises(ValueError):
            summary.check(row)

    def test_dynamic_batch(self):
        row = trace(STREAM, submit=16)
        row.update(copy_sched=1, windows=1, short_windows=0, batch_windows=1,
                   batch_wd=4, submissions=4, bytes=524288, tasks=128)
        p = row["pipeline"][0]
        p.update(copy_sched=1, copy_effective=1, windows=1, short_windows=0, batch_windows=1,
                 batch_wd=4, submissions=4, bytes=524288, task_count=128, first_tasks=128, first_bytes=524288)
        summary.check(row)
        for changes in [dict(submissions=3), dict(batch_wd=3), dict(copy_effective=0), dict(windows=2),
                        dict(fault_resubmits=1), dict(short_windows=1)]:
            with self.assertRaises(ValueError):
                summary.check(dict(row, pipeline=[dict(p, **changes)]))
        with self.assertRaises(ValueError):
            list(summary.rows(["DSA_POST_THAW fg_backend=3"]))

    def test_init_before_scan(self):
        p = startup(dict(STREAM, first_publish=16, first_submit=18))
        p["first_wait_ns"] = 1
        stats = summary.summarize([trace(p, submit=18)])
        self.assertEqual(stats["init_early"], 1)
        for patch in (dict(host_ready_seen=16), dict(host_ready_seen=0), dict(private_begin=12),
                      dict(wq_map_end_3=14), dict(first_publish=14), dict(first_wait_ns=3),
                      dict(init_early=0), dict(active=0)):
            with self.assertRaises(ValueError):
                trace(dict(p, **patch), submit=18)
        del p["fd_received"]
        with self.assertRaises(ValueError):
            trace(p, submit=18)

    def test_first_publication_at_done(self):
        p = startup(dict(STREAM, first_tasks=1, first_publish=30, first_bytes=4096, last_bytes=4096,
                         blocks_after_start=0, bytes=4096, copy_wd=1, submissions=1, first_submit=31,
                         capture_done=37))
        self.assertEqual(trace(p)["pipeline"], [p])
        for patch in (dict(last_bytes=0), dict(first_publish=29), dict(blocks_after_start=1)):
            with self.assertRaises(ValueError):
                trace(dict(p, **patch))

    def test_early_empty(self):
        p = startup(dict(EMPTY, active=1, reason="streaming", last_publish=30, wait_count=1,
                         wait_host_ns=17, max_wait_ns=17))
        p["first_wait_ns"] = 17
        self.assertEqual(trace(p, submit=0)["pipeline"], [p])
        with self.assertRaises(ValueError):
            trace(dict(p, first_publish=30), submit=0)

    def test_instrumented_original(self):
        p = startup(STREAM, 0)
        p.update(scan_begin=11, rpc_start=14, call_end=15, fd_sent=17, parasite_ready=16,
                 first_submit=19, **dict.fromkeys(summary.INIT_EDGE + summary.WQ_EDGE, 15))
        self.assertEqual(summary.summarize([trace(p, submit=19)])["init_early"], 0)
        with self.assertRaises(ValueError):
            trace(dict(p, first_publish=17), submit=19)

    def test_legacy_and_serial(self):
        self.assertNotIn("pipeline", trace())
        self.assertEqual(trace(SERIAL)["pipeline"], [SERIAL])
        for args in ((), (SERIAL,)):
            with self.assertRaises(ValueError):
                trace(*args, submit=16)

    def test_early_and_last_block(self):
        for blocks in (0, 2):
            p = dict(STREAM, blocks_after_start=blocks)
            stats = summary.summarize([trace(p, submit=16)])
            self.assertEqual(stats["early_submit"], 1)
            self.assertEqual(stats["early_with_more_blocks"], int(blocks > 0))

    def test_empty_and_shmem(self):
        self.assertEqual(trace(EMPTY, submit=0)["pipeline"], [EMPTY])
        p = dict(EMPTY, image=5, scan_begin=41, scan_end=45, scan_close_end=46, rpc_start=47,
                 parasite_ready=48, sync_begin=48, rpc_sync_end=49)
        self.assertEqual(trace(STREAM, p, submit=16)["pipeline"], [STREAM, p])

    def test_reject(self):
        for patch in (dict(first_bytes=4096), dict(last_bytes=4096), dict(wait_host_ns=100),
                      dict(capture_done=15), dict(rpc_sync_end=101), dict(active=0), dict(requested=0)):
            with self.assertRaises(ValueError):
                trace(dict(STREAM, **patch), submit=16)
        for images in ((STREAM,), (STREAM, STREAM), (STREAM, dict(EMPTY, image=5, epoch=55))):
            with self.assertRaises(ValueError):
                trace(*images, submit=16, count=2)


if __name__ == "__main__":
    unittest.main()
