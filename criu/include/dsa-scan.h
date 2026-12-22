#ifndef __CR_DSA_SCAN_H__
#define __CR_DSA_SCAN_H__

#include "mem.h"

struct dc_image;
struct dc_scan;

#define DC_SCAN_MAX_WORKERS 8

struct dc_scan_counts {
	unsigned long long blocks, pages, present, parent, runs;
	unsigned long long range_pages, regions, pread_pages, reused;
};

#define DC_PRE_FIELDS(X) \
	X(pstree_end_ns) X(devices_end_ns) X(ids_end_ns) X(lock_end_ns) X(external_end_ns) X(locks_end_ns) \
	X(ns_begin_ns) X(user_ns_end_ns) X(mnt_ns_end_ns) X(prefetch_begin_ns) X(early_start_begin_ns) X(early_start_end_ns) \
	X(prefetch_end_ns) X(net_ns_end_ns) X(pid_ns_end_ns) X(ns_end_ns) X(global_end_ns) X(seccomp_end_ns) X(lsm_end_ns) \
	X(task_begin_ns) X(stat_end_ns) X(mappings_begin_ns) X(take_begin_ns) X(take_end_ns) X(parse_end_ns) \
	X(guards_begin_ns) X(guards_end_ns) X(mappings_end_ns) X(fds_end_ns) X(timers_end_ns) X(signals_end_ns) \
	X(early_stop_begin_ns) X(early_stop_end_ns) X(rseq_end_ns) X(infect_end_ns) X(proc_fd_end_ns) X(vdso_end_ns) \
	X(aio_end_ns) X(misc_end_ns) X(img_open_end_ns) X(task_ids_end_ns) X(files_end_ns) X(eventpoll_end_ns) \
	X(pages_begin_ns) X(args_end_ns) X(mprotect_end_ns) X(pmc_end_ns) X(new_image_end_ns) X(parent_end_ns) X(reuse_end_ns) \
	X(frozen_cpu_ns) X(ns_begin_cpu_ns) X(ns_end_cpu_ns) X(mappings_begin_cpu_ns) X(mappings_end_cpu_ns) \
	X(early_stop_begin_cpu_ns) X(early_stop_end_cpu_ns) X(infect_end_cpu_ns) X(files_end_cpu_ns) X(entry_cpu_ns) \
	X(front_user_ns) X(front_sys_ns) X(front_nvcsw) X(front_nivcsw) X(reader_cpu_ns) X(reader_nvcsw) X(reader_nivcsw) \
	X(process_count) X(thread_count) X(scan_pid) X(skipped_tasks) X(vmas) X(fds) X(protect_vmas) X(has_parent) \
	X(prefetched) X(early_attempted) X(early_joined) X(proc_fd_used) X(reuse_checked)

struct dc_front_stats {
#define DC_FIELD(name) unsigned long long name;
	DC_PRE_FIELDS(DC_FIELD)
#undef DC_FIELD
};

struct dc_scan_stats {
	struct dc_front_stats front;
	bool trace;
	unsigned int workers, pools, started, active;
	unsigned long long serial_pages;
	bool fixed_edges;
	u64 entry, ready, submit;
	unsigned long long read_begin, read_end, net_begin, net_end;
	struct dc_scan_counts total;
};

extern struct dc_scan_stats dc_scan_stats;
int dc_scan_configure(bool copying);
u64 dc_scan_now(void);
u64 dc_thread_now(void);
void dc_front_end(void);

/* Only the first private scan in a resident, fixed-edge dump. */
static inline bool dc_front_active(void)
{
	return dc_scan_stats.trace && !dc_scan_stats.entry;
}

#define DC_MARK(name) do {                                      \
	if (dc_front_active())                                  \
		dc_scan_stats.front.name##_ns = dc_scan_now();    \
} while (0)
#define DC_MARK_CPU(name) do {                                        \
	if (dc_front_active()) {                                      \
		dc_scan_stats.front.name##_ns = dc_scan_now();          \
		dc_scan_stats.front.name##_cpu_ns = dc_thread_now();    \
	}                                                              \
} while (0)
u32 dc_page_flags(struct pstree_item *item, VmaEntry *entry, u64 addr, bool parent, bool dirty);
int dc_scan_vma(struct dc_scan **pool, struct pstree_item *item, struct vma_area *vma,
		const struct list_head *head, bool parent, struct dc_image *im);
int dc_scan_close(struct dc_scan *pool);
void dc_scan_report(void);
int dc_scan_early_start(struct pstree_item *item);
void dc_scan_early_stop(void);
int dc_scan_early_cleanup(void);

#endif
