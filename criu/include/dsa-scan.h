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

struct dc_scan_stats {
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
u32 dc_page_flags(struct pstree_item *item, VmaEntry *entry, u64 addr, bool parent, bool dirty);
int dc_scan_vma(struct dc_scan **pool, struct pstree_item *item, struct vma_area *vma,
		const struct list_head *head, bool parent, struct dc_image *im);
int dc_scan_close(struct dc_scan *pool);
void dc_scan_report(void);
int dc_scan_early_start(struct pstree_item *item);
void dc_scan_early_stop(void);
int dc_scan_early_cleanup(void);

#endif
