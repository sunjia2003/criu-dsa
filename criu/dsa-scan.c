/* Parallel private-page classification, followed by a single ordered emitter. */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "types.h"
#include "dsa-copy.h"
#include "dsa-scan.h"
#include "pagemap.h"
#include "pstree.h"
#include "stats.h"
#include "vma.h"
#include "log.h"

/* Bound both the worker's pagemap cache and its worst-case run list.
 * One handoff covers up to 64 MiB on hosts with 4 KiB pages. */
#define SCAN_PAGES 16384U

struct scan_run {
	u64 address;
	u32 length, flags;
};

/* Each worker owns a bounded, reusable block. Only the owner of the
 * address space can hand it another block, after consuming the result. */
struct scan_worker {
	pthread_t thread;
	pthread_mutex_t lock;
	pthread_cond_t changed;
	enum { IDLE, SCANNING, STOP } state;
	struct pstree_item *item;
	pmc_t pmc;
	VmaEntry entry;
	bool parent;
	int cpu, error;
	unsigned int nr, visits;
	struct dc_scan_counts counts;
	struct scan_run runs[SCAN_PAGES];
};

struct dc_scan {
	unsigned int count, next;
	struct scan_worker worker[];
};

struct dc_scan_stats dc_scan_stats;
static struct {
	int pin, observed;
	struct dc_scan_counts counts;
} slots[DC_SCAN_MAX_WORKERS];

int dc_scan_configure(bool copying)
{
	const char *enable = getenv("CRIU_DSA_HOST_SCAN");
	const char *count = getenv("CRIU_DSA_HOST_SCAN_THREADS");
	const char *cpus = getenv("CRIU_DSA_HOST_SCAN_WORKER_CPUS");
	cpu_set_t mask;
	unsigned int i, n = 2;

	memset(&dc_scan_stats, 0, sizeof(dc_scan_stats));
	memset(slots, 0, sizeof(slots));
	if (!enable || !strcmp(enable, "0")) {
		if (!count && !cpus)
			return 0;
		pr_err("Scan thread options require CRIU_DSA_HOST_SCAN=1\n");
		return -1;
	}
	if (!copying || strcmp(enable, "1")) {
		pr_err("CRIU_DSA_HOST_SCAN must be 0 or 1, enabled only for CPU/DSA Copy\n");
		return -1;
	}
	if (count) {
		char *end;
		unsigned long value = strtoul(count, &end, 10);

		if (*count < '0' || *count > '9' || *end || !value || value > DC_SCAN_MAX_WORKERS) {
			pr_err("CRIU_DSA_HOST_SCAN_THREADS must be 1..%u\n", DC_SCAN_MAX_WORKERS);
			return -1;
		}
		n = value;
	}
	CPU_ZERO(&mask);
	if (!cpus && (sched_getaffinity(0, sizeof(mask), &mask) || CPU_COUNT(&mask) < (int)n)) {
		pr_err("Insufficient inherited CPUs, specify CRIU_DSA_HOST_SCAN_WORKER_CPUS\n");
		return -1;
	}
	for (i = 0; i < n; i++) {
		char *end;
		unsigned long cpu;

		slots[i].pin = -1;
		if (!cpus)
			continue;
		cpu = strtoul(cpus, &end, 10);
		if (*cpus < '0' || *cpus > '9' || cpu >= CPU_SETSIZE || CPU_ISSET(cpu, &mask) ||
		    *end != (i + 1 == n ? '\0' : ',')) {
			pr_err("Expected %u distinct CPUs in CRIU_DSA_HOST_SCAN_WORKER_CPUS\n", n);
			return -1;
		}
		CPU_SET(cpu, &mask);
		slots[i].pin = cpu;
		cpus = end + 1;
	}
	dc_scan_stats.workers = n;
	return 0;
}

static int add_run(struct scan_worker *w, u64 start, u64 end, u32 flags)
{
	struct scan_run *last = w->nr ? &w->runs[w->nr - 1] : NULL;
	u32 pages = (end - start) / PAGE_SIZE;

	if (flags == PE_PARENT)
		w->counts.parent += pages;
	else
		w->counts.present += pages;
	if (last && last->flags == flags && last->address + last->length == start)
		last->length += end - start;
	else if (w->nr < SCAN_PAGES)
		w->runs[w->nr++] = (struct scan_run){ start, end - start, flags };
	else
		return -1;
	return 0;
}

/* PAGEMAP_SCAN already filtered file/zero/absent pages. Its holes carry
 * no selection at all, including when a parent image exists. Split at
 * every stack page before consulting the shared lazy/parent rule. */
static int classify_regions(struct scan_worker *w, const struct page_region *regs,
			    size_t nr, u64 start, u64 end)
{
	u64 cursor = start;
	size_t i;

	for (i = 0; i < nr; i++) {
		u64 addr = max(start, (u64)regs[i].start);
		u64 limit = min(end, (u64)regs[i].end);
		bool dirty = regs[i].categories & PAGE_IS_SOFT_DIRTY;

		if (addr >= limit)
			continue;
		if (addr < cursor || ((addr | limit) & (PAGE_SIZE - 1)))
			return -1;
		w->visits += (addr > cursor) + (limit - addr) / PAGE_SIZE;
		cursor = limit;
		if (regs[i].categories & PAGE_IS_GUARD)
			continue;
		w->counts.range_pages += (limit - addr) / PAGE_SIZE;
		while (addr < limit) {
			u32 flags = dc_page_flags(w->item, &w->entry, addr, w->parent, dirty);
			u64 next = limit;
			int t;

			if (flags != PE_PARENT && vma_entry_can_be_lazy(&w->entry)) {
				for (t = 0; t < w->item->nr_threads; t++) {
					u64 stack = dmpi(w->item)->thread_sp[t] & PAGE_MASK;

					if (stack >= addr && stack < next)
						next = stack == addr ? addr + PAGE_SIZE : stack;
				}
			}
			if (add_run(w, addr, next, flags))
				return -1;
			w->counts.regions++;
			addr = next;
		}
	}
	w->visits += cursor < end;
	return 0;
}

static int classify_pread(struct scan_worker *w)
{
	VmaEntry *e = &w->entry;
	u64 addr = e->start;

	if (pmc_fill(&w->pmc, addr, e->end) || w->pmc.end <= addr)
		return -1;
	w->counts.pread_pages += (e->end - addr) / PAGE_SIZE;
	while (addr < e->end) {
		struct page_info info = {};
		u32 flags;

		if (should_dump_page(&w->pmc, e, addr, &info))
			return -1;
		w->visits++;
		if (info.next != addr) {
			if (info.next < addr || info.next > e->end)
				return -1;
			addr = info.next;
			continue;
		}
		flags = dc_page_flags(w->item, e, addr, w->parent, info.softdirty);
		if (add_run(w, addr, addr + PAGE_SIZE, flags))
			return -1;
		addr += PAGE_SIZE;
	}
	return 0;
}

static int classify(struct scan_worker *w)
{
	VmaEntry *e = &w->entry;
	u64 addr = e->start;

	w->nr = w->visits = 0;
	if (!w->pmc.regs) {
		if (classify_pread(w))
			return -1;
	} else {
		while (addr < e->end) {
			u64 end;

			if (pmc_fill(&w->pmc, addr, e->end))
				return -1;
			end = min((u64)w->pmc.end, (u64)e->end);
			if (end <= addr || (end & (PAGE_SIZE - 1)) ||
			    classify_regions(w, w->pmc.regs, w->pmc.regs_len, addr, end))
				return -1;
			addr = end;
		}
	}
	w->counts.blocks++;
	w->counts.pages += (e->end - e->start) / PAGE_SIZE;
	w->counts.runs += w->nr;
	return 0;
}

static void *scan_loop(void *arg)
{
	struct scan_worker *w = arg;

	pthread_mutex_lock(&w->lock);
	w->cpu = sched_getcpu();
	if (w->cpu < 0)
		w->error = -1;
	for (;;) {
		while (w->state == IDLE)
			pthread_cond_wait(&w->changed, &w->lock);
		if (w->state == STOP)
			break;
		if (!w->error)
			w->error = classify(w);
		w->state = IDLE;
		pthread_cond_signal(&w->changed);
	}
	pthread_mutex_unlock(&w->lock);
	return NULL;
}

static int start_worker(struct scan_worker *w, struct pstree_item *item, const struct list_head *head, int cpu)
{
	pthread_attr_t attr;
	int ret;

	w->item = item;
	if (pmc_init(&w->pmc, item->pid->real, head, SCAN_PAGES * PAGE_SIZE))
		return -1;
	ret = pthread_mutex_init(&w->lock, NULL);
	if (ret)
		goto out;
	ret = pthread_cond_init(&w->changed, NULL);
	if (ret)
		goto mutex;
	ret = pthread_attr_init(&attr);
	if (ret)
		goto cond;
	if (cpu >= 0) {
		cpu_set_t mask;

		CPU_ZERO(&mask);
		CPU_SET(cpu, &mask);
		ret = pthread_attr_setaffinity_np(&attr, sizeof(mask), &mask);
	}
	if (!ret)
		ret = pthread_create(&w->thread, &attr, scan_loop, w);
	pthread_attr_destroy(&attr);
	if (!ret)
		return 0;
cond:
	pthread_cond_destroy(&w->changed);
mutex:
	pthread_mutex_destroy(&w->lock);
out:
	pmc_fini(&w->pmc);
	pr_err("Cannot start scan worker on CPU %d: %s\n", cpu, strerror(ret));
	return -1;
}

static int start_pool(struct dc_scan **out, struct pstree_item *item, const struct list_head *head)
{
	unsigned int n = dc_scan_stats.workers;
	struct dc_scan *pool;
	sigset_t all, old;
	int ret;

	pool = calloc(1, sizeof(*pool) + n * sizeof(struct scan_worker));
	if (!pool)
		return -1;
	*out = pool;
	/* Keep dump signals on the control thread. Open proc descriptors here,
	 * never in the workers, since the proc directory cache is global. */
	sigfillset(&all);
	if (pthread_sigmask(SIG_BLOCK, &all, &old))
		return -1;
	while (pool->count < n) {
		unsigned int i = pool->count;

		if (start_worker(&pool->worker[i], item, head, slots[i].pin))
			break;
		pool->count++;
	}
	ret = pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (ret || pool->count != n)
		return -1;
	dc_scan_stats.pools++;
	dc_scan_stats.started += n;
	return 0;
}

static void submit(struct scan_worker *w, VmaEntry *e, bool parent, u64 start, u64 end)
{
	pthread_mutex_lock(&w->lock);
	w->entry = *e;
	w->entry.start = start;
	w->entry.end = end;
	w->parent = parent;
	w->state = SCANNING;
	pthread_cond_signal(&w->changed);
	pthread_mutex_unlock(&w->lock);
}

static int emit(struct scan_worker *w, struct dc_image *im)
{
	unsigned int i;

	pthread_mutex_lock(&w->lock);
	while (w->state == SCANNING)
		pthread_cond_wait(&w->changed, &w->lock);
	pthread_mutex_unlock(&w->lock);
	if (w->error)
		return -1;
	cnt_add(CNT_PAGES_SCANNED, w->visits);
	dc_switch(DC_PLAN);
	for (i = 0; i < w->nr; i++) {
		struct scan_run *r = &w->runs[i];

		if (dc_append_range(im, r->address, r->address, r->flags, r->length))
			return -1;
	}
	dc_switch(DC_SCAN);
	return 0;
}

int dc_scan_vma(struct dc_scan **pool, struct pstree_item *item, struct vma_area *vma,
		const struct list_head *head, bool parent, struct dc_image *im)
{
	VmaEntry *e = vma->e;
	struct dc_scan *p;
	u64 start = e->start, chunk_pages;
	unsigned int pending = 0;

	if (!*pool && start_pool(pool, item, head))
		return -1;
	p = *pool;
	/* Share medium mappings across the pool. For large mappings amortize
	 * pagemap reads and worker wakeups over the full block capacity. */
	chunk_pages = DIV_ROUND_UP(vma_area_len(vma) / PAGE_SIZE, p->count);
	chunk_pages = min(chunk_pages, (u64)SCAN_PAGES);
	/* Retire blocks in address order, independently of completion order.
	 * Drain the VMA before returning to the serial path for special mappings. */
	while (start < e->end || pending) {
		while (start < e->end && pending < p->count) {
			unsigned int i = (p->next + pending) % p->count;
			u64 end = min((u64)e->end, start + chunk_pages * PAGE_SIZE);

			submit(&p->worker[i], e, parent, start, end);
			start = end;
			pending++;
		}
		if (emit(&p->worker[p->next], im)) {
			pr_err("Scan worker %u failed in VMA %#llx\n", p->next, (unsigned long long)e->start);
			return -1;
		}
		p->next = (p->next + 1) % p->count;
		pending--;
	}
	return 0;
}

static void add_counts(struct dc_scan_counts *dst, const struct dc_scan_counts *src)
{
	dst->blocks += src->blocks;
	dst->pages += src->pages;
	dst->present += src->present;
	dst->parent += src->parent;
	dst->runs += src->runs;
	dst->range_pages += src->range_pages;
	dst->regions += src->regions;
	dst->pread_pages += src->pread_pages;
}

int dc_scan_close(struct dc_scan *p)
{
	bool joined = true;
	unsigned int i;
	int ret = 0;

	if (!p)
		return 0;
	for (i = 0; i < p->count; i++) {
		struct scan_worker *w = &p->worker[i];

		pthread_mutex_lock(&w->lock);
		w->state = STOP;
		pthread_cond_signal(&w->changed);
		pthread_mutex_unlock(&w->lock);
	}
	for (i = 0; i < p->count; i++) {
		struct scan_worker *w = &p->worker[i];

		if (pthread_join(w->thread, NULL)) {
			pr_err("Cannot join scan worker %u\n", i);
			joined = false;
			ret = -1;
			continue;
		}
		if (w->error || (slots[i].pin >= 0 && slots[i].pin != w->cpu))
			ret = -1;
		cnt_add(CNT_PAGES_WRITTEN, w->counts.present);
		cnt_add(CNT_PAGES_SKIPPED_PARENT, w->counts.parent);
		if (!slots[i].counts.blocks && w->counts.blocks)
			dc_scan_stats.active++;
		slots[i].observed = dc_scan_stats.pools <= 1 || slots[i].observed == w->cpu ? w->cpu : -1;
		add_counts(&slots[i].counts, &w->counts);
		add_counts(&dc_scan_stats.total, &w->counts);
		pmc_fini(&w->pmc);
		pthread_mutex_destroy(&w->lock);
		pthread_cond_destroy(&w->changed);
	}
	/* A failed join leaves ownership with the thread. */
	if (joined)
		free(p);
	return ret;
}

void dc_scan_report(void)
{
	unsigned int i;

	if (!dc_scan_stats.pools)
		return;
	for (i = 0; i < dc_scan_stats.workers; i++) {
		struct dc_scan_counts *c = &slots[i].counts;

		pr_msg("DSA_SCAN_WORKER index=%u cpu=%d blocks=%llu pages=%llu present=%llu parent=%llu runs=%llu\n",
		       i, slots[i].observed, c->blocks, c->pages, c->present, c->parent, c->runs);
	}
}
