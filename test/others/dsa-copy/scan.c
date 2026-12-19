/* Build after make criu with the criu/dsa-scan.o include/config flags,
 * -ffunction-sections -fdata-sections -Wl,--gc-sections -pthread.
 * Exercise the real selectors with a finite synthetic PAGEMAP_SCAN stream. */
#include <assert.h>
#include "criu/mem.c"
#include "criu/dsa-scan.c"

struct cr_options opts;
struct kerndat_s kdat;

void print_on_level(unsigned int level, const char *format, ...)
{
	abort();
}

static struct page_region input[128];
static unsigned int fills;
static bool trailing_region;
static enum { NORMAL, INTERRUPT, READ_ERROR, NO_PROGRESS, OVERRUN, UNALIGNED } injection;
static pthread_barrier_t second_block;

int pmc_fill(pmc_t *pmc, u64 start, u64 end)
{
	size_t i;

	pmc->start = start;
	pmc->end = min(end, start + 7 * PAGE_SIZE);
	/* Stop after one complete block and a short walk in the second. */
	if (injection && start == (257 + 7) * PAGE_SIZE) {
		if (injection == INTERRUPT) {
			struct scan_worker *worker = &early.pool->worker[1];

			pthread_barrier_wait(&second_block);
			pthread_mutex_lock(&worker->lock);
			while (!early.cancel) {
				pthread_mutex_unlock(&worker->lock);
				sched_yield();
				pthread_mutex_lock(&worker->lock);
			}
			pthread_mutex_unlock(&worker->lock);
		} else if (injection == READ_ERROR) {
			return -1;
		} else {
			pmc->end = injection == NO_PROGRESS ? start : injection == OVERRUN ? end + PAGE_SIZE : start + 1;
			return 0;
		}
	}
	pmc->regs_idx = pmc->regs_len = 0;
	for (i = 0; i < ARRAY_SIZE(input); i++)
		if (input[i].start < pmc->end && input[i].end > start) {
			struct page_region *r = &pmc->regs[pmc->regs_len++];

			*r = input[i];
			r->start = max((u64)r->start, start);
			/* Model a filled ioctl vector with regions extending
			 * beyond the actual walk_end, including a trailing PMD. */
			r->end = min((u64)r->end, trailing_region ? end : (u64)pmc->end);
		}
	if (trailing_region && pmc->end < end && !pmc->regs_len)
		pmc->regs[pmc->regs_len++] = (struct page_region){ pmc->end, end, PAGE_IS_PRESENT };
	fills++;
	return 0;
}

static void compare(struct scan_worker *w)
{
	struct page_region oracle[128];
	pmc_t old = { .regs = oracle };
	u64 addr;
	unsigned int i = 0;

	w->counts = (struct dc_scan_counts){};
	assert(!classify(w));
	for (addr = w->entry.start; addr < w->entry.end; addr += PAGE_SIZE) {
		struct page_info info = {};
		u32 expected = 0, actual = 0;

		assert(!should_dump_page(&old, &w->entry, addr, &info));
		if (info.next == addr)
			expected = dc_page_flags(w->item, &w->entry, addr, w->parent, info.softdirty);
		while (i < w->nr && w->runs[i].address + w->runs[i].length <= addr)
			i++;
		if (i < w->nr && w->runs[i].address <= addr)
			actual = w->runs[i].flags;
		assert(expected == actual);
	}
	assert(w->counts.range_pages == w->counts.present + w->counts.parent);
}

u64 dc_scan_now(void)
{
	static u64 ticks;
	return ++ticks;
}

/* The partial block contains dirty pages. Losing even one must fail. */
static void check_partial(struct scan_worker *w, struct vma_area *vma, u64 mid)
{
	VmaEntry all = w->entry;
	unsigned int before = fills;

	assert(early.blocks == 1 && early.covered == 256 && early.regions > early.cache->blocks[0].nr);
	early.next = 0;
	w->counts = (struct dc_scan_counts){};
	w->saved = lookup(w->item, vma, true, all.start, mid);
	w->entry.end = mid;
	assert(w->saved && !classify(w) && fills == before && w->counts.reused == 256);
	w->entry = all;
	w->saved = lookup(w->item, vma, true, mid, all.end);
	w->entry.start = mid;
	assert(!w->saved && !classify(w) && fills > before && w->counts.reused == 256);
	assert(w->counts.parent == 1 && w->counts.present == 511 && w->counts.pages == 512);
	w->entry = all;
}

/* Cancel from the host both before the worker enters its loop and while
 * it may be sampling. No consumption or teardown before the IDLE fence. */
static void check_stop(struct scan_worker *w, struct vma_area *vma, u64 mid)
{
	struct dc_scan *p = calloc(1, sizeof(*p) + 2 * sizeof(*w));
	struct scan_worker *other;
	unsigned int i;

	assert(p);
	early.pool = p;
	other = &p->worker[1];
	other->pmc = w->pmc;
	other->started = true;
	assert(!pthread_mutex_init(&other->lock, NULL));
	assert(!pthread_cond_init(&other->changed, NULL));
	assert(!pthread_barrier_init(&second_block, NULL, 2));
	for (i = 0; i < 32; i++) {
		early.cancel = early.stopped = false;
		early.blocks = early.regions = early.covered = 0;
		injection = i == 0 ? INTERRUPT : NORMAL;
		other->state = PRESCAN;
		assert(!pthread_create(&other->thread, NULL, scan_loop, other));
		if (i == 0)
			pthread_barrier_wait(&second_block);
		if (i % 2)
			usleep(50);
		dc_scan_early_stop();
		pthread_mutex_lock(&other->lock);
		assert(other->state == IDLE && (early.stopped || early.covered == 512));
		other->state = STOP;
		pthread_cond_signal(&other->changed);
		pthread_mutex_unlock(&other->lock);
		assert(!pthread_join(other->thread, NULL));
		if (i == 0) {
			assert(early.stopped && !early.failed);
			injection = NORMAL;
			check_partial(w, vma, mid);
		}
	}
	pthread_barrier_destroy(&second_block);
	pthread_cond_destroy(&other->changed);
	pthread_mutex_destroy(&other->lock);
	early.pool = NULL;
	free(p);
}

static void check_early(struct scan_worker *w)
{
	struct pstree_item *item = w->item;
	struct pid pid = { .real = 12, .ns = { { .virt = 12 } } };
	ThreadCoreEntry tc = {};
	CoreEntry core = { .thread_core = &tc };
	CoreEntry *cores[] = { &core, &core };
	RseqEntry rseq = { .rseq_abi_pointer = PAGE_SIZE, .rseq_abi_size = 32 };
	VmaEntry hint = w->entry, *hints[] = { &hint };
	MmEntry mm = { .n_vmas = 1, .vmas = hints };
	struct vma_area vma = { .e = &w->entry, .scan_stable = true };
	const struct early_block *b;
	unsigned int old_fills, fault;
	u64 lo = PAGE_SIZE, mid = 257 * PAGE_SIZE, hi = 513 * PAGE_SIZE;

	item->pid = &pid;
	item->core = cores;
	dmpi(item)->thread_sp[0] = dmpi(item)->thread_sp[1] = hi + PAGE_SIZE;
	kdat.task_size = hi + PAGE_SIZE;
	dc_scan_stats.workers = 2;
	hint.prot = PROT_READ | PROT_WRITE;
	hint.end = hi;
	w->entry = hint;
	w->parent = true;
	early.cache = malloc(sizeof(*early.cache));
	assert(early.cache);
	early.item = item;
	early.mm = &mm;
	trailing_region = true;
	memset(input, 0, sizeof(input));
	input[0] = (struct page_region){ lo, lo + PAGE_SIZE, PAGE_IS_PRESENT };
	input[1] = (struct page_region){ lo + PAGE_SIZE, mid, PAGE_IS_PRESENT | PAGE_IS_SOFT_DIRTY };
	prescan(w);
	assert(early.blocks == 2 && early.covered == 512);
	assert(!lookup(item, &vma, false, lo, mid));
	pid.ns[0].virt = 13;
	assert(!lookup(item, &vma, true, lo, mid));
	pid.ns[0].virt = 12;
	assert(reusable(item, &vma, &hint));
	vma.scan_stable = false;
	assert(!lookup(item, &vma, true, lo, mid));
	early.next = 0;
	vma.scan_stable = true;
	tc.rseq_entry = &rseq;
	assert(!reusable(item, &vma, &hint));
	tc.rseq_entry = NULL;
	dmpi(item)->thread_sp[0] = mid;
	assert(!reusable(item, &vma, &hint));
	dmpi(item)->thread_sp[0] = hi;
	w->entry.prot = PROT_READ;
	assert(!reusable(item, &vma, &hint));
	w->entry.prot |= PROT_EXEC;
	assert(!candidate(&w->entry));
	w->entry = hint;
	w->entry.end += PAGE_SIZE;
	assert(!reusable(item, &vma, &hint));
	w->entry = hint;
	b = lookup(item, &vma, true, lo, mid);
	assert(b && b->nr);
	old_fills = fills;
	w->saved = b;
	w->entry.end = mid;
	w->counts = (struct dc_scan_counts){};
	assert(!classify(w) && w->counts.reused == 256 && w->counts.parent == 1 && w->counts.present == 255);
	w->entry = hint;
	w->saved = lookup(item, &vma, true, mid, hi);
	assert(w->saved && !w->saved->nr);
	w->entry.start = mid;
	assert(!classify(w) && !w->nr && fills == old_fills && w->counts.reused == 512);
	assert(!lookup(item, &vma, true, hi, hi + PAGE_SIZE));
	w->saved = NULL;
	w->entry = hint;
	assert(!classify(w) && fills > old_fills && w->counts.reused == 512);
	early.blocks = early.covered = 0;
	early.regions = EARLY_REGIONS - 1;
	prescan(w);
	assert(early.full && !early.covered && !early.blocks);
	early.cancel = true;
	early.full = false;
	prescan(w);
	assert(early.stopped && !early.covered && !early.blocks);
	input[2] = (struct page_region){ mid, hi, PAGE_IS_PRESENT | PAGE_IS_SOFT_DIRTY };
	early.cancel = early.stopped = false;
	for (fault = READ_ERROR; fault <= UNALIGNED; fault++) {
		injection = fault;
		early.blocks = early.regions = early.covered = 0;
		prescan(w);
		assert(early.failed && !early.stopped && !early.full);
		early.failed = false;
		injection = NORMAL;
		check_partial(w, &vma, mid);
	}
	check_stop(w, &vma, mid);
	puts("32 worker stops including a partial block, read failure and 3 invalid walk ends passed");
	free(early.cache);
	puts("Prescan consumption, empty coverage, invalidation, capacity and cancellation passed");
}

int main(void)
{
	static struct scan_worker w;
	struct page_region regs[128];
	uint64_t sp[] = { 5 * PAGE_SIZE + 15, 9 * PAGE_SIZE + 32 };
	struct pstree_item *item = calloc(1, sizeof(*item) + sizeof(struct dmp_info));
	unsigned int i, n;

	assert(item);
	item->nr_threads = ARRAY_SIZE(sp);
	dmpi(item)->thread_sp = sp;
	w.item = item;
	w.pmc.regs = regs;
	w.entry.start = PAGE_SIZE;
	w.entry.end = 129 * PAGE_SIZE;
	w.entry.flags = MAP_PRIVATE | MAP_ANONYMOUS;
	w.entry.status = VMA_AREA_REGULAR | VMA_ANON_PRIVATE;
	opts.img_parent = (char *)"../parent";
	opts.track_mem = true;
	w.parent = true;
	compare(&w);
	assert(!w.nr);
	input[0] = (struct page_region){ 0, 130 * PAGE_SIZE, PAGE_IS_PRESENT };
	compare(&w);
	assert(w.nr == 1 && w.counts.parent == 128);
	input[0].categories |= PAGE_IS_SOFT_DIRTY;
	compare(&w);
	assert(w.counts.present == 128);
	sp[0] = 8 * PAGE_SIZE;
	compare(&w);
	for (n = 0; n < 128; n++) {
		for (i = 0; i < 128; i++) {
			u64 mask = i % 2 ? PAGE_IS_SWAPPED : PAGE_IS_PRESENT | PAGE_IS_SOFT_DIRTY;

			if (n && i % (1 + n) == 0)
				mask |= PAGE_IS_GUARD;
			input[i] = (struct page_region){ (i + 1) * PAGE_SIZE, (i + 2) * PAGE_SIZE, mask };
			if (n && (i + n) % 5 == 0)
				input[i] = (struct page_region){};
		}
		w.parent = n % 3 != 1;
		sp[0] = n * PAGE_SIZE + n;
		compare(&w);
	}
	assert(fills > 128);
	assert(!pthread_mutex_init(&w.lock, NULL));
	check_early(&w);
	pthread_mutex_destroy(&w.lock);
	free(item);
	puts("Range classification matches per-page oracle");
	return 0;
}
