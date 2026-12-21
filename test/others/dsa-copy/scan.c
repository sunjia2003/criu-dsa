/* Build after make criu with the criu/dsa-scan.o include/config flags,
 * -ffunction-sections -fdata-sections -Wl,--gc-sections -pthread.
 * Exercise the real selectors with a finite synthetic PAGEMAP_SCAN stream.
 * Run scan --real to also exercise Linux PAGEMAP_SCAN and VmFlags on
 * anonymous mappings owned by this test process. */
#include <assert.h>
#define task_size_check parser_task_size_check
#include "criu/proc_parse.c"
#undef task_size_check
/* Older linux/fs.h has PAGEMAP_SCAN but lacks the guard category. */
#ifndef PAGE_IS_GUARD
#define PAGE_IS_GUARD (1 << 8)
#endif
#include "criu/mem.c"
#define inherited_fd dc_test_inherited_fd
#include "criu/dsa-copy.c"
#undef inherited_fd
#include "criu/dsa-scan.c"
int kernel_pmc_fill(pmc_t *pmc, u64 start, u64 end);
#define pmc_fill kernel_pmc_fill
#include "criu/pagemap-cache.c"
#undef pmc_fill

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

	if (pmc->regs_max_len) {
		fills++;
		return kernel_pmc_fill(pmc, start, end);
	}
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

/* Compare the ordered output of lookup() with a second walk of the same
 * page table. Check every address, including holes, and the merged tasks. */
static void compare_resize(struct scan_worker *w, struct vma_area *vma, u64 expected_reuse)
{
	struct dc_image im = {};
	struct dc_task *tasks;
	VmaEntry *e = vma->e;
	u64 start, step = block_pages(e, dc_scan_stats.workers) * PAGE_SIZE;
	unsigned int i, task = 0, range = 0;

	memset(&dc, 0, sizeof(dc));
	dc.arena = calloc(1, DC_DATA_OFFSET);
	assert(dc.arena);
	dc.limit = UINT32_MAX;
	tasks = dc.arena + DC_TASK_OFFSET;
	w->counts = (struct dc_scan_counts){};
	for (start = e->start; start < e->end; start += step) {
		unsigned int before = fills;
		u64 end = min(start + step, (u64)e->end);

		w->entry = *e;
		w->entry.start = start;
		w->entry.end = end;
		w->saved = lookup(w->item, vma, true, start, end);
		assert(!!w->saved == (start - e->start < expected_reuse * PAGE_SIZE));
		assert(!classify(w));
		assert(w->saved ? fills == before : fills > before);
		for (i = 0; i < w->nr; i++) {
			struct scan_run *run = &w->runs[i];

			assert(!dc_append_range(&im, run->address, run->address, run->flags, run->length));
		}
	}
	assert(w->counts.reused == expected_reuse);
	w->saved = NULL;
	for (start = e->start; start < e->end; start += step) {
		u64 addr;

		w->entry.start = start;
		w->entry.end = min(start + step, (u64)e->end);
		assert(!classify(w));
		i = 0;
		for (addr = start; addr < w->entry.end; addr += PAGE_SIZE) {
			u32 expected = 0, actual = 0;

			if (i < w->nr && w->runs[i].address <= addr) {
				expected = w->runs[i].flags;
				if (addr + PAGE_SIZE == w->runs[i].address + w->runs[i].length)
					i++;
			}
			if (range < im.nr && im.ranges[range].address <= addr) {
				struct dc_range *r = &im.ranges[range];

				actual = r->flags;
				if (addr == r->address && range)
					assert(r[-1].address + r[-1].length < addr || r[-1].flags != actual);
				if (addr == r->address && (actual & PE_PRESENT)) {
					assert(task < dc.ntasks && tasks[task].src_addr == addr &&
					       tasks[task].copy_len == r->length);
					task++;
				}
				if (addr + PAGE_SIZE == r->address + r->length)
					range++;
			}
			assert(actual == expected);
		}
		assert(i == w->nr);
	}
	assert(range == im.nr && task == dc.ntasks);
	assert(w->counts.pages == 2 * (vma_entry_len(e) / PAGE_SIZE));
	printf("%lu addresses, %lu reused, %u merged tasks, no classification differences\n",
	       (unsigned long)(vma_entry_len(e) / PAGE_SIZE), (unsigned long)expected_reuse, task);
	free(im.ranges);
	free(dc.arena);
}

static void begin_walk(struct scan_worker *w, MmEntry *mm)
{
	struct early_cache *cache = early.cache;

	memset(&early, 0, sizeof(early));
	early.cache = cache;
	early.item = w->item;
	early.mm = mm;
	prescan(w);
	assert(!early.failed && !early.stopped && !early.full);
}

static void check_resize(struct scan_worker *w, MmEntry *mm)
{
	struct pstree_item *item = w->item;
	VmaEntry *hint = mm->vmas[0], e;
	struct vma_area area = { .e = &e, .scan_stable = true };
	ThreadCoreEntry *tc = item->core[0]->thread_core;
	RseqEntry rseq = { .rseq_abi_size = 32 };
	u64 lo = hint->start, step = (u64)SCAN_PAGES * PAGE_SIZE, mid = lo + step;
	u64 size = 1UL << 20;
	uint64_t *sp = dmpi(item)->thread_sp;
	unsigned int i;

	hint->end = lo + 140 * size;
	kdat.task_size = lo + 160 * size;
	sp[0] = sp[1] = kdat.task_size - PAGE_SIZE;
	memset(input, 0, sizeof(input));
	input[0] = (struct page_region){ lo, mid - 3 * PAGE_SIZE, PAGE_IS_PRESENT };
	input[1] = (struct page_region){ mid - 2 * PAGE_SIZE, mid + 5 * PAGE_SIZE, PAGE_IS_PRESENT | PAGE_IS_SOFT_DIRTY };
	input[2] = (struct page_region){ mid + 5 * PAGE_SIZE, mid + step + PAGE_SIZE, PAGE_IS_PRESENT };
	input[3] = (struct page_region){ mid + step + PAGE_SIZE, kdat.task_size, PAGE_IS_PRESENT | PAGE_IS_SOFT_DIRTY };
	e = *hint;
	begin_walk(w, mm);
	compare_resize(w, &area, vma_entry_len(&e) / PAGE_SIZE);
	assert(!early.l2_candidate_pages && !early.l2_hit_pages && !early.l2_unstable_pages);
	for (i = 0; i < 2; i++) {
		e.end = lo + (i ? 132 : 144) * size;
		begin_walk(w, mm);
		assert(!reusable(item, &area, hint));
		compare_resize(w, &area, 2 * SCAN_PAGES);
		assert(early.l2_candidate_pages == 2 * SCAN_PAGES && early.l2_hit_pages == 2 * SCAN_PAGES);
		assert(!early.unsafe && !early.l2_unstable_pages && early.changed == (e.end - mid - step) / PAGE_SIZE);
		assert(w->counts.present && w->counts.parent && w->counts.range_pages < w->counts.pages);
	}
	/* Each rejection must leave the next exact match available. */
	for (i = 0; i < 10; i++) {
		VmaEntry saved = e;

		begin_walk(w, mm);
		switch (i) {
		case 0: area.scan_stable = false; break;
		case 1: e.prot = PROT_READ; break;
		case 2: sp[1] = e.end - 1; break;
		case 3: rseq.rseq_abi_pointer = e.end - 32; tc->rseq_entry = &rseq; break;
		case 4: dmpi(item)->thread_sp = NULL; break;
		case 5: e.pgoff += PAGE_SIZE; break;
		case 6: e.madv = 1; break;
		case 7: e.flags |= MAP_NORESERVE; break;
		case 8: e.status |= VMA_AREA_HEAP; break;
		case 9: e.prot |= PROT_EXEC; break;
		}
		assert(!lookup(item, &area, true, lo, mid));
		assert(early.unsafe == SCAN_PAGES && early.l2_candidate_pages == SCAN_PAGES);
		assert(!early.l2_hit_pages && early.l2_unstable_pages == (i ? 0 : SCAN_PAGES));
		e = saved;
		area.scan_stable = true;
		tc->rseq_entry = NULL;
		dmpi(item)->thread_sp = sp;
		sp[1] = sp[0];
		assert(lookup(item, &area, true, mid, mid + step) == &early.cache->blocks[1]);
		assert(early.next == 2 && early.l2_hit_pages == SCAN_PAGES);
	}
	begin_walk(w, mm);
	assert(!lookup(item, &area, false, lo, mid));
	item->pid->ns[0].virt++;
	assert(!lookup(item, &area, true, lo, mid));
	item->pid->ns[0].virt--;
	assert(!early.next && !early.l2_candidate_pages);
	e.start = mid;
	assert(!lookup(item, &area, true, mid, mid + step) && !early.l2_candidate_pages);
	e.start = lo;
	begin_walk(w, mm);
	assert(!lookup(item, &area, true, lo + PAGE_SIZE, mid + PAGE_SIZE));
	assert(!early.l2_candidate_pages && early.changed == SCAN_PAGES);
	assert(lookup(item, &area, true, mid, mid + step) == &early.cache->blocks[1]);
	begin_walk(w, mm);
	early.blocks = 1;
	early.covered = SCAN_PAGES;
	compare_resize(w, &area, SCAN_PAGES);
	assert(early.l2_hit_pages == SCAN_PAGES && early.changed == (e.end - mid) / PAGE_SIZE);
	hint->end = lo + 512 * PAGE_SIZE;
	e.end = lo + 514 * PAGE_SIZE;
	begin_walk(w, mm);
	compare_resize(w, &area, 0);
	assert(early.changed == 514 && !early.l2_candidate_pages);
	/* Both halves start on the same boundaries, but the shared leading
	 * block is only 257 pages. Exact block identity alone is insufficient. */
	hint->end += PAGE_SIZE;
	begin_walk(w, mm);
	compare_resize(w, &area, 0);
	assert(early.unsafe == 257 && early.changed == 257 && !early.l2_candidate_pages);
	puts("L1 full/short, L2 growth/shrink, safety, PID, parent, cursor, partial and small blocks passed");
}

/* Optional Linux test. Only the private test process clears its own soft-dirty
 * bits. The target range is quiescent between the two independent scans. */
static void read_mapping(struct vma_area *vma, unsigned long addr, unsigned long len)
{
	VmaEntry *e = vma->e;
	FILE *f = fopen("/proc/self/smaps", "r");
	char line[1024], perms[5];
	unsigned long lo, hi, off;
	bool found = false;

	assert(f);
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%lx-%lx %4s %lx", &lo, &hi, perms, &off) == 4) {
			found = lo == addr;
			if (found) {
				assert(hi == addr + len && perms[0] == 'r' && perms[3] == 'p');
				*e = (VmaEntry){ .start = lo, .end = hi, .pgoff = off,
						 .flags = MAP_PRIVATE | MAP_ANONYMOUS,
						 .status = VMA_AREA_REGULAR | VMA_ANON_PRIVATE,
						 .prot = PROT_READ | (perms[1] == 'w' ? PROT_WRITE : 0) };
			}
		} else if (found && !strncmp(line, "VmFlags:", 8)) {
			printf("%s", line);
			parse_vma_vmflags(line + 9, vma);
			fclose(f);
			return;
		}
	}
	assert(0 && "test mapping not found");
}

static void real_resize(struct scan_worker *w, MmEntry *mm)
{
	const size_t mb = 1UL << 20, orig = 140 * mb, len = 150 * mb;
	int rw = PROT_READ | PROT_WRITE, flags = MAP_PRIVATE | MAP_ANONYMOUS;
	unsigned int i;

	w->pmc.fd = open("/proc/self/pagemap", O_RDONLY);
	assert(w->pmc.fd >= 0);
	w->pmc.regs_max_len = ARRAY_SIZE(input);
	w->pmc.map_len = SCAN_PAGES * sizeof(u64);
	kdat.task_size = (unsigned long)-1;
	for (i = 0; i < 4; i++) {
		VmaEntry e;
		struct vma_area old = { .e = mm->vmas[0] }, now = { .e = &e };
		char *mem = mmap(NULL, len, PROT_NONE, flags, -1, 0), *base;
		size_t current = (i == 0 || i == 2 ? 144 : 132) * mb;
		int fd;

		assert(mem != MAP_FAILED);
		base = mem + PAGE_SIZE;
		assert(!mprotect(base, orig, rw));
		base[0] = base[64 * mb] = base[128 * mb] = 1;
		fd = open("/proc/self/clear_refs", O_WRONLY);
		assert(fd >= 0 && write(fd, "4", 1) == 1);
		close(fd);
		printf("case=%s before ", (const char *[]){ "grow", "shrink", "replace", "readonly" }[i]);
		read_mapping(&old, (unsigned long)base, orig);
		if (i == 2) {
			assert(mmap(base, current, rw, flags | MAP_FIXED, -1, 0) == base);
			base[0] = 3;
		} else if (!i) {
			assert(!mprotect(base + orig, current - orig, rw));
		} else {
			assert(!munmap(base + current, orig - current));
		}
		base[64 * mb - PAGE_SIZE] = base[64 * mb] = base[current - PAGE_SIZE] = 2;
		if (i == 3)
			assert(!mprotect(base, current, PROT_READ));
		begin_walk(w, mm);
		read_mapping(&now, (unsigned long)base, current);
		assert(early.blocks == 3 && old.e->start == e.start && old.e->end != e.end);
		if (i == 2)
			assert(!now.scan_stable);
		if (i == 3)
			assert(e.prot != old.e->prot);
		compare_resize(w, &now, i < 2 && now.scan_stable ? 2 * SCAN_PAGES : 0);
		assert(early.l2_candidate_pages == 2 * SCAN_PAGES);
		assert(early.l2_unstable_pages == (now.scan_stable ? 0 : 2 * SCAN_PAGES));
		assert(early.unsafe + early.l2_hit_pages == early.l2_candidate_pages);
		printf("stable=%d candidates=%llu hits=%llu unstable=%llu unsafe=%llu unmatched=%llu\n",
		       now.scan_stable, early.l2_candidate_pages, early.l2_hit_pages, early.l2_unstable_pages,
		       early.unsafe, early.changed);
		assert(!munmap(mem, len));
	}
	close(w->pmc.fd);
}

static void check_early(struct scan_worker *w, bool real)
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
	assert(!early.l2_candidate_pages && !early.l2_hit_pages && !early.l2_unstable_pages);
	check_resize(w, &mm);
	if (real)
		real_resize(w, &mm);
	puts("32 worker stops including a partial block, read failure and 3 invalid walk ends passed");
	free(early.cache);
	puts("Prescan consumption, empty coverage, invalidation, capacity and cancellation passed");
}

int main(int argc, char **argv)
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
	assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "--real")));
	check_early(&w, argc == 2);
	pthread_mutex_destroy(&w.lock);
	free(item);
	puts("Range classification matches per-page oracle");
	return 0;
}
