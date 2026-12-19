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

int pmc_fill(pmc_t *pmc, u64 start, u64 end)
{
	size_t i;

	pmc->start = start;
	pmc->end = min(end, start + 7 * PAGE_SIZE);
	pmc->regs_idx = pmc->regs_len = 0;
	for (i = 0; i < ARRAY_SIZE(input); i++)
		if (input[i].start < pmc->end && input[i].end > start) {
			struct page_region *r = &pmc->regs[pmc->regs_len++];

			*r = input[i];
			r->start = max((u64)r->start, start);
			r->end = min((u64)r->end, (u64)pmc->end);
		}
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
	free(item);
	puts("Range classification matches per-page oracle");
	return 0;
}
