/* Exercise the production worker handoff, ordered emit and final task merge.
 * Pagemap input, Compel transport and CRIU diagnostics are simulated. */
#include <assert.h>
#include "criu/mem.c"
#define inherited_fd dc_test_inherited_fd
#include "criu/dsa-copy.c"
#undef inherited_fd
#include "criu/dsa-scan.c"

struct cr_options opts;
struct kerndat_s kdat;

void print_on_level(unsigned int level, const char *format, ...)
{
	abort();
}

void cnt_add(int c, unsigned long val)
{
}

static unsigned calls, sends, syncs, prefix;
static struct dc_task first_tasks[DC_WINDOW];
static int failed_socket = -1;

int compel_rpc_call(unsigned int cmd, struct parasite_ctl *ctl)
{
	struct dc_image *im = (void *)ctl;
	struct dc_header *h = dc.arena;

	assert(cmd == PARASITE_CMD_DSA_COPY && !calls++);
	prefix = im->pipe.rpc->streaming ? h->progress - im->first : 0;
	assert(prefix <= DC_WINDOW);
	memcpy(first_tasks, dc.arena + DC_TASK_OFFSET + im->first * sizeof(struct dc_task),
	       prefix * sizeof(struct dc_task));
	return 0;
}

int compel_util_send_fd(struct parasite_ctl *ctl, int fd)
{
	struct dc_image *im = (void *)ctl;

	assert(calls == 1 && !sends++);
	if (im->pipe.init_early && failed_socket < 0) {
		assert(prefix == 0 && im->pipe.rpc->streaming);
		__atomic_store_n(&im->pipe.rpc->result.parasite_ready, dc_now(), __ATOMIC_RELEASE);
	}
	return failed_socket < 0 ? 0 : -1;
}

int compel_rpc_sock(struct parasite_ctl *ctl)
{
	return failed_socket;
}

int compel_rpc_sync(unsigned int cmd, struct parasite_ctl *ctl)
{
	struct dc_image *im = (void *)ctl;
	struct dc_header *h = dc.arena;
	struct dc_rpc *a = im->pipe.rpc;
	struct dc_task *tasks = dc.arena + DC_TASK_OFFSET;
	unsigned i;

	assert(sends == 1 && !syncs++);
	assert(a->first == im->first && a->offset == im->offset);
	if (a->streaming) {
		assert(!memcmp(tasks + im->first, first_tasks, prefix * sizeof(*tasks)));
		assert(h->desc_count == 0 && (h->progress & DC_PROGRESS_MASK) == dc.ntasks);
		assert(a->count == DC_TASK_BYTES / sizeof(*tasks) - im->first);
		assert(a->length == dc.limit - im->offset);
		if (h->progress & DC_PROGRESS_CANCEL)
			return -1;
		assert(h->progress & DC_PROGRESS_DONE);
	} else {
		assert(!h->progress && a->count == dc.ntasks - im->first && a->length == im->length);
	}
	for (i = im->first; i < dc.ntasks; i++) {
		a->result.completed++;
		a->result.bytes += tasks[i].copy_len;
	}
	return 0;
}

#define BASE (0x20000000UL)
#define PAGES (3 * SCAN_PAGES + 53)

static unsigned int input[PAGES];
static bool use_pread;

int pmc_init(pmc_t *p, pid_t pid, const struct list_head *head, size_t size)
{
	assert(size == SCAN_PAGES * PAGE_SIZE);
	if (use_pread)
		p->map = calloc(SCAN_PAGES, sizeof(*p->map));
	else
		p->regs = calloc(SCAN_PAGES, sizeof(*p->regs));
	assert(p->map || p->regs);
	return 0;
}

void pmc_fini(pmc_t *p)
{
	free(p->map);
	free(p->regs);
}

int pmc_fill(pmc_t *p, u64 start, u64 end)
{
	u64 addr;

	p->start = start;
	p->end = min(end, start + (p->map ? SCAN_PAGES : 997U) * PAGE_SIZE);
	p->regs_idx = p->regs_len = 0;
	for (addr = start; addr < p->end; addr += PAGE_SIZE) {
		unsigned int cat = input[(addr - BASE) / PAGE_SIZE];
		struct page_region *last = p->regs_len ? &p->regs[p->regs_len - 1] : NULL;

		if (p->map) {
			u64 val = cat & PAGE_IS_GUARD ? PME_GUARD_REGION : cat ? PME_PRESENT | 1 : 0;

			p->map[(addr - start) / PAGE_SIZE] = val | (cat & PAGE_IS_SOFT_DIRTY ? PME_SOFT_DIRTY : 0);
		} else if (cat) {
			if (last && last->categories == cat && last->end == addr)
				last->end += PAGE_SIZE;
			else
				p->regs[p->regs_len++] = (struct page_region){ addr, addr + PAGE_SIZE, cat };
		}
	}
	return 0;
}

/* Expected page identity is computed without is_stack(), PAGE_MASK or the selector. */
static int check_stack(struct pstree_item *item, VmaEntry *e)
{
	uint64_t *sp = dmpi(item)->thread_sp;
	unsigned int offsets[] = { 0, 1, PAGE_SIZE / 2, PAGE_SIZE - 1 };
	unsigned int i, j, errors = 0;

	for (i = 0; i < ARRAY_SIZE(offsets); i++) {
		sp[0] = BASE + SCAN_PAGES * PAGE_SIZE + offsets[i];
		sp[1] = BASE + (SCAN_PAGES + 2) * PAGE_SIZE + 17;
		for (j = SCAN_PAGES - 2; j < SCAN_PAGES + 5; j++) {
			u64 addr = BASE + j * PAGE_SIZE;
			bool stack = j == SCAN_PAGES || j == SCAN_PAGES + 2;
			u32 flags = PE_PRESENT | (stack ? 0 : PE_LAZY);

			if (is_stack(item, addr) != stack || dc_page_flags(item, e, addr, true, true) != flags ||
			    dc_page_flags(item, e, addr, false, false) != flags ||
			    dc_page_flags(item, e, addr, true, false) != PE_PARENT)
				errors++;
		}
	}
	printf("stack: %zu addresses, %u errors\n", ARRAY_SIZE(offsets) * 7, errors);
	return !!errors;
}

static void check_blocks(struct pstree_item *item, VmaEntry *e, bool parent, unsigned int stream)
{
	struct dc_scan *pool = NULL;
	struct vma_area vma = { .e = e };
	struct dc_image im = {};
	struct dc_rpc rpc;
	struct dc_task *tasks;
	pmc_t old = {};
	unsigned int i, n = 0, task = 0, written = 0, inherited = 0;
	int crossings = 0;

	memset(&dc, 0, sizeof(dc));
	dc.arena = calloc(1, DC_DATA_OFFSET);
	assert(dc.arena);
	dc.limit = UINT32_MAX;
	dc.pipeline = stream;
	dc.cfg.nr_wq = 4;
	dc.cfg.move_max = DC_MOVE_MAX;
	dc_copying = dc_scan_stats.fixed_edges = true;
	calls = sends = syncs = 0;
	assert(!dc_private_begin(&im, (void *)&im, &rpc));
	tasks = dc.arena + DC_TASK_OFFSET;
	pmc_init(&old, 0, NULL, SCAN_PAGES * PAGE_SIZE);
	assert(!dc_scan_vma(&pool, item, &vma, NULL, parent, &im));
	assert(pool->count == 2 && pool->worker[0].counts.blocks == 2 && pool->worker[1].counts.blocks == 2);
	assert(!dc_private_finish(&im, pool, 0));
	assert(calls == 1 && sends == 1 && syncs == 1 && im.pipe.active == !!stream);
	if (stream)
		assert(im.pipe.blocks_after_start == 3 && im.pipe.publish_count > 1);
	for (i = 0; i < PAGES; i++) {
		u64 addr = BASE + i * PAGE_SIZE;
		struct page_info info = {};
		struct dc_range *r;
		u32 flags = 0;

		assert(!should_dump_page(&old, e, addr, &info));
		if (info.next == addr)
			flags = dc_page_flags(item, e, addr, parent, info.softdirty);
		if (!flags) {
			assert(n == im.nr || im.ranges[n].address > addr);
			continue;
		}
		assert(n < im.nr);
		r = &im.ranges[n];
		assert(r->address <= addr && addr < r->address + r->length && r->flags == flags);
		if (addr == r->address) {
			if (n)
				assert(im.ranges[n - 1].address + im.ranges[n - 1].length < addr ||
				       im.ranges[n - 1].flags != flags);
			if (flags & PE_PRESENT) {
				u32 bytes = 0;

				do {
					assert(task < dc.ntasks && tasks[task].src_addr == addr + bytes);
					bytes += tasks[task++].copy_len;
				} while (stream && bytes < r->length);
				assert(bytes == r->length);
			}
		}
		if (i && i % SCAN_PAGES == 0 && r->address < addr)
			crossings++;
		if (flags == PE_PARENT)
			inherited++;
		else
			written++;
		if (addr + PAGE_SIZE == r->address + r->length)
			n++;
	}
	assert(crossings == 2 && task == dc.ntasks && n == im.nr);
	assert((u64)written * PAGE_SIZE == im.length && (u64)inherited * PAGE_SIZE == dc.parent_bytes);
	printf("%s parent=%d: %u addresses, 4 blocks, %u present, %u inherited, %u skipped, %u tasks, %d merged boundaries\n",
	       use_pread ? "pread" : "scan", parent, PAGES, written, inherited, PAGES - written - inherited, task, crossings);
	pmc_fini(&old);
	free(im.ranges);
	free(dc.arena);
}

/* Different task and byte thresholds, a nonzero global task offset, DONE
 * with/without new tasks, and failure after starting the one live RPC. */
static void check_terminal(unsigned int mode)
{
	enum { EMPTY, SMALL, COUNT, TAIL, CANCEL, FD_ERROR } test;
	const u32 span = DC_MOVE_MAX * DC_WINDOW;

	for (test = EMPTY; test <= FD_ERROR; test++) {
		struct dc_image im = { .first = 2, .offset = DC_DATA_OFFSET + PAGE_SIZE };
		struct dc_rpc rpc;
		struct dc_header *h;
		unsigned i;
		int sk[2], ret;

		dc = (typeof(dc)){ .arena = calloc(1, DC_DATA_OFFSET), .limit = UINT32_MAX,
				   .pipeline = mode, .ntasks = im.first, .next = im.offset,
				   .cfg = { .nr_wq = 4, .move_max = DC_MOVE_MAX } };
		h = dc.arena;
		assert(h);
		im.pipe.published_end = im.first;
		calls = sends = syncs = 0;
		if (test == FD_ERROR) {
			assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sk));
			failed_socket = sk[0];
			close(sk[1]);
		}
		ret = dc_private_begin(&im, (void *)&im, &rpc);
		if (test == FD_ERROR && mode == 2) {
			assert(ret && calls == 1 && sends == 1 && !syncs);
			close(sk[0]);
			failed_socket = -1;
			free(dc.arena);
			continue;
		}
		assert(!ret);
		if (mode == 2) {
			assert(h->progress == im.first && im.pipe.active && !im.pipe.publish_count);
			assert(im.pipe.host_ready_seen && im.pipe.scan_begin >= im.pipe.host_ready_seen);
		}
		assert(!dc_append(&im, 0, 0, PE_PARENT));
		if (test == COUNT) {
			for (i = 0; i < DC_WINDOW; i++)
				assert(!dc_append(&im, BASE + 2 * i * PAGE_SIZE, BASE + 2 * i * PAGE_SIZE, PE_PRESENT));
		} else if (test != EMPTY) {
			assert(!dc_append_range(&im, BASE, BASE, PE_PRESENT, test == SMALL ? PAGE_SIZE : span));
		}
		ret = dc_publish_block(&im);
		assert(!!ret == (test == FD_ERROR));
		if (test == TAIL) {
			assert(!dc_append(&im, BASE + span, BASE + span, PE_PRESENT));
			assert(!dc_publish_block(&im));
			assert(im.nr == 2 && im.ranges[1].length == span + PAGE_SIZE);
		}
		ret = dc_private_finish(&im, NULL, ret || test == CANCEL);
		assert(!!ret == (test >= CANCEL));
		assert(calls == 1 && sends == 1 && syncs == (test != FD_ERROR));
		if (test == FD_ERROR) {
			close(sk[0]);
			failed_socket = -1;
		} else if (test == CANCEL) {
			assert(h->progress & DC_PROGRESS_CANCEL);
		} else {
			assert(h->desc_count == dc.ntasks && h->data_bytes == PAGE_SIZE + im.length);
			if (test == SMALL && mode == 2) {
				assert(im.pipe.publish_count == 1 && !im.pipe.blocks_after_start);
				assert(im.pipe.first_publish == im.pipe.last_publish && im.pipe.first_tasks == 1);
				assert(im.pipe.first_bytes == PAGE_SIZE && im.pipe.last_bytes == PAGE_SIZE);
			} else {
				assert(im.pipe.publish_count == (test == COUNT ? 1 : test == TAIL ? 2 : 0));
				assert(im.pipe.last_bytes == (test == TAIL ? PAGE_SIZE : 0));
				if (test == EMPTY)
					assert(!im.pipe.first_publish && !im.pipe.first_bytes);
			}
		}
		free(im.ranges);
		free(dc.arena);
	}
	puts("Host publication, serial fallback, cancellation and FD failure passed");
}

int main(void)
{
	struct pstree_item *item = calloc(1, sizeof(*item) + sizeof(struct dmp_info));
	struct pid pid = { .real = 123 };
	uint64_t sp[2];
	VmaEntry e = { .start = BASE, .end = BASE + PAGES * PAGE_SIZE, .flags = MAP_PRIVATE | MAP_ANONYMOUS,
		       .status = VMA_AREA_REGULAR | VMA_ANON_PRIVATE, .prot = PROT_READ | PROT_WRITE };
	unsigned int i;
	int errors;

	assert(item);
	item->pid = &pid;
	item->nr_threads = ARRAY_SIZE(sp);
	dmpi(item)->thread_sp = sp;
	opts.track_mem = true;
	opts.img_parent = (char *)"../parent";
	dc_scan_stats.workers = 2;
	slots[0].pin = slots[1].pin = -1;
	errors = check_stack(item, &e);
	sp[0] = BASE + 33 * PAGE_SIZE + 7;
	sp[1] = BASE + (3 * SCAN_PAGES - 2) * PAGE_SIZE + 13;
	for (i = 0; i < PAGES; i++) {
		bool dirty = i < SCAN_PAGES + 13 || i >= 3 * SCAN_PAGES - 25;

		if (i > SCAN_PAGES + 40 && i < 2 * SCAN_PAGES - 40)
			dirty = i % 2;
		input[i] = PAGE_IS_PRESENT | (dirty ? PAGE_IS_SOFT_DIRTY : 0);
	}
	input[37] = 0;
	input[3 * SCAN_PAGES] = PAGE_IS_GUARD;
	input[2 * SCAN_PAGES - 45] = PAGE_IS_GUARD;
	check_blocks(item, &e, true, false);
	check_blocks(item, &e, false, false);
	check_blocks(item, &e, true, true);
	check_blocks(item, &e, false, true);
	use_pread = true;
	check_blocks(item, &e, true, false);
	check_blocks(item, &e, true, true);
	check_blocks(item, &e, true, 2);
	use_pread = false;
	check_blocks(item, &e, true, 2);
	check_blocks(item, &e, false, 2);
	check_terminal(1);
	check_terminal(2);
	free(item);
	return errors;
}
