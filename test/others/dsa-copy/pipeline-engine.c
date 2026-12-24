/* cc -O2 -Wall -Werror -iquote criu/include test/others/dsa-copy/pipeline-engine.c
 * Exercise the actual consumer with deterministic WQ, host and clock stand-ins. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <linux/idxd.h>

typedef uint32_t u32;
typedef uint64_t u64;
#include "dsa-copy-abi.h"

#define FIRST 3
#define MOVE 8192
#define SPAN ((DC_WINDOW + 1) * MOVE)
#define OFFSET (DC_DATA_OFFSET + 4096)

static unsigned char src[SPAN + 4 * 4096] __attribute__((aligned(4096)));
static struct dc_header *hdr;
static u32 queued, opened, closed;
static u64 ticks, last_capture;
static int early;
static struct dc_result *running;
static enum { EMPTY_TAIL, FINAL_TAIL, CANCEL, TIMEOUT, CANCEL_WINDOW } scenario;

static void publish(u32 end)
{
	__atomic_store_n(&hdr->progress, end, __ATOMIC_RELEASE);
}

static u64 dc_now(void)
{
	struct dc_task *t = (void *)hdr + DC_TASK_OFFSET;

	/* The first claim spans two windows and faults on its last WD. Release
	 * more work only once the consumer is waiting after the retry. */
	ticks++;
	if (scenario == TIMEOUT)
		return ticks * 6000000000ULL;
	/* The first idle observation happens only after ready is visible. */
	if (early && running && running->parasite_ready && !queued && hdr->progress == FIRST)
		publish(FIRST + 1);
	if (!running || last_capture == running->capture_done)
		return ticks;
	last_capture = running->capture_done;
	if (queued == DC_WINDOW + 2) {
		if (scenario == CANCEL) {
			publish(DC_PROGRESS_CANCEL | (FIRST + 1));
		} else {
			/* A continuation across the publication boundary, then a
			 * parent-only page which must occupy no destination bytes. */
			t[FIRST + 1] = (struct dc_task){ (uintptr_t)(src + SPAN), 4096, 0 };
			t[FIRST + 2] = (struct dc_task){ (uintptr_t)(src + SPAN + 8192), 4096, 0 };
			publish((FIRST + 3) | (scenario == FINAL_TAIL ? DC_PROGRESS_DONE : 0));
		}
	} else {
		assert(scenario == EMPTY_TAIL && queued == DC_WINDOW + 4);
		publish(DC_PROGRESS_DONE | (FIRST + 3));
	}
	return ticks;
}

static int dc_enqueue(void *portal, const struct dsa_hw_desc *wd)
{
	struct dsa_completion_record *cr = (void *)(uintptr_t)wd->completion_addr;
	unsigned char *s = (void *)(uintptr_t)wd->src_addr;
	unsigned char *d = (void *)(uintptr_t)wd->dst_addr;

	assert(portal == (void *)(uintptr_t)(1 + (queued + 2) % 3));
	assert(wd->opcode == DSA_OPCODE_MEMMOVE && !cr->status);
	if (scenario == CANCEL_WINDOW && !queued)
		publish(DC_PROGRESS_CANCEL | (FIRST + 1));
	if (queued++ == DC_WINDOW) {
		assert(wd->xfer_size == MOVE);
		memcpy(d, s, 4096);
		cr->fault_info = 2;
		cr->fault_addr = (uintptr_t)(s + 4096);
		cr->bytes_completed = 4096;
		cr->status = DSA_COMP_PAGE_FAULT_NOBOF;
	} else {
		if (queued == DC_WINDOW + 2)
			assert(wd->xfer_size == 4096 && s == src + SPAN - 4096);
		memcpy(d, s, wd->xfer_size);
		cr->status = DSA_COMP_SUCCESS;
	}
	return 0;
}

static void *dc_map(unsigned long len, int prot, int flags, int fd);

#define dc_unmap(p, n)      0
#define dc_open(name)       ((int)++opened)
static int dc_close(int fd)
{
	assert(fd == 3 - (int)closed);
	closed++;
	return 0;
}

#include "dsa-copy-engine.h"
static struct dc_window window;

static void *dc_map(unsigned long len, int prot, int flags, int fd)
{
	(void)flags;
	if (fd < 0) {
		assert(len == sizeof(window) && prot == (PROT_READ | PROT_WRITE));
		return &window;
	}
	assert(len == 4096 && prot == PROT_WRITE);
	return (void *)(uintptr_t)fd;
}

static void check(int mode, int prefault, int init_early)
{
	struct dc_rpc a = { .cfg = { 3, MOVE, 32, 0, {} }, .first = FIRST, .cursor = 2, .offset = OFFSET,
			    .count = 5, .length = SPAN + 12288, .prefault = prefault, .skip_timing = 1, .streaming = 1 };
	struct dc_result *r = &a.result;
	struct dc_task *tasks = (void *)hdr + DC_TASK_OFFSET;
	unsigned char *dst = (void *)hdr + OFFSET;
	int ret;

	scenario = mode;
	early = init_early;
	running = r;
	last_capture = 0;
	ticks = queued = opened = closed = 0;
	memset(dst, 0, a.length);
	memset(tasks, 0, (FIRST + a.count) * sizeof(*tasks));
	tasks[FIRST] = (struct dc_task){ (uintptr_t)src, SPAN, 0 };
	publish(early ? FIRST : FIRST + 1);
	ret = dc_execute(&a, hdr);
	assert(opened == 3 && closed == 3);
	if (mode == CANCEL || mode == TIMEOUT || mode == CANCEL_WINDOW) {
		assert(ret && queued == DC_WINDOW + (mode == CANCEL_WINDOW ? 0 : 2));
		assert(r->bytes == (mode == CANCEL_WINDOW ? SPAN - MOVE : SPAN));
		return;
	}
	assert(!ret && r->completed == 3 && r->bytes == SPAN + 8192);
	assert(r->window_begin < r->window_mapped && r->window_mapped < r->wq_open_end[0]);
	assert(r->wq_map_end[2] < r->parasite_ready && r->parasite_ready < r->first_submit);
	assert(!r->wq_open_end[3] && !r->wq_map_end[3] && r->first_submit < r->capture_done);
	assert(r->wait_count == (mode == EMPTY_TAIL ? 2U : 1U) + early);
	assert(r->first_wait_ns == (u64)early);
	assert(r->wait_host_ns == r->wait_count && r->max_wait_ns == 1);
	assert(r->fault_resubmits == 1 && r->copies == DC_WINDOW + 4 && r->submissions == r->copies);
	assert(!r->build_ns && !r->submit_ns && !r->wait_ns && !r->prefault_ns);
	assert(!memcmp(dst, src, SPAN + 4096));
	assert(!memcmp(dst + SPAN + 4096, src + SPAN + 8192, 4096));
	assert(!dst[-1] && !dst[SPAN + 8192]);
}

static void check_serial(int empty)
{
	struct dc_rpc a = { .cfg = { 3, MOVE, 32, 0, {} }, .first = FIRST, .cursor = 2, .offset = OFFSET,
			    .count = !empty, .length = empty ? 0 : MOVE, .prefault = 1, .skip_timing = 1 };
	struct dc_task *tasks = (void *)hdr + DC_TASK_OFFSET;

	scenario = EMPTY_TAIL;
	running = NULL;
	ticks = queued = opened = closed = 0;
	tasks[FIRST] = (struct dc_task){ (uintptr_t)src, MOVE, 0 };
	publish(DC_PROGRESS_CANCEL); /* serial must ignore progress */
	assert(!dc_execute(&a, hdr));
	assert(opened == 3 && closed == 3 && queued == a.count);
	assert(a.result.completed == a.count && a.result.bytes == a.length && !a.result.wait_count);
	assert(a.result.parasite_ready > a.result.wq_map_end[2]);
	if (empty)
		assert(!a.result.first_submit && !a.result.capture_done);
	else
		assert(a.result.parasite_ready < a.result.first_submit && a.result.first_submit < a.result.capture_done);
}

int main(void)
{
	struct dc_rpc a = { .cfg = { 3, MOVE, 32, 0, {} }, .first = FIRST, .offset = OFFSET,
			    .count = 1, .length = SPAN - 4096, .skip_timing = 1, .streaming = 1 };
	size_t len = OFFSET + sizeof(src);
	unsigned int i;

	hdr = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(hdr != MAP_FAILED);
	for (i = 0; i < sizeof(src); i++)
		src[i] = 1 + i % 251;
	for (i = EMPTY_TAIL; i <= CANCEL_WINDOW; i++) {
		check(i, 0, 0);
		check(i, 1, 0);
		if (i != TIMEOUT) {
			check(i, 0, 1);
			check(i, 1, 1);
		}
	}

	running = NULL;
	/* Reject progress outside this image and prevent writes past capacity. */
	publish(DC_PROGRESS_DONE | (FIRST - 1));
	assert(dc_run(&a, hdr, NULL, &window));
	publish(DC_PROGRESS_DONE | (FIRST + 2));
	assert(dc_run(&a, hdr, NULL, &window));
	publish(DC_PROGRESS_DONE | (FIRST + 1));
	a.prefault = 1;
	assert(dc_run(&a, hdr, NULL, &window));
	assert(!a.result.submissions);
	check_serial(1);
	check_serial(0);
	a.schedule = DC_BATCH_RR;
	publish(DC_PROGRESS_CANCEL | FIRST);
	assert(dc_run(&a, hdr, NULL, &window) && !a.result.submissions);
	assert(!munmap(hdr, len));
	puts("DSA-Copy pipeline consumer tests passed");
	return 0;
}
