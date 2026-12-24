/* Exercise the real window builder and poller with a deterministic submitter.
 * No DSA, root, or huge pages needed. This is not a speed test. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/idxd.h>

typedef uint32_t u32;
typedef uint64_t u64;
#include "dsa-copy-abi.h"

static unsigned int accepted, attempts, first_queue, fault;
static u64 ticks;
static struct dc_header *cancel_after_batch;
static u32 skip_timing;
static unsigned char *fault_src, *fault_dst;
static unsigned int fault_mask, retried;
static void *queues[] = { (void *)1, (void *)2, (void *)3, (void *)4 };
static unsigned int nrq = 3;

static u64 dc_now(void)
{
	ticks += fault == 3 || fault == 4 || fault == 5 ? 6000000000ULL : 1;
	return ticks;
}

/* Copy the prefix just as a faulting MEMMOVE would. A successful child
 * must not be submitted again; a retry must start at the exact suffix. */
static int page_fault(const struct dsa_hw_desc *wd, struct dsa_completion_record *done)
{
	unsigned char *src = (void *)(uintptr_t)wd->src_addr;
	unsigned char *dst = (void *)(uintptr_t)wd->dst_addr;
	unsigned int offset = src - fault_src;
	unsigned int bit = 1U << (offset / 8192);
	unsigned int partial = fault == 9 ? 0 : 4096;

	assert(dst == fault_dst + offset);
	if (!(fault_mask & bit))
		return 0;
	if ((offset % 8192) && fault != 9) {
		assert(!(retried & bit) && offset % 8192 == partial && wd->xfer_size == 8192 - partial);
		retried |= bit;
		return 0;
	}
	assert(wd->xfer_size == 8192);
	memcpy(dst, src, partial);
	done->fault_info = fault == 8 ? 6 : 2;
	done->fault_addr = (uintptr_t)(fault == 8 ? dst : src) + partial;
	done->bytes_completed = partial;
	if (fault == 10)
		done->fault_info |= 1;
	if (fault == 11)
		done->fault_addr = (uintptr_t)src + 8192;
	if (fault == 12)
		done->bytes_completed = 8192;
	done->status = DSA_COMP_PAGE_FAULT_NOBOF;
	return 1;
}

static void complete(const struct dsa_hw_desc *wd)
{
	struct dsa_completion_record *done = (void *)(uintptr_t)wd->completion_addr;
	const struct dsa_hw_desc *list = (void *)(uintptr_t)wd->desc_list_addr;
	unsigned int i;

	assert(!((uintptr_t)wd % 64) && !((uintptr_t)done % 32));
	assert(wd->flags == (IDXD_OP_FLAG_CRAV | IDXD_OP_FLAG_RCR));
	assert(done->status == 0);
	if (wd->opcode == DSA_OPCODE_BATCH) {
		assert(wd->desc_count >= 2 && wd->desc_count <= 32);
		for (i = 0; i < wd->desc_count; i++) {
			assert(list[i].opcode == DSA_OPCODE_MEMMOVE);
			complete(&list[i]);
			if (((struct dsa_completion_record *)(uintptr_t)list[i].completion_addr)->status != DSA_COMP_SUCCESS)
				done->status = DSA_COMP_BATCH_FAIL;
		}
		done->descs_completed = wd->desc_count - (fault == 2);
	} else {
		assert(wd->opcode == DSA_OPCODE_MEMMOVE);
		if (fault >= 7 && page_fault(wd, done))
			return;
		assert(wd->xfer_size <= DC_MOVE_MAX && !(wd->xfer_size % 4096));
		memcpy((void *)(uintptr_t)wd->dst_addr, (void *)(uintptr_t)wd->src_addr, wd->xfer_size);
	}
	if (!done->status)
		done->status = fault == 1 && wd->opcode == DSA_OPCODE_MEMMOVE ? DSA_COMP_PAGE_FAULT_NOBOF :
										DSA_COMP_SUCCESS;
}

static int dc_enqueue(void *portal, const struct dsa_hw_desc *wd)
{
	assert(queues[(first_queue + accepted) % nrq] == portal);
	if (!(attempts++ % 2) || fault == 3 || (fault == 5 && accepted == 2))
		return 1;
	if (fault != 4)
		complete(wd);
	if (cancel_after_batch && !accepted) {
		assert(wd->opcode == DSA_OPCODE_BATCH);
		cancel_after_batch->progress = DC_PROGRESS_CANCEL | 1;
	}
	accepted++;
	return 0;
}

#define dc_map(n, p, f, fd) mmap(NULL, n, p, f, fd, 0)
#define dc_unmap	    munmap
#define dc_close	    close
#define dc_open(name)	    open(name, O_RDWR)
#include "dsa-copy-engine.h"

static void check(u32 copies, u32 batch, u32 max_batch, u32 move, u32 fail)
{
	static unsigned char source[257 * DC_MOVE_MAX] __attribute__((aligned(4096)));
	static struct dc_window w;
	struct dc_rpc a = { .cfg = { 3, move, max_batch, batch, {} },
			    .first = 2,
			    .offset = DC_DATA_OFFSET + 4096,
			    .count = 1,
			    .prefault = 1,
			    .cursor = 2,
			    .length = copies * move };
	size_t size = a.offset + a.length;
	void *base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct dc_task *tasks = base + DC_TASK_OFFSET;
	u32 submitted = 0, groups = 0, i;
	int ret;

	assert(base != MAP_FAILED);
	accepted = attempts = 0;
	first_queue = a.cursor;
	fault = fail;
	for (i = 0; i < a.length; i += 4096)
		source[i] = (i / 4096) % 251 + 1;
	tasks[a.first] = (struct dc_task){ (uintptr_t)source, a.length, 0 };
	if (fail == 5)
		a.length--;
	if (fail == 6)
		a.first = DC_TASK_BYTES / sizeof(struct dc_task);
	a.skip_timing = skip_timing;
	ticks = 0;
	ret = dc_run(&a, base, queues, &w);
	assert((ret != 0) == !!fail);
	if (fail)
		goto out;
	for (i = 0; i < copies; i += DC_WINDOW) {
		u32 n = copies - i > DC_WINDOW ? DC_WINDOW : copies - i;

		submitted += batch ? (n + max_batch - 1) / max_batch : n;
		if (batch)
			groups += n / max_batch + (n % max_batch >= 2);
	}
	assert(accepted == submitted && a.result.submissions == submitted);
	assert(a.result.retries == submitted && a.result.copies == copies && a.result.batches == groups);
	assert(a.result.completed == 1 && a.result.bytes == a.length && a.cursor == (first_queue + accepted) % 3);
	assert(!memcmp(base + a.offset, source, a.length));
	if (skip_timing) {
		assert(ticks == 1 && a.result.first_submit == 1);
		assert(!a.result.prefault_ns && !a.result.build_ns && !a.result.submit_ns && !a.result.wait_ns);
		goto out;
	}
	assert(a.result.prefault_ns == 1);
	assert(a.result.build_ns == a.result.submit_ns && a.result.wait_ns == a.result.build_ns);
	assert(a.result.wait_ns == (copies + DC_WINDOW - 1) / DC_WINDOW);
out:
	assert(!munmap(base, size));
}

static void check_fault(u32 batch, u32 kind, u32 mask)
{
	static unsigned char src[4 * 8192] __attribute__((aligned(4096)));
	static struct dc_window w;
	struct dc_rpc a = { .cfg = { 3, 8192, 4, batch, {} }, .offset = DC_DATA_OFFSET, .count = 1, .length = sizeof(src) };
	void *base = mmap(NULL, a.offset + a.length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct dc_task *tasks = base + DC_TASK_OFFSET;
	unsigned int i, count = __builtin_popcount(mask);
	int ret;

	assert(base != MAP_FAILED);
	fault_src = src;
	fault_dst = base + a.offset;
	fault_mask = mask;
	fault = kind;
	accepted = attempts = retried = first_queue = 0;
	for (i = 0; i < sizeof(src); i++)
		src[i] = (i / 4096 + i) % 251;
	tasks[0] = (struct dc_task){ (uintptr_t)src, sizeof(src), 0 };
	ret = dc_run(&a, base, queues, &w);
	if (kind < 9) {
		assert(!ret && retried == mask && a.result.fault_resubmits == count);
		assert(a.result.copies == 4 + count && a.result.submissions == (batch ? 2 : 4 + count));
		assert(a.result.batches == (batch ? 1U + (count > 1) : 0));
		assert(a.result.completed == 1 && a.result.bytes == sizeof(src));
		assert(!memcmp(fault_dst, src, sizeof(src)));
	} else {
		assert(ret && a.result.fault_resubmits == (kind == 9));
	}
	assert(!munmap(base, a.offset + a.length));
}

static void check_cpu(void)
{
	static unsigned char src[5 * 4096] __attribute__((aligned(4096)));
	struct dc_rpc rpc = { .cpu = 1, .first = 2, .count = 2, .offset = DC_DATA_OFFSET + 4096, .length = 12288 };
	void *arena = mmap(NULL, rpc.offset + 16384, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	struct dc_task *tasks = arena + DC_TASK_OFFSET;
	unsigned int i;

	assert(arena != MAP_FAILED);
	for (i = 0; i < sizeof(src); ++i)
		src[i] = i / 4096 + 1;
	tasks[2] = (struct dc_task){ (u64)(uintptr_t)src, 8192, 0 };
	tasks[3] = (struct dc_task){ (u64)(uintptr_t)(src + 16384), 4096, 0 };
	accepted = attempts = fault = 0;
	for (i = 0; i < 2; i++) {
		struct dc_rpc a = rpc;

		a.prefault = i;
		assert(!dc_execute(&a, arena));
		assert(a.result.bytes == a.length && a.result.completed == 2 && a.result.cpu_ns == 1);
		assert(a.result.prefault_ns == i);
		assert(!attempts && !accepted && !a.result.copies && !a.result.submissions);
		assert(!memcmp(arena + a.offset, src, 8192));
		assert(!memcmp(arena + a.offset + 8192, src + 16384, 4096));
		assert(!((unsigned char *)arena)[a.offset - 1] && !((unsigned char *)arena)[a.offset + a.length]);
	}
	rpc.cfg.batch = 1;
	assert(dc_execute(&rpc, arena));
	rpc.cfg.batch = 0;
	rpc.length = 8192;
	assert(dc_execute(&rpc, arena));
	rpc.offset = 0;
	assert(dc_execute(&rpc, arena));
	assert(!munmap(arena, DC_DATA_OFFSET + 4096 + 16384));
}

static void dynamic(u32 n, u32 size, u32 max, u32 groups, u32 singles, u32 fail)
{
	static struct dc_window w;
	static unsigned char src[DC_WINDOW * DC_MOVE_MAX] __attribute__((aligned(4096)));
	struct dc_rpc a = { .cfg = { 4, size, max, 0, {} }, .offset = DC_DATA_OFFSET,
		.count = 1, .length = n * size, .streaming = 1, .skip_timing = 1, .schedule = DC_BATCH_RR };
	void *base = mmap(NULL, a.offset + a.length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct dc_task *task = base + DC_TASK_OFFSET;
	int ret;

	assert(base != MAP_FAILED);
	nrq = 4;
	cancel_after_batch = fail == 13 ? base : NULL;
	fault = fail == 13 ? 0 : fail;
	accepted = attempts = retried = first_queue = 0;
	fault_src = src;
	fault_dst = base + a.offset;
	fault_mask = (1U << 7) | 1;
	for (u32 j = 0; j < a.length; j++)
		src[j] = j % 251;
	*task = (struct dc_task){ (uintptr_t)src, a.length, 0 };
	((struct dc_header *)base)->progress = (cancel_after_batch ? 0 : DC_PROGRESS_DONE) | 1;
	ret = dc_run(&a, base, queues, &w);
	if (cancel_after_batch) {
		assert(ret && accepted == groups && a.result.bytes == a.length);
		assert(!memcmp(fault_dst, src, a.length));
		cancel_after_batch = NULL;
	} else if (fail == 5 || fail == 2) {
		assert(ret && accepted == (fail == 5 ? 2 : groups));
	} else {
		assert(!ret && a.result.windows == 1 && a.result.short_windows == (n < DC_WINDOW));
		assert(a.result.batch_windows == !!groups && a.result.batches == groups);
		assert(a.result.submissions == groups + singles && a.result.retries == accepted);
		assert(a.result.fault_resubmits == (fail ? 2 : 0) && (!fail || retried == fault_mask));
		assert(a.result.bytes == a.length && !memcmp(fault_dst, src, a.length));
	}
	assert(!munmap(base, a.offset + a.length));
}

int main(void)
{
	unsigned int i, mode;
	const u32 counts[] = { 1, 2, 31, 32, 33, 127, 128, 129, 257 };

	check_cpu();
	for (mode = 0; mode < 2; mode++) {
		check_fault(mode, 7, 0xa);
		check_fault(mode, 8, 0x4);
		for (i = 9; i <= 12; i++)
			check_fault(mode, i, 1);
	}
	for (mode = 0; mode < 2; mode++)
		for (i = 0; i < sizeof(counts) / sizeof(*counts); i++) {
			check(counts[i], mode, 32, 4096, 0);
			check(counts[i], mode, 7, DC_MOVE_MAX, 0);
		}
	for (i = 1; i <= 6; i++)
		check(33, 1, 32, 4096, i);
	skip_timing = 1;
	check(1, 0, 32, 4096, 0);
	check(257, 0, 32, 4096, 0);
	check(257, 1, 32, 4096, 0);
	check(33, 1, 32, 4096, 3);
	check(33, 1, 32, 4096, 4);
	dynamic(128, 4096, 32, 4, 0, 0);
	dynamic(64, 16384, 32, 4, 0, 0);
	dynamic(64, 20480, 32, 0, 64, 0);
	dynamic(8, DC_MOVE_MAX, 32, 0, 8, 0);
	dynamic(7, 4096, 32, 0, 7, 0);
	dynamic(29, 4096, 7, 4, 1, 0);
	dynamic(8, 8192, 32, 4, 2, 7);
	dynamic(8, 8192, 32, 4, 2, 8);
	dynamic(128, 4096, 32, 4, 0, 2);
	dynamic(128, 4096, 32, 4, 0, 5);
	dynamic(128, 4096, 32, 4, 0, 13);
	puts("DSA-Copy window tests passed");
	return 0;
}
