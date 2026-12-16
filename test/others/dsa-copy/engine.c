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
static void *queues[] = { (void *)1, (void *)2, (void *)3 };

static u64 dc_now(void)
{
	ticks += fault == 3 || fault == 4 ? 6000000000ULL : 1;
	return ticks;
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
		}
		done->descs_completed = wd->desc_count - (fault == 2);
	} else {
		assert(wd->opcode == DSA_OPCODE_MEMMOVE);
		assert(wd->xfer_size <= DC_MOVE_MAX && !(wd->xfer_size % 4096));
		memcpy((void *)(uintptr_t)wd->dst_addr, (void *)(uintptr_t)wd->src_addr, wd->xfer_size);
	}
	done->status = fault == 1 && wd->opcode == DSA_OPCODE_MEMMOVE ? 3 : DSA_COMP_SUCCESS;
}

static int dc_enqueue(void *portal, const struct dsa_hw_desc *wd)
{
	assert(queues[(first_queue + accepted) % 3] == portal);
	if (!(attempts++ % 2) || fault == 3)
		return 1;
	if (fault != 4)
		complete(wd);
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
	assert(a.result.build_ns == a.result.submit_ns && a.result.wait_ns == a.result.build_ns);
	assert(a.result.wait_ns == (copies + DC_WINDOW - 1) / DC_WINDOW);
out:
	assert(!munmap(base, size));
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
		assert(a.result.bytes == a.length && a.result.completed == 2 && a.result.cpu_ns);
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

int main(void)
{
	unsigned int i, mode;
	const u32 counts[] = { 1, 2, 31, 32, 33, 127, 128, 129, 257 };

	check_cpu();
	for (mode = 0; mode < 2; mode++)
		for (i = 0; i < sizeof(counts) / sizeof(*counts); i++) {
			check(counts[i], mode, 32, 4096, 0);
			check(counts[i], mode, 7, DC_MOVE_MAX, 0);
		}
	for (i = 1; i <= 6; i++)
		check(33, 1, 32, 4096, i);
	puts("DSA-Copy window tests passed");
	return 0;
}
