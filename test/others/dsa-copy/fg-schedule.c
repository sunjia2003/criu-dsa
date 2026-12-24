/* Deterministic completion injection for conditions unsafe to force on a WQ. */
#include <assert.h>
#include <stdio.h>
#include <linux/idxd.h>
#define __CR_DSA_COPY_PORTAL_H__
static int dc_enqueue(void *, const struct dsa_hw_desc *);
#include "criu/dsa-compare.c"

static int tries;
static struct dsa_completion_record *delayed;

static int dc_enqueue(void *portal, const struct dsa_hw_desc *d)
{
	struct dsa_completion_record *cr = (void *)(uintptr_t)d->completion_addr;
	struct dsa_hw_desc *children = (void *)(uintptr_t)d->desc_list_addr;
	unsigned int i;

	if (!tries++)
		return 1;
	if (d->opcode == DSA_OPCODE_COMPARE) {
		assert(delayed);
		cr->status = DSA_COMP_SUCCESS;
		delayed->status = DSA_COMP_SUCCESS;
		delayed = NULL;
		return 0;
	}
	assert(d->opcode == DSA_OPCODE_BATCH && d->desc_count == 2);
	for (i = 0; i < 2; ++i) {
		struct dsa_completion_record *c = (void *)(uintptr_t)children[i].completion_addr;

		if (tries == 3 && i)
			continue;
		c->status = DSA_COMP_SUCCESS;
	}
	if (tries == 2) {
		delayed = cr;
		cr->descs_completed = 2;
	} else {
		cr->descs_completed = 1;
		cr->status = DSA_COMP_BATCH_FAIL;
	}
	return 0;
}

int main(void)
{
	struct dc_fg fg = { .backend = DC_DSA, .nr = 4, .capacity = 4 };
	struct dc_span sp[4] = {};
	struct dc_fg_page p[4] = {};
	struct dc_ms_stats stats = {};
	struct dsa_completion_record cr = { .fault_info = 2 };
	unsigned char bytes[8192] __attribute__((aligned(4096))) = {};
	struct dc_device *d;
	int i;

	assert(!posix_memalign((void **)&d, 64, sizeof(*d)));
	memset(d, 0, sizeof(*d));
	d->cfg.batch_max = 2;
	d->opened = 1;
	fg.device = d;
	fg.spans = sp;
	for (i = 0; i < 4; ++i) {
		sp[i] = (struct dc_span){ .raw = bytes, .parent = bytes, .pages = &p[i], .length = 8192 };
		p[i].kind = DC_FG_PARENT;
	}
	cr.fault_addr = (uintptr_t)bytes;
	assert(!fault_page(sp, &cr) && fault_page(sp, &cr));
	cr.fault_info = 4;
	cr.fault_addr += 8191;
	assert(!fault_page(sp, &cr) && fault_page(sp, &cr));
	cr.fault_addr++;
	assert(fault_page(sp, &cr));
	cr.fault_info = 3;
	cr.fault_addr -= 8192;
	assert(fault_page(sp, &cr));
	for (i = 0; i < 4; i++)
		sp[i].length = 4096;
	assert(!dc_fg_execute(&fg, &stats));
	assert(!delayed && stats.fg_parent == 4 && stats.compare_wd == 5 && stats.compare_busy == 1 &&
	       stats.compare_batches == 2 && stats.compare_single == 1 && stats.compare_retries == 1);
	free(d);
	puts("PASS injected busy, reverse completion, partial batch, fault operands, no progress");
	return 0;
}
