#ifndef CR_DSA_COMPARE_H
#define CR_DSA_COMPARE_H

#include <stddef.h>
#include "dsa-memory-service.h"

/* Spans never cross either backing's VMA. The queue is service-local. */
struct dc_span {
	const unsigned char *raw, *parent;
	struct dc_fg_page *pages;
	uint32_t length, cursor;
	uint32_t attempts, fault_mask;
};

struct dc_fg {
	struct dc_span *spans;
	size_t nr, capacity;
	unsigned int backend, span_pages;
	struct dc_device *device;
};

struct dc_config;
int dc_discover(struct dc_config *cfg, unsigned long required);
struct dc_store;
int dc_fg_open(struct dc_fg *fg, unsigned int backend);
void dc_fg_close(struct dc_fg *fg);
int dc_fg_prepare(struct dc_store *store, struct dc_fg *fg, const struct dc_meta *h, const unsigned char *arena,
		  struct dc_fg_page *pages, uint64_t raw, unsigned int private_type, struct dc_ms_stats *stats);
int dc_fg_execute(struct dc_fg *fg, struct dc_ms_stats *stats);

static inline int dc_fg_check_page(const struct dc_fg_page *p)
{
	unsigned int i, end = 0, bytes = 0;

	if (p->kind == DC_FG_FULL || p->kind == DC_FG_PARENT)
		return p->count ? -1 : 0;
	if (p->kind != DC_FG_PATCH || !p->count || p->count > DC_PATCH_MAX)
		return -1;
	for (i = 0; i < p->count; i++) {
		unsigned int pos = p->offsets[i];
		if (pos < end || pos >= 4096)
			return -1;
		end = pos + dc_patch_len(pos);
		bytes += end - pos;
	}
	return bytes;
}

#endif
