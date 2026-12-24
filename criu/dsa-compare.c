/* Post-thaw, single-threaded first-difference comparison. Adapted from
 * lbr-dev page-xfer.c hot_fg_* without hot-apply or disk ownership. */
#include <errno.h>
#include <string.h>
#include "dsa-compare.h"

static __attribute__((noinline, optimize("no-tree-vectorize", "no-tree-slp-vectorize")))
uint32_t scalar64_first_diff(const unsigned char *raw, const unsigned char *parent, uint32_t len)
{
	uint32_t i = 0;

	while (len - i >= sizeof(uint64_t)) {
		uint64_t a, b;

		memcpy(&a, raw + i, sizeof(a));
		memcpy(&b, parent + i, sizeof(b));
		if (a != b)
			break;
		i += sizeof(a);
	}
	while (i < len && raw[i] == parent[i])
		i++;
	return i;
}

int dc_fg_open(struct dc_fg *fg, unsigned int backend)
{
	if (backend > DC_SCALAR64) {
		errno = ENOTSUP;
		return -1;
	}
	fg->backend = backend;
	fg->span_pages = 8;
	return 0;
}

void dc_fg_close(struct dc_fg *fg)
{
	free(fg->spans);
}

/* A completed search either consumes the suffix or emits one patch at
 * the first differing byte. Recording the ninth would exceed the budget. */
static int record_diff(struct dc_span *span, uint32_t distance)
{
	uint32_t at, offset;
	struct dc_fg_page *page;

	if (distance > span->length - span->cursor)
		return -1;
	at = span->cursor + distance;
	if (at == span->length) {
		span->cursor = at;
		return 0;
	}
	offset = at % 4096;
	page = &span->pages[at / 4096];
	if (page->count == DC_PATCH_MAX) {
		*page = (struct dc_fg_page){ .kind = DC_FG_FULL };
		span->cursor = at - offset + 4096;
	} else {
		page->kind = DC_FG_PATCH;
		page->offsets[page->count++] = offset;
		span->cursor = at + dc_patch_len(offset);
	}
	return 0;
}

static int finalize(const struct dc_span *span, struct dc_ms_stats *s)
{
	uint32_t i;
	uint64_t *hist[] = { &s->fg_hist1, &s->fg_hist2, &s->fg_hist3, &s->fg_hist4,
			     &s->fg_hist5, &s->fg_hist6, &s->fg_hist7, &s->fg_hist8 };

	if (span->cursor != span->length)
		return -1;
	for (i = 0; i < span->length / 4096; i++) {
		const struct dc_fg_page *p = &span->pages[i];
		int bytes = dc_fg_check_page(p);

		if (bytes < 0)
			return -1;
		if (p->kind == DC_FG_PATCH) {
			s->fg_patch++;
			s->fg_patch_bytes += bytes;
			s->fg_fragments += p->count;
			(*hist[p->count - 1])++;
		} else if (p->kind == DC_FG_PARENT)
			s->fg_parent++;
		else {
			s->fg_full++;
			s->fg_limit++;
		}
	}
	return 0;
}

int dc_fg_execute(struct dc_fg *fg, struct dc_ms_stats *s)
{
	size_t i;

	if (fg->backend != DC_SCALAR64)
		return -1;
	for (i = 0; i < fg->nr; i++) {
		struct dc_span *span = &fg->spans[i];

		while (span->cursor < span->length) {
			uint32_t pos = span->cursor;
			uint32_t diff = scalar64_first_diff(span->raw + pos, span->parent + pos, span->length - pos);

			s->fg_lookups++;
			if (record_diff(span, diff))
				return -1;
		}
		if (finalize(span, s))
			return -1;
	}
	return 0;
}
