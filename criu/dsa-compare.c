/* Post-thaw, single-threaded first-difference comparison. Adapted from
 * lbr-dev page-xfer.c hot_fg_* without hot-apply or disk ownership. */
#include <errno.h>
#include <string.h>
#include "dsa-compare.h"
#if defined(__x86_64__) && !defined(__ILP32__)
#include <fcntl.h>
#include <immintrin.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "types.h"
#include "dsa-copy-abi.h"
#include "dsa-copy-portal.h"
#define HAVE_FG_DSA 1
#endif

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

#ifdef HAVE_FG_DSA
__attribute__((target("avx512f,avx512bw,avx512vl"), noinline))
static uint32_t avx_first_diff(const unsigned char *raw, const unsigned char *parent, uint32_t len)
{
	uint32_t pos = 0;

	while (len - pos >= 64) {
		__m512i a = _mm512_loadu_si512(raw + pos), b = _mm512_loadu_si512(parent + pos);
		uint64_t diff = ~_mm512_cmpeq_epi8_mask(a, b);

		if (diff)
			return pos + __builtin_ctzll(diff);
		pos += 64;
	}
	if (len != pos) {
		uint64_t mask = (1ULL << (len - pos)) - 1;
		__m512i a = _mm512_maskz_loadu_epi8(mask, raw + pos);
		__m512i b = _mm512_maskz_loadu_epi8(mask, parent + pos);
		uint64_t diff = ~_mm512_cmpeq_epi8_mask(a, b);

		if (diff)
			return pos + __builtin_ctzll(diff);
	}
	return len;
}

struct fg_slot {
	struct dsa_hw_desc child[DC_BATCH_MAX], batch;
	struct dsa_completion_record done[DC_BATCH_MAX], outer;
	struct dc_span *span[DC_BATCH_MAX];
	unsigned int count;
} __attribute__((aligned(64)));

struct dc_device {
	struct fg_slot slots[DC_WINDOW];
	struct dc_span *retry[DC_WINDOW * DC_BATCH_MAX];
	struct dc_config cfg;
	void *portal[DC_MAX_WQS];
	int fd[DC_MAX_WQS];
	unsigned int opened, wq, retries;
};

static void close_device(struct dc_device *d)
{
	if (!d)
		return;
	/* Release the WQs (including the driver's PASID drain) before any
	 * descriptor, completion record, parent or arena can be unmapped. */
	while (d->opened) {
		unsigned int i = --d->opened;
		munmap(d->portal[i], 4096);
		close(d->fd[i]);
	}
	free(d);
}

static int open_device(struct dc_fg *fg)
{
	struct dc_device *d;
	unsigned int i;

	if (posix_memalign((void **)&d, 64, sizeof(*d)))
		return -1;
	memset(d, 0, sizeof(*d));
	fg->device = d;
	if (dc_discover(&d->cfg, (1UL << DSA_OPCODE_COMPARE) | (1UL << DSA_OPCODE_BATCH)))
		return -1;
	for (i = 0; i < d->cfg.nr_wq; i++) {
		int fd = open(d->cfg.paths[i], O_RDWR | O_CLOEXEC);
		if (fd < 0)
			return -1;
		d->portal[i] = mmap(NULL, 4096, PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, 0);
		if (d->portal[i] == MAP_FAILED) {
			close(fd);
			return -1;
		}
		d->fd[d->opened++] = fd;
	}
	if (fg->span_pages > d->cfg.move_max / 4096)
		fg->span_pages = d->cfg.move_max / 4096;
	return d->opened && fg->span_pages ? 0 : -1;
}
#endif

int dc_fg_open(struct dc_fg *fg, unsigned int backend)
{
	fg->backend = backend;
	fg->span_pages = 8;
	if (backend == DC_SCALAR64)
		return 0;
#ifdef HAVE_FG_DSA
	if (backend == DC_DSA)
		return open_device(fg);
	if (backend == DC_AVX512 && __builtin_cpu_supports("avx512f") &&
	    __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512vl"))
		return 0;
#endif
	errno = ENOTSUP;
	return -1;
}

void dc_fg_close(struct dc_fg *fg)
{
#ifdef HAVE_FG_DSA
	close_device(fg->device);
#endif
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

#ifdef HAVE_FG_DSA
/* A NOBOF completion says nothing about equality. Reissue the entire
 * unaccounted suffix and touch only the reported source page. */
static int fault_page(struct dc_span *span, const struct dsa_completion_record *cr)
{
	unsigned int operand = (cr->fault_info >> 1) & 7, bit;
	uintptr_t page = cr->fault_addr & ~4095ULL;
	uintptr_t base = (uintptr_t)(operand == 1 ? span->raw : span->parent);

	if ((cr->fault_info & 1) || (operand != 1 && operand != 2) || span->length > 8 * 4096 ||
	    (base & 4095) || cr->bytes_completed >= span->length - span->cursor ||
	    page < base + (span->cursor & ~4095U) || page >= base + span->length)
		return -1;
	bit = 1U << ((operand - 1) * 8 + (page - base) / 4096);
	if (span->fault_mask & bit)
		return -1;
	span->fault_mask |= bit;
	(void)*(volatile const unsigned char *)(page < base + span->cursor ? base + span->cursor : page);
	return 0;
}

static unsigned char status_of(const struct dsa_completion_record *r)
{
	return DSA_COMP_STATUS(__atomic_load_n(&r->status, __ATOMIC_ACQUIRE));
}

static int requeue(struct dc_device *d, struct dc_span *span)
{
	if (d->retries >= DC_WINDOW * DC_BATCH_MAX)
		return -1;
	d->retry[d->retries++] = span;
	return 0;
}

static int collect_slot(struct dc_fg *fg, struct fg_slot *slot, struct dc_ms_stats *s)
{
	unsigned int i, completed = slot->count;
	struct dc_device *d = fg->device;

	if (slot->count > 1) {
		unsigned int code = status_of(&slot->outer);

		completed = slot->outer.descs_completed;
		if (completed > slot->count ||
		    (code == DSA_COMP_SUCCESS ? completed != slot->count : code != DSA_COMP_BATCH_FAIL))
			return -1;
	}
	for (i = 0; i < slot->count; i++) {
		struct dc_span *span = slot->span[i];
		const struct dsa_completion_record *cr = &slot->done[i];
		unsigned int code = status_of(cr), len = slot->child[i].xfer_size;

		if (len != span->length - span->cursor)
			return -1;
		if (i >= completed || code == DSA_COMP_PAGE_FAULT_NOBOF) {
			if (i >= completed) {
				if (code)
					return -1;
				s->compare_unissued++;
			} else {
				if (fault_page(span, cr))
					return -1;
				s->compare_nobof++;
				if (((cr->fault_info >> 1) & 7) == 1)
					s->compare_raw_faults++;
				else
					s->compare_parent_faults++;
			}
			if (++span->attempts > 32 || requeue(d, span))
				return -1;
			s->compare_retries++;
			continue;
		}
		if ((code != DSA_COMP_SUCCESS && code != DSA_COMP_SUCCESS_PRED) ||
		    cr->result > 1 || (cr->result && cr->bytes_completed >= len))
			return -1;
		s->fg_lookups++;
		if (cr->result) {
			uint32_t end = (span->cursor + cr->bytes_completed + 4096) & ~4095U;

			/* Leave later full pages ready independently. Every split
			 * shortens the original, so at most one span per raw page. */
			if (end < span->length) {
				if (fg->nr >= fg->capacity)
					return -1;
				fg->spans[fg->nr++] = (struct dc_span){
					.raw = span->raw + end, .parent = span->parent + end,
					.pages = span->pages + end / 4096, .length = span->length - end };
				span->length = end;
				s->fg_splits++;
			}
		}
		if (record_diff(span, cr->result ? cr->bytes_completed : len))
			return -1;
		span->attempts = span->fault_mask = 0;
		if (span->cursor == span->length ? finalize(span, s) : requeue(d, span))
			return -1;
	}
	return 0;
}

/* A safety watchdog only when the WQ is full or no completion is ready.
 * Never sample the clock in the per-child or successful enqueue path. */
static int stalled(unsigned int *spins, uint64_t *first)
{
	struct timespec ts;
	uint64_t now;

	_mm_pause();
	if (++*spins & 4095)
		return 0;
	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 1;
	now = ts.tv_sec * 1000000000ULL + ts.tv_nsec;
	if (!*first)
		*first = now;
	if (now - *first < 5000000000ULL)
		return 0;
	errno = ETIMEDOUT;
	return 1;
}

static int submit_slot(struct dc_device *d, struct fg_slot *slot, struct dc_ms_stats *s)
{
	struct dsa_hw_desc *wd = slot->child;
	unsigned int spins = 0, i;
	uint64_t first = 0;
	const unsigned int flags = IDXD_OP_FLAG_CRAV | IDXD_OP_FLAG_RCR;

	memset(slot->done, 0, slot->count * sizeof(*slot->done));
	for (i = 0; i < slot->count; i++) {
		const struct dc_span *span = slot->span[i];
		wd[i] = (struct dsa_hw_desc){ .opcode = DSA_OPCODE_COMPARE, .flags = flags,
			.src_addr = (uintptr_t)span->raw + span->cursor, .src2_addr = (uintptr_t)span->parent + span->cursor,
			.xfer_size = span->length - span->cursor, .completion_addr = (uintptr_t)&slot->done[i] };
	}
	if (slot->count > 1) {
		slot->outer = (struct dsa_completion_record){};
		slot->batch = (struct dsa_hw_desc){ .opcode = DSA_OPCODE_BATCH, .flags = flags,
			.desc_list_addr = (uintptr_t)wd, .desc_count = slot->count, .completion_addr = (uintptr_t)&slot->outer };
		wd = &slot->batch;
	}
	_mm_sfence();
	while (dc_enqueue(d->portal[d->wq], wd)) {
		s->compare_busy++;
		if (stalled(&spins, &first))
			return -1;
	}
	if (++d->wq == d->opened)
		d->wq = 0;
	s->compare_wd += slot->count;
	s->compare_enqueued++;
	if (slot->count > 1)
		s->compare_batches++;
	else
		s->compare_single++;
	return 0;
}

static int compare_dsa(struct dc_fg *fg, struct dc_ms_stats *s)
{
	struct dc_device *d = fg->device;
	unsigned int ids[DC_WINDOW], nr = 0, i, spins = 0;
	uint64_t first = 0;
	size_t next = 0;
	int failed = 0;

	s->compare_wqs = d->opened;
	s->compare_batch = d->cfg.batch_max;
	s->compare_window = DC_WINDOW;
	for (i = 0; i < DC_WINDOW; i++)
		ids[i] = i;
	while (nr || (!failed && (next < fg->nr || d->retries))) {
		unsigned int prev;

		while (!failed && nr < DC_WINDOW && (next < fg->nr || d->retries)) {
			struct fg_slot *slot = &d->slots[ids[nr]];

			slot->count = 0;
			while (slot->count < d->cfg.batch_max && (next < fg->nr || d->retries))
				slot->span[slot->count++] = d->retries ? d->retry[--d->retries] : &fg->spans[next++];
			if (submit_slot(d, slot, s)) {
				failed = 1;
				break;
			}
			nr++;
		}
		prev = nr;
		for (i = 0; i < nr;) {
			struct fg_slot *slot = &d->slots[ids[i]];
			unsigned int id = ids[i];

			if (!status_of(slot->count > 1 ? &slot->outer : slot->done)) {
				i++;
				continue;
			}
			if (!failed && collect_slot(fg, slot, s))
				failed = 1;
			ids[i] = ids[--nr];
			ids[nr] = id;
		}
		if (nr != prev)
			spins = first = 0;
		else if (nr && stalled(&spins, &first)) {
			failed = 1;
			break;
		}
	}
	if (failed)
		s->compare_failed++;
	return failed ? -1 : 0;
}
#endif

int dc_fg_execute(struct dc_fg *fg, struct dc_ms_stats *s)
{
	size_t i;
	uint32_t (*first_diff)(const unsigned char *, const unsigned char *, uint32_t) = scalar64_first_diff;

#ifdef HAVE_FG_DSA
	if (fg->backend == DC_DSA)
		return compare_dsa(fg, s);
	if (fg->backend == DC_AVX512)
		first_diff = avx_first_diff;
	else
#endif
	if (fg->backend != DC_SCALAR64)
		return -1;
	for (i = 0; i < fg->nr; i++) {
		struct dc_span *span = &fg->spans[i];

		while (span->cursor < span->length) {
			uint32_t pos = span->cursor;
			uint32_t diff = first_diff(span->raw + pos, span->parent + pos, span->length - pos);

			s->fg_lookups++;
			if (record_diff(span, diff))
				return -1;
		}
		if (finalize(span, s))
			return -1;
	}
	return 0;
}
