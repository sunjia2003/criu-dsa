#ifndef __CR_DSA_COPY_ENGINE_H__
#define __CR_DSA_COPY_ENGINE_H__

#include "dsa-copy-abi.h"
#if defined(__x86_64__) && !defined(__ILP32__)
#include <linux/idxd.h>

#define DC_TIMEOUT_NS 5000000000ULL

/* Per logical move, retained only while its suffix is pending. */
struct dc_fault {
	u64 last_page_operand;
	u32 remaining, budget;
};

/* Map separately: neither the descriptor lists nor the completion records
 * fit the parasite stack. All batch children have completion records. */
struct dc_window {
	struct dc_fault fault[DC_WINDOW];
	struct dsa_hw_desc copy[DC_WINDOW] __attribute__((aligned(64)));
	struct dsa_hw_desc outer[DC_WINDOW / 2] __attribute__((aligned(64)));
	struct dsa_completion_record done[DC_WINDOW] __attribute__((aligned(32)));
	struct dsa_completion_record group[DC_WINDOW / 2] __attribute__((aligned(32)));
};

static inline int dc_expired(u64 *start, u32 *spins)
{
	asm volatile("pause" ::: "memory");
	if (++*spins % 4096)
		return 0;
	/* With probes off, arm the safety deadline only on actual contention. */
	if (!*start) {
		*start = dc_now();
		return !*start;
	}
	return dc_now() - *start >= DC_TIMEOUT_NS;
}

static int dc_wait(struct dsa_completion_record *cr, u64 *start)
{
	u32 spins = 0;
	unsigned char status;

	while (!(status = __atomic_load_n(&cr->status, __ATOMIC_ACQUIRE))) {
		if (dc_expired(start, &spins))
			return -1;
	}
	return DSA_COMP_STATUS(status);
}

static void dc_init_wd(struct dsa_hw_desc *wd, struct dsa_completion_record *cr, u32 opcode)
{
	*wd = (struct dsa_hw_desc){};
	*cr = (struct dsa_completion_record){};
	wd->opcode = opcode;
	wd->flags = IDXD_OP_FLAG_CRAV | IDXD_OP_FLAG_RCR;
	wd->completion_addr = (unsigned long)cr;
}

/* Same NOBOF recovery as lbr-dev's raw MEMMOVE path. Only touch an
 * unmasked fault in the indicated operand. Never replay completed bytes. */
static int dc_recover(struct dc_window *w, u32 i, u32 next, struct dc_result *r)
{
	const struct dsa_completion_record *cr = &w->done[i];
	const struct dsa_hw_desc *wd = &w->copy[i];
	struct dc_fault fault = w->fault[i];
	u32 operand = (cr->fault_info >> 1) & 7, partial = cr->bytes_completed;
	u64 base, page = cr->fault_addr & ~4095ULL;
	u32 len = wd->xfer_size;
	volatile unsigned char *addr;
	unsigned char value;

	/* DSA fault_info: bit 0 masks the address, operands 1/3 are src/dst. */
	if (cr->result || (cr->fault_info & 1) || (operand != 1 && operand != 3) || partial >= len)
		return -1;
	base = operand == 1 ? wd->src_addr : wd->dst_addr;
	if (base > ~0ULL - len || page < (base & ~4095ULL) || page >= base + len ||
	    !fault.budget || (fault.last_page_operand == (page | operand) && fault.remaining == len - partial))
		return -1;
	fault.last_page_operand = page | operand;
	fault.remaining = len - partial;
	fault.budget--;

	addr = (volatile unsigned char *)(unsigned long)cr->fault_addr;
	value = *addr;
	if (operand == 3)
		*addr = value;

	/* next <= i. Compact failed children into already consumed slots. */
	w->fault[next] = fault;
	w->copy[next] = *wd;
	w->copy[next].src_addr += partial;
	w->copy[next].dst_addr += partial;
	w->copy[next].xfer_size -= partial;
	w->copy[next].completion_addr = (unsigned long)&w->done[next];
	w->done[next] = (struct dsa_completion_record){};
	r->bytes += partial;
	return 0;
}

/* The parasite has no libc. REP MOVSB copies a contiguous task without
 * touching vector state. Host shmem and private pages use the same code. */
static int dc_copy_cpu(struct dc_rpc *a, void *arena, const struct dc_task *tasks)
{
	struct dc_result *r = &a->result;
	u64 begin = dc_now(), end;
	u32 i;

	for (i = 0; i < a->count; i++) {
		const void *src = (const void *)(unsigned long)tasks[i].src_addr;
		void *dst = arena + a->offset + r->bytes;
		unsigned long len = tasks[i].copy_len;

		if (!len || len % 4096 || tasks[i].src_addr + len < tasks[i].src_addr ||
		    r->bytes + len > a->length)
			return -1;
		asm volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(len) : : "memory");
		r->bytes += tasks[i].copy_len;
		r->completed++;
	}
	end = dc_now();
	if (!begin || end < begin || r->bytes != a->length)
		return -1;
	r->cpu_ns = end - begin;
	return 0;
}

/* No outstanding device operations while waiting for the next prefix. */
static int dc_claim(const struct dc_header *hdr, struct dc_rpc *a, u32 pos, u32 *available, int *done)
{
	struct dc_result *r = &a->result;
	u64 start = 0;
	u32 spins = 0;

	for (;;) {
		u32 progress = __atomic_load_n(&hdr->progress, __ATOMIC_ACQUIRE);
		u32 end = progress & DC_PROGRESS_MASK;

		if ((progress & DC_PROGRESS_CANCEL) || end < a->first + pos || end - a->first > a->count)
			return -1;
		if (end != a->first + pos || (progress & DC_PROGRESS_DONE)) {
			*available = end - a->first;
			*done = !!(progress & DC_PROGRESS_DONE);
			break;
		}
		if (!start && !(start = dc_now()))
			return -1;
		if (dc_expired(&start, &spins))
			return -1;
	}
	if (start) {
		u64 end = dc_now(), elapsed = end - start;

		if (end < start)
			return -1;
		r->wait_host_ns += elapsed;
		if (!pos)
			r->first_wait_ns = elapsed;
		r->wait_count++;
		if (elapsed > r->max_wait_ns)
			r->max_wait_ns = elapsed;
	}
	return 0;
}

/* Full dumps touch the newly claimed prefix only. Serial captures claim
 * the entire image at once, including newly mapped host shmem. */
static int dc_prefault(struct dc_rpc *a, const struct dc_task *tasks, u32 pos, u32 end, u64 produced)
{
	u64 begin = a->skip_timing ? 0 : dc_now();

	for (; pos < end; pos++) {
		const struct dc_task *t = &tasks[pos];
		const volatile unsigned char *src = (void *)(unsigned long)t->src_addr;
		u64 k;

		produced += t->copy_len;
		if (!t->copy_len || t->copy_len % 4096 || produced > a->length ||
		    t->src_addr + t->copy_len < t->src_addr)
			return -1;
		for (k = 0; k < t->copy_len; k += 4096)
			(void)src[k];
	}
	if (!a->skip_timing) {
		u64 finish = dc_now();

		if (!begin || finish < begin)
			return -1;
		a->result.prefault_ns = finish - begin;
	}
	return 0;
}

/* WQs are numbered relative to the starting cursor. Each stripe holds up
 * to four submission units of s children, including a possible short tail.
 * Only frozen private sources with disjoint, preassigned destinations. */
static void dc_balance(struct dc_window *w, u32 n, u32 s, struct dc_result *r)
{
	struct dsa_hw_desc *wd = w->copy;
	long long load[4] = {};
	u32 i = 0, q, h, base, changed = 0, varying = 0;

	for (q = 0; i < n; q = (q + 1) & 3) {
		u32 end = i + s;

		for (; i < end && i < n; i++) {
			load[q] += wd[i].xfer_size;
			varying |= wd[i].xfer_size ^ wd[0].xfer_size;
		}
	}
	if (!varying)
		return;
	r->bal_windows++;
	for (;;) {
		u32 l = 0, hi = 0, lo = 0, len;
		u64 src, dst;
		struct dc_fault fault;
		long long gap, best, delta = 0;

		h = 0;
		for (q = 1; q < 4; q++) {
			if (load[q] > load[h])
				h = q;
			if (load[q] < load[l])
				l = q;
		}
		if (!changed)
			r->bal_before += load[h];
		best = gap = load[h] - load[l];
		if (changed == 4 || gap <= 4096)
			break;
		/* Pair only equal ordinals. Stop at the first exact match. */
		for (base = 0; base < n && best; base += 4 * s) {
			u32 a = base + h * s, b = base + l * s;

			for (i = 0; i < s && a < n && b < n; i++, a++, b++) {
				long long d = (long long)wd[a].xfer_size - wd[b].xfer_size;
				long long diff;

				if (d <= 0 || d >= gap)
					continue;
				diff = gap - 2 * d;
				if (diff < 0)
					diff = -diff;
				if (diff < best) {
					hi = a;
					lo = b;
					best = diff;
					delta = d;
					if (!best)
						break;
				}
			}
		}
		if (!delta)
			break;
		/* Keep completion addresses attached to their original slots. */
		src = wd[hi].src_addr;
		dst = wd[hi].dst_addr;
		len = wd[hi].xfer_size;
		fault = w->fault[hi];
		wd[hi].src_addr = wd[lo].src_addr;
		wd[hi].dst_addr = wd[lo].dst_addr;
		wd[hi].xfer_size = wd[lo].xfer_size;
		w->fault[hi] = w->fault[lo];
		wd[lo].src_addr = src;
		wd[lo].dst_addr = dst;
		wd[lo].xfer_size = len;
		w->fault[lo] = fault;
		load[h] -= delta;
		load[l] += delta;
		changed++;
	}
	r->bal_after += load[h];
	r->bal_changed += !!changed;
	r->bal_swaps += changed;
}

static int dc_run(struct dc_rpc *a, void *arena, void **portals, struct dc_window *w)
{
	struct dc_result *r = &a->result;
	const struct dc_config *c = &a->cfg;
	const struct dc_task *tasks = arena + DC_TASK_OFFSET;
	const struct dc_header *hdr = arena;
	u32 pos = 0, part = 0, pending = 0;
	u32 available = a->streaming ? 0 : a->count;
	int done = !a->streaming;
	u64 produced = 0;

	if (a->schedule > DC_BATCH_BALANCED || (a->schedule && !a->streaming))
		return -1;
	if (a->streaming && (a->cpu || c->batch || !a->skip_timing))
		return -1;
	r->copy_effective = a->schedule == DC_BATCH_BALANCED && c->nr_wq != 4 ? DC_BATCH_RR : a->schedule;
	if (a->cpu) {
		if (c->nr_wq || c->batch || a->cursor)
			return -1;
	} else if (!c->nr_wq || c->nr_wq > DC_MAX_WQS || a->cursor >= c->nr_wq ||
		   c->move_max < 4096 || c->move_max > DC_MOVE_MAX || c->move_max % 4096 ||
		   c->batch_max < 2 || c->batch_max > DC_BATCH_MAX) {
		return -1;
	}
	if ((u64)a->first + a->count > DC_TASK_BYTES / sizeof(*tasks) ||
	    a->offset < DC_DATA_OFFSET || (u64)a->offset + a->length > DC_ARENA_BYTES)
		return -1;
	tasks += a->first;
	if (!a->streaming && a->prefault && dc_prefault(a, tasks, 0, available, 0))
		return -1;
	if (a->cpu)
		return dc_copy_cpu(a, arena, tasks);
	while (pos < available || pending || !done) {
		u32 n = pending, groups = 0, i, accepted, step = c->batch_max;
		u64 start_bytes = produced;
		int use_batch = c->batch;
		u64 begin = a->skip_timing ? 0 : dc_now(), submit, wait;
		int failed = 0;

		if (!pending && pos == available) {
			if (dc_claim(hdr, a, pos, &available, &done))
				return -1;
			if (pos == available) /* DONE without a tail */
				break;
			if (a->prefault && dc_prefault(a, tasks, pos, available, produced))
				return -1;
		}
		/* A large prefix can span many windows. Stop between drained windows. */
		if (a->streaming && (__atomic_load_n(&hdr->progress, __ATOMIC_RELAXED) & DC_PROGRESS_CANCEL))
			return -1;
		/* Finish this window's faulted moves before starting another. */
		while (!pending && n < DC_WINDOW && pos < available) {
			struct dsa_hw_desc *wd = &w->copy[n];
			const struct dc_task *task = &tasks[pos];
			u32 len = task->copy_len - part;

			if (!len || len % 4096 || task->src_addr + task->copy_len < task->src_addr)
				return -1;
			if (len > c->move_max)
				len = c->move_max;
			if (produced + len > a->length)
				return -1;
			dc_init_wd(wd, &w->done[n], DSA_OPCODE_MEMMOVE);
			wd->src_addr = task->src_addr + part;
			wd->dst_addr = (unsigned long)arena + a->offset + produced;
			wd->xfer_size = len;
			w->fault[n] = (struct dc_fault){ .budget = 2 * (len / 4096) + 2 };
			produced += len;
			part += len;
			if (part == task->copy_len) {
				pos++;
				part = 0;
			}
			n++;
		}
		/* Decide once for the currently published prefix. A streaming
		 * retry contains only incomplete suffixes, sent individually. */
		if (a->streaming && !pending) {
			r->windows++;
			r->short_windows += n < DC_WINDOW;
			if (r->copy_effective != DC_RR) {
				u32 share = n / c->nr_wq;
				u64 total = produced - start_bytes;

				if (step > share)
					step = share;
				use_batch = step >= 2 && total <= (u64)n * 16384;
				r->batch_windows += use_batch;
				if (r->copy_effective == DC_BATCH_BALANCED && n > 4 &&
				    total != (u64)n * 4096 && total != (u64)n * c->move_max)
					dc_balance(w, n, use_batch ? step : 1, r);
			}
		}
		for (i = 0; use_batch && i + 1 < n; i += step) {
			struct dsa_hw_desc *wd = &w->outer[groups];

			dc_init_wd(wd, &w->group[groups++], DSA_OPCODE_BATCH);
			wd->desc_list_addr = (unsigned long)&w->copy[i];
			wd->desc_count = n - i < step ? n - i : step;
		}
		/* Publish the entire window before the first doorbell. */
		asm volatile("sfence" ::: "memory");
		submit = a->skip_timing ? 0 : dc_now();
		if (a->skip_timing && !r->first_submit)
			r->first_submit = dc_now();
		for (i = 0; i < n;) {
			struct dsa_hw_desc *wd = use_batch && n - i > 1 ?
							 &w->outer[i / step] :
							 &w->copy[i];
			u32 spins = 0;

			while (dc_enqueue(portals[a->cursor], wd)) {
				r->retries++;
				if (dc_expired(&submit, &spins)) {
					failed = 1;
					goto drain;
				}
			}
			a->cursor = (a->cursor + 1) % c->nr_wq;
			r->submissions++;
			i += wd->opcode == DSA_OPCODE_BATCH ? wd->desc_count : 1;
		}
drain:
		wait = a->skip_timing ? 0 : dc_now();
		accepted = i;
		r->fault_resubmits += pending;
		pending = 0;
		/* Reap every accepted unit even after an error. A failed batch
		 * is recoverable only if all children ran and a child faulted. */
		for (i = 0; i < accepted;) {
			u32 first = i, before = pending, count = 1;
			int outer = DSA_COMP_SUCCESS;

			if (use_batch && accepted - i > 1) {
				u32 group = i / step;

				count = w->outer[group].desc_count;
				outer = dc_wait(&w->group[group], &wait);
				if ((outer != DSA_COMP_SUCCESS && outer != DSA_COMP_BATCH_FAIL) ||
				    w->group[group].descs_completed != count) {
					r->status = w->group[group].status;
					failed = 1;
					i += count;
					continue;
				}
			}
			for (; i < first + count; i++) {
				int code = dc_wait(&w->done[i], &wait);

				if (code == DSA_COMP_SUCCESS) {
					r->bytes += w->copy[i].xfer_size;
				} else if (!failed && code == DSA_COMP_PAGE_FAULT_NOBOF &&
					   !dc_recover(w, i, pending, r)) {
					pending++;
				} else {
					r->status = w->done[i].status;
					failed = 1;
				}
			}
			if (count > 1 && (outer == DSA_COMP_BATCH_FAIL) != (pending != before))
				failed = 1;
		}
		if (failed)
			return -1;
		if (a->streaming && !pending && pos == available)
			r->capture_done = dc_now();
		r->copies += n;
		r->batches += groups;
		if (!a->skip_timing) {
			u64 end = dc_now();

			if (!begin || submit < begin || wait < submit || end < wait)
				return -1;
			r->build_ns += submit - begin;
			r->submit_ns += wait - submit;
			r->wait_ns += end - wait;
		}
	}
	r->completed = pos;
	return (a->streaming || produced == a->length) && r->bytes == produced ? 0 : -1;
}

/* A shared WQ must be opened in the submitting address space (SVA/PASID).
 * Keep the arena and completion records mapped until after all WQ closes. */
static inline int dc_execute(struct dc_rpc *a, void *arena)
{
	struct dc_window *w;
	void *portals[DC_MAX_WQS];
	int fds[DC_MAX_WQS];
	u32 i = 0;
	int ret = -1;

	if (a->cpu)
		return dc_run(a, arena, (void *)0, (void *)0);
	if (a->cfg.nr_wq > DC_MAX_WQS)
		return -1;
	if (a->skip_timing)
		a->result.window_begin = dc_now();
	w = dc_map(sizeof(*w), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1);
	if (!w)
		return -1;
	if (a->skip_timing)
		a->result.window_mapped = dc_now();
	for (; i < a->cfg.nr_wq; i++) {
		fds[i] = dc_open(a->cfg.paths[i]);
		if (a->skip_timing && i < DC_TRACE_WQS)
			a->result.wq_open_end[i] = dc_now();
		if (fds[i] < 0)
			goto out;
		portals[i] = dc_map(4096, PROT_WRITE, MAP_SHARED | MAP_POPULATE, fds[i]);
		if (a->skip_timing && i < DC_TRACE_WQS)
			a->result.wq_map_end[i] = dc_now();
		if (!portals[i]) {
			dc_close(fds[i]);
			goto out;
		}
	}
	if (a->skip_timing) {
		u64 ready = dc_now();

		if (!ready)
			goto out;
		/* Wake the host before dc_claim can wait for the first prefix. */
		__atomic_store_n(&a->result.parasite_ready, ready, __ATOMIC_RELEASE);
	}
	ret = dc_run(a, arena, portals, w);
	if (!ret && a->skip_timing && !a->streaming && a->result.submissions)
		a->result.capture_done = dc_now();
out:
	while (i) {
		i--;
		if (dc_unmap(portals[i], 4096))
			ret = -1;
		if (dc_close(fds[i]))
			ret = -1;
	}
	if (dc_unmap(w, sizeof(*w)))
		ret = -1;
	return ret;
}
#endif
#endif
