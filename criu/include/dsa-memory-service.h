#ifndef CR_DSA_MEMORY_SERVICE_H
#define CR_DSA_MEMORY_SERVICE_H

/* Shared verbatim with CDP. Native endian, fixed width, no process pointers.
 * Offsets are relative to the start of the leased 4 GiB arena. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DC_MS_VERSION 28U
#define DC_MS_MAGIC 0x4350444dU
#define DC_MS_END ((4ULL << 30) - (8ULL << 20) - 4096)
#define DC_MS_ENV "CRIU_DSA_FG_META_REGION_BYTES"

static inline uint64_t dc_meta_offset(void)
{
	const char *s = getenv(DC_MS_ENV);
	uint64_t n = 88ULL << 20;

	if (s) {
		char *end;

		n = strtoull(s, &end, 10);
		if (*s < '0' || *s > '9' || *end || n < (32ULL << 20) || n > (512ULL << 20))
			return 0;
	}
	return DC_MS_END - ((n + 4095) & ~4095ULL);
}

static inline uint64_t dc_ms_id(const char *s)
{
	uint64_t h = 1469598103934665603ULL;

	if (!s || !*s)
		return 0;
	while (*s) {
		h ^= (unsigned char)*s++;
		h *= 1099511628211ULL;
	}
	return h;
}

enum dc_layout { DC_MEM_OFF, DC_MEM_SPARSE, DC_MEM_PACKED };
enum dc_message { DC_STARTED = 1, DC_APPLY, DC_DONE, DC_COMPARE, DC_COMPARED, DC_WARM };
#define DC_WARM_ENV "CRIU_DSA_PARENT_PREFAULT"

static inline int dc_warm_enabled(void)
{
	const char *v = getenv(DC_WARM_ENV);

	if (!v || !strcmp(v, "0"))
		return 0;
	return !strcmp(v, "1") ? 1 : -1;
}

enum dc_warm_status {
	DC_WARM_NONE, DC_WARM_DONE, DC_WARM_DEADLINE, DC_WARM_INTERRUPTED,
	DC_WARM_ERROR, DC_WARM_FINISHED, DC_WARM_DISABLED, DC_WARM_EXPIRED
};

#define DC_WARM_FIELDS(X) \
	X(warm_generation) X(warm_epoch) X(warm_deadline_ns) X(warm_start_ns) X(warm_end_ns) \
	X(warm_bytes) X(warm_blocks) X(warm_cpu_ns) X(warm_status) X(warm_errno)

struct dc_warm_stats {
#define DC_WARM_FIELD(name) uint64_t name;
	DC_WARM_FIELDS(DC_WARM_FIELD)
#undef DC_WARM_FIELD
};
#define DC_MS_DESCRIBED 0x434d5031U
#define DC_FG_ENV "CRIU_DSA_FG_COMPARE_BACKEND"
#define DC_FG_FD "CRIU_DSA_COMPARE_FD"
enum dc_backend { DC_OFF, DC_SCALAR64, DC_AVX512, DC_DSA };
static inline const char *dc_backend_name(unsigned int n)
{
	static const char *const names[] = { "off", "scalar64", "simd-avx512", "dsa" };
	return n <= DC_DSA ? names[n] : "invalid";
}

static inline int dc_backend_id(void)
{
	const char *s = getenv(DC_FG_ENV);
	unsigned int i;

	if (!s)
		return DC_OFF;
	for (i = 0; i <= DC_DSA; i++)
		if (!strcmp(s, dc_backend_name(i)))
			return i;
	return -1;
}

static inline int dc_fg_conflict(void)
{
	return getenv("CRIU_DSA_OUTPUT_FORMAT") || getenv("CRIU_DSA_HOT_APPLY") || getenv("CRIU_DSA_COMPARE_ASSIST");
}

enum dc_fg_kind { DC_FG_EMPTY, DC_FG_PARENT, DC_FG_PATCH, DC_FG_FULL, DC_FG_RAW };
#define DC_PATCH_SIZE 128U
#define DC_PATCH_MAX 8U
struct dc_fg_page {
	uint8_t kind, count;
	uint16_t offsets[DC_PATCH_MAX];
};

static inline unsigned int dc_patch_len(unsigned int offset)
{
	return offset > 4096 - DC_PATCH_SIZE ? 4096 - offset : DC_PATCH_SIZE;
}

#define DC_DISK_FIELDS(X) \
	X(compare_send_ns) X(compare_return_ns) X(fg_index_bytes) X(fg_data_bytes) X(fg_pad_bytes) \
	X(fg_write_calls) X(whole_write_calls) X(whole_bytes) X(shmem_bytes) X(fg_images)


struct dc_identity {
	uint64_t proc, device, inode;
};

struct dc_extent {
	uint64_t type, id, base, limit, start, end;
	/* Wire: arena source for present pages, zero for parent. Index: file position. */
	uint64_t offset;
};

struct dc_update_range {
	uint64_t type, id, address, raw_offset, length;
};

struct dc_key {
	uint64_t task, arena, generation, epoch;
};

struct dc_meta {
	uint32_t magic, version;
	struct dc_key key;
	uint64_t layout, incremental, parent_generation;
	struct dc_identity parent, current;
	uint64_t coverage_count, range_count, ranges_offset, meta_bytes, present_bytes;
	uint64_t frozen_ns, thaw_ns, stage_begin_ns, stage_end_ns, inventory_ns;
	uint64_t backend, private_bytes, results_offset, results_count, required_bytes;
#define DC_FIELD(name) uint64_t name;
	DC_DISK_FIELDS(DC_FIELD)
#undef DC_FIELD
};

static inline int dc_meta_check(const struct dc_meta *h, uint64_t off, uint32_t magic)
{
	uint64_t limit;

	if (!off || off > DC_MS_END - sizeof(*h) || h->magic != magic || h->version != DC_MS_VERSION ||
	    !h->key.generation || !h->key.epoch || h->incremental > 1 ||
	    h->parent_generation != (h->incremental ? h->key.generation - 1 : 0) ||
	    (h->incremental && !h->parent_generation))
		return 0;
	limit = DC_MS_END - off - sizeof(*h);
	if (h->coverage_count > limit / sizeof(struct dc_extent) ||
	    h->ranges_offset != off + sizeof(*h) + h->coverage_count * sizeof(struct dc_extent))
		return 0;
	if (h->range_count > (DC_MS_END - h->ranges_offset) / sizeof(struct dc_update_range) ||
	    h->meta_bytes != h->ranges_offset - off + h->range_count * sizeof(struct dc_update_range) ||
	    h->backend > DC_DSA || h->private_bytes > h->present_bytes || (h->present_bytes | h->private_bytes) % 4096)
		return 0;
	if (!h->backend || !h->incremental || !h->private_bytes)
		return !h->results_count && !h->results_offset;
	return h->layout == DC_MEM_SPARSE && h->results_offset == ((off + h->meta_bytes + 63) & ~63ULL) &&
	       h->results_offset <= DC_MS_END && h->results_count == h->present_bytes / 4096 &&
	       h->results_count <= (DC_MS_END - h->results_offset) / sizeof(struct dc_fg_page);
}

static inline int dc_meta_valid(const struct dc_meta *h, uint64_t off)
{
	return dc_meta_check(h, off, DC_MS_MAGIC);
}

#define DC_COMPARE_FIELDS(X) \
	X(compare_recv_ns) X(compare_begin_ns) X(compare_end_ns) X(compare_ready_ns) \
	X(compare_prepare_user_ns) X(compare_prepare_sys_ns) X(compare_prepare_minflt) X(compare_prepare_majflt) \
	X(compare_prepare_nvcsw) X(compare_prepare_nivcsw) X(compare_user_ns) X(compare_sys_ns) X(compare_minflt) \
	X(compare_majflt) X(compare_nvcsw) X(compare_nivcsw) X(fg_eligible) X(fg_new) X(fg_spans) X(fg_splits) \
	X(fg_lookups) X(fg_parent) X(fg_patch) X(fg_full) X(fg_limit) X(fg_fragments) X(fg_patch_bytes) \
	X(fg_hist1) X(fg_hist2) X(fg_hist3) X(fg_hist4) X(fg_hist5) X(fg_hist6) X(fg_hist7) X(fg_hist8) \
	X(compare_wqs) X(compare_batch) X(compare_window) X(compare_span_pages) X(compare_wd) X(compare_batches) \
	X(compare_single) X(compare_enqueued) X(compare_busy) X(compare_nobof) X(compare_retries) X(compare_failed) \
	X(compare_takeovers) X(compare_workers) X(compare_raw_faults) X(compare_parent_faults) X(compare_unissued)

/* Keep the DONE record and its single per-checkpoint JSON event in sync. */
#define DC_MS_FIELDS(X) \
	DC_COMPARE_FIELDS(X) \
	X(fg_skipped_bytes) X(fg_written_patch) X(fg_written_full) X(fg_extra_bytes) X(fg_fallback_bytes) \
	X(fg_nonprivate_bytes) X(fg_consumed) \
	X(update_begin_ns) X(update_end_ns) X(plan_ns) X(map_ns) X(layout_ns) X(copy_ns) X(index_ns) \
	X(cleanup_ns) X(update_cpu_ns) X(minor_faults) X(major_faults) X(service_pid) X(service_cpu) \
	X(vma_count) X(coverage_count) X(range_count) X(meta_bytes) X(open_count) X(mmap_count) \
	X(resize_count) X(reused_count) X(backing_count) X(move_count) X(moved_bytes) X(hole_bytes) \
	X(update_bytes) X(copy_calls) X(index_bytes) X(munmap_count) X(close_count) X(full_bytes) \
	X(present_bytes) X(parent_bytes) X(inserted_bytes) X(removed_bytes) \
	X(resize_mode) X(first_write_mode) X(write_mode) \
	X(grow_count) X(shrink_count) X(grow_bytes) X(shrink_bytes) \
	X(remap_attempts) X(remap_same) X(remap_moved) X(remap_fallback) X(remap_errno_first) X(rebuild_count) \
	X(resized_old_bytes) X(resized_new_bytes) X(remap_prefix_bytes) X(rebuild_prefix_bytes) \
	X(alloc_ns) X(truncate_ns) X(unmap_ns) X(mmap_ns) X(mremap_ns) \
	X(move_ns) X(hole_ns) X(memcpy_bytes) X(pwrite_bytes) X(pwrite_ranges) X(pwrite_syscalls) \
	X(stable_write_bytes) X(prefix_write_bytes) X(tail_write_bytes) X(new_file_write_bytes) \
	X(remap_write_bytes) X(rebuild_write_bytes) X(update_user_ns) X(update_sys_ns) X(update_nvcsw) X(update_nivcsw) \
	X(plan_minflt) X(plan_majflt) X(plan_user_ns) X(plan_sys_ns) \
	X(prepare_minflt) X(prepare_majflt) X(prepare_user_ns) X(prepare_sys_ns) \
	X(layout_minflt) X(layout_majflt) X(layout_user_ns) X(layout_sys_ns) \
	X(write_minflt) X(write_majflt) X(write_user_ns) X(write_sys_ns) \
	X(rest_minflt) X(rest_majflt) X(rest_user_ns) X(rest_sys_ns)

struct dc_ms_stats {
#define DC_FIELD(name) uint64_t name;
	DC_MS_FIELDS(DC_FIELD)
	struct dc_warm_stats warm;
#undef DC_FIELD
};

struct dc_packet {
	uint32_t magic, version, op, error;
	struct dc_key key;
	uint64_t offset, backend, results_offset, results_count;
	uint64_t warm_deadline_ns, warm_enabled;
	struct dc_ms_stats stats;
};

#endif
