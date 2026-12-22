#ifndef CR_DSA_MEMORY_SERVICE_H
#define CR_DSA_MEMORY_SERVICE_H

/* Shared verbatim with CDP. Native endian, fixed width, no process pointers.
 * Offsets are relative to the start of the leased 4 GiB arena. */
#include <stdint.h>
#include <stdlib.h>

#define DC_MS_VERSION 26U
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
enum dc_message { DC_STARTED = 1, DC_APPLY, DC_DONE };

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
};

static inline int dc_meta_valid(const struct dc_meta *h, uint64_t off)
{
	uint64_t limit;

	if (!off || off > DC_MS_END - sizeof(*h) || h->magic != DC_MS_MAGIC || h->version != DC_MS_VERSION ||
	    !h->key.generation || !h->key.epoch || h->incremental > 1 ||
	    h->parent_generation != (h->incremental ? h->key.generation - 1 : 0) ||
	    (h->incremental && !h->parent_generation))
		return 0;
	limit = DC_MS_END - off - sizeof(*h);
	if (h->coverage_count > limit / sizeof(struct dc_extent) ||
	    h->ranges_offset != off + sizeof(*h) + h->coverage_count * sizeof(struct dc_extent))
		return 0;
	return h->range_count <= (DC_MS_END - h->ranges_offset) / sizeof(struct dc_update_range) &&
	       h->meta_bytes == h->ranges_offset - off + h->range_count * sizeof(struct dc_update_range);
}

/* Keep the DONE record and its single per-checkpoint JSON event in sync. */
#define DC_MS_FIELDS(X) \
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
#undef DC_FIELD
};

struct dc_packet {
	uint32_t magic, version, op, error;
	struct dc_key key;
	uint64_t offset;
	struct dc_ms_stats stats;
};

#endif
