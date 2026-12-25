#ifndef __CR_DSA_INMEM_H__
#define __CR_DSA_INMEM_H__

#include <stddef.h>
#include <stdint.h>

#include "dsa-memory-service.h"

struct dc_reader;
struct dc_reader *dc_reader_open(const char *dir, int images, uint64_t type, uint64_t id, uint64_t bytes);
int dc_reader_read(struct dc_reader *r, uint64_t addr, void *buf, size_t bytes);
int dc_reader_sync(struct dc_reader *r);
void dc_reader_close(struct dc_reader *r);

struct dc_run {
	struct dc_extent e;
	const void *data; /* NULL iff the whole interval refers to the parent */
};

struct dc_memory {
	enum dc_layout layout;
	int dir;
	struct dc_run *runs;
	const struct dc_fg_page *results;
	uint64_t raw, result_count;
	size_t nr, cap;
	uint64_t total, present, inherited, moved, inserted, removed;
};

int dc_memory_open(struct dc_memory *m, const char *layout, const char *dir);
int dc_memory_add(struct dc_memory *m, struct dc_extent e, const void *data);
int dc_memory_update(struct dc_memory *m, const struct dc_identity *parent, const struct dc_identity *current);
void dc_memory_close(struct dc_memory *m);

#define DC_POST_FIELDS(X) \
	X(walk_end_ns) X(sort_begin_ns) X(sort_end_ns) X(coverage_end_ns) X(ranges_end_ns) \
	X(runs_before_sort) X(images_begin_ns) X(images_end_ns) X(sync_end_ns) X(image_ns) X(page_write_ns) X(page_sync_ns) X(page_bytes) \
	DC_DISK_FIELDS(X)
struct dc_post_stats {
#define DC_FIELD(name) uint64_t name;
	DC_POST_FIELDS(DC_FIELD)
#undef DC_FIELD
};

int dc_stage(struct dc_memory *m, void *arena, uint64_t off, uint64_t bytes, struct dc_post_stats *post);
struct rusage;
struct dc_store;
struct dc_store *dc_store_create(struct dc_memory *m);
void dc_store_destroy(struct dc_store *store);
void dc_warm_parent(struct dc_store *store, unsigned int private_type, int control, struct dc_warm_stats *s);
int dc_resident_update(struct dc_memory *m, struct dc_store *store, const struct dc_meta *h,
		       const unsigned char *arena, struct dc_ms_stats *s, const struct rusage *before);
int dc_service_main(void);
#endif
