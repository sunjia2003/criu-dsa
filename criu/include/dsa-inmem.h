#ifndef __CR_DSA_INMEM_H__
#define __CR_DSA_INMEM_H__

#include <stddef.h>
#include <stdint.h>

/* Private to the dump host. No change to disk images or the parasite ABI. */
enum dc_layout { DC_MEM_OFF, DC_MEM_SPARSE, DC_MEM_PACKED };

struct dc_identity {
	uint64_t proc, device, inode;
};

struct dc_extent {
	uint64_t type, id;    /* pagemap kind and mm/shmem image id */
	uint64_t base, limit; /* actual VMA bounds */
	uint64_t start, end;  /* covered interval; no implicit zero pages */
	uint64_t offset;
};

struct dc_run {
	struct dc_extent e;
	const void *data; /* NULL iff the whole interval refers to the parent */
};

struct dc_memory {
	enum dc_layout layout;
	int dir;
	struct dc_run *runs;
	size_t nr, cap;
	uint64_t total, present, inherited, moved, inserted, removed;
};

int dc_memory_open(struct dc_memory *m, const char *layout, const char *dir);
int dc_memory_add(struct dc_memory *m, struct dc_extent e, const void *data);
int dc_memory_update(struct dc_memory *m, const struct dc_identity *parent, const struct dc_identity *current);
void dc_memory_close(struct dc_memory *m);

#endif
