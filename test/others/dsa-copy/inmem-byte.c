/* Exercise the resident byte-range sink without a Compare implementation. */
#include <assert.h>
#include "criu/dsa-inmem.c"

int main(int argc, char **argv)
{
	struct dc_memory m;
	struct dc_ms_stats stats = {};
	struct dc_store *store;
	struct dc_identity initial = { 111, 2, 3 };
	struct dc_extent page = { .id = 111, .start = 4096, .base = 4096, .end = 8192, .limit = 8192 };
	struct dc_update_range range = { 0, 111, 4096, 0, 4096 };
	unsigned char data[4096];
	size_t i;

	assert(argc == 3 && !dc_memory_open(&m, argv[1], argv[2]));
	store = dc_store_create(&m);
	assert(store);
	memset(data, 17, sizeof(data));
	assert(!dc_memory_add(&m, page, data));
	assert(!update(&m, store, NULL, &initial, data, &range, 1, &stats));
	assert(stats.open_count == 1 && stats.mmap_count == 1);
	range = (struct dc_update_range){ 0, 111, 4096 + 128, 128, 64 };
	memset(data, 99, sizeof(data));
	stats = (struct dc_ms_stats){};
	assert(!apply_ranges(&store->active, data, &range, 1, &stats));
	assert(stats.copy_calls == 1 && stats.update_bytes == 64);
	for (i = 0; i < sizeof(data); i++)
		assert(store->active.files[0].map[i] == (i >= 128 && i < 192 ? 99 : 17));
	dc_store_destroy(store);
	dc_memory_close(&m);
	printf("%s PASS: 64 bytes at +128, 4032 other bytes unchanged\n", argv[1]);
	return 0;
}
