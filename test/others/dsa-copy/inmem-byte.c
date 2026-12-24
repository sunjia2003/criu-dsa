/* One live store for a chain, including partial writes and forced remap failure. */
#include <assert.h>
#include "criu/dsa-inmem.c"

#define PAGE 4096
static int fail_remap, short_write;
static unsigned char arena[4 * PAGE];

void *__real_mremap(void *, size_t, size_t, int, ...);
void *__wrap_mremap(void *p, size_t old, size_t len, int flags, ...)
{
	assert(p && old && len && flags == MREMAP_MAYMOVE);
	if (fail_remap) {
		fail_remap = 0;
		errno = ENOMEM;
		return MAP_FAILED;
	}
	if (len > old) {
		/* Reserve only our own destination, so the test forces a move
		 * without replacing an unrelated mapping. Shrinks stay in place. */
		void *target = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		assert(target != MAP_FAILED && target != p);
		return __real_mremap(p, old, len, flags | MREMAP_FIXED, target);
	}
	return __real_mremap(p, old, len, flags);
}

ssize_t __real_pwrite(int, const void *, size_t, off_t);
ssize_t __wrap_pwrite(int fd, const void *p, size_t len, off_t off)
{
	if (p == arena && short_write) {
		if (--short_write)
			return invalid(EINTR);
		len /= 2;
	}
	return __real_pwrite(fd, p, len, off);
}

/* A letter denotes a changed page, '-' uses the parent, '.' is a gap. */
static struct dc_ms_stats generation(struct dc_store *store, struct dc_memory *m, int g,
				     const char *pages, const char *expected, int split)
{
	struct dc_ms_stats s = { .update_begin_ns = clock_ns() };
	struct dc_identity parent = { 111, 2, g - 1 }, current = { 111, 2, g };
	struct dc_update_range ranges[4];
	struct view *v = &store->active;
	size_t i, nr = 0, n = strlen(pages);
	struct rusage before;

	assert(n <= 4 && n == strlen(expected));
	assert(!getrusage(RUSAGE_THREAD, &before));
	*m = (struct dc_memory){ .dir = m->dir, .layout = m->layout, .runs = m->runs, .cap = m->cap };
	for (i = 0; i < n; i++) {
		uint64_t addr = (i + 1) * PAGE;
		struct dc_extent e = { .id = 111, .base = PAGE, .limit = (n + 1) * PAGE,
				       .start = addr, .end = addr + PAGE };
		unsigned char *data = NULL;

		if (pages[i] == '.')
			continue;
		if (split) {
			if (i == 0)
				e.limit = 2 * PAGE;
			else
				e.base = 2 * PAGE;
		}
		if (pages[i] != '-') {
			data = arena + i * PAGE;
			memset(data, pages[i], PAGE);
			if (nr && ranges[nr - 1].address + ranges[nr - 1].length == addr)
				ranges[nr - 1].length += PAGE;
			else
				ranges[nr++] = (struct dc_update_range){ 0, 111, addr, i * PAGE, PAGE };
		}
		assert(!dc_memory_add(m, e, data));
	}
	assert(!update(m, store, g > 1 ? &parent : NULL, &current, arena, ranges, nr, &s, &before));
	assert(s.resize_mode == store->remap && s.first_write_mode == store->first_pwrite);
	assert(s.write_mode == (store->first_pwrite && g == 1));
	assert(s.update_bytes == s.memcpy_bytes + s.pwrite_bytes && s.update_bytes == m->present);
	assert(s.update_bytes == s.new_file_write_bytes + s.prefix_write_bytes + s.tail_write_bytes + s.stable_write_bytes);
	assert(s.prefix_write_bytes == s.remap_write_bytes + s.rebuild_write_bytes);
	assert(s.remap_attempts == s.remap_same + s.remap_moved + s.remap_fallback);
	assert(s.move_ns + s.hole_ns == s.layout_ns);
	for (i = 0; i < n; i++) {
		uint64_t addr = (i + 1) * PAGE;
		struct dc_extent key = { .id = 111 }, *e = lookup(v, &key, addr);
		struct backing *b;
		size_t j;

		if (expected[i] == '.') {
			assert(!e || e->start > addr);
			continue;
		}
		assert(e && e->start <= addr);
		b = m->layout == DC_MEM_PACKED ? v->files : file_for(v, e);
		assert(b && b->map);
		for (j = 0; j < PAGE; j++)
			assert(b->map[e->offset + addr - e->start + j] == expected[i]);
	}
	printf("generation=%d resize=%llu first=%llu write=%llu remap=%llu fallback=%llu rebuilt=%llu "
	       "prefix=%llu tail=%llu pwrite=%llu memcpy=%llu\n", g,
	       (unsigned long long)s.resize_mode, (unsigned long long)s.first_write_mode,
	       (unsigned long long)s.write_mode, (unsigned long long)s.remap_attempts,
	       (unsigned long long)s.remap_fallback, (unsigned long long)s.rebuild_count,
	       (unsigned long long)s.prefix_write_bytes, (unsigned long long)s.tail_write_bytes,
	       (unsigned long long)s.pwrite_bytes, (unsigned long long)s.memcpy_bytes);
	return s;
}

int main(int argc, char **argv)
{
	struct dc_memory m;
	struct dc_store *store;
	struct dc_ms_stats s;
	struct dc_update_range range = { 0, 111, PAGE + 128, 128, 64 };
	size_t i;

	assert(argc == 3 && !dc_memory_open(&m, argv[1], argv[2]));
	store = dc_store_create(&m);
	assert(store);
	short_write = store->first_pwrite ? 2 : 0;
	s = generation(store, &m, 1, "AB", "AB", 0);
	assert(s.open_count == 1 && s.mmap_count == 1 && s.new_file_write_bytes == 2 * PAGE);
	assert(!s.grow_count && !s.rebuild_count && !short_write);
	assert(s.write_mode ? (s.pwrite_syscalls == 3 && s.pwrite_ranges == 1 && !s.copy_calls)
			    : (!s.pwrite_syscalls && s.copy_calls == 1));
	s = generation(store, &m, 2, "C-", "CB", 0);
	assert(!s.open_count && !s.mmap_count && s.stable_write_bytes == PAGE);
	s = generation(store, &m, 3, "-DE", "CDE", 0);
	assert(s.grow_count == 1 && s.grow_bytes == PAGE && s.prefix_write_bytes == PAGE && s.tail_write_bytes == PAGE);
	assert(s.remap_attempts == store->remap && s.rebuild_count == !store->remap);
	assert(s.remap_moved == store->remap);
	s = generation(store, &m, 4, "F-", "FD", 0);
	assert(s.shrink_count == 1 && s.shrink_bytes == PAGE && s.prefix_write_bytes == PAGE);
	assert(s.remap_same == store->remap);
	fail_remap = store->remap;
	s = generation(store, &m, 5, "--G", "FDG", 0);
	assert(!fail_remap && s.remap_fallback == store->remap && s.rebuild_count == 1 && s.resize_count == 1);
	assert(s.remap_errno_first == (store->remap ? ENOMEM : 0));
	s = generation(store, &m, 6, "-.-", "F.G", 0);
	assert(m.layout == DC_MEM_PACKED ? m.moved == PAGE : s.hole_bytes == PAGE);
	s = generation(store, &m, 7, "-H-", "FHG", 0);
	assert(m.layout != DC_MEM_PACKED || m.moved == PAGE);
	s = generation(store, &m, 8, "---", "FHG", 1);
	assert(m.layout != DC_MEM_SPARSE || (s.open_count == 2 && !s.remap_attempts && m.moved == 3 * PAGE));
	s = generation(store, &m, 9, "---", "FHG", 0);
	assert(m.layout != DC_MEM_SPARSE || (s.open_count == 1 && !s.remap_attempts && m.moved == 3 * PAGE));
	memset(arena, 99, sizeof(arena));
	s = (struct dc_ms_stats){};
	assert(!apply_ranges(&store->active, arena, &range, 1, &s, &m));
	assert(s.copy_calls == 1 && s.update_bytes == 64);
	for (i = 0; i < PAGE; i++)
		assert(store->active.files[0].map[i] == (i >= 128 && i < 192 ? 99 : 'F'));
	dc_store_destroy(store);
	dc_memory_close(&m);
	printf("%s PASS: resident generations, 64 bytes at +128, 4032 other bytes unchanged\n", argv[1]);
	return 0;
}
