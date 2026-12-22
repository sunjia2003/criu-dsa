/* Volatile full page image for sequential Shared Buffer dumps. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "dsa-inmem.h"

#define INDEX_MAGIC 0x44434d454d000001ULL
#define PAGE_MASK_4K 4095ULL

/* Native-endian, ephemeral. Only index is a committed generation. */
struct header {
	uint64_t magic, layout;
	struct dc_identity identity;
	uint64_t nr, bytes;
};

struct view {
	struct header h;
	struct dc_extent *extents;
};

static int invalid(int err)
{
	errno = err;
	return -1;
}

static int file_at(int dir, const char *name, int flags)
{
	struct stat st;
	int fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);

	if (fd < 0)
		return -1;
	if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1)
		return fd;
	close(fd);
	return invalid(EINVAL);
}

static int finish_file(int fd, int ret)
{
	int saved = errno;
	int err = close(fd);

	if (ret)
		errno = saved;
	return ret ?: err;
}

static int transfer(int fd, void *buf, size_t len, uint64_t off, bool write_data)
{
	while (len) {
		ssize_t n = write_data ? pwrite(fd, buf, len, off) : pread(fd, buf, len, off);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return n ? -1 : invalid(EIO);
		buf = (char *)buf + n;
		off += n;
		len -= n;
	}
	return 0;
}

int dc_memory_open(struct dc_memory *m, const char *layout, const char *dir)
{
	struct statfs fs;
	struct stat st;
	int fd;

	*m = (struct dc_memory){ .dir = -1 };
	if (!layout || !strcmp(layout, "off"))
		return dir ? invalid(EINVAL) : 0;
	if (!strcmp(layout, "sparse"))
		m->layout = DC_MEM_SPARSE;
	else if (!strcmp(layout, "packed"))
		m->layout = DC_MEM_PACKED;
	else
		return invalid(EINVAL);
	if (!dir || dir[0] != '/')
		return invalid(EINVAL);
	fd = open(dir, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) || fstatfs(fd, &fs) || flock(fd, LOCK_EX | LOCK_NB))
		return finish_file(fd, -1);
	if (fs.f_type != TMPFS_MAGIC || st.st_uid != geteuid() || (st.st_mode & 077))
		return finish_file(fd, invalid(EPERM));
	if (!fstatat(fd, "index.next", &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
		return finish_file(fd, invalid(ESTALE));
	m->dir = fd;
	return 0;
}

void dc_memory_close(struct dc_memory *m)
{
	if (m->layout && m->dir >= 0)
		close(m->dir);
	free(m->runs);
	*m = (struct dc_memory){ .dir = -1 };
}

int dc_memory_add(struct dc_memory *m, struct dc_extent e, const void *data)
{
	if (m->nr == m->cap) {
		size_t cap = m->cap ? m->cap * 2 : 128;
		void *p;

		if (cap < m->cap || cap > SIZE_MAX / sizeof(*m->runs))
			return invalid(EOVERFLOW);
		p = realloc(m->runs, cap * sizeof(*m->runs));
		if (!p)
			return -1;
		m->runs = p;
		m->cap = cap;
	}
	m->runs[m->nr++] = (struct dc_run){ .e = e, .data = data };
	return 0;
}

static int image_cmp(const struct dc_extent *a, const struct dc_extent *b)
{
	if (a->type != b->type)
		return a->type < b->type ? -1 : 1;
	return (a->id > b->id) - (a->id < b->id);
}

static int run_cmp(const void *lhs, const void *rhs)
{
	const struct dc_extent *a = &((const struct dc_run *)lhs)->e;
	const struct dc_extent *b = &((const struct dc_run *)rhs)->e;

	return image_cmp(a, b) ?: (a->start > b->start) - (a->start < b->start);
}

static bool same_vma(const struct dc_extent *a, const struct dc_extent *b)
{
	return a && b && !image_cmp(a, b) && a->base == b->base && a->limit == b->limit;
}

static bool valid(const struct dc_extent *prev, const struct dc_extent *e)
{
	if (((e->base | e->limit | e->start | e->end) & PAGE_MASK_4K) || e->base > e->start ||
	    e->start >= e->end || e->end > e->limit || e->limit - e->base > INT64_MAX)
		return false;
	if (!prev || image_cmp(prev, e) < 0)
		return true;
	return !image_cmp(prev, e) && prev->end <= e->start && (same_vma(prev, e) || prev->limit <= e->base);
}

/* First extent in this image ending after addr. */
static struct dc_extent *lookup(const struct view *v, const struct dc_extent *key, uint64_t addr)
{
	size_t lo = 0, hi = v->h.nr;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		struct dc_extent *e = &v->extents[mid];
		int cmp = image_cmp(e, key);

		if (cmp < 0 || (!cmp && e->end <= addr))
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < v->h.nr && !image_cmp(&v->extents[lo], key) ? &v->extents[lo] : NULL;
}

static int empty_store(int dir)
{
	int fd = openat(dir, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	struct dirent *entry;
	DIR *d;

	if (fd < 0)
		return -1;
	d = fdopendir(fd);
	if (!d)
		return finish_file(fd, -1);
	errno = 0;
	while ((entry = readdir(d))) {
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
			closedir(d);
			return invalid(ENOTEMPTY);
		}
	}
	if (errno) {
		int err = errno;

		closedir(d);
		return invalid(err);
	}
	return closedir(d);
}

static int load_view(struct dc_memory *m, const struct dc_identity *parent, struct view *v)
{
	struct header *h = &v->h;
	struct stat st;
	uint64_t bytes = 0;
	size_t i;
	int fd = file_at(m->dir, "index", O_RDONLY);

	if (fd < 0)
		return errno == ENOENT && !parent ? empty_store(m->dir) : -1;
	if (fstat(fd, &st) || transfer(fd, h, sizeof(*h), 0, false))
		return finish_file(fd, -1);
	if (h->magic != INDEX_MAGIC || h->layout != m->layout ||
	    (parent && memcmp(&h->identity, parent, sizeof(*parent))) ||
	    h->nr > (SIZE_MAX - sizeof(*h)) / sizeof(*v->extents) ||
	    sizeof(*h) + h->nr * sizeof(*v->extents) != (uint64_t)st.st_size)
		return finish_file(fd, invalid(ESTALE));
	v->extents = calloc(h->nr ?: 1, sizeof(*v->extents));
	if (!v->extents || transfer(fd, v->extents, h->nr * sizeof(*v->extents), sizeof(*h), false))
		return finish_file(fd, -1);
	for (i = 0; i < h->nr; i++) {
		struct dc_extent *e = &v->extents[i];

		if (!valid(i ? e - 1 : NULL, e) || e->end - e->start > INT64_MAX - bytes ||
		    e->offset != (m->layout == DC_MEM_PACKED ? bytes : e->start - e->base))
			return finish_file(fd, invalid(EINVAL));
		bytes += e->end - e->start;
	}
	return finish_file(fd, bytes == h->bytes ? 0 : invalid(EINVAL));
}

static int plan(struct dc_memory *m, const struct view *old, bool incremental, struct view *v)
{
	struct dc_extent *prev = NULL;
	size_t i;

	v->extents = calloc(m->nr ?: 1, sizeof(*v->extents));
	if (!v->extents)
		return -1;
	if (m->nr)
		qsort(m->runs, m->nr, sizeof(*m->runs), run_cmp);
	for (i = 0; i < m->nr; i++) {
		struct dc_run *r = &m->runs[i];
		struct dc_extent *e = &r->e;
		uint64_t len = e->end - e->start, pos = e->start;

		if (!valid(prev, e) || len > INT64_MAX - m->total)
			return invalid(EINVAL);
		e->offset = m->layout == DC_MEM_PACKED ? m->total : pos - e->base;
		m->total += len;
		if (r->data)
			m->present += len;
		else {
			while (pos < e->end) {
				struct dc_extent *p = lookup(old, e, pos);

				if (!incremental || !p || p->start > pos)
					return invalid(ESTALE);
				pos = p->end;
			}
			m->inherited += len;
		}
		if (same_vma(prev, e) && prev->end == e->start)
			prev->end = e->end;
		else {
			prev = &v->extents[v->h.nr++];
			*prev = *e;
		}
	}
	v->h.bytes = m->total;
	return 0;
}

static void vma_name(char name[96], const struct dc_extent *e)
{
	snprintf(name, 96, "vma-%" PRIx64 "-%" PRIx64 "-%" PRIx64 "-%" PRIx64,
		 e->type, e->id, e->base, e->limit);
}

static int backing(int dir, const char *name, bool reuse, uint64_t length)
{
	struct stat st;
	int fd = file_at(dir, name, O_RDWR | (reuse ? 0 : O_CREAT | O_EXCL));

	if (fd < 0)
		return -1;
	if (reuse) {
		if (!fstat(fd, &st) && (uint64_t)st.st_size == length)
			return fd;
		errno = ESTALE;
	} else if (!ftruncate(fd, length)) {
		return fd;
	}
	return finish_file(fd, -1);
}

/* A split/merge changes the VMA owner. Copy only parent-covered bytes, even
 * when a single new run spans several previously independent mappings. */
static int migrate(struct dc_memory *m, const struct view *old, int dst, const struct dc_extent *e)
{
	uint64_t pos = e->start;

	while (pos < e->end) {
		struct dc_extent *p = lookup(old, e, pos);
		off_t from = pos - p->base, to = pos - e->base;
		uint64_t left = (p->end < e->end ? p->end : e->end) - pos;
		char name[96];
		int src;

		vma_name(name, p);
		src = backing(m->dir, name, true, p->limit - p->base);
		if (src < 0)
			return -1;
		while (left) {
			ssize_t n = copy_file_range(src, &from, dst, &to, left, 0);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				return finish_file(src, n ? -1 : invalid(EIO));
			pos += n;
			m->moved += n;
			left -= n;
		}
		if (close(src))
			return -1;
	}
	return 0;
}

static int clear_gap(int fd, const struct view *old, const struct dc_extent *e, uint64_t start, uint64_t end)
{
	struct dc_extent *p;

	if (start == end)
		return 0;
	p = lookup(old, e, start);
	if (!p || p->start >= end)
		return 0;
	return fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, start - e->base, end - start);
}

/* A growing heap keeps its offsets. Resize in place unless the changed
 * tail contains another old/new owner (a real merge/split). */
static bool can_resize(const struct view *old, const struct view *v, const struct dc_extent *p,
		       const struct dc_extent *e)
{
	struct dc_extent *next;

	if (!p || p->base != e->base || p->limit == e->limit)
		return false;
	if (p->limit < e->limit) {
		next = lookup(old, e, p->limit);
		return !next || next->start >= e->limit;
	}
	next = lookup(v, e, e->limit);
	return !next || next->start >= p->limit;
}

static int sparse(struct dc_memory *m, const struct view *old, const struct view *v)
{
	size_t i = 0;
	char name[96];

	while (i < m->nr) {
		struct dc_extent *e = &m->runs[i].e;
		const struct dc_extent *p = lookup(old, e, e->base);
		bool resize = can_resize(old, v, p, e);
		bool reuse = resize || same_vma(e, p);
		uint64_t pos = e->base;
		int fd;

		vma_name(name, resize ? p : e);
		fd = backing(m->dir, name, reuse, (resize ? p->limit : e->limit) - e->base);
		if (fd < 0)
			return -1;
		if (resize) {
			char target[96];

			/* The final sweep drops the old name. Never overwrite a
			 * pre-existing target in the store. */
			vma_name(target, e);
			if (linkat(m->dir, name, m->dir, target, 0) || ftruncate(fd, e->limit - e->base))
				return finish_file(fd, -1);
		}
		do {
			struct dc_run *r = &m->runs[i++];
			uint64_t len = r->e.end - r->e.start;

			if (reuse && clear_gap(fd, old, e, pos, r->e.start))
				return finish_file(fd, -1);
			if (r->data) {
				if (transfer(fd, (void *)r->data, len, r->e.offset, true))
					return finish_file(fd, -1);
			} else if (!reuse && migrate(m, old, fd, &r->e)) {
				return finish_file(fd, -1);
			}
			pos = r->e.end;
		} while (i < m->nr && same_vma(e, &m->runs[i].e));
		if (reuse && clear_gap(fd, old, e, pos, e->limit))
			return finish_file(fd, -1);
		if (close(fd))
			return -1;
	}
	/* Keep all old backings until the last split/merged parent has been read. */
	for (i = 0; i < old->h.nr; i++) {
		struct dc_extent *e = &old->extents[i];

		if ((i && same_vma(e - 1, e)) || same_vma(e, lookup(v, e, e->base)))
			continue;
		vma_name(name, e);
		if (unlinkat(m->dir, name, 0))
			return -1;
	}
	return 0;
}

struct move {
	uint64_t from, to, len;
};

/* Old and new full page lists are both ordered by (kind, id, address).
 * Intersections describe the surviving bytes independent of dirtiness. */
static int intersections(struct dc_memory *m, const struct view *old, const struct view *v,
			 struct move **moves, size_t *nr)
{
	uint64_t common = 0;
	size_t i = 0, j = 0;

	if (m->layout == DC_MEM_PACKED && old->h.nr && v->h.nr) {
		*moves = calloc(old->h.nr + v->h.nr, sizeof(**moves));
		if (!*moves)
			return -1;
	}
	while (i < old->h.nr && j < v->h.nr) {
		const struct dc_extent *a = old->extents + i, *b = v->extents + j;
		int cmp = image_cmp(a, b);
		uint64_t lo = a->start > b->start ? a->start : b->start;
		uint64_t hi = a->end < b->end ? a->end : b->end;

		if (!cmp && lo < hi) {
			uint64_t from = a->offset + (lo - a->start), to = b->offset + (lo - b->start);

			common += hi - lo;
			if (*moves && from != to)
				(*moves)[(*nr)++] = (struct move){ from, to, hi - lo };
		}
		if (cmp < 0 || (!cmp && a->end <= b->end))
			i++;
		if (cmp > 0 || (!cmp && a->end >= b->end))
			j++;
	}
	m->removed = old->h.bytes - common;
	m->inserted = v->h.bytes - common;
	return 0;
}

static int packed(struct dc_memory *m, const struct view *old, const struct move *moves, size_t nr)
{
	uint64_t size = m->total > old->h.bytes ? m->total : old->h.bytes;
	int fd = backing(m->dir, "pages", old->h.magic != 0, old->h.bytes);
	unsigned char *map;
	size_t i;

	if (fd < 0)
		return -1;
	if (size > SIZE_MAX)
		return finish_file(fd, invalid(EOVERFLOW));
	/* Allocate growth before any mapped store can fault on tmpfs ENOSPC. */
	if (size > old->h.bytes && fallocate(fd, 0, old->h.bytes, size - old->h.bytes))
		return finish_file(fd, -1);
	if (nr) {
		map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (map == MAP_FAILED)
			return finish_file(fd, -1);
		/* For overlapping edits, compact left in ascending order, then
		 * open gaps from the end. Never overwrite an unread source. */
		for (i = 0; i < nr; i++) {
			const struct move *r = &moves[i];

			if (r->to < r->from)
				memmove(map + r->to, map + r->from, r->len);
			m->moved += r->len;
		}
		for (i = nr; i; i--) {
			const struct move *r = &moves[i - 1];

			if (r->to > r->from)
				memmove(map + r->to, map + r->from, r->len);
		}
		if (munmap(map, size))
			return finish_file(fd, -1);
	}
	for (i = 0; i < m->nr; i++) {
		struct dc_run *r = &m->runs[i];

		if (r->data && transfer(fd, (void *)r->data, r->e.end - r->e.start, r->e.offset, true))
			return finish_file(fd, -1);
	}
	return finish_file(fd, ftruncate(fd, m->total));
}

int dc_memory_update(struct dc_memory *m, const struct dc_identity *parent, const struct dc_identity *current)
{
	struct view old = {}, v = { .h = { INDEX_MAGIC, m->layout, *current } };
	struct move *moves = NULL;
	size_t nr = 0;
	int fd, ret = -1;

	if (load_view(m, parent, &old) || plan(m, &old, parent != NULL, &v) ||
	    intersections(m, &old, &v, &moves, &nr))
		goto out;
	/* All consumers use the directory lock. Never leave a valid marker
	 * over partially changed bytes, including after abrupt termination. */
	fd = file_at(m->dir, "index.next", O_RDWR | O_CREAT | O_EXCL);
	if (fd < 0)
		goto out;
	if (transfer(fd, &v.h, sizeof(v.h), 0, true) ||
	    transfer(fd, v.extents, v.h.nr * sizeof(*v.extents), sizeof(v.h), true)) {
		finish_file(fd, -1);
		goto out;
	}
	if (close(fd) || (old.h.magic && unlinkat(m->dir, "index", 0)))
		goto out;
	if (m->layout == DC_MEM_PACKED) {
		if (packed(m, &old, moves, parent ? nr : 0))
			goto out;
	} else if (sparse(m, &old, &v))
		goto out;
	ret = renameat(m->dir, "index.next", m->dir, "index");
out:
	free(moves);
	free(v.extents);
	free(old.extents);
	return ret;
}

/* Describe the immutable capture without borrowing any backing from the
 * service. Sort once here since private and shmem IDs can be interleaved. */
int dc_stage(struct dc_memory *m, void *arena, uint64_t off, uint64_t bytes)
{
	struct dc_meta *h = arena + off;
	struct dc_extent *cov = (void *)(h + 1);
	struct dc_update_range *ranges, *last = NULL;
	uint64_t i, nr = 0, present = 0;

	if (!off || off > DC_MS_END - sizeof(*h))
		return invalid(ENOSPC);
	if (m->nr)
		qsort(m->runs, m->nr, sizeof(*m->runs), run_cmp);
	for (i = 0; i < m->nr; i++) {
		struct dc_extent e = m->runs[i].e;
		struct dc_extent *p = nr ? cov + nr - 1 : NULL;

		if (!valid(p, &e))
			return invalid(EINVAL);
		e.offset = 0;
		if (m->runs[i].data) {
			e.offset = (uintptr_t)m->runs[i].data - (uintptr_t)arena;
			if (!e.offset || e.offset >= off || e.end - e.start > off - e.offset)
				return invalid(EINVAL);
			present += e.end - e.start;
		}
		if (same_vma(p, &e) && p->end == e.start &&
		    ((!p->offset && !e.offset) || (p->offset && p->offset + p->end - p->start == e.offset)))
			p->end = e.end;
		else {
			if (nr >= (DC_MS_END - off - sizeof(*h)) / sizeof(*cov))
				return invalid(ENOSPC);
			cov[nr++] = e;
		}
	}
	if (present != bytes)
		return invalid(EINVAL);
	h->present_bytes = present;
	h->coverage_count = nr;
	ranges = (void *)(cov + nr);
	h->ranges_offset = (char *)ranges - (char *)arena;
	h->range_count = 0;
	for (i = 0; i < nr; i++) {
		const struct dc_extent *e = &cov[i];

		if (!e->offset)
			continue;
		if (last && m->layout == DC_MEM_PACKED && last->type == e->type && last->id == e->id &&
		    last->address + last->length == e->start && last->raw_offset + last->length == e->offset) {
			last->length += e->end - e->start;
			continue;
		}
		if (h->range_count >= (DC_MS_END - h->ranges_offset) / sizeof(*ranges))
			return invalid(ENOSPC);
		last = ranges + h->range_count++;
		*last = (struct dc_update_range){ e->type, e->id, e->start, e->offset, e->end - e->start };
	}
	h->meta_bytes = h->ranges_offset - off + h->range_count * sizeof(*ranges);
	return 0;
}
