/* Volatile full page image for sequential Shared Buffer dumps. */
#include <dirent.h>
#include <poll.h>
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
#include <sys/resource.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <time.h>

#include "dsa-inmem.h"
#include "dsa-compare.h"

#ifndef MADV_POPULATE_READ
#define MADV_POPULATE_READ 22
#endif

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
	struct backing *files;
	size_t cap, nr_files, file_cap;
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

static int transfer_counted(int fd, void *buf, size_t len, uint64_t off, bool write_data, uint64_t *calls)
{
	while (len) {
		ssize_t n = write_data ? pwrite(fd, buf, len, off) : pread(fd, buf, len, off);

		if (calls)
			(*calls)++;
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

static int transfer(int fd, void *buf, size_t len, uint64_t off, bool write_data)
{
	return transfer_counted(fd, buf, len, off, write_data, NULL);
}

static int open_store(struct dc_memory *m, const char *layout, const char *dir, bool writer)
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
	if (fstat(fd, &st) || fstatfs(fd, &fs) || (writer && flock(fd, LOCK_EX | LOCK_NB)))
		return finish_file(fd, -1);
	if (fs.f_type != TMPFS_MAGIC || st.st_uid != geteuid() || (st.st_mode & 077))
		return finish_file(fd, invalid(EPERM));
	if (!fstatat(fd, "index.next", &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
		return finish_file(fd, invalid(ESTALE));
	m->dir = fd;
	return 0;
}

int dc_memory_open(struct dc_memory *m, const char *layout, const char *dir)
{
	return open_store(m, layout, dir, true);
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

struct move {
	uint64_t from, to, len;
};

/* One FD and one writable mapping per live VMA (or one for Packed).
 * 'first' indexes the first extent in this view using the file. */
struct backing {
	int fd;
	unsigned char *map;
	uint64_t len, old_len, preserved;
	enum { NEW_FILE, STABLE, REMAPPED, REBUILT } path;
	size_t first;
};

struct dc_store {
	struct view active, next;
	struct move *moves;
	size_t move_cap, nr_moves;
	bool resident, remap, first_pwrite;
	/* Never retain an address in an old mapping across APPLY. */
	uint64_t warm_type, warm_id, warm_addr;
	int warm_error;
	bool warmed;
};

static uint64_t clock_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int reserve(void **data, size_t *cap, size_t n, size_t item)
{
	void *p;

	if (n <= *cap)
		return 0;
	if (n > SIZE_MAX / item)
		return invalid(EOVERFLOW);
	p = realloc(*data, n * item);
	if (!p)
		return -1;
	*data = p;
	*cap = n;
	return 0;
}

static int unmap_file(struct backing *b, struct dc_ms_stats *s)
{
	if (b->map) {
		if (munmap(b->map, b->len))
			return -1;
		b->map = NULL;
		s->munmap_count++;
	}
	return 0;
}

static int release_files(struct view *v, struct dc_ms_stats *s)
{
	size_t i;
	int ret = 0;

	for (i = 0; i < v->nr_files; i++) {
		struct backing *b = v->files + i;

		if (unmap_file(b, s))
			ret = -1;
		if (b->fd >= 0) {
			if (close(b->fd))
				ret = -1;
			b->fd = -1;
			s->close_count++;
		}
	}
	v->nr_files = 0;
	return ret;
}

static void free_view(struct view *v)
{
	struct dc_ms_stats unused = {};

	release_files(v, &unused);
	free(v->files);
	free(v->extents);
}

static void free_store(struct dc_store *store)
{
	free_view(&store->active);
	free_view(&store->next);
	free(store->moves);
}

static int strategy(const char *name, const char *normal, const char *alternative, bool *selected)
{
	const char *value = getenv(name);

	if (!value || !strcmp(value, normal))
		return 0;
	if (strcmp(value, alternative)) {
		fprintf(stderr, "Invalid %s (expected %s or %s)\n", name, normal, alternative);
		return invalid(EINVAL);
	}
	*selected = true;
	return 0;
}

struct dc_store *dc_store_create(struct dc_memory *m)
{
	struct dc_store *store;

	/* No restart takeover: a service must start with a private empty directory. */
	if (empty_store(m->dir))
		return NULL;
	store = calloc(1, sizeof(*store));
	if (!store)
		return NULL;
	if (strategy("CRIU_DSA_RESIZE", "rebuild", "mremap", &store->remap) ||
	    strategy("CRIU_DSA_FIRST_WRITE", "memcpy", "pwrite", &store->first_pwrite)) {
		free(store);
		return NULL;
	}
	store->resident = true;
	return store;
}

void dc_store_destroy(struct dc_store *store)
{
	if (store)
		free_store(store);
	free(store);
}

static int set_length(int fd, uint64_t len, struct dc_ms_stats *s)
{
	uint64_t t = clock_ns();
	int ret = ftruncate(fd, len);

	s->truncate_ns += clock_ns() - t;
	return ret;
}

/* Grow the file before exposing new offsets. Shrink the mapping before
 * truncating the file. b->len must always be valid for cleanup. */
static int resize_mapping(struct backing *b, uint64_t len, bool mapped, struct dc_ms_stats *s)
{
	bool grow = len > b->len, extended = false;
	uint64_t prefix = grow ? b->len : len;
	uint64_t t;

	if (b->path != NEW_FILE) {
		s->resized_old_bytes += b->len;
		s->resized_new_bytes += len;
		if (grow) {
			s->grow_count++;
			s->grow_bytes += len - b->len;
		} else {
			s->shrink_count++;
			s->shrink_bytes += b->len - len;
		}
	}
	if (s->resize_mode && mapped && b->map && b->len && len) {
		const uintptr_t old = (uintptr_t)b->map;
		const size_t old_len = b->len;
		void *p;

		if (grow) {
			if (set_length(b->fd, len, s))
				return -1;
			extended = true;
		}
		s->remap_attempts++;
		t = clock_ns();
		p = mremap(b->map, old_len, len, MREMAP_MAYMOVE);
		if (p != MAP_FAILED) {
			b->map = p;
			b->len = len;
			b->path = REMAPPED;
			s->mremap_ns += clock_ns() - t;
			s->remap_prefix_bytes += prefix;
			if ((uintptr_t)p == old)
				s->remap_same++;
			else
				s->remap_moved++;
			return grow ? 0 : set_length(b->fd, len, s);
		}
		/* Never retry invalid addresses, flags or a corrupt mapping. */
		if (errno != ENOMEM && errno != EAGAIN)
			return -1;
		if (!s->remap_errno_first)
			s->remap_errno_first = errno;
		s->mremap_ns += clock_ns() - t;
		s->remap_fallback++;
	}
	if (b->map) {
		t = clock_ns();
		if (unmap_file(b, s))
			return -1;
		s->unmap_ns += clock_ns() - t;
		if (mapped && len) {
			b->path = REBUILT;
			s->rebuild_count++;
			s->rebuild_prefix_bytes += prefix;
		}
	}
	if (!extended && set_length(b->fd, len, s))
		return -1;
	b->len = len;
	return 0;
}

static int map_file(struct backing *b, uint64_t len, bool mapped, struct dc_ms_stats *s)
{
	if (len > SIZE_MAX)
		return invalid(EOVERFLOW);
	if (len != b->len) {
		if (resize_mapping(b, len, mapped, s))
			return -1;
		s->resize_count++;
	}
	if (mapped && len && !b->map) {
		uint64_t t = clock_ns();
		void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, b->fd, 0);

		if (p == MAP_FAILED)
			return -1;
		b->map = p;
		s->mmap_ns += clock_ns() - t;
		s->mmap_count++;
	}
	return 0;
}

static struct backing *file_for(const struct view *v, const struct dc_extent *e)
{
	size_t lo = 0, hi = v->nr_files;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const struct dc_extent *key = v->extents + v->files[mid].first;
		int cmp = image_cmp(key, e);

		if (cmp < 0 || (!cmp && key->base < e->base))
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < v->nr_files && same_vma(v->extents + v->files[lo].first, e) ? v->files + lo : NULL;
}

/* Idle service only. Resume on the latest view, skipping deleted ranges,
 * holes, other image types and mappings without resident pages. */
void dc_warm_parent(struct dc_store *store, unsigned int private_type, int control, struct dc_warm_stats *s)
{
	const struct view *v = &store->active;
	struct pollfd fd = { .fd = control, .events = POLLIN };
	uint64_t i;

	if (store->warm_error || store->warmed) {
		s->warm_status = store->warm_error ? DC_WARM_DISABLED : DC_WARM_FINISHED;
		s->warm_errno = store->warm_error;
		return;
	}
	for (i = 0; i < v->h.nr; ++i) {
		const struct dc_extent *e = &v->extents[i];
		const struct backing *b;
		uint64_t addr = e->start;

		if (e->type != private_type || e->id < store->warm_id)
			continue;
		if (store->warm_type == private_type && e->id == store->warm_id && addr < store->warm_addr)
			addr = store->warm_addr;
		if (addr >= e->end)
			continue;
		b = file_for(v, e);
		if (!b || !b->map)
			continue;
		if (b->fd < 0 || e->base > e->start || e->end > e->limit || e->offset != e->start - e->base ||
		    ((addr | e->base | e->end | (uintptr_t)b->map) & PAGE_MASK_4K) || e->end - e->base > b->len) {
			errno = ESTALE;
			goto error;
		}
		while (addr < e->end) {
			uint64_t len = e->end - addr;

			if (clock_ns() >= s->warm_deadline_ns) {
				s->warm_status = DC_WARM_DEADLINE;
				return;
			}
			if (poll(&fd, 1, 0) != 0) {
				s->warm_status = DC_WARM_INTERRUPTED;
				return;
			}
			if (len > (2U << 20))
				len = 2U << 20;
			if (madvise(b->map + (addr - e->base), len, MADV_POPULATE_READ))
				goto error;
			s->warm_blocks++;
			s->warm_bytes += len;
			addr += len;
			store->warm_type = e->type;
			store->warm_id = e->id;
			store->warm_addr = addr;
		}
	}
	store->warmed = true;
	s->warm_status = DC_WARM_DONE;
	return;
error:
	store->warm_error = s->warm_errno = errno;
	s->warm_status = DC_WARM_ERROR;
}

/* Both indexes are sorted. Advance through the active snapshot without
 * changing a single file, mapping, or extent. A gap is not a zero page. */
int dc_fg_prepare(struct dc_store *store, struct dc_fg *fg, const struct dc_meta *h, const unsigned char *arena,
		  struct dc_fg_page *pages, uint64_t raw, unsigned int private_type, struct dc_ms_stats *s)
{
	const struct view *old = &store->active;
	const struct dc_extent *cov = (const void *)(h + 1);
	size_t i, k = 0, f = 0;
	uint64_t seen = 0;

	if (old->h.magic != INDEX_MAGIC || old->h.layout != DC_MEM_SPARSE ||
	    memcmp(&old->h.identity, &h->parent, sizeof(h->parent)) || !fg->span_pages ||
	    h->results_count != h->present_bytes / 4096 || !h->results_count ||
	    reserve((void **)&fg->spans, &fg->capacity, h->results_count, sizeof(*fg->spans)))
		return invalid(ESTALE);
	fg->nr = 0;
	memset(pages, 0, h->results_count * sizeof(*pages));
	for (i = 0; i < h->coverage_count; ++i) {
		const struct dc_extent *e = &cov[i];
		uint64_t addr = e->start;

		if (!valid(i ? e - 1 : NULL, e))
			return invalid(EINVAL);
		while (addr < e->end) {
			const struct dc_extent *p;
			const unsigned char *parent = NULL;
			uint64_t end = e->end, n, j, slot, source;

			while (k < old->h.nr && (image_cmp(old->extents + k, e) < 0 ||
			       (!image_cmp(old->extents + k, e) && old->extents[k].end <= addr)))
				++k;
			p = k < old->h.nr ? &old->extents[k] : NULL;
			if (p && !image_cmp(p, e)) {
				if (p->start > addr) {
					if (end > p->start)
						end = p->start;
				} else {
					const struct backing *b;

					if (end > p->end)
						end = p->end;
					while (f + 1 < old->nr_files && old->files[f + 1].first <= k)
						++f;
					if (f >= old->nr_files)
						return invalid(ESTALE);
					b = &old->files[f];
					if (b->fd < 0 || !b->map || b->first > k || !same_vma(old->extents + b->first, p) ||
					    p->offset != p->start - p->base || end - p->base > b->len)
						return invalid(ESTALE);
					parent = b->map + (addr - p->base);
				}
			}
			if (!e->offset) {
				if (!parent)
					return invalid(ESTALE);
				addr = end;
				continue;
			}
			if (end - addr > fg->span_pages * 4096ULL)
				end = addr + fg->span_pages * 4096ULL;
			source = e->offset + (addr - e->start);
			n = (end - addr) / 4096;
			if (source < raw || source % 4096 || !n || (source - raw) / 4096 >= h->results_count)
				return invalid(EINVAL);
			slot = (source - raw) / 4096;
			if (n > h->results_count - slot)
				return invalid(EINVAL);
			for (j = slot; j < slot + n; j++) {
				if (pages[j].kind != DC_FG_EMPTY)
					return invalid(EINVAL);
				pages[j].kind = e->type != private_type ? DC_FG_RAW : parent ? DC_FG_PARENT : DC_FG_FULL;
			}
			seen += n;
			if (e->type == private_type) {
				if (parent) {
					fg->spans[fg->nr++] = (struct dc_span){ .raw = arena + source, .parent = parent,
						.pages = pages + slot, .length = end - addr };
					s->fg_eligible += n;
				} else {
					s->fg_new += n;
					s->fg_full += n;
				}
			}
			addr = end;
		}
	}
	s->fg_spans = fg->nr;
	s->compare_span_pages = fg->span_pages;
	return seen == h->results_count && (s->fg_eligible + s->fg_new) * 4096 == h->private_bytes ? 0 : invalid(EINVAL);
}

static int backing(int dir, const char *name, bool reuse, uint64_t length, struct dc_ms_stats *s)
{
	struct stat st;
	int fd = file_at(dir, name, O_RDWR | (reuse ? 0 : O_CREAT | O_EXCL));

	if (fd < 0)
		return -1;
	if (reuse) {
		if (!fstat(fd, &st) && (uint64_t)st.st_size == length)
			return fd;
		errno = ESTALE;
	} else if (!set_length(fd, length, s)) {
		return fd;
	}
	return finish_file(fd, -1);
}

/* Transfer ownership only for a stable file or a non-conflicting tail resize.
 * All other source files stay live until the last migration has finished. */
static int take_file(int dir, struct backing *b, struct backing *from, const char *name,
		     bool reuse, uint64_t len, struct dc_ms_stats *s)
{
	if (from) {
		if (from->fd < 0 || from->len != len)
			return invalid(ESTALE);
		b->fd = from->fd;
		b->map = from->map;
		b->len = b->old_len = from->len;
		b->path = STABLE;
		from->fd = -1;
		from->map = NULL;
		s->reused_count++;
		return 0;
	}
	b->fd = backing(dir, name, reuse, len, s);
	if (b->fd < 0)
		return -1;
	b->len = len;
	s->open_count++;
	return 0;
}

static int plan(struct dc_memory *m, const struct view *old, bool incremental, struct view *v, bool sorted)
{
	struct dc_extent *prev = NULL;
	size_t i;

	if (reserve((void **)&v->extents, &v->cap, m->nr, sizeof(*v->extents)))
		return -1;
	if (!sorted && m->nr)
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

/* update() unlinks the current index before changing any backing. Hold the
 * inode through the last read so a concurrent replacement cannot go unnoticed. */
struct dc_reader {
	struct dc_memory mem;
	struct view view;
	struct dc_extent key, *cached;
	int index, fd;
};

void dc_reader_close(struct dc_reader *r)
{
	if (r->fd >= 0)
		close(r->fd);
	if (r->index >= 0)
		close(r->index);
	free(r->view.extents);
	dc_memory_close(&r->mem);
	free(r);
}

struct dc_reader *dc_reader_open(const char *dir, int images, uint64_t type, uint64_t id, uint64_t bytes)
{
	struct dc_reader *r = calloc(1, sizeof(*r));
	struct stat st;
	uint64_t total = 0;

	if (!r)
		return NULL;
	r->fd = r->index = -1;
	r->key = (struct dc_extent){ .type = type, .id = id };
	if (open_store(&r->mem, "sparse", dir, false) ||
	    (r->index = file_at(r->mem.dir, "index", O_RDONLY)) < 0 ||
	    load_view(&r->mem, NULL, &r->view) ||
	    fstatat(images, "inventory.img", &st, AT_SYMLINK_NOFOLLOW))
		goto fail;
	if (!S_ISREG(st.st_mode) || r->view.h.identity.device != st.st_dev ||
	    r->view.h.identity.inode != st.st_ino) {
		errno = ESTALE;
		goto fail;
	}
	for (size_t i = 0; i < r->view.h.nr; i++) {
		const struct dc_extent *e = &r->view.extents[i];

		if (!image_cmp(e, &r->key))
			total += e->end - e->start;
	}
	if (total == bytes)
		return r;
	errno = EINVAL;
fail:
	dc_reader_close(r);
	return NULL;
}

int dc_reader_read(struct dc_reader *r, uint64_t addr, void *buf, size_t bytes)
{
	while (bytes) {
		struct dc_extent *e = lookup(&r->view, &r->key, addr);
		size_t n;

		if (!e || e->start > addr)
			return invalid(ENODATA);
		if (e != r->cached) {
			struct stat st;
			char name[96];
			off_t hole;

			if (r->fd >= 0)
				close(r->fd);
			vma_name(name, e);
			r->fd = file_at(r->mem.dir, name, O_RDONLY);
			if (r->fd < 0 || fstat(r->fd, &st))
				return -1;
			hole = lseek(r->fd, e->offset, SEEK_HOLE);
			if ((uint64_t)st.st_size != e->limit - e->base || hole < 0 ||
			    (uint64_t)hole < e->end - e->base)
				return invalid(ENODATA);
			r->cached = e;
		}
		n = e->end - addr < bytes ? e->end - addr : bytes;
		if (transfer(r->fd, buf, n, addr - e->base, false))
			return -1;
		addr += n;
		buf = (char *)buf + n;
		bytes -= n;
	}
	return 0;
}

int dc_reader_sync(struct dc_reader *r)
{
	struct stat st;

	if (fstat(r->index, &st))
		return -1;
	return st.st_nlink == 1 ? 0 : invalid(ESTALE);
}

/* A split/merge changes the VMA owner. Copy only parent-covered bytes, even
 * when a single new run spans several previously independent mappings. */
static int migrate(struct dc_memory *m, const struct view *old, int dst, const struct dc_extent *e, struct dc_ms_stats *s)
{
	uint64_t pos = e->start;

	while (pos < e->end) {
		struct dc_extent *p = lookup(old, e, pos);
		off_t from = pos - p->base, to = pos - e->base;
		uint64_t left = (p->end < e->end ? p->end : e->end) - pos;
		char name[96];
		struct backing *b = file_for(old, p);
		int src;

		if (b)
			src = b->fd;
		else {
			vma_name(name, p);
			src = backing(m->dir, name, true, p->limit - p->base, s);
		}
		if (src < 0)
			return -1;
		while (left) {
			ssize_t n = copy_file_range(src, &from, dst, &to, left, 0);

			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				if (!b)
					close(src);
				return n ? -1 : invalid(EIO);
			}
			s->move_count++;
			pos += n;
			m->moved += n;
			left -= n;
		}
		if (!b && close(src))
			return -1;
	}
	return 0;
}

static uint64_t usage_ns(struct timeval tv)
{
	return (uint64_t)tv.tv_sec * 1000000000 + tv.tv_usec * 1000;
}

#define USAGE_DELTA(phase, start, end) do {                                    \
	s->phase##_minflt += (end).ru_minflt - (start).ru_minflt;               \
	s->phase##_majflt += (end).ru_majflt - (start).ru_majflt;               \
	s->phase##_user_ns += usage_ns((end).ru_utime) - usage_ns((start).ru_utime); \
	s->phase##_sys_ns += usage_ns((end).ru_stime) - usage_ns((start).ru_stime);   \
} while (0)

static int layout_end(struct dc_ms_stats *s, const struct rusage *before, uint64_t t, bool hole)
{
	uint64_t elapsed = clock_ns() - t;
	struct rusage end;

	s->layout_ns += elapsed;
	if (hole)
		s->hole_ns += elapsed;
	else
		s->move_ns += elapsed;
	if (before) {
		if (getrusage(RUSAGE_THREAD, &end))
			return -1;
		USAGE_DELTA(layout, *before, end);
	}
	return 0;
}

static int clear_gap(int fd, const struct view *old, const struct dc_extent *e, uint64_t start, uint64_t end,
		     struct dc_ms_stats *s, bool resident)
{
	struct dc_extent *p;
	struct rusage before;
	uint64_t t;

	if (start == end)
		return 0;
	p = lookup(old, e, start);
	if (!p || p->start >= end)
		return 0;
	if (resident && getrusage(RUSAGE_THREAD, &before))
		return -1;
	t = clock_ns();
	if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, start - e->base, end - start))
		return -1;
	s->hole_bytes += end - start;
	return layout_end(s, resident ? &before : NULL, t, true);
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

static int sparse(struct dc_memory *m, struct dc_store *store, struct dc_ms_stats *s)
{
	struct view *old = &store->active, *v = &store->next;
	size_t i = 0, k = 0;
	char name[96];

	while (i < m->nr) {
		struct dc_extent *e = &m->runs[i].e;
		const struct dc_extent *p = lookup(old, e, e->base);
		bool resize = can_resize(old, v, p, e);
		bool reuse = resize || same_vma(e, p);
		struct backing *prev = reuse && store->resident ? file_for(old, p) : NULL;
		struct backing *b = v->files + v->nr_files++;
		uint64_t pos = e->base, t;

		*b = (struct backing){ .first = k, .fd = -1 };
		if (store->resident && reuse && !prev)
			return invalid(ESTALE);
		if (!prev || resize) {
			t = clock_ns();
			vma_name(name, resize ? p : e);
			if (take_file(m->dir, b, prev, name, reuse, (resize ? p->limit : e->limit) - e->base, s))
				return -1;
			if (resize) {
				char target[96];

				vma_name(target, e);
				if (linkat(m->dir, name, m->dir, target, 0))
					return -1;
			}
			if (map_file(b, e->limit - e->base, store->resident, s))
				return -1;
			s->map_ns += clock_ns() - t;
		} else if (take_file(m->dir, b, prev, NULL, true, e->limit - e->base, s))
			return -1;
		/* Only the same file and byte offset can retain an old page. */
		if (prev && (b->path == STABLE || b->path == REMAPPED))
			b->preserved = b->old_len < b->len ? b->old_len : b->len;
		do {
			struct dc_run *r = &m->runs[i++];

			if (reuse && clear_gap(b->fd, old, e, pos, r->e.start, s, store->resident))
				return -1;
			if (r->data && !store->resident) {
				if (transfer(b->fd, (void *)r->data, r->e.end - r->e.start, r->e.offset, true))
					return -1;
			} else if (!r->data && !reuse) {
				struct rusage before;

				if (store->resident && getrusage(RUSAGE_THREAD, &before))
					return -1;
				t = clock_ns();
				if (migrate(m, old, b->fd, &r->e, s) ||
				    layout_end(s, store->resident ? &before : NULL, t, false))
					return -1;
			}
			pos = r->e.end;
		} while (i < m->nr && same_vma(e, &m->runs[i].e));
		if (reuse && clear_gap(b->fd, old, e, pos, e->limit, s, store->resident))
			return -1;
		/* Standalone dumps stream one VMA at a time, including the close. */
		if (!store->resident) {
			int fd = b->fd;

			b->fd = -1;
			if (close(fd))
				return -1;
		}
		while (k < v->h.nr && same_vma(e, &v->extents[k]))
			k++;
	}
	return 0;
}

static int retire(struct dc_memory *m, struct dc_store *store, struct dc_ms_stats *s)
{
	struct view *old = &store->active, *v = &store->next;
	size_t i;

	if (m->layout == DC_MEM_SPARSE) {
		for (i = 0; i < old->h.nr; i++) {
			struct dc_extent *e = &old->extents[i];
			char name[96];

			if ((i && same_vma(e - 1, e)) || same_vma(e, lookup(v, e, e->base)))
				continue;
			vma_name(name, e);
			if (unlinkat(m->dir, name, 0))
				return -1;
		}
	}
	return release_files(old, s);
}

static void add_move(struct dc_store *store, uint64_t from, uint64_t to, uint64_t length)
{
	struct move *last = store->nr_moves ? store->moves + store->nr_moves - 1 : NULL;

	if (last && last->from + last->len == from && last->to + last->len == to)
		last->len += length;
	else
		store->moves[store->nr_moves++] = (struct move){ from, to, length };
}

/* Subtract only overwritten bytes, even for a partial write within a page. */
static void surviving(struct dc_store *store, const struct dc_extent *a, const struct dc_extent *b,
		      uint64_t lo, uint64_t hi, const struct dc_update_range *ranges, size_t nr, size_t *cursor)
{
	while (lo < hi) {
		uint64_t end = hi;

		if (*cursor < nr) {
			const struct dc_update_range *r = ranges + *cursor;
			struct dc_extent key = { .type = r->type, .id = r->id };
			int cmp = image_cmp(&key, a);

			if (cmp < 0 || (!cmp && r->address + r->length <= lo)) {
				(*cursor)++;
				continue;
			}
			if (!cmp && r->address <= lo) {
				lo = r->address + r->length;
				continue;
			}
			if (!cmp && r->address < hi)
				end = r->address;
		}
		add_move(store, a->offset + (lo - a->start), b->offset + (lo - b->start), end - lo);
		lo = end;
	}
}

static int intersections(struct dc_memory *m, struct dc_store *store, bool incremental,
			 const struct dc_update_range *ranges, size_t nr)
{
	const struct view *old = &store->active, *v = &store->next;
	uint64_t common = 0;
	size_t i = 0, j = 0, cursor = 0;
	bool move = incremental && m->layout == DC_MEM_PACKED && old->h.nr && v->h.nr;

	store->nr_moves = 0;
	/* Each old/new boundary and write interval can split at most one move. */
	if (move && reserve((void **)&store->moves, &store->move_cap, old->h.nr + v->h.nr + nr,
			    sizeof(*store->moves)))
		return -1;
	while (i < old->h.nr && j < v->h.nr) {
		const struct dc_extent *a = old->extents + i, *b = v->extents + j;
		int cmp = image_cmp(a, b);
		uint64_t lo = a->start > b->start ? a->start : b->start;
		uint64_t hi = a->end < b->end ? a->end : b->end;

		if (!cmp && lo < hi) {
			common += hi - lo;
			if (move && a->offset + (lo - a->start) != b->offset + (lo - b->start))
				surviving(store, a, b, lo, hi, ranges, nr, &cursor);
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

static int packed(struct dc_memory *m, struct dc_store *store, struct dc_ms_stats *s)
{
	struct view *old = &store->active, *v = &store->next;
	uint64_t size = m->total > old->h.bytes ? m->total : old->h.bytes;
	struct backing *b = v->files;
	size_t i;
	uint64_t t = clock_ns();

	v->nr_files = 1;
	*b = (struct backing){ .fd = -1 };
	if (take_file(m->dir, b, old->nr_files ? old->files : NULL, "pages", !!old->h.magic, old->h.bytes, s))
		return -1;
	if (size > old->h.bytes) {
		uint64_t begin = clock_ns();

		if (fallocate(b->fd, 0, old->h.bytes, size - old->h.bytes))
			return -1;
		s->alloc_ns += clock_ns() - begin;
	}
	if (map_file(b, size, store->resident || store->nr_moves, s))
		return -1;
	s->map_ns += clock_ns() - t;
	if (store->nr_moves) {
		struct rusage before;

		if (store->resident && getrusage(RUSAGE_THREAD, &before))
			return -1;
		t = clock_ns();
		for (i = 0; i < store->nr_moves; i++) {
			const struct move *r = &store->moves[i];

			if (r->to < r->from) {
				memmove(b->map + r->to, b->map + r->from, r->len);
				m->moved += r->len;
			}
		}
		for (i = store->nr_moves; i; i--) {
			const struct move *r = &store->moves[i - 1];

			if (r->to > r->from) {
				memmove(b->map + r->to, b->map + r->from, r->len);
				m->moved += r->len;
			}
		}
		s->move_count = store->nr_moves;
		if (layout_end(s, store->resident ? &before : NULL, t, false))
			return -1;
	}
	if (!store->resident) {
		/* Preserve the standalone sequence: move, unmap, pwrite, truncate. */
		if (unmap_file(b, s))
			return -1;
		for (i = 0; i < m->nr; i++) {
			const struct dc_run *r = &m->runs[i];

			if (r->data && transfer(b->fd, (void *)r->data, r->e.end - r->e.start, r->e.offset, true))
				return -1;
		}
		return ftruncate(b->fd, m->total);
	}
	if (size != m->total) {
		t = clock_ns();
		if (map_file(b, m->total, store->resident, s))
			return -1;
		s->map_ns += clock_ns() - t;
	}
	return 0;
}

/* Attribute a crossing write by byte overlap without splitting the copy. */
static void account_write(const struct backing *b, struct dc_ms_stats *s, uint64_t off, uint64_t n)
{
	uint64_t prefix;

	if (b->path == NEW_FILE)
		s->new_file_write_bytes += n;
	else if (b->path == STABLE)
		s->stable_write_bytes += n;
	else {
		prefix = off >= b->old_len ? 0 : (n < b->old_len - off ? n : b->old_len - off);
		s->prefix_write_bytes += prefix;
		s->tail_write_bytes += n - prefix;
		if (b->path == REMAPPED)
			s->remap_write_bytes += prefix;
		else
			s->rebuild_write_bytes += prefix;
	}
}

static int apply_fg(struct backing *b, uint64_t off, const unsigned char *src, const struct dc_fg_page *p,
		    struct dc_ms_stats *s)
{
	uint64_t wrote = 4096;
	int patch = p->kind == DC_FG_RAW ? 0 : dc_fg_check_page(p);
	unsigned int i;

	if (patch < 0)
		return invalid(EINVAL);
	if (p->kind == DC_FG_RAW || p->kind == DC_FG_FULL || off >= b->preserved) {
		memcpy(b->map + off, src, 4096);
		s->copy_calls++;
		if (p->kind == DC_FG_RAW)
			s->fg_nonprivate_bytes += 4096;
		else {
			s->fg_written_full += 4096;
			if (p->kind != DC_FG_FULL) {
				s->fg_extra_bytes += 4096 - patch;
				s->fg_fallback_bytes += 4096;
			}
		}
	} else {
		wrote = patch;
		for (i = 0; i < p->count; i++) {
			unsigned int x = p->offsets[i];

			memcpy(b->map + off + x, src + x, dc_patch_len(x));
			s->copy_calls++;
		}
		s->fg_written_patch += wrote;
		if (!wrote)
			s->fg_skipped_bytes += 4096;
	}
	s->fg_consumed += 4096;
	s->memcpy_bytes += wrote;
	s->update_bytes += wrote;
	account_write(b, s, off, wrote);
	return 0;
}

/* No page alignment assumption here. The caller has validated source bounds.
 * Only resident first writes can use pwrite here. */
static int apply_ranges(struct view *v, const unsigned char *arena, const struct dc_update_range *ranges,
			size_t nr, struct dc_ms_stats *s, const struct dc_memory *m)
{
	size_t i, k = 0, f = 0;

	for (i = 0; i < nr; i++) {
		const struct dc_update_range *r = &ranges[i];
		struct dc_extent key = { .type = r->type, .id = r->id };
		const unsigned char *src = arena + r->raw_offset;
		uint64_t pos = r->address, left = r->length;

		while (left) {
			const struct dc_extent *e;
			struct backing *b;
			uint64_t off, n;
			int cmp;

			while (k < v->h.nr) {
				e = &v->extents[k];
				cmp = image_cmp(e, &key);
				if (cmp > 0 || (!cmp && e->end > pos))
					break;
				k++;
			}
			if (k == v->h.nr)
				return invalid(EINVAL);
			e = &v->extents[k];
			if (image_cmp(e, &key) || pos < e->start)
				return invalid(EINVAL);
			while (f + 1 < v->nr_files && v->files[f + 1].first <= k)
				f++;
			b = &v->files[f];
			off = e->offset + (pos - e->start);
			n = e->end - pos;
			/* Packed can span adjacent VMA boundaries in one write. */
			while (v->h.layout == DC_MEM_PACKED && n < left && k + 1 < v->h.nr &&
			       !image_cmp(e, &v->extents[k + 1]) && v->extents[k + 1].start == pos + n)
				n = v->extents[++k].end - pos;
			if (n > left)
				n = left;
			if (off > b->len || n > b->len - off)
				return invalid(EOVERFLOW);
			if (m->results) {
				uint64_t index = (src - arena - m->raw) / 4096, j;

				if ((n | off) % 4096 || s->write_mode || index >= m->result_count ||
				    n / 4096 > m->result_count - index)
					return invalid(EINVAL);
				for (j = 0; j < n; j += 4096)
					if (apply_fg(b, off + j, src + j, &m->results[index + j / 4096], s))
						return -1;
				src += n;
				pos += n;
				left -= n;
				continue;
			}
			if (s->write_mode) {
				if (transfer_counted(b->fd, (void *)src, n, off, true, &s->pwrite_syscalls))
					return -1;
				s->pwrite_ranges++;
				s->pwrite_bytes += n;
			} else {
				memcpy(b->map + off, src, n);
				s->copy_calls++;
				s->memcpy_bytes += n;
			}
			account_write(b, s, off, n);
			s->update_bytes += n;
			src += n;
			pos += n;
			left -= n;
		}
	}
	return 0;
}

static int update(struct dc_memory *m, struct dc_store *store, const struct dc_identity *parent,
		  const struct dc_identity *current, const unsigned char *arena, const struct dc_update_range *ranges,
		  size_t nr, struct dc_ms_stats *s, const struct rusage *before)
{
	struct rusage begin, end;
	struct view *old = &store->active, *v = &store->next;
	uint64_t t;
	size_t i;
	int fd;

	s->resize_mode = store->remap;
	s->first_write_mode = store->first_pwrite;
	s->write_mode = store->resident && store->first_pwrite && !old->h.magic && !parent;
	v->h = (struct header){ .magic = INDEX_MAGIC, .layout = m->layout, .identity = *current };
	if (parent && (!old->h.magic || memcmp(&old->h.identity, parent, sizeof(*parent))))
		return invalid(ESTALE);
	if (plan(m, old, parent != NULL, v, store->resident))
		return -1;
	for (i = 0; i < v->h.nr; i++)
		if (!i || !same_vma(&v->extents[i - 1], &v->extents[i]))
			s->vma_count++;
	if (reserve((void **)&v->files, &v->file_cap, m->layout == DC_MEM_PACKED ? 1 : s->vma_count, sizeof(*v->files)))
		return -1;
	/* Only the service supplies ranges to exclude overwritten bytes from moves.
	 * A standalone dump moves the entire surviving suffix, as before. */
	if (intersections(m, store, parent != NULL, ranges, nr))
		return -1;
	if (before) {
		if (getrusage(RUSAGE_THREAD, &end))
			return -1;
		USAGE_DELTA(plan, *before, end);
	}
	t = clock_ns();
	s->plan_ns = t - s->update_begin_ns;
	fd = file_at(m->dir, "index.next", O_RDWR | O_CREAT | O_EXCL);
	if (fd < 0)
		return -1;
	s->index_bytes = sizeof(v->h) + v->h.nr * sizeof(*v->extents);
	if (transfer(fd, &v->h, sizeof(v->h), 0, true) ||
	    transfer(fd, v->extents, v->h.nr * sizeof(*v->extents), sizeof(v->h), true)) {
		finish_file(fd, -1);
		return -1;
	}
	if (close(fd) || (old->h.magic && unlinkat(m->dir, "index", 0)))
		return -1;
	s->index_ns = clock_ns() - t;
	if (before && getrusage(RUSAGE_THREAD, &begin))
		return -1;
	if (m->layout == DC_MEM_PACKED ? packed(m, store, s) : sparse(m, store, s))
		return -1;
	s->backing_count = v->nr_files;
	if (before && getrusage(RUSAGE_THREAD, &end))
		return -1;
	t = clock_ns();
	if (store->resident) {
		if (apply_ranges(v, arena, ranges, nr, s, m))
			return -1;
		if (m->results) {
			if (s->fg_consumed != m->present ||
			    s->update_bytes != s->fg_written_patch + s->fg_written_full + s->fg_nonprivate_bytes ||
			    s->update_bytes != s->fg_full * 4096 + s->fg_patch_bytes + s->fg_extra_bytes + s->fg_nonprivate_bytes)
				return invalid(EINVAL);
		} else if (s->update_bytes != m->present)
			return invalid(EINVAL);
	}
	s->copy_ns = clock_ns() - t;
	if (before) {
		struct rusage written;

		if (getrusage(RUSAGE_THREAD, &written))
			return -1;
		USAGE_DELTA(prepare, begin, end);
		s->prepare_minflt -= s->layout_minflt;
		s->prepare_majflt -= s->layout_majflt;
		s->prepare_user_ns -= s->layout_user_ns;
		s->prepare_sys_ns -= s->layout_sys_ns;
		USAGE_DELTA(write, end, written);
	}
	t = clock_ns();
	if (retire(m, store, s) || (!store->resident && release_files(v, s)))
		return -1;
	s->cleanup_ns = clock_ns() - t;
	t = clock_ns();
	if (renameat(m->dir, "index.next", m->dir, "index"))
		return -1;
	{
		struct view tmp = *old;
		*old = *v;
		*v = tmp;
	}
	s->index_ns += clock_ns() - t;
	return 0;
}

int dc_resident_update(struct dc_memory *m, struct dc_store *store, const struct dc_meta *h,
		       const unsigned char *arena, struct dc_ms_stats *s, const struct rusage *before)
{
	const struct dc_update_range *ranges = (const void *)(arena + h->ranges_offset);

	return update(m, store, h->incremental ? &h->parent : NULL, &h->current, arena, ranges, h->range_count, s, before);
}

int dc_memory_update(struct dc_memory *m, const struct dc_identity *parent, const struct dc_identity *current)
{
	struct dc_store store = {};
	struct dc_ms_stats stats = { .update_begin_ns = clock_ns() };
	int ret = -1;

	if (!load_view(m, parent, &store.active))
		ret = update(m, &store, parent, current, NULL, NULL, 0, &stats, NULL);
	free_store(&store);
	return ret;
}

/* Describe the immutable capture without borrowing any backing from the
 * service. Sort once here since private and shmem IDs can be interleaved. */
int dc_stage(struct dc_memory *m, void *arena, uint64_t off, uint64_t bytes, struct dc_post_stats *post)
{
	struct dc_meta *h = arena + off;
	struct dc_extent *cov = (void *)(h + 1);
	struct dc_update_range *ranges, *last = NULL;
	uint64_t i, nr = 0, present = 0;

	if (!off || off > DC_MS_END - sizeof(*h))
		return invalid(ENOSPC);
	if (post) {
		post->runs_before_sort = m->nr;
		post->sort_begin_ns = clock_ns();
	}
	if (m->nr)
		qsort(m->runs, m->nr, sizeof(*m->runs), run_cmp);
	if (post)
		post->sort_end_ns = clock_ns();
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
	if (post)
		post->coverage_end_ns = clock_ns();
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
	if (post)
		post->ranges_end_ns = clock_ns();
	h->meta_bytes = h->ranges_offset - off + h->range_count * sizeof(*ranges);
	return 0;
}
