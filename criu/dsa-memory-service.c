/* One memory-only worker per CDP task. The control channel carries one
 * APPLY/DONE pair per committed generation. No payload crosses the socket. */
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "dsa-inmem.h"
#include "types.h"
#include "dsa-copy-abi.h"

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static uint64_t ns(struct timeval tv)
{
	return (uint64_t)tv.tv_sec * 1000000000 + tv.tv_usec * 1000;
}

static int env_fd(const char *name)
{
	const char *s = getenv(name);
	char *end;
	long n;

	if (!s)
		return -1;
	n = strtol(s, &end, 10);
	return *end || n < 3 || n > INT_MAX ? -1 : (int)n;
}

static int apply(struct dc_memory *m, struct dc_store *store, const unsigned char *arena,
		 const struct dc_meta *h, struct dc_ms_stats *s, const struct rusage *before)
{
	const struct dc_extent *c = (const void *)(h + 1);
	const struct dc_update_range *r = (const void *)(arena + h->ranges_offset);
	uint64_t i, j = 0, used = 0, bytes = 0;
	const uint64_t off = (const unsigned char *)h - arena;

	if (off < DC_DATA_OFFSET || h->present_bytes > off - DC_DATA_OFFSET)
		return -1;

	/* Each present run must be covered exactly once in this whole-page mode. */
	for (i = 0; i < h->coverage_count; i++) {
		const void *data = NULL;
		uint64_t n = c[i].end - c[i].start;

		if (c[i].offset) {
			if (c[i].offset < DC_DATA_OFFSET || c[i].offset % 4096 || j >= h->range_count ||
			    r[j].type != c[i].type || r[j].id != c[i].id ||
			    r[j].address + used != c[i].start || r[j].raw_offset + used != c[i].offset ||
			    n > r[j].length - used || c[i].offset >= off ||
			    n > off - c[i].offset || c[i].offset + n > DC_DATA_OFFSET + h->present_bytes)
				return -1;
			data = arena + c[i].offset;
			bytes += n;
			used += n;
			if (used == r[j].length) {
				j++;
				used = 0;
			}
		}
		if (dc_memory_add(m, c[i], data))
			return -1;
	}
	if (used || j != h->range_count || bytes != h->present_bytes)
		return -1;
	if (dc_resident_update(m, store, h, arena, s, before))
		return -1;
	s->coverage_count = h->coverage_count;
	s->range_count = h->range_count;
	s->meta_bytes = h->meta_bytes;
	s->full_bytes = m->total;
	s->present_bytes = m->present;
	s->parent_bytes = m->inherited;
	s->moved_bytes = m->moved;
	s->inserted_bytes = m->inserted;
	s->removed_bytes = m->removed;
	return 0;
}

int dc_service_main(void)
{
	int fd = env_fd("CRIU_DSA_ARENA_FD"), control = env_fd("CRIU_DSA_MEMORY_SERVICE_CONTROL_FD");
	const char *layout = getenv("CRIU_DSA_INMEM"), *dir = getenv("CRIU_DSA_INMEM_DIR");
	const uint64_t off = dc_meta_offset();
	struct dc_key last = { dc_ms_id(getenv("CRIU_DSA_ARENA_TASK")), dc_ms_id(getenv("CRIU_DSA_ARENA_ID")), 0, 0 };
	struct dc_packet p = { .magic = DC_MS_MAGIC, .version = DC_MS_VERSION, .op = DC_STARTED, .key = last };
	struct dc_identity identity = {};
	struct stat st;
	const unsigned char *arena;
	struct dc_memory m;
	struct dc_store *store;
	int ret = -1;

	if (fd < 0 || control < 0 || !off || !last.task || !last.arena || fstat(fd, &st) ||
	    st.st_size != (4LL << 30) || !S_ISREG(st.st_mode) || dc_memory_open(&m, layout, dir) || !m.layout)
		return -1;
	store = dc_store_create(&m);
	if (!store) {
		perror("resident store configuration or directory");
		dc_memory_close(&m);
		return -1;
	}
	arena = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
	if (arena == MAP_FAILED)
		goto out;
	p.offset = off;
	if (send(control, &p, sizeof(p), MSG_NOSIGNAL) != sizeof(p))
		goto out;
	for (;;) {
		struct rusage before, after;
		struct dc_ms_stats *s = &p.stats;
		const struct dc_meta *h = (const void *)(arena + off);
		ssize_t n = recv(control, &p, sizeof(p), MSG_TRUNC);

		if (!n) {
			ret = 0;
			break;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n != sizeof(p) || p.magic != DC_MS_MAGIC || p.version != DC_MS_VERSION ||
		    p.op != DC_APPLY || p.offset != off || p.key.task != last.task || p.key.arena != last.arena ||
		    (last.generation && p.key.generation != last.generation + 1) || p.key.epoch == last.epoch)
			break;
		memset(s, 0, sizeof(*s));
		s->update_begin_ns = now_ns();
		if (getrusage(RUSAGE_THREAD, &before))
			break;
		p.op = DC_DONE;
		p.error = EPROTO;
		if (dc_meta_valid(h, off) && !memcmp(&p.key, &h->key, sizeof(p.key)) && h->layout == m.layout &&
		    h->current.inode && h->current.proc && h->inventory_ns &&
		    (!h->incremental || (last.generation == h->parent_generation &&
					  !memcmp(&h->parent, &identity, sizeof(identity))))) {
			errno = 0;
			if (apply(&m, store, arena, h, s, &before))
				p.error = errno ?: EINVAL;
			else {
				p.error = 0;
				last = h->key;
				identity = h->current;
			}
		}
		/* No live reference to the leased capture may survive DONE. */
		{
			uint64_t start = now_ns();

			if (m.nr)
				memset(m.runs, 0, m.nr * sizeof(*m.runs));
			m = (struct dc_memory){ .dir = m.dir, .layout = m.layout, .runs = m.runs, .cap = m.cap };
			s->cleanup_ns += now_ns() - start;
		}
		s->service_pid = getpid();
		s->service_cpu = sched_getcpu();
		if (getrusage(RUSAGE_THREAD, &after))
			break;
		s->update_user_ns = ns(after.ru_utime) - ns(before.ru_utime);
		s->update_sys_ns = ns(after.ru_stime) - ns(before.ru_stime);
		s->update_cpu_ns = s->update_user_ns + s->update_sys_ns;
		s->update_nvcsw = after.ru_nvcsw - before.ru_nvcsw;
		s->update_nivcsw = after.ru_nivcsw - before.ru_nivcsw;
		s->minor_faults = after.ru_minflt - before.ru_minflt;
		s->major_faults = after.ru_majflt - before.ru_majflt;
#define REMAINDER(k, total) s->rest_##k = s->total - s->plan_##k - s->prepare_##k - s->layout_##k - s->write_##k
		REMAINDER(user_ns, update_user_ns);
		REMAINDER(sys_ns, update_sys_ns);
		REMAINDER(minflt, minor_faults);
		REMAINDER(majflt, major_faults);
#undef REMAINDER
		s->update_end_ns = now_ns();
		if (send(control, &p, sizeof(p), MSG_NOSIGNAL) != sizeof(p) || p.error)
			break;

	}
out:
	dc_store_destroy(store);
	if (arena != MAP_FAILED)
		munmap((void *)arena, st.st_size);
	dc_memory_close(&m);
	return ret;
}
