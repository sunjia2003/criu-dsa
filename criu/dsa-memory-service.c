/* One memory-only worker per CDP task. The control channel carries one
 * optional COMPARE/COMPARED before the committed APPLY/DONE. No page crosses the socket. */
#include <errno.h>
#include <fcntl.h>
#include "image-desc.h"
#include "dsa-compare.h"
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

static int collect(struct dc_memory *m, const unsigned char *arena, const struct dc_meta *h)
{
	const struct dc_extent *c = (const void *)(h + 1);
	const struct dc_update_range *r = (const void *)(arena + h->ranges_offset);
	uint64_t i, j = 0, used = 0, bytes = 0;
	const uint64_t off = (const unsigned char *)h - arena;

	if (off < DC_DATA_OFFSET || h->present_bytes > off - DC_DATA_OFFSET || m->nr)
		return -1;

	/* Each present run must be covered exactly once in this whole-page mode. */
	for (i = 0; i < h->coverage_count; i++) {
		const void *data = NULL;
		uint64_t n = c[i].end - c[i].start;

		if (c[i].end <= c[i].start || (c[i].type != CR_FD_PAGEMAP && c[i].type != CR_FD_SHMEM_PAGEMAP))
			return -1;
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
	return 0;
}

static int compare(struct dc_memory *m, struct dc_store *store, struct dc_fg *fg, unsigned char *arena,
		   const struct dc_meta *h, struct dc_ms_stats *s)
{
	struct rusage a, b, c;
	struct dc_fg_page *results = (void *)(arena + h->results_offset);

	if (getrusage(RUSAGE_THREAD, &a) || collect(m, arena, h) ||
	    dc_fg_prepare(store, fg, h, arena, results, DC_DATA_OFFSET, CR_FD_PAGEMAP, s) ||
	    getrusage(RUSAGE_THREAD, &b))
		return -1;
	s->compare_begin_ns = now_ns();
	if (dc_fg_execute(fg, s))
		return -1;
	s->compare_end_ns = now_ns();
	if (getrusage(RUSAGE_THREAD, &c))
		return -1;
#define SNAP(prefix, l, r) do { \
	s->prefix##_user_ns = ns(r.ru_utime) - ns(l.ru_utime); \
	s->prefix##_sys_ns = ns(r.ru_stime) - ns(l.ru_stime); \
	s->prefix##_minflt = r.ru_minflt - l.ru_minflt; \
	s->prefix##_majflt = r.ru_majflt - l.ru_majflt; \
	s->prefix##_nvcsw = r.ru_nvcsw - l.ru_nvcsw; \
	s->prefix##_nivcsw = r.ru_nivcsw - l.ru_nivcsw; \
} while (0)
	SNAP(compare_prepare, a, b);
	SNAP(compare, b, c);
#undef SNAP
	if (s->fg_parent + s->fg_patch + s->fg_full != h->private_bytes / 4096 ||
	    s->fg_new + s->fg_limit != s->fg_full)
		return -1;
	m->results = results;
	m->raw = DC_DATA_OFFSET;
	m->result_count = h->results_count;
	s->compare_ready_ns = now_ns();
	return 0;
}

static int apply(struct dc_memory *m, struct dc_store *store, const unsigned char *arena,
		 const struct dc_meta *h, struct dc_ms_stats *s, const struct rusage *before)
{
	if ((!m->results && collect(m, arena, h)) || dc_resident_update(m, store, h, arena, s, before))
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

/* No lease or arena is needed between generations. A queued packet
 * interrupts the walk without consuming the next request. */
static void idle_warm(struct dc_store *store, int control, const struct dc_packet *p, struct dc_warm_stats *s)
{
	struct timespec a, b;

	s->warm_generation = p->key.generation;
	s->warm_epoch = p->key.epoch;
	s->warm_deadline_ns = p->warm_deadline_ns;
	if (now_ns() >= s->warm_deadline_ns) {
		s->warm_status = DC_WARM_EXPIRED;
		return;
	}
	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
	s->warm_start_ns = now_ns();
	dc_warm_parent(store, CR_FD_PAGEMAP, control, s);
	s->warm_end_ns = now_ns();
	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
	s->warm_cpu_ns = (b.tv_sec - a.tv_sec) * 1000000000ULL + b.tv_nsec - a.tv_nsec;
}

static void log_idle(const char *label, struct dc_warm_stats idle)
{
#define IDLE_FMT(k) " " #k "=%llu"
#define IDLE_VAL(k) , (unsigned long long)idle.k
	fprintf(stderr, "%s pid=%d" DC_WARM_FIELDS(IDLE_FMT) "\n", label, getpid() DC_WARM_FIELDS(IDLE_VAL));
#undef IDLE_FMT
#undef IDLE_VAL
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
	unsigned char *arena;
	int mode = dc_backend_id(), warm = dc_warm_enabled();
	struct dc_warm_stats idle = {};
	struct dc_fg fg = {};
	struct dc_meta pending = {};
	struct dc_ms_stats compared = {};
	struct dc_memory m;
	struct dc_store *store;
	int ret = -1;

	if (warm < 0 || (warm && mode != DC_DSA) || mode < 0 || (mode && (!layout || strcmp(layout, "sparse") || dc_fg_conflict() ||
				    (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDWR)) ||
	    fd < 0 || control < 0 || !off || !last.task || !last.arena || fstat(fd, &st) ||
	    st.st_size != (4LL << 30) || !S_ISREG(st.st_mode) || dc_memory_open(&m, layout, dir) || !m.layout)
		return -1;
	store = dc_store_create(&m);
	if (!store) {
		perror("resident store configuration or directory");
		dc_memory_close(&m);
		return -1;
	}
	arena = mmap(NULL, st.st_size, PROT_READ | (mode ? PROT_WRITE : 0), MAP_SHARED, fd, 0);
	p.backend = mode;
	p.warm_enabled = warm;
	if (arena == MAP_FAILED || (mode && dc_fg_open(&fg, mode))) {
		fprintf(stderr, "Cannot start resident Compare backend %s\n", dc_backend_name(mode));
		goto out;
	}
	p.offset = off;
	if (send(control, &p, sizeof(p), MSG_NOSIGNAL) != sizeof(p))
		goto out;
	for (;;) {
		struct rusage before, after;
		struct dc_ms_stats *s = &p.stats;
		const struct dc_meta *h = (const void *)(arena + off);
		ssize_t n = recv(control, &p, sizeof(p), MSG_TRUNC);

		if (!n) {
			ret = pending.magic ? -1 : 0;
			break;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n != sizeof(p) || p.magic != DC_MS_MAGIC || p.version != DC_MS_VERSION ||
		    p.backend != (unsigned int)mode || p.offset != off)
			break;
		if (p.op == DC_WARM) {
			if (warm && last.generation && !pending.magic && !idle.warm_generation &&
			    !memcmp(&p.key, &last, sizeof(last))) {
				if (p.warm_deadline_ns)
					idle_warm(store, control, &p, &idle);
				else {
					idle.warm_generation = last.generation;
					idle.warm_epoch = last.epoch;
					idle.warm_status = DC_WARM_INTERRUPTED;
				}
				/* CDP can terminate the service on the next capture failure. */
				if (getenv("CDP_CHECKPOINT_EVENTS"))
					log_idle("DSA_WARM_IDLE", idle);
			}
			continue;
		}
		if ((p.op != DC_APPLY && p.op != DC_COMPARE) || p.key.task != last.task || p.key.arena != last.arena ||
		    (last.generation && p.key.generation != last.generation + 1) || p.key.epoch == last.epoch)
			break;
		if (p.op == DC_COMPARE) {
			uint64_t recv_ns = now_ns();

			if (!mode || pending.magic || !dc_meta_check(h, off, DC_MS_DESCRIBED) ||
			    h->layout != m.layout || h->backend != p.backend || !h->results_count ||
			    memcmp(&p.key, &h->key, sizeof(p.key)) || h->parent_generation != last.generation ||
			    memcmp(&h->parent, &identity, sizeof(identity)) || !identity.inode ||
			    h->current.inode || h->inventory_ns || h->stage_end_ns < h->thaw_ns ||
			    h->compare_send_ns < h->stage_end_ns || h->compare_send_ns > recv_ns ||
			    p.results_count != h->results_count || p.results_offset != h->results_offset)
				break;
			pending = *h;
			compared = (struct dc_ms_stats){ .compare_recv_ns = recv_ns };
			p.op = DC_COMPARED;
			errno = 0;
			p.error = compare(&m, store, &fg, arena, h, &compared) ? (errno ?: EINVAL) : 0;
			p.stats = compared;
			if (send(control, &p, sizeof(p), MSG_NOSIGNAL) != sizeof(p) || p.error)
				break;
			continue;
		}
		if (!!pending.magic != !!h->results_count ||
		    (pending.magic && (memcmp(&p.key, &pending.key, sizeof(p.key)) ||
		      h->results_offset != pending.results_offset || h->results_count != pending.results_count ||
		      h->ranges_offset != pending.ranges_offset || h->range_count != pending.range_count ||
		      h->present_bytes != pending.present_bytes || h->private_bytes != pending.private_bytes ||
		      h->compare_send_ns != pending.compare_send_ns || h->compare_return_ns < compared.compare_ready_ns ||
		      h->compare_return_ns > h->inventory_ns)))
			break;
		*s = compared;
		s->warm = idle;
		pending.magic = 0;
		compared = (struct dc_ms_stats){};
		s->update_begin_ns = now_ns();
		if (getrusage(RUSAGE_THREAD, &before))
			break;
		p.op = DC_DONE;
		p.error = EPROTO;
		if (dc_meta_valid(h, off) && !memcmp(&p.key, &h->key, sizeof(p.key)) && h->layout == m.layout &&
		    h->backend == p.backend &&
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
		idle = (struct dc_warm_stats){};
	}
out:
	if (idle.warm_generation)
		log_idle("DSA_WARM_UNPAIRED", idle);
	dc_fg_close(&fg);
	dc_store_destroy(store);
	if (arena != MAP_FAILED)
		munmap((void *)arena, st.st_size);
	dc_memory_close(&m);
	return ret;
}
