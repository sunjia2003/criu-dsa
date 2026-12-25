#include <sys/file.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/memfd.h>
#include <time.h>
#include <sched.h>
#include <poll.h>
#include <sys/socket.h>
#include "dsa-compare.h"
#include <unistd.h>

#include "types.h"
#include "util.h"
#include "cr_options.h"
#include "image.h"
#include "page-xfer.h"
#include "servicefd.h"
#include "stats.h"
#include "parasite.h"
#include "parasite-syscall.h"
#include "compel/infect-util.h"
#include "page.h"
#include "pstree.h"
#include "log.h"
#include "dsa-copy.h"
#include "dsa-inmem.h"
#include "smaps-prefetch.h"
#include "dsa-scan.h"

bool dc_enabled, dc_copying;

struct dc_range {
	u64 address;
	u32 length, flags;
};

struct dc_vma {
	u64 start, end;
};

/* Only the host main thread publishes. The parasite observes the progress
 * word and immutable prefixes of the task table, never this private state. */
struct dc_pipeline {
	struct parasite_ctl *ctl;
	struct dc_rpc *rpc;
	bool enabled, active, init_early;
	int host_cpu;
	u32 published_end, published_bytes, publish_count, first_tasks, first_bytes, last_bytes, blocks_after_start;
	u64 private_begin, scan_begin, scan_end, scan_close_end;
	u64 call_end, fd_sent, host_ready_seen;
	u64 first_publish, last_publish, rpc_start, sync_begin, rpc_sync_end;
	struct dc_result result;
};

struct dc_image {
	struct dc_image *next;
	struct dc_range *ranges;
	struct dc_vma *vmas;
	size_t nr_vmas, cap_vmas;
	unsigned long id;
	int type;
	enum dc_phase origin;
	u32 nr, capacity, first, offset, length;
	struct dc_pipeline pipe;
};

static struct {
	pid_t pid, host;
	int fd, state, owner, lease, control, backend;
	void *arena;
	struct dc_config cfg;
	struct dc_result result;
	struct dc_memory memory;
	struct dc_post_stats post;
	struct rusage front_begin;
	struct dc_key key;
	struct dc_meta *meta;
	bool resident;
	unsigned int pipeline, schedule;
	struct dc_identity parent, current;
	struct dc_image *head, *tail;
	u32 cursor, ntasks, nr_private;
	u64 limit, next, written, parent_bytes, encoded;
	u64 start, last, frozen, thaw, published, native_us, ns[DC_NR_PHASES];
	enum dc_phase phase;
	bool invalid, incremental, fallback, staged, stats, cpu;
} dc;

static u64 dc_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

u64 dc_scan_now(void)
{
	return dc_now();
}

static void account(enum dc_phase next, u64 now)
{
	if (now < dc.last)
		dc.invalid = true;
	dc.ns[dc.phase] += now - dc.last;
	dc.last = now;
	dc.phase = next;
}

void dc_switch(enum dc_phase next)
{
	if (dc_enabled && !dc_scan_stats.fixed_edges)
		account(next, dc_now());
}

void dc_check_native(u64 usec)
{
	dc.native_us = usec;
}

u64 dc_thread_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts))
		return 0;
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static u64 timeval_ns(struct timeval tv)
{
	return tv.tv_sec * 1000000000ULL + tv.tv_usec * 1000;
}

void dc_front_end(void)
{
	struct dc_front_stats *f = &dc_scan_stats.front;
	struct rusage end;

	f->entry_cpu_ns = dc_thread_now();
	if (getrusage(RUSAGE_THREAD, &end)) {
		dc.invalid = true;
		return;
	}
	f->front_user_ns = timeval_ns(end.ru_utime) - timeval_ns(dc.front_begin.ru_utime);
	f->front_sys_ns = timeval_ns(end.ru_stime) - timeval_ns(dc.front_begin.ru_stime);
	f->front_nvcsw = end.ru_nvcsw - dc.front_begin.ru_nvcsw;
	f->front_nivcsw = end.ru_nivcsw - dc.front_begin.ru_nivcsw;
}

u64 dc_freeze(bool enter)
{
	if (enter) {
		dc.frozen = dc_now();
		if (dc_scan_stats.trace) {
			dc_scan_stats.front.frozen_cpu_ns = dc_thread_now();
			if (getrusage(RUSAGE_THREAD, &dc.front_begin))
				dc.invalid = true;
		}
		account(DC_CONTEXT, dc.frozen);
	} else {
		dc.thaw = dc_now();
		account(DC_FINISH, dc.thaw);
	}
	return dc.last;
}

#if defined(__x86_64__) && !defined(__ILP32__)
#include <cpuid.h>
#include "dsa-copy-portal.h"
static void *dc_map(unsigned long len, int prot, int flags, int fd)
{
	void *addr = mmap(NULL, len, prot, flags, fd, 0);
	return addr == MAP_FAILED ? NULL : addr;
}
#define dc_open(path) open(path, O_RDWR | O_CLOEXEC)
#define dc_close      close
#define dc_unmap      munmap
#include "dsa-copy-engine.h"

struct dc_queue {
	unsigned int dev, q, rank;
};

static int queue_order(const void *a, const void *b)
{
	const struct dc_queue *x = a, *y = b;

	if (x->rank != y->rank)
		return x->rank < y->rank ? -1 : 1;
	if (x->dev != y->dev)
		return x->dev < y->dev ? -1 : 1;
	return (x->q > y->q) - (x->q < y->q);
}

#define DC_SYSFS "/sys/bus/dsa/devices"

static int attribute(const char *wq, const char *key, char *buf)
{
	char path[256];
	int fd, n;

	if (snprintf(path, sizeof(path), DC_SYSFS "/%s/%s", wq, key) >= sizeof(path))
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, 127);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n - (buf[n - 1] == '\n')] = 0;
	return 0;
}

int dc_discover(struct dc_config *cfg, unsigned long required)
{
	struct dc_queue queues[DC_MAX_WQS];
	unsigned int a, b, c, d, i, j;
	struct dirent *entry;
	DIR *dir;

	if (!__get_cpuid_count(7, 0, &a, &b, &c, &d) || !(c & (1U << 29))) {
		pr_err("DSA-Copy needs ENQCMD\n");
		return -1;
	}
	dir = opendir(DC_SYSFS);
	if (!dir) {
		pr_perror("DSA-Copy cannot open DSA sysfs");
		return -1;
	}
	cfg->move_max = DC_MOVE_MAX;
	cfg->batch_max = DC_BATCH_MAX;
	while ((entry = readdir(dir))) {
		struct dc_queue q = {};
		char buf[128], dev[32], path[64], extra;
		const char *wq = entry->d_name;
		unsigned long size, batch, ops;

		if (sscanf(wq, "wq%u.%u%c", &q.dev, &q.q, &extra) != 2)
			continue;
		snprintf(dev, sizeof(dev), "dsa%u", q.dev);
		snprintf(path, sizeof(path), "/dev/dsa/wq%u.%u", q.dev, q.q);
		if (attribute(dev, "state", buf) || strcmp(buf, "enabled") || attribute(wq, "state", buf) ||
		    strcmp(buf, "enabled") || attribute(wq, "type", buf) || strcmp(buf, "user") ||
		    attribute(wq, "mode", buf) || strcmp(buf, "shared") || access(path, R_OK | W_OK) ||
		    attribute(wq, "max_transfer_size", buf))
			continue;
		size = strtoul(buf, NULL, 0) & ~4095UL;
		if (size < 4096 || attribute(wq, "max_batch_size", buf))
			continue;
		batch = strtoul(buf, NULL, 0);
		if (batch < 2 || (attribute(wq, "op_config", buf) && attribute(dev, "op_cap", buf)))
			continue;
		ops = strtoul(strrchr(buf, ',') ? strrchr(buf, ',') + 1 : buf, NULL, 16);
		/* The two runs must use exactly the same eligible WQs. */
		if ((ops & required) != required)
			continue;
		if (cfg->nr_wq == DC_MAX_WQS) {
			closedir(dir);
			pr_err("Too many DSA queues\n");
			return -1;
		}
		queues[cfg->nr_wq++] = q;
		if (size < cfg->move_max)
			cfg->move_max = size;
		if (batch < cfg->batch_max)
			cfg->batch_max = batch;
	}
	closedir(dir);
	if (!cfg->nr_wq) {
		pr_err("No enabled shared user DSA WQ for mask %#lx\n", required);
		return -1;
	}
	for (i = 0; i < cfg->nr_wq; i++)
		for (j = 0; j < cfg->nr_wq; j++)
			if (queues[j].dev == queues[i].dev && queues[j].q < queues[i].q)
				queues[i].rank++;
	qsort(queues, cfg->nr_wq, sizeof(*queues), queue_order);
	for (i = 0; i < cfg->nr_wq; i++) {
		if (snprintf(cfg->paths[i], sizeof(cfg->paths[i]), "/dev/dsa/wq%u.%u", queues[i].dev, queues[i].q) >=
		    sizeof(cfg->paths[i]))
			return -1;
		if (required == 0xa)
			pr_info("DSA_COPY_WQ index=%u path=%s\n", i, cfg->paths[i]);
	}
	return 0;
}

static int read_number(const char *name, unsigned long max_value, unsigned long *value)
{
	const char *arg = getenv(name);
	char *end;

	if (!arg || !*arg || *arg == '-')
		return -1;
	errno = 0;
	*value = strtoul(arg, &end, 10);
	return errno || *end || *value > max_value ? -1 : 0;
}

static int inherited_fd(const char *name)
{
	unsigned long num;
	struct stat st;

	if (read_number(name, INT_MAX, &num) || num < 3 || fstat(num, &st) || !S_ISREG(st.st_mode))
		return -1;
	return num;
}

static int external_arena(void)
{
	const char *backend = getenv("CRIU_DSA_ARENA_BACKEND"), *id = getenv("CRIU_DSA_ARENA_ID");
	const char *task = getenv("CRIU_DSA_ARENA_TASK");
	int seals, required = F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
	struct statfs fs;
	struct stat st;
	unsigned long size, generation, epoch = 0;
	char identity[64];

	dc.fd = inherited_fd("CRIU_DSA_ARENA_FD");
	dc.owner = inherited_fd("CRIU_DSA_ARENA_OWNER_FD");
	dc.lease = inherited_fd("CRIU_DSA_ARENA_LOCK_FD");
	if (dc.fd < 0 || dc.owner < 0 || dc.lease < 0 || dc.fd == dc.owner || dc.fd == dc.lease ||
	    dc.owner == dc.lease || !task || !*task || !backend || strcmp(backend, "daemon_memfd") ||
	    read_number("CRIU_DSA_ARENA_SIZE", DC_ARENA_BYTES, &size) || size != DC_ARENA_BYTES ||
	    read_number("CRIU_DSA_ARENA_GENERATION", ULONG_MAX, &generation) || !generation ||
	    (getenv("CRIU_DSA_ARENA_EPOCH") && (read_number("CRIU_DSA_ARENA_EPOCH", ULONG_MAX, &epoch) || !epoch)) ||
	    fstat(dc.fd, &st) || st.st_size != size || fstatfs(dc.fd, &fs) || fs.f_type != HUGETLBFS_MAGIC ||
	    fs.f_bsize != (1UL << 30))
		return -1;
	seals = fcntl(dc.fd, F_GET_SEALS);
	snprintf(identity, sizeof(identity), "%llu:%llu", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino);
	if (seals < 0 || (seals & required) != required || !id || !strrchr(id, '/') || strrchr(id, '/') == id ||
	    strcmp(strrchr(id, '/') + 1, identity))
		return -1;
	if (fcntl(dc.owner, F_SETFD, FD_CLOEXEC) || fcntl(dc.lease, F_SETFD, FD_CLOEXEC) ||
	    fcntl(dc.fd, F_SETFD, FD_CLOEXEC))
		return -1;
	if (dc.resident && !epoch)
		return -1;
	dc.key = (struct dc_key){ dc_ms_id(task), dc_ms_id(id), generation, epoch };
	pr_info("DSA_COPY_LEASE task=%s generation=%lu epoch=%lu id=%s\n", task, generation, epoch, id);
	return 0;
}

static int prepare_arena(void)
{
	bool external = getenv("CRIU_DSA_ARENA_FD") != NULL;
	char *line = NULL;
	size_t len = 0;
	FILE *maps;

	dc.next = DC_DATA_OFFSET;
	dc.limit = dc_meta_offset();
	if (!dc.limit || (dc.resident && !external))
		return -1;
	if (external) {
		if (external_arena()) {
			pr_err("Invalid DSA shared arena lease\n");
			return -1;
		}
	} else {
		if (getenv("CRIU_DSA_REQUIRE_ARENA") && strcmp(getenv("CRIU_DSA_REQUIRE_ARENA"), "0"))
			return -1;
		dc.fd = memfd_create("dsa-copy", MFD_CLOEXEC | MFD_HUGETLB | MFD_HUGE_1GB);
		if (dc.fd < 0 || ftruncate(dc.fd, DC_ARENA_BYTES))
			return -1;
	}
	dc.arena = dc_map(DC_ARENA_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, dc.fd);
	if (!dc.arena || (unsigned long)dc.arena % 4096)
		return -1;
	maps = fopen("/proc/self/numa_maps", "re");
	if (maps) {
		while (getline(&line, &len, maps) > 0)
			if (strtoul(line, NULL, 16) == (unsigned long)dc.arena) {
				pr_info("DSA_COPY_NUMA %s", line);
				break;
			}
		free(line);
		fclose(maps);
	}
	pr_info("DSA_COPY_ARENA mode=%s bytes=%llu page=1073741824 populate=1 begin=%u limit=%llu\n",
		external ? "daemon_memfd" : "local_memfd", DC_ARENA_BYTES, DC_DATA_OFFSET,
		(unsigned long long)dc.limit);
	return 0;
}
#endif

/* Only the immediately preceding, successfully published generation is a
 * valid basis for soft-dirty bits. /run is deliberately volatile: loss of
 * this hint forces a full dump without invalidating any restore images. */
static int identity(int dir, struct dc_identity *id)
{
	struct stat st;
	char path[64];

	snprintf(path, sizeof(path), "/proc/%d", dc.pid);
	if (stat(path, &st))
		return -1;
	id->proc = st.st_ino;
	if (fstatat(dir, "inventory.img", &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode))
		return -1;
	id->device = st.st_dev;
	id->inode = st.st_ino;
	return 0;
}

static bool image_name(const char *name)
{
	size_t n = strlen(name);

	return n > 4 && (!strcmp(name + n - 4, ".img") ||
			 (!strncmp(name, "pages-fg-", 9) &&
			  (!strcmp(name + n - 4, ".idx") || !strcmp(name + n - 4, ".dat"))));
}

static DIR *read_image_dir(int fd)
{
	int copy = openat(fd, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	DIR *stream;

	if (copy < 0)
		return NULL;
	stream = fdopendir(copy);
	if (!stream)
		close(copy);
	return stream;
}

static int check_image_dir(int fd)
{
	DIR *dir;
	struct dirent *entry;
	int ret = -1;

	if (dc.memory.layout) {
		struct statfs fs;

		if (fstatfs(fd, &fs))
			return -1;
		if (fs.f_type == TMPFS_MAGIC || fs.f_type == RAMFS_MAGIC || fs.f_type == HUGETLBFS_MAGIC) {
			pr_err("CRIU_DSA_INMEM needs a persistent disk image directory\n");
			errno = EINVAL;
			return -1;
		}
	}
	dir = read_image_dir(fd);
	if (!dir)
		return -1;
	errno = 0;
	while ((entry = readdir(dir))) {
		if (image_name(entry->d_name) || !strcmp(entry->d_name, DC_PENDING)) {
			pr_err("DSA-Copy needs a fresh image directory, found %s\n", entry->d_name);
			errno = EEXIST;
			goto out;
		}
	}
	if (!errno)
		ret = 0;
out:
	closedir(dir);
	return ret;
}

static int begin_generation(void)
{
	struct dc_identity saved, current;
	int dir = get_service_fd(IMG_FD_OFF), parent = -1;
	struct stat st;
	char path[96];

	if (check_image_dir(dir))
		return -1;
	snprintf(path, sizeof(path), "/run/criu-dsa-copy.%d", dc.pid);
	dc.state = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (dc.state < 0 || fstat(dc.state, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
	    st.st_nlink != 1 || flock(dc.state, LOCK_EX | LOCK_NB))
		return -1;

	if (opts.img_parent) {
		char link[PATH_MAX];
		ssize_t n = readlinkat(dir, CR_PARENT_LINK, link, sizeof(link));

		if (n < 0 || n >= sizeof(link) || (size_t)n != strlen(opts.img_parent) ||
		    memcmp(link, opts.img_parent, n)) {
			pr_err("Unexpected DSA-Copy parent link\n");
			return -1;
		}
		parent = openat(dir, CR_PARENT_LINK, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
		dc.incremental = parent >= 0 && !identity(parent, &current) &&
				 pread(dc.state, &saved, sizeof(saved), 0) == sizeof(saved) &&
				 !memcmp(&saved, &current, sizeof(saved));
		if (dc.incremental)
			dc.parent = current;
		if (parent >= 0)
			close(parent);
		if (!dc.incremental) {
			dc.fallback = true;
			pr_warn("DSA-Copy: no matching committed generation, forcing full dump\n");
			opts.img_parent = NULL;
			if (unlinkat(dir, CR_PARENT_LINK, 0))
				return -1;
		}
	} else if (!fstatat(dir, CR_PARENT_LINK, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT) {
		return -1;
	}
	/* Invalidate before any task can reset soft-dirty. */
	if (ftruncate(dc.state, 0))
		return -1;
	dc.staged = true;
	return 0;
}

int dc_begin(pid_t pid)
{
	u64 start = dc_now();
	const char *mode = getenv("CRIU_DSA_COPY"), *batch = getenv("CRIU_DSA_BATCH");
	const char *layout = getenv("CRIU_DSA_INMEM"), *dir = getenv("CRIU_DSA_INMEM_DIR");

	const char *service = getenv("CRIU_DSA_MEMORY_SERVICE");
	const char *pipeline = getenv("CRIU_DSA_PIPELINE");
	const char *schedule = getenv("CRIU_DSA_COPY_SCHED");

	int backend = dc_backend_id();
	enum dc_copy_schedule sched = DC_RR;

	if (dc_warm_enabled() < 0 || (dc_warm_enabled() && backend != DC_DSA) ||
	    backend < 0 || (backend && (!service || strcmp(service, "1") || !layout || strcmp(layout, "sparse") ||
				       dc_fg_conflict() || opts.image_io_mode != IMAGE_IO_DIRECT))) {
		pr_err("Invalid Compare configuration (requires resident sparse, direct I/O)\n");
		return -1;
	}
	if (schedule && !strcmp(schedule, "batch_rr"))
		sched = DC_BATCH_RR;
	else if (schedule && !strcmp(schedule, "batch_balanced"))
		sched = DC_BATCH_BALANCED;
	else if (schedule && strcmp(schedule, "rr")) {
		pr_err("Expected CRIU_DSA_COPY_SCHED=rr, batch_rr or batch_balanced\n");
		return -1;
	}
	if (schedule && ((batch && strcmp(batch, "0")) ||
			 (sched && (!mode || strcmp(mode, "1") || !pipeline || *pipeline == '0')))) {
		pr_err("Copy scheduling conflicts with fixed Batch or non-streaming capture\n");
		return -1;
	}
	if (pipeline && strcmp(pipeline, "0") && strcmp(pipeline, "1") && strcmp(pipeline, "2")) {
		pr_err("Expected CRIU_DSA_PIPELINE=0, 1 or 2\n");
		return -1;
	}

	if (service && strcmp(service, "0") &&
	    (strcmp(service, "1") || !layout || (strcmp(layout, "packed") && strcmp(layout, "sparse")) ||
	     !dir || !mode || strcmp(mode, "1")))
		return -1;
	if (((layout && strcmp(layout, "off")) || dir) && ((!mode && !batch) || (mode && !strcmp(mode, "0")))) {
		pr_err("CRIU_DSA_INMEM requires Shared Buffer capture\n");
		return -1;
	}
	if (!mode && !batch)
		return smaps_prefetch_configure(false) ?: dc_scan_configure(false);
	if (!mode)
		mode = "1";
	if ((strcmp(mode, "0") && strcmp(mode, "1") && strcmp(mode, "cpu")) ||
	    (batch && strcmp(batch, "0") && strcmp(batch, "1"))) {
		pr_err("Expected CRIU_DSA_COPY=0, 1 or cpu and CRIU_DSA_BATCH=0 or 1\n");
		return -1;
	}
	dc_enabled = true;
	dc_copying = *mode != '0';
	dc = (typeof(dc)){ .start = start,
			   .last = start,
			   .pid = pid,
			   .host = getpid(),
			   .fd = -1,
			   .lease = -1,
			   .owner = -1,
			   .state = -1,
			   .backend = backend,
			   .control = -1 };
	if (backend) {
		unsigned long fd;
		int type;
		socklen_t len = sizeof(type);

		if (read_number(DC_FG_FD, INT_MAX, &fd) || fd < 3 ||
		    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET ||
		    fcntl(fd, F_SETFD, FD_CLOEXEC)) {
			pr_err("Missing resident Compare channel\n");
			return -1;
		}
		dc.control = fd;
	}
	dc.cpu = !strcmp(mode, "cpu");
	dc.pipeline = pipeline ? *pipeline - '0' : 0;
	if (smaps_prefetch_configure(dc_copying) || dc_scan_configure(dc_copying))
		return -1;
	dc_scan_stats.fixed_edges = dc_scan_stats.workers && !dc.cpu;
	dc.schedule = sched;
	if (dc.schedule && !dc_scan_stats.fixed_edges) {
		pr_err("Dynamic Batch requires private streaming capture\n");
		return -1;
	}
	dc.cfg.batch = batch && *batch == '1';
	if (dc.cpu && dc.cfg.batch) {
		pr_err("CPU shared-buffer capture cannot use DSA Batch\n");
		return -1;
	}
	if (!start || opts.final_state != TASK_ALIVE || !opts.track_mem || opts.stream || opts.compress_mode ||
	    opts.auto_dedup || opts.use_page_server || opts.lazy_pages ||
	    (!dc_copying && dc.cfg.batch)) {
		pr_err("DSA-Copy needs local uncompressed dump -R --track-mem, no dedup and no Batch for native\n");
		return -1;
	}
	if (dc_copying) {
#if defined(__x86_64__) && !defined(__ILP32__)
		dc.resident = service && !strcmp(service, "1");
		dc_scan_stats.trace = dc_scan_stats.fixed_edges;
		if (dc.resident) {
			dc.memory.layout = !strcmp(layout, "packed") ? DC_MEM_PACKED : DC_MEM_SPARSE;
			dc.memory.dir = -1;
		} else if (dc_memory_open(&dc.memory, layout, dir)) {
			pr_perror("Cannot open CRIU_DSA_INMEM store (off, sparse or packed)");
			return -1;
		}
		if (!dc.cpu && dc_discover(&dc.cfg, 0xa))
			return -1;
		if (prepare_arena()) {
			pr_perror("DSA-Copy arena setup failed");
			return -1;
		}
#else
		pr_err("DSA-Copy requires x86-64\n");
		return -1;
#endif
	}
	if (begin_generation()) {
		pr_perror("Cannot start DSA-Copy generation");
		return -1;
	}
	return 0;
}

int dc_new_image(int type, unsigned long id, struct dc_image **out)
{
	struct dc_image *im;

	if (getpid() != dc.host) {
		pr_err("Cannot stage DSA-Copy from a dump helper process\n");
		return -1;
	}
	im = calloc(1, sizeof(*im));
	if (!im)
		return -1;
	im->origin = dc.phase;
	im->type = type;
	im->id = id;
	im->offset = dc.next;
	im->first = im->pipe.published_end = dc.ntasks;
	if (dc.tail)
		dc.tail->next = im;
	else
		dc.head = im;
	dc.tail = *out = im;
	return 0;
}

/* Retain real VMA boundaries independently of cross-VMA WD coalescing. */
int dc_track_vma(struct dc_image *im, u64 start, u64 end)
{
	if (!dc.memory.layout)
		return 0;
	if (start >= end || ((start | end) & (PAGE_SIZE - 1)) ||
	    (im->nr_vmas && im->vmas[im->nr_vmas - 1].end > start))
		return -1;
	if (im->nr_vmas == im->cap_vmas) {
		size_t cap = im->cap_vmas ? im->cap_vmas * 2 : 64;
		void *p;

		if (cap < im->cap_vmas || cap > SIZE_MAX / sizeof(*im->vmas))
			return -1;
		p = realloc(im->vmas, cap * sizeof(*im->vmas));
		if (!p)
			return -1;
		im->vmas = p;
		im->cap_vmas = cap;
	}
	im->vmas[im->nr_vmas++] = (struct dc_vma){ start, end };
	return 0;
}

int dc_append_range(struct dc_image *im, u64 address, u64 source, u32 flags, u32 length)
{
	struct dc_task *tasks = dc.arena + DC_TASK_OFFSET;
	struct dc_range *last = im->nr ? &im->ranges[im->nr - 1] : NULL;
	bool merge = last && last->flags == flags && last->address + last->length == address;

	/* Preserve the serial split point for large parent ranges. */
	if (merge && (u64)last->length + length > UINT32_MAX) {
		u32 room = (UINT32_MAX & ~(PAGE_SIZE - 1)) - last->length;

		if (room) {
			if (dc_append_range(im, address, source, flags, room))
				return -1;
			return dc_append_range(im, address + room, source + room, flags, length - room);
		}
		merge = false;
	}

	if (flags & PE_PRESENT) {
		if (dc.next + length > dc.limit || dc.next + length > UINT32_MAX) {
			pr_err("DSA-Copy page area full at %llu bytes\n", (unsigned long long)dc.next);
			return -1;
		}
		if (merge && tasks[dc.ntasks - 1].src_addr + tasks[dc.ntasks - 1].copy_len != source)
			merge = false;
		/* Keep merging pagemap ranges across publication boundaries,
		 * but never extend a task that the parasite may be reading. */
		if (!merge || dc.ntasks == im->pipe.published_end) {
			if (((u64)dc.ntasks + 1) * sizeof(*tasks) > DC_TASK_BYTES) {
				pr_err("DSA-Copy task area full\n");
				return -1;
			}
			tasks[dc.ntasks++] = (struct dc_task){ .src_addr = source };
		}
		tasks[dc.ntasks - 1].copy_len += length;
		im->length += length;
		dc.next += length;
	} else {
		dc.parent_bytes += length;
	}
	if (merge) {
		last->length += length;
		return 0;
	}
	if (im->nr == im->capacity) {
		u64 cap = im->capacity ? 2ULL * im->capacity : 128;
		void *ptr;

		if (cap > UINT32_MAX || cap > SIZE_MAX / sizeof(*last))
			return -1;
		ptr = realloc(im->ranges, cap * sizeof(*last));
		if (!ptr)
			return -1;
		im->capacity = cap;
		im->ranges = ptr;
	}
	im->ranges[im->nr++] = (struct dc_range){ address, length, flags };
	return 0;
}

int dc_append(struct dc_image *im, u64 address, u64 source, u32 flags)
{
	return dc_append_range(im, address, source, flags, PAGE_SIZE);
}

static void dc_header_counts(void)
{
	struct dc_header *hdr = dc.arena;

	hdr->desc_count = dc.ntasks;
	hdr->desc_bytes = dc.ntasks * sizeof(struct dc_task);
	hdr->data_bytes = dc.next - DC_DATA_OFFSET;
}

static void prepare_capture(struct dc_image *im, struct dc_rpc *rpc, bool private, bool stream)
{
	struct dc_header *hdr = dc.arena;

	*hdr = (struct dc_header){ .magic = 0x4453414dU, .version = 4, .data_off = DC_DATA_OFFSET };
	if (!stream)
		dc_header_counts();
	*rpc = (struct dc_rpc){ .cfg = dc.cfg,
				.cpu = dc.cpu,
				.skip_timing = dc_scan_stats.fixed_edges,
				.cursor = dc.cursor,
				.first = im->first,
				.prefault = !private || !dc.incremental,
				.streaming = stream,
				.schedule = private && stream ? dc.schedule : DC_RR,
				.count = stream ? DC_TASK_BYTES / sizeof(struct dc_task) - im->first :
						  dc.ntasks - im->first,
				.offset = im->offset,
				.length = stream ? dc.limit - im->offset : im->length };
}

static int start_rpc(struct dc_pipeline *p)
{
	if (dc_scan_stats.fixed_edges)
		p->rpc_start = dc_now();
	if (compel_rpc_call(PARASITE_CMD_DSA_COPY, p->ctl))
		return -1;
	if (dc_scan_stats.fixed_edges)
		p->call_end = dc_now();
	if (compel_util_send_fd(p->ctl, dc.fd)) {
		struct pollfd sk = { .fd = compel_rpc_sock(p->ctl), .events = POLLIN };

		/* recv_fd is still expecting a packet, not a progress update.
		 * A packet without SCM_RIGHTS fails that receive. Drain the
		 * negative ack only if readable, then unwind through Compel FINI. */
		if (send(sk.fd, "", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1 && poll(&sk, 1, 1000) > 0 &&
		    (sk.revents & POLLIN) && !compel_rpc_sync(PARASITE_CMD_DSA_COPY, p->ctl))
			pr_err("Unexpected success after failed arena FD delivery\n");
		return -1;
	}
	if (dc_scan_stats.fixed_edges)
		p->fd_sent = dc_now();
	return 0;
}

static int sync_rpc(struct dc_pipeline *p)
{
	int ret;

	if (dc_scan_stats.fixed_edges)
		p->sync_begin = dc_now();
	ret = compel_rpc_sync(PARASITE_CMD_DSA_COPY, p->ctl);
	if (dc_scan_stats.fixed_edges)
		p->rpc_sync_end = dc_now();
	return ret;
}

static int capture_result(struct dc_image *im, struct dc_rpc *rpc, bool private, u64 elapsed)
{
	struct dc_result *r = &rpc->result;
	u64 inner = r->build_ns + r->submit_ns + r->wait_ns;

	if (dc.cpu) {
		if (rpc->cursor || inner || r->copies || r->batches || r->submissions || r->retries || r->fault_resubmits)
			return -1;
		inner = r->cpu_ns;
	} else if (rpc->cursor >= dc.cfg.nr_wq || r->cpu_ns) {
		return -1;
	}
	if (rpc->skip_timing != dc_scan_stats.fixed_edges ||
	    (dc_scan_stats.fixed_edges && (inner || r->prefault_ns || (r->submissions && !r->first_submit))))
		return -1;
	if (private && !dc_scan_stats.submit)
		dc_scan_stats.submit = r->first_submit;
	if (r->status || r->completed != dc.ntasks - im->first || r->bytes != im->length ||
	    r->build_ns > elapsed || r->submit_ns > elapsed || r->wait_ns > elapsed ||
	    inner > elapsed || r->prefault_ns > elapsed - inner) {
		pr_err("DSA-Copy failed id=%lu status=%u completed=%u bytes=%llu expected=%u\n", im->id, r->status,
		       r->completed, (unsigned long long)r->bytes, im->length);
		return -1;
	}
	/* Host shmem is charged to J, private page capture to F. */
	if (!dc_scan_stats.fixed_edges)
		dc.ns[private ? DC_RPC : DC_FROZEN_OTHER] -= inner + r->prefault_ns;
	if (private && dc_scan_stats.fixed_edges)
		im->pipe.result = *r;
	dc.result.prefault_ns += r->prefault_ns;
	dc.ns[DC_BUILD] += r->build_ns;
	dc.ns[DC_SUBMIT] += r->submit_ns;
	dc.ns[DC_WAIT] += r->wait_ns;
	dc.cursor = rpc->cursor;
	dc.result.cpu_ns += r->cpu_ns;
	dc.result.windows += r->windows;
	dc.result.batch_windows += r->batch_windows;
	dc.result.short_windows += r->short_windows;
	if (r->copy_effective == DC_BATCH_BALANCED) {
		dc.result.bal_windows += r->bal_windows;
		dc.result.bal_changed += r->bal_changed;
		dc.result.bal_swaps += r->bal_swaps;
		dc.result.bal_before += r->bal_before;
		dc.result.bal_after += r->bal_after;
	}
	dc.result.copies += r->copies;
	dc.result.batches += r->batches;
	dc.result.submissions += r->submissions;
	dc.result.retries += r->retries;
	dc.result.fault_resubmits += r->fault_resubmits;
	dc.result.bytes += r->bytes;
	return 0;
}

/* Host shmem and below-threshold private images retain one serial capture. */
int dc_capture(struct dc_image *im, struct parasite_ctl *ctl, struct dc_rpc *rpc)
{
	enum dc_phase previous = ctl ? dc.phase : im->origin;
	u64 begin;
	int ret = -1;

	prepare_capture(im, rpc, !!ctl, false);
	dc_switch(ctl ? DC_RPC : DC_FROZEN_OTHER);
	begin = dc.last;
	if (ctl) {
		im->pipe.ctl = ctl;
		if (!start_rpc(&im->pipe))
			ret = sync_rpc(&im->pipe);
	} else {
#if defined(__x86_64__) && !defined(__ILP32__)
		ret = dc_execute(rpc, dc.arena);
#endif
	}
	dc_switch(previous);
	if (ret)
		return -1;
	return capture_result(im, rpc, !!ctl, dc.last - begin);
}

/* The RPC argument page is shared. Only parasite_ready is readable before
 * the ACK. On a failed start, cancel and drain one ACK if the peer is alive. */
static int wait_for_ready(struct dc_pipeline *p)
{
#if defined(__x86_64__) && !defined(__ILP32__)
	struct pollfd sk = { .fd = compel_rpc_sock(p->ctl), .events = POLLIN };
	struct dc_header *hdr = dc.arena;
	char ack;
	u64 start = p->fd_sent;
	u32 spins = 0;

	for (;;) {
		u64 ready = __atomic_load_n(&p->rpc->result.parasite_ready, __ATOMIC_ACQUIRE);

		if (ready == DC_READY_FAILED)
			break;
		if (ready) {
			p->host_ready_seen = dc_now();
			if (p->host_ready_seen >= ready)
				return 0;
			break;
		}
		/* No socket polling on the successful path. A lost peer is
		 * bounded by the same deadline as the consumer's first claim. */
		if (dc_expired(&start, &spins))
			break;
	}

	__atomic_store_n(&hdr->progress, DC_PROGRESS_CANCEL | p->published_end, __ATOMIC_RELEASE);
	/* A disconnected SOCK_SEQPACKET peer can also report POLLIN. */
	if (poll(&sk, 1, 1000) > 0 && (sk.revents & POLLIN) &&
	    recv(sk.fd, &ack, 1, MSG_PEEK | MSG_DONTWAIT) > 0)
		sync_rpc(p);
#endif
	pr_err("DSA-Copy parasite failed to become ready\n");
	return -1;
}

int dc_private_begin(struct dc_image *im, struct parasite_ctl *ctl, struct dc_rpc *rpc)
{
	struct dc_pipeline *p = &im->pipe;

	if (dc_scan_stats.fixed_edges)
		p->private_begin = dc_now();
	p->ctl = ctl;
	p->rpc = rpc;
	p->enabled = dc.pipeline && dc_copying && dc_scan_stats.fixed_edges && !dc.cpu && !dc.cfg.batch;
	p->init_early = dc.pipeline == 2 && p->enabled;
	dc.nr_private++;
	dc_switch(DC_SCAN);
	if (p->init_early) {
		struct dc_header *hdr = dc.arena;

		prepare_capture(im, rpc, true, true);
		__atomic_store_n(&hdr->progress, im->first, __ATOMIC_RELEASE);
		if (start_rpc(p))
			return -1;
		p->active = true;
		if (wait_for_ready(p))
			return -1;
	}
	if (dc_scan_stats.fixed_edges) {
		p->host_cpu = sched_getcpu();
		p->scan_begin = dc_now();
	}
	return 0;
}

static void publish_prefix(struct dc_image *im, u32 flags)
{
	struct dc_pipeline *p = &im->pipe;
	struct dc_header *hdr = dc.arena;

	__atomic_store_n(&hdr->progress, flags | dc.ntasks, __ATOMIC_RELEASE);
	if (dc.ntasks > p->published_end)
		p->publish_count++;
	p->published_end = dc.ntasks;
	p->published_bytes = im->length;
}

int dc_publish_block(struct dc_image *im)
{
	struct dc_pipeline *p = &im->pipe;

	if (!p->enabled)
		return 0;
	if (p->publish_count)
		p->blocks_after_start++;
	if (dc.ntasks - p->published_end < DC_WINDOW &&
	    im->length - p->published_bytes < (u64)DC_WINDOW * dc.cfg.move_max)
		return 0;

	if (!p->active)
		prepare_capture(im, p->rpc, true, true);
	if (!p->publish_count) {
		p->first_tasks = dc.ntasks - im->first;
		p->first_bytes = im->length;
		p->first_publish = dc_now();
	}
	publish_prefix(im, 0);
	if (!p->active) {
		if (start_rpc(p))
			return -1;
		p->active = true;
	}
	return 0;
}

int dc_private_finish(struct dc_image *im, struct dc_scan *pool, int scan_error)
{
	struct dc_pipeline *p = &im->pipe;
	int ret;

	if (dc_scan_stats.fixed_edges) {
		p->scan_end = dc_now();
		if (!dc_scan_stats.ready)
			dc_scan_stats.ready = p->scan_end;
	}
	if (p->active) {
		p->last_bytes = im->length - p->published_bytes;
		p->last_publish = dc_now();
		/* An early RPC may see its only nonempty prefix with DONE. */
		if (!scan_error && !p->publish_count && im->length) {
			p->first_publish = p->last_publish;
			p->first_tasks = dc.ntasks - im->first;
			p->first_bytes = im->length;
		}
		publish_prefix(im, scan_error ? DC_PROGRESS_CANCEL : DC_PROGRESS_DONE);
	}
	if (dc_scan_close(pool)) {
		if (p->active && !scan_error)
			publish_prefix(im, DC_PROGRESS_CANCEL);
		scan_error = 1;
	}
	if (dc_scan_stats.fixed_edges)
		p->scan_close_end = dc_now();
	dc_switch(DC_FROZEN_OTHER);
	if (!p->active)
		return scan_error ? -1 : dc_capture(im, p->ctl, p->rpc);

	/* Always join the sole live RPC, including cancellation. No retry or
	 * access to its argument area before the consumer has returned. */
	ret = sync_rpc(p);
	if (ret || scan_error)
		return -1;
	dc_header_counts();
	return capture_result(im, p->rpc, true, p->rpc_sync_end - p->sync_begin);
}

static void report_pipeline(const struct dc_image *im)
{
	const struct dc_pipeline *p = &im->pipe;
	const struct dc_result *r = &p->result;
	const char *reason = !dc.pipeline ? "serial" : dc.cfg.batch ? "batch" :
			     p->active ? "streaming" : im->length ? "below_threshold" : "empty";

#define DC_U(x) (unsigned long long)(x)
	pr_msg("DSA_PIPELINE dump_pid=%d generation=%llu epoch=%llu image=%lu "
	       "requested=%d active=%d reason=%s trace=%d resident=%d host_cpu=%d parasite_cpu=%d "
	       "init_early=%d host_ready_seen=%llu private_begin=%llu call_end=%llu fd_sent=%llu first_wait_ns=%llu "
	       "parasite_enter=%llu fd_received=%llu arena_mapped=%llu window_begin=%llu window_mapped=%llu "
	       "wq_open_end_0=%llu wq_map_end_0=%llu wq_open_end_1=%llu wq_map_end_1=%llu "
	       "wq_open_end_2=%llu wq_map_end_2=%llu wq_open_end_3=%llu wq_map_end_3=%llu "
	       "scan_begin=%llu scan_end=%llu scan_close_end=%llu first_publish=%llu last_publish=%llu "
	       "publish_count=%u first_tasks=%u first_bytes=%u last_bytes=%u blocks_after_start=%u "
	       "rpc_start=%llu parasite_ready=%llu first_submit=%llu capture_done=%llu "
	       "sync_begin=%llu rpc_sync_end=%llu wait_host_ns=%llu wait_count=%llu max_wait_ns=%llu "
	       "task_count=%u bytes=%llu copy_wd=%llu submissions=%llu retries=%llu fault_resubmits=%llu "
	       "copy_sched=%u copy_effective=%u batch_wd=%llu windows=%u batch_windows=%u short_windows=%u "
	       "bal_windows=%u bal_changed=%u bal_swaps=%u bal_before=%llu bal_after=%llu\n",
	       dc.host, DC_U(dc.key.generation), DC_U(dc.key.epoch), im->id,
	       !!dc.pipeline, p->active, reason, dc_scan_stats.trace, dc.resident, p->host_cpu, r->parasite_cpu,
	       p->init_early, DC_U(p->host_ready_seen), DC_U(p->private_begin), DC_U(p->call_end), DC_U(p->fd_sent), DC_U(r->first_wait_ns),
	       DC_U(r->parasite_enter), DC_U(r->fd_received), DC_U(r->arena_mapped),
	       DC_U(r->window_begin), DC_U(r->window_mapped),
	       DC_U(r->wq_open_end[0]), DC_U(r->wq_map_end[0]), DC_U(r->wq_open_end[1]), DC_U(r->wq_map_end[1]),
	       DC_U(r->wq_open_end[2]), DC_U(r->wq_map_end[2]), DC_U(r->wq_open_end[3]), DC_U(r->wq_map_end[3]),
	       DC_U(p->scan_begin), DC_U(p->scan_end), DC_U(p->scan_close_end),
	       DC_U(p->first_publish), DC_U(p->last_publish), p->publish_count, p->first_tasks, p->first_bytes, p->last_bytes,
	       p->blocks_after_start, DC_U(p->rpc_start), DC_U(r->parasite_ready), DC_U(r->first_submit),
	       DC_U(r->capture_done), DC_U(p->sync_begin), DC_U(p->rpc_sync_end),
	       DC_U(r->wait_host_ns), DC_U(r->wait_count), DC_U(r->max_wait_ns),
	       r->completed, DC_U(r->bytes), DC_U(r->copies), DC_U(r->submissions), DC_U(r->retries),
	       DC_U(r->fault_resubmits), dc.schedule, r->copy_effective, DC_U(r->batches),
	       r->windows, r->batch_windows, r->short_windows, r->bal_windows, r->bal_changed,
	       r->bal_swaps, DC_U(r->bal_before), DC_U(r->bal_after));
#undef DC_U
}

/* Hold the original file descriptions across bclose. Reopening the files
 * after writeback can lose an asynchronous I/O error. */
struct dc_file {
	struct dc_file *next;
	ino_t ino;
	int fd;
	bool pages;
};
static struct dc_file *files;

int dc_track_fd(int type, int fd)
{
	struct dc_file *file;
	struct stat st;

	if (getpid() != dc.host || (type == CR_FD_PAGES && dc_copying))
		return 0;
	if (fstat(fd, &st))
		return -1;
	file = malloc(sizeof(*file));
	if (!file)
		return -1;
	file->fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
	if (file->fd < 0) {
		free(file);
		return -1;
	}
	if (type == CR_FD_STATS)
		dc.stats = true;
	file->ino = st.st_ino;
	file->pages = type == CR_FD_PAGES;
	file->next = files;
	files = file;
	return 0;
}

/* Some CRIU namespace helpers create metadata in another process. Those
 * descriptors cannot be retained in the main process. Include their images
 * in the same post-thaw durability barrier. */
static int sync_helper_images(int fd)
{
	DIR *dir = read_image_dir(fd);
	struct dirent *entry;
	int ret = -1;

	if (!dir)
		return -1;
	for (;;) {
		struct dc_file *file;
		int img, err;

		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			ret = errno ? -1 : 0;
			break;
		}
		if (!image_name(entry->d_name) || !strncmp(entry->d_name, "pages-", 6))
			continue;
		for (file = files; file; file = file->next)
			if (file->ino == entry->d_ino)
				break;
		if (file)
			continue;
		img = openat(fd, entry->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
		if (img < 0)
			break;
		dc_switch(DC_METADATA);
		err = fsync(img);
		dc_switch(DC_FINISH);
		if (close(img) || err)
			break;
	}
	closedir(dir);
	return ret;
}

static int sync_files(void)
{
	while (files) {
		struct dc_file *f = files;
		int ret;

		files = f->next;
		if (f->pages) {
			struct stat st;

			if (fstat(f->fd, &st)) {
				close(f->fd);
				free(f);
				return -1;
			}
			dc.written += st.st_size;
		}
		dc_switch(f->pages ? DC_PAGES : DC_METADATA);
		ret = fsync(f->fd);
		dc_switch(DC_FINISH);
		if (close(f->fd))
			ret = -1;
		free(f);
		if (ret)
			return -1;
	}
	return 0;
}

static int write_page_data(int fd, void *buf, u64 length)
{
	struct cr_statx st = {};
	bool direct = opts.image_io_mode == IMAGE_IO_DIRECT;
	u64 start = 0;
	off_t off = lseek(fd, 0, SEEK_CUR);
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0 || !!(flags & O_DIRECT) != direct || off != 0) {
		pr_err("DSA-Copy unexpected pages image I/O mode or offset\n");
		return -1;
	}
	if (direct) {
		if (syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_DIOALIGN, &st) ||
		    !(st.stx_mask & STATX_DIOALIGN) || !st.stx_dio_mem_align || !st.stx_dio_offset_align) {
			pr_err("DSA-Copy direct I/O requires STATX_DIOALIGN support\n");
			return -1;
		}
		pr_info("DSA_COPY_DIRECT bytes=%llu mem_align=%u offset_align=%u\n", (unsigned long long)length,
			st.stx_dio_mem_align, st.stx_dio_offset_align);
	}
	dc_switch(DC_PAGES);
	if (dc_scan_stats.trace)
		start = dc_now();
	while (length) {
		size_t chunk = length > (4U << 20) ? (4U << 20) : length;
		ssize_t written;

		if (direct && ((unsigned long)buf % st.stx_dio_mem_align || off % st.stx_dio_offset_align ||
			       chunk % st.stx_dio_offset_align)) {
			pr_err("DSA-Copy unaligned direct write at %lld size=%zu\n", (long long)off, chunk);
			return -1;
		}
		written = write(fd, buf, chunk);
		if (written < 0 && errno == EINTR)
			continue;
		if (written <= 0)
			return -1;
		dc.post.whole_write_calls++;
		length -= written;
		off += written;
		buf += written;
	}
	if (dc_scan_stats.trace) {
		u64 now = dc_now();

		dc.post.page_write_ns += now - start;
		dc.post.page_bytes += off;
		start = now;
	}
	if (fsync(fd)) {
		pr_perror("DSA-Copy pages fsync failed");
		return -1;
	}
	if (dc_scan_stats.trace)
		dc.post.page_sync_ns += dc_now() - start;
	dc_switch(DC_FINISH);
	dc.post.whole_bytes += off;
	dc.written += off;
	return 0;
}

/* A pair of bounded direct streams. Only the last block has padding;
 * readers and generation metadata see the exact logical lengths. */
#define FG_BUFFER (1U << 20)
struct fg_stream {
	int fd;
	char name[64];
	unsigned char *data;
	size_t used, block;
	u64 bytes;
};

static int fg_open(struct fg_stream *s, int dir, unsigned int id, const char *suffix)
{
	struct cr_statx st = {};
	int flags;

	snprintf(s->name, sizeof(s->name), "pages-fg-%u.%s", id, suffix);
	s->fd = openat(dir, s->name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECT, 0600);
	if (s->fd < 0)
		return -1;
	flags = fcntl(s->fd, F_GETFL);
	if (flags < 0 || !(flags & O_DIRECT) ||
	    syscall(SYS_statx, s->fd, "", AT_EMPTY_PATH, STATX_DIOALIGN, &st) ||
	    !(st.stx_mask & STATX_DIOALIGN) || !st.stx_dio_mem_align || !st.stx_dio_offset_align)
		return -1;
	s->block = max(st.stx_dio_mem_align, st.stx_dio_offset_align);
	if (s->block < sizeof(void *) || FG_BUFFER % s->block ||
	    s->block % st.stx_dio_mem_align || s->block % st.stx_dio_offset_align ||
	    posix_memalign((void **)&s->data, s->block, FG_BUFFER))
		return -1;
	return 0;
}

static int fg_flush(struct fg_stream *s)
{
	size_t n = (s->used + s->block - 1) & ~(s->block - 1), pos = 0;

	memset(s->data + s->used, 0, n - s->used);
	dc.post.fg_pad_bytes += n - s->used;
	while (pos < n) {
		ssize_t w = write(s->fd, s->data + pos, n - pos);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0 || (size_t)w % s->block)
			return -1;
		dc.post.fg_write_calls++;
		pos += w;
	}
	s->used = 0;
	return 0;
}

static int fg_append(struct fg_stream *s, const void *src, size_t len)
{
	while (len) {
		size_t n = len < FG_BUFFER - s->used ? len : FG_BUFFER - s->used;

		memcpy(s->data + s->used, src, n);
		s->used += n;
		s->bytes += n;
		src += n;
		len -= n;
		if (s->used == FG_BUFFER && fg_flush(s))
			return -1;
	}
	return 0;
}

static int fg_finish(struct fg_stream *s)
{
	struct stat st;

	return fg_flush(s) || ftruncate(s->fd, s->bytes) || fstat(s->fd, &st) || (u64)st.st_size != s->bytes;
}

static int fg_emit(struct fg_stream *idx, struct fg_stream *dat, const struct dc_fg_page *p, u64 addr, const void *src)
{
	struct fg_index rec = { .magic = FG_INDEX_MAGIC, .address = addr, .offset = dat->bytes,
				.kind = p->kind, .count = p->count };
	struct fg_fragment frag[DC_PATCH_MAX];
	unsigned int i;
	int len = dc_fg_check_page(p);

	if (len < 0)
		return -1;
	rec.bytes = p->kind == DC_FG_FULL ? 4096 : len + p->count * sizeof(*frag);
	if (fg_append(idx, &rec, sizeof(rec)))
		return -1;
	if (p->kind == DC_FG_FULL)
		return fg_append(dat, src, 4096);
	if (!p->count)
		return 0;
	for (i = 0; i < p->count; i++)
		frag[i] = (struct fg_fragment){ p->offsets[i], dc_patch_len(p->offsets[i]) };
	if (fg_append(dat, frag, p->count * sizeof(*frag)))
		return -1;
	for (i = 0; i < p->count; i++)
		if (fg_append(dat, src + frag[i].offset, frag[i].length))
			return -1;
	return dat->bytes != rec.offset + rec.bytes;
}

static int write_fg_data(struct dc_image *im, struct page_xfer *xfer)
{
	const struct dc_fg_page *result = dc.arena + dc.meta->results_offset;
	struct fg_stream idx = { .fd = -1 }, dat = { .fd = -1 };
	int ret = -1, dir = get_service_fd(IMG_FD_OFF), fd = img_raw_fd(xfer->pi);
	struct stat st;
	u64 raw = im->offset, start;
	u32 i;

	dc_switch(DC_PAGES);
	start = dc_now();
	if (!xfer->pi_use_direct || fg_open(&idx, dir, xfer->pages_id, "idx") ||
	    fg_open(&dat, dir, xfer->pages_id, "dat"))
		goto out;
	for (i = 0; i < im->nr; i++) {
		const struct dc_range *r = im->ranges + i;
		u32 pos;

		if (!(r->flags & PE_PRESENT))
			continue;
		for (pos = 0; pos < r->length; pos += 4096, raw += 4096) {
			u64 slot = (raw - DC_DATA_OFFSET) / 4096;

			if (slot >= dc.meta->results_count ||
			    fg_emit(&idx, &dat, &result[slot], r->address + pos, dc.arena + raw))
				goto out;
		}
	}
	if (raw - im->offset != im->length || idx.bytes != im->length / 4096 * sizeof(struct fg_index) ||
	    fg_finish(&idx) || fg_finish(&dat) || fstat(fd, &st) || st.st_size)
		goto out;
	dc.post.fg_index_bytes += idx.bytes;
	dc.post.fg_data_bytes += dat.bytes;
	dc.post.page_bytes += idx.bytes + dat.bytes;
	dc.post.fg_images++;
	{
		u64 now = dc_now();
		dc.post.page_write_ns += now - start;
		start = now;
	}
	if (fsync(idx.fd) || fsync(dat.fd) || fsync(fd))
		goto out;
	dc.post.page_sync_ns += dc_now() - start;
	dc.written += im->length;
	ret = 0;
out:
	if (idx.fd >= 0 && close(idx.fd))
		ret = -1;
	if (dat.fd >= 0 && close(dat.fd))
		ret = -1;
	if (ret) {
		pr_perror("Cannot write FG sidecars for pages-%u", xfer->pages_id);
		if (idx.fd >= 0)
			unlinkat(dir, idx.name, 0);
		if (dat.fd >= 0)
			unlinkat(dir, dat.name, 0);
	}
	free(idx.data);
	free(dat.data);
	return ret;
}

static int write_image(struct dc_image *im)
{
	struct page_xfer xfer = {};
	bool fine = dc.meta && dc.meta->results_count && im->type == CR_FD_PAGEMAP && im->length;
	int ret = -1;
	u32 i;
	u64 bytes = 0;

	dc_switch(DC_METADATA);
	if (open_page_xfer(&xfer, im->type, im->id))
		return -1;
	for (i = 0; i < im->nr; i++) {
		struct dc_range *range = &im->ranges[i];
		struct iovec iov = { (void *)(unsigned long)range->address, range->length };

		if ((range->flags & PE_PARENT) && !xfer.parent)
			goto out;
		if (xfer.write_pagemap(&xfer, &iov, range->flags |
					(fine && (range->flags & PE_PRESENT) ? PE_DSA_FG : 0)))
			goto out;
		if (range->flags & PE_PRESENT)
			bytes += range->length;
	}
	if (bfd_buffered(&xfer.pmi->_x) && bflush(&xfer.pmi->_x))
		goto out;
	dc_switch(DC_FINISH);
	if (bytes != im->length) {
		pr_err("DSA-Copy pages length mismatch\n");
		goto out;
	}
	ret = fine ? write_fg_data(im, &xfer) : write_page_data(img_raw_fd(xfer.pi), dc.arena + im->offset, bytes);
out:
	dc_switch(DC_FINISH);
	xfer.close(&xfer);
	return ret;
}

static int publish_inventory(int dir)
{
	int parent, ret;

	/* Commit the inventory last. Sync both the contents and the name of
	 * the generation directory before reporting publication. */
	parent = open(".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (parent < 0)
		return -1;
	ret = fsync(parent);
	if (close(parent) || ret || fsync(dir) || renameat(dir, DC_PENDING, dir, "inventory.img") || fsync(dir))
		return -1;
	parent = openat(dir, "..", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (parent < 0)
		return -1;
	ret = fsync(parent);
	if (close(parent) || ret || identity(dir, &dc.current) ||
	    pwrite(dc.state, &dc.current, sizeof(dc.current), 0) != sizeof(dc.current))
		return -1;
	dc.published = dc_now();
	return 0;
}

static int stage_memory_image(struct dc_image *im);

static int describe_capture(void)
{
	struct dc_image *im;
	struct dc_meta *h = dc.arena + dc.limit;
	u64 start = dc_now();

	dc.meta = h;
	*h = (struct dc_meta){ .version = DC_MS_VERSION, .key = dc.key, .layout = dc.memory.layout,
		.frozen_ns = dc.frozen, .thaw_ns = dc.thaw, .stage_begin_ns = start };
	h->backend = dc.backend;
	h->incremental = dc.incremental;
	h->parent_generation = dc.incremental ? dc.key.generation - 1 : 0;
	h->parent = dc.parent;
	for (im = dc.head; im; im = im->next) {
		if (stage_memory_image(im))
			return -1;
		if (im->type == CR_FD_PAGEMAP)
			h->private_bytes += im->length;
		else if (im->type == CR_FD_SHMEM_PAGEMAP)
			dc.post.shmem_bytes += im->length;
		else
			return -1;
	}
	if (dc_scan_stats.trace)
		dc.post.walk_end_ns = dc_now();
	if (dc_stage(&dc.memory, dc.arena, dc.limit, dc.result.bytes, dc_scan_stats.trace ? &dc.post : NULL))
		return -1;
	h->required_bytes = h->meta_bytes;
	if (h->backend && h->incremental && h->private_bytes) {
		h->results_offset = (dc.limit + h->meta_bytes + 63) & ~63ULL;
		h->results_count = dc.result.bytes / 4096;
		h->required_bytes = h->results_offset - dc.limit + h->results_count * sizeof(struct dc_fg_page);
		if (h->required_bytes > DC_MS_END - dc.limit) {
			pr_err("Compare arena required=%llu available=%llu\n",
			       (unsigned long long)h->required_bytes, DC_MS_END - dc.limit);
			return -1;
		}
	}
	h->stage_end_ns = dc_now();
	h->magic = DC_MS_DESCRIBED;
	return dc_meta_check(h, dc.limit, DC_MS_DESCRIBED) ? 0 : -1;
}

/* The dump has the only active client of this socket until it exits. */
static int compare_capture(void)
{
	struct dc_meta *h = dc.meta;
	struct dc_packet p = { .magic = DC_MS_MAGIC, .version = DC_MS_VERSION, .op = DC_COMPARE,
		.key = h->key, .offset = dc.limit, .backend = h->backend,
		.results_offset = h->results_offset, .results_count = h->results_count };
	struct pollfd sk = { .fd = dc.control, .events = POLLIN };
	const struct dc_ms_stats *s = &p.stats;

	if (!h->results_count)
		return 0;
	h->compare_send_ns = dc.post.compare_send_ns = dc_now();
	if (send(dc.control, &p, sizeof(p), MSG_NOSIGNAL) != sizeof(p) || poll(&sk, 1, 120000) != 1 ||
	    recv(dc.control, &p, sizeof(p), MSG_TRUNC) != sizeof(p)) {
		pr_err("Compare channel failed or timed out\n");
		return -1;
	}
	h->compare_return_ns = dc.post.compare_return_ns = dc_now();
	if (p.magic != DC_MS_MAGIC || p.version != DC_MS_VERSION || p.op != DC_COMPARED || p.error ||
	    p.offset != dc.limit || p.backend != h->backend || memcmp(&p.key, &h->key, sizeof(p.key)) ||
	    p.results_offset != h->results_offset || p.results_count != h->results_count ||
	    s->compare_recv_ns < h->compare_send_ns || s->compare_begin_ns < s->compare_recv_ns ||
	    s->compare_end_ns < s->compare_begin_ns || s->compare_ready_ns < s->compare_end_ns ||
	    s->compare_ready_ns > h->compare_return_ns ||
	    s->fg_parent + s->fg_patch + s->fg_full != h->private_bytes / 4096) {
		pr_err("Invalid COMPARED response, error=%u\n", p.error);
		return -1;
	}
	dc.encoded = s->fg_full * 4096 + s->fg_fragments * sizeof(struct fg_fragment) + s->fg_patch_bytes;
	return 0;
}

int dc_publish(void)
{
	struct dc_image *im;
	int dir = get_service_fd(IMG_FD_OFF);

	if (!dc.thaw || dc.thaw < dc.frozen || !dc.frozen || dc.invalid ||
	    (dc_copying && dc.next - DC_DATA_OFFSET != dc.result.bytes))
		goto fail;
	if (dc.resident && (describe_capture() || (dc.backend && compare_capture())))
		goto fail;
	if (dc.control >= 0) {
		close(dc.control);
		dc.control = -1;
	}
	if (dc_scan_stats.trace)
		dc.post.images_begin_ns = dc_now();
	for (im = dc.head; im; im = im->next) {
		u64 start = dc_scan_stats.trace ? dc_now() : 0;

		if (write_image(im))
			goto fail;
		if (dc_scan_stats.trace)
			dc.post.image_ns += dc_now() - start;
	}
	if (dc_scan_stats.trace)
		dc.post.images_end_ns = dc_now();
	/* Include stats-dump in the same barrier, even when -W differs from -D. */
	dc_switch(DC_METADATA);
	write_stats(DUMP_STATS);
	dc_switch(DC_FINISH);
	if (dc.encoded != dc.post.fg_data_bytes || !dc.stats || dc.written != dc.result.bytes || bfd_flush_images() || sync_helper_images(dir) || sync_files())
		goto fail;
	if (dc_scan_stats.trace)
		dc.post.sync_end_ns = dc_now();
	if (publish_inventory(dir))
		goto fail;
	return 0;
fail:
	pr_err("DSA-Copy publication failed, generation invalidated\n");
	return -1;
}

/* Reuse exactly the published pagemap and captured bytes. An adjacent range
 * can cross several VMAs. Parent entries consume no Shared Buffer space. */
static int stage_memory_image(struct dc_image *im)
{
	u64 used = 0;
	size_t j = 0;
	u32 i;

	if (im->offset < DC_DATA_OFFSET || (u64)im->offset + im->length > dc.next)
		goto invalid;
	for (i = 0; i < im->nr; i++) {
		const struct dc_range *r = &im->ranges[i];
		u64 pos = r->address, end = pos + r->length;
		bool present = r->flags & PE_PRESENT;

		if (end <= pos || (r->flags != PE_PARENT && (r->flags & ~PE_LAZY) != PE_PRESENT))
			goto invalid;
		while (pos < end) {
			struct dc_extent e = { .type = im->type, .id = im->id, .start = pos };
			const void *data = NULL;

			while (j < im->nr_vmas && im->vmas[j].end <= pos)
				j++;
			if (j == im->nr_vmas || im->vmas[j].start > pos)
				goto invalid;
			e.base = im->vmas[j].start;
			e.limit = im->vmas[j].end;
			e.end = end < e.limit ? end : e.limit;
			if (present) {
				if (e.end - pos > im->length - used)
					goto invalid;
				data = dc.arena + im->offset + used;
				used += e.end - pos;
			}
			if (dc_memory_add(&dc.memory, e, data))
				return -1;
			pos = e.end;
		}
	}
	if (used == im->length)
		return 0;
invalid:
	errno = EINVAL;
	return -1;
}

static int update_memory(void)
{
	struct dc_memory *m = &dc.memory;
	struct dc_image *im;
	u64 begin, end;

	if (!m->layout)
		return 0;
	begin = dc_now();
	if (!dc.published || begin < dc.published) {
		errno = EINVAL;
		goto fail;
	}
	for (im = dc.head; im; im = im->next)
		if (stage_memory_image(im))
			goto fail;
	if (dc_memory_update(m, dc.incremental ? &dc.parent : NULL, &dc.current))
		goto fail;
	end = dc_now();
	pr_msg("DSA_INMEM layout=%s disk_published_ns=%llu begin_ns=%llu end_ns=%llu update_ns=%llu "
	       "bytes=%llu present=%llu parent=%llu moved=%llu inserted=%llu removed=%llu\n",
	       m->layout == DC_MEM_PACKED ? "packed" : "sparse", (unsigned long long)dc.published,
	       (unsigned long long)begin, (unsigned long long)end, (unsigned long long)(end - begin),
	       (unsigned long long)m->total, (unsigned long long)m->present, (unsigned long long)m->inherited,
	       (unsigned long long)m->moved, (unsigned long long)m->inserted, (unsigned long long)m->removed);
	return 0;
fail:
	/* Disk is already committed. Keep its inventory and force a fresh full
	 * capture instead of building on a missing or partial memory copy. */
	pr_perror("DSA memory update failed after disk publication");
	if (ftruncate(dc.state, 0))
		pr_perror("Cannot invalidate DSA-Copy generation");
	return -1;
}

int dc_complete(int error)
{
	int dir;

	if (dc.control >= 0) {
		close(dc.control);
		dc.control = -1;
	}
	if (!error && dc.resident) {
		struct dc_meta *h = dc.meta;

		h->current = dc.current;
		h->inventory_ns = dc.published;
#define COPY_DISK(name) h->name = dc.post.name;
		DC_DISK_FIELDS(COPY_DISK)
#undef COPY_DISK
		h->magic = DC_MS_MAGIC;
	}
	if (!error) {
		if (dc.resident || dc_scan_stats.trace)
			pr_msg("DSA_INMEM staged=%d generation=%llu epoch=%llu coverage=%llu ranges=%llu\n",
			       dc.resident, (unsigned long long)dc.key.generation, (unsigned long long)dc.key.epoch,
			       dc.resident ? (unsigned long long)dc.meta->coverage_count : 0ULL,
			       dc.resident ? (unsigned long long)dc.meta->range_count : 0ULL);
		return dc.resident ? 0 : update_memory();
	}
	dir = get_service_fd(IMG_FD_OFF);

	if (dc.staged) {
		if (ftruncate(dc.state, 0))
			pr_perror("Cannot invalidate DSA-Copy generation");
		if (unlinkat(dir, DC_PENDING, 0) && errno != ENOENT)
			pr_perror("Cannot remove staged inventory");
		if (unlinkat(dir, "inventory.img", 0) && errno != ENOENT)
			pr_perror("Cannot retract inventory");
		if (fsync(dir))
			pr_perror("Cannot sync failed generation");
	}
	return error;
}

static void report(void)
{
	unsigned long long n[DC_NR_PHASES], sum = 0, freeze = dc.thaw - dc.frozen, total = dc.last - dc.start;
	unsigned int i;

	for (i = 0; i < DC_NR_PHASES; i++) {
		n[i] = dc.ns[i];
		if (i >= DC_CONTEXT && i <= DC_FROZEN_OTHER)
			sum += n[i];
	}
	if (!dc_copying) {
		/* The native control writes pages during freeze. Do not label
		 * its fsync-only interval as the DSA post-thaw page stage. */
		pr_msg("DSA_NATIVE_NS incremental=%d fallback=%d bytes=%llu freeze=%llu total=%llu "
		       "native_frozen_us=%llu thaw_to_publish=%llu\n",
		       dc.incremental, dc.fallback, (unsigned long long)dc.written, freeze, total,
		       (unsigned long long)dc.native_us, (unsigned long long)(dc.published - dc.thaw));
		return;
	}
	/* Both source prefault and CPU copy are exclusive of F and J. */
	sum += dc.result.cpu_ns + dc.result.prefault_ns;
	if (dc_scan_stats.trace) {
#define DC_LABEL(name) " " #name "=%llu"
#define DC_PRE(name) , dc_scan_stats.front.name
#define DC_POST(name) , (unsigned long long)dc.post.name
		pr_msg("DSA_PRE_SCAN generation=%llu epoch=%llu dump_pid=%d" DC_PRE_FIELDS(DC_LABEL) "\n",
		       (unsigned long long)dc.key.generation, (unsigned long long)dc.key.epoch,
		       dc.host DC_PRE_FIELDS(DC_PRE));
		pr_msg("DSA_POST_THAW generation=%llu epoch=%llu dump_pid=%d" DC_POST_FIELDS(DC_LABEL)
		       " inventory_ns=%llu resident=%d trace=%d fg_backend=%d\n",
		       (unsigned long long)dc.key.generation, (unsigned long long)dc.key.epoch,
		       dc.host DC_POST_FIELDS(DC_POST), (unsigned long long)dc.published, dc.resident, dc_scan_stats.trace, dc.backend);
#undef DC_LABEL
#undef DC_PRE
#undef DC_POST
	}
	dc_scan_report();
	if (dc_scan_stats.fixed_edges) {
		struct dc_scan_stats *s = &dc_scan_stats;

		pr_msg("DSA_SCAN_EDGES frozen=%llu entry=%llu ready=%llu submit=%llu thaw=%llu "
		       "range_pages=%llu regions=%llu pread_pages=%llu prefault=%d main_cpu=%d phase_timing=0 pipeline_images=%u\n",
		       (unsigned long long)dc.frozen, (unsigned long long)s->entry, (unsigned long long)s->ready,
		       (unsigned long long)s->submit, (unsigned long long)dc.thaw, s->total.range_pages,
		       s->total.regions, s->total.pread_pages, !dc.incremental, sched_getcpu(), dc.nr_private);
	}
	pr_msg("DSA_COPY_RESULT mode=%s batch=%u incremental=%d fallback=%d wqs=%u window=%u move_max=%u batch_max=%u "
	       "copy_sched=%u windows=%u batch_windows=%u short_windows=%u "
	       "bal_windows=%u bal_changed=%u bal_swaps=%u bal_before=%llu bal_after=%llu "
	       "tasks=%u copy_wd=%llu batch_wd=%llu submissions=%llu retries=%llu bytes=%llu parent_bytes=%llu "
	       "cpu_ns=%llu prefault_ns=%llu fault_resubmits=%llu "
	       "smaps_prefetch=%d smaps_targets=%zu smaps_used=%zu smaps_bytes=%llu smaps_cpu=%d "
	       "smaps_read_ns=%llu smaps_net_ns=%llu smaps_overlap_ns=%llu smaps_wait_ns=%llu "
	       "host_scan=%d scan_workers=%u scan_pools=%u scan_started=%u scan_active=%u "
	       "scan_blocks=%llu scan_pages=%llu scan_present=%llu scan_parent=%llu scan_runs=%llu "
	       "scan_serial_pages=%llu\n",
	       dc.cpu ? "cpu" : "copy", dc.cfg.batch, dc.incremental, dc.fallback, dc.cfg.nr_wq, dc.cpu ? 0 : DC_WINDOW,
	       dc.cfg.move_max, dc.cfg.batch_max, dc.schedule, dc.result.windows,
	       dc.result.batch_windows, dc.result.short_windows, dc.result.bal_windows, dc.result.bal_changed,
	       dc.result.bal_swaps, (unsigned long long)dc.result.bal_before, (unsigned long long)dc.result.bal_after,
	       dc.ntasks, (unsigned long long)dc.result.copies, (unsigned long long)dc.result.batches,
	       (unsigned long long)dc.result.submissions, (unsigned long long)dc.result.retries,
	       (unsigned long long)dc.written, (unsigned long long)dc.parent_bytes, (unsigned long long)dc.result.cpu_ns,
	       (unsigned long long)dc.result.prefault_ns, (unsigned long long)dc.result.fault_resubmits,
	       smaps_stats.enabled, smaps_stats.targets, smaps_stats.used, smaps_stats.bytes, smaps_stats.cpu,
	       smaps_stats.read_ns, smaps_stats.net_ns, smaps_stats.overlap_ns, smaps_stats.wait_ns,
	       !!dc_scan_stats.workers, dc_scan_stats.workers, dc_scan_stats.pools, dc_scan_stats.started,
	       dc_scan_stats.active, dc_scan_stats.total.blocks, dc_scan_stats.total.pages, dc_scan_stats.total.present,
	       dc_scan_stats.total.parent, dc_scan_stats.total.runs, dc_scan_stats.serial_pages);
	if (dc_scan_stats.fixed_edges)
		return;
	pr_msg("DSA_COPY_NS A=%llu B=%llu C=%llu D=%llu E=%llu F=%llu G=%llu H=%llu I=%llu "
	       "J=%llu K=%llu L=%llu M=%llu freeze=%llu total=%llu thaw_to_publish=%llu "
	       "native_frozen_us=%llu freeze_delta=%lld total_delta=%lld\n",
	       n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8], n[9], n[10], n[11], n[12], freeze, total,
	       (unsigned long long)(dc.published - dc.thaw), (unsigned long long)dc.native_us,
	       (long long)freeze - (long long)sum,
	       (long long)total - (long long)(n[0] + freeze + n[10] + n[11] + n[12]));
}

int dc_finish(int ret)
{
	if (!dc_enabled)
		return ret;
	while (dc.head) {
		struct dc_image *im = dc.head;

		if (!ret && dc_scan_stats.fixed_edges && im->type == CR_FD_PAGEMAP)
			report_pipeline(im);
		dc.head = im->next;
		free(im->ranges);
		free(im->vmas);
		free(im);
	}
	while (files) {
		struct dc_file *f = files;

		files = f->next;
		close(f->fd);
		free(f);
	}
	dc_memory_close(&dc.memory);
	if (dc.arena)
		munmap(dc.arena, DC_ARENA_BYTES);
	if (dc.fd >= 0)
		close(dc.fd);
	if (dc.owner >= 0)
		close(dc.owner);
	if (dc.lease >= 0)
		close(dc.lease);
	if (dc.state >= 0)
		close(dc.state);
	dc_switch(DC_FINISH);
	if (!ret)
		report();
	dc_enabled = dc_copying = false;
	return ret;
}
