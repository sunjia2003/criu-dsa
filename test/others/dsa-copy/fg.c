/* Fixed independent raw oracle. No ptrace or device required for scalar.
 * Exercise the actual control socket, writer, pagemap reader and tmpfs store. */
#include <assert.h>
#include <sys/wait.h>
/* Inject only in the host test process; no production timeout overrides. */
#include <errno.h>
#include <poll.h>
#include <unistd.h>
static int expire, sync_error, write_error;
static ssize_t test_write(int fd, const void *buf, size_t len)
{
	if (write_error) {
		errno = ENOSPC;
		return -1;
	}
	return write(fd, buf, len);
}
static int test_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	return expire ? 0 : poll(fds, count, timeout);
}
static int test_sync(int fd)
{
	if (sync_error) {
		errno = EIO;
		return -1;
	}
	return fsync(fd);
}
#define write test_write
#define fsync test_sync
#define poll test_poll
#define inherited_fd inherited_arena_fd
#include "criu/dsa-copy.c"
#undef poll
#undef fsync
#undef write
#undef inherited_fd
#include "criu/pagemap.c"

struct cr_options opts;
struct dc_scan_stats dc_scan_stats;
static int directory;
int get_service_fd(enum sfd_type t) { assert(t == IMG_FD_OFF); return directory; }
int open_image_lazy(struct cr_img *img) { abort(); }
void print_on_level(unsigned level, const char *fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	if (level <= 2)
		vfprintf(stderr, fmt, args);
	va_end(args);
}

#define N 15
#define P 4096
static unsigned char raw[N][P] __attribute__((aligned(P))), previous[N][P], decoded[N][P];

/* Feed the same captured bytes to the sidecar writer in both Copy modes. */
static void capture(unsigned char *arena, int n)
{
	const char *sched = getenv("CRIU_DSA_COPY_SCHED");
	struct dc_rpc rpc = { .count = n + 1, .length = (n + 1) * P, .offset = DC_DATA_OFFSET,
			      .streaming = 1, .skip_timing = 1 };
	struct dc_task *tasks = (void *)(arena + DC_TASK_OFFSET);
	unsigned char *dst = arena + DC_DATA_OFFSET;
	int i;

	if (!sched || dc_backend_id() != DC_DSA) {
		memcpy(dst, raw, n * P);
		memcpy(dst + n * P, raw[13], P);
		return;
	}
	assert(!dc_discover(&rpc.cfg, 0xa) && rpc.cfg.nr_wq == 4);
	rpc.schedule = !strcmp(sched, "batch_rr") ? DC_BATCH_RR : DC_RR;
	memset(dst, 0x7e, rpc.length);
	for (i = 0; i <= n; ++i)
		tasks[i] = (struct dc_task){ (uintptr_t)raw[i == n ? 13 : i], P, 0 };
	((struct dc_header *)arena)->progress = DC_PROGRESS_DONE | rpc.count;
	assert(!dc_execute(&rpc, arena) && rpc.result.bytes == rpc.length);
	assert(!memcmp(dst, raw, n * P) && !memcmp(dst + n * P, raw[13], P));
	assert(!!rpc.result.batches == !!rpc.schedule);
	fprintf(stderr, "COPY_TEST sched=%s bytes=%llu batch=%llu submits=%llu\n", sched,
		(unsigned long long)rpc.length, (unsigned long long)rpc.result.batches,
		(unsigned long long)rpc.result.submissions);
}

static void envnum(const char *key, int val)
{
	char tmp[32];
	snprintf(tmp, sizeof(tmp), "%d", val);
	assert(!setenv(key, tmp, 1));
}

static int parent_read(struct page_read *pr, unsigned long va, unsigned long nr, void *buf, unsigned flags)
{
	assert(!flags && va / P + nr <= N);
	memcpy(buf, previous[va / P], nr * P);
	pr->cvaddr += nr * P;
	return 1;
}

static void reject_stream(struct page_read pr)
{
	pr.fg_index = NULL;
	pr.fg_data = NULL;
	assert(open_fg_sidecar_at(directory, &pr));
	if (pr.fg_data)
		assert(!munmap((void *)pr.fg_data, pr.fg_bytes));
	if (pr.fg_index)
		assert(!munmap((void *)pr.fg_index, pr.fg_nr * sizeof(struct fg_index)));
}

static void roundtrip(struct dc_meta *h, int n, int gen, const struct dc_fg_page *results)
{
	struct cr_img pi = { .fd = openat(directory, "empty", O_CREAT | O_RDWR, 0600) };
	struct page_xfer x = { .pi = &pi, .pages_id = gen, .pi_use_direct = true };
	struct dc_range r = { .flags = PE_PRESENT, .length = n * P };
	struct dc_image im = { .offset = DC_DATA_OFFSET, .length = n * P, .ranges = &r, .nr = 1 };
	PagemapEntry pe = { .nr_pages = n, .flags = PE_DSA_FG | PE_PRESENT };
	PagemapEntry par = { .nr_pages = N, .flags = PE_PRESENT };
	PagemapEntry *p = &pe, *q = &par;
	struct page_read parent = { .pmes = &q, .nr_pmes = 1, .seek_pagemap = seek_pagemap, .read_pages = parent_read };
	struct page_read pr = { .pi = &pi, .pages_img_id = gen, .fg_nr = n, .pmes = &p, .nr_pmes = 1,
		.fg_chain = true, .parent = &parent, .reset = reset_pagemap };
	struct fg_index corrupt;
	char filename[64];
	int pos;

	dc.meta = h;
	dc.post = (struct dc_post_stats){};
	assert(!write_fg_data(&im, &x));
	assert(!open_fg_sidecar_at(directory, &pr));
	reset_pagemap(&pr);
	assert(advance(&pr));
	assert(read_pagemap_page(&pr, 0, n, decoded, PR_ASYNC) == 1);
	assert(!memcmp(decoded, raw, n * P));
	for (pos = n - 1; pos >= 0; pos--) {
		assert(seek_pagemap(&pr, pos * P) == 1);
		memset(decoded[pos], 0, P);
		assert(read_pagemap_page(&pr, pos * P, 1, decoded[pos], 0) == 1);
		assert(!memcmp(decoded[pos], raw[pos], P));
	}
	corrupt = pr.fg_index[0];
	corrupt.address++;
	assert(fg_record(&pr, &corrupt, 0, NULL));
	corrupt.address--;
	corrupt.magic++;
	assert(fg_record(&pr, &corrupt, 0, NULL));
	if (gen == 2) {
		struct page_read bad = pr;
		struct fg_fragment frag[DC_PATCH_MAX];
		unsigned char scratch[2048];

		/* A bit-3 image with old sidecars must never be read as aligned data. */
		bad.fg_nr = 0;
		pe.flags = PE_PRESENT | PE_PAYLOAD_ALIGNED;
		reject_stream(bad);
		pe.flags = PE_PRESENT | PE_DSA_FG;
		bad.parent = NULL;
		assert(fg_record(&bad, &pr.fg_index[0], 0, NULL));
		assert(fg_record(&bad, &pr.fg_index[1], P, NULL));
		corrupt = pr.fg_index[8];
		assert(corrupt.count == DC_PATCH_MAX && corrupt.bytes <= sizeof(scratch));
		memcpy(scratch, pr.fg_data + corrupt.offset, corrupt.bytes);
		bad = pr;
		bad.fg_data = scratch;
		bad.fg_bytes = corrupt.bytes;
		corrupt.offset = 0;
		assert(!fg_record(&bad, &corrupt, 8 * P, NULL));
		memcpy(frag, scratch, sizeof(frag));
		frag[1].length--;
		memcpy(scratch, frag, sizeof(frag));
		assert(fg_record(&bad, &corrupt, 8 * P, NULL));
		frag[1].length++;
		frag[1].offset = frag[0].offset;
		memcpy(scratch, frag, sizeof(frag));
		assert(fg_record(&bad, &corrupt, 8 * P, NULL));
		corrupt = pr.fg_index[8];
		corrupt.count++;
		assert(fg_record(&pr, &corrupt, 8 * P, NULL));
		corrupt.offset = UINT64_MAX;
		corrupt.count--;
		assert(fg_record(&pr, &corrupt, 8 * P, NULL));
	}
	assert(fwrite(results, sizeof(*results), n, stdout) == (size_t)n);
	assert(fwrite(pr.fg_index, sizeof(*pr.fg_index), n, stdout) == (size_t)n);
	if (pr.fg_bytes) {
		assert(fwrite(pr.fg_data, 1, pr.fg_bytes, stdout) == pr.fg_bytes);
		munmap((void *)pr.fg_data, pr.fg_bytes);
	}
	munmap((void *)pr.fg_index, n * sizeof(*pr.fg_index));
	snprintf(filename, sizeof(filename), "pages-fg-%d.idx", gen);
	if (gen == 2) {
		assert(!truncate("pages-fg-2.dat", pr.fg_bytes - 1));
		reject_stream(pr);
		assert(!unlink("pages-fg-2.dat"));
		reject_stream(pr);
	}
	assert(!truncate(filename, 23));
	reject_stream(pr);
	assert(!close(pi.fd));
}

static void check_file(const char *dir, unsigned int type, int id, int start, int end, int off)
{
	unsigned char page[P];
	char path[512];
	int fd, i;

	snprintf(path, sizeof(path), "%s/vma-%x-%x-%x-%x", dir, type, id, start * P, end * P);
	fd = open(path, O_RDONLY);
	assert(fd >= 0);
	for (i = start; i < end; ++i) {
		assert(read(fd, page, P) == P);
		assert(!memcmp(page, raw[off + i - start], P));
	}
	close(fd);
}

static void prepare(int gen)
{
	int i;

	memcpy(previous, raw, sizeof(raw));
	if (gen == 1) {
		for (i = 0; i < N; ++i)
			memset(raw[i], 55 + i, P);
	} else if (gen == 2) {
		static const int pos[] = {0, 63, 64, 127, 128, 4095, 4090};
		for (i = 0; i < 7; ++i)
			raw[i + 1][pos[i]] ^= 1;
		for (i = 0; i < 8; i++)
			raw[8][128 * i] ^= 1;
		for (i = 0; i < 9; i++)
			raw[9][128 * i] ^= 1;
		raw[10][1] ^= 1;
		raw[10][128] ^= 1;
	} else if (gen != 6) {
		raw[0][gen * 2] ^= 3;
		raw[7][gen + 3] ^= 7;
		raw[13][gen] ^= 4;
	}
}

int main(int argc, char **argv)
{
	int pair[2], fd = memfd_create("fg-test", 0), gen, status;
	unsigned char *a;
	const uint64_t off = dc_meta_offset();
	struct dc_meta *h;
	struct dc_packet msg;
	int mode = dc_backend_id();
	pid_t child;
	const char *fault = argc > 3 ? argv[3] : "";
	struct dc_identity id = {};

	assert(argc >= 3 && mode > 0);
	assert(fd >= 0 && !ftruncate(fd, DC_ARENA_BYTES));
	a = mmap(NULL, DC_ARENA_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	assert(a != MAP_FAILED);
	h = (void *)(a + off);
	assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair));
	setenv("CRIU_DSA_ARENA_TASK", "task", 1);
	setenv("CRIU_DSA_ARENA_ID", "test", 1);
	setenv("CRIU_DSA_INMEM", "sparse", 1);
	setenv("CRIU_DSA_INMEM_DIR", argv[2], 1);
	setenv("CRIU_DSA_FIRST_WRITE", "pwrite", 1);
	envnum("CRIU_DSA_ARENA_FD", fd);
	envnum("CRIU_DSA_MEMORY_SERVICE_CONTROL_FD", pair[1]);
	child = fork();
	assert(child >= 0);
	if (!child) {
		close(pair[0]);
		execl(argv[1], argv[1], "dsa-memory-service", NULL);
		_exit(127);
	}
	close(pair[1]);
	assert(recv(pair[0], &msg, sizeof(msg), 0) == sizeof(msg));
	assert(msg.op == DC_STARTED && msg.version == DC_MS_VERSION && msg.backend == (unsigned int)mode);
	assert(msg.warm_enabled == dc_warm_enabled());
	dc.arena = a;
	dc.limit = off;
	dc.control = pair[0];
	directory = open(".", O_DIRECTORY | O_RDONLY);
	for (gen = 1; gen <= 8; ++gen) {
		int n = gen == 1 ? 11 : gen == 3 ? 13 : 12;
		int cut = gen == 4 ? 6 : n;
		struct dc_memory m = { .layout = DC_MEM_SPARSE };
		struct dc_fg_page *result;
		int j, empty = gen == 6;
		struct dc_key key = { dc_ms_id("task"), dc_ms_id("test"), gen, gen + 10 };

		prepare(gen);
		if (gen == 6)
			memset(raw[4], 0, P); /* punch; no coverage in generation 6 */
		if (gen == 7)
			memset(raw[4], 0xa5, P); /* same address reused after the hole */
		capture(a, n);
		memcpy(a + DC_DATA_OFFSET + (n + 1) * P, raw[14], P);
		*h = (struct dc_meta){ .version = DC_MS_VERSION, .key = key, .layout = DC_MEM_SPARSE,
			.incremental = gen > 1 && gen != 8, .parent_generation = gen == 8 ? 0 : gen - 1,
			.parent = gen == 8 ? (struct dc_identity){} : id, .backend = mode,
			.private_bytes = empty ? 0 : (n + 1) * P, .magic = DC_MS_DESCRIBED };
		for (j = 0; j < n + 2; j++) {
			int i = j < n ? j : 0, base = i < cut ? 0 : cut;
			int lim = j >= n ? 1 : i < cut ? cut : n;
			struct dc_extent e = { .type = j == n + 1 ? CR_FD_SHMEM_PAGEMAP : CR_FD_PAGEMAP,
				.id = j == n ? 12 : 11, .base = base * P, .limit = lim * P, .start = i * P, .end = (i + 1) * P };
			if (empty && j == 4)
				continue;
			assert(!dc_memory_add(&m, e, empty ? NULL : a + DC_DATA_OFFSET + j * P));
		}
		assert(!dc_stage(&m, a, off, empty ? 0 : (n + 2) * P, NULL));
		free(m.runs);
		dc.meta = h;
		if (h->incremental && !empty) {
			expire = !strcmp(fault, "timeout");
			if (!strcmp(fault, "badfd"))
				dc.control = fd;
			h->results_offset = (off + h->meta_bytes + 63) & ~63ULL;
			h->results_count = n + 2;
			result = (void *)(a + h->results_offset);
			if (!strcmp(fault, "capacity"))
				h->results_offset = DC_MS_END;
			if (!strcmp(fault, "parent"))
				h->parent.inode++;
			if (!strcmp(fault, "dead"))
				kill(child, SIGKILL);
			if (!strcmp(fault, "overlap")) {
				struct dc_extent *e = (void *)(h + 1);
				struct dc_update_range *r = (void *)(a + h->ranges_offset);
				e[1].offset = r[1].raw_offset = DC_DATA_OFFSET;
			}
			if (compare_capture()) {
				assert(*fault);
				break;
			}
			if (!strcmp(fault, "sync") || !strcmp(fault, "write")) {
				struct cr_img pi = { .fd = open("empty", O_CREAT | O_RDWR, 0600) };
				struct page_xfer x = { .pi = &pi, .pages_id = 42, .pi_use_direct = true };
				struct dc_range r = { .flags = PE_PRESENT, .length = n * P };
				struct dc_image im = { .offset = DC_DATA_OFFSET, .length = n * P, .ranges = &r, .nr = 1 };

				sync_error = !strcmp(fault, "sync");
				write_error = !sync_error;
				assert(write_fg_data(&im, &x));
				assert(access("pages-fg-42.dat", F_OK) && access("pages-fg-42.idx", F_OK));
				close(pi.fd);
				break;
			}
			if (!strcmp(fault, "duplicate")) {
				assert(compare_capture());
				break;
			}
			assert(result[n + 1].kind == DC_FG_RAW);
			if (gen == 7)
				assert(result[4].kind == DC_FG_FULL && result[4].count == 0);
			if (gen == 2) {
				static const int expected[] = { 0, 63, 64, 127, 128, 4095, 4090 };

				for (j = 1; j <= 7; ++j)
					assert(result[j].count == 1 && result[j].offsets[0] == expected[j - 1]);
				assert(result[0].kind == DC_FG_PARENT && result[8].count == 8);
				for (j = 0; j < 8; ++j)
					assert(result[8].offsets[j] == j * 128);
				assert(result[9].kind == DC_FG_FULL && !result[9].count && result[10].count == 1);
				assert(result[11].kind == DC_FG_FULL && !result[11].count);
				assert(result[12].kind == DC_FG_PARENT);
			}
			roundtrip(h, n, gen, result);
		}
		id = (struct dc_identity){ 1, 2, gen };
		h->current = id;
		h->inventory_ns = dc_now();
		h->magic = DC_MS_MAGIC;
		msg = (struct dc_packet){ .magic = DC_MS_MAGIC, .version = DC_MS_VERSION, .offset = off,
			.key = key, .backend = mode, .op = DC_APPLY };
		if (!strcmp(fault, "epoch") && gen == 2)
			msg.key.epoch--;
		if (!strcmp(fault, "version"))
			msg.version--;
		assert(send(pair[0], &msg, sizeof(msg), MSG_NOSIGNAL) == sizeof(msg));
		if (recv(pair[0], &msg, sizeof(msg), MSG_TRUNC) != sizeof(msg)) {
			assert(*fault);
			break;
		}
		assert(msg.op == DC_DONE && !msg.error);
		assert(msg.stats.compare_raw_faults + msg.stats.compare_parent_faults == msg.stats.compare_nobof);
		if (dc_warm_enabled()) {
			const struct dc_warm_stats *idle = &msg.stats.warm;
			struct dc_packet hint = { .magic = DC_MS_MAGIC, .version = DC_MS_VERSION, .offset = off,
				.key = key, .backend = mode, .op = DC_WARM, .warm_deadline_ns = gen == 1 ? 1 : UINT64_MAX };
			assert(idle->warm_generation == (gen <= 4 ? gen - 1 : 0));
			if (gen == 2)
				assert(!idle->warm_bytes && idle->warm_status == DC_WARM_EXPIRED);
			if (getenv("FG_TEST_FAIL_POPULATE")) {
				if (gen == 3)
					assert(idle->warm_status == DC_WARM_ERROR && idle->warm_errno == ENOMEM &&
					       !idle->warm_bytes);
				if (gen == 4)
					assert(idle->warm_status == DC_WARM_DISABLED && !idle->warm_bytes);
			} else {
				if (gen == 3)
					assert(idle->warm_bytes == 13 * P && idle->warm_status == DC_WARM_DONE);
				if (gen == 4)
					assert(idle->warm_status == DC_WARM_FINISHED && !idle->warm_bytes);
			}
			if (gen <= 3) {
				/* Late key ignored, then exactly one hint for this key. */
				hint.key.epoch--;
				assert(send(pair[0], &hint, sizeof(hint), 0) == sizeof(hint));
				hint.key.epoch++;
				assert(send(pair[0], &hint, sizeof(hint), 0) == sizeof(hint));
				usleep(10000);
				hint.warm_deadline_ns = UINT64_MAX;
				assert(send(pair[0], &hint, sizeof(hint), 0) == sizeof(hint));
			}
		}
		assert(!msg.stats.compare_takeovers && (mode == DC_DSA || !msg.stats.compare_wd));
		fprintf(stderr, "gen=%u pages=%lu patch=%lu extra=%lu wd=%lu split=%lu batch=%lu nobof=%lu retry=%lu\n",
			gen, msg.stats.fg_eligible, msg.stats.fg_patch, msg.stats.fg_extra_bytes, msg.stats.compare_wd,
			msg.stats.fg_splits, msg.stats.compare_batches, msg.stats.compare_nobof, msg.stats.compare_retries);
		if (gen == 4)
			assert(msg.stats.fg_extra_bytes);
		if (gen == 6)
			assert(msg.stats.hole_bytes && !msg.stats.present_bytes);
		if (gen == 8)
			assert(!msg.stats.compare_begin_ns && msg.stats.update_bytes == msg.stats.present_bytes);
		check_file(argv[2], CR_FD_PAGEMAP, 11, 0, cut, 0);
		if (cut < n)
			check_file(argv[2], CR_FD_PAGEMAP, 11, cut, n, cut);
		check_file(argv[2], CR_FD_PAGEMAP, 12, 0, 1, 13);
		check_file(argv[2], CR_FD_SHMEM_PAGEMAP, 11, 0, 1, 14);
	}
	assert((gen == 9) == !*fault);
	if (gen == 2) {
		memcpy(raw, previous, sizeof(raw));
		check_file(argv[2], CR_FD_PAGEMAP, 11, 0, 11, 0);
	}
	close(pair[0]);
	assert(waitpid(child, &status, 0) == child);
	assert(*fault || !status);
	return 0;
}
