/* Fixed independent raw oracle. No ptrace or device required for scalar.
 * Exercise the actual control socket, writer, pagemap reader and tmpfs store. */
#include <assert.h>
#include <sys/wait.h>
#define inherited_fd inherited_arena_fd
#include "criu/dsa-copy.c"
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
	vfprintf(stderr, fmt, args);
	va_end(args);
}

#define N 15
#define P 4096
static unsigned char raw[N][P], previous[N][P], decoded[N][P];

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
	assert(fwrite(results, sizeof(*results), n, stdout) == (size_t)n);
	assert(fwrite(pr.fg_index, sizeof(*pr.fg_index), n, stdout) == (size_t)n);
	if (pr.fg_bytes) {
		assert(fwrite(pr.fg_data, 1, pr.fg_bytes, stdout) == pr.fg_bytes);
		munmap((void *)pr.fg_data, pr.fg_bytes);
	}
	munmap((void *)pr.fg_index, n * sizeof(*pr.fg_index));
	snprintf(filename, sizeof(filename), "pages-fg-%d.idx", gen);
	assert(!truncate(filename, 23));
	assert(open_fg_sidecar_at(directory, &pr));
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
	dc.arena = a;
	dc.limit = off;
	dc.control = pair[0];
	directory = open(".", O_DIRECTORY | O_RDONLY);
	for (gen = 1; gen <= 6; ++gen) {
		int n = gen == 1 ? 11 : gen == 3 ? 13 : 12;
		int cut = gen == 4 ? 6 : n;
		struct dc_memory m = { .layout = DC_MEM_SPARSE };
		struct dc_fg_page *result;
		int j, empty = gen == 6;
		struct dc_key key = { dc_ms_id("task"), dc_ms_id("test"), gen, gen + 10 };

		prepare(gen);
		memcpy(a + DC_DATA_OFFSET, raw, n * P);
		memcpy(a + DC_DATA_OFFSET + n * P, raw[13], P);
		memcpy(a + DC_DATA_OFFSET + (n + 1) * P, raw[14], P);
		*h = (struct dc_meta){ .version = DC_MS_VERSION, .key = key, .layout = DC_MEM_SPARSE,
			.incremental = gen > 1, .parent_generation = gen - 1, .parent = id, .backend = mode,
			.private_bytes = empty ? 0 : (n + 1) * P, .magic = DC_MS_DESCRIBED };
		for (j = 0; j < n + 2; j++) {
			int i = j < n ? j : 0, base = i < cut ? 0 : cut;
			int lim = j >= n ? 1 : i < cut ? cut : n;
			struct dc_extent e = { .type = j == n + 1 ? CR_FD_SHMEM_PAGEMAP : CR_FD_PAGEMAP,
				.id = j == n ? 12 : 11, .base = base * P, .limit = lim * P, .start = i * P, .end = (i + 1) * P };
			assert(!dc_memory_add(&m, e, empty ? NULL : a + DC_DATA_OFFSET + j * P));
		}
		assert(!dc_stage(&m, a, off, empty ? 0 : (n + 2) * P, NULL));
		free(m.runs);
		dc.meta = h;
		if (gen > 1 && !empty) {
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
			if (!strcmp(fault, "duplicate")) {
				assert(compare_capture());
				break;
			}
			assert(result[n + 1].kind == DC_FG_RAW);
			if (gen == 2) {
				assert(result[0].kind == DC_FG_PARENT && result[8].count == 8);
				assert(result[9].kind == DC_FG_FULL && !result[9].count && result[10].count == 1);
				assert(result[11].kind == DC_FG_FULL && !result[11].count);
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
		assert(!msg.stats.compare_takeovers && (mode == DC_DSA || !msg.stats.compare_wd));
		fprintf(stderr, "gen=%u pages=%lu patch=%lu extra=%lu wd=%lu split=%lu batch=%lu nobof=%lu retry=%lu\n",
			gen, msg.stats.fg_eligible, msg.stats.fg_patch, msg.stats.fg_extra_bytes, msg.stats.compare_wd,
			msg.stats.fg_splits, msg.stats.compare_batches, msg.stats.compare_nobof, msg.stats.compare_retries);
		if (gen == 4)
			assert(msg.stats.fg_extra_bytes);
		check_file(argv[2], CR_FD_PAGEMAP, 11, 0, cut, 0);
		if (cut < n)
			check_file(argv[2], CR_FD_PAGEMAP, 11, cut, n, cut);
		check_file(argv[2], CR_FD_PAGEMAP, 12, 0, 1, 13);
		check_file(argv[2], CR_FD_SHMEM_PAGEMAP, 11, 0, 1, 14);
	}
	assert((gen == 7) == !*fault);
	close(pair[0]);
	assert(waitpid(child, &status, 0) == child);
	assert(*fault || !status);
	return 0;
}
