/* Unprivileged fixture for the host's range builder and final publication.
 * Inputs are captured bytes and VMA / pagemap records, not a live parasite.
 * Only the test's newly created generation directory is published here. */
#include <assert.h>
#include "criu/dsa-copy.c"

static int directory, injection, syncs;
static ino_t original;

void print_on_level(unsigned int level, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vfprintf(level ? stderr : stdout, format, ap);
	va_end(ap);
}

int get_service_fd(enum sfd_type type)
{
	assert(type == IMG_FD_OFF);
	return directory;
}

static ino_t index_inode(void)
{
	struct stat st;

	if (!fstatat(dc.memory.dir, "index", &st, 0))
		return st.st_ino;
	assert(errno == ENOENT);
	return 0;
}

int __real_fsync(int fd);
int __wrap_fsync(int fd)
{
	struct stat st;

	assert(index_inode() == original);
	assert(fstatat(dc.memory.dir, "index.next", &st, 0) == -1 && errno == ENOENT);
	if (++syncs == injection && injection <= 4) {
		errno = EIO;
		return -1;
	}
	return __real_fsync(fd);
}

static uint64_t number(void)
{
	uint64_t n;

	assert(fread(&n, sizeof(n), 1, stdin) == 1);
	return n;
}

static void images(const char *file)
{
	uint64_t count = number();
	FILE *pages = fopen(file, "rb");

	assert(pages);
	dc.arena = mmap(NULL, DC_ARENA_BYTES, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	assert(dc.arena != MAP_FAILED);
	dc.limit = DC_ARENA_BYTES;
	dc.next = DC_DATA_OFFSET;
	while (count--) {
		struct dc_image *im;
		int type = number() ? CR_FD_SHMEM_PAGEMAP : CR_FD_PAGEMAP;
		uint64_t id = number(), vmas = number(), runs = number();

		assert(!dc_new_image(type, id, &im));
		while (vmas--) {
			uint64_t start = number(), end = number();

			assert(!dc_track_vma(im, start, end));
		}
		while (runs--) {
			uint64_t addr = number(), len = number(), flags = number();

			assert(len <= UINT32_MAX && len && flags <= UINT32_MAX);
			assert(!dc_append_range(im, addr, addr, flags, len));
		}
		assert(fread(dc.arena + im->offset, 1, im->length, pages) == im->length);
	}
	assert(getchar() == EOF && !ferror(stdin) && fgetc(pages) == EOF && !ferror(pages));
	assert(!fclose(pages));
}

int main(int argc, char **argv)
{
	int fd, ret;
	struct stat st;

	assert(argc == 7);
	dc.pid = getppid();
	dc.host = getpid();
	assert(!dc_memory_open(&dc.memory, argv[1], argv[2]) && dc.memory.layout);
	original = index_inode();
	assert(!mkdir(argv[3], 0700));
	directory = open(argv[3], O_DIRECTORY | O_RDONLY);
	assert(directory >= 0);
	dc.state = openat(directory, "state", O_RDWR | O_CREAT | O_EXCL, 0600);
	assert(dc.state >= 0);
	dc.staged = true;
	if (strcmp(argv[4], "-")) {
		fd = open(argv[4], O_RDONLY | O_DIRECTORY);
		assert(fd >= 0 && !identity(fd, &dc.parent) && !close(fd));
		dc.incremental = true;
	}
	images(argv[5]);
	injection = atoi(argv[6]); /* 1..4 directory sync failures, 5 post-dump error */
	fd = openat(directory, DC_PENDING, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(fd >= 0 && write(fd, "test", 4) == 4 && !__real_fsync(fd) && !close(fd));
	ret = publish_inventory(directory);
	assert((!ret && syncs == 4 && dc.published) || (ret && !dc.published));
	assert(index_inode() == original);
	ret = dc_complete(ret ?: (injection == 5));
	assert(!fstat(dc.state, &st));
	assert(st.st_size == (ret ? 0 : sizeof(dc.current)));
	if (injection) {
		assert(ret && index_inode() == original);
		assert(fstatat(directory, "inventory.img", &st, 0) && errno == ENOENT);
	} else {
		assert(!fstatat(directory, "inventory.img", &st, 0));
		if (!ret) {
			assert(index_inode() && dc.memory.present == dc.next - DC_DATA_OFFSET);
			assert(dc.memory.inherited == dc.parent_bytes);
		}
	}
	printf("publication syncs=%d injection=%d status=%d\n", syncs, injection, ret);
	while (dc.head) {
		struct dc_image *im = dc.head;

		dc.head = im->next;
		free(im->vmas);
		free(im->ranges);
		free(im);
	}
	dc_memory_close(&dc.memory);
	assert(!munmap(dc.arena, DC_ARENA_BYTES));
	assert(!close(dc.state) && !close(directory));
	return ret != 0;
}
