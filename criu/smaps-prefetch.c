#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
#include <unistd.h>

#include "log.h"
#include "page.h"
#include "pstree.h"
#include "smaps-prefetch.h"
#include "dsa-scan.h"
#include "util.h"

struct smaps_input {
	pid_t pid;
	int fd;
	char *text;
	size_t length;
};

struct smaps_stats smaps_stats;

static struct {
	struct smaps_input *inputs;
	pthread_t thread;
	bool running;
	int requested_cpu, error;
	pid_t failed_pid;
	uint64_t read_begin, read_end, net_begin, net_end;
} prefetch;

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int smaps_prefetch_configure(bool copying)
{
	const char *enabled = getenv("CRIU_DSA_SMAPS_PREFETCH");
	const char *cpu = getenv("CRIU_DSA_SMAPS_PREFETCH_CPU");

	smaps_stats = (struct smaps_stats){ .cpu = -1 };
	prefetch.requested_cpu = -1;
	if (enabled && strcmp(enabled, "0") && strcmp(enabled, "1")) {
		pr_err("CRIU_DSA_SMAPS_PREFETCH must be 0 or 1\n");
		return -1;
	}
	smaps_stats.enabled = enabled && *enabled == '1';
	if (smaps_stats.enabled && !copying) {
		pr_err("smaps prefetch requires CPU Copy or DSA Copy\n");
		return -1;
	}
	if (cpu) {
		char *end;
		long n = strtol(cpu, &end, 10);

		if (!smaps_stats.enabled || *cpu < '0' || *cpu > '9' || *end || n < 0 || n >= CPU_SETSIZE) {
			pr_err("CRIU_DSA_SMAPS_PREFETCH_CPU requires prefetch and a valid CPU number\n");
			return -1;
		}
		prefetch.requested_cpu = n;
	}
	return 0;
}

static int read_smaps(struct smaps_input *input)
{
	size_t capacity = 64 * 1024;

	input->text = malloc(capacity);
	if (!input->text)
		return ENOMEM;
	for (;;) {
		ssize_t bytes;

		if (capacity - input->length < PAGE_SIZE + 1) {
			char *larger;

			if (capacity > SIZE_MAX / 2)
				return EOVERFLOW;
			larger = realloc(input->text, capacity * 2);
			if (!larger)
				return ENOMEM;
			input->text = larger;
			capacity *= 2;
		}
		bytes = read(input->fd, input->text + input->length, PAGE_SIZE);
		if (bytes < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (!bytes)
			break;
		input->length += bytes;
	}
	input->text[input->length] = '\0';
	return input->length ? 0 : EIO;
}

/* Only the main thread uses CRIU's proc cache, bfd, namespace helpers and logger. */
static void *prefetch_read(void *unused)
{
	struct rusage before, after;
	u64 start = 0;
	size_t i;

	(void)unused;
	if (prefetch.requested_cpu >= 0) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(prefetch.requested_cpu, &cpus);
		if (sched_setaffinity(0, sizeof(cpus), &cpus)) {
			prefetch.error = errno;
			return NULL;
		}
	}
	smaps_stats.cpu = sched_getcpu();
	if (smaps_stats.cpu < 0) {
		prefetch.error = errno;
		return NULL;
	}
	if (dc_scan_stats.trace) {
		if (getrusage(RUSAGE_THREAD, &before)) {
			prefetch.error = errno;
			return NULL;
		}
		start = dc_thread_now();
	}
	prefetch.read_begin = now_ns();
	for (i = 0; i < smaps_stats.targets; i++) {
		struct smaps_input *input = &prefetch.inputs[i];

		prefetch.error = read_smaps(input);
		if (prefetch.error) {
			prefetch.failed_pid = input->pid;
			break;
		}
	}
	prefetch.read_end = now_ns();
	if (dc_scan_stats.trace) {
		dc_scan_stats.front.reader_cpu_ns = dc_thread_now() - start;
		if (getrusage(RUSAGE_THREAD, &after)) {
			prefetch.error = errno;
			return NULL;
		}
		dc_scan_stats.front.reader_nvcsw = after.ru_nvcsw - before.ru_nvcsw;
		dc_scan_stats.front.reader_nivcsw = after.ru_nivcsw - before.ru_nivcsw;
	}
	return NULL;
}

int smaps_prefetch_start(void)
{
	struct pstree_item *item;
	sigset_t blocked, previous;
	size_t count = 0;
	int error, restore_error;

	if (!smaps_stats.enabled)
		return 0;
	for_each_pstree_item(item) {
		if (item->pid->state != TASK_DEAD)
			count++;
	}
	if (!count || prefetch.inputs) {
		pr_err("Invalid process tree or duplicate smaps prefetch\n");
		return -1;
	}
	prefetch.inputs = calloc(count, sizeof(*prefetch.inputs));
	if (!prefetch.inputs)
		return -1;
	for_each_pstree_item(item) {
		struct smaps_input *input;

		if (item->pid->state == TASK_DEAD)
			continue;
		input = &prefetch.inputs[smaps_stats.targets++];
		input->pid = item->pid->real;
		input->fd = open_proc(input->pid, "smaps");
		if (input->fd < 0)
			return -1;
	}
	/* Keep process-directed dump signals on the original control thread. */
	sigfillset(&blocked);
	error = pthread_sigmask(SIG_BLOCK, &blocked, &previous);
	if (error) {
		pr_err("Can't mask signals for smaps reader: %s\n", strerror(error));
		return -1;
	}
	error = pthread_create(&prefetch.thread, NULL, prefetch_read, NULL);
	prefetch.running = !error;
	restore_error = pthread_sigmask(SIG_SETMASK, &previous, NULL);
	if (error || restore_error) {
		pr_err("Can't initialize smaps reader: %s\n", strerror(error ? error : restore_error));
		return -1;
	}
	if (count == 1) {
		DC_MARK(early_start_begin);
		if (dc_scan_early_start(root_item))
			return -1;
		DC_MARK(early_start_end);
		if (dc_front_active())
			dc_scan_stats.front.early_attempted = 1;
	}
	prefetch.net_begin = now_ns();
	return 0;
}

void smaps_prefetch_network_done(void)
{
	if (prefetch.running)
		prefetch.net_end = now_ns();
}

static int prefetch_join(void)
{
	uint64_t begin, end;
	size_t i;
	int error;

	if (!prefetch.running)
		return 0;
	begin = now_ns();
	error = pthread_join(prefetch.thread, NULL);
	if (error) {
		pr_err("Can't join smaps reader: %s\n", strerror(error));
		return -1;
	}
	smaps_stats.wait_ns = now_ns() - begin;
	prefetch.running = false;
	for (i = 0; i < smaps_stats.targets; i++) {
		close(prefetch.inputs[i].fd);
		prefetch.inputs[i].fd = -1;
	}
	if (prefetch.error) {
		pr_err("smaps reader failed (pid %d): %s\n", prefetch.failed_pid, strerror(prefetch.error));
		return -1;
	}
	if (dc_scan_stats.fixed_edges) {
		dc_scan_stats.read_begin = prefetch.read_begin;
		dc_scan_stats.read_end = prefetch.read_end;
		dc_scan_stats.net_begin = prefetch.net_begin;
		dc_scan_stats.net_end = prefetch.net_end;
	}
	smaps_stats.read_ns = prefetch.read_end - prefetch.read_begin;
	smaps_stats.net_ns = prefetch.net_end - prefetch.net_begin;
	begin = max(prefetch.read_begin, prefetch.net_begin);
	end = min(prefetch.read_end, prefetch.net_end);
	smaps_stats.overlap_ns = end > begin ? end - begin : 0;
	return 0;
}

int smaps_prefetch_take(pid_t pid, char **text)
{
	struct smaps_input *input;

	*text = NULL;
	if (!smaps_stats.enabled)
		return 0;
	/* Finish the entire tree before any parasite can modify a shared mm.
	 * dump_one_task visits live tasks in the same order as prefetch_start. */
	if (prefetch_join())
		return -1;
	if (smaps_stats.used >= smaps_stats.targets || prefetch.inputs[smaps_stats.used].pid != pid) {
		pr_err("Missing or out-of-order smaps input for %d\n", pid);
		return -1;
	}
	input = &prefetch.inputs[smaps_stats.used++];
	*text = input->text;
	input->text = NULL;
	smaps_stats.bytes += input->length;
	return 0;
}

int smaps_prefetch_cleanup(void)
{
	size_t i;
	int ret = prefetch_join();

	if (prefetch.running)
		return -1;
	if (!prefetch.inputs)
		return ret;
	for (i = 0; i < smaps_stats.targets; i++) {
		if (prefetch.inputs[i].fd >= 0)
			close(prefetch.inputs[i].fd);
		free(prefetch.inputs[i].text);
	}
	free(prefetch.inputs);
	memset(&prefetch, 0, sizeof(prefetch));
	if (smaps_stats.used != smaps_stats.targets) {
		pr_err("Consumed %zu of %zu smaps inputs\n", smaps_stats.used, smaps_stats.targets);
		return -1;
	}
	return ret;
}
