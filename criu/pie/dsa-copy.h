#ifndef __CR_PIE_DSA_COPY_H__
#define __CR_PIE_DSA_COPY_H__
#if defined(__x86_64__) && !defined(__ILP32__)
#include <time.h>
#include <asm/unistd.h>

static inline u64 dc_now(void)
{
	struct timespec ts;

	if (sys_clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static inline void *dc_map(unsigned long len, int prot, int flags, int fd)
{
	long addr = sys_mmap(NULL, len, prot, flags, fd, 0);
	return (unsigned long)addr >= (unsigned long)-4095 ? NULL : (void *)addr;
}

#define dc_open(path) sys_open(path, O_RDWR, 0)
#define dc_close      sys_close
#define dc_unmap      sys_munmap
#include "../include/dsa-copy-portal.h"
#include "../include/dsa-copy-engine.h"

/* Compel's x86-64 syscall set has no getcpu wrapper. */
static inline int dc_current_cpu(void)
{
	unsigned int cpu;
	long ret;

	asm volatile("syscall"
		     : "=a"(ret), "=m"(cpu)
		     : "0"((long)__NR_getcpu), "D"(&cpu), "S"(0L), "d"(0L)
		     : "rcx", "r11", "cc", "memory");
	return ret ? -1 : (int)cpu;
}

static int dsa_copy(struct parasite_dump_pages_args *args)
{
	struct dc_rpc *a = pargs_copy(args);
	void *map;
	int fd, ret = -1;

	if (a->skip_timing)
		a->result.parasite_enter = dc_now();
	fd = recv_fd(parasite_get_rpc_sock());
	if (fd < 0)
		goto out;
	if (a->skip_timing)
		a->result.fd_received = dc_now();
	map = dc_map(DC_ARENA_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd);
	if (map) {
		if (a->skip_timing)
			a->result.arena_mapped = dc_now();
		if (a->skip_timing && !a->cpu)
			a->result.parasite_cpu = dc_current_cpu();
		ret = dc_execute(a, map);
		if (sys_munmap(map, DC_ARENA_BYTES))
			ret = -1;
	}
	if (sys_close(fd))
		ret = -1;
out:
	if (ret && a->skip_timing && !__atomic_load_n(&a->result.parasite_ready, __ATOMIC_RELAXED))
		__atomic_store_n(&a->result.parasite_ready, DC_READY_FAILED, __ATOMIC_RELEASE);
	return ret;
}
#endif
#endif
