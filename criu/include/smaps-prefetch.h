#ifndef __CR_SMAPS_PREFETCH_H__
#define __CR_SMAPS_PREFETCH_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

struct smaps_stats {
	bool enabled;
	int cpu;
	size_t targets, used;
	unsigned long long bytes, read_ns, net_ns, overlap_ns, wait_ns;
};

extern struct smaps_stats smaps_stats;
int smaps_prefetch_configure(bool copying);
int smaps_prefetch_start(void);
void smaps_prefetch_network_done(void);
/* Both outputs NULL selects the ordinary reader. The parser owns the returned text or stream. */
int smaps_prefetch_take(pid_t pid, char **text, FILE **stream);
int smaps_prefetch_cleanup(void);

#endif
