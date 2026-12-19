#ifndef __CR_BC_H__
#define __CR_BC_H__

#include <stdbool.h>
#include "int.h"

#define BC_THREADS 3

/* Each event has a single writer. Read worker fields only after join. */
struct bc_events {
	bool requested, active, net_complete;
	const char *fallback;
	int main_cpu, main_tid, reader_cpu, reader_tid, net_cpu, net_tid;
	u64 preload, consume, inject, pages;
	u64 read_begin, first_ready, read_end;
	u64 net_begin, net_end;
	unsigned int batches, consumed, blocked, net_requests, net_done;
	unsigned long long bytes, net_bytes;
};

extern struct bc_events bc;
static inline bool bc_enabled(void)
{
	return bc.active;
}
u64 bc_now(void);
int bc_net_finish(void);
void bc_net_cancel(void);

#endif
