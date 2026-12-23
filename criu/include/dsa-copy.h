#ifndef __CR_DSA_COPY_H__
#define __CR_DSA_COPY_H__

#include "dsa-copy-abi.h"

struct parasite_ctl;
struct dc_image;
struct dc_scan;

/* The phase names follow the DSA-Copy experiment specification. */
enum dc_phase {
	DC_PREP,
	DC_CONTEXT,
	DC_VMA,
	DC_SCAN,
	DC_PLAN,
	DC_RPC,
	DC_BUILD,
	DC_SUBMIT,
	DC_WAIT,
	DC_FROZEN_OTHER,
	DC_PAGES,
	DC_METADATA,
	DC_FINISH,
	DC_NR_PHASES
};

#define DC_PENDING ".inventory.dsa-copy.tmp"

extern bool dc_enabled, dc_copying;
int dc_begin(pid_t pid);
void dc_switch(enum dc_phase next);
u64 dc_freeze(bool enter);
void dc_check_native(u64 usec);
int dc_track_fd(int type, int fd);
int dc_publish(void);
int dc_complete(int error);
int dc_track_vma(struct dc_image *im, u64 start, u64 end);
int dc_finish(int ret);
int dc_new_image(int type, unsigned long id, struct dc_image **out);
int dc_append_range(struct dc_image *im, u64 address, u64 source, u32 flags, u32 length);
int dc_append(struct dc_image *im, u64 address, u64 source, u32 flags);
void dc_private_begin(struct dc_image *im, struct parasite_ctl *ctl, struct dc_rpc *rpc);
int dc_publish_block(struct dc_image *im);
int dc_private_finish(struct dc_image *im, struct dc_scan *pool, int scan_error);
int dc_capture(struct dc_image *im, struct parasite_ctl *ctl, struct dc_rpc *rpc);

#endif
