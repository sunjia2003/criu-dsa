#ifndef __CR_DSA_COPY_PORTAL_H__
#define __CR_DSA_COPY_PORTAL_H__
#include <linux/idxd.h>

static inline int dc_enqueue(void *portal, const struct dsa_hw_desc *desc)
{
	unsigned char retry;

	/* ENQCMD (%rdx),%rax. ZF set means the submission was rejected. */
	asm volatile(".byte 0xf2,0x0f,0x38,0xf8,0x02\n\tsetz %0"
		     : "=q"(retry) : "a"(portal), "d"(desc) : "cc", "memory");
	return retry;
}

#endif
