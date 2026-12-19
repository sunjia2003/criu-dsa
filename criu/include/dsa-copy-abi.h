#ifndef __CR_DSA_COPY_ABI_H__
#define __CR_DSA_COPY_ABI_H__

/* Keep the allocator layout of criu-dsa 9944cf846 without its live pipeline.
 * stream header 10416 rounded to 64, then 64 reserved 40-byte slots. */
#define DC_ARENA_BYTES (4ULL << 30)
#define DC_TASK_OFFSET (10432U + 64U * 40U)
#define DC_TASK_BYTES  (16U << 20)
#define DC_DATA_OFFSET ((DC_TASK_OFFSET + DC_TASK_BYTES + 4095U) & ~4095U)
#define DC_MAX_WQS     64U
#define DC_WINDOW      128U
#define DC_BATCH_MAX   32U
#define DC_MOVE_MAX    (128U << 10)

struct dc_task {
	u64 src_addr;
	u32 copy_len;
	u32 reserved0;
};

struct dc_header {
	u32 magic, version, flags, desc_bytes, desc_count, data_off, data_bytes, reserved[4];
};

struct dc_config {
	u32 nr_wq, move_max, batch_max, batch;
	char paths[DC_MAX_WQS][32];
};

struct dc_result {
	u64 first_submit;
	u64 build_ns, submit_ns, wait_ns, cpu_ns, prefault_ns;
	u64 copies, batches, submissions, retries, bytes, fault_resubmits;
	u32 completed, status;
};

/* One request per address space. The arena contains no process-local pointers
 * except task source addresses, interpreted only in their owning mm. */
struct dc_rpc {
	struct dc_config cfg;
	u32 cursor, first, count, offset, length, prefault, cpu, skip_timing;
	struct dc_result result;
};
#endif
