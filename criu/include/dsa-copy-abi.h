#ifndef __CR_DSA_COPY_ABI_H__
#define __CR_DSA_COPY_ABI_H__

/* Keep the allocator layout of criu-dsa 9944cf846.
 * stream header 10416 rounded to 64, then 64 reserved 40-byte slots. */
#define DC_ARENA_BYTES (4ULL << 30)
#define DC_TASK_OFFSET (10432U + 64U * 40U)
#define DC_TASK_BYTES  (16U << 20)
#define DC_DATA_OFFSET ((DC_TASK_OFFSET + DC_TASK_BYTES + 4095U) & ~4095U)
#define DC_MAX_WQS     64U
#define DC_TRACE_WQS   4U
#define DC_WINDOW      128U
#define DC_BATCH_MAX   32U
#define DC_MOVE_MAX    (128U << 10)

enum dc_copy_schedule { DC_RR, DC_BATCH_RR, DC_BATCH_BALANCED };

struct dc_task {
	u64 src_addr;
	u32 copy_len;
	u32 reserved0;
};

/* Failure before the parasite has mapped its submission resources. */
#define DC_READY_FAILED (~0ULL)

/* One release/acquire snapshot: global exclusive task end and terminal state. */
#define DC_PROGRESS_DONE   (1U << 31)
#define DC_PROGRESS_CANCEL (1U << 30)
#define DC_PROGRESS_MASK   (DC_PROGRESS_CANCEL - 1)

struct dc_header {
	u32 magic, version, flags, desc_bytes, desc_count, data_off, data_bytes, progress, reserved[3];
};

struct dc_config {
	u32 nr_wq, move_max, batch_max, batch;
	char paths[DC_MAX_WQS][32];
};

struct dc_result {
	u64 first_submit;
	u64 build_ns, submit_ns, wait_ns, cpu_ns, prefault_ns;
	u64 copies, batches, submissions, retries, bytes, fault_resubmits;
	u32 windows, batch_windows, short_windows;
	u32 copy_effective, bal_windows, bal_changed, bal_swaps;
	u64 bal_before, bal_after;
	u32 completed, status;
	u64 parasite_enter, fd_received, arena_mapped, window_begin, window_mapped;
	u64 wq_open_end[DC_TRACE_WQS], wq_map_end[DC_TRACE_WQS];
	u64 parasite_ready, capture_done, wait_host_ns, first_wait_ns, wait_count, max_wait_ns;
	int parasite_cpu;
};

/* One request per address space. The arena contains no process-local pointers
 * except task source addresses, interpreted only in their owning mm.
 * When streaming, count and length bound the output from first and offset,
 * respectively. Only dc_header.progress changes during the RPC. */
struct dc_rpc {
	struct dc_config cfg;
	u32 cursor, first, count, offset, length, prefault, cpu, skip_timing, streaming, schedule;
	struct dc_result result;
};
#endif
