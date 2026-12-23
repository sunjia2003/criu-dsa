# Shared Buffer 整页检查点

基于上游 CRIU v4.3.1（3ce556b7e）。用于持续运行应用的本地整页检查点。选页、软脏位重置、父镜像引用和恢复沿用 CRIU。硬件数据操作只有 Memory Move。可独立启用 smaps 预读和多线程页表扫描。主线程在捕获完成、应用解冻后写出镜像。

## CPU 复制到同一共享缓冲区

本机对照设置 CRIU_DSA_COPY=cpu，CRIU_DSA_BATCH 留空或为 0。
使用下文相同的镜像写入模式、4 GiB HugeTLB 缓冲区、脏页规则、目标缓冲区预分配及同步发布流程。
每个地址空间扫描完毕后，Parasite 在一次同步 RPC 内按逻辑任务顺序用单线程 REP MOVSB 复制页面。
已由主机映射的共享内存走相同复制函数。整个过程跳过 WQ 发现、设备映射和硬件提交。
CPU 与 Batch=1 互斥。CRIU_DSA_COPY=0 仍走原生管道。

结果行的 mode=cpu 表示此对照。cpu_ns 单列 CPU 复制循环时间，G、H、I 和硬件计数均为零。
prefault_ns 单列源页预触时间。私有页的预触和复制时间从 F 扣除，共享页的预触和复制时间从 J 扣除。
整个捕获区间按原有逻辑处理，主机直接复制共享页时的其余管理开销计入 J。

## 运行

两项环境变量都不设置时走原生流程。选择下表中的一行，在每一组独立的负载上运行相同的 dump 命令。只设置 CRIU_DSA_BATCH 也会启用 DSA-Copy。

| CRIU_DSA_COPY | CRIU_DSA_BATCH | 行为 |
|---|---|---|
| 0 | 不设置 | 原生搬运和冻结顺序，增加相同的同步及发布步骤 |
| cpu | 0 或不设置 | 用 CPU 将整页复制到共享缓冲区，解冻后写页 |
| 1 | 0 或不设置 | 逐条提交，整个窗口提交后再等待 |
| 1 | 1 | 批量提交，整个窗口提交后再等待。仅余一条时直接提交 |

三组都使用原生的 `--image-io-mode` 参数。默认 `writeback` 经 Linux 页缓存写出，显式指定 `direct` 时要求页镜像开启 O_DIRECT。两种模式都在解冻后同步页面文件、元数据和目录。原生管道在冻结期间写页，CPU 与 DSA 先捕获到共享缓冲区，解冻后才写页。

三组对照时，原生管道（`CRIU_DSA_COPY=0`）用 `writeback`。CPU Copy 和 DSA Copy 共用同一个写出函数，用 `direct` 从共享缓冲区写页，避免再把整批页面复制到文件的页缓存。写入仍会分块，最终仍需 `fsync`。下面以 DSA Copy 为例。

从源码根目录执行。PID 是已运行的目标进程。OUT 指向持久文件系统中已创建的实验目录。每轮使用新的镜像目录。下面的两轮分别在应用初始状态和发生变化后执行。

~~~bash
make -j6 criu
export CRIU_DSA_COPY=1 CRIU_DSA_BATCH=0
mkdir "$OUT/1" "$OUT/2"
./criu/criu dump -t "$PID" -R --track-mem --image-io-mode direct \
    -D "$OUT/1" -v2 -o dump.log > "$OUT/cp1.log"
# 让应用处理下一段输入，确认上一轮成功后再发起下一轮。
./criu/criu dump -t "$PID" -R --track-mem --image-io-mode direct \
    -D "$OUT/2" --prev-images-dir ../1 -v2 -o dump.log > "$OUT/cp2.log"
python3 test/others/dsa-copy/summary.py "$OUT/cp1.log" "$OUT/cp2.log"
~~~

保留应用本身需要的 CRIU 参数。两组采用相同的 NUMA 绑定、内存策略和输入。恢复时保留整条父链，使用原生 criu restore。比较不同组时应分别启动应用，各自从首次全量开始。

## 内存全量页副本

CPU Copy 和 DSA Copy 共用一个开关。每条独立的检查点链从全量开始，所有轮次沿用同一个布局和目录。原生管道保持关闭。

| CRIU_DSA_INMEM | 页面布局 |
|---|---|
| 不设置或 `off` | 默认关闭，同时取消 `CRIU_DSA_INMEM_DIR` |
| `sparse` | 按页映射类型、进程或共享内存 ID、VMA 边界分文件。页偏移等于地址减 VMA 起点，未保存处留洞 |
| `packed` | 所有 VMA 共用一个 `pages` 数据文件，按页映射类型、ID、地址紧密排列。中间插页时向后搬移后缀，删除时向前压紧 |

在上面的 CP1 命令之前设置环境。用执行 dump 的账号在 tmpfs 中创建私有空目录。切换布局时创建新目录并重新从 CP1 开始。

~~~bash
export CRIU_DSA_INMEM=sparse  # 单文件对照用 packed
CRIU_DSA_INMEM_DIR=$(mktemp -d /dev/shm/criu-pages.XXXXXXXX) || exit 1
export CRIU_DSA_INMEM_DIR
printf '%s\n' "$CRIU_DSA_INMEM_DIR"
~~~

该目录必须是绝对路径，仅属主可访问。每轮独占目录锁，跨进程保留 `index` 和数据文件。请预留完整页集、索引和 VMA 拆分迁移所需的 tmpfs 空间。tmpfs 可能被换出。内存副本只保留最新一轮 pagemap 覆盖的全部页，恢复仍使用原始磁盘镜像链。未引入 Compare。

- 捕获期间只另记 VMA 边界，保留原来的硬件任务合并。主线程先写出并同步磁盘镜像，发布 `inventory.img`，同步镜像目录及父目录，通过 post-dump 钩子，再串行更新内存，最后释放共享缓冲区。镜像目录应在支持持久化的文件系统上。若上层另有必须先发布的版本记录，需要在 post-dump 钩子内完成该记录的强制同步与发布。CRIU 返回后上层才执行的操作在内存更新之后。
- 本轮实页从共享缓冲区写入。父引用页按上一代标识和实际地址覆盖范围查找，缺失时报错。稀疏布局在同基址尾部增长或缩小且不涉及其他归属时复用原文件，拆分和合并时迁移必要的父页。紧排布局把同轮的插入和删除合并计算，每段存续页最多移动一次，再写入本轮实页。
- 磁盘或钩子失败时，保留原内存副本。内存更新失败时，保留已发布的磁盘镜像，dump 报错并使增量依据失效。写数据前移除旧索引，成功才将 `index.next` 改名为 `index`。发生失败或异常退出后，若留下 `index.next` 或目录不可用，请换私有空目录并重新全量。不要把缺失的内存页面当作零页。
- 成功时输出 `DSA_INMEM`。单调时钟纳秒值满足 `disk_published_ns ≤ begin_ns ≤ end_ns`，`update_ns` 是内存阶段时长。完整分段计时时这段已计入 M。实验总处理时间仍需单独配对请求和强制同步后的版本发布事件。`bytes = present + parent`，`inserted` 和 `removed` 只统计覆盖集合变化，`moved` 只统计布局调整搬移的旧字节，单位均为字节。

### 本机功能验证

在新工作树执行下列命令。`TMPDIR` 应支持 Direct I/O，测试仅在新建的临时目录读写。主机测试使用构造的捕获数据并注入同步失败，覆盖磁盘发布至内存更新，无需 DSA 设备。真实设备上的进程捕获和恢复需另外验证。

~~~bash
make -j6 criu V=1 > build.log 2>&1
python3 -B test/others/dsa-copy/inmem.py
python3 -B test/others/dsa-copy/inmem-host.py build.log
~~~

## smaps 预读与网络采集并行

串行基线标签为 `shared-buffer-baseline`。在同一构建上用 `CRIU_DSA_SMAPS_PREFETCH=0`（默认）或 `1` 比较关闭和开启。适用于 CPU Copy、DSA 单条和批量的全量及增量 dump。原生管道要求关闭。开关值非法、读取失败或缓存没有被完整消费时，本轮报错。

开启后，应用冻结期间主线程采集网络状态，一个工作线程依次读取存活进程的 `/proc/<pid>/smaps`。主线程首次解析 VMA 前等待整棵进程树读完，随后按原顺序解析、建链并注入 Parasite。源页 Prefault 和脏页扫描均保持原逻辑。

预读线程默认继承主线程的 CPU 亲和性。若主线程只允许使用一个 CPU，可用 `CRIU_DSA_SMAPS_PREFETCH_CPU` 显式指定另一个可用 CPU。关闭时取消设置该变量。以下命令沿用上面的运行参数，使用新的镜像目录。

~~~bash
CRIU_DSA_COPY=cpu CRIU_DSA_SMAPS_PREFETCH=1 CRIU_DSA_SMAPS_PREFETCH_CPU=6 \
    taskset -c 1 ./criu/criu dump -t "$PID" -R --track-mem --image-io-mode direct \
    -D "$OUT/on" -v2 -o dump.log > "$OUT/on.log"
python3 test/others/dsa-copy/summary.py --expect-smaps-prefetch 1 "$OUT/on.log"
~~~

逐轮从 `DSA_COPY_RESULT` 核对 `smaps_prefetch`。开启时，`smaps_used` 应等于存活进程数 `smaps_targets`，且 `smaps_bytes` 大于零。`smaps_cpu` 是读取开始时的 CPU，关闭时为 -1。汇总按开关分组，历史记录缺失时标为未知。指定预期开关后，缺失或不符会导致校验失败。

`smaps_read_ns` 和 `smaps_net_ns` 分别为读线程工作和网络采集的墙钟区间长度。`smaps_overlap_ns` 是两个区间的交集，可能为零。`smaps_wait_ns` 是主线程等待回收读线程的耗时。这些时间都已包含在冻结时间中。开启后阶段 C 仅覆盖主线程收集 VMA 的区间，包含剩余等待和解析，不能代表全部读取开销。

## 并行生成脏页任务

CPU Copy 和 DSA Copy 共用下列开关。原生管道保持串行。

| 环境变量 | 配置 |
|---|---|
| `CRIU_DSA_HOST_SCAN` | 0 或不设置为串行，1 为并行 |
| `CRIU_DSA_HOST_SCAN_THREADS` | 仅在开启时设置，1–8，默认 2，不含主线程 |
| `CRIU_DSA_HOST_SCAN_WORKER_CPUS` | 仅在开启时设置，按工作线程顺序列出互不重复的逻辑 CPU，如 `6,7`。省略时继承的亲和性至少应允许相应数量的逻辑 CPU。 |

双开与双关对照使用同一构建。以下示例中的 CPU 6 先预读 smaps，预读线程结束后可供扫描线程使用。

~~~bash
# DSA 单条，两项开启，使用默认两个扫描线程
export CRIU_DSA_COPY=1 CRIU_DSA_BATCH=0
export CRIU_DSA_SMAPS_PREFETCH=1 CRIU_DSA_SMAPS_PREFETCH_CPU=6
export CRIU_DSA_HOST_SCAN=1 CRIU_DSA_HOST_SCAN_WORKER_CPUS=6,7
unset CRIU_DSA_HOST_SCAN_THREADS
# 按上文命令执行 dump 并校验每份输出
python3 test/others/dsa-copy/summary.py --expect-smaps-prefetch 1 --expect-scan-workers 2 "$OUT/on.log"

# 两项关闭
export CRIU_DSA_SMAPS_PREFETCH=0 CRIU_DSA_HOST_SCAN=0
unset CRIU_DSA_SMAPS_PREFETCH_CPU CRIU_DSA_HOST_SCAN_WORKER_CPUS CRIU_DSA_HOST_SCAN_THREADS
~~~

普通、可读的匿名私有映射达到 512 页时进入并行扫描。主线程按映射页数除以 worker 数向上取整来分块，每块最多 16,384 页（4 KiB 页下为 64 MiB）。较小的映射和其他不适用的映射沿用串行路径。每个工作线程用独立的 pagemap 缓存识别待复制页和父代页，并合并本块的连续区间。主线程按地址顺序接收结果、跨块合并并分配目标偏移。R1 在遇到适用映射时建池。R2 在符合条件的增量检查点先启动第二个扫描线程，读取直接父镜像提示范围内的本轮页表，进入原扫描阶段再复用线程池。

`-v2` 下逐轮输出 `DSA_SCAN_WORKER`，按线程编号汇总各地址空间的处理块数、覆盖页数、复制页、父代页、局部区间数和启动时 CPU。跨池 CPU 不一致时记录 -1。覆盖页数含跳过的空洞。结果行中的 `scan_workers` 是每池请求数，`scan_started` 是各池实际创建总数，`scan_active` 是真正处理过块的线程编号数。`scan_serial_pages` 记录串行扫描的私有页地址范围。启动线程或预扫覆盖本身都不代表实际复用。

R2 在目标进程树冻结后启动预扫，在注入前停止。预扫只公布完整扫描块。最终映射信息、父镜像和线程状态满足复用条件的块由分类器直接消费，未覆盖或未通过验证的块重新扫描。

## 私有页扫描与 DSA 搬运重叠

`CRIU_DSA_PIPELINE=0`（默认）在扫描完成后捕获。`CRIU_DSA_PIPELINE=1` 在 DSA 单条提交和 Host 并行扫描同时启用时，允许私有页提前搬运。原生管道、CPU Copy、Batch 和 Host 端共享内存保持原路径。

主线程按地址顺序接收已验证的扫描块。每当未发布实页达到 128 个任务或 `128 × move_max` 字节（上限为 16 MiB），就发布完整块。每个地址空间只发一次 RPC 和一个缓冲区 FD。发布后的任务保持不变，跨边界的连续页仍可合并为一条 pagemap 记录。全量按领取的任务分批预触，增量跳过私有页预触。扫描结束时发布余量及 DONE，回收线程，等待 RPC 返回并核对完成量。出错时取消并收口，禁止重跑同一次捕获。未达到门槛的地址空间仍走串行。

模式 2（`CRIU_DSA_PIPELINE=2`）在同一私有地址空间的正式扫描前发送一次 RPC 和共享缓冲区 FD。Parasite 映射 arena、窗口和工作队列后通知 Host。Host 观察到就绪才开始扫描，按原门槛发布任务。未达门槛的尾批随 DONE 发布，零实页只发 DONE。启用条件、全量预触和落盘顺序同模式 1。

比较两种流水线时使用 `rpc_sync_end - private_begin`。初始化从 `rpc_start` 到 `parasite_ready`，按派发、FD 接收、arena、窗口、各个 WQ 的打开与映射分段。Host 的 `call_end` 与 `fd_sent` 单独报告，可能与对端操作重叠。`first_wait_ns` 是 `wait_host_ns` 中首次等任务或 DONE 的部分。

固定计时模式下，`-v2` 为每个私有地址空间输出一行 `DSA_PIPELINE`。`requested` 表示请求值，`active` 表示是否启动，`reason` 记录实际分支。首提早于扫描结束且 `blocks_after_start > 0` 才有后续扫描块可重叠。首提记录首次尝试，`capture_done` 记录最后一批搬运完成。Host 的同步等待为 `rpc_sync_end - sync_begin`，Parasite 等待主线程发布的空闲时间为 `wait_host_ns`。两条时间线可能重叠。冻结时长仍按 `thaw - frozen` 计算。

## 增量检查点如何引用父代

三组在写出增量镜像时只用直接父代的 pagemap 核对地址范围。比如 CP3 引用 CP2 的一页，即使 CP2 的该条目又引用 CP1，CP2 的条目也足以证明该地址有记录。保存 CP3 时无需再解析 CP1 的 pagemap，也无需探读父代的页面数据。原生组在冻结内检查，两个 Copy 组在解冻后检查。

已发布的整条父链必须保留。保存 CP3 时不会核验 CP1 是否仍然完好。恢复时仍沿 CP3、CP2、CP1 逐代查找实际数据。未启用这三种对照模式的普通 CRIU 以及自动去重路径保留原有逻辑。

## 执行顺序

1. 冻结前发现同时支持 Memory Move 和 Batch 的共享用户 WQ。按设备内队列序号、设备编号交错排列。两组使用同一筛选规则。主机及目标进程都必须能打开这些设备，目标地址空间自行建立 WQ 映射。
2. 本地使用 4 GiB 的 1 GiB HugeTLB memfd，按 MAP_SHARED 和 MAP_POPULATE 映射。外部分配沿用 daemon_memfd 数据、所有者和租约 FD，包括 CRIU_DSA_ARENA_FD、OWNER_FD、LOCK_FD、BACKEND、SIZE、ID、TASK、GENERATION 和可选 EPOCH，均使用 CRIU_DSA_ARENA_ 前缀。CRIU_DSA_REQUIRE_ARENA=1 要求复用外部缓冲区。日志记录分配方式、布局和可读的 NUMA 映射。
3. 为头部及 64 个槽位预留空间，接着是 16 MiB 的任务区，页面区按 4 KiB 对齐。末尾保留 4 KiB、8 MiB 和默认 88 MiB 元数据空间。CRIU_DSA_FG_META_REGION_BYTES 只调整预留量。容量不足直接报错。
4. 冻结后按原生条件选页，每 512 次扫描决策集中生成区间。PE_PARENT 只占页映射条目。相邻且属性兼容的 PE_PRESENT 页合并成任务。每个私有地址空间使用一次 RPC，默认扫描完后发起，开启流水线时可提前发起。CRIU 已经映射的共享内存由主机用同一提交器同步处理。独立辅助进程中无法保留的共享内存计划会报错。
5. 每窗口至多 128 个 Copy WD，单条至多 128 KiB，每批至多 32 条，传输和批量上限取所有可用 WQ 的共同限制。构建完本窗口再提交。仅当提交成功时推进轮询游标，跨窗口、跨地址空间延续。忙时在原队列重试，按窗口检查超时。逐条核对完成状态、批内完成数和总长度。
6. 全部捕获及必要进程状态采集完成后解冻。主线程按页映射顺序从缓冲区写 pages 文件，核对实际 I/O 模式，处理短写并执行 fsync。仅 direct 模式查询 STATX_DIOALIGN 并检查每次写入的对齐。页映射、其余镜像、stats-dump 与目录也同步。最后以原子更名发布 inventory.img，完成目录同步后才登记成功。使用本地支持同步语义的存储。禁用压缩、流式输出、去重、懒迁移和 page server。
7. /run/criu-dsa-copy.PID 用于互斥并记录上一次成功发布的进程和镜像标识。开始新一轮时使旧标识失效。磁盘发布或 post-dump 钩子失败时撤销本轮 inventory，不能用它作父镜像。若请求的父镜像与有效标识不符，本轮删除新目录中的父链接并强制全量，输出 fallback=1。避免其他工具同时重置目标的软脏位。恢复不依赖该运行时文件。

## 缺页处理

CPU Copy 与 DSA Copy 使用相同的源页预触策略。全量时预读待复制的私有页，增量时跳过私有页预触。Host 新映射的共享内存每轮都预触。每个待预触的 4 KiB 页读取一个字节。目标缓冲区仍使用 MAP_POPULATE。

只对 Memory Move 返回的 `PAGE_FAULT_NOBOF` 恢复。校验操作数、地址和完成字节数，读触源页或原值写触目标页，随后只重提未完成的后缀。Batch 检查每个子项，成功项不重发，剩一个子项时单独提交。地址无效、同一页反复无进展或超过重试上限时本轮失败。

`copy_wd` 包含后缀描述符，减去 `fault_resubmits` 得到原始 Copy WD 数。`submissions` 是 WQ 接受的提交次数，`retries` 仅计队列忙。缺页检查、触页和准备后缀计入当前窗口 I，后续提交轮次继续累计 G、H、I。

## 计时核对

DSA Copy 开启 Host 扫描时，R1 和 R2 先输出 `DSA_SCAN_EDGES`，再以 `DSA_COPY_RESULT` 结束。R2 还在各线程计数前输出 `DSA_SCAN_EARLY`。汇总脚本分开统计这些格式。固定边界使用单调时钟纳秒值，冻结取 `thaw - frozen`，原 D 入口至任务就绪取 `ready - entry`。首次提交前为 `submit`。复用页数看 `reused`，它和 `rescan` 之和应等于 `scan_pages`。复用页中可以同时有本轮复制页和父代引用页。

`phase_timing=0` 时没有逐阶段计时，`prefault` 记录是否启用预触。不能从该日志推算 A–M、独立预触耗时或总处理时间。实验总处理时间需要实验端的请求和同步发布事件。

以下分段表适用于带完整计时的旧版或关闭固定边界的路径。成功时输出 DSA_COPY_RESULT 与 DSA_COPY_NS。原生同步对照输出 DSA_NATIVE_NS，保留原生冻结期间的页面写入。统计从 cr_dump_tasks 入口开始，到本轮发布及资源释放完毕、输出计时之前结束。外部调度与 CDP 发布耗时单独记录。

| 阶段 | 范围 |
|---|---|
| A | 请求开始至 TIME_FROZEN 起点，含设备发现、缓冲区准备和停进程 |
| B、C | 非内存上下文采集、VMA 收集 |
| D、E | 扫描并选择页面、生成逻辑区间与任务 |
| F | 同步 RPC 扣除源页预触和复制（G、H、I 或 CPU 复制），含映射及清理 |
| prefault_ns | 源页预触循环，从首次读页前到所有源页预读结束。按地址空间累计 |
| G、H、I | 构建窗口、提交及重试、最后一次提交后等待与检查 |
| J | 其余冻结操作，含权限与脏页重置、主机共享映射管理和解冻 |
| K、L | pages 写入及同步、解冻后的元数据写入及同步 |
| M | 其余解冻后操作，含文件关闭、目录同步、发布、可选内存副本更新及释放缓冲区 |

按 CLOCK_MONOTONIC 累计纳秒。每轮独立校验 freeze 等于 B 至 J 之和加上 cpu_ns 和 prefault_ns，total 等于 A 加 freeze 再加 K 至 M，两项差值应为零。native_frozen_us 来自原生 TIME_FROZEN 的微秒计时。thaw_to_publish 截止到发布，K+L+M 还包含随后的清理。

汇总脚本按配置区分首次全量、增量和回退全量，输出均值。C+D 表示 VMA 收集和定位脏页。E+G 表示从选页到构建 WD 的准备。H+I 表示提交到检查完成的墙钟时间，硬件可能已在 H 执行。K/total 表示整页写入及其同步占比，包含元数据时用 (K+L)/total。

## 提交器自测

下面的独立测试用可控的完成记录覆盖单条、尾批、跨窗口轮询、重试、超时和错误。生产程序没有软件搬运回退。

~~~bash
cc -std=gnu11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined \
    -iquote criu/include test/others/dsa-copy/engine.c -o /tmp/dsa-copy-test
/tmp/dsa-copy-test
cc -O2 -Wall -Werror -iquote criu/include test/others/dsa-copy/pipeline-engine.c -o /tmp/dsa-pipeline-test
/tmp/dsa-pipeline-test
python3 -B test/others/dsa-copy/test_pipeline.py
~~~


## 扫描自测

在 x86-64 上先构建 `make criu`。以下命令在仓库根目录执行，使用合成页表，保留实际分块、线程交接和有序合并。无需 DSA 或大页。

~~~bash
out=$(mktemp -d)
for t in scan blocks; do
  cc -O1 -g -Wall -Werror -D_GNU_SOURCE -DCONFIG_X86_64 -DCONFIG_COMPAT -D_FILE_OFFSET_BITS=64 -D_LARGEFILE64_SOURCE \
    -iquote include -I compel/include/uapi -iquote criu/include -iquote images -iquote criu/arch/x86/include -iquote . \
    -I/usr/include/libnl3 -ffunction-sections -fdata-sections -Wl,--gc-sections -pthread -no-pie \
    test/others/dsa-copy/"$t".c -o "$out/$t" || exit 1
  timeout 30 "$out/$t" || exit 1
done
~~~

`scan` 检查空区间、短扫描、缓存使用和取消。第二块尚未完整读取时中断，验证首块复用、次块补扫及最终页数。`blocks` 核对跨 64 MiB 边界的每页分类和最终复制任务，另以独立的栈指针页号预期检查 lazy 标志。

### CDP 常驻内存副本

CDP 使用 `CDP_DSA_CRIU_BIN` 指向同一份 4.3.1 可执行文件。用户沿用
`CRIU_DSA_INMEM=packed|sparse` 和每条链独占的空 tmpfs 目录。
CDP 按任务启动一个 `criu dsa-memory-service`，两端的
`dsa-memory-service.h` 必须相同。服务启动时锁定目录，映射一次 arena。
命令行直调 dump 继续使用上面的独立写入方式。服务开关和控制 FD 只由 CDP 传递。

解冻后，dump 在 arena 尾部预留的元数据区写入覆盖范围和写入范围，
按原流程写磁盘并发布 inventory。父引用只占覆盖范围。dump 成功退出后，
CDP 检查实际全量或增量、父代和租约信息，执行任务钩子和磁盘版本提交。
只有磁盘版本发布成功后才发送一次 APPLY。服务用 CPU 更新文件映射并发布
`index`，回复 DONE。CDP 收到成功回复后归还租约。更新失败时保留磁盘提交，
终止该链，等待服务退出后释放租约。下一条链使用空目录并从全量开始。

服务跨轮保留有效视图及数据文件的 FD 和映射。Packed 增长时预分配，
只移动不会被本轮写入覆盖的旧字节。Sparse 按需分配，在 VMA 真实分合时
迁移仍需继承的字节。两组共用字节区间写入入口，当前只产生连续整页写入。
文件打开和映射计数只包括数据文件。索引单独统计。服务的缺页数和 CPU 时间
取自处理该轮请求的线程。CDP 事件中的磁盘发布和全部完成分别用于计算总
处理时间和全部完成时间。CRIU 的 M 段截至 dump 返回前，不含服务更新。
恢复继续使用磁盘镜像链。

### 常驻服务的伸缩和首次写入

常驻服务使用协议 26。在启动 CDP 守护进程前设置以下变量，整条链沿用
同一组策略。省略变量时保留原行为。独立 dump 路径不读取这两个开关。

| 环境变量 | 默认值 | 可选值 |
|---|---|---|
| CRIU_DSA_RESIZE | `rebuild` 伸缩时重建映射 | `mremap` 同文件伸缩时优先保留映射 |
| CRIU_DSA_FIRST_WRITE | `memcpy` 写入共享映射 | `pwrite` 只切换首次建库的数据写入 |

mremap 允许搬址。因内存资源不足而无法伸缩时，服务记录错误码并重建映射。
新文件、真实 VMA 分合仍走原处理路径。两种首次写入均建立普通共享映射，
不预触页面。后续更新使用 memcpy。DONE 的 resize_mode、first_write_mode、
write_mode 分别记录伸缩策略、首次写入策略与本次实际方法，1 表示可选值。

resident 且启用固定扫描边界的 dump 在解冻后输出 DSA_PRE_SCAN 和
DSA_POST_THAW。前者只记录首个私有扫描入口前的主线程边界及并行读取信息，
条件路径未执行时相应时点为 0。后者分解描述生成、页写出与文件同步。
主线程耗时和并发读取时间有重叠。服务的计划、准备、布局、写入和其余
五组缺页/CPU 计数相互排斥，写入缺页还可能来自读取源缓冲区。
