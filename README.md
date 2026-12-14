# Complete format
[Lab3_report](https://hackmd.io/@V8zl_vkLSTWTJBBMtMS4ag/ry6V3Akl7e)

# Introduction
**Lab doc:** [Programming a Running Kernel with eBPF](https://hackmd.io/@DDK/SyWiNlUy7x)
**Reference:** [What is eBPF](https://ebpf.io/what-is-ebpf/)

**eBPF:** 讓 user 可以在不修改 Linux source code 或者寫 kernel module 的情況下，把自訂的程式安全執行在 kernel 中。
:::info
kernel 操作權限依舊受限制，所以通常較適合作為監控、追蹤、網路處理、安全防護。
:::

**Hook:** 觸發 eBPF program 的觸發點 (幫執行到此位置或發生特定事件時執行)

## eBPF 運作
![image](https://hackmd.io/_uploads/B1AL601l7e.png)
**verifier**(kernel) 會檢查程式是否符合安全限制 (ex: memory access)

**JIT compiler** 編譯完之後，會將程式 mount 到指定的執行點，相關事件發生後，執行 eBPF program

# Part 1: Observing Context Switches
![mermaid-diagram](https://hackmd.io/_uploads/r1_T14Elme.png)

## 1-1. Print the switches of a target program
1. 當發生 context switch 時，啟用 `handle_sched_switch()` function，使用 `bpf_probe_read_kernel_str()` 將 `ctx->prev_comm` 以及 `ctx->next_comm` 讀出來

2. 用 `bpf_strncmp()` 比對 switch in 或 switch out 的 process name 是否與 要監控的 target process (`target_comm`) 相同

3. 若相同，使用 `bpf_printk` 列印出
`switch: <prev_comm>(<prev_pid>) -> <next_comm>(<next_pid>)`

## 1-2. Count how many times each PID is switched in
```c
struct switch_info {
	char comm[16];
	u64 count;
};

/* 定義 map 的規格: */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);                  /* next_pid */
	__type(value, struct switch_info);
} switch_count SEC(".maps");
```

`BPF_MAP_TYPE_HASH`: 	使用 Hash Map
`max_entries = 10240`: 	最多存放 10240 筆
`key = u32`: 	Key 是 PID
`value = switch_info`: Value 包含 comm 和 count

1. 使用 `bpf_map_lookup_elem()`，到 bpf map 裡面找是否當前 `next_pid` 存在

2. 當前 `next_pid` 是否存在 bpf map:
* **Exist:** count 加 1
    * 使用 `__sync_fetch_and_add` 將 count 加 1 (因為要防止 race condition，即多個 process 同時使用)。
    * 以及 用 `__builtin_memcpy` update process name，確認此 switch in 的 process name 已是最新 (因為process name 可能隨時改變)

* **Not Exist:** 增加一個 new entry
    * 先為 new entry 宣告一個 `switch_info`，將其 process name (`new_info.comm`) 更新成當前遇到的 process name，以及設定 count 為 1
    * 使用 `bpf_map_update_elem()` 並設定，當 bpf map 裡面不存在當前 `next_pid` 時，才新增 new entry
        :::warning
        因為可能兩個 process 都發現 `next_pid` 不存在 bpf map，但只有一個可以執行 `bpf_map_update_elem()` 而導致除了第一個以外的 count 都沒算到，所以若 `bpf_map_update_elem()` 執行失敗，再重複到 bpf map 找一次 (即重新執行 `next_pid` 存在時的 code)
        :::
:::info 
**Reference:**
* [eunomia eBPF tutorial, lessons 1–4](https://eunomia.dev/tutorials/)
* [eBPF Docs: Helper functions](https://docs.ebpf.io/linux/helper-function/)
:::

# Part 2: Locking a File's Contents with eBPF
## 目標
透過 eBPF 監控指定檔案的開啟與讀取，未輸入正確密語的使用者只能讀取指定的替代內容，輸入正確密語後則可正常讀取原始檔案。

## Function

**Argument format:** 
```bash 
sudo cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_[openat|read|write]/format
```
```bash 
sudo bpftrace -lv 'tracepoint:syscalls:sys_enter_[openat|read|write]'
```
---
### `handle_openat_enter()`
**觸發時機:** 
* user 使用 `open(<filename>)` => kernel 開檔案前

**目的:**
* 確認要開的檔案是否是 locked file，如果是，把這個 process 的 PID 記錄下來，標記此 process 要開啟 locked file

**Arguments:**
* `ctx->args[1]`: user input filename
* `locked_filename`: filename of the locked file
* `bpf_map_update_elem(&map_fds, &pid_tgid, &temp_fd, BPF_ANY)`: 把 PID 紀錄到 `map_fds` (真正的 fd `handle_openat_exit()` 會填寫)

:::info
Read the path argument (ctx->args[1], a user-space pointer) and compare it against `locked_filename`, byte-by-byte. 

If it is NOT the locked file (i.e. filename mismatched), return 0.

If it IS the locked file, create an temporary entry in map_fds keyed by the current pid_tgid.
:::

---
### `handle_openat_exit()`
**觸發時機:** user 使用 `open(<filename>)` => kernel 開檔案後

**目的:** 
* 用 PID 查 `map_fds`，如果目前執行 `open()` 的 process 想要開啟 locked file，就把真正的 fd (file descriptor) 存到 `map_fds`，以替換剛剛的 `temp_fd`

**Arguments:**
* `ctx->ret`: 真正的 fd

:::info
If this caller's pid_tgid is in map_fds as an temporary entry  (i.e. it just opened the locked file), store the returned file descriptor (ctx->ret) as the map value.
Otherwise return 0.
:::

---

### `handle_read_enter()`
**觸發時機:** user 使用 `read(<filename>)` => 進入 kernel 前

**目的:**
* 先到 `map_fds` 確認此 process 想要讀的是否是 locked file ，若是，再用 UID 到 `map_whitelist_uid` 確認此使用者是否在白名單內，以確定是否要 mask 檔案的內容

    => 確認要讀的是 locked file 之後，把此 process 的 PID 以及 buffer address 紀錄到 `map_buff_addrs`

**Arguments:**
* `ctx->args[0]`: user input fd
* `locked_fd`: 從 `map_fds` 找出來的 locked fd
* `ctx->args[1]`: user input read buffer address (要寫入文字到 buffer 給 user 看)

:::info
Decide whether this read() should be masked, and if so record buffer address.
1. Look up the caller's locked fd in map_fds; if absent, return 0.
2. If the caller's UID is in map_whitelist_uid, return 0.
3. Only act when the read()'s fd is the locked fd.
4. Save the read buffer address in map_buff_addrs keyed by pid_tgid
:::

---

### `handle_read_exit()`
**觸發時機:** user 使用 `read(<filename>)` => `read()` 執行完後

**目的:**
* 用 PID 查 `map_buff_addrs`，以確認是否要 mask 內容，若要，把 payload (要 mask 成的文字) 寫到 user buffer (利用 `map_buff_addrs` 取得的 buffer address)，最後發出 `EVENT_BLOCK_READ` event

    => 做完之後把在 `map_buff_addrs` 裡面關於此 process 的 entry 刪除

**Arguments:**
* `ctx->ret`: 實際讀取到的 byte 數量
* `payload`: 要替換成為的文字

:::info
1. Look up this pid_tgid in map_buff_addrs; if absent, return 0.
Remove the entry once used, so later reads are not matched again.

2. Read ctx->ret once; if it is <= 0, return 0.

3. Rewrite the first payload_len bytes of read buffer with `payload` and set the rest of bytes to NUL.
(Note: It is guaranteed that payload_len <= ctx->ret <= max_payload_len.)

4. Write it back with bpf_probe_write_user. Only ever write as many bytes as the read() returned.
(hint: To write, using bpf_probe_write_user. For the len parameter you may need to explicitly clamp the value into [1, max_payload_len] in order to satisfy the verifier.)

5. Emit an EVENT_BLOCK_READ event on `rb`.
:::

---

### `handle_write_enter()`
**觸發時機:** user 使用 `write(<filename>)` => 進入 kernel 前

**目的:**
* 先確認是否是用 `echo` 或 `bash` 指令傳入 password，若是，再確認 password 是否正確，若是，把此 caller 的 UID 加入白名單，最後發出 `EVENT_WHITELIST` event

**Arguments:**
* `unlock_passwd`: 正確密碼
* `ctx->args[1]`: user input password

:::info
Detect the unlock passphrase being written by `echo`.
1. If unlock_passwd_len <= 0, return 0.
2. Restrict to writes coming from `echo` or the `bash` builtin:
(hint: using bpf_get_current_comm and require it to be "echo" or "bash".)
3. Read the write payload and compare its first unlock_passwd_len bytes against `unlock_passwd`.
4. When match, add the caller's UID to map_whitelist_uid, then emit an EVENT_WHITELIST event on the `rb` ring buffer 
(see struct event in filelocker.h).
:::

---

### `handle_close_enter()`
**觸發時機:** user 使用 `close(<filename>)` => 進入 kernel 前

**目的:**
* 若尚有在 track 這個 process 的資料存在，將其刪除 (from `map_fds` & `map_buff_addrs`)

    => 停止追蹤此 process 對於檔案操作的紀錄

**Arguments:**
* `ctx->args[0]`: 準備要關閉的 fd

:::info
If this pid_tgid is one we were tracking (present in map_fds) and the fd being closed (ctx->args[0]) is the recorded locked fd, delete its entries from map_fds and map_buff_addrs to clean up. 
Otherwise, return 0 (closing an unrelated fd must not drop the lock).
:::

---
# Part 3: MLFQ Scheduler with sched_ext

## Struct
```C
/* per-task data */
struct task_ctx {
	u32 level;
	u64 gen;	/* boost_gen when this task was last updated */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/* statistics, read by the loader */
enum mlfq_stat_idx {
	MLFQ_STAT_ENQ0,		/* enqueued at level 0 */
	MLFQ_STAT_ENQ1,		/* enqueued at level 1 */
	MLFQ_STAT_ENQ2,		/* enqueued at level 2 */
	MLFQ_STAT_DEMOTE,	/* demotions */
	MLFQ_STAT_BOOST,	/* boosts */
	MLFQ_NR_STATS,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, MLFQ_NR_STATS);
} stats SEC(".maps");
```

## Function
六個 function TODO:
* `mlfq_init`: 使用 `scx_bpf_create_dsq(dsq, -1)` 可以建立一個 dispatch queue (dsq) (參數裡面的 dsq 是 level)

* `mlfq_init_task`: 建立 task 的 context (`task_ctx`)，使用 `bpf_task_storage_get(&task_ctx_stor, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE)`)

* `mlfq_enqueue`: 將 task 依照該 task context 裡面 maintain 的 level，enqueue 到該 level，並改與該層的 time slice (使用 `scx_bpf_dsq_insert(p, level, slice_ns[level], enq_flags)`)

* `mlfq_dispatch`: 從 level 0 開始，尋找 task，使用 `scx_bpf_dsq_move_to_local(dsq)` 分派給 CPU 執行

* `mlfq_stopping`: time out 或者 task 自願放掉 CPU 的時候觸發，將剩餘 time slice = 0 (用完所有時間)的 task 降級 

* `maybe_boost(void)`: 每隔一個固定時間，將所有 task 重新拉回 level 0 (避免 task starvation)。 此 function 將所有 task 拉回 level 0，並給予 level 0 的 time slice
    * 用 `bpf_for_each()` trace 一個 queue 裡面的所有 task
    * 用 `lookup_task_ctx(p)` 找到 task 的 context，並以 pointer 指向該位址
    * 用 `scx_bpf_dsq_move_set_slice(BPF_FOR_EACH_ITER, slice_ns[0])` 把每個 task 的 time slice 設定為 level 0 的 time slice
    * 用 `scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, 0, 0)` 把每個 task 拉回 level 0 的 queue

---
# Challanges
## Challange-1:
**For Part-2:**
在實作 `handle_openat_exit()` 時，原本只判斷目前的 `pid_tgid` 是否存在於 `map_fds`，若存在就更新 fd (放入真正的 fd)。
```C
if (fd_ptr) {
    unsigned int fd = ctx->ret;
    bpf_map_update_elem(&map_fds, &pid_tgid, &fd, BPF_ANY);
}
```

然而，`handle_openat_exit()` 在每次 `open()` 結束時都會被觸發。因此，當同一個 Process 開啟鎖定檔案（fd = 3）後，又開啟其他檔案（fd = 4），原本記錄的 fd 就會被覆蓋成 4，導致鎖定檔案未被正確遮蔽，反而修改了其他檔案的讀取內容。

---
### Solution:
為了解決這個問題，在 `handle_openat_enter()` 中使用 -1 作為暫時值，表示目前正在等待取得鎖定檔案的 fd。
```C
unsigned int temp_fd = (unsigned int)-1;
bpf_map_update_elem(&map_fds, &pid_tgid, &temp_fd, BPF_ANY);
```

接著修改 `handle_openat_exit()` 的判斷條件：
```C
if (fd_ptr && *fd_ptr == (unsigned int)-1) {
    unsigned int fd = ctx->ret;
    bpf_map_update_elem(&map_fds, &pid_tgid, &fd, BPF_ANY);
}
```

如此一來，只有尚未取得 fd 的紀錄才會被更新。
		
|操作| 修改前的 Map Value (被覆蓋) | 修改後的 Map Value |
| ---------------------- | -------- | -------- |
| 開啟鎖定檔案（fd = 3)|3|3|
| 開啟其他檔案（fd = 4）|4|3|
| 開啟其他檔案（fd = 5）|5|3|

透過這個方法，可以區分「等待取得 fd」與「已記錄 fd」兩種狀態，避免鎖定檔案的 fd 被後續開啟的其他檔案覆蓋。

---

## Challange-2:
**For Part-1:**
不了解 bpf helper 的功能以及操作以及跟 struct 的互動 

:::spoiler Example
```C
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);                  /* next_pid */
	__type(value, struct switch_info);
} switch_count SEC(".maps"); 

bpf_map_lookup_elem(&switch_count, &next_pid);
```
:::

---
### Solution:
透過 [eunomia eBPF tutorial](https://eunomia.dev/tutorials/)、[eBPF Docs: Helper functions](https://docs.ebpf.io/linux/helper-function/)、LLM，得知相互關係以及個別 function 的操作關係

---

## Challange-3:
**For Part-3:**
不了解 bpf 中，對於 queue、task 的 function 操作

---
### Solution:
透過以下 reference，trace kernel code，熟悉個別 function 的使用與操作。

:::info

**Reference:**
* [`struct sched_ext_ops`](https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext_internal.h#L267): every callback, with a comment on when the kernel calls it
* [`include/scx/common.bpf.h`](https://elixir.bootlin.com/linux/v6.18/source/tools/sched_ext/include/scx/common.bpf.h): the kfuncs you can call (`scx_bpf_*`)
* [`tools/sched_ext/scx_qmap.bpf.c`](https://elixir.bootlin.com/linux/v6.18/source/tools/sched_ext/scx_qmap.bpf.c): a larger example with task storage and moving tasks between DSQs
* [eBPF Docs: Helper functions](https://docs.ebpf.io/linux/helper-function/)
:::