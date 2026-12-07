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