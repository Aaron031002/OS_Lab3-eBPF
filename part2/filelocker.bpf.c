// SPDX-License-Identifier: BSD-3-Clause
//
// filelocker BPF program (OS HW3, Part 2).
// Based on the "bad-bpf" project by pathtofile (BSD-3-Clause):
//   https://github.com/pathtofile/bad-bpf
//
// DISCLAIMER: Provided for educational purposes only, to demonstrate how eBPF
// can observe and tamper with user-space I/O. Run it only inside this course's
// sandboxed guest.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "filelocker.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ========================================================================
 * Everything below the maps and globals is yours to write. Fill in each TODO.
 *
 * Big picture: when any process opens the locked file, replace what its
 * read() returns with a fixed payload, UNLESS the caller's UID has unlocked
 * the file by writing the passphrase. 
 * ===================================================================== */

/* ------------------------------------------------------------------ maps */

// Ringbuffer map to pass event messages from the kernel to user space.
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// Per-caller (pid_tgid) -> file descriptor returned by openat() for the
// locked file. Written across the openat enter/exit pair.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, size_t);
  __type(value, unsigned int);
} map_fds SEC(".maps");

// Per-caller (pid_tgid) -> user-space buffer address passed to read().
// Written on read enter, consumed on read exit.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, size_t);
  __type(value, long unsigned int);
} map_buff_addrs SEC(".maps");

// UID -> whitelisted flag. A UID present here has unlocked the file and its
// reads are left untouched.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, int);
  __type(value, unsigned short);
} map_whitelist_uid SEC(".maps");

/* --------------------------------------------------------------- globals */

// Payload shown instead of the real file contents.
const volatile int payload_len = 0;
const volatile char payload[max_payload_len];

// Name of the file to lock (compared against the openat() path argument).
const volatile int locked_filename_len = 0;
const volatile char locked_filename[max_locked_filename_len];

// Passphrase that unlocks the file for the calling UID.
const volatile int unlock_passwd_len = 0;
const volatile char unlock_passwd[max_unlock_passwd_len];

/* ----------------------------------------------------------------- hooks */

SEC("tp/syscalls/sys_enter_openat")   // triggered when a process calls openat() syscall (open a file)
int handle_openat_enter(struct trace_event_raw_sys_enter *ctx)  // monitor if locked file is opened
{
  // TODO:
  //   Read the path argument (ctx->args[1], a user-space pointer) and compare
  //   it against `locked_filename`, byte-by-byte. 
  //   If it is NOT the locked file (i.e. filename mismatched), return 0.
  //   If it IS the locked file, create an temporary entry in map_fds 
  //    keyed by the current pid_tgid.
  const char *filename = (const char *)ctx->args[1];  // user-space pointer to the filename (user-space opening file)
  char filename_buf[max_locked_filename_len];
  bpf_probe_read_user_str(filename_buf, sizeof(filename_buf), filename);

  if (bpf_strncmp(filename_buf, sizeof(filename_buf), (const char*)locked_filename) == 0) {  // filename matched, record which process is opening the locked file
      size_t pid_tgid = bpf_get_current_pid_tgid();
      unsigned int temp_fd = (unsigned int)-1;   // temporary entry, will be updated in handle_openat_exit
      bpf_map_update_elem(&map_fds, &pid_tgid, &temp_fd, BPF_ANY);
  }
    
  return 0;   // filename mismatched, do nothing (do not want to track this file)
}

SEC("tp/syscalls/sys_exit_openat")  // triggered when a process finish the open()
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx) 
{
  // TODO:
  //   If this caller's pid_tgid is in map_fds as an temporary entry 
  //    (i.e. it just opened the locked file), store the returned file 
  //    descriptor (ctx->ret) as the map value.
  //   Otherwise return 0.
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *fd_ptr = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  if (fd_ptr && *fd_ptr == (unsigned int)-1) {    // check if found and if it's the locked file (avoid a process opens two file sequentially)
    unsigned int fd = (unsigned int)ctx->ret;
    bpf_map_update_elem(&map_fds, &pid_tgid, &fd, BPF_ANY);
  }

  return 0;
}

SEC("tp/syscalls/sys_enter_read")   // triggered when a process calls read()
int handle_read_enter(struct trace_event_raw_sys_enter *ctx) 
{
  // TODO:
  //   Decide whether this read() should be masked, and if so record buffer address.
  //     1. Look up the caller's locked fd in map_fds; if absent, return 0.
  //     2. If the caller's UID is in map_whitelist_uid, return 0.
  //     3. Only act when the read()'s fd is the locked fd.
  //     4. Save the read buffer address in map_buff_addrs keyed by pid_tgid
  
  /* Check if there is any locked fd in map_fds (if this process has any locked file) */
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *fd_ptr = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  if (!fd_ptr)
      return 0;   // this process has no locked file

  /* There is a locked fd, then see if caller's is in map_whitelist_uid (if this user has access to the file) */
  int uid = (int)bpf_get_current_uid_gid();
  unsigned int *whitelist_ptr = bpf_map_lookup_elem(&map_whitelist_uid, &uid);
  if (whitelist_ptr) 
      return 0;   // this user is in the whitelist

  /* Check if the read()'s fd is the locked fd */
  unsigned int fd = ctx->args[0];
  unsigned int locked_fd = *fd_ptr;
  if (fd != locked_fd)
      return 0;

  /* Save the read buffer address to map_buff_addrs */
  const char *buf = (const char*)ctx->args[1];
  bpf_map_update_elem(&map_buff_addrs, &pid_tgid, &buf, BPF_ANY);

  return 0;
}

SEC("tp/syscalls/sys_enter_write")    // triggered when a process calls write()
int handle_write_enter(struct trace_event_raw_sys_enter *ctx) 
{
  // TODO:
  //   Detect the unlock passphrase being written by `echo`.
  //     1. If unlock_passwd_len <= 0, return 0.
  //     2. Restrict to writes coming from `echo` or the `bash` builtin:
  //        (hint: using bpf_get_current_comm and require it to be "echo" or "bash".)
  //     3. Read the write payload and compare its first
  //        unlock_passwd_len bytes against `unlock_passwd`.
  //     4. When match, add the caller's UID to map_whitelist_uid, then
  //        emit an EVENT_WHITELIST event on the `rb` ring buffer 
  //        (see struct event in filelocker.h).
  if (unlock_passwd_len <= 0)
      return 0;
  
  int pass_len = unlock_passwd_len;
  if (pass_len < 1)
      return 0;
  if (pass_len > max_unlock_passwd_len)
      pass_len = max_unlock_passwd_len;

  /* Check if the used command is 'echo' or 'bash' */
  char comm[TASK_COMM_LEN] = {};
  bpf_get_current_comm(comm, TASK_COMM_LEN);
  if (bpf_strncmp(comm, sizeof(comm), "echo") != 0 && bpf_strncmp(comm, sizeof(comm), "bash") != 0)
      return 0;

  /* Copy the password user used to kernel space */
  const char *ubuf = (const char*)ctx->args[1];
  char data[max_unlock_passwd_len] = {};
  if (bpf_probe_read_user(data, max_unlock_passwd_len, ubuf) != 0)
      return 0;
  
  /* Check if the password is correct */
  for (int i=0; i < max_unlock_passwd_len; i++){
      if (i >= pass_len)    // only compare unlock_passwd_len bytes
          break;
      if (data[i] != unlock_passwd[i])    // user-inserted password does not match the unlock password
          return 0;
  }

  /* Password is correct: Add this user to whitelist */
  int uid = (int)bpf_get_current_uid_gid();
  unsigned short flag = 1;
  bpf_map_update_elem(&map_whitelist_uid, &uid, &flag, BPF_ANY);

  /* Emit an EVENT_WHITELIST event */
  struct event *e = bpf_ringbuf_reserve(&rb, sizeof(struct event), 0);
  if (e) {
      e->type = EVENT_WHITELIST;
      e->pid = (int)(bpf_get_current_pid_tgid() >> 32);
      e->uid = uid;
      e->success = 1;
      bpf_get_current_comm(e->comm, sizeof(e->comm));
      
      bpf_ringbuf_submit(e, 0);
  }

  return 0;
}

SEC("tp/syscalls/sys_exit_read")    // triggered when read() complete
int handle_read_exit(struct trace_event_raw_sys_exit *ctx) 
{
  // TODO:
  //   1. Look up this pid_tgid in map_buff_addrs; if absent, return 0.
  //      Remove the entry once used, so later reads are not matched again.
  //   2. Read ctx->ret once; if it is <= 0, return 0.
  //   3. Rewrite the first payload_len bytes of read buffer with `payload`
  //      and set the rest of bytes to NUL.
  //      (Note: It is guaranteed that payload_len <= ctx->ret <= max_payload_len.)
  //   4. Write it back with bpf_probe_write_user. Only ever write as many
  //      bytes as the read() returned.
  //      (hint: To write, using bpf_probe_write_user. For the len parameter
  //        you may need to explicitly clamp the value into [1, max_payload_len]
  //        in order to satisfy the verifier.)
  //   5. Emit an EVENT_BLOCK_READ event on `rb`.
  
  /* Remove the entry once used in map_buff_addrs */
  size_t pid_tgid = bpf_get_current_pid_tgid();
  long unsigned int *pbuf = bpf_map_lookup_elem(&map_buff_addrs, &pid_tgid);
  if (!pbuf)
      return 0;
  bpf_map_delete_elem(&map_buff_addrs, &pid_tgid);

  /* Read ctx->ret */
  long ret = ctx->ret;
  if (ret <= 0)
      return 0;
  
  /* Rewrite the first payload_len bytes of read buffer with `payload` and set the rest of bytes to NUL */
  char local[max_payload_len] = {};
  for (int i=0; i < max_payload_len; i++) {
      local[i] = payload[i];
  }

  /* Clamp the value into [1, max_payload_len] */
  if (ret < 1)
      return 0;
  if (ret > max_payload_len)
      ret = max_payload_len;

  /* Write it back with bpf_probe_write_user */
  long unsigned int buf_addr = *pbuf;
  long err = bpf_probe_write_user((void *)buf_addr, local, ret);

  /* Emit an EVENT_BLOCK_READ event */
  struct event *e = bpf_ringbuf_reserve(&rb, sizeof(struct event), 0);
  if (e) {
      e->type = EVENT_BLOCK_READ;
      e->pid = (int)(bpf_get_current_pid_tgid() >> 32);
      e->uid = (int)bpf_get_current_uid_gid();
      e->success = (err == 0);
      bpf_get_current_comm(e->comm, sizeof(e->comm));
      
      bpf_ringbuf_submit(e, 0);
  }

  return 0;
}

SEC("tp/syscalls/sys_enter_close")    // triggered when user calls close()
int handle_close_enter(struct trace_event_raw_sys_enter *ctx) 
{
  // TODO:
  //   If this pid_tgid is one we were tracking (present in map_fds) AND the
  //   fd being closed (ctx->args[0]) is the recorded locked fd, delete its
  //   entries from map_fds and map_buff_addrs to clean up. Otherwise
  //   return 0 (closing an unrelated fd must not drop the lock).
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *locked_fd = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  if (!locked_fd)
      return 0;

  unsigned int fd = ctx->args[0];
  if (*locked_fd != fd)
      return 0;

  bpf_map_delete_elem(&map_fds, &pid_tgid);
  bpf_map_delete_elem(&map_buff_addrs, &pid_tgid);
  
  return 0;
}
