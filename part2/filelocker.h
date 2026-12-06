// SPDX-License-Identifier: BSD-3-Clause
//
// filelocker -- educational eBPF file-content locker (OS HW3, Part 2).
// Based on the "bad-bpf" project by pathtofile (BSD-3-Clause):
//   https://github.com/pathtofile/bad-bpf
//
// DISCLAIMER: Provided for educational purposes only, to demonstrate how eBPF
// can observe and tamper with user-space I/O. Run it only inside this course's
// sandboxed guest.
#ifndef FILELOCKER_H
#define FILELOCKER_H

#define max_payload_len 128
#define max_locked_filename_len 50
// Unlock passphrase: only the first 63 bytes of a write() are inspected
#define max_unlock_passwd_len 63

// Simple message structure to get events from eBPF Programs
// in the kernel to user spcae
#define TASK_COMM_LEN 50

enum event_type {
    EVENT_BLOCK_READ = 0,  // a read of the locked file was masked
    EVENT_WHITELIST = 1,   // a UID was added to the read whitelist
};

struct event {
    int type;  // enum event_type
    int pid;
    int uid;
    char comm[TASK_COMM_LEN];
    short success;
};

#endif  // FILELOCKER_H

