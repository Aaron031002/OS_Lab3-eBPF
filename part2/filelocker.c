// SPDX-License-Identifier: BSD-3-Clause
//
// filelocker user-space loader (OS HW3, Part 2).
// Based on the "bad-bpf" project by pathtofile (BSD-3-Clause):
//   https://github.com/pathtofile/bad-bpf
//
// DISCLAIMER: Provided for educational purposes only. Run it only inside this
// course's sandboxed guest.
#include "filelocker.h"
#include "filelocker.skel.h"
#include "filelocker_um.h"
#include <argp.h>
#include <pwd.h>
#include <unistd.h>

// Setup Argument stuff
static struct env {
  char locked_filename[max_locked_filename_len];
  char payload[max_payload_len];
  char unlock_passwd[max_unlock_passwd_len];
} env;

const char *argp_program_version = "filelocker 1.0";
const char *argp_program_bug_address = NULL;
const char argp_program_doc[] =
    "Filelocker -- replace reads of a locked file with a fixed payload,\n"
    "unless the calling UID has unlocked it with the passphrase.\n"
    "\n"
    "USAGE: ./filelocker -f FILENAME [-t PAYLOAD] [-p PASSPHRASE]\n";

static const struct argp_option opts[] = {
    {"file", 'f', "FILENAME", 0, "File to lock (required)"},
    {"text", 't', "PAYLOAD", 0,
     "Payload shown instead of file contents (default: \"ACCESS DENIED\")"},
    {"passwd", 'p', "PASSPHRASE", 0,
     "Unlock passphrase (default: open_sesame)"},
    {},
};
static error_t parse_arg(int key, char *arg, struct argp_state *state) {
  switch (key) {
  case 'f':
    if (strlen(arg) >= max_locked_filename_len) {
      fprintf(stderr, "filename must be less than %d characters\n",
              max_locked_filename_len);
      argp_usage(state);
    }
    strncpy(env.locked_filename, arg, sizeof(env.locked_filename) - 1);
    break;
  case 't':
    if (strlen(arg) >= max_payload_len) {
      fprintf(stderr, "payload must be less than %d characters\n",
              max_payload_len);
      argp_usage(state);
    }
    strncpy(env.payload, arg, sizeof(env.payload) - 1);
    break;
  case 'p':
    if (strlen(arg) >= max_unlock_passwd_len) {
      fprintf(stderr, "passphrase must be less than %d characters\n",
              max_unlock_passwd_len);
      argp_usage(state);
    }
    strncpy(env.unlock_passwd, arg, sizeof(env.unlock_passwd) - 1);
    break;
  case ARGP_KEY_ARG:
    argp_usage(state);
    break;
  default:
    return ARGP_ERR_UNKNOWN;
  }
  return 0;
}
static const struct argp argp = {
    .options = opts,
    .parser = parse_arg,
    .doc = argp_program_doc,
};

static int handle_event(void *ctx, void *data, size_t data_sz) {
  const struct event *e = data;
  switch (e->type) {
  case EVENT_WHITELIST:
    if (e->success)
      printf("[unlock] UID %d whitelisted (pid %d, comm %s)\n", e->uid, e->pid,
             e->comm);
    else
      printf("[unlock] failed to whitelist UID %d (pid %d)\n", e->uid, e->pid);
    break;
  case EVENT_BLOCK_READ:
  default:
    if (e->success)
      printf("[block] masked read by pid %d (uid %d, comm %s)\n", e->pid,
             e->uid, e->comm);
    else
      printf("[block] FAILED to mask read by pid %d (uid %d, comm %s)\n",
             e->pid, e->uid, e->comm);
    break;
  }
  fflush(stdout);
  return 0;
}

int main(int argc, char **argv) {
  struct ring_buffer *rb = NULL;
  struct filelocker_bpf *skel;
  int err;

  // Parse command line arguments
  err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
  if (err) {
    return err;
  }
  // Make sure event output shows up immediately even when piped.
  setvbuf(stdout, NULL, _IOLBF, 0);

  if (env.locked_filename[0] == '\x00') {
    fprintf(stderr, "A file to lock is required, see %s --help\n", argv[0]);
    exit(1);
  }

  // Default payload / passphrase if none supplied on the command line
  if (env.payload[0] == '\x00') {
    strncpy(env.payload, "ACCESS DENIED", sizeof(env.payload) - 1);
  }
  if (env.unlock_passwd[0] == '\x00') {
    strncpy(env.unlock_passwd, "open_sesame", sizeof(env.unlock_passwd) - 1);
  }

  // Do common setup
  if (!setup()) {
    exit(1);
  }

  // Open BPF application
  skel = filelocker_bpf__open();
  if (!skel) {
    fprintf(stderr, "Failed to open BPF program: %s\n", strerror(errno));
    return 1;
  }

  // Copy in filename and payload to read from command line arguments
  strncpy(skel->rodata->locked_filename, env.locked_filename,
          sizeof(skel->rodata->locked_filename));
  strncpy(skel->rodata->payload, env.payload, sizeof(skel->rodata->payload));
  strncpy(skel->rodata->unlock_passwd, env.unlock_passwd,
          sizeof(skel->rodata->unlock_passwd));
  skel->rodata->locked_filename_len = strlen(skel->rodata->locked_filename);
  skel->rodata->payload_len = strlen(skel->rodata->payload);
  skel->rodata->unlock_passwd_len = strlen(skel->rodata->unlock_passwd);

  // Verify and load program
  err = filelocker_bpf__load(skel);
  if (err) {
    fprintf(stderr, "Failed to load and verify BPF skeleton\n");
    goto cleanup;
  }

  // Attach tracepoint handler
  err = filelocker_bpf__attach(skel);
  if (err) {
    fprintf(stderr, "Failed to attach BPF program: %s\n", strerror(errno));
    goto cleanup;
  }

  // Set up ring buffer
  rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
  if (!rb) {
    err = -1;
    fprintf(stderr, "Failed to create ring buffer\n");
    goto cleanup;
  }

  printf("filelocker active: locking '%s' (unlock: echo <passphrase>)\n",
         env.locked_filename);
  while (!exiting) {
    err = ring_buffer__poll(rb, 100 /* timeout, ms */);
    /* Ctrl-C will cause -EINTR */
    if (err == -EINTR) {
      err = 0;
      break;
    }
    if (err < 0) {
      printf("Error polling perf buffer: %d\n", err);
      break;
    }
  }

cleanup:
  filelocker_bpf__destroy(skel);
  return -err;
}
