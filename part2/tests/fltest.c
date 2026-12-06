// SPDX-License-Identifier: BSD-3-Clause
//
// fltest -- helper program for the Part 2 (filelocker) public tests.
//
// Each mode opens files, read()s them into a buffer pre-filled with a canary
// byte, and checks the result. Output is line based:
//
//   pid <pid>
//   PASS <check>
//   FAIL <check>: <detail>
//
// Exit status is 0 when every check passed, 1 otherwise, 2 on usage error.
//
// Modes:
//   fltest masked <path> <payload> [count]
//       read(count) must return min(file size, count) bytes laid out as
//       <payload><NUL...>, and the buffer beyond the returned bytes must be
//       untouched.
//   fltest real <path> <content> [count]
//       read(count) must return the real contents, buffer beyond untouched.
//   fltest multi-before <locked> <payload> <o1> <c1> <o2> <c2>
//       open o1, o2, then locked; read all three.
//   fltest multi-after  <locked> <payload> <o1> <c1> <o2> <c2>
//       open locked, then o1, o2; read all three.
//   fltest multi-close  <locked> <payload> <o1> <c1> <o2> <c2>
//       open o1, o2, locked; close o1; read locked and o2.
//
// The locked file is opened at most once per process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BUFSZ 512
#define CANARY 0xA5

static int failures;

static void pass(const char *check) { printf("PASS %s\n", check); }

static void fail(const char *check, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void fail(const char *check, const char *fmt, ...) {
  va_list ap;
  printf("FAIL %s: ", check);
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
  printf("\n");
  failures++;
}

// Render up to max bytes of buf as a C-like escaped string into out.
static const char *escape(const unsigned char *buf, long n, char *out,
                          size_t outsz) {
  size_t o = 0;
  const long max = 48;
  long i;
  for (i = 0; i < n && i < max && o + 5 < outsz; i++) {
    unsigned char c = buf[i];
    if (c >= 0x20 && c < 0x7f && c != '\\') {
      out[o++] = (char)c;
    } else {
      o += (size_t)snprintf(out + o, outsz - o, "\\x%02x", c);
    }
  }
  if (i < n && o + 4 < outsz) {
    memcpy(out + o, "...", 3);
    o += 3;
  }
  out[o] = '\0';
  return out;
}

static int open_or_die(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    printf("FAIL open %s: %s\n", path, strerror(errno));
    exit(1);
  }
  return fd;
}

// lseek to 0, fill buf with the canary, read(count). Returns read()'s result.
static long do_read(int fd, unsigned char *buf, size_t count) {
  memset(buf, CANARY, BUFSZ);
  if (lseek(fd, 0, SEEK_SET) < 0) {
    return -1;
  }
  return read(fd, buf, count);
}

static long expected_ret(int fd, size_t count) {
  struct stat st;
  if (fstat(fd, &st) < 0) {
    return -1;
  }
  return st.st_size < (off_t)count ? (long)st.st_size : (long)count;
}

// Bytes [n, BUFSZ) must still hold the canary.
static int check_tail(const char *check, const unsigned char *buf, long n) {
  long first = -1, bad = 0;
  for (long i = n; i < BUFSZ; i++) {
    if (buf[i] != CANARY) {
      if (first < 0) {
        first = i;
      }
      bad++;
    }
  }
  if (first >= 0) {
    fail(check,
         "buffer corrupted beyond the %ld bytes read(): %ld byte(s) changed, "
         "first at offset %ld (0x%02x, expected canary 0x%02x)",
         n, bad, first, buf[first], CANARY);
    return 0;
  }
  return 1;
}

static void check_masked(const char *check, int fd, const char *payload,
                         size_t count) {
  unsigned char buf[BUFSZ];
  char esc[256];
  long plen = (long)strlen(payload);
  long want = expected_ret(fd, count);
  long n = do_read(fd, buf, count);

  if (n != want) {
    fail(check, "read() returned %ld, expected %ld", n, want);
    return;
  }
  if (memcmp(buf, payload, (size_t)plen) != 0) {
    fail(check, "not masked: first bytes are \"%s\", expected payload \"%s\"",
         escape(buf, n, esc, sizeof(esc)), payload);
    return;
  }
  for (long i = plen; i < n; i++) {
    if (buf[i] != 0) {
      fail(check,
           "byte %ld after the payload is 0x%02x, expected NUL padding up to "
           "the %ld bytes read(); got \"%s\"",
           i, buf[i], n, escape(buf, n, esc, sizeof(esc)));
      return;
    }
  }
  if (!check_tail(check, buf, n)) {
    return;
  }
  pass(check);
}

static void check_real(const char *check, int fd, const char *content,
                       size_t count) {
  unsigned char buf[BUFSZ];
  char esc[256];
  long clen = (long)strlen(content);
  long want = clen < (long)count ? clen : (long)count;
  long n = do_read(fd, buf, count);

  if (n != want) {
    fail(check, "read() returned %ld, expected %ld", n, want);
    return;
  }
  if (memcmp(buf, content, (size_t)n) != 0) {
    fail(check, "contents changed: got \"%s\", expected the real contents",
         escape(buf, n, esc, sizeof(esc)));
    return;
  }
  if (!check_tail(check, buf, n)) {
    return;
  }
  pass(check);
}

static size_t parse_count(int argc, char **argv, int idx) {
  if (argc <= idx) {
    return BUFSZ;
  }
  long c = strtol(argv[idx], NULL, 10);
  if (c <= 0 || c > BUFSZ) {
    fprintf(stderr, "count must be in [1, %d]\n", BUFSZ);
    exit(2);
  }
  return (size_t)c;
}

static int usage(void) {
  fprintf(stderr,
          "usage: fltest masked <path> <payload> [count]\n"
          "       fltest real <path> <content> [count]\n"
          "       fltest multi-before|multi-after|multi-close "
          "<locked> <payload> <o1> <c1> <o2> <c2>\n");
  return 2;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc < 2) {
    return usage();
  }
  const char *mode = argv[1];
  printf("pid %d\n", getpid());

  if (strcmp(mode, "masked") == 0 || strcmp(mode, "real") == 0) {
    if (argc < 4) {
      return usage();
    }
    size_t count = parse_count(argc, argv, 4);
    int fd = open_or_die(argv[2]);
    if (mode[0] == 'm') {
      check_masked("masked-read", fd, argv[3], count);
    } else {
      check_real("real-read", fd, argv[3], count);
    }
    close(fd);
    return failures ? 1 : 0;
  }

  if (strncmp(mode, "multi-", 6) != 0 || argc < 8) {
    return usage();
  }
  const char *locked = argv[2], *payload = argv[3];
  const char *o1 = argv[4], *c1 = argv[5], *o2 = argv[6], *c2 = argv[7];
  int fl, f1, f2;

  if (strcmp(mode, "multi-before") == 0) {
    f1 = open_or_die(o1);
    f2 = open_or_die(o2);
    fl = open_or_die(locked);
    check_masked("locked-fd-masked", fl, payload, BUFSZ);
    check_real("other1-fd-real", f1, c1, BUFSZ);
    check_real("other2-fd-real", f2, c2, BUFSZ);
    check_masked("locked-fd-masked-again", fl, payload, BUFSZ);
  } else if (strcmp(mode, "multi-after") == 0) {
    fl = open_or_die(locked);
    f1 = open_or_die(o1);
    f2 = open_or_die(o2);
    check_masked("locked-fd-masked", fl, payload, BUFSZ);
    check_real("other1-fd-real", f1, c1, BUFSZ);
    check_real("other2-fd-real", f2, c2, BUFSZ);
    check_masked("locked-fd-masked-again", fl, payload, BUFSZ);
  } else if (strcmp(mode, "multi-close") == 0) {
    f1 = open_or_die(o1);
    f2 = open_or_die(o2);
    fl = open_or_die(locked);
    check_masked("locked-fd-masked", fl, payload, BUFSZ);
    close(f1);
    f1 = -1;
    check_masked("locked-fd-masked-after-closing-other1", fl, payload, BUFSZ);
    check_real("other2-fd-real", f2, c2, BUFSZ);
  } else {
    return usage();
  }

  if (f1 >= 0) {
    close(f1);
  }
  close(f2);
  close(fl);
  return failures ? 1 : 0;
}
