/*
 * Diagnostic preload for conductor test processes. Holds no test data and reads
 * no memory beyond its own: it reports thread names and open database files.
 *
 * Registered in a constructor, so its exit handler runs after every handler
 * registered later, including OPENSSL_cleanup. It therefore shows what is still
 * alive at the very end of the process.
 *
 * Setting SSS_DIAG_ABORT_AT_EXIT aborts after reporting. That is the positive
 * control proving a crash at this point is captured and classified. Setting
 * SSS_DIAG_DOUBLE_FREE_AT_EXIT frees a block twice instead, which is the positive
 * control for a sanitizer's allocator.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int __cxa_atexit(void (*)(void *), void *, void *);

#define MAX_NAMES 64

struct tally {
  char name[32];
  int count;
};

static void count_thread(struct tally *tallies, int *used, const char *name) {
  for (int i = 0; i < *used; i++) {
    if (strcmp(tallies[i].name, name) == 0) {
      tallies[i].count++;
      return;
    }
  }
  if (*used < MAX_NAMES) {
    snprintf(tallies[*used].name, sizeof tallies[*used].name, "%s", name);
    tallies[(*used)++].count = 1;
  }
}

static void census(void *unused) {
  (void)unused;
  static struct tally tallies[MAX_NAMES];
  int used = 0, total = 0, databases = 0;
  char path[PATH_MAX], target[PATH_MAX], name[32];

  DIR *tasks = opendir("/proc/self/task");
  for (struct dirent *entry; tasks && (entry = readdir(tasks));) {
    if (entry->d_name[0] == '.') continue;
    snprintf(path, sizeof path, "/proc/self/task/%s/comm", entry->d_name);
    FILE *comm = fopen(path, "r");
    if (!comm) continue;
    if (fgets(name, sizeof name, comm)) {
      name[strcspn(name, "\n")] = 0;
      count_thread(tallies, &used, name);
      total++;
    }
    fclose(comm);
  }
  if (tasks) closedir(tasks);

  DIR *fds = opendir("/proc/self/fd");
  for (struct dirent *entry; fds && (entry = readdir(fds));) {
    snprintf(path, sizeof path, "/proc/self/fd/%s", entry->d_name);
    ssize_t length = readlink(path, target, sizeof target - 1);
    if (length <= 0) continue;
    target[length] = 0;
    if (strstr(target, ".sqlite") || strstr(target, "/databases/")) databases++;
  }
  if (fds) closedir(fds);

  fprintf(stderr, "EXIT-CENSUS threads=%d database_fds=%d", total, databases);
  for (int i = 0; i < used; i++)
    fprintf(stderr, " %s=%d", tallies[i].name, tallies[i].count);
  fputc('\n', stderr);
  if (getenv("SSS_DIAG_ABORT_AT_EXIT")) abort();
  if (getenv("SSS_DIAG_DOUBLE_FREE_AT_EXIT")) {
    void *volatile block = malloc(64);
    free(block);
    free(block);
  }
}

__attribute__((constructor)) static void install(void) {
  __cxa_atexit(census, 0, 0);
}
