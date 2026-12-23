/* A stand-in for NVIDIA's library, with the layouts of its header nvml.h.
 * FAKE_GPU says how it behaves, FAKE_PID is the program that it knows, and the
 * file FAKE_CHILD can name a second one. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { OK = 0, NOT_FOUND = 6, TOO_SMALL = 7, LOST = 15, MISMATCH = 18, OTHERS = 70 };
#define MIB (1ull << 20)

struct process { unsigned pid; unsigned long long memory; unsigned instances[2]; };
struct program { unsigned pid; unsigned long long at; unsigned use, others[3]; };
struct memory { unsigned long long total, free, used; };

static int question;

static int is(const char *word) { return strstr(getenv("FAKE_GPU"), word) != NULL; }
static unsigned known(void) { return atoi(getenv("FAKE_PID")); }

static unsigned second(void) {
    unsigned pid = 0;
    FILE *file = fopen(getenv("FAKE_CHILD"), "r");
    if (file) {
        if (fscanf(file, "%u", &pid) != 1) pid = 0;
        fclose(file);
    }
    return pid;
}

static int target_is_gone(void) {
    char path[64], state = 'Z';
    snprintf(path, sizeof path, "/proc/%u/stat", known());
    FILE *file = fopen(path, "r");
    if (file) {
        if (fscanf(file, "%*d (%*[^)]) %c", &state) != 1) state = 'Z';
        fclose(file);
    }
    return state == 'Z';
}

static void second_question(void) {
    if (is("hangs")) for (;;) pause();
    if (is("crashes")) kill(getpid(), SIGKILL);
    if (is("is late")) usleep(400 * 1000);
    if (is("outlives")) {
        fclose(fopen(getenv("FAKE_WAITING"), "w"));
        while (!target_is_gone()) usleep(1000);
    }
}

int nvmlInit_v2(void) {
    if (is("never starts")) for (;;) pause();
    return is("mismatch") ? MISMATCH : OK;
}

const char *nvmlErrorString(int code) {
    return code == MISMATCH ? "Driver/library version mismatch" : code == LOST ? "GPU is lost" : "?";
}

int nvmlSystemGetDriverVersion(char *text, unsigned length) {
    snprintf(text, length, "1.2.3");
    return OK;
}

int nvmlDeviceGetCount_v2(unsigned *count) {
    *count = is("no cards") ? 0 : is("two cards") ? 2 : 1;
    return OK;
}

int nvmlDeviceGetHandleByIndex_v2(unsigned index, void **device) {
    *device = (void *)(unsigned long)(index + 1);
    return OK;
}

int nvmlDeviceGetName(void *device, char *text, unsigned length) {
    snprintf(text, length, "Card %lu", (unsigned long)device);
    return OK;
}

int nvmlDeviceGetMemoryInfo(void *device, struct memory *memory) {
    memory->total = (unsigned long)device * 1000 * MIB;
    return OK;
}

static int list(unsigned *count, struct process *found, unsigned long long memory) {
    unsigned room = *count;
    *count = OTHERS + 2 * (memory != 0);
    if (room < *count) return TOO_SMALL;
    for (int i = 0; i < OTHERS; i++) found[i] = (struct process){7654321, 77 * MIB, {-1, -1}};
    if (memory) {
        found[OTHERS] = (struct process){known(), memory, {-1, -1}};
        found[OTHERS + 1] = (struct process){second(), memory / 4, {-1, -1}};
    }
    return OK;
}

int nvmlDeviceGetGraphicsRunningProcesses_v3(void *device, unsigned *count, struct process *found) {
    if ((unsigned long)device == 2) return is("lost") ? LOST : list(count, found, 0);
    if (*count < OTHERS && ++question == 2) second_question();
    return list(count, found, is("unknown") ? 0 : 100 * MIB);
}

int nvmlDeviceGetComputeRunningProcesses_v3(void *device, unsigned *count, struct process *found) {
    if ((unsigned long)device == 2) return is("lost") ? LOST : list(count, found, 50 * MIB);
    return list(count, found, is("unknown") ? 0 : 100 * MIB);
}

int nvmlDeviceGetProcessUtilization(void *device, struct program *found, unsigned *count,
                                    unsigned long long since) {
    unsigned use = (unsigned long)device == 2 ? 45 : 10 * question;
    if (is("idle")) return NOT_FOUND;
    *count = 4;
    found[0] = (struct program){7654321, since + 3, 88, {0}};
    found[1] = (struct program){known(), since + 2, use, {0}};
    found[2] = (struct program){known(), since + 1, 99, {0}};
    found[3] = (struct program){second(), since + 2, 7, {0}};
    return OK;
}
