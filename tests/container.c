/* The only file in the containers that the tests start. */
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static void burn(long ms) {
    while (clock() < ms * (CLOCKS_PER_SEC / 1000)) {
    }
}

static void hold(size_t bytes) {
    void *memory = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(memory, 1, bytes);
}

int main(int count, char **args) {
    const char *how = count > 1 ? args[1] : "wait";
    long number = count > 2 ? atol(args[2]) : 0;
    if (strcmp(how, "burn") == 0) {
        burn(number);
        return 0;
    }
    if (strcmp(how, "hold") == 0) {
        hold((size_t)number << 20);
    }
    if (strcmp(how, "grow-after") == 0) {
        for (sleep(number);;) {
            hold(1 << 20);
        }
    }
    if (strcmp(how, "children") == 0) {
        while (number-- > 0 && fork() != 0) {
        }
    }
    for (;;) {
        pause();
    }
}
