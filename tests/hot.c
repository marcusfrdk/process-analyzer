/* Spends three quarters of its time in one function, and the rest in another. */
#include <stdio.h>
#include <time.h>

static volatile unsigned long sink;

__attribute__((noinline)) static void burn(long ms) {
    struct timespec now;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
    long end = now.tv_sec * 1000 + now.tv_nsec / 1000000 + ms;
    do {
        for (int i = 0; i < 100000; i++) {
            sink += i;
        }
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
    } while (now.tv_sec * 1000 + now.tv_nsec / 1000000 < end);
}

/* The sum keeps the compiler from replacing the call by a jump. */
__attribute__((noinline)) static int hot_function(void) {
    burn(30);
    return sink & 1;
}

__attribute__((noinline)) static int warm_function(void) {
    burn(10);
    return sink & 1;
}

int main(void) {
    puts("ready");
    fflush(stdout);
    for (int sum = 0;;) {
        sum += hot_function() + warm_function();
        sink += sum;
    }
}
