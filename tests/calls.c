#include <fcntl.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void work(int zero) {
    char byte;
    for (int i = 0; i < 1000; i++) {
        if (read(zero, &byte, 1) != 1 || open("/nonexistent", O_RDONLY) >= 0) _exit(1);
    }
}

/* Works after the first line, together with a child, and waits before and
   after that. */
int main(void) {
    int zero = open("/dev/zero", O_RDONLY);
    puts("ready");
    fflush(stdout);
    getchar();
    work(zero);
    if (fork() == 0) {
        work(zero);
        _exit(0);
    }
    wait(NULL);
    puts("ready");
    fflush(stdout);
    getchar();
}
