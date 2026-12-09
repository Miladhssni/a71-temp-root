/*
 * rsh - the root shell server for the lane11 core_pattern helper.
 *
 * The kernel helper executes /data/.l11/r as uid 0 with the kernel_t domain.
 * That script copies this binary beside itself and starts it; every TCP
 * connection to 127.0.0.1:PORT then gets a fresh pty running
 *
 *     /system/bin/sh -i
 *
 * as the uid that started rsh - root, on a phone where su does not exist.
 * A pty (not a pipe) is what makes it a shell rather than a command sink:
 * prompts, line editing and ^C all work.
 *
 * adbd opens the connection from localhost, so binding loopback is enough and
 * nothing is exposed on the network.  On the PC:
 *
 *     adb forward tcp:27183 tcp:27183
 *
 * Build: aarch64-linux-gnu-gcc -O2 -static -o rsh rsh.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEF_PORT 27183
#define DEF_BIND "127.0.0.1"

static int write_all(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);

        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Pump both directions until either side closes. */
static void relay(int pty, int sock)
{
    char buf[8192];

    for (;;) {
        fd_set rf;
        int maxfd;
        ssize_t n;

        FD_ZERO(&rf);
        FD_SET(pty, &rf);
        FD_SET(sock, &rf);
        maxfd = pty > sock ? pty : sock;

        if (select(maxfd + 1, &rf, NULL, NULL, NULL) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (FD_ISSET(pty, &rf)) {
            n = read(pty, buf, sizeof buf);
            if (n <= 0 || write_all(sock, buf, (size_t)n) != 0)
                break;
        }
        if (FD_ISSET(sock, &rf)) {
            n = read(sock, buf, sizeof buf);
            if (n <= 0 || write_all(pty, buf, (size_t)n) != 0)
                break;
        }
    }
}

static void serve(int cfd)
{
    int master;
    pid_t sh;

    sh = forkpty(&master, NULL, NULL, NULL);
    if (sh < 0) {
        static const char msg[] = "rsh: forkpty failed\r\n";
        (void)!write(cfd, msg, sizeof msg - 1);
        _exit(1);
    }
    if (sh == 0) {
        setenv("TERM", "xterm-256color", 1);
        setenv("HOME", "/", 1);
        execl("/system/bin/sh", "sh", "-i", (char *)NULL);
        _exit(127);
    }
    relay(master, cfd);
    close(master);
    kill(sh, SIGHUP);
    while (waitpid(sh, NULL, 0) < 0 && errno == EINTR)
        ;
    _exit(0);
}

int main(int argc, char **argv)
{
    struct sockaddr_in sa;
    const char *bind_addr = DEF_BIND;
    int port = DEF_PORT;
    int lfd, one = 1;

    if (argc > 1 && argv[1][0] != '-')
        port = atoi(argv[1]);
    if (argc > 2)
        bind_addr = argv[2];

    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);          /* auto-reap per-connection children */

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("rsh: socket");
        return 1;
    }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1) {
        fprintf(stderr, "rsh: bad address %s\n", bind_addr);
        return 1;
    }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        perror("rsh: bind");
        return 1;
    }
    if (listen(lfd, 8) < 0) {
        perror("rsh: listen");
        return 1;
    }
    printf("rsh: listening on %s:%d uid=%d\n", bind_addr, port, (int)getuid());
    fflush(stdout);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);

        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            perror("rsh: accept");
            return 1;
        }
        if (fork() == 0) {
            close(lfd);
            serve(cfd);
        }
        close(cfd);
    }
}
