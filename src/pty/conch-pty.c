/* conch-pty — tiny static PTY launcher for conch's full-TTY upgrade.
 * Usage: conch-pty [shell]
 * Allocates a new PTY, starts the shell (bash if present, else /bin/sh) as a
 * session leader with the PTY as controlling terminal, and relays
 * stdin/stdout to the PTY master until the shell exits. */
#define _XOPEN_SOURCE 600
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <termios.h>
#include <sys/types.h>

static volatile sig_atomic_t winch = 0;
static void on_winch(int sig) { (void)sig; winch = 1; }

static void copy_winsize(int from, int to) {
    struct winsize ws;
    if (ioctl(from, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0)
        ioctl(to, TIOCSWINSZ, &ws);
}

int main(int argc, char **argv) {
    const char *shell = argc > 1 ? argv[1] : NULL;
    if (!shell) {
        if (access("/bin/bash", X_OK) == 0) shell = "/bin/bash";
        else if (access("/usr/bin/bash", X_OK) == 0) shell = "/usr/bin/bash";
        else shell = "/bin/sh";
    }
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) return 1;
    char *slave_name = ptsname(master);
    if (!slave_name) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        setsid();
        int slave = open(slave_name, O_RDWR);
        if (slave < 0) _exit(127);
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0); dup2(slave, 1); dup2(slave, 2);
        if (slave > 2) close(slave);
        close(master);
        const char *t = getenv("TERM");
        if (!t || !*t || strcmp(t, "dumb") == 0) setenv("TERM", "xterm-256color", 1);
        execl(shell, shell, (char *)NULL);
        execl("/bin/sh", "sh", (char *)NULL);
        _exit(127);
    }
    signal(SIGWINCH, on_winch);
    copy_winsize(0, master);
    fcntl(master, F_SETFL, fcntl(master, F_GETFL) | O_NONBLOCK);
    char buf[8192];
    int in_open = 1;
    for (;;) {
        if (winch) { winch = 0; copy_winsize(0, master); }
        fd_set rfds;
        FD_ZERO(&rfds);
        if (in_open) FD_SET(0, &rfds);
        FD_SET(master, &rfds);
        int maxfd = master > 0 ? master : 0;
        int r = select(maxfd + 1, &rfds, NULL, NULL, NULL);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (in_open && FD_ISSET(0, &rfds)) {
            ssize_t n = read(0, buf, sizeof buf);
            if (n <= 0) { /* stdin closed: send EOF to the shell, keep draining output */ in_open = 0; continue; }
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(master, buf + off, (size_t)(n - off));
                if (w < 0) { if (errno == EINTR) continue; if (errno == EAGAIN) { usleep(1000); continue; } break; }
                off += w;
            }
        }
        if (FD_ISSET(master, &rfds)) {
            ssize_t n = read(master, buf, sizeof buf);
            if (n > 0) {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(1, buf + off, (size_t)(n - off));
                    if (w < 0) { if (errno == EINTR) continue; break; }
                    off += w;
                }
            } else if (n == 0) break;
            else if (errno != EAGAIN && errno != EINTR && errno != EIO) break;
            else if (errno == EIO) { int st; if (waitpid(pid, &st, WNOHANG) == pid) break; }
        }
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid) {
            /* drain any remaining output */
            for (;;) { ssize_t n = read(master, buf, sizeof buf); if (n > 0) { ssize_t off = 0; while (off < n) { ssize_t w = write(1, buf + off, (size_t)(n - off)); if (w <= 0) break; off += w; } } else break; }
            break;
        }
    }
    return 0;
}
