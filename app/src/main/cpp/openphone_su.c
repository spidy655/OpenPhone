/*
 * OpenPhone virtual su (native helper).
 *
 * Shipped in the APK as libopenphonesu.so (an arm64 PIE executable with a
 * .so name) so Android extracts it into the app's nativeLibraryDir, the
 * one place an app may exec its own binaries from on modern Android.
 * GuestRoot symlinks <virtualRoot>/rootbin/su (and busybox) to it and
 * IOCore redirects the well-known su paths to it for root-enabled guest
 * apps. A shell script in app data was used before; exec of app-data
 * files is unreliable on Android 16 (W^X / SELinux), and the script's
 * path translation missed bare paths like `ls /data/data`.
 *
 * "Root" here is VIRTUAL root inside the OpenPhone guest space only.
 * This process runs as the host app uid, like every guest process, so it
 * can reach the whole virtual space under <virtualRoot> and nothing
 * outside OpenPhone's own data for translated prefixes. It never roots
 * the phone.
 *
 * Protocol (what MiXplorer / MT Manager / RootTools-style clients use):
 *   su                 interactive: read command lines on stdin, run each
 *                      in a persistent /system/bin/sh, stream output back
 *   su -c CMD [ARGS]   run one command, propagate its exit code
 *   su root|0|shell    user argument, ignored (virtual root either way)
 *   su -v/--version    version string;  su -V numeric version
 *   su -mm/-M/-p/-l    accepted and ignored
 * id/whoami answer as uid=0(root) via shell functions, so compound
 * commands like `id; echo done` also report root. Guest-absolute paths
 * (/data/data, /data/user/0, /data/app, /data/adb, ...) in commands are
 * translated to the virtual root, including bare paths with no trailing
 * slash. Real host paths that merely look similar (the host app's own
 * /data/user/0/top.niunaijun.blackbox/..., real install dirs
 * /data/app/~~.../) are left alone.
 *
 * Every invocation and every interactive command is appended to the
 * OpenPhone debug log as [SU_EXEC] lines so a phone test shows exactly
 * what a guest app sent to su and where it broke.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char g_vroot[1024];
static bool verbose_on(void);
static char g_user[32] = "0";
static char g_log_path[1200];

static void log_line(const char *fmt, ...) {
    if (!g_log_path[0]) return;
    int fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return;
    char ts[64];
    struct timespec tp;
    clock_gettime(CLOCK_REALTIME, &tp);
    struct tm tmv;
    localtime_r(&tp.tv_sec, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tmv);
    long off = tmv.tm_gmtoff;
    char line[4096];
    int n = snprintf(line, sizeof(line), "%s.%03ld%+03ld:%02ld [ROOT] su ",
                     ts, tp.tv_nsec / 1000000, off / 3600,
                     labs(off % 3600) / 60);
    va_list ap;
    va_start(ap, fmt);
    n += vsnprintf(line + n, sizeof(line) - n - 2, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(line) - 2) n = sizeof(line) - 2;
    line[n++] = '\n';
    ssize_t ignored = write(fd, line, n);
    (void)ignored;
    close(fd);
}

/* First bytes of command output for verbose log, newlines flattened. */
static void log_output_sample(const char *what, const char *data, size_t len) {
    if (!verbose_on()) return;
    char sample[241];
    size_t n = len < 240 ? len : 240;
    memcpy(sample, data, n);
    sample[n] = '\0';
    for (size_t i = 0; i < n; i++)
        if (sample[i] == '\n' || sample[i] == '\r' || sample[i] == '\t')
            sample[i] = ' ';
    log_line("%s-sample=%s%s", what, sample, len > n ? "..." : "");
}

/* ---------- path translation ---------- */

struct rule {
    const char *guest;   /* guest-absolute prefix */
    char real[1200];     /* replacement */
    const char *skip_after; /* if the char after prefix starts this, skip */
};

static struct rule g_rules[24];
static int g_nrules;

static void add_rule(const char *guest, const char *real_fmt, const char *skip_after) {
    if (g_nrules >= 16) return;
    struct rule *r = &g_rules[g_nrules++];
    r->guest = guest;
    snprintf(r->real, sizeof(r->real), real_fmt, g_vroot, g_user);
    r->skip_after = skip_after;
}

static void build_rules(void) {
    /* Longest guest prefix first. %s=vroot, second %s=guest user id. */
    add_rule("/data/misc/profiles", "%s/profiles", NULL);
    add_rule("/data/user_de/0", "%s/data/user_de/%s", NULL);
    add_rule("/data/user/0", "%s/data/user/%s", "/top.niunaijun.blackbox");
    add_rule("/data/data", "%s/data/user/%s", "/top.niunaijun.blackbox");
    add_rule("/data/local/tmp", "%s/data/local/tmp", NULL);
    add_rule("/data/app", "%s/data/app", "/~~");
    add_rule("/data/adb", "%s/data/adb", NULL);
    add_rule("/system/xbin/su", "%s/rootbin/su", NULL);
    add_rule("/system/bin/su", "%s/rootbin/su", NULL);
    add_rule("/sbin/su", "%s/rootbin/su", NULL);
    /* The remaining GuestRoot.SU_PATHS used to fall through to the
     * catch-all /data rule and resolve to a path that does not exist
     * (exit 127), so apps probing them saw a broken root. */
    add_rule("/su/bin/su", "%s/rootbin/su", NULL);
    add_rule("/data/local/xbin/su", "%s/rootbin/su", NULL);
    add_rule("/data/local/bin/su", "%s/rootbin/su", NULL);
    add_rule("/data/local/su", "%s/rootbin/su", NULL);
    add_rule("/system/sd/xbin/su", "%s/rootbin/su", NULL);
    add_rule("/system/bin/failsafe/su", "%s/rootbin/su", NULL);
    add_rule("/data", "%s/data", NULL);
}

static bool verbose_on(void) {
    const char *v = getenv("OPENPHONE_VERBOSE");
    return !v || strcmp(v, "0") != 0; /* default ON */
}

/*
 * Guest-presented native lib path -> real extracted lib.
 * MiXplorer execs "/data/app/~~<rand>/com.mixplorer.silver-<rand>/lib/
 * arm64/libmixr.so" --daemon inside the su shell; that host-style path
 * does not exist in the guest space (exit 127, every root file op then
 * silently failed). Guest libs are extracted to
 * <vroot>/data/app/<pkg>/lib/<file> (priv-apps:
 * <vroot>/system/priv-app/<pkg>/lib/<file>). General for any guest
 * package. On match returns malloc'd replacement and sets *consumed
 * to the length of the original path; NULL otherwise.
 */
static char *resolve_lib_path(const char *s, size_t *consumed) {
    static const char *prefix = "/data/app/";
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) return NULL;
    const char *p = s + plen;
    if (strncmp(p, "~~", 2) == 0) { /* ~~<rand>/ */
        const char *slash = strchr(p, '/');
        if (!slash) return NULL;
        p = slash + 1;
    }
    const char *slash = strchr(p, '/');
    if (!slash || slash == p) return NULL;
    char dir[256];
    size_t dlen = slash - p;
    if (dlen >= sizeof(dir)) return NULL;
    memcpy(dir, p, dlen); dir[dlen] = '\0';
    char *dash = strchr(dir, '-');
    if (dash) *dash = '\0';
    if (!dir[0] || strcmp(dir, "top.niunaijun.blackbox") == 0) return NULL;
    const char *q = slash + 1;
    if (strncmp(q, "lib/", 4) != 0) return NULL;
    q += 4;
    static const char *abis[] = {"arm64/", "arm/", "x86_64/", "x86/", NULL};
    for (int a = 0; abis[a]; a++)
        if (strncmp(q, abis[a], strlen(abis[a])) == 0) { q += strlen(abis[a]); break; }
    /* rest = file path up to a non-path char */
    size_t rlen = 0;
    while (q[rlen] && (isalnum((unsigned char)q[rlen]) || strchr("_.-/+@~", q[rlen])))
        rlen++;
    if (rlen == 0) return NULL;
    char rest[512];
    if (rlen >= sizeof(rest)) return NULL;
    memcpy(rest, q, rlen); rest[rlen] = '\0';
    const char *fmts[] = {"%s/data/app/%s/lib/%s",
                          "%s/data/app/%s/lib/arm64/%s",
                          "%s/system/priv-app/%s/lib/%s",
                          "%s/system/priv-app/%s/lib/arm64/%s", NULL};
    for (int f = 0; fmts[f]; f++) {
        char cand[1600];
        snprintf(cand, sizeof(cand), fmts[f], g_vroot, dir, rest);
        struct stat st;
        if (stat(cand, &st) == 0) {
            if (verbose_on())
                log_line("lib-path resolve pkg=%s resolved=%s", dir, cand);
            *consumed = (q + rlen) - s;
            return strdup(cand);
        }
    }
    /* Cloned-from-host apps: the host-style path itself may exist
     * (host extracted the lib). Exec'ing that file is fine; its
     * arguments still go through guest translation. */
    {
        size_t olen = (q + rlen) - s;
        char orig[1600];
        if (olen < sizeof(orig)) {
            memcpy(orig, s, olen); orig[olen] = '\0';
            struct stat st;
            if (stat(orig, &st) == 0 && (st.st_mode & S_IXUSR)) {
                if (verbose_on())
                    log_line("lib-path resolve pkg=%s resolved=%s (host-original)", dir, orig);
                *consumed = olen;
                return strdup(orig);
            }
        }
    }
    if (verbose_on())
        log_line("lib-path resolve FAILED pkg=%s file=%s vroot=%s", dir, rest, g_vroot);
    return NULL;
}

static bool is_path_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' ||
           c == '/' || c == '~' || c == '+' || c == '@';
}

/*
 * Translate guest-absolute paths in a command string. A prefix matches
 * only at a path boundary: the previous char is not a path char (so
 * /foo/data/data is untouched) and the next char is '/', end of string,
 * or another non-path char (so bare `ls /data/data` and quoted paths
 * work, but /data/database does not match /data/data). Occurrences of
 * the virtual root itself are protected so already-real paths are not
 * translated twice.
 */
static char *translate(const char *cmd) {
    size_t cap = strlen(cmd) * 2 + 4096;
    char *out = malloc(cap);
    if (!out) return strdup(cmd);
    size_t olen = 0;
    size_t vlen = strlen(g_vroot);
    for (size_t i = 0; cmd[i];) {
        if (vlen && strncmp(cmd + i, g_vroot, vlen) == 0) {
            if (olen + vlen + 1 >= cap) { cap *= 2; out = realloc(out, cap); }
            memcpy(out + olen, cmd + i, vlen);
            olen += vlen;
            i += vlen;
            continue;
        }
        bool matched = false;
        if (cmd[i] == '/' && (i == 0 || !is_path_char(cmd[i - 1]))) {
            size_t consumed = 0;
            char *lib = resolve_lib_path(cmd + i, &consumed);
            if (lib) {
                size_t llen = strlen(lib);
                if (olen + llen + 1 >= cap) { cap = (cap + llen) * 2; out = realloc(out, cap); }
                memcpy(out + olen, lib, llen);
                olen += llen;
                i += consumed;
                free(lib);
                continue;
            }
        }
        if (cmd[i] == '/' && (i == 0 || !is_path_char(cmd[i - 1]))) {
            for (int r = 0; r < g_nrules; r++) {
                size_t glen = strlen(g_rules[r].guest);
                if (strncmp(cmd + i, g_rules[r].guest, glen) != 0) continue;
                char next = cmd[i + glen];
                if (next != '\0' && next != '/' && is_path_char(next)) continue;
                if (g_rules[r].skip_after &&
                    strncmp(cmd + i + glen, g_rules[r].skip_after,
                            strlen(g_rules[r].skip_after)) == 0)
                    continue;
                size_t rlen = strlen(g_rules[r].real);
                if (olen + rlen + 1 >= cap) { cap = (cap + rlen) * 2; out = realloc(out, cap); }
                memcpy(out + olen, g_rules[r].real, rlen);
                olen += rlen;
                i += glen;
                matched = true;
                break;
            }
        }
        if (!matched) {
            if (olen + 2 >= cap) { cap *= 2; out = realloc(out, cap); }
            out[olen++] = cmd[i++];
        }
    }
    out[olen] = '\0';
    return out;
}

/* Shell prelude: id/whoami/mount answer as virtual root even inside
 * compound commands. Functions override the toybox applets in sh. */
static const char *PRELUDE =
    "id() { case \"$1\" in "
    "-u) echo 0;; -g) echo 0;; -un|-nu) echo root;; -gn|-ng) echo root;; "
    "-G) echo 0;; *) echo \"uid=0(root) gid=0(root) groups=0(root) "
    "context=u:r:su:s0\";; esac; }; "
    "whoami() { echo root; }; "
    "mount() { if [ $# -eq 0 ]; then "
    "echo \"/dev/block/dm-0 on / type ext4 (ro,seclabel,relatime)\"; "
    "echo \"tmpfs on /dev type tmpfs (rw,seclabel,nosuid,relatime,mode=755)\"; "
    "echo \"/dev/block/dm-1 on /data type f2fs (rw,seclabel,nosuid,nodev,noatime)\"; "
    "echo \"tmpfs on /storage type tmpfs (rw,seclabel,nosuid,nodev,noexec,relatime,mode=755)\"; "
    "else command mount \"$@\"; fi; }; ";

static void setup_env(void) {
    const char *path = getenv("PATH");
    char newpath[2048];
    snprintf(newpath, sizeof(newpath),
             "%s/rootbin:/system/bin:/system/xbin:/vendor/bin:/odm/bin:%s",
             g_vroot, path ? path : "");
    setenv("PATH", newpath, 1);
    setenv("USER", "root", 1);
    setenv("LOGNAME", "root", 1);
    const char *pkg = getenv("OPENPHONE_GUEST_PKG");
    if (pkg && pkg[0]) {
        char home[1200];
        snprintf(home, sizeof(home), "%s/data/user/%s/%s", g_vroot, g_user, pkg);
        setenv("HOME", home, 1);
    }
}

/* Run one command through /system/bin/sh -c, inheriting stdio.
 * Returns the exit code (128+signal when killed). */
static int run_oneshot(const char *cmd) {
    char *translated = translate(cmd);
    size_t len = strlen(PRELUDE) + strlen(translated) + 1;
    char *full = malloc(len);
    snprintf(full, len, "%s%s", PRELUDE, translated);
    log_line("cmd=%s", cmd);
    if (verbose_on() && strcmp(translated, cmd) != 0)
        log_line("translated=%s", translated);
    pid_t pid = fork();
    if (pid == 0) {
        execl("/system/bin/sh", "sh", "-c", full, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    int code = WIFEXITED(status) ? WEXITSTATUS(status)
               : WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
    log_line("exit=%d cmd=%s", code, cmd);
    free(translated);
    free(full);
    return code;
}

#define MARKER "__OPENPHONE_SU_DONE__"

/*
 * Interactive mode: one persistent sh, commands relayed line by line.
 * After each command a marker echo reports completion + exit code; the
 * marker is stripped before output reaches the client, so the client
 * sees exactly the command's output, flushed per command, while shell
 * state (cd, variables) persists between commands like a real su shell.
 */
static int run_interactive(void) {
    int to_sh[2], from_sh[2], err_sh[2];
    if (pipe(to_sh) || pipe(from_sh) || pipe(err_sh)) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(to_sh[0], 0);
        dup2(from_sh[1], 1);
        dup2(err_sh[1], 2);
        close(to_sh[0]); close(to_sh[1]);
        close(from_sh[0]); close(from_sh[1]);
        close(err_sh[0]); close(err_sh[1]);
        execl("/system/bin/sh", "sh", (char *)NULL);
        _exit(127);
    }
    close(to_sh[0]); close(from_sh[1]); close(err_sh[1]);
    FILE *sh_in = fdopen(to_sh[1], "w");
    if (!sh_in) return 1;
    fputs(PRELUDE, sh_in);
    fputc('\n', sh_in);
    fflush(sh_in);

    char *line = NULL;
    size_t linecap = 0;
    ssize_t linelen;
    int last_code = 0;
    while ((linelen = getline(&line, &linecap, stdin)) >= 0) {
        while (linelen > 0 && (line[linelen - 1] == '\n' || line[linelen - 1] == '\r'))
            line[--linelen] = '\0';
        if (linelen == 0) continue;
        log_line("stdin-cmd=%s", line);
        if (strcmp(line, "exit") == 0 || strncmp(line, "exit ", 5) == 0) {
            last_code = atoi(line + 4);
            break;
        }
        char *translated = translate(line);
        if (verbose_on() && strcmp(translated, line) != 0)
            log_line("translated=%s", translated);
        fprintf(sh_in, "%s\necho %s$?\n", translated, MARKER);
        fflush(sh_in);
        free(translated);

        /* Relay stdout until the marker, stderr as it arrives. */
        char buf[8192];
        size_t blen = 0;
        bool done = false;
        char out_sample[4096]; size_t out_len = 0;
        char err_sample[1024]; size_t err_len = 0;
        while (!done) {
            struct pollfd pfds[2] = {
                {from_sh[0], POLLIN, 0},
                {err_sh[0], POLLIN, 0},
            };
            int pr = poll(pfds, 2, -1);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pfds[1].revents & (POLLIN | POLLHUP)) {
                char ebuf[4096];
                ssize_t n = read(err_sh[0], ebuf, sizeof(ebuf));
                if (n > 0) {
                    if (err_len < sizeof(err_sample)) {
                        size_t take = sizeof(err_sample) - err_len;
                        if (take > (size_t)n) take = n;
                        memcpy(err_sample + err_len, ebuf, take);
                        err_len += take;
                    }
                    ssize_t w = write(2, ebuf, n);
                    (void)w;
                }
            }
            if (pfds[0].revents & (POLLIN | POLLHUP)) {
                ssize_t n = read(from_sh[0], buf + blen, sizeof(buf) - blen - 1);
                if (n <= 0) { done = true; break; }
                blen += n;
                buf[blen] = '\0';
                char *mark = strstr(buf, MARKER);
                if (mark) {
                    if (mark > buf) {
                        if (out_len < sizeof(out_sample)) {
                            size_t take = sizeof(out_sample) - out_len;
                            if (take > (size_t)(mark - buf)) take = mark - buf;
                            memcpy(out_sample + out_len, buf, take);
                            out_len += take;
                        }
                        ssize_t w = write(1, buf, mark - buf);
                        (void)w;
                    }
                    last_code = atoi(mark + strlen(MARKER));
                    done = true;
                } else if (blen > sizeof(buf) / 2) {
                    /* Flush all but a possible partial marker tail. */
                    size_t keep = strlen(MARKER);
                    if (out_len < sizeof(out_sample)) {
                        size_t take = sizeof(out_sample) - out_len;
                        if (take > blen - keep) take = blen - keep;
                        memcpy(out_sample + out_len, buf, take);
                        out_len += take;
                    }
                    ssize_t w = write(1, buf, blen - keep);
                    (void)w;
                    memmove(buf, buf + blen - keep, keep);
                    blen = keep;
                }
            }
            if ((pfds[0].revents & POLLHUP) && !(pfds[0].revents & POLLIN))
                done = true;
        }
        log_line("stdin-exit=%d cmd=%s", last_code, line);
        if (out_len) log_output_sample("stdout", out_sample, out_len);
        if (err_len) log_output_sample("stderr", err_sample, err_len);
    }
    free(line);
    fclose(sh_in);
    close(from_sh[0]);
    close(err_sh[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    log_line("interactive-exit=%d", last_code);
    return last_code;
}

static void init_paths(void) {
    const char *vroot = getenv("OPENPHONE_VROOT");
    if (!vroot || !vroot[0]) {
        static const char *fallbacks[] = {
            "/data/user/0/top.niunaijun.blackbox/blackbox",
            "/data/data/top.niunaijun.blackbox/blackbox",
            NULL,
        };
        for (int i = 0; fallbacks[i]; i++) {
            struct stat st;
            if (stat(fallbacks[i], &st) == 0) { vroot = fallbacks[i]; break; }
        }
    }
    if (vroot) snprintf(g_vroot, sizeof(g_vroot), "%s", vroot);
    const char *user = getenv("OPENPHONE_GUEST_USER");
    if (user && user[0]) snprintf(g_user, sizeof(g_user), "%s", user);
    const char *logp = getenv("OPENPHONE_DEBUG_LOG");
    if (logp && logp[0]) {
        snprintf(g_log_path, sizeof(g_log_path), "%s", logp);
    } else if (g_vroot[0]) {
        /* <...>/blackbox -> <...>/files/openphone-debug.log */
        snprintf(g_log_path, sizeof(g_log_path), "%s", g_vroot);
        char *slash = strrchr(g_log_path, '/');
        if (slash) strcpy(slash, "/files/openphone-debug.log");
    }
}

int main(int argc, char **argv) {
    init_paths();
    build_rules();
    setup_env();
    signal(SIGPIPE, SIG_IGN);

    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];

    /* argv log: one line, space-joined. */
    {
        char joined[2048] = "";
        for (int i = 0; i < argc; i++) {
            strncat(joined, i ? " " : "", sizeof(joined) - strlen(joined) - 1);
            strncat(joined, argv[i], sizeof(joined) - strlen(joined) - 1);
        }
        char cwd[1024] = "?";
        if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), "?");
        log_line("argv=%s uid=%d cwd=%s pkg=%s vroot=%s user=%s path=%s",
                 joined, (int)getuid(), cwd,
                 getenv("OPENPHONE_GUEST_PKG") ?: "?",
                 g_vroot, g_user, getenv("PATH") ?: "?");
    }

    if (strcmp(base, "busybox") == 0 || strcmp(base, "toybox") == 0) {
        /* Translate path arguments, then hand over to toybox. */
        char **args = calloc(argc + 2, sizeof(char *));
        args[0] = "toybox";
        for (int i = 1; i < argc; i++) args[i] = translate(argv[i]);
        args[argc] = NULL;
        execv("/system/bin/toybox", args);
        fprintf(stderr, "busybox: toybox not available\n");
        return 127;
    }

    const char *command = NULL;
    char joined_cmd[4096] = "";
    bool want_interactive = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-c") == 0 || strcmp(a, "--command") == 0) {
            /* Rest of argv is the command (joined with spaces). */
            for (int j = i + 1; j < argc; j++) {
                if (joined_cmd[0]) strncat(joined_cmd, " ", sizeof(joined_cmd) - strlen(joined_cmd) - 1);
                strncat(joined_cmd, argv[j], sizeof(joined_cmd) - strlen(joined_cmd) - 1);
            }
            command = joined_cmd;
            break;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
            /* Widely-accepted Magisk format "<version>:MAGISK".
             * MiXplorer probes root with exactly `su -v` and never
             * proceeded past it when we answered a free-form string
             * ("OpenPhone virtual su 2.0") it could not parse. */
            printf("30.6:MAGISK\n");
            fflush(stdout);
            log_line("version-probe argv=%s stdout=30.6:MAGISK exit=0", a);
            return 0;
        } else if (strcmp(a, "-V") == 0) {
            printf("30600\n");
            fflush(stdout);
            log_line("version-probe argv=%s stdout=30600 exit=0", a);
            return 0;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("usage: su [-c command] [user]\n");
            return 0;
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "--shell") == 0) {
            /* su -s /system/bin/sh [user]: interactive shell session. */
            i++; /* skip shell path */
            want_interactive = true;
        } else if (strncmp(a, "--shell=", 8) == 0) {
            want_interactive = true;
        } else if (strcmp(a, "-u") == 0 || strcmp(a, "--user") == 0) {
            i++; /* skip user value */
        } else if (strcmp(a, "--") == 0) {
            /* Everything after -- is the command. */
            for (int j = i + 1; j < argc; j++) {
                if (joined_cmd[0]) strncat(joined_cmd, " ", sizeof(joined_cmd) - strlen(joined_cmd) - 1);
                strncat(joined_cmd, argv[j], sizeof(joined_cmd) - strlen(joined_cmd) - 1);
            }
            if (joined_cmd[0]) command = joined_cmd;
            break;
        } else if (strcmp(a, "--mount-master") == 0 ||
                   strcmp(a, "--login") == 0 ||
                   strcmp(a, "--preserve-environment") == 0 ||
                   strcmp(a, "--interactive") == 0) {
            /* Magisk flags: we already run in the guest mount space. */
            continue;
        } else if (a[0] == '-' && a[1] != '\0' &&
                   strspn(a + 1, "Mmplis") == strlen(a + 1)) {
            /* Combined short flags: -M (mount-master, MiXplorer uses
             * `su -M /system/bin/sh`), -mm, -p, -l, -i, -s handled
             * above when separate. Ignore: virtual root either way. */
            continue;
        } else if (a[0] == '-' && a[1] != '\0') {
            continue; /* unknown flag: ignore rather than fail */
        } else if (strcmp(a, "root") == 0 || strcmp(a, "shell") == 0 ||
                   strcmp(a, "system") == 0 ||
                   (a[0] >= '0' && a[0] <= '9' && atoi(a) >= 0 &&
                    strspn(a, "0123456789") == strlen(a))) {
            continue; /* user argument */
        } else {
            /* Bare command: su ls /data/data */
            for (int j = i; j < argc; j++) {
                if (joined_cmd[0]) strncat(joined_cmd, " ", sizeof(joined_cmd) - strlen(joined_cmd) - 1);
                strncat(joined_cmd, argv[j], sizeof(joined_cmd) - strlen(joined_cmd) - 1);
            }
            command = joined_cmd;
            break;
        }
    }

    /* `su -M /system/bin/sh` (MiXplorer) and friends ask for an
     * interactive shell session, NOT a one-shot command. Running it
     * as `sh -c "<prelude> /system/bin/sh"` spawned a nested shell
     * WITHOUT the id/whoami prelude functions, so `id` answered the
     * real uid, MiXplorer judged root broken and retried forever
     * (phone log: repeated `su -M /system/bin/sh`, no exit line).
     * A bare shell path as the whole command = interactive session
     * in the prelude shell, stdin/stdout relayed per command. */
    if (command && (strcmp(command, "/system/bin/sh") == 0 ||
                    strcmp(command, "sh") == 0 ||
                    strcmp(command, "/bin/sh") == 0 ||
                    strcmp(command, "bash") == 0 ||
                    strcmp(command, "/system/bin/bash") == 0)) {
        log_line("interactive-shell via=bare-shell cmd=%s", command);
        return run_interactive();
    }
    if (want_interactive && !command) {
        log_line("interactive-shell via=-s");
        return run_interactive();
    }

    if (command) {
        if (!command[0]) return 0;
        return run_oneshot(command);
    }
    return run_interactive();
}
