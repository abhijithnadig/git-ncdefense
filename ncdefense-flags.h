/*
 * ncdefense-flags.h — git-side IPC for the ncdefense eBPF LSM
 *
 * Two mechanisms live here:
 *
 * 1. Open-flag signalling (O_SYSHIGH / O_SYSLOW)
 *    Git sets bits 30 or 31 in openat() flags.  The kernel strips them via
 *    VALID_OPEN_FLAGS, but a BPF raw_tracepoint/sys_enter captures the raw
 *    args first so the LSM hook can read them.
 *
 *    O_SYSHIGH — git accessing its own registered .git/ files (high integrity)
 *    O_SYSLOW  — git writing workspace files during checkout (low integrity)
 *
 * 2. .git/ registration (ncdefense_register_git_dir)
 *    At git init / startup, git stats its .git/ entries and sends
 *    {st_dev, st_ino, path} datagrams to ncdefense over a Unix socket.
 *    ncdefense inserts those inodes into g_ProtectedFiles so the BPF
 *    hook can enforce the SYSHIGH/SYSLOW policy without needing xattrs.
 */
#ifndef NCDEFENSE_FLAGS_H
#define NCDEFENSE_FLAGS_H

#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <stdlib.h>

/* ── open-flag bits ──────────────────────────────────────────────────────── */

#define O_SYSHIGH  (1 << 30)   /* git reading its own .git/ internals   */
#define O_SYSLOW  (1U << 31)  /* git writing a workspace file (checkout)*/

/* Open a .git/ internal file for reading.  Sets O_SYSHIGH so the BPF
 * raw tracepoint records it before the kernel strips the unknown bit. */
static inline int git_open_syshigh(const char *path)
{
    return syscall(SYS_openat, AT_FDCWD, path,
                   O_RDONLY | O_CLOEXEC | O_SYSHIGH, 0);
}

/* Create / open a workspace file during checkout.  Sets O_SYSLOW so
 * the BPF hook can distinguish checkout writes from .git/ internal writes. */
static inline int git_open_syslow(const char *path, int flags, unsigned int mode)
{
    return syscall(SYS_openat, AT_FDCWD, path, flags | O_SYSLOW, mode);
}

/* ── .git/ registration protocol ────────────────────────────────────────── */

/* Unix-domain socket path shared between git and ncdefense. */
#define NCDEFENSE_REG_SOCK  "/tmp/ncdefense.sock"

/* One datagram per protected inode sent from git to ncdefense. */
struct ncdefense_reg_msg {
    uint64_t st_dev;              /* raw glibc st_dev (new_encode_dev format) */
    uint64_t st_ino;              /* raw st_ino                               */
    char     path[256];           /* human-readable path for ncdefense logs   */
    char     canonical_name[64];  /* basename of path — stored in BPF map     */
};

/*
 * Register all standard .git/ entries with ncdefense.
 * Called after git init creates the directory structure.
 * Silently no-ops if ncdefense is not running.
 */
static inline void ncdefense_register_git_dir(const char *git_dir)
{
    /* Resolve to absolute path — git_dir may be relative to cwd. */
    char abs_git_dir[PATH_MAX];
    if (!realpath(git_dir, abs_git_dir))
        return;   /* path doesn't exist, nothing to register */

    int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (sock < 0)
        return;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, NCDEFENSE_REG_SOCK, sizeof(addr.sun_path) - 1);

    /* Known entries to protect inside .git/ — the same set the BPF
     * hook cares about.  Empty string means git_dir itself. */
    static const char *const entries[] = {
        "", "HEAD", "config",
        "hooks", "info",
        "refs", "refs/heads", "refs/tags",
        "objects", "objects/info", "objects/pack",
        NULL
    };

    char full[PATH_MAX];
    struct ncdefense_reg_msg msg;
    struct stat st;

    for (int i = 0; entries[i]; i++) {
        if (entries[i][0] == '\0')
            strncpy(full, abs_git_dir, sizeof(full) - 1);
        else
            snprintf(full, sizeof(full), "%s/%s", abs_git_dir, entries[i]);
        full[sizeof(full) - 1] = '\0';

        if (stat(full, &st) < 0)
            continue;   /* path doesn't exist yet — skip silently */

        memset(&msg, 0, sizeof(msg));
        msg.st_dev = (uint64_t)st.st_dev;
        msg.st_ino = (uint64_t)st.st_ino;
        strncpy(msg.path, full, sizeof(msg.path) - 1);
        /* canonical_name is the last path component — what the kernel sees
         * in nd->last.name during traversal.  strrchr gives the basename. */
        const char *slash = strrchr(full, '/');
        strncpy(msg.canonical_name,
                slash ? slash + 1 : full,
                sizeof(msg.canonical_name) - 1);

        sendto(sock, &msg, sizeof(msg), 0,
               (struct sockaddr *)&addr, sizeof(addr));
    }

    close(sock);
}

#endif /* NCDEFENSE_FLAGS_H */
