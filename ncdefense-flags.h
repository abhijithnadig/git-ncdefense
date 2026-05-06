/*
 * ncdefense-flags.h — user-space secret bits for eBPF LSM integration
 *
 * Git sets bits 30 or 31 in the flags argument of openat().
 * The kernel strips these via VALID_OPEN_FLAGS, but a BPF raw tracepoint
 * on sys_enter intercepts the arguments BEFORE any processing, so the
 * eBPF LSM can see the original bits.
 *
 * This approach requires NO kernel patch — only a raw tracepoint program.
 *
 * Usage: replace open(path, flags) with git_open_internal(path) or
 *        git_open_external(path, flags, mode) at the call sites.
 */
#ifndef NCDEFENSE_FLAGS_H
#define NCDEFENSE_FLAGS_H

#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>

/* Custom bits — kernel strips them, but BPF raw tracepoint sees them */
#define O_GIT_INTERNAL  (1 << 30)
#define O_GIT_EXTERNAL  (1U << 31)

/*
 * Open a .git/ internal file for reading.
 * Sets O_GIT_INTERNAL (bit 30) so the raw tracepoint captures it.
 * The kernel will strip this bit before VFS processing, but that's fine —
 * the BPF raw tracepoint already recorded it before stripping.
 */
static inline int git_open_internal(const char *path)
{
    return syscall(SYS_openat, AT_FDCWD, path,
                   O_RDONLY | O_CLOEXEC | O_GIT_INTERNAL, 0);
}

/*
 * Create a workspace file (checkout).
 * Sets O_GIT_EXTERNAL (bit 31) so the BPF LSM logs collision-defense policy.
 */
static inline int git_open_external(const char *path, int flags, unsigned int mode)
{
    return syscall(SYS_openat, AT_FDCWD, path,
                   flags | O_GIT_EXTERNAL, mode);
}

#endif /* NCDEFENSE_FLAGS_H */
