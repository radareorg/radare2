#ifndef R_SANDBOX_H
#define R_SANDBOX_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __FreeBSD__
#include <sys/param.h>

#if __FreeBSD_version >= 1000000
#define HAVE_CAPSICUM 1
#else
#define HAVE_CAPSICUM 0
#endif
#else
#define HAVE_CAPSICUM 0
#endif
/**
 * This function verifies that the given path is allowed. Paths are allowed only if they don't
 * contain .. components (which would indicate directory traversal) and they are relative.
 * Paths pointing into the webroot are an exception: For reaching the webroot, .. and absolute
 * path are ok.
 */
#if R2__WINDOWS__
R_API HANDLE r_sandbox_opendir(const char *path, WIN32_FIND_DATAW *entry);
#else
#include <dirent.h>
R_API DIR* r_sandbox_opendir(const char *path);
#endif
R_API int r_sandbox_truncate(int fd, ut64 length);
R_API int r_sandbox_lseek(int fd, ut64 addr, int mode);
R_API int r_sandbox_close(int fd);
R_API int r_sandbox_read(int fd, ut8 *buf, int len);
R_API int r_sandbox_write(int fd, const ut8 *buf, int len);
R_API int r_sandbox_system(const char *x, int fork);
R_API FILE *r_sandbox_popen(const char *cmd, const char *mode);
R_API bool r_sandbox_creat(const char *path, int mode);
R_API int r_sandbox_open(const char *path, int mode, int perm);
R_API FILE *r_sandbox_fopen(const char *path, const char *mode);
R_API int r_sandbox_chdir(const char *path);
R_API bool r_sandbox_check_path(const char *path);
R_API int r_sandbox_kill(int pid, int sig);

/* management */
#define R_SANDBOX_GRAIN_NONE (0U)
#define R_SANDBOX_GRAIN_SOCKET (1U)
#define R_SANDBOX_GRAIN_DISK (2U)
#define R_SANDBOX_GRAIN_FILES (4U)
#define R_SANDBOX_GRAIN_EXEC (8U)
#define R_SANDBOX_GRAIN_ENVIRON (16U)
#define R_SANDBOX_GRAIN_NETWORK (32U)
#define R_SANDBOX_GRAIN_HIDDEN (64U)
#define R_SANDBOX_GRAIN_SCRIPT (128U)
#define R_SANDBOX_GRAIN_ALL UT32_MAX

R_API bool r_sandbox_enable(bool e);
R_API bool r_sandbox_disable(bool e);
R_API ut32 r_sandbox_grain(ut32 mask);
// Parse without changing sandbox state; leave mask unchanged on failure.
R_API bool r_sandbox_grain_parse(const char *R_NONNULL expr, ut32 *R_NONNULL mask);
R_API bool r_sandbox_check(ut32 mask);
// Tell if this thread is sandboxed and which permissions it holds.
R_API bool r_sandbox_policy(ut32 *R_NONNULL grain);
R_API bool r_sandbox_check_localhost(const char *str);
R_API bool r_sandbox_check_connect(const char *str);
typedef void *(*RSandboxCallback)(void *user);
R_API void *r_sandbox_run(ut32 grain, RSandboxCallback callback, void *user);
R_API void *r_sandbox_run_path(ut32 grain, R_UNOWNED const char *path, RSandboxCallback callback, void *user);
// Project authorization is inherited from the outer policy; ordinary writes
// do not receive the project write exemption.
R_API void *r_sandbox_run_project_path(ut32 grain, R_UNOWNED const char *path, RSandboxCallback callback, void *user);
R_API bool r_sandbox_project_mkdir(const char *path);
R_API bool r_sandbox_project_dump(const char *path, const ut8 *buf, st64 len);
R_API bool r_sandbox_check_writepath(const char *path);
R_API bool r_sandbox_check_readpath(const char *path);

#ifdef __cplusplus
}
#endif

#endif //  R_SANDBOX_H
