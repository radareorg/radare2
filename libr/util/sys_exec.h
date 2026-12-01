/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_UTIL_SYS_EXEC_H
#define R_UTIL_SYS_EXEC_H

#include <r_util.h>

#if !R2__WINDOWS__ && (LIBC_HAVE_FORK || __APPLE__)
#include <spawn.h>
#include <sys/wait.h>
#endif

static inline int r_sys_exec_program(const char *path, size_t argc R_UNUSED, const char *argv[], bool replace R_UNUSED) {
	if (!r_sandbox_check (R_SANDBOX_GRAIN_EXEC)) {
		return 1;
	}
#if R2__WINDOWS__
	char *command = r_str_format_msvc_argv (argc, argv);
	wchar_t *command_wide = command? r_utf8_to_utf16 (command): NULL;
	wchar_t *path_wide = r_utf8_to_utf16 (path);
	free (command);
	if (!command_wide || !path_wide) {
		free (command_wide);
		free (path_wide);
		return 1;
	}
	STARTUPINFOW startup = {
		.cb = sizeof (startup),
		.dwFlags = STARTF_USESTDHANDLES,
		.hStdInput = GetStdHandle (STD_INPUT_HANDLE),
		.hStdOutput = GetStdHandle (STD_OUTPUT_HANDLE),
		.hStdError = GetStdHandle (STD_ERROR_HANDLE),
	};
	PROCESS_INFORMATION process = {0};
	const bool started = CreateProcessW (path_wide, command_wide, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &process);
	const DWORD error = started? 0: GetLastError ();
	free (command_wide);
	free (path_wide);
	if (!started) {
		R_LOG_ERROR ("Cannot execute '%s' (Windows error %lu)", argv[0], (unsigned long)error);
		return 1;
	}
	DWORD status = 1;
	if (WaitForSingleObject (process.hProcess, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess (process.hProcess, &status)) {
		R_LOG_ERROR ("Cannot get exit status for '%s'", argv[0]);
	}
	CloseHandle (process.hThread);
	CloseHandle (process.hProcess);
	return (int)status;
#else
#if R2__UNIX__ && !__wasi__
	if (replace) {
		execv (path, (char *const *)argv);
		R_LOG_ERROR ("Cannot execute '%s' (%s)", argv[0], strerror (errno));
		return 1;
	}
#endif
#if LIBC_HAVE_FORK || __APPLE__
	pid_t pid;
	int error = posix_spawn (&pid, path, NULL, NULL, (char *const *)argv, r_sys_get_environ ());
	if (error) {
		R_LOG_ERROR ("Cannot execute '%s' (%s)", argv[0], strerror (error));
		return 1;
	}
	int status;
	pid_t waited;
	do {
		waited = waitpid (pid, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited == pid) {
		return WIFEXITED (status)? WEXITSTATUS (status): 128 + WTERMSIG (status);
	}
	R_LOG_ERROR ("Cannot get exit status for '%s' (%s)", argv[0], strerror (errno));
#else
	R_LOG_ERROR ("Process execution is unsupported on this platform");
#endif
	return 1;
#endif
}

#endif
