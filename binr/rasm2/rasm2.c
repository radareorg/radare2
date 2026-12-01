/* radare - LGPL - Copyright 2009-2020 - pancake */

#include <r_main.h>

#if __linux__
#include <linux/memfd.h>
#include <sys/syscall.h>
#elif __APPLE__
#include <spawn.h>
#include <sys/wait.h>
#endif

#if defined(SYS_memfd_create) && defined(MFD_CLOEXEC)
#define RASM2_SCRIPT_MEMFD 1
#endif

#if defined(RASM2_SCRIPT_MEMFD) || __APPLE__ || R2__WINDOWS__
static bool is_assembly_script(const char *file) {
	if (!r_str_endswith (file, ".asm") || !r_file_is_regular (file)) {
		return false;
	}
	const char header[] = "#!rasm2";
	const int length = sizeof (header) - 1;
	int size = 0;
	char *prefix = r_file_slurp_range (file, 0, length + 2, &size);
	bool script = prefix && size > length && !memcmp (prefix, header, length)
		&& (prefix[length] == '\n' || (size == length + 2 && prefix[length] == '\r' && prefix[length + 1] == '\n'));
	free (prefix);
	return script;
}

static int launch_assembly_image(const char *image, R_UNUSED int argc, const char *argv[]) {
#if R2__WINDOWS__
	char *command = r_str_format_msvc_argv (argc, argv);
	wchar_t *command_wide = command? r_utf8_to_utf16 (command): NULL;
	wchar_t *image_wide = r_utf8_to_utf16 (image);
	free (command);
	if (!command_wide || !image_wide) {
		free (command_wide);
		free (image_wide);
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
	const bool started = CreateProcessW (image_wide, command_wide, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &process);
	const DWORD error = started? 0: GetLastError ();
	free (command_wide);
	free (image_wide);
	if (!started) {
		R_LOG_ERROR ("Cannot run assembly script '%s' (Windows error %lu)", argv[0], (unsigned long)error);
		return 1;
	}
	DWORD status = 1;
	if (WaitForSingleObject (process.hProcess, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess (process.hProcess, &status)) {
		R_LOG_ERROR ("Cannot get exit status for assembly script '%s'", argv[0]);
	}
	CloseHandle (process.hThread);
	CloseHandle (process.hProcess);
	return (int)status;
#elif __APPLE__
	pid_t pid;
	int error = posix_spawn (&pid, image, NULL, NULL, (char *const *)argv, r_sys_get_environ ());
	if (error) {
		R_LOG_ERROR ("Cannot run assembly script '%s' (%s)", argv[0], strerror (error));
		return 1;
	}
	int status;
	pid_t waited;
	do {
		waited = waitpid (pid, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited < 0) {
		R_LOG_ERROR ("Cannot get exit status for assembly script '%s' (%s)", argv[0], strerror (errno));
		return 1;
	}
	return WIFEXITED (status)? WEXITSTATUS (status): 128 + WTERMSIG (status);
#else
	execv (image, (char *const *)argv);
	R_LOG_ERROR ("Cannot run assembly script '%s' (%s)", argv[0], strerror (errno));
	return 1;
#endif
}

static int run_assembly_script(int argc, const char *argv[]) {
#if defined(RASM2_SCRIPT_MEMFD)
	int fd = syscall (SYS_memfd_create, "rasm2", MFD_CLOEXEC);
	if (fd < 0) {
		R_LOG_ERROR ("Cannot create executable image (%s)", strerror (errno));
		return 1;
	}
	char *image = r_str_newf ("/proc/self/fd/%d", fd);
	if (!image) {
		close (fd);
		return 1;
	}
#else
	char *image = NULL;
	int fd = r_file_mkstemp ("rasm2", &image);
	if (fd < 0) {
		R_LOG_ERROR ("Cannot create a temporary executable image");
		return 1;
	}
	close (fd);
#endif
	const char *args[] = { "ragg2", "-F", "-o", image, "--", argv[0], NULL };
	int result = r_main_ragg2 (R_ARRAY_SIZE (args) - 1, args);
	if (!result) {
		result = launch_assembly_image (image, argc, argv);
	}
#if defined(RASM2_SCRIPT_MEMFD)
	close (fd);
#else
	r_file_rm (image);
#endif
	free (image);
	return result;
}
#endif

int main(int argc, const char *argv[]) {
	r_main_mycons ();
#if defined(RASM2_SCRIPT_MEMFD) || __APPLE__ || R2__WINDOWS__
	if (argc > 1 && is_assembly_script (argv[1])) {
		return run_assembly_script (argc - 1, argv + 1);
	}
#endif
	return r_main_rasm2 (argc, argv);
}
