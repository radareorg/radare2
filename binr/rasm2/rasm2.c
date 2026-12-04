/* radare - LGPL - Copyright 2009-2020 - pancake */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <r_main.h>
#include "../../libr/util/sys_exec.h"

#if __linux__
#include <sys/mman.h>
#include <sys/syscall.h>
#endif

#if defined(SYS_memfd_create) && defined(MFD_CLOEXEC)
#define RASM2_SCRIPT_MEMFD 1
#else
#define RASM2_SCRIPT_MEMFD 0
#endif

#if RASM2_SCRIPT_MEMFD || __APPLE__ || R2__WINDOWS__
static int run_assembly_script(int argc, const char *argv[]) {
#if RASM2_SCRIPT_MEMFD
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
		result = r_sys_exec_program (image, argc, argv, RASM2_SCRIPT_MEMFD);
	}
#if RASM2_SCRIPT_MEMFD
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
	if (argc > 1 && !strcmp (argv[1], "-x")) {
		if (argc < 3 || !r_str_endswith (argv[2], ".asm") || !r_file_is_regular (argv[2])) {
			R_LOG_ERROR ("The -x option requires a regular .asm file");
			return 1;
		}
#if RASM2_SCRIPT_MEMFD || __APPLE__ || R2__WINDOWS__
		return run_assembly_script (argc - 2, argv + 2);
#else
		R_LOG_ERROR ("Assembly script execution is unsupported on this platform");
		return 1;
#endif
	}
	return r_main_rasm2 (argc, argv);
}
