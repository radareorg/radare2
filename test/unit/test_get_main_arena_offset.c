#include <r_bin.h>
#include <r_core.h>
#include <math.h>
#include "../../libr/include/r_heap_glibc.h"
#define R_INCLUDE_BEGIN 1
#include "../../libr/core/dmh_glibc.inc.c"
#undef R_INCLUDE_BEGIN
#include "minunit.h"

#if R_SYS_ENDIAN == 0 && (R_SYS_BITS & 64)
#define TEST_ARENA 1
#else
#define TEST_ARENA 0
#endif

bool test_get_main_arena_offset_with_symbol(void) {
	RCore * core = r_core_new();
	GHT arena_offset;

	// 2.21
	arena_offset = 0;
	arena_offset = GH (get_main_arena_offset_with_symbol) (core, "bins/elf/libc-2.21-debug.so");
	mu_assert_eq (arena_offset, 0x003c4c00, "Incorrect main_arena_offset for debug 2.21");

	// 2.26
	arena_offset = 0;
	arena_offset = GH (get_main_arena_offset_with_symbol) (core, "bins/elf/libc-2.26-debug.so");
	mu_assert_eq (arena_offset, 0x003dac20, "Incorrect main_arena_offset for debug 2.26");

	r_core_free (core);
	mu_end;
}

#if TEST_ARENA
bool test_get_main_arena_offset_with_relocs(void) {
	RCore *core = r_core_new ();

	GHT arena_offset;
	core->dbg->glibc_version_resolved = true;

	// 2.21
	arena_offset = 0;
	core->dbg->glibc_version_d = 2.21;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.21.so");
	mu_assert_eq (arena_offset, 0x3c4c00, "Incorrect main_arena_offset for 2.21");

	// 2.23
	arena_offset = 0;
	core->dbg->glibc_version_d = 2.23;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.23.so");
	mu_assert_eq (arena_offset, 0x3c4b20, "Incorrect main_arena_offset for 2.23");

	// 2.26
	arena_offset = 0;
	core->dbg->glibc_version_d = 2.26;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.26.so");
	mu_assert_eq (arena_offset, 0x3dac20, "Incorrect main_arena_offset for 2.26");

	// 2.27
	arena_offset = 0;
	core->dbg->glibc_version_d = 2.27;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.27.so");
	mu_assert_eq (arena_offset, 0x3ebc40, "Incorrect main_arena_offset for 2.27");

	// 2.28
	arena_offset = 0;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc.so.6");
	mu_assert_eq (arena_offset, 0x1beaa0, "Incorrect main_arena_offset for 2.28");

	// 2.31
	arena_offset = 0;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.31.so");
	mu_assert_eq (arena_offset, 0x1bf9e0, "Incorrect main_arena_offset for 2.31");

	// 2.32
	arena_offset = 0;
	arena_offset = GH (get_main_arena_offset_with_relocs) (core, "bins/elf/libc-2.32.so");
	mu_assert_eq (arena_offset, 0x1c2a00, "Incorrect main_arena_offset for 2.32");

	r_core_free (core);
	mu_end;
}
#endif

// Elf64_Shdr of the named section in a little endian ELF64 image
static ut8 *elf64_section_header(ut8 *elf, size_t size, const char *name) {
	if (size < 0x40) {
		return NULL;
	}
	const ut64 shoff = r_read_le64 (elf + 0x28);
	const ut16 shnum = r_read_le16 (elf + 0x3c);
	const ut16 shstrndx = r_read_le16 (elf + 0x3e);
	if (shstrndx >= shnum || shoff > size || shnum * 0x40 > size - shoff) {
		return NULL;
	}
	const ut64 stroff = r_read_le64 (elf + shoff + shstrndx * 0x40 + 0x18);
	const size_t name_size = strlen (name) + 1;
	ut16 i;
	for (i = 0; i < shnum; i++) {
		ut8 *shdr = elf + shoff + i * 0x40;
		const ut64 name_at = stroff + r_read_le32 (shdr);
		if (name_at < size && name_size <= size - name_at && !memcmp (elf + name_at, name, name_size)) {
			return shdr;
		}
	}
	return NULL;
}

static GHT main_arena_offset_with_data_size(RCore *core, ut8 *elf, size_t size, ut8 *data_shdr, ut64 data_size) {
	GHT arena_offset = 0;
	char *libc_path = r_file_temp ("libc");
	if (!libc_path) {
		return arena_offset;
	}
	r_write_le64 (data_shdr + 0x20, data_size);
	if (r_file_dump (libc_path, elf, size, false)) {
		arena_offset = GH (get_main_arena_offset_with_relocs) (core, libc_path);
	}
	r_file_rm (libc_path);
	free (libc_path);
	return arena_offset;
}

bool test_get_main_arena_offset_with_relocs_data_size(void) {
	RCore *core = r_core_new ();
	core->dbg->glibc_version_resolved = true;
	core->dbg->glibc_version_d = 2.27;

	size_t size = 0;
	ut8 *elf = (ut8 *)r_file_slurp ("bins/elf/libc-2.27.so", &size);
	mu_assert_notnull (elf, "Cannot read libc-2.27.so");
	ut8 *data_shdr = elf64_section_header (elf, size, ".data");
	mu_assert_notnull (data_shdr, "Cannot find .data section header in libc-2.27.so");
	const ut64 data_vaddr = r_read_le64 (data_shdr + 0x10);
	const ut64 main_arena_end = 0x3ebc40 + sizeof (GH(RHeap_MallocState_227));
	GHT arena_offset;

	// .data claims more bytes than the file has and cannot be read
	arena_offset = main_arena_offset_with_data_size (core, elf, size, data_shdr, size);
	mu_assert_eq (arena_offset, GHT_MAX, "main_arena found in unreadable .data");

	// .data ends one byte before the end of main_arena
	arena_offset = main_arena_offset_with_data_size (core, elf, size, data_shdr, main_arena_end - data_vaddr - 1);
	mu_assert_eq (arena_offset, GHT_MAX, "main_arena found beyond the end of .data");

#if TEST_ARENA
	// .data ends where main_arena ends
	arena_offset = main_arena_offset_with_data_size (core, elf, size, data_shdr, main_arena_end - data_vaddr);
	mu_assert_eq (arena_offset, 0x3ebc40, "Incorrect main_arena_offset at the end of .data");
#endif

	free (elf);
	r_core_free (core);
	mu_end;
}

bool all_tests (void) {
	mu_run_test (test_get_main_arena_offset_with_symbol);
#if TEST_ARENA
	mu_run_test (test_get_main_arena_offset_with_relocs);
#endif
	mu_run_test (test_get_main_arena_offset_with_relocs_data_size);
	return tests_passed != tests_run;
}

int main (int argc, char **argv) {
	return all_tests ();
}
