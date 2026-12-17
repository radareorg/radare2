/* radare - LGPL - Copyright 2008-2026 - nibble, pancake, alvaro_fe */

// R2R db/formats/elf/versioninfo
// R2R db/formats/elf/reloc
// R2R db/formats/elf/gnu-debugdata
#define R_LOG_ORIGIN "elf"
#include <r_types.h>
#include <r_util.h>
#include <sdb/ht_su.h>
#include "elf.h"
#include "../../i/private.h"

/// XXX this should be a runtime option
#define PERMIT_UNNAMED_SYMBOLS 0

#define DT_AARCH64_PAC_PLT (DT_LOPROC + 3)


#define ELF_PAGE_MASK 0xFFFFFFFFFFFFF000LL
#define ELF_PAGE_SIZE 4096

#define R_ELF_NO_RELRO 0
#define R_ELF_PART_RELRO 1
#define R_ELF_FULL_RELRO 2

#define MAX_REL_RELA_SZ (sizeof (Elf_(Rel)) > sizeof (Elf_(Rela))? sizeof (Elf_(Rel)): sizeof (Elf_(Rela)))

#define READ8(x, i) r_read_ble8((x) + (i)); (i) += 1
#define READ16(x, i) r_read_ble16((x) + (i), eo->endian); (i) += 2
#define READ32(x, i) r_read_ble32((x) + (i), eo->endian); (i) += 4
#define READ64(x, i) r_read_ble64((x) + (i), eo->endian); (i) += 8

#define BREAD8(x, i) r_buf_read_ble8_at (x, i); (i) += 1
#define BREAD16(x, i) r_buf_read_ble16_at (x, i, eo->endian); (i) += 2
#define BREAD32(x, i) r_buf_read_ble32_at (x, i, eo->endian); (i) += 4
#define BREAD64(x, i) r_buf_read_ble64_at (x, i, eo->endian); (i) += 8
#define NUMENTRIES_ROUNDUP(sectionsize, entrysize) (((sectionsize) + (entrysize) - 1) / (entrysize))

#define round_up(a) ((((a) + (4) - (1)) / (4)) * (4))

#define EF_MIPS_ABI_O32                0x00001000  /* O32 ABI.  */
#define EF_MIPS_ABI_O64                0x00002000  /* O32 extended for 64 bit.  */
#define EF_MIPS_ABI            0x0000f000

/* ARCH_ASE */
#define EF_MIPS_MICROMIPS      0x02000000 /* microMIPS */
#define EF_MIPS_ARCH_ASE_M16   0x04000000 /* Has Mips-16 ISA extensions */
#define EF_MIPS_ARCH_ASE_MDMX  0x08000000 /* Has MDMX multimedia extensions */
#define EF_MIPS_ARCH_ASE       0x0f000000 /* Mask for EF_MIPS_ARCH_ASE_xxx flags */

static bool reloc_fill_local_address(ELFOBJ *eo);
static bool compute_has_nx(ELFOBJ *eo);
static inline bool is_elfclass64(Elf_(Ehdr) * h) {
	return h->e_ident[EI_CLASS] == ELFCLASS64;
}

// every string table in ELFOBJ is allocated with a trailing NUL, so any
// offset inside it yields a bounded C string. returns NULL when out of range
static inline const char *strtab_str(const char *strtab, size_t strtab_size, ut64 off) {
	return (strtab && off < strtab_size)? strtab + off: NULL;
}

static bool is_intel(const ELFOBJ *eo) {
	switch (eo->ehdr.e_machine) {
	case EM_386:
	case EM_X86_64:
	case EM_IAMCU:
		return true;
	}
	return false;
}

static bool is_mips_o32(Elf_(Ehdr) *h) {
	if (h->e_ident[EI_CLASS] != ELFCLASS32) {
		return false;
	}
	if ((h->e_flags & EF_MIPS_ABI2) != 0) {
		return false;
	}
	if ((h->e_flags & EF_MIPS_ABI) != 0 && (h->e_flags & EF_MIPS_ABI) != EF_MIPS_ABI_O32) {
		return false;
	}
	return true;
}

static bool is_mips_micro(Elf_(Ehdr) *h) {
	if (h->e_ident[EI_CLASS] != ELFCLASS32) {
		return false;
	}
	if ((h->e_flags & EF_MIPS_MICROMIPS) != 0) {
		return true;
	}
	return false;
}

static bool is_mips_n32(Elf_(Ehdr) *h) {
	if (h->e_ident[EI_CLASS] != ELFCLASS32) {
		return false;
	}
	if ((h->e_flags & EF_MIPS_ABI2) == 0 || (h->e_flags & EF_MIPS_ABI) != 0) {
		return false;
	}
	return true;
}

enum {
	X86,
	X86_64,
	ARM,
	AARCH64,
	RCE,
	ARCH_LEN
};

typedef struct reginfo {
	ut32 regsize;
	ut32 regoffset;
} reginfo_t;

static const reginfo_t reginf[ARCH_LEN] = {
	{ 68, 72 },
	{ 216, 112 },
	{ 72, 72 },
	{ 272, 112 },
	{ 272, 112 }
};

static bool is_bin_etrel(ELFOBJ *eo) {
	return eo->ehdr.e_type == ET_REL;
}

static bool __is_valid_ident(ut8 *e_ident) {
	return !strncmp ((char*)e_ident, ELFMAG, SELFMAG) ||
		!strncmp ((char*)e_ident, CGCMAG, SCGCMAG);
}

static bool init_ehdr(ELFOBJ *eo) {
	ut8 ehdr[sizeof (Elf_(Ehdr))] = {0};
	int i;

	ut8 *e_ident = (ut8*)&eo->ehdr.e_ident;
	if (r_buf_read_at (eo->b, 0, e_ident, EI_NIDENT) != EI_NIDENT) {
		R_LOG_DEBUG ("read (magic)");
		return false;
	}

	if (!__is_valid_ident (e_ident)) {
		return false;
	}

	eo->endian = (e_ident[EI_DATA] == ELFDATA2MSB)? 1: 0;

	int len = r_buf_read_at (eo->b, 0, ehdr, sizeof (ehdr));
	if (len < 32) { // tinyelf != sizeof (Elf_(Ehdr))) {
		R_LOG_DEBUG ("read (ehdr)");
		return false;
	}

	sdb_num_set (eo->kv, "elf_header.offset", 0, 0);
	sdb_num_set (eo->kv, "elf_header.size", sizeof (Elf_(Ehdr)), 0);

	i = 16;
	eo->ehdr.e_type = READ16 (ehdr, i);
	eo->ehdr.e_machine = READ16 (ehdr, i);
	eo->ehdr.e_version = READ32 (ehdr, i);
#if R_BIN_ELF64
	eo->ehdr.e_entry = READ64 (ehdr, i);
	eo->ehdr.e_phoff = READ64 (ehdr, i);
	eo->ehdr.e_shoff = READ64 (ehdr, i);
#else
	eo->ehdr.e_entry = READ32 (ehdr, i);
	eo->ehdr.e_phoff = READ32 (ehdr, i);
	eo->ehdr.e_shoff = READ32 (ehdr, i);
#endif
	eo->ehdr.e_flags = READ32 (ehdr, i);
	eo->ehdr.e_ehsize = READ16 (ehdr, i);
	eo->ehdr.e_phentsize = READ16 (ehdr, i);
	eo->ehdr.e_phnum = READ16 (ehdr, i);
	eo->ehdr.e_shentsize = READ16 (ehdr, i);
	eo->ehdr.e_shnum = READ16 (ehdr, i);
	eo->ehdr.e_shstrndx = READ16 (ehdr, i);
	return true;
	// [Outdated] Usage example:
	// > td `k bin/cur/info/elf_type.cparse`; td `k bin/cur/info/elf_machine.cparse`
	// > pf `k bin/cur/info/elf_header.format` @ `k bin/cur/info/elf_header.offset`
}

ut64 Elf_(get_phnum)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, 0);

	if (eo->ehdr.e_phnum == UT16_MAX) {
		// sh_info member of the initial entry in section header table.
		if (eo->ehdr.e_shnum > 0) {
			if (eo->ehdr.e_shoff > eo->size || sizeof (Elf_(Shdr)) > eo->size - eo->ehdr.e_shoff) {
				return 0;
			}
			ut8 shdr[sizeof (Elf_(Shdr))] = {0};
			int r = r_buf_read_at (eo->b, eo->ehdr.e_shoff, shdr, sizeof (shdr));
			if (r != sizeof (shdr)) {
				return 0;
			}
			int i = 0;
			(void)READ32 (shdr, i);
			(void)READ32 (shdr, i);
			(void)R_BIN_ELF_READWORD (shdr, i);
			(void)R_BIN_ELF_READWORD (shdr, i);
			(void)R_BIN_ELF_READWORD (shdr, i);
			(void)R_BIN_ELF_READWORD (shdr, i);
			(void)READ32 (shdr, i);
			ut64 num = READ32 (shdr, i);
			if (!num) {
				return UT16_MAX;
			}
			return num;
		}
	}
	return eo->ehdr.e_phnum & UT16_MAX;
}

// extended e_shnum: real count is in section[0].sh_size (gABI, mirrors get_phnum's PN_XNUM path).
ut64 Elf_(get_shnum)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, 0);

	if (eo->ehdr.e_shnum != 0 || eo->inmem) {
		return eo->ehdr.e_shnum;
	}
	if (eo->ehdr.e_shoff == 0 || eo->ehdr.e_shoff > eo->size
			|| sizeof (Elf_(Shdr)) > eo->size - eo->ehdr.e_shoff) {
		return 0;
	}
	ut8 shdr[sizeof (Elf_(Shdr))] = {0};
	if (r_buf_read_at (eo->b, eo->ehdr.e_shoff, shdr, sizeof (shdr)) != sizeof (shdr)) {
		return 0;
	}
	int i = 0;
	(void)READ32 (shdr, i);              // sh_name
	(void)READ32 (shdr, i);              // sh_type
	(void)R_BIN_ELF_READWORD (shdr, i);  // sh_flags
	(void)R_BIN_ELF_READWORD (shdr, i);  // sh_addr
	(void)R_BIN_ELF_READWORD (shdr, i);  // sh_offset
	return R_BIN_ELF_READWORD (shdr, i); // sh_size
}

static bool read_phdr(ELFOBJ *eo) {
	const ut64 phnum = eo->phnum;

	/*
	 * Here is the where all the fun starts.
	 * Linux kernel during 2005-2022 calculates phdr offset wrongly
	 * adding it to the load address (va of the LOAD0).
	 * See `fs/binfmt_elf.c` file, search for this line:
	 *    NEW_AUX_ENT(AT_PHDR, load_addr + exec->e_phoff);
	 *
	 * We solve this by first looking up one of the PT_LOAD segments.
	 * If we can't find it, we need to fix the phdr offset.
	 */
	const size_t _128K = 1024 * 128;
	// Enable this hack only for the X86 64bit ELFs
	const bool linux_kern_hack = r_buf_size (eo->b) > _128K &&
		(eo->ehdr.e_machine == EM_X86_64 || eo->ehdr.e_machine == EM_386 || eo->ehdr.e_machine == EM_IAMCU);
	if (linux_kern_hack) {
		bool load_header_found = false;

		int i;
#if 0
		if (phnum > UT16_MAX) {
			return false;
		}
#endif
		for (i = 0; i < phnum; i++) {
			ut8 phdr[sizeof (Elf_(Phdr))] = {0};
			const size_t rsize = eo->ehdr.e_phoff + i * sizeof (phdr);
			int len = r_buf_read_at (eo->b, rsize, phdr, sizeof (phdr));
			if (len != sizeof (phdr)) {
				R_LOG_DEBUG ("read (phdr)");
				return false;
			}

			int j = 0;
			Elf_(Word) p_type = READ32 (phdr, j);
			if (p_type == PT_LOAD) {
				load_header_found = true;
				break;
			}
		}
		if (!load_header_found) {
			const ut64 load_addr = Elf_(get_baddr) (eo);
			ut64 phoff = Elf_(v2p) (eo, load_addr + eo->ehdr.e_phoff);
			if (phoff != UT64_MAX) {
				eo->ehdr.e_phoff = phoff;
			}
		}
	}

#if R_BIN_ELF64
	const bool is_elf64 = true;
#else
	const bool is_elf64 = false;
#endif
	int i;
	for (i = 0; i < phnum; i++) {
		ut8 phdr[sizeof (Elf_(Phdr))] = {0};
		const size_t rsize = eo->ehdr.e_phoff + i * sizeof (Elf_(Phdr));
		int len = r_buf_read_at (eo->b, rsize, phdr, sizeof (phdr));
		if (len != sizeof (phdr)) {
			R_LOG_DEBUG ("read (phdr)");
			return false;
		}

		int j = 0;
		Elf_(Phdr) *p = &eo->phdr[i];
		p->p_type = READ32 (phdr, j);
		if (is_elf64) {
			p->p_flags = READ32 (phdr, j);
		}
		p->p_offset = R_BIN_ELF_READWORD (phdr, j);
		p->p_vaddr = R_BIN_ELF_READWORD (phdr, j);
		p->p_paddr = R_BIN_ELF_READWORD (phdr, j);
		p->p_filesz = R_BIN_ELF_READWORD (phdr, j);
		p->p_memsz = R_BIN_ELF_READWORD (phdr, j);
		if (!is_elf64) {
			p->p_flags = READ32 (phdr, j);
		//	p->p_flags |= 1; tiny.elf needs this somehow :? LOAD0 is always +x for linux?
		}
		p->p_align = R_BIN_ELF_READWORD (phdr, j);
	}

	return true;
}

static int init_phdr(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo && !eo->phdr, false);

	if (!eo->ehdr.e_phnum) {
		return false;
	}

	eo->phnum = Elf_(get_phnum) (eo);
	ut64 phdr_size;
	if (!UT64_MUL (&phdr_size, eo->phnum, sizeof (Elf_(Phdr)))) {
		return false;
	}
	if (!phdr_size || phdr_size > eo->size) {
		return false;
	}
	if (eo->phnum > SIZE_MAX / sizeof (Elf_(Phdr))) {
		return false;
	}
	if (eo->ehdr.e_phoff > eo->size || phdr_size > eo->size - eo->ehdr.e_phoff) {
		return false;
	}
	if (!(eo->phdr = R_NEWS0 (Elf_(Phdr), eo->phnum))) {
		r_sys_perror ("malloc (phdr)");
		return false;
	}

	if (!read_phdr (eo)) {
		R_FREE (eo->phdr);
		return false;
	}

	sdb_num_set (eo->kv, "elf_phdr.offset", eo->ehdr.e_phoff, 0);
	sdb_num_set (eo->kv, "elf_phdr.size", sizeof (Elf_(Phdr)), 0);
	sdb_set (eo->kv, "elf_p_type.cparse", "enum elf_p_type {PT_NULL=0,PT_LOAD=1,PT_DYNAMIC=2,"
		"PT_INTERP=3,PT_NOTE=4,PT_SHLIB=5,PT_PHDR=6,PT_LOOS=0x60000000,"
		"PT_HIOS=0x6fffffff,PT_LOPROC=0x70000000,PT_HIPROC=0x7fffffff};",
		0);
	sdb_set (eo->kv, "elf_p_flags.cparse", "enum elf_p_flags {PF_None=0,PF_Exec=1,"
			"PF_Write=2,PF_Write_Exec=3,PF_Read=4,PF_Read_Exec=5,PF_Read_Write=6,"
			"PF_Read_Write_Exec=7};", 0);
#if R_BIN_ELF64
	sdb_set (eo->kv, "elf_phdr.format", "[4]E[4]Eqqqqqq (elf_p_type)type (elf_p_flags)flags"
			" offset vaddr paddr filesz memsz align", 0);
#else
	sdb_set (eo->kv, "elf_phdr.format", "[4]Exxxxx[4]Ex (elf_p_type)type offset vaddr paddr"
			" filesz memsz (elf_p_flags)flags align", 0);
#endif
	return true;
	// Usage example:
	// > td `k bin/cur/info/elf_p_type.cparse`; td `k bin/cur/info/elf_p_flags.cparse`
	// > pf `k bin/cur/info/elf_phdr.format` @ `k bin/cur/info/elf_phdr.offset`
}

static int init_shdr(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo && !eo->shdr, false);

	eo->shnum = Elf_(get_shnum) (eo);

	ut64 shdr_size;
	if (!UT64_MUL (&shdr_size, eo->shnum, sizeof (Elf_(Shdr)))) {
		return false;
	}
	if (shdr_size < 1 || shdr_size > eo->size) {
		return false;
	}
	if (eo->ehdr.e_shoff > eo->size || eo->ehdr.e_shoff + shdr_size > eo->size) {
		return false;
	}
	if (!(eo->shdr = R_NEWS0 (Elf_(Shdr), eo->shnum))) {
		r_sys_perror ("malloc (shdr)");
		return false;
	}
	sdb_num_set (eo->kv, "elf_shdr.offset", eo->ehdr.e_shoff, 0);
	sdb_num_set (eo->kv, "elf_shdr.size", sizeof (Elf_(Shdr)), 0);
	sdb_set (eo->kv, "elf_s_type.cparse", "enum elf_s_type {SHT_NULL=0,SHT_PROGBITS=1,"
			"SHT_SYMTAB=2,SHT_STRTAB=3,SHT_RELA=4,SHT_HASH=5,SHT_DYNAMIC=6,SHT_NOTE=7,"
			"SHT_NOBITS=8,SHT_REL=9,SHT_SHLIB=10,SHT_DYNSYM=11,SHT_LOOS=0x60000000,"
			"SHT_HIOS=0x6fffffff,SHT_LOPROC=0x70000000,SHT_HIPROC=0x7fffffff};", 0);

	ut8 shdr[sizeof (Elf_(Shdr))] = {0};
	size_t i;
	for (i = 0; i < eo->shnum; i++) {
		size_t j = 0;
		size_t len = r_buf_read_at (eo->b, eo->ehdr.e_shoff + i * sizeof (Elf_(Shdr)), shdr, sizeof (Elf_(Shdr)));
		if (len != sizeof (Elf_(Shdr))) {
			R_LOG_DEBUG ("read (shdr) at 0x%" PFMT64x, (ut64) eo->ehdr.e_shoff);
			R_FREE (eo->shdr);
			return false;
		}
		Elf_(Shdr) *sh = &eo->shdr[i];
		sh->sh_name = READ32 (shdr, j);
		sh->sh_type = READ32 (shdr, j);
		sh->sh_flags = R_BIN_ELF_READWORD (shdr, j);
		sh->sh_addr = R_BIN_ELF_READWORD (shdr, j);
		sh->sh_offset = R_BIN_ELF_READWORD (shdr, j);
		sh->sh_size = R_BIN_ELF_READWORD (shdr, j);
		if (sh->sh_size > ST32_MAX) {
			sh->sh_size = 0;
		}
		sh->sh_link = READ32 (shdr, j);
		sh->sh_info = READ32 (shdr, j);
		sh->sh_addralign = R_BIN_ELF_READWORD (shdr, j);
		sh->sh_entsize = R_BIN_ELF_READWORD (shdr, j);
	}

#if R_BIN_ELF64
	sdb_set (eo->kv, "elf_s_flags_64.cparse", "enum elf_s_flags_64 {SF64_None=0,SF64_Exec=1,"
			"SF64_Alloc=2,SF64_Alloc_Exec=3,SF64_Write=4,SF64_Write_Exec=5,"
			"SF64_Write_Alloc=6,SF64_Write_Alloc_Exec=7};", 0);
	sdb_set (eo->kv, "elf_shdr.format", "x[4]E[8]Eqqqxxqq name (elf_s_type)type"
			" (elf_s_flags_64)flags addr offset size link info addralign entsize", 0);
#else
	sdb_set (eo->kv, "elf_s_flags_32.cparse", "enum elf_s_flags_32 {SF32_None=0,SF32_Exec=1,"
			"SF32_Alloc=2,SF32_Alloc_Exec=3,SF32_Write=4,SF32_Write_Exec=5,"
			"SF32_Write_Alloc=6,SF32_Write_Alloc_Exec=7};", 0);
	sdb_set (eo->kv, "elf_shdr.format", "x[4]E[4]Exxxxxxx name (elf_s_type)type"
			" (elf_s_flags_32)flags addr offset size link info addralign entsize", 0);
#endif
	return true;
	// Usage example:
	// > td `k bin/cur/info/elf_s_type.cparse`; td `k bin/cur/info/elf_s_flags_64.cparse`
	// > pf `k bin/cur/info/elf_shdr.format` @ `k bin/cur/info/elf_shdr.offset`
}

static bool is_shidx_valid(ELFOBJ *eo, Elf_(Half) value) {
	return value < eo->shnum && !R_BETWEEN (SHN_LORESERVE, value, SHN_HIRESERVE);
}

static bool init_strtab(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (!eo->strtab, false);

	if (!eo->shdr) {
		return false;
	}

	// extended e_shstrndx: real index is in section[0].sh_link (gABI SHN_XINDEX).
	ut32 shstrndx = eo->ehdr.e_shstrndx;
	if (shstrndx == SHN_XINDEX && eo->shdr && eo->shnum > 0) {
		// full 32-bit check: is_shidx_valid()'s 16-bit truncation would let 0x00010001 pass as 1.
		ut32 real_idx = eo->shdr[0].sh_link;
		if (real_idx == 0 || real_idx >= eo->shnum) {
			R_LOG_DEBUG ("invalid extended shstrndx");
			return false;
		}
		shstrndx = real_idx;
	} else if (shstrndx != SHN_UNDEF && !is_shidx_valid (eo, (Elf_(Half))shstrndx)) {
		R_LOG_DEBUG ("invalid section header index");
		return false;
	}

	Elf_(Shdr) *sh = &eo->shdr[shstrndx];
	// sh_size must not be zero, to avoid bugs with malloc()
	if (!sh->sh_size) {
		R_LOG_DEBUG ("empty section header size cant be zero");
		return false;
	}
	eo->shstrtab_section = eo->strtab_section = sh;
	eo->shstrtab_size = sh->sh_size;
	if (eo->shstrtab_size > eo->size) {
		R_LOG_DEBUG ("sh string tab section is larger than the whole file");
		return false;
	}
	if (eo->shstrtab_section->sh_offset > eo->size) {
		R_LOG_DEBUG ("sh string tab section is larger than the whole file");
		return false;
	}
	if (eo->shstrtab_section->sh_offset + eo->shstrtab_section->sh_size > eo->size) {
		return false;
	}

	R_FREE (eo->shstrtab);
	if (!(eo->shstrtab = calloc (1, eo->shstrtab_size + 1))) {
		r_sys_perror ("malloc");
		return false;
	}
	int res = r_buf_read_at (eo->b, eo->shstrtab_section->sh_offset, (ut8*)eo->shstrtab,
		eo->shstrtab_section->sh_size);
	if (res != eo->shstrtab_section->sh_size) {
		R_LOG_DEBUG ("read (shstrtab) at 0x%" PFMT64x, (ut64) eo->shstrtab_section->sh_offset);
		R_FREE (eo->shstrtab);
		return false;
	}
	eo->shstrtab[eo->shstrtab_section->sh_size] = '\0';

	sdb_num_set (eo->kv, "elf_shstrtab.offset", eo->shstrtab_section->sh_offset, 0);
	sdb_num_set (eo->kv, "elf_shstrtab.size", eo->shstrtab_section->sh_size, 0);

	return true;
}

static Elf_(Phdr) *get_dynamic_segment(ELFOBJ *eo) {
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type != PT_DYNAMIC) {
			continue;
		}
		// init_dynamic_section bounds a memory image through v2p
		if (!eo->inmem && (p->p_filesz > eo->size || p->p_offset > eo->size
			|| p->p_offset + sizeof (Elf_(Dyn)) > eo->size)) {
			return NULL;
		}
		return p;
	}
	return NULL;
}

static void set_default_value_dynamic_info(ELFOBJ *eo) {
	RBinElfDynamicInfo *di = &eo->dyn_info;
	di->dt_pltrelsz = 0;
	di->relasz_read = 0;
	di->relsz_read = 0;
	di->relrsz_read = 0;
	di->pltrelsz_read = 0;
	di->androidrelsz_read = 0;
	di->dt_hash = R_BIN_ELF_ADDR_MAX;
	di->dt_gnu_hash = R_BIN_ELF_ADDR_MAX;
	di->dt_strtab = R_BIN_ELF_ADDR_MAX;
	di->dt_symtab = R_BIN_ELF_ADDR_MAX;
	di->dt_rela = R_BIN_ELF_ADDR_MAX;
	di->dt_relr = R_BIN_ELF_ADDR_MAX;
	di->dt_relasz = 0;
	di->dt_relaent = sizeof (Elf_(Rela));
	di->dt_relrsz = 0;
	di->dt_relrent = 0;
	di->dt_strsz = 0;
	di->dt_syment = 0;
	di->dt_rel = R_BIN_ELF_ADDR_MAX;
	di->dt_relsz = 0;
	di->dt_relent = sizeof (Elf_(Rel));
	di->dt_pltrel = R_BIN_ELF_XWORD_MAX;
	di->dt_jmprel = R_BIN_ELF_ADDR_MAX;
	di->dt_pltgot = R_BIN_ELF_ADDR_MAX;
	di->dt_mips_pltgot = R_BIN_ELF_ADDR_MAX;
	di->dt_mips_local_gotno = 0;
	di->dt_mips_gotsym = R_BIN_ELF_XWORD_MAX;
	di->dt_mips_symtabno = 0;
	di->dt_ppc64_glink = R_BIN_ELF_ADDR_MAX;
	di->dt_aarch64_pac_plt = false;
	di->dt_soname = false;
	di->dt_crel = R_BIN_ELF_ADDR_MAX;
	di->dt_android_rel = R_BIN_ELF_ADDR_MAX;
	di->dt_android_relsz = 0;
	di->dt_android_is_rela = false;
	di->dt_bind_now = false;
	di->dt_flags = R_BIN_ELF_XWORD_MAX;
	di->dt_flags_1 = R_BIN_ELF_XWORD_MAX;
	di->dt_rpath = R_BIN_ELF_XWORD_MAX;
	di->dt_runpath = R_BIN_ELF_XWORD_MAX;
	RVecElfOff_init (&di->dt_needed);
}

static inline size_t get_maximum_number_of_dynamic_entries(ut64 dyn_size) {
	return dyn_size / sizeof (Elf_(Dyn));
}

static bool backing_at(ELFOBJ *eo, ut64 vaddr, ut64 *off, ut64 *left);

// glibc rewrites these in place to runtime addresses in a loaded image
static inline bool is_loader_rebased(ut64 tag) {
	switch (tag) {
	case DT_HASH:
	case DT_PLTGOT:
	case DT_STRTAB:
	case DT_SYMTAB:
	case DT_RELA:
	case DT_REL:
	case DT_JMPREL:
	case DT_RELR:
	case DT_VERSYM:
	case DT_GNU_HASH:
		return true;
	}
	return false;
}

static ut64 dyn_link_ptr(ELFOBJ *eo, ut64 tag, ut64 ptr) {
	if (!eo->inmem || eo->user_baddr == UT64_MAX || !is_loader_rebased (tag)) {
		return ptr;
	}
	const ut64 bias = eo->user_baddr - eo->memory_base;
	ut64 off, left;
	return (bias && !backing_at (eo, ptr, &off, &left) && backing_at (eo, ptr - bias, &off, &left))
		? ptr - bias: ptr;
}

static bool fill_dynamic_entry(ELFOBJ *eo, ut64 entry_offset, Elf_(Dyn) *d) {
	ut8 sdyn[sizeof (Elf_(Dyn))] = {0};
	int len = r_buf_read_at (eo->b, entry_offset, sdyn, sizeof (sdyn));
	if (len != sizeof (sdyn)) {
		return false;
	}
	int j = 0; // required because its used in a macro
	d->d_tag = R_BIN_ELF_READWORD (sdyn, j);
	const ut64 value = R_BIN_ELF_READWORD (sdyn, j);
	d->d_un.d_ptr = dyn_link_ptr (eo, d->d_tag, value);
	return true;
}

static void fill_dynamic_entries(ELFOBJ *eo, ut64 loaded_offset, ut64 dyn_size) {
	Elf_(Dyn) d = {0};
	size_t i;
	size_t number_of_entries = get_maximum_number_of_dynamic_entries(dyn_size);
	RBinElfDynamicInfo *di = &eo->dyn_info;

	for (i = 0; i < number_of_entries; i++) {
		ut64 entry_offset = loaded_offset + i * sizeof (Elf_(Dyn));
		if (!fill_dynamic_entry (eo, entry_offset, &d)) {
			break;
		}

		switch (d.d_tag) {
		case DT_NULL:
			break;
		case DT_PLTRELSZ:
			di->dt_pltrelsz = d.d_un.d_val;
			break;
		case DT_PLTGOT:
			di->dt_pltgot = d.d_un.d_ptr;
			break;
		case DT_HASH:
			di->dt_hash = d.d_un.d_ptr;
			break;
		case DT_GNU_HASH:
			di->dt_gnu_hash = d.d_un.d_ptr;
			break;
		case DT_STRTAB:
			di->dt_strtab = d.d_un.d_ptr;
			break;
		case DT_SYMTAB:
			di->dt_symtab = d.d_un.d_ptr;
			break;
		case DT_RELA:
			di->dt_rela = d.d_un.d_ptr;
			break;
		case DT_RELR:
		case DT_ANDROID_RELR:
			di->dt_relr = d.d_un.d_ptr;
			break;
		case DT_RELRSZ:
		case DT_ANDROID_RELRSZ:
			di->dt_relrsz = d.d_un.d_val;
			break;
		case DT_RELRENT:
		case DT_ANDROID_RELRENT:
			di->dt_relrent = d.d_un.d_val;
			break;
		case DT_RELASZ:
			di->dt_relasz = d.d_un.d_val;
			break;
		case DT_RELAENT:
			di->dt_relaent = d.d_un.d_val;
			break;
		case DT_STRSZ:
			di->dt_strsz = d.d_un.d_val;
			break;
		case DT_SYMENT:
			di->dt_syment = d.d_un.d_val;
			break;
		case DT_REL:
			di->dt_rel = d.d_un.d_ptr;
			break;
		case DT_RELSZ:
			di->dt_relsz = d.d_un.d_val;
			break;
		case DT_RELENT:
			di->dt_relent = d.d_un.d_val;
			break;
		case DT_PLTREL:
			di->dt_pltrel = d.d_un.d_val;
			break;
		case DT_JMPREL:
			di->dt_jmprel = d.d_un.d_ptr;
			break;
		case DT_MIPS_PLTGOT:
			di->dt_mips_pltgot = d.d_un.d_ptr;
			break;
		case DT_MIPS_LOCAL_GOTNO:
			di->dt_mips_local_gotno = d.d_un.d_val;
			break;
		case DT_MIPS_GOTSYM:
			di->dt_mips_gotsym = d.d_un.d_val;
			break;
		case DT_MIPS_SYMTABNO:
			di->dt_mips_symtabno = d.d_un.d_val;
			break;
		case DT_PPC64_GLINK:
			di->dt_ppc64_glink = d.d_un.d_ptr;
			break;
		case DT_AARCH64_PAC_PLT:
			// shares its value with DT_PPC64_OPT and DT_MIPS_ICHECKSUM, so gate by machine
			if (eo->ehdr.e_machine == EM_AARCH64) {
				di->dt_aarch64_pac_plt = true;
			}
			break;
		case DT_CREL:
			di->dt_crel = d.d_un.d_ptr;
			break;
		case DT_ANDROID_REL:
			di->dt_android_rel = d.d_un.d_ptr;
			di->dt_android_is_rela = false;
			break;
		case DT_ANDROID_RELA:
			di->dt_android_rel = d.d_un.d_ptr;
			di->dt_android_is_rela = true;
			break;
		case DT_ANDROID_RELSZ:
		case DT_ANDROID_RELASZ:
			di->dt_android_relsz = d.d_un.d_val;
			break;
		case DT_BIND_NOW:
			di->dt_bind_now = true;
			break;
		case DT_SONAME:
			di->dt_soname = true;
			break;
		case DT_FLAGS:
			di->dt_flags = d.d_un.d_val;
			break;
		case DT_FLAGS_1:
			di->dt_flags_1 = d.d_un.d_val;
			break;
		case DT_RPATH:
			di->dt_rpath = d.d_un.d_val;
			break;
		case DT_RUNPATH:
			di->dt_runpath = d.d_un.d_val;
			break;
		case DT_NEEDED:
			RVecElfOff_push_back (&di->dt_needed, &d.d_un.d_val);
			break;
		case DT_INIT:
			di->dt_init = d.d_un.d_ptr;
			break;
		case DT_FINI:
			di->dt_fini = d.d_un.d_ptr;
			break;
		case DT_DEBUG:
		case DT_INIT_ARRAY:
		case DT_FINI_ARRAY:
		case DT_INIT_ARRAYSZ:
		case DT_FINI_ARRAYSZ:
		case DT_PREINIT_ARRAY:
		case DT_PREINIT_ARRAYSZ:
			// common dynamic entries in ELF, but we don't need to
			// do anything with them.
			break;
		default:
			if (d.d_tag >= DT_VERSYM && d.d_tag <= DT_VERNEEDNUM) {
				eo->version_info[DT_VERSIONTAGIDX (d.d_tag)] = d.d_un.d_val;
			} else {
				R_LOG_DEBUG ("Dynamic tag %" PFMT64d " not handled", (ut64) d.d_tag);
			}
			break;
		}
		if (d.d_tag == DT_NULL) {
			break;
		}
	}
}

static bool segment_backing(ELFOBJ *eo, const Elf_(Phdr) *p, ut64 vaddr, ut64 *off, ut64 *left) {
	if (p->p_type != PT_LOAD || vaddr < p->p_vaddr) {
		return false;
	}
	const ut64 delta = vaddr - p->p_vaddr;
	const ut64 span = eo->inmem? p->p_memsz: p->p_filesz;
	if (span > UT64_MAX - p->p_vaddr || delta >= span || (eo->inmem && p->p_vaddr < eo->memory_base)) {
		return false;
	}
	const ut64 base = eo->inmem? p->p_vaddr - eo->memory_base: p->p_offset;
	if (base > eo->size || delta >= eo->size - base) {
		return false;
	}
	*off = base + delta;
	*left = R_MIN (span - delta, eo->size - *off);
	return true;
}

static bool backing_at(ELFOBJ *eo, ut64 vaddr, ut64 *off, ut64 *left) {
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		if (segment_backing (eo, &eo->phdr[i], vaddr, off, left)) {
			return true;
		}
	}
	return false;
}

static ut64 reloc_section_size_at(ELFOBJ *eo, ut64 vaddr, ut32 sh_type) {
	size_t i;
	for (i = 0; eo->shdr && i < eo->shnum; i++) {
		const Elf_(Shdr) *sh = &eo->shdr[i];
		if (sh->sh_type == sh_type && sh->sh_addr == vaddr && (sh->sh_flags & SHF_ALLOC)
			&& Elf_(v2p) (eo, vaddr) == sh->sh_offset) {
			return sh->sh_size;
		}
	}
	return 0;
}

// a header only speaks for a table whose declared size overruns its bytes
static Elf_(Xword) reloc_read_size(ELFOBJ *eo, ut64 vaddr, Elf_(Xword) size, ut32 sh_type) {
	if (vaddr == R_BIN_ELF_ADDR_MAX || !size) {
		return size;
	}
	ut64 off, loaded = 0;
	backing_at (eo, vaddr, &off, &loaded);
	if (size <= loaded) {
		return size;
	}
	const ut64 shsize = reloc_section_size_at (eo, vaddr, sh_type);
	return (shsize && shsize < loaded)? shsize: loaded;
}

static int init_dynamic_section(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, false);

	set_default_value_dynamic_info (eo);
	if (!eo->phdr || !eo->phnum) {
		return false;
	}

	Elf_(Phdr) *dyn_phdr = get_dynamic_segment (eo);
	if (!dyn_phdr) {
		return false;
	}

	ut64 loaded_offset = Elf_(v2p) (eo, dyn_phdr->p_vaddr);
	if (loaded_offset == UT64_MAX) {
		return false;
	}

	ut64 dyn_size = dyn_phdr->p_filesz;

	if (!dyn_size || loaded_offset > eo->size || dyn_size > eo->size - loaded_offset) {
		return false;
	}

	fill_dynamic_entries (eo, loaded_offset, dyn_size);

	RBinElfDynamicInfo *di = &eo->dyn_info;
	// an entry stride below the entry size reads entries that overlap
	di->dt_relaent = R_MAX (di->dt_relaent, sizeof (Elf_(Rela)));
	di->dt_relent = R_MAX (di->dt_relent, sizeof (Elf_(Rel)));
	di->relasz_read = reloc_read_size (eo, di->dt_rela, di->dt_relasz, SHT_RELA);
	di->relsz_read = reloc_read_size (eo, di->dt_rel, di->dt_relsz, SHT_REL);
	di->relrsz_read = reloc_read_size (eo, di->dt_relr, di->dt_relrsz, SHT_RELR);
	di->pltrelsz_read = reloc_read_size (eo, di->dt_jmprel, di->dt_pltrelsz,
		di->dt_pltrel == DT_RELA? SHT_RELA: SHT_REL);
	di->androidrelsz_read = reloc_read_size (eo, di->dt_android_rel, di->dt_android_relsz,
		di->dt_android_is_rela? SHT_ANDROID_RELA: SHT_ANDROID_REL);
	ut64 strtabaddr = 0;
	if (di->dt_strtab != R_BIN_ELF_ADDR_MAX) {
		strtabaddr = Elf_(v2p) (eo, di->dt_strtab);
	}

	size_t strsize = (di->dt_strsz > 0)? di->dt_strsz: 0;

	if (strtabaddr == UT64_MAX || strtabaddr > eo->size || strsize > ST32_MAX ||
		!strsize || strsize > eo->size || strtabaddr + strsize > eo->size) {
		if (!strtabaddr) {
			R_LOG_DEBUG ("DT_STRTAB not found or invalid");
		}
		return false;
	}

	char *strtab = calloc (1, strsize + 1);
	if (!strtab) {
		return false;
	}

	int r = r_buf_read_at (eo->b, strtabaddr, (ut8 *)strtab, strsize);
	if (r != strsize) {
		free (strtab);
		return false;
	}

	eo->strtab = strtab;
	eo->strtab_size = strsize;
	sdb_num_set (eo->kv, "elf_strtab.offset", strtabaddr, 0);
	sdb_num_set (eo->kv, "elf_strtab.size", strsize, 0);
	return true;
}

// TODO: a hashtable is slower than a vector, using memoization is faster and takes less memory
static RBinElfSection* get_section_by_name(ELFOBJ *eo, const char *name) {
	if (eo->sections_loaded) {
		if (eo->last_section && !strcmp (name, eo->last_section->name)) {
			return eo->last_section;
		}
		RBinElfSection *sec;
		R_VEC_FOREACH (&eo->g_sections, sec) {
			if (!strcmp (sec->name, name)) {
				eo->last_section = sec;
				return sec;
			}
		}
	}
	return NULL;
}

static char *get_ver_flags(ut32 flags) {
	if (flags == 0) {
		return strdup ("none");
	}
	RStrBuf *sb = r_strbuf_new (flags & VER_FLG_BASE ? "BASE" : "");
	if (flags & VER_FLG_WEAK) {
		r_strbuf_appendf (sb, "%sWEAK", r_strbuf_length (sb) > 0?" | ": "" );
	}
	if (flags & ~(VER_FLG_BASE | VER_FLG_WEAK)) {
		r_strbuf_appendf (sb, "%s<unknown>", r_strbuf_length (sb) > 0?" | ": "" );
	}
	return r_strbuf_drain (sb);
}

typedef struct e_data_state_t {
	Sdb *sdb;
	Elf_(Shdr) *shdr;
	const ut64 num_entries;
} EDataState;

static inline ut16 *_parse_edata(ELFOBJ *eo, EDataState *edata_state) {
	Sdb *sdb = edata_state->sdb;
	Elf_(Shdr) *shdr = edata_state->shdr;
	const ut64 num_entries = edata_state->num_entries;
	ut8 *edata = calloc (R_MAX (1, num_entries), 2 * sizeof (ut8));
	if (!edata) {
		return NULL;
	}

	ut16 *data = calloc (R_MAX (1, num_entries), sizeof (ut16));
	if (!data) {
		free (edata);
		return NULL;
	}

	ut64 off = Elf_(v2p) (eo, eo->version_info[DT_VERSIONTAGIDX (DT_VERSYM)]);
	if (off == UT64_MAX) {
		free (data);
		free (edata);
		return NULL;
	}
	const char *section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, shdr->sh_name));
	Elf_(Shdr) *link_shdr = &eo->shdr[shdr->sh_link];
	const char *link_section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, link_shdr->sh_name));
	edata[0] = 0;
	(void)r_buf_read_at (eo->b, off, edata, sizeof (ut16) * num_entries);
	sdb_set (sdb, "section_name", section_name, 0);
	sdb_num_set (sdb, "num_entries", num_entries, 0);
	sdb_num_set (sdb, "addr", shdr->sh_addr, 0);
	sdb_num_set (sdb, "offset", shdr->sh_offset, 0);
	sdb_num_set (sdb, "link", shdr->sh_link, 0);
	sdb_set (sdb, "link_section_name", link_section_name, 0);

	size_t i = num_entries;
	while (i--) {
		data[i] = r_read_ble16 (&edata[i * sizeof (ut16)], eo->endian);
	}

	free (edata);
	return data;
}

// the DT_VERNEED and DT_VERDEF lists are walked once per object, not once per Versym entry
typedef struct version_names_t {
	HtUU *need; // vna_other -> vna_name
	HtUU *def; // vd_ndx -> Verdaux offset
	bool need_ok; // false when the walk stopped at an invalid record
	bool def_ok;
} VersionNames;

static bool load_verneed_names(ELFOBJ *eo, HtUU *names) {
	if (!eo->version_info[DT_VERSIONTAGIDX (DT_VERNEED)]) {
		return true;
	}

	Elf_(Verneed) vn;
	ut64 offset = Elf_(v2p) (eo, eo->version_info[DT_VERSIONTAGIDX (DT_VERNEED)]);
	if (offset == UT64_MAX) {
		return false;
	}
	// Verneed and Vernaux are the same size, a file only holds more records if they overlap or are shared
	ut64 left = eo->size / sizeof (vn);
	do {
		if (!left-- || offset > eo->size || offset + sizeof (vn) > eo->size) {
			return false;
		}

		ut8 svn[sizeof (Elf_(Verneed))] = {0};
		if (r_buf_read_at (eo->b, offset, svn, sizeof (svn)) != sizeof (svn)) {
			R_LOG_DEBUG ("Cannot read Verneed for Versym");
			return false;
		}

		int k = 0;
		vn.vn_version = READ16 (svn, k);
		vn.vn_cnt = READ16 (svn, k);
		vn.vn_file = READ32 (svn, k);
		vn.vn_aux = READ32 (svn, k);
		vn.vn_next = READ32 (svn, k);

		Elf_(Vernaux) vna;
		ut64 a_off = offset + vn.vn_aux;
		do {
			if (!left-- || a_off > eo->size || a_off + sizeof (vna) > eo->size) {
				return false;
			}

			ut8 svna[sizeof (Elf_(Vernaux))] = {0};
			if (r_buf_read_at (eo->b, a_off, svna, sizeof (svna)) != sizeof (svna)) {
				R_LOG_DEBUG ("Cannot read Vernaux for Versym");
				return false;
			}
			k = 0;
			vna.vna_hash = READ32 (svna, k);
			vna.vna_flags = READ16 (svna, k);
			vna.vna_other = READ16 (svna, k);
			vna.vna_name = READ32 (svna, k);
			vna.vna_next = READ32 (svna, k);
			a_off += vna.vna_next;
			// the first record with a given index wins
			ht_uu_insert (names, vna.vna_other, vna.vna_name);
		} while (vna.vna_next != 0);

		offset += vn.vn_next;
	} while (vn.vn_next);

	return true;
}

static bool load_verdef_names(ELFOBJ *eo, HtUU *names) {
	const ut64 vinfoaddr = eo->version_info[DT_VERSIONTAGIDX (DT_VERDEF)];
	if (!vinfoaddr) {
		return true;
	}

	Elf_(Verdef) vd;
	ut8 svd[sizeof (Elf_(Verdef))] = {0};
	ut64 offset = Elf_(v2p) (eo, vinfoaddr);
	if (offset == UT64_MAX || offset > eo->size || offset + sizeof (vd) > eo->size) {
		return false;
	}

	ut64 left = eo->size / sizeof (vd);
	do {
		if (!left-- || r_buf_read_at (eo->b, offset, svd, sizeof (svd)) != sizeof (svd)) {
			R_LOG_DEBUG ("Cannot read Verdef for Versym");
			return false;
		}

		int k = 0;
		vd.vd_version = READ16 (svd, k);
		vd.vd_flags = READ16 (svd, k);
		vd.vd_ndx = READ16 (svd, k);
		vd.vd_cnt = READ16 (svd, k);
		vd.vd_hash = READ32 (svd, k);
		vd.vd_aux = READ32 (svd, k);
		vd.vd_next = READ32 (svd, k);
		ht_uu_insert (names, vd.vd_ndx, offset + vd.vd_aux);
		offset += vd.vd_next;
	} while (vd.vd_next != 0);

	return true;
}

typedef struct parse_vernaux_state_t {
	int i;
	int j;
	Sdb *sdb;
	ut16 *data;
	const char *tmp_val;
	const char *key;
	const VersionNames *names;
	bool check_def;  // used as output parameter
} ParseVernauxState;

static inline bool _maybe_parse_aux_ver_needed_info(ELFOBJ *eo, ParseVernauxState *state) {
	bool found = false;
	const ut64 vna_name = ht_uu_find (state->names->need, state->data[state->i + state->j], &found);
	if (!found) {
		return state->names->need_ok;
	}
	const char *name = strtab_str (eo->strtab, eo->strtab_size, vna_name);
	if (!name) {
		return false;
	}
	char *val = r_str_newf ("%s(%s)", state->tmp_val, name);
	sdb_set (state->sdb, state->key, val, 0);
	free (val);
	state->check_def = false;
	return true;
}

typedef struct parse_ver_def_state_t {
	int i;
	int j;
	Sdb *sdb;
	const char *key;
	const char *tmp_val;
	ut16 *data;
	const VersionNames *names;
} ParseVerDefState;

static inline bool _maybe_parse_version_definition_info(ELFOBJ *eo, ParseVerDefState *state) {
	const int i = state->i;
	const int j = state->j;
	const ut16 *data = state->data;
	if (data[i + j] == 0x8001) {
		return true;
	}

	bool found = false;
	const ut64 off_vda = ht_uu_find (state->names->def, data[i + j] & 0x7FFF, &found);
	if (found) {
		Elf_(Verdaux) vda;
		ut8 svda[sizeof (Elf_(Verdaux))] = {0};
		if (off_vda > eo->size || off_vda + sizeof (vda) > eo->size) {
			return false;
		}

		if (r_buf_read_at (eo->b, off_vda, svda, sizeof (svda)) != sizeof (svda)) {
			R_LOG_DEBUG ("Cannot read Verdaux for Versym");
			return false;
		}

		int k = 0;
		vda.vda_name = READ32 (svda, k);
		vda.vda_next = READ32 (svda, k);
		const char *name = strtab_str (eo->strtab, eo->strtab_size, vda.vda_name);
		if (!name) {
			return false;
		}
		char *fname = r_str_newf ("%s(%s%-*s)", state->tmp_val, name, (int)(12 - strlen (name)),")");
		sdb_set (state->sdb, state->key, fname, 0);
		free (fname);
	}

	return found || state->names->def_ok;
}

static Sdb *store_versioninfo_gnu_versym(ELFOBJ *eo, Elf_(Shdr) *shdr, int sz, const VersionNames *names) {
	if (!eo->strtab) {
		return NULL;
	}
	if (!eo->version_info[DT_VERSIONTAGIDX (DT_VERSYM)]) {
		return NULL;
	}
	if (shdr->sh_link >= eo->shnum) {
		return NULL;
	}

	Sdb *sdb = sdb_new0 ();
	if (!sdb) {
		return NULL;
	}

	const ut64 num_entries = sz / sizeof (Elf_(Versym));
	EDataState edata_state = { .shdr = shdr, .sdb = sdb, .num_entries = num_entries };
	ut16* data = _parse_edata (eo, &edata_state);
	if (!data) {
		sdb_free (sdb);
		return NULL;
	}

	char *tmp_val = NULL;
	size_t i;
	for (i = 0; i < num_entries; i += 4) {
		size_t j;
		for (j = 0; j < 4 && i + j < num_entries; j++) {
			char key[32] = {0};
			snprintf (key, sizeof (key), "entry%d", (int)(i + j));
			switch (data[i + j]) {
			case 0:
				sdb_set (sdb, key, "0 (*local*)", 0);
				break;
			case 1:
				sdb_set (sdb, key, "1 (*global*)", 0);
				break;
			default:
				free (tmp_val);
				tmp_val = r_str_newf ("%x ", data[i + j] & 0x7FFF);
				ParseVernauxState vernaux_state = {
					.i = i,
					.j = j,
					.sdb = sdb,
					.data = data,
					.tmp_val = tmp_val,
					.key = key,
					.names = names,
					.check_def = true,
				};
				if (!_maybe_parse_aux_ver_needed_info (eo, &vernaux_state)) {
					free (tmp_val);
					free (data);
					return sdb;
				}

				ParseVerDefState parse_vd_state = { .i = i, .j = j, .sdb = sdb, .key = key, .tmp_val = tmp_val, .data = data, .names = names };
				if (vernaux_state.check_def && !_maybe_parse_version_definition_info (eo, &parse_vd_state)) {
					free (tmp_val);
					free (data);
					return sdb;
				}
			}
		}
		R_FREE (tmp_val);
	}

	free (data);
	return sdb;
}

typedef struct process_verdef_state_t {
	Elf_(Half) vd_cnt;
	int i;
	const char *const end;
	Elf_(Shdr) *shdr;
	Elf_(Verdaux) *aux;
	Elf_(Verdef) *verdef;
	const char *vstart;
	size_t vstart_off;
	Sdb *sdb_verdef;
	ut64 *aux_left;
} ProcessVerdefState;

static inline bool _process_verdef(ELFOBJ *eo, ProcessVerdefState *state) {
	const char *vstart = state->vstart;
	size_t vstart_off = state->vstart_off;
	Elf_(Shdr) *shdr = state->shdr;
	Elf_(Verdaux) *aux = state->aux;
	int isum = state->i + state->verdef->vd_aux;

	int j;
	for (j = 1; j < state->vd_cnt; j++) {
		// break if aux->vda_next is 0 (last entry), otherwise it will parse the same entry vd_cnt times
		if (aux->vda_next < sizeof (Elf_(Verdaux))) {
			break;
		}
		if (shdr->sh_size - vstart_off < aux->vda_next) {
			return false;
		}

		isum += aux->vda_next;
		vstart += aux->vda_next;
		vstart_off += aux->vda_next;
		if (vstart > state->end || shdr->sh_size - sizeof (Elf_(Verdaux)) < vstart_off) {
			return false;
		}

		int k = 0;
		aux->vda_name = READ32 (vstart, k);
		aux->vda_next = READ32 (vstart, k);
		if (aux->vda_name > eo->dynstr_size) {
			return false;
		}
		// many Verdef can share one Verdaux list, dont parse more entries than the section can hold
		if (!(*state->aux_left)--) {
			return false;
		}

		Sdb *sdb_parent = sdb_new0 ();
		if (!sdb_parent) {
			return false;
		}

		sdb_num_set (sdb_parent, "idx", isum, 0);
		sdb_num_set (sdb_parent, "parent", j, 0);
		sdb_set (sdb_parent, "vda_name", &eo->dynstr[aux->vda_name], 0);
		char key[32] = {0};
		snprintf (key, sizeof (key), "parent%d", j - 1);
		sdb_ns_set (state->sdb_verdef, key, sdb_parent);
	}

	return true;
}

typedef struct process_verdefs_state_t {
	Sdb *sdb;
	Elf_(Verdef) *defs;
	Elf_(Shdr) *shdr;
	size_t shsize;
} ProcessVerdefsState;

static inline bool _process_verdefs(ELFOBJ *eo, ProcessVerdefsState *state) {
	Elf_(Shdr) *shdr = state->shdr;
	char *end = (char *)state->defs + state->shsize; //& shdr->sh_size;
	ut64 aux_left = shdr->sh_size / sizeof (Elf_(Verdaux));
	ut32 cnt;
	size_t i;
	for (cnt = 0, i = 0; cnt < shdr->sh_info && i < shdr->sh_size; cnt++) {
		char *vstart = (char*)state->defs + i;

		if (vstart + sizeof (Elf_(Verdef)) > end) {
			break;
		}

		ut8 dfs[sizeof (Elf_(Verdef))] = {0};
		r_buf_read_at (eo->b, shdr->sh_offset + i, dfs, sizeof (dfs));

		int j = 0;
		Elf_(Verdef) *verdef = (Elf_(Verdef)*)vstart;
		verdef->vd_version = READ16 (dfs, j);
		verdef->vd_flags = READ16 (dfs, j);
		verdef->vd_ndx = READ16 (dfs, j);
		verdef->vd_cnt = READ16 (dfs, j);
		verdef->vd_hash = READ32 (dfs, j);
		verdef->vd_aux = READ32 (dfs, j);
		verdef->vd_next = READ32 (dfs, j);

		int vdaux = verdef->vd_aux;
		size_t vstart_off = i;
		if (vdaux < 1 || shdr->sh_size - vstart_off < vdaux) {
			return false;
		}

		vstart += vdaux;
		vstart_off += vdaux;
		if (vstart > end || shdr->sh_size - sizeof (Elf_(Verdaux)) < vstart_off) {
			return false;
		}

		j = 0;
		Elf_(Verdaux) aux = {0};
		aux.vda_name = READ32 (vstart, j);
		aux.vda_next = READ32 (vstart, j);

		if (aux.vda_name > eo->dynstr_size) {
			return false;
		}

		Sdb *sdb_verdef = sdb_new0 ();
		if (!sdb_verdef) {
			return false;
		}

		sdb_num_set (sdb_verdef, "idx", i, 0);
		sdb_num_set (sdb_verdef, "vd_version", verdef->vd_version, 0);
		sdb_num_set (sdb_verdef, "vd_ndx", verdef->vd_ndx, 0);
		sdb_num_set (sdb_verdef, "vd_cnt", verdef->vd_cnt, 0);
		sdb_set (sdb_verdef, "vda_name", &eo->dynstr[aux.vda_name], 0);
		sdb_set_owned (sdb_verdef, "flags", get_ver_flags (verdef->vd_flags), 0);

		ProcessVerdefState verdef_state = {
			.i = i,
			.end = end,
			.vd_cnt = verdef->vd_cnt,
			.aux = &aux,
			.shdr = shdr,
			.verdef = verdef,
			.vstart = vstart,
			.vstart_off = vstart_off,
			.sdb_verdef = sdb_verdef,
			.aux_left = &aux_left,
		};
		if (!_process_verdef (eo, &verdef_state)) {
			sdb_free (sdb_verdef);
			return false;
		}

		// records smaller than the header would overlap the next one
		if (verdef->vd_next < sizeof (Elf_(Verdef)) || shdr->sh_size - i < verdef->vd_next) {
			sdb_free (sdb_verdef);
			return false;
		}

		if ((st32)verdef->vd_next < 1) {
			R_LOG_DEBUG ("Invalid vd_next in the ELF version");
			sdb_free (sdb_verdef);
			break;
		}

		char key[32] = {0};
		snprintf (key, sizeof (key), "verdef%u", cnt);
		sdb_ns_set (state->sdb, key, sdb_verdef);

		i += verdef->vd_next;
	}

	return true;
}

static Sdb *store_versioninfo_gnu_verdef(ELFOBJ *eo, Elf_(Shdr) *shdr, int sz) {
	if (!eo->dynstr) {
		return NULL;
	}
	if (shdr->sh_link >= eo->shnum) {
		return NULL;
	}
	if (shdr->sh_size < sizeof (Elf_(Verdef)) || shdr->sh_size < sizeof (Elf_(Verdaux))) {
		return NULL;
	}
	if (shdr->sh_size > ST32_MAX) {
		return NULL;
	}

	Elf_(Verdef) *defs = calloc (shdr->sh_size, 1);
	if (!defs) {
		R_LOG_DEBUG ("Cannot allocate memory (Check Elf_(Verdef))");
		return false;
	}

	Sdb *sdb = sdb_new0 ();
	if (!sdb) {
		free (defs);
		return false;
	}

	size_t shsize = shdr->sh_size;
	if (shdr->sh_size > eo->size) {
		R_LOG_DEBUG ("Truncating shsize from %"PFMT64d" to %"PFMT64d, (ut64)shdr->sh_size, (ut64)eo->size);
		shsize = eo->size > shdr->sh_offset ? eo->size - shdr->sh_offset : eo->size;
	}

	Elf_(Shdr) *link_shdr = &eo->shdr[shdr->sh_link];
	const char *link_section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, link_shdr->sh_name));
	const char *section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, shdr->sh_name));
	sdb_set (sdb, "section_name", section_name, 0);
	sdb_num_set (sdb, "entries", shdr->sh_info, 0);
	sdb_num_set (sdb, "addr", shdr->sh_addr, 0);
	sdb_num_set (sdb, "offset", shdr->sh_offset, 0);
	sdb_num_set (sdb, "link", shdr->sh_link, 0);
	sdb_set (sdb, "link_section_name", link_section_name, 0);

	ProcessVerdefsState state = { .sdb = sdb, .shdr = shdr, .defs = defs, .shsize = shsize };
	if (!_process_verdefs (eo, &state)) {
		free (defs);
		sdb_free (sdb);
		return NULL;
	}

	free (defs);
	return sdb;
}

typedef struct process_verneed_state_t {
	Sdb *sdb;
	ut8* need;
	Elf_(Shdr) *shdr;
} ProcessVerneedState;

static inline bool _process_verneed_state(ELFOBJ *eo, ProcessVerneedState *state) {
	Elf_(Shdr) *shdr = state->shdr;
	ut8* need = state->need;
	ut8 *end = need + shdr->sh_size;
	int cnt;
	ut64 i;
	ut8 *fend = need - shdr->sh_offset + eo->size;
	end = R_MIN (fend, end);
	// many Verneed can share one Vernaux list, dont parse more entries than the section can hold
	ut64 aux_left = shdr->sh_size / sizeof (Elf_(Vernaux));

	char key[32] = {0};

	//XXX we should use DT_VERNEEDNUM instead of sh_info
	//TODO https://sourceware.org/ml/binutils/2014-11/msg00353.html
	for (i = 0, cnt = 0; cnt < shdr->sh_info; cnt++) {
		ut8 *vstart = need + i;
		Elf_(Verneed) vvn = {0};
		if (vstart + sizeof (Elf_(Verneed)) > end) {
			return false;
		}

		Elf_(Verneed) *entry = &vvn;
		Sdb *sdb_version = sdb_new0 ();
		if (!sdb_version) {
			sdb_free (sdb_version);
			return false;
		}

		int j = 0;
		vvn.vn_version = READ16 (vstart, j);
		vvn.vn_cnt = READ16 (vstart, j);
		vvn.vn_file = READ32 (vstart, j);
		vvn.vn_aux = READ32 (vstart, j);
		vvn.vn_next = READ32 (vstart, j);
		sdb_num_set (sdb_version, "vn_version", entry->vn_version, 0);
		sdb_num_set (sdb_version, "idx", i, 0);

		if (entry->vn_file > eo->dynstr_size) {
			sdb_free (sdb_version);
			return false;
		}

		const char *const file_name = r_str_ndup (&eo->dynstr[entry->vn_file], 16);
		sdb_set (sdb_version, "file_name", file_name, 0);
		free ((void*) file_name);

		sdb_num_set (sdb_version, "cnt", entry->vn_cnt, 0);
		st32 vnaux = entry->vn_aux;
		if (vnaux < 1) {
			sdb_free (sdb_version);
			return false;
		}

		vstart += vnaux;
		ut32 vn_cnt = entry->vn_cnt;
		int isum = i + entry->vn_aux;
		for (j = 0; j < vn_cnt && vstart + sizeof (Elf_(Vernaux)) <= end; j++) {
			Elf_(Vernaux) vaux = {0};
			Elf_(Vernaux) *aux = NULL;
			aux = (Elf_(Vernaux)*)&vaux;
			int k = 0;
			vaux.vna_hash = READ32 (vstart, k);
			vaux.vna_flags = READ16 (vstart, k);
			vaux.vna_other = READ16 (vstart, k);
			vaux.vna_name = READ32 (vstart, k);
			vaux.vna_next = READ32 (vstart, k);
			if (aux->vna_name > eo->dynstr_size) {
				sdb_free (sdb_version);
				return false;
			}
			if (!aux_left--) {
				sdb_free (sdb_version);
				return false;
			}
			// XXX this is awfully slow and unnecessary
			Sdb *sdb_vernaux = sdb_new0 ();
			if (!sdb_vernaux) {
				sdb_free (sdb_vernaux);
				sdb_free (sdb_version);
				return false;
			}

			sdb_num_set (sdb_vernaux, "idx", isum, 0);
			if (aux->vna_name > 0 && aux->vna_name + 8 < eo->dynstr_size) {
				char name [16];
				r_str_ncpy (name, eo->dynstr + aux->vna_name, sizeof (name));
				sdb_set (sdb_vernaux, "name", name, 0);
			}

			sdb_set_owned (sdb_vernaux, "flags", get_ver_flags (aux->vna_flags), 0);
			sdb_num_set (sdb_vernaux, "version", aux->vna_other, 0);
			isum += aux->vna_next;
			vstart += aux->vna_next;
			char key[32] = {0};
			snprintf (key, sizeof (key), "vernaux%d", j);
			sdb_ns_set (sdb_version, key, sdb_vernaux);
			if ((int)aux->vna_next < 1) {
				break;
			}
		}

		snprintf (key, sizeof (key), "version%d", cnt);
		sdb_ns_set (state->sdb, key, sdb_version);

		i += entry->vn_next;
		// break if entry->vn_next is 0 (last entry), smaller steps would overlap the next one
		if (entry->vn_next < sizeof (Elf_(Verneed))) {
			break;
		}
	}

	return true;
}

static Sdb *store_versioninfo_gnu_verneed(ELFOBJ *eo, Elf_(Shdr) *shdr, int sz) {
	if (!eo->dynstr) {
		return NULL;
	}
	if (shdr->sh_link >= eo->shnum) {
		return NULL;
	}
#ifdef R_BIN_ELF64
	// R2_600 delete the else block , this chk must be generic
	if ((int)shdr->sh_size < 1 || shdr->sh_size > SIZE_MAX) {
		return NULL;
	}
#else
	if ((int)shdr->sh_size < 1) {
		return NULL;
	}
#endif
	size_t shsz = R_MAX (1, shdr->sh_size);
	if (shsz > eo->size) {
		return NULL;
	}

	Sdb *sdb = sdb_new0 ();
	if (!sdb) {
		return NULL;
	}

	Elf_(Shdr) *link_shdr = &eo->shdr[shdr->sh_link];
	const char *link_section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, link_shdr->sh_name));
	const char *section_name = r_str_get (strtab_str (eo->shstrtab, eo->shstrtab_size, shdr->sh_name));
	sdb_set (sdb, "section_name", section_name, 0);
	sdb_num_set (sdb, "num_entries", shdr->sh_info, 0);
	sdb_num_set (sdb, "addr", shdr->sh_addr, 0);
	sdb_num_set (sdb, "offset", shdr->sh_offset, 0);
	sdb_num_set (sdb, "link", shdr->sh_link, 0);
	sdb_set (sdb, "link_section_name", link_section_name, 0);

	if (shdr->sh_offset > eo->size || shdr->sh_offset + shdr->sh_size > eo->size) {
		sdb_free (sdb);
		return NULL;
	}
	if (shdr->sh_offset + shdr->sh_size < shdr->sh_size) {
		sdb_free (sdb);
		return NULL;
	}

	ut8 *need = calloc (shsz, sizeof (ut8));
	if (!need) {
		R_LOG_ERROR ("Cannot allocate memory for Elf_(Verneed)");
		sdb_free (sdb);
		return NULL;
	}

	int count = r_buf_read_at (eo->b, shdr->sh_offset, need, shdr->sh_size);
	if (count != shdr->sh_size) {
		free (need);
		sdb_free (sdb);
		return NULL;
	}

	ProcessVerneedState state = { .sdb = sdb, .need = need, .shdr = shdr };
	if (!_process_verneed_state (eo, &state)) {
		free (need);
		sdb_free (sdb);
		return NULL;
	}

	free (need);
	return sdb;
}

static Sdb *store_versioninfo(ELFOBJ *eo) {
	if (!eo->shdr) {
		return NULL;
	}

	Sdb *sdb_versioninfo = sdb_new0 ();
	if (!sdb_versioninfo) {
		return NULL;
	}

	int num_verdef = 0;
	int num_verneed = 0;
	int num_versym = 0;
	VersionNames names = {0};
	size_t i;
	for (i = 0; i < eo->shnum; i++) {
		Elf_(Shdr) *sh = &eo->shdr[i];
		const ut64 sh_offset = sh->sh_offset;
		if (sh_offset >= eo->size) {
			continue;
		}
		const ut64 left64 = R_MIN ((ut64)sh->sh_size, eo->size - sh_offset);
		if (!left64 || left64 > ST32_MAX) {
			continue;
		}
		const int left = (int)left64;

		Sdb *sdb = NULL;
		char key[32] = {0};
		switch (sh->sh_type) {
		case SHT_GNU_verdef:
			sdb = store_versioninfo_gnu_verdef (eo, sh, left);
			snprintf (key, sizeof (key), "verdef%d", num_verdef++);
			sdb_ns_set (sdb_versioninfo, key, sdb);
			break;
		case SHT_GNU_verneed:
			sdb = store_versioninfo_gnu_verneed (eo, sh, left);
			snprintf (key, sizeof (key), "verneed%d", num_verneed++);
			sdb_ns_set (sdb_versioninfo, key, sdb);
			break;
		case SHT_GNU_versym:
			if (!names.need) {
				names.need = ht_uu_new0 ();
				names.def = ht_uu_new0 ();
				names.need_ok = load_verneed_names (eo, names.need);
				names.def_ok = load_verdef_names (eo, names.def);
			}
			sdb = store_versioninfo_gnu_versym (eo, sh, left, &names);
			snprintf (key, sizeof (key), "versym%d", num_versym++);
			sdb_ns_set (sdb_versioninfo, key, sdb);
			break;
		}
	}
	ht_uu_free (names.need);
	ht_uu_free (names.def);

	return sdb_versioninfo;
}

static bool init_dynstr(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, false);
	if (!eo->shdr || !eo->shstrtab) {
		R_LOG_DEBUG ("no section header or sh string tab");
		return false;
	}

	ut8 name[128] = {0};
	const size_t shstrtab_size = eo->shstrtab_size;
	int i;
	for (i = 0; i < eo->shnum; i++) {
		Elf_(Shdr) *sh = &eo->shdr[i];
		const size_t sh_name = sh->sh_name;
		const bool inshstrtab = (sh_name < shstrtab_size);
		if (sh_name >= eo->size) {
			R_LOG_DEBUG ("section %d name is beyond eof", i);
			return false;
		}
		const char *section_name = NULL;
		if (inshstrtab) {
			section_name = eo->shstrtab + sh_name;
		} else {
			R_LOG_DEBUG ("section name is beyond the sh string tab section size");
			ut64 at = eo->shstrtab_section->sh_offset + sh_name;
			(void)r_buf_read_at (eo->b, at, name, sizeof (name));
			name[sizeof (name) - 1] = 0;
			section_name = (const char *)name;
		}
		if (sh->sh_type == SHT_STRTAB && !strcmp (section_name, ".dynstr")) {
			const ut64 dyn_addr = sh->sh_offset;
			const ut64 dyn_size = sh->sh_size;
			size_t shsz = dyn_size;
			if (dyn_addr >= eo->size) {
				R_LOG_ERROR ("Invalid address for the dynamic strings");
				return false;
			}
			ut64 left = eo->size - dyn_addr;
			if (dyn_size > left) {
				R_LOG_WARN ("Shrinking the dynstr size to file bounds");
				shsz = left;
			}
			// free previous allocation in case of duplicate .dynstr section
			R_FREE (eo->dynstr);
			eo->dynstr_size = 0;
			if (!(eo->dynstr = (char*) calloc (shsz + 1, sizeof (char)))) {
				R_LOG_ERROR ("Cannot allocate 0x%x bytes for strings", (int)shsz);
				return false;
			}
			if (dyn_addr + dyn_size > eo->size || dyn_addr + dyn_size < dyn_size) {
				R_LOG_DEBUG ("section end is beyond eof or section boundaries");
				R_FREE (eo->dynstr);
				return false;
			}
			int r = r_buf_read_at (eo->b, dyn_addr, (ut8*)eo->dynstr, dyn_size);
			if (r < 1) {
				R_LOG_DEBUG ("cannot read the dynstr");
				R_FREE (eo->dynstr);
				eo->dynstr_size = 0;
				return false;
			}
			eo->dynstr_size = dyn_size;
			return true;
		}
	}
	return false;
}

static const RVecRBinElfSection *_load_elf_sections(ELFOBJ *eo);

// NOBITS own no file bytes: put them past the file image and the import slots
static void etrel_place_nobits(ELFOBJ *eo) {
	if (!eo->shdr) {
		return;
	}
	ut64 end = 0;
	RBinElfSection *s;
	R_VEC_FOREACH (&eo->g_sections, s) {
		if (s->type == SHT_NOBITS || s->size > UT64_MAX - s->offset) {
			continue;
		}
		end = R_MAX (end, s->offset + s->size);
	}
	eo->etrel_slots = end? end: eo->size;
	// slots are at most 8 bytes; the spare one absorbs the base rounding
	const ut64 slots = ((ut64)eo->g_reloc_num + 1) * 8;
	if (eo->etrel_slots > UT64_MAX - slots) {
		return;
	}
	ut64 at = R_MAX (eo->etrel_slots + slots, eo->size);
	R_VEC_FOREACH (&eo->g_sections, s) {
		if (s->type != SHT_NOBITS) {
			continue;
		}
		const ut64 a = s->align;
		if (a > 1 && a <= 0x100000 && at <= UT64_MAX - a) {
			at = R_ROUND (at, a);
		}
		if (at > UT64_MAX - s->size || at > UT64_MAX - eo->baddr) {
			break;
		}
		s->offset = at;
		s->rva = eo->baddr + at;
		at += s->size;
	}
}

static ut64 etrel_symbol_offset(ELFOBJ *eo, Elf_(Sym) *sym) {
	if (sym->st_shndx < RVecRBinElfSection_length (&eo->g_sections)) {
		return sym->st_value + RVecRBinElfSection_at (&eo->g_sections, sym->st_shndx)->offset;
	}
	return sym->st_value + eo->shdr[sym->st_shndx].sh_offset;
}

static void relro_insdb(ELFOBJ *eo) {
	int r = Elf_(has_relro) (eo);
	switch (r) {
	case R_ELF_FULL_RELRO:
		sdb_set (eo->kv, "elf.relro", "full", 0);
		break;
	case R_ELF_PART_RELRO:
		sdb_set (eo->kv, "elf.relro", "partial", 0);
		break;
	default:
		sdb_set (eo->kv, "elf.relro", "no", 0);
		break;
	}
}

/* Look down */
static void sdb_init_const(ELFOBJ *eo);

static bool init_memory_base(ELFOBJ *eo) {
	const ut64 headers_end = eo->ehdr.e_phoff + ((ut64)eo->phnum * sizeof (Elf_(Phdr)));
	size_t i;
	for (i = 0; eo->phdr && i < eo->phnum; i++) {
		const Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type == PT_LOAD && !p->p_offset && p->p_filesz >= headers_end) {
			eo->memory_base = p->p_vaddr;
			// a loader never maps the section table
			eo->ehdr.e_shnum = 0;
			return true;
		}
	}
	return false;
}

static bool elf_init(ELFOBJ *eo) {
	// eo is not an ELF
	if (!init_ehdr (eo)) {
		return false;
	}

	sdb_init_const (eo);

	if (!init_phdr (eo) && !is_bin_etrel (eo)) {
		R_LOG_DEBUG ("Cannot initialize program headers");
	}
	if (eo->inmem && !init_memory_base (eo)) {
		if (eo->ehdr.e_type == ET_EXEC || eo->ehdr.e_type == ET_DYN) {
			R_LOG_WARN ("No PT_LOAD maps the ELF header, reading it as a file");
		}
		eo->inmem = false;
	}

	if (eo->ehdr.e_type != ET_CORE) {
		if (!init_shdr (eo)) {
			R_LOG_DEBUG ("Cannot initialize section headers");
		}
		eo->has_nx = compute_has_nx (eo);
		if (!init_strtab (eo)) {
			R_LOG_DEBUG ("Cannot initialize strings table");
			if (eo->shdr) {
				// shdr was parsed but strtab is garbage, likely a
				// memory image where section data is not mapped
				R_FREE (eo->shdr);
			}
		}
		if (!init_dynstr (eo) && !is_bin_etrel (eo)) {
			R_LOG_DEBUG ("Cannot initialize dynamic strings");
		}
		eo->baddr = Elf_(get_baddr) (eo);
		if (!init_dynamic_section (eo) && !Elf_(is_static) (eo) && !is_bin_etrel (eo)) {
			R_LOG_DEBUG ("Cannot initialize dynamic section");
		}
	}
	relro_insdb (eo);

	eo->imports_by_ord_size = 0;
	eo->imports_by_ord = NULL;
	eo->symbols_by_ord_size = 0;
	eo->symbols_by_ord = NULL;
	eo->section_symbols_by_ord_size = 0;
	eo->section_symbols_by_ord = NULL;
	eo->section_special_by_ord = NULL;
	(void) _load_elf_sections (eo);
	eo->boffset = Elf_(get_boffset) (eo);
	eo->rel_cache = ht_uu_new0 ();
	(void) Elf_(load_relocs) (eo);
	if (is_bin_etrel (eo)) {
		etrel_place_nobits (eo);
	}
	sdb_ns_set (eo->kv, "versioninfo", store_versioninfo (eo));
	reloc_fill_local_address (eo);
	return true;
}

ut64 Elf_(get_section_offset)(ELFOBJ *eo, const char *section_name) {
	RBinElfSection *section = get_section_by_name (eo, section_name);
	return section? section->offset: UT64_MAX;
}

ut64 Elf_(get_section_addr)(ELFOBJ *eo, const char *section_name) {
	RBinElfSection *section = get_section_by_name (eo, section_name);
	return section? section->rva: UT64_MAX;
}

ut64 Elf_(get_section_addr_end)(ELFOBJ *eo, const char *section_name) {
	RBinElfSection *section = get_section_by_name (eo, section_name);
	return section? section->rva + section->size: UT64_MAX;
}

ut64 Elf_(get_section_size)(ELFOBJ *eo, const char *section_name) {
	RBinElfSection *section = get_section_by_name (eo, section_name);
	return section? section->size: UT64_MAX;
}

static size_t get_size_rel_mode(Elf_(Xword) mode) {
	if (mode == DT_RELA) {
		return sizeof (Elf_(Rela));
	} else if (mode == DT_REL) {
		return sizeof (Elf_(Rel));
	} else if (mode == DT_CREL) {
		// CREL uses variable-length encoding, but we need to return a size for alignment
		// This is just a placeholder - actual parsing will be different
		return sizeof (Elf_(Rela));
	} else if (mode == DT_RELR) {
		// RELR entries are the size of an address
		return sizeof (Elf_(Addr));
	}
	return 0;
}

static ut64 plt_relocs_in(const RBinElfDynamicInfo *di, ut64 size) {
	const ut64 relsize = get_size_rel_mode (di->dt_pltrel);
	return relsize? size / relsize: 0;
}

static ut64 get_num_relocs_dynamic_plt(ELFOBJ *eo) {
	return plt_relocs_in (&eo->dyn_info, eo->dyn_info.pltrelsz_read);
}

// exported for the plt geometry code in plt.c
RBinElfSection *Elf_(plt_section_by_name)(ELFOBJ *eo, const char *name) {
	return get_section_by_name (eo, name);
}

// the plt geometry keeps the declared DT_PLTRELSZ
ut64 Elf_(plt_num_relocs)(ELFOBJ *eo) {
	return plt_relocs_in (&eo->dyn_info, eo->dyn_info.dt_pltrelsz);
}

#if R_BIN_ELF64
// ELFv1 function st_value points at a .opd descriptor [code, toc, env]; deref the code address
static ut64 ppc64v1_opd_deref(ELFOBJ *eo, ut64 vaddr) {
	if (Elf_(plt_ppc64_abi) (eo) != 1) {
		return UT64_MAX;
	}
	if (!eo->sections_loaded) {
		_load_elf_sections (eo);
	}
	RBinElfSection *opd = get_section_by_name (eo, ".opd");
	if (!opd || vaddr < opd->rva || vaddr + 8 > opd->rva + opd->size) {
		return UT64_MAX;
	}
	ut64 foff = opd->offset + (vaddr - opd->rva);
	return r_buf_read_ble64_at (eo->b, foff, eo->endian);
}

#endif

bool Elf_(has_nobtcfi)(ELFOBJ *eo) {
	return eo->has_nobtcfi;
}

static bool qnx_has_nx(ELFOBJ *eo) {
	if (!eo->shdr || eo->shnum < 1) {
		return false;
	}
	size_t i;
	for (i = 0; i < eo->shnum; i++) {
		Elf_(Shdr) *sh = &eo->shdr[i];
		if (sh->sh_type != SHT_NOTE) {
			continue;
		}
		if (!sh->sh_size
			|| sh->sh_offset > eo->size
			|| sh->sh_size > eo->size - sh->sh_offset) {
			continue;
		}
		ut64 pos = sh->sh_offset;
		const ut64 end = pos + sh->sh_size;
		while (pos + sizeof (Elf_(Nhdr)) <= end) {
			ut8 nhdr[sizeof (Elf_(Nhdr))] = {0};
			if (r_buf_read_at (eo->b, pos, nhdr, sizeof (nhdr)) != sizeof (nhdr)) {
				break;
			}
			ut32 n_namesz = r_read_ble32 (nhdr, eo->endian);
			ut32 n_descsz = r_read_ble32 (nhdr + 4, eo->endian);
			ut32 n_type = r_read_ble32 (nhdr + 8, eo->endian);
			if (!n_namesz && !n_descsz) {
				break;
			}
			pos += sizeof (nhdr);
			const ut64 name_off = pos;
			const ut64 desc_off = name_off + round_up (n_namesz);
			const ut64 next = desc_off + round_up (n_descsz);
			if (next > end || desc_off < name_off || next <= pos) {
				break;
			}
			if (n_namesz != sizeof (ELF_NOTE_QNX)) {
				continue;
			}
			char owner[sizeof (ELF_NOTE_QNX)] = {0};
			ut32 readsz = R_MIN ((ut32)(sizeof (owner) - 1), n_namesz);
			r_buf_read_at (eo->b, name_off, (ut8 *)owner, readsz);
			if (!memcmp (owner, ELF_NOTE_QNX, sizeof (ELF_NOTE_QNX)) && n_type == QNT_STACK && n_descsz >= 12) {
				ut8 desc[12];
				if (r_buf_read_at (eo->b, desc_off, desc, sizeof (desc)) == sizeof (desc)) {
					ut32 stack_flags = r_read_ble32 (desc + 8, eo->endian);
					// QNX QNT_STACK notes use the last word to flag non-executable stacks
					return stack_flags != 0;
				}
			}
			pos = next;
		}
	}
	return false;
}

static bool compute_has_nx(ELFOBJ *eo) {
	if (eo->phdr) {
		size_t i;
		for (i = 0; i < eo->phnum; i++) {
			Elf_(Phdr) *p = &eo->phdr[i];
			if (p->p_type == PT_GNU_STACK) {
				return !(p->p_flags & 1);
			}
		}
	}
	return qnx_has_nx (eo);
}

bool Elf_(has_nx)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, 0);
	return eo->has_nx;
}

int Elf_(has_relro)(ELFOBJ *bin) {
	R_RETURN_VAL_IF_FAIL (bin, R_ELF_NO_RELRO);
	if (bin->phdr) {
		const RBinElfDynamicInfo *di = &bin->dyn_info;
		bool have_bind_now = false;
		if (di->dt_bind_now) {
			have_bind_now = true;
		} else if (di->dt_flags != R_BIN_ELF_XWORD_MAX && di->dt_flags_1 != R_BIN_ELF_XWORD_MAX) {
			have_bind_now = di->dt_flags_1 & DF_1_NOW;
		}
		size_t i;
		for (i = 0; i < bin->phnum; i++) {
			if (bin->phdr[i].p_type == PT_GNU_RELRO) {
				return have_bind_now? R_ELF_FULL_RELRO: R_ELF_PART_RELRO;
			}
		}
	}
	return R_ELF_NO_RELRO;
}

/*
To compute the base address, one determines the memory
address associated with the lowest p_vaddr value for a
PT_LOAD segment. One then obtains the base address by
truncating the memory address to the nearest multiple
of the maximum page size
*/

ut64 Elf_(get_baddr)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, 0);

	ut64 base = UT64_MAX;
	if (eo->phdr) {
		size_t i;
		for (i = 0; i < eo->phnum; i++) {
			Elf_(Phdr) *p = &eo->phdr[i];
			if (p->p_type == PT_LOAD) {
				ut64 tmp = (ut64)p->p_vaddr & ELF_PAGE_MASK;
				tmp = tmp - (tmp % ELF_PAGE_SIZE);
				if (tmp < base) {
					base = tmp;
				}
			}
		}
	}

	if (base == UT64_MAX && is_bin_etrel (eo)) {
		// we return our own base address for ET_REL type
		// we act as a loader for ELF
		return 0x08000000;
	}

	return base;
}

ut64 Elf_(get_boffset)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, 0);

	if (!eo->phdr) {
		return 0; // TODO: should return ut64.max
	}

	ut64 base = UT64_MAX;
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type == PT_LOAD) {
			ut64 tmp = (ut64)p->p_offset & ELF_PAGE_MASK;
			tmp = tmp - (tmp % ELF_PAGE_SIZE);
			if (tmp < base) {
				base = tmp;
			}
		}
	}
	return base;
}

ut64 Elf_(get_init_offset)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);
	// DT_INIT names the initialization hook outright, on every architecture.
	// The scan below only recognizes a 32-bit x86 startup idiom.
	if (eo->dyn_info.dt_init) {
		ut64 offset = Elf_(v2p) (eo, eo->dyn_info.dt_init);
		if (offset != UT64_MAX) {
			return offset;
		}
	}
	if (is_intel (eo)) { // push // x86 only
		ut64 entry = Elf_(get_entry_offset) (eo);
		if (entry == UT64_MAX) {
			return UT64_MAX;
		}
		ut8 buf[64];
		if (r_buf_read_at (eo->b, entry + 16, buf, sizeof (buf)) == sizeof (buf)) {
			if (*buf == 0x68) {
				memmove (buf, buf + 1, 4);
				ut64 addr = (ut64) r_read_le32 (buf);
				return Elf_(v2p) (eo, addr);
			}
		}
	}
	return UT64_MAX;
}

ut64 Elf_(get_fini_offset)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);
	// DT_FINI is the finalization hook the loader itself uses.
	if (eo->dyn_info.dt_fini) {
		ut64 offset = Elf_(v2p) (eo, eo->dyn_info.dt_fini);
		if (offset != UT64_MAX) {
			return offset;
		}
	}
	if (is_intel (eo)) { // push // x86 only
		ut64 entry = Elf_(get_entry_offset) (eo);
		if (entry == UT64_MAX) {
			return UT64_MAX;
		}
		ut8 buf[512]; // can we lower this to 64 or 128?
		if (r_buf_read_at (eo->b, entry + 11, buf, sizeof (buf)) == -1) {
			R_LOG_ERROR ("read (get_fini)");
			return UT64_MAX;
		}
		if (*buf == 0x68) { // push // x86/32 only
			memmove (buf, buf + 1, 4);
			ut64 addr = (ut64) r_read_le32 (buf);
			return Elf_(v2p) (eo, addr);
		}
	}
	return UT64_MAX;
}

static ut64 get_entry_offset_from_shdr(ELFOBJ *eo) {
	ut64 sectionOffset = Elf_(get_section_offset)(eo, ".init.text");
	if (sectionOffset != UT64_MAX) {
		return sectionOffset;
	}
	sectionOffset = Elf_(get_section_offset)(eo, ".text");
	if (sectionOffset != UT64_MAX) {
		return sectionOffset;
	}
	return UT64_MAX;
}

// e_entry, or the code a PPC64 ELFv1 descriptor at e_entry names
ut64 Elf_(get_entry_vaddr)(ELFOBJ *eo) {
	ut64 entry = eo->ehdr.e_entry;
#if R_BIN_ELF64
	ut64 code_addr = entry? ppc64v1_opd_deref (eo, entry): UT64_MAX;
	if (code_addr != UT64_MAX) {
		return code_addr;
	}
#endif
	return entry;
}

ut64 Elf_(get_entry_offset)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);

	if (!Elf_(is_executable) (eo)) {
		return UT64_MAX;
	}

	ut64 entry = Elf_(get_entry_vaddr) (eo);
	if (entry) {
		return Elf_(v2p) (eo, entry);
	}

	return get_entry_offset_from_shdr (eo);
}

static ut64 lookup_main_symbol_offset(ELFOBJ *eo) {
	if (Elf_(load_symbols) (eo)) {
		RBinElfSymbol *symbol;
		RVecRBinElfSymbol *symbols = eo->g_symbols_vec;
		R_VEC_FOREACH (symbols, symbol) {
			if (!strcmp (symbol->name, "main")) {
				return symbol->offset;
			}
		}
	}
	return UT64_MAX;
}

ut64 Elf_(get_main_offset)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);

	ut64 entry = Elf_(get_entry_offset) (eo);
	if (entry == UT64_MAX) {
		return UT64_MAX;
	}

	ut8 buf[256];
	if (entry > eo->size || (entry + sizeof (buf)) > eo->size) {
		return UT64_MAX;
	}

	// unnecessary to read 256 bytes imho
	if (r_buf_read_at (eo->b, entry, buf, sizeof (buf)) < 1) {
		R_LOG_ERROR ("read (main)");
		return UT64_MAX;
	}

	// ARM64
	if (buf[0x18 + 3] == 0x58 && buf[0x2f] == 0x00) {
		ut64 entry_vaddr = Elf_(p2v) (eo, entry);
		if (entry_vaddr != UT64_MAX) {
			ut32 main_addr = r_read_le32 (&buf[0x30]);
			if (((main_addr >> 16) == ((ut32)entry_vaddr >> 16))) {
				return Elf_(v2p) (eo, main_addr);
			}
		}
	}

	// TODO: Use arch to identify arch before memcmp's

	// ARM Glibc
	if (entry & 1) {
		int delta = 0;
		// thumb entry points
		if (!memcmp (buf, "\xf0\x00\x0b\x4f\xf0\x00\x0e\x02\xbc\x6a\x46", 11)) {
			// newer versions of gcc use push/pop
			delta = 0x28;
		} else if (!memcmp (buf, "\xf0\x00\x0b\x4f\xf0\x00\x0e\x5d\xf8\x04\x1b", 11)) {
			// older versions of gcc (4.5.x) use ldr/str
			delta = 0x30;
		}
		if (delta) {
			ut64 pa = r_read_le32 (&buf[delta - 1]);
			bool thumb = pa & 1;
			if (thumb) {
				pa = Elf_(v2p) (eo, pa & ~1);
				if (pa != UT64_MAX) {
					pa++;
				}
			} else {
				pa = Elf_(v2p) (eo, pa);
			}
			if (pa != UT64_MAX && pa < r_buf_size (eo->b)) {
				return pa;
			}
		}
	} else {
		// non-thumb entry points
		if (!memcmp (buf, "\x00\xb0\xa0\xe3\x00\xe0\xa0\xe3", 8)) {
			if (buf[0x40 + 2] == 0xff && buf[0x40 + 3] == 0xeb) {
				// nothing may happen
			} else if (!memcmp (buf + 0x28 + 2, "\xff\xeb", 2)) {
				return Elf_(v2p) (eo, r_read_le32 (&buf[0x34]) & ~1);
			}
		}
		if (!memcmp (buf, "\x24\xc0\x9f\xe5\x00\xb0\xa0\xe3", 8)) {
			return Elf_(v2p) (eo, r_read_le32 (&buf[0x30]) & ~1);
		}
	}

	// MIPS
	// get .got, calculate offset of main symbol
	if (!memcmp (buf, "\x21\x00\xe0\x03\x01\x00\x11\x04", 8)) {
		/*
		    assuming the startup code looks like
		        got = gp-0x7ff0
		        got[index__libc_start_main] ( got[index_main] );

		    looking for the instruction generating the first argument to find main
		        lw a0, offset(gp)
		*/

		ut64 got_offset;
		if ((got_offset = Elf_(get_section_offset) (eo, ".got")) != UT64_MAX ||
		    (got_offset = Elf_(get_section_offset) (eo, ".got.plt")) != UT64_MAX)
		{
			const ut64 gp = got_offset + 0x7ff0;
			size_t len = sizeof (buf) / sizeof (buf[0]);
			size_t i;
			for (i = 0; i < len; i += 4) {
				const ut32 instr = r_read_le32 (&buf[i]);
				if ((instr & 0xffff0000) == 0x8f840000) { // lw a0, offset(gp)
					const short delta = instr & 0x0000ffff;
					r_buf_read_at (eo->b, /* got_entry_offset = */ gp + delta, buf, 4);
					return Elf_(v2p) (eo, r_read_le32 (&buf[0]));
				}
			}
		}

		return 0;
	}

	// X86-CGC
	if (buf[0] == 0xe8 && !memcmp (buf + 5, "\x50\xe8\x00\x00\x00\x00\xb8\x01\x00\x00\x00\x53", 12)) {
		size_t SIZEOF_CALL = 5;
		ut64 rel_addr = (ut64)((int)(buf[1] + (buf[2] << 8) + (buf[3] << 16) + (buf[4] << 24)));
		const ut64 p2v_val = Elf_(p2v)(eo, entry + SIZEOF_CALL);
		if (p2v_val != UT64_MAX) {
			const ut64 addr = p2v_val + rel_addr;
			return Elf_(v2p) (eo, addr);
		}
	}

	// X86-PIE
	if (buf[0x00] == 0x48 && buf[0x1e] == 0x8d && buf[0x11] == 0xe8) {
		ut64 vmain = Elf_(p2v) (eo, (ut64)r_read_le32 (buf + 0x30));
		ut64 ventry = Elf_(p2v) (eo, entry);
		if (vmain != UT64_MAX && ventry != UT64_MAX && vmain >> 16 == ventry >> 16) {
			return (ut64) vmain;
		}
	}

	// X86-PIE
	if (buf[0x1d] == 0x48 && buf[0x1e] == 0x8b) {
		if (!memcmp (buf, "\x31\xed\x49\x89", 4)) { // linux
			ut8 n32s[sizeof (ut32)] = {0};
			ut64 maddr = entry + 0x24 + r_read_le32 (buf + 0x20);
			if (r_buf_read_at (eo->b, maddr, n32s, sizeof (ut32)) != sizeof (ut32)) {
				R_LOG_ERROR ("read (maddr) 2");
				return 0;
			}

			maddr = (ut64) r_read_le32 (&n32s[0]);
			ut64 baddr = (eo->ehdr.e_entry >> 16) << 16;
			if (eo->phdr) {
				baddr = Elf_(get_baddr) (eo);
			}
			maddr += baddr;
			return maddr;
		}
	}

	// X86-NONPIE
#if R_BIN_ELF64
	if (!memcmp (buf, "\x49\x89\xd9", 3) && buf[156] == 0xe8) { // openbsd
		return r_read_le32 (&buf[157]) + entry + 156 + 5;
	}
	if (!memcmp (buf + 29, "\x48\xc7\xc7", 3)) { // linux
		ut64 addr = (ut64)r_read_le32 (&buf[29 + 3]);
		return Elf_(v2p) (eo, addr);
	}
#else
	if (buf[23] == '\x68') {
		ut64 addr = (ut64)r_read_le32 (&buf[23 + 1]);
		return Elf_(v2p) (eo, addr);
	}
#endif
	// linux64 pie main -- probably buggy in some cases
	int bo = 29; // Begin offset may vary depending on the entry prelude
	// endbr64 - fedora bins have this
	if (buf[0] == 0xf3 && buf[1] == 0x0f && buf[2] == 0x1e && buf[3] == 0xfa) {
		// Change begin offset if binary starts with 'endbr64'
		bo = 33;
	}
	if (buf[bo] != 0x48) {
		bo -= 9;
	}
	if (buf[bo] == 0x48) {
		ut8 ch = buf[bo + 1];
		if (ch == 0x8d) { // lea rdi, qword [rip-0x21c4]
			ut8 *p = buf + bo + 3;
			st32 maindelta = (st32)r_read_le32 (p);
			ut64 vmain = (ut64)(entry + bo + maindelta) + 7;
			ut64 ventry = Elf_(p2v) (eo, entry);
			if (ventry != UT64_MAX && (vmain >> 16) == (ventry >> 16)) {
				return (ut64)vmain;
			}
		} else if (ch == 0xc7) { // mov rdi, 0xADDR
			ut8 *p = buf + bo + 3;
			ut64 addr = (ut64)(ut32)r_read_le32 (p);
			return Elf_(v2p) (eo, addr);
		}
	}
	return lookup_main_symbol_offset (eo);
}

static bool has_interp_program_header(ELFOBJ *eo) {
	if (!eo || !eo->phdr) {
		return false;
	}
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		if (eo->phdr[i].p_type == PT_INTERP) {
			return true;
		}
	}
	return false;
}

static bool is_known_runtime_export(const char *name) {
	return R_STR_CMP_ANY (name, "_init", "_fini", "_start", "__libc_csu_init",
		"__libc_csu_fini", "deregister_tm_clones", "register_tm_clones",
		"__do_global_dtors_aux", "frame_dummy");
}

static const char *normalized_visibility_name(const char *name) {
	while (name && *name == '_') {
		name++;
	}
	return name;
}

static bool is_suspicious_library_export(const char *name) {
	name = normalized_visibility_name (name);
	return R_STR_ISNOTEMPTY (name) && (!strcmp (name, "main") ||
		r_str_casestr (name, "hidden") || r_str_casestr (name, "helper"));
}

static bool has_public_visibility_leaks(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, false);
	const bool executable_like = eo->ehdr.e_type == ET_EXEC ||
		(eo->ehdr.e_type == ET_DYN && has_interp_program_header (eo));
	const bool library_like = eo->ehdr.e_type == ET_DYN && !has_interp_program_header (eo);
	if (!executable_like && !library_like) {
		return false;
	}
	if (!Elf_(load_symbols) (eo)) {
		return false;
	}
	RBinElfSymbol *symbol;
	R_VEC_FOREACH (eo->g_symbols_vec, symbol) {
		const char *name = symbol->name;
		if (R_STR_ISEMPTY (name) || symbol->st_shndx == SHN_UNDEF) {
			continue;
		}
		if (strcmp (symbol->bind, R_BIN_BIND_GLOBAL_STR) && strcmp (symbol->bind, R_BIN_BIND_WEAK_STR)) {
			continue;
		}
		if (strcmp (symbol->type, R_BIN_TYPE_FUNC_STR)) {
			continue;
		}
		if (executable_like && !is_known_runtime_export (name)) {
			return true;
		}
		if (library_like && is_suspicious_library_export (name)) {
			return true;
		}
	}
	return false;
}

bool Elf_(get_stripped)(ELFOBJ *eo, bool *have_lines, bool *have_syms, bool *have_uncaps) {
	*have_lines = false;
	*have_syms = false;
	*have_uncaps = has_public_visibility_leaks (eo);
	if (!eo->shdr) {
		return true;
	}
	RBinElfSection *sec = get_section_by_name (eo, ".gnu_debugdata");
	// R_BIN_DBG_LINENUMS
	*have_lines = (sec && sec->size > 16);
	size_t i;
	for (i = 0; i < eo->shnum; i++) {
		if (eo->shdr[i].sh_type == SHT_SYMTAB) {
			// R_BIN_DBG_SYMS
			*have_syms = true;
			break;
		}
	}
	// TODO: check for named relocs and return R_BIN_DBG_RELOCS
	return !(*have_lines || *have_syms);
}

char *Elf_(intrp)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);
	if (!eo->phdr) {
		return NULL;
	}

	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type != PT_INTERP) {
			continue;
		}

		ut64 addr = p->p_offset;
		ut64 left;
		if (eo->inmem && (!backing_at (eo, p->p_vaddr, &addr, &left) || left < p->p_filesz)) {
			return NULL;
		}
		int sz = p->p_filesz;
		sdb_num_set (eo->kv, "elf_header.intrp_addr", addr, 0);
		sdb_num_set (eo->kv, "elf_header.intrp_size", sz, 0);
		if (sz < 1 || sz > r_buf_size (eo->b)) {
			return NULL;
		}

		char *str = malloc (sz + 1);
		if (!str) {
			break;
		}
		if (r_buf_read_at (eo->b, addr, (ut8*)str, sz) < 1) {
			R_LOG_ERROR ("read (main)");
			free (str);
			return 0;
		}

		str[sz] = 0;
		sdb_set (eo->kv, "elf_header.intrp", str, 0);
		return str;
	}

	return NULL;
}

static bool has_dynamic_exports(ELFOBJ *eo);

bool Elf_(is_static)(ELFOBJ *eo) {
	if (!eo->phdr) {
		return false;
	}
	bool dynamic = false;
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		const Elf_(Word) pt = eo->phdr[i].p_type;
		if (pt == PT_INTERP) {
			return false;
		}
		dynamic |= pt == PT_DYNAMIC;
	}
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (!dynamic) {
		return true;
	}
	if (!RVecElfOff_empty (&di->dt_needed)) {
		return false;
	}
	// a static PIE keeps PT_DYNAMIC to relocate itself and may lack DF_1_PIE: then a soname or an export says shared
	const bool pie = di->dt_flags_1 != R_BIN_ELF_XWORD_MAX && (di->dt_flags_1 & DF_1_PIE);
	return pie || (!di->dt_soname && !has_dynamic_exports (eo));
}

char* Elf_(get_data_encoding)(ELFOBJ *eo) {
	switch (eo->ehdr.e_ident[EI_DATA]) {
	case ELFDATANONE: return strdup ("none");
	case ELFDATA2LSB: return strdup ("2's complement, little endian");
	case ELFDATA2MSB: return strdup ("2's complement, big endian");
	default: return r_str_newf ("<unknown: %x>", eo->ehdr.e_ident[EI_DATA]);
	}
}

int Elf_(has_va)(ELFOBJ *eo) {
	/* CUDA relocatable executables use zero-valued section virtual addresses. */
	return eo->ehdr.e_machine != EM_CUDA;
}

char* Elf_(get_arch)(ELFOBJ *eo) {
	const char *arch = "unknown";
	switch (eo->ehdr.e_machine) {
	case EM_ARC:
	case EM_ARC_A5:
		arch = "arc";
		break;
	case EM_AVR:
		arch = "avr";
		break;
	case EM_BA2_NON_STANDARD:
	case EM_BA2:
		arch = "ba2";
		break;
	case EM_BPF:
		arch = "bpf";
		break;
	case EM_SBPF:
		arch = "sbpf";
		break;
	case EM_CRIS:
		arch = "cris";
		break;
	case EM_68K:
		arch = "m68k";
		break;
	case EM_CUDA:
		arch = "ptx";
		break;
	case EM_MIPS:
	case EM_MIPS_RS3_LE:
	case EM_MIPS_X:
		arch = "mips";
		break;
	case EM_MCST_ELBRUS:
		arch = "elbrus";
		break;
	case EM_TRICORE:
		arch = "tricore";
		break;
	case EM_RCE:
		arch = "mcore";
		break;
	case EM_ARM:
	case EM_AARCH64:
		arch = "arm";
		break;
	case EM_QDSP6: // EM_HEXAGON
		arch = "hexagon";
		break;
	case EM_BLACKFIN:
		arch = "blackfin";
		break;
	case EM_SPARC:
	case EM_SPARC32PLUS:
	case EM_SPARCV9:
		arch = "sparc";
		break;
	case EM_PPC:
	case EM_PPC64:
		arch = "ppc";
		break;
	case EM_PARISC:
		arch = "hppa";
		break;
	case EM_PROPELLER:
		arch = "propeller";
		break;
	case EM_MICROBLAZE:
		arch = "microblaze.gnu";
		break;
	case EM_RISCV:
		arch = "riscv";
		break;
	case EM_VAX:
		arch = "vax";
		break;
	case EM_XTENSA:
		arch = "xtensa";
		break;
	case EM_LANAI:
		arch = "lanai";
		break;
	case EM_VIDEOCORE3:
	case EM_VIDEOCORE4:
		arch = "vc4";
		break;
	case EM_MSP430:
		arch = "msp430";
		break;
	case EM_SH:
		arch = "sh";
		break;
	case EM_V800:
		arch = "v850";
		break;
	case EM_V850:
		arch = "v850";
		break;
	case EM_IA_64:
		arch = "ia64";
		break;
	case EM_S390:
		arch = "s390";
		break;
	case EM_KVX:
		arch = "kvx";
		break;
	case EM_LOONGARCH:
		arch = "loongarch";
		break;
	case EM_NDS32:
		arch = "nds32";
		break;
	case EM_386:
	case EM_X86_64:
	case EM_IAMCU:
		arch = "x86";
		break;
	case EM_NONE:
		arch = "null";
		break;
	case EM_TI_C6000:
	case EM_TI_C2000:
	case EM_TI_C5500:
		arch = "tms320";
		break;
	default:
		// should be NULL instead
		R_LOG_ERROR ("Unknown e_machine 0x%02x", eo->ehdr.e_machine);
		break;
	}
	return strdup (arch);
}

char* Elf_(get_abi)(ELFOBJ *eo) {
	Elf_(Ehdr)* ehdr = &eo->ehdr;
	ut32 eflags = eo->ehdr.e_flags;

	switch (ehdr->e_machine) {
	case EM_68K:
		if (eflags & 0x1000000) {
			return strdup ("68000");
		}
		if (eflags & 0x810000) {
			return strdup ("cpu32");
		}
		if (eflags == 0) {
			return strdup ("68020");
		}
		break;
	case EM_ARM:
		{
			int v = (eflags >> 24);
			const char *arg = "";
			if (eflags & 0x800000) {
				arg = " be8";
			} else if (eflags & 0x400000) {
				arg = " le8";
			}
			return r_str_newf ("eabi%d%s", v, arg);
		}
		break;
	case EM_MIPS:
		{
			if (is_elfclass64 (ehdr)) {
				return strdup ("n64");
			}
			if (is_mips_n32 (ehdr)) {
				return strdup ("n32");
			}
			if (is_mips_o32 (ehdr)) {
				return strdup ("o32");
			}
			if (is_mips_micro (ehdr)) {
				return strdup ("micro");
			}
		}
		break;
	case EM_PPC64:
		switch (Elf_(plt_ppc64_abi) (eo)) {
		case 1: return strdup ("elfv1");
		case 2: return strdup ("elfv2");
		}
		break;
	case EM_V800:
	case EM_V850:
		break;
	case EM_SBPF:
		return r_str_newf ("sbpfv%d", eflags);
	}
	return NULL;
}

static char *mips_flags_to_cpu(ut32 mipsType) {
	switch (mipsType) {
	case EF_MIPS_ARCH_1: return "mips1";
	case EF_MIPS_ARCH_2: return "mips2";
	case EF_MIPS_ARCH_3: return "mips3";
	case EF_MIPS_ARCH_4: return "mips4";
	case EF_MIPS_ARCH_5: return "mips5";
	case EF_MIPS_ARCH_32: return "mips32";
	case EF_MIPS_ARCH_64: return "mips64";
	case EF_MIPS_ARCH_32R2: return "mips32r2";
	case EF_MIPS_ARCH_64R2: return "mips64r2";
	default: return "Unknown mips ISA";
	}
}

// XXX remove?
#if 0
// Flags for the st_other field.
#define V850_OTHER_SDA		0x10	// Symbol had SDA relocations.
#define V850_OTHER_ZDA		0x20	// Symbol had ZDA relocations.
#define V850_OTHER_TDA		0x40	// Symbol had TDA relocations.
#define V850_OTHER_ERROR	0x80	// Symbol had an error reported.
#endif

#define EF_V850_ARCH		0xf0000000
#define E_V850_ARCH		0x00000000
#define E_V850E_ARCH		0x10000000
#define E_V850E1_ARCH		0x20000000
#define E_V850E2_ARCH		0x30000000
#define E_V850E2V3_ARCH		0x40000000
#define E_V850E3V5_ARCH		0x60000000

static const char *v850_flags_to_cpu(ut32 type) {
	switch (type) {
	case E_V850_ARCH: return "0";
	case E_V850E_ARCH: return "e";
	case E_V850E1_ARCH: return "e1";
	case E_V850E2_ARCH: return "e2";
	case E_V850E2V3_ARCH: return "e2v3";
	case E_V850E3V5_ARCH: return "e3v5";
	case EF_V850_ARCH: return "e3v5"; // RH850 ABI
	}
	return NULL;
}

#define PPC_APU_ISEL 0x40
#define PPC_APU_SPE  0x100
#define PPC_APU_EFS  0x101

static char *ppc_apuinfo_to_cpu(ELFOBJ *eo) {
	if (eo->ehdr.e_machine != EM_PPC) {
		return NULL;
	}
	RBinElfSection *sec = get_section_by_name (eo, ".PPC.EMB.apuinfo");
	if (!sec || sec->offset > eo->size || sec->size < sizeof (Elf_(Nhdr))
		|| sec->size > eo->size - sec->offset) {
		return NULL;
	}
	const ut64 base = sec->offset;
	const ut32 namesz = r_buf_read_ble32_at (eo->b, base, eo->endian);
	const ut32 descsz = r_buf_read_ble32_at (eo->b, base + 4, eo->endian);
	const ut64 desc_off = base + sizeof (Elf_(Nhdr)) + round_up (namesz);
	if (namesz > sec->size || desc_off + descsz > base + sec->size) {
		return NULL;
	}
	bool has_isel = false, has_spe = false;
	ut32 off;
	for (off = 0; off + 4 <= descsz; off += 4) {
		switch (r_buf_read_ble32_at (eo->b, desc_off + off, eo->endian) >> 16) {
		case PPC_APU_SPE:
		case PPC_APU_EFS:
			has_spe = true;
			break;
		case PPC_APU_ISEL:
			has_isel = true;
			break;
		}
	}
	if (has_spe) {
		return strdup ("e500");
	}
	return has_isel? strdup ("e500mc"): NULL;
}

char* Elf_(get_cpu)(ELFOBJ *eo) {
	char *cpu = NULL;

	switch (eo->ehdr.e_machine) {
	case EM_CUDA:
		cpu = r_str_newf ("sm_%u", (eo->ehdr.e_flags >> 8) & 0xff);
		break;
	case EM_MIPS:
		if (is_mips_micro (&eo->ehdr)) {
			cpu = strdup ("micro");
		} else if (eo->phdr) {
			const char *mips_cpu = mips_flags_to_cpu (eo->ehdr.e_flags & EF_MIPS_ARCH);
			if (mips_cpu) {
				cpu = strdup (mips_cpu);
			}
		}
		break;
	case EM_V800:
	case EM_V850:
	{
		const char *v850_cpu = v850_flags_to_cpu (eo->ehdr.e_flags & EF_V850_ARCH);
		if (v850_cpu) {
			cpu = strdup (v850_cpu);
		}
	}
		break;
	case EM_SBPF:
		cpu = r_str_newf ("sbpfv%d", eo->ehdr.e_flags);
		break;
	case EM_PPC:
		cpu = ppc_apuinfo_to_cpu (eo);
		break;
	default:
		break;
	}
	return cpu;
}

// https://www.sco.com/developers/gabi/latest/ch4.eheader.html

char* Elf_(get_machine_name)(ELFOBJ *eo) {
	switch (eo->ehdr.e_machine) {
	case EM_NONE:          return strdup ("No machine");
	case EM_M32:           return strdup ("AT&T WE 32100");
	case EM_SPARC:         return strdup ("SUN SPARC");
	case EM_386:           return strdup ("Intel 80386");
	case EM_68K:           return strdup ("Motorola m68k family");
	case EM_88K:           return strdup ("Motorola m88k family");
	case EM_IAMCU:         return strdup ("Intel 80486");
	case EM_860:           return strdup ("Intel 80860");
	case EM_MIPS:          return strdup ("MIPS R3000");
	case EM_S370:          return strdup ("IBM System/370");
	case EM_MIPS_RS3_LE:   return strdup ("MIPS R3000 little-endian");
	case EM_PARISC:        return strdup ("HPPA");
	case EM_VPP500:        return strdup ("Fujitsu VPP500");
	case EM_SPARC32PLUS:   return strdup ("Sun's \"v8plus\"");
	case EM_960:           return strdup ("Intel 80960");
	case EM_PPC:           return strdup ("PowerPC");
	case EM_PPC64:         return strdup ("PowerPC 64-bit");
	case EM_S390:          return strdup ("IBM S390");
	case EM_V800:          return strdup ("NEC V800 series");
	case EM_FR20:          return strdup ("Fujitsu FR20");
	case EM_RH32:          return strdup ("TRW RH-32");
	case EM_RCE:           return strdup ("Motorola RCE");
	case EM_ARM:           return strdup ("ARM");
	case EM_BLACKFIN:      return strdup ("Analog Devices Blackfin");
	case EM_FAKE_ALPHA:    return strdup ("Digital Alpha");
	case EM_SH:            return strdup ("Hitachi SH");
	case EM_SPARCV9:       return strdup ("SPARC v9 64-bit");
	case EM_TRICORE:       return strdup ("Siemens Tricore");
	case EM_ARC:           return strdup ("Argonaut RISC Core");
	case EM_H8_300:        return strdup ("Hitachi H8/300");
	case EM_H8_300H:       return strdup ("Hitachi H8/300H");
	case EM_H8S:           return strdup ("Hitachi H8S");
	case EM_H8_500:        return strdup ("Hitachi H8/500");
	case EM_IA_64:         return strdup ("Intel Merced");
	case EM_MIPS_X:        return strdup ("Stanford MIPS-X");
	case EM_COLDFIRE:      return strdup ("Motorola Coldfire");
	case EM_68HC12:        return strdup ("Motorola M68HC12");
	case EM_MMA:           return strdup ("Fujitsu MMA Multimedia Accelerator");
	case EM_PCP:           return strdup ("Siemens PCP");
	case EM_NCPU:          return strdup ("Sony nCPU embeeded RISC");
	case EM_NDR1:          return strdup ("Denso NDR1 microprocessor");
	case EM_STARCORE:      return strdup ("Motorola Start*Core processor");
	case EM_ME16:          return strdup ("Toyota ME16 processor");
	case EM_ST100:         return strdup ("STMicroelectronic ST100 processor");
	case EM_TINYJ:         return strdup ("Advanced Logic Corp. Tinyj emb.fam");
	case EM_X86_64:        return strdup ("AMD x86-64 architecture");
	case EM_LANAI:         return strdup ("32bit LANAI architecture");
	case EM_PDSP:          return strdup ("Sony DSP Processor");
	case EM_PDP10:         return strdup ("Digital Equipment Corp. PDP-10");
	case EM_PDP11:         return strdup ("Digital Equipment Corp. PDP-11");
	case EM_FX66:          return strdup ("Siemens FX66 microcontroller");
	case EM_ST9PLUS:       return strdup ("STMicroelectronics ST9+ 8/16 mc");
	case EM_ST7:           return strdup ("STmicroelectronics ST7 8 bit mc");
	case EM_68HC16:        return strdup ("Motorola MC68HC16 microcontroller");
	case EM_68HC11:        return strdup ("Motorola MC68HC11 microcontroller");
	case EM_68HC08:        return strdup ("Motorola MC68HC08 microcontroller");
	case EM_68HC05:        return strdup ("Motorola MC68HC05 microcontroller");
	case EM_SVX:           return strdup ("Silicon Graphics SVx");
	case EM_ST19:          return strdup ("STMicroelectronics ST19 8 bit mc");
	case EM_VAX:           return strdup ("Digital VAX");
	case EM_CRIS:          return strdup ("Axis Communications 32-bit embedded processor");
	case EM_JAVELIN:       return strdup ("Infineon Technologies 32-bit embedded processor");
	case EM_FIREPATH:      return strdup ("Element 14 64-bit DSP Processor");
	case EM_ZSP:           return strdup ("LSI Logic 16-bit DSP Processor");
	case EM_MMIX:          return strdup ("Donald Knuth's educational 64-bit processor");
	case EM_HUANY:         return strdup ("Harvard University machine-independent object files");
	case EM_PRISM:         return strdup ("SiTera Prism");
	case EM_AVR:           return strdup ("Atmel AVR 8-bit microcontroller");
	case EM_FR30:          return strdup ("Fujitsu FR30");
	case EM_D10V:          return strdup ("Mitsubishi D10V");
	case EM_D30V:          return strdup ("Mitsubishi D30V");
	case EM_V850:          return strdup ("NEC v850");
	case EM_M32R:          return strdup ("Mitsubishi M32R");
	case EM_MN10300:       return strdup ("Matsushita MN10300");
	case EM_MN10200:       return strdup ("Matsushita MN10200");
	case EM_PJ:            return strdup ("picoJava");
	case EM_OPENRISC:      return strdup ("OpenRISC 32-bit embedded processor");
	case EM_ARC_A5:        return strdup ("ARC Cores Tangent-A5");
	case EM_XTENSA:        return strdup ("Tensilica Xtensa Architecture");
	case EM_AARCH64:       return strdup ("ARM aarch64");
	case EM_PROPELLER:     return strdup ("Parallax Propeller");
	case EM_MICROBLAZE:    return strdup ("Xilinx MicroBlaze");
	case EM_RISCV:         return strdup ("RISC V");
	case EM_VIDEOCORE3:    return strdup ("VideoCore III");
	case EM_VIDEOCORE4:    return strdup ("VideoCore IV");
	case EM_LATTICEMICO32: return strdup ("RISC processor for Lattice FPGA architecture");
	case EM_SE_C17:        return strdup ("Seiko Epson C17 family");
	case EM_TI_C6000:      return strdup ("The Texas Instruments TMS320C6000 DSP family");
	case EM_TI_C2000:      return strdup ("The Texas Instruments TMS320C2000 DSP family");
	case EM_TI_C5500:      return strdup ("The Texas Instruments TMS320C55x DSP family");
	case EM_TI_ARP32:      return strdup ("Texas Instruments Application Specific RISC Processor, 32bit fetch");
	case EM_TI_PRU:        return strdup ("Texas Instruments Programmable Realtime Unit");
	case EM_MMDSP_PLUS:    return strdup ("STMicroelectronics 64bit VLIW Data Signal Processor");
	case EM_CYPRESS_M8C:   return strdup ("Cypress M8C microprocessor");
	case EM_R32C:          return strdup ("Renesas R32C series microprocessors");
	case EM_TRIMEDIA:      return strdup ("NXP Semiconductors TriMedia architecture family");
	case EM_QDSP6:         return strdup ("QUALCOMM DSP6 Processor");  // Nonstandard
	case EM_8051:          return strdup ("Intel 8051 and variants");
	case EM_STXP7X:        return strdup ("STMicroelectronics STxP7x family of configurable and extensible RISC processors");
	case EM_NDS32:         return strdup ("Andes Technology compact code size embedded RISC processor family");
	case EM_ECOG1:         return strdup ("Cyan Technology eCOG1X family");
	// case EM_ECOG1X:        return strdup ("Cyan Technology eCOG1X family");  // Nonstandard
	case EM_MAXQ30:        return strdup ("Dallas Semiconductor MAXQ30 Core Micro-controllers");
	case EM_XIMO16:        return strdup ("New Japan Radio (NJR) 16-bit DSP Processor");
	case EM_MANIK:         return strdup ("M2000 Reconfigurable RISC Microprocessor");
	case EM_CRAYNV2:       return strdup ("Cray Inc. NV2 vector architecture");
	case EM_RX:            return strdup ("Renesas RX family");
	case EM_METAG:         return strdup ("Imagination Technologies META processor architecture");
	case EM_MCST_ELBRUS:   return strdup ("MCST Elbrus general purpose hardware architecture");
	case EM_ECOG16:        return strdup ("Cyan Technology eCOG16 family");
	case EM_CR16:          return strdup ("National Semiconductor CompactRISC CR16 16-bit microprocessor");
	case EM_ETPU:          return strdup ("Freescale Extended Time Processing Unit");
	case EM_SLE9X:         return strdup ("Infineon Technologies SLE9X core");
	case EM_L10M:          return strdup ("Intel L10M");
	case EM_K10M:          return strdup ("Intel K10M");
	// case EM_AARCH64:       return strdup ("ARM 64-bit architecture (AARCH64)");  // Nonstandard
	case EM_AVR32:         return strdup ("Atmel Corporation 32-bit microprocessor family");
	case EM_STM8:          return strdup ("STMicroeletronics STM8 8-bit microcontroller");
	case EM_TILE64:        return strdup ("Tilera TILE64 multicore architecture family");
	case EM_TILEPRO:       return strdup ("Tilera TILEPro multicore architecture family");
	// case EM_MICROBLAZE:    return strdup ("Xilinx MicroBlaze 32-bit RISC soft processor core");  // Nonstandard
	case EM_CUDA:          return strdup ("NVIDIA CUDA architecture");
	case EM_TILEGX:        return strdup ("Tilera TILE-Gx multicore architecture family");
	case EM_CLOUDSHIELD:   return strdup ("CloudShield architecture family");
	case EM_COREA_1ST:     return strdup ("KIPO-KAIST Core-A 1st generation processor family");
	case EM_COREA_2ND:     return strdup ("KIPO-KAIST Core-A 2nd generation processor family");
	case EM_ARC_COMPACT2:  return strdup ("Synopsys ARCompact V2");
	case EM_OPEN8:         return strdup ("Open8 8-bit RISC soft processor core");
	case EM_RL78:          return strdup ("Renesas RL78 family");
	case EM_VIDEOCORE5:    return strdup ("Broadcom VideoCore V processor");
	case EM_78KOR:         return strdup ("Renesas 78KOR family");
	// case EM_56800EX:       return strdup ("Freescale 56800EX Digital Signal Controller (DSC)");  // Nonstandard
	case EM_BA1:           return strdup ("Beyond BA1 CPU architecture");
	case EM_BA2_NON_STANDARD:
	case EM_BA2:           return strdup ("Beyond BA2 CPU architecture");
	case EM_XCORE:         return strdup ("XMOS xCORE processor family");
	case EM_MCHP_PIC:      return strdup ("Microchip 8-bit PIC(r) family");
	case EM_INTEL205:      return strdup ("Reserved by Intel");
	case EM_INTEL206:      return strdup ("Reserved by Intel");
	case EM_INTEL207:      return strdup ("Reserved by Intel");
	case EM_INTEL208:      return strdup ("Reserved by Intel");
	case EM_INTEL209:      return strdup ("Reserved by Intel");
	case EM_KM32:          return strdup ("KM211 KM32 32-bit processor");
	case EM_KMX32:         return strdup ("KM211 KMX32 32-bit processor");
	case EM_KMX16:         return strdup ("KM211 KMX16 16-bit processor");
	case EM_KMX8:          return strdup ("KM211 KMX8 8-bit processor");
	case EM_KVARC:         return strdup ("KM211 KVARC processor");
	case EM_CDP:           return strdup ("Paneve CDP architecture family");
	case EM_COGE:          return strdup ("Cognitive Smart Memory Processor");
	case EM_COOL:          return strdup ("Bluechip Systems CoolEngine");
	case EM_NORC:          return strdup ("Nanoradio Optimized RISC");
	case EM_CSR_KALIMBA:   return strdup ("CSR Kalimba architecture family");
	case EM_Z80:           return strdup ("Zilog Z80");
	case EM_VISIUM:        return strdup ("Controls and Data Services VISIUMcore processor");
	case EM_FT32:          return strdup ("FTDI Chip FT32 high performance 32-bit RISC architecture");
	case EM_MOXIE:         return strdup ("Moxie processor family");
	case EM_AMDGPU:        return strdup ("AMD GPU architecture");
	case EM_BPF:           return strdup ("Berkeley Packet Filter");
	case EM_SBPF:          return strdup ("Solana Berkeley Packet Filter");
	case EM_LOONGARCH:     return strdup ("Loongson Loongarch");
	default:               return r_str_newf ("<unknown>: 0x%x", eo->ehdr.e_machine);
	}
}

char* Elf_(get_file_type)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	ut64 e_type = (ut64)eo->ehdr.e_type; // cast to avoid warn in iphone-gcc, must be ut16
	switch (e_type) {
	case ET_NONE: return strdup ("NONE (None)");
	case ET_REL:  return strdup ("REL (Relocatable file)");
	case ET_EXEC: return strdup ("EXEC (Executable file)");
	case ET_DYN:  return strdup ("DYN (Shared object file)");
	case ET_CORE: return strdup ("CORE (Core file)");
	}

	if ((e_type >= ET_LOPROC) && (e_type <= ET_HIPROC)) {
		return r_str_newf ("Processor Specific: 0x%"PFMT64x, e_type);
	}

	if ((e_type >= ET_LOOS) && (e_type <= ET_HIOS)) {
		return r_str_newf ("OS Specific: 0x%"PFMT64x, e_type);
	}

	return r_str_newf ("<unknown>: 0x%"PFMT64x, e_type);
}

char* Elf_(get_elf_class)(ELFOBJ *eo) {
	switch (eo->ehdr.e_ident[EI_CLASS]) {
	case ELFCLASSNONE: return strdup ("none");
	case ELFCLASS32:   return strdup ("ELF32");
	case ELFCLASS64:   return strdup ("ELF64");
	default:           return r_str_newf ("<unknown: %x>", eo->ehdr.e_ident[EI_CLASS]);
	}
}

static bool is_arm_function_symbol(ELFOBJ *eo, const char *type) {
	if (!type) {
		return false;
	}
	if (!strcmp (type, R_BIN_TYPE_FUNC_STR) || !strcmp (type, R_BIN_TYPE_LOPROC_STR)) {
		return true;
	}
	if (!strcmp (type, R_BIN_TYPE_LOOS_STR)) {
		// LOOS is STT_GNU_IFUNC under these OSABIs
		const ut8 osabi = eo->ehdr.e_ident[EI_OSABI];
		return osabi == ELFOSABI_NONE || osabi == ELFOSABI_GNU || osabi == ELFOSABI_FREEBSD;
	}
	return false;
}

int Elf_(get_bits)(ELFOBJ *eo) {
	if (eo->bits_cache) {
		return eo->bits_cache;
	}

	// Hack for ARCompact
	if (eo->ehdr.e_machine == EM_ARC_A5) {
		eo->bits_cache = 16;
		return eo->bits_cache;
	}

	// Hack for Ps2
	if (eo->phdr && eo->ehdr.e_machine == EM_MIPS) {
		const ut32 mips_type = eo->ehdr.e_flags & EF_MIPS_ARCH;
		if (eo->ehdr.e_type == ET_EXEC) {
			bool have_interp = false;
			size_t i;
			for (i = 0; i < eo->phnum; i++) {
				if (eo->phdr[i].p_type == PT_INTERP) {
					have_interp = true;
					break;
				}
			}

			if (!have_interp && mips_type == EF_MIPS_ARCH_3) {
				// Playstation2 Hack
				eo->bits_cache = 64;
				return eo->bits_cache;
			}
		}
		// TODO: show this specific asm.cpu somewhere in bininfo (mips1, mips2, mips3, mips32r2, ...)
		switch (mips_type) {
		case EF_MIPS_ARCH_1:
		case EF_MIPS_ARCH_2:
		case EF_MIPS_ARCH_3:
		case EF_MIPS_ARCH_4:
		case EF_MIPS_ARCH_5:
		case EF_MIPS_ARCH_32:
			eo->bits_cache = 32;
			return eo->bits_cache;
		case EF_MIPS_ARCH_64:
			eo->bits_cache = 64;
			return eo->bits_cache;
		case EF_MIPS_ARCH_32R2:
			eo->bits_cache = 32;
			return eo->bits_cache;
		case EF_MIPS_ARCH_64R2:
			eo->bits_cache = 64;
			return eo->bits_cache;
		}
		eo->bits_cache = 32;
		return eo->bits_cache;
	}

	// Hack for Thumb
	if (eo->ehdr.e_machine == EM_ARM) {
		ut64 entry = Elf_(get_entry_offset) (eo);
		if (entry & 1) {
			eo->bits_cache = 16;
			return eo->bits_cache;
		}
		if (eo->ehdr.e_type != ET_EXEC) {
			RVecRBinElfSymbol *symbols = NULL;
			if (Elf_(load_symbols) (eo)) {
				symbols = eo->g_symbols_vec;
			}
			if (symbols) {
				int thumb_count = 0;
				int map_thumb = 0;
				int map_arm = 0;
				RBinElfSymbol *symbol;
				R_VEC_FOREACH (symbols, symbol) {
					const char *name = symbol->name;
					// $t/$t.N = thumb mapping symbol, $a/$a.N = arm mapping symbol
					if (name[0] == '$' && name[1] && (!name[2] || name[2] == '.')) {
						if (name[1] == 't') {
							map_thumb++;
						} else if (name[1] == 'a') {
							map_arm++;
						}
						continue;
					}
					// STT_ARM_TFUNC (LOPROC) marks thumb functions
					if (symbol->type && !strcmp (symbol->type, R_BIN_TYPE_LOPROC_STR)) {
						thumb_count++;
						continue;
					}
					if ((symbol->offset & 1) && is_arm_function_symbol (eo, symbol->type)) {
						thumb_count++;
					}
				}
				// prefer mapping symbols as they are authoritative
				if (map_thumb + map_arm > 0) {
					if (map_thumb > 0) {
						eo->bits_cache = 16;
						return eo->bits_cache;
					}
				} else if (thumb_count > 0) {
					// any thumb function means the binary uses thumb
					eo->bits_cache = 16;
					return eo->bits_cache;
				}
			}
		}
	}

	if (eo->ehdr.e_ident[EI_CLASS] == ELFCLASS64) {
		eo->bits_cache = 64;
		return eo->bits_cache;
	}

	eo->bits_cache = 32;
	return eo->bits_cache;
}

static inline int noodle(ELFOBJ *eo, const char *s) {
	if (r_buf_size (eo->b) >= 64)  {
		ut8 tmp[64] = {0};
		if (r_buf_read_at (eo->b, r_buf_size (eo->b) - 64, tmp, 64) == 64) {
			return (bool) r_mem_mem (tmp, 64, (const ut8 *)s, strlen (s));
		}
	}

	return false;
}

static inline bool needle(ELFOBJ *eo, const char *s) {
	if (eo->shstrtab) {
		ut32 len = eo->shstrtab_size;
		if (len > 4096) {
			len = 4096; // avoid slow loading .. can be buggy?
		}
		return (bool) r_mem_mem ((const ut8*)eo->shstrtab, len, (const ut8*)s, strlen (s));
	}
	return false;
}

static char* guess_osabi_name(ELFOBJ *eo) {
	switch (eo->ehdr.e_ident[EI_OSABI]) {
	case ELFOSABI_LINUX: return strdup ("linux");
	case ELFOSABI_SOLARIS: return strdup ("solaris");
	case ELFOSABI_FREEBSD: return strdup ("freebsd");
	case ELFOSABI_HPUX: return strdup ("hpux");
	}

	if (eo->shdr && eo->shstrtab) {
		size_t num = eo->shnum;
		size_t i;
		for (i = 0; i < num; i++) {
			Elf_(Shdr) *sh = &eo->shdr[i];
			if (sh->sh_type == SHT_NOTE && sh->sh_name < eo->shstrtab_size) {
				const char *section_name = &eo->shstrtab[sh->sh_name];
				if (!strcmp (section_name, ".note.openbsd.ident")) {
					return strdup ("openbsd");
				}
				if (!strcmp (section_name, ".note.minix.ident")) {
					return strdup ("minix");
				}
				if (!strcmp (section_name, ".note.netbsd.ident")) {
					return strdup ("netbsd");
				}
				if (!strcmp (section_name, ".note.android.ident")) {
					return strdup ("android");
				}
			}
		}
	}

	// Hack to identify OS
	if (needle (eo, "freebsd")) {
		return strdup ("freebsd");
	}
	if (noodle (eo, "BEOS:APP_VERSION")) {
		return strdup ("beos");
	}
	if (needle (eo, "GNU")) {
		return strdup ("linux");
	}
	// if a lib is "liblog.so", lets assume android again.
	RBinElfLib *it;
	const RVecRBinElfLib *libs = Elf_(load_libs)(eo);
	if (libs) {
		R_VEC_FOREACH (libs, it) {
			if (!strcmp (it->name, "liblog.so")) {
				return strdup ("android");
			}
		}
	}
	return strdup ("linux");
}

// TODO: make it const char *
char* Elf_(get_osabi_name)(ELFOBJ *eo) {
	if (eo->osabi) {
		return strdup (eo->osabi);
	}
	eo->osabi = guess_osabi_name (eo);
	return strdup (eo->osabi);
}

static const reginfo_t *core_reginfo(ELFOBJ *eo) {
	switch (eo->ehdr.e_machine) {
	case EM_386:
	case EM_IAMCU: return &reginf[X86];
	case EM_X86_64: return &reginf[X86_64];
	case EM_ARM: return &reginf[ARM];
	case EM_AARCH64: return &reginf[AARCH64];
	}
	return NULL;
}

static bool read_core_note(ELFOBJ *eo, const Elf_(Phdr) *p, ut64 *offset, Elf_(Nhdr) *note, ut64 *desc) {
	ut8 hdr[12], owner[6];
	const ut64 size = r_buf_size (eo->b);
	if (p->p_offset > size || p->p_filesz > size - p->p_offset
		|| *offset > p->p_filesz || p->p_filesz - *offset < sizeof (hdr)
		|| r_buf_read_at (eo->b, p->p_offset + *offset, hdr, sizeof (hdr)) != sizeof (hdr)) {
		return false;
	}
	note->n_namesz = r_read_ble32 (hdr, eo->endian);
	note->n_descsz = r_read_ble32 (hdr + 4, eo->endian);
	note->n_type = r_read_ble32 (hdr + 8, eo->endian);
	const ut64 namesz = round_up ((ut64)note->n_namesz);
	const ut64 descsz = round_up ((ut64)note->n_descsz);
	*offset += sizeof (hdr);
	if (namesz > p->p_filesz - *offset || descsz > p->p_filesz - *offset - namesz) {
		return false;
	}
	if ((note->n_namesz != 5 && note->n_namesz != 6)
		|| r_buf_read_at (eo->b, p->p_offset + *offset, owner, note->n_namesz) != note->n_namesz
		|| (note->n_namesz == 5? memcmp (owner, "CORE", 5): memcmp (owner, "LINUX", 6))) {
		note->n_type = 0;
	}
	*desc = p->p_offset + *offset + namesz;
	*offset += namesz + descsz;
	return true;
}

ut8 *Elf_(grab_regstate)(ELFOBJ *eo, int *len) {
	const reginfo_t *regs = core_reginfo (eo);
	if (!eo->phdr || !regs) {
		return NULL;
	}
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type != PT_NOTE) {
			continue;
		}
		ut64 offset = 0, desc;
		Elf_(Nhdr) note;
		while (read_core_note (eo, p, &offset, &note, &desc)) {
			if (note.n_type != NT_PRSTATUS || note.n_descsz < regs->regoffset + regs->regsize) {
				continue;
			}
			ut8 *buf = malloc (regs->regsize);
			if (!buf) {
				return NULL;
			}
			if (r_buf_read_at (eo->b, desc + regs->regoffset, buf, regs->regsize) != regs->regsize) {
				free (buf);
				return NULL;
			}
			if (len) {
				*len = regs->regsize;
			}
			return buf;
		}
	}
	return NULL;
}

int Elf_(is_big_endian)(ELFOBJ *eo) {
	return eo->ehdr.e_ident[EI_DATA] == ELFDATA2MSB;
}

/* XXX Init dt_strtab? */
char *Elf_(get_rpath)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	if (!eo->phdr || !eo->strtab) {
		return NULL;
	}

	const RBinElfDynamicInfo *di = &eo->dyn_info;
	Elf_(Xword) val;
	if (di->dt_rpath != R_BIN_ELF_XWORD_MAX)  {
		val = di->dt_rpath;
	} else if (di->dt_runpath != R_BIN_ELF_XWORD_MAX) {
		val = di->dt_runpath;
	} else {
		return NULL;
	}
	const char *rpath = strtab_str (eo->strtab, eo->strtab_size, val);
	return rpath? r_str_ndup (rpath, ELF_STRING_LENGTH): NULL;
}

static bool has_valid_section_header(ELFOBJ *eo, size_t pos) {
	RBinElfSection *section = RVecRBinElfSection_at (&eo->g_sections, pos);
	return section->info < eo->shnum && eo->shdr;
}

static void fix_rva_and_offset_relocable_file(ELFOBJ *eo, RBinElfReloc *r, size_t pos) {
	if (has_valid_section_header (eo, pos)) {
		RBinElfSection *section = RVecRBinElfSection_at (&eo->g_sections, pos);
		size_t idx = section->info;
		if (idx < eo->shnum) {
			ut64 pa = eo->shdr[idx].sh_offset + r->offset;
			r->offset = pa;
			ut64 rva = Elf_(p2v) (eo, pa);
			r->rva = (rva != UT64_MAX) ? rva : pa;
		} else {
			R_LOG_WARN ("fix_rva_and_offset_reloc have an invalid index");
		}
	} else {
		r->rva = r->offset;
	}
}

static void fix_rva_and_offset_exec_file(ELFOBJ *eo, RBinElfReloc *r) {
	r->rva = r->offset;
	ut64 pa = Elf_(v2p)(eo, r->offset);
	if (pa != UT64_MAX) {
		r->offset = pa;
	}
}

static void fix_rva_and_offset(ELFOBJ *eo, RBinElfReloc *r, size_t pos) {
	if (is_bin_etrel (eo)) {
		fix_rva_and_offset_relocable_file (eo, r, pos);
	} else {
		fix_rva_and_offset_exec_file (eo, r);
	}
}

// Function to read one byte of ULEB128 encoded data
static ut64 read_uleb128(const ut8 *data, int data_size, ut64 *val, int *read_bytes) {
	ut64 result = 0;
	int shift = 0;
	int count = 0;
	while (count < data_size) {
		ut8 b = data[count++];
		result |= ((ut64)(b & 0x7f)) << shift;
		if (!(b & 0x80)) {
			break;
		}
		shift += 7;
		if (shift >= 64) {
			break;
		}
	}
	if (val) {
		*val = result;
	}
	if (read_bytes) {
		*read_bytes = count;
	}
	return result;
}

// Function to read one byte of SLEB128 encoded data
static st64 read_sleb128(const ut8 *data, int data_size, st64 *val, int *read_bytes) {
	ut64 result = 0;
	int shift = 0;
	int count = 0;
	ut8 b = 0;
	while (count < data_size) {
		b = data[count++];
		result |= (ut64)((b & 0x7f)) << shift;
		shift += 7;
		if (!(b & 0x80)) {
			break;
		}
		if (shift >= 64) {
			break;
		}
	}
	// Sign extend if needed
	if ((b & 0x40) && shift > 0 && shift < 64) {
		result |= ~0ULL << shift;
	}
	if (val) {
		*val = (st64)result;
	}
	if (read_bytes) {
		*read_bytes = count;
	}
	return (st64)result;
}

// Structure to track CREL state
typedef struct {
	ut64 count;       // Number of relocations
	ut8 addend_bit;   // Addend bit flag (0 or 1)
	ut8 shift;        // Shift value (0 to 3)
	ut64 offset;      // Current offset
	ut32 symidx;      // Current symbol index
	ut32 type;        // Current relocation type
	st64 addend;      // Current addend
	RBuffer *b;       // Slice of the section bytes holding the stream
	ut64 current_pos; // Current position within the slice
	bool header_read; // Whether header has been read
} CrelInfo;

static bool crel_open(ELFOBJ *eo, CrelInfo *info, ut64 offset, ut64 size) {
	memset (info, 0, sizeof (*info));
	ut64 end;
	if (!size || r_add_overflow_ut64 (offset, size, &end) || end > eo->size) {
		return false;
	}
	info->b = r_buf_new_slice (eo->b, offset, size);
	return info->b != NULL;
}

// opens the stream at vaddr within the allocated section that contains it
static bool crel_open_at(ELFOBJ *eo, CrelInfo *info, ut64 vaddr) {
	memset (info, 0, sizeof (*info));
	size_t i;
	for (i = 0; eo->shdr && i < eo->shnum; i++) {
		const Elf_(Shdr) *sh = &eo->shdr[i];
		if (sh->sh_type == SHT_NOBITS || !(sh->sh_flags & SHF_ALLOC)) {
			continue;
		}
		if (vaddr < sh->sh_addr || vaddr - sh->sh_addr >= sh->sh_size) {
			continue;
		}
		ut64 section_end;
		if (r_add_overflow_ut64 (sh->sh_offset, sh->sh_size, &section_end) || section_end > eo->size) {
			return false;
		}
		ut64 delta = vaddr - sh->sh_addr;
		return crel_open (eo, info, sh->sh_offset + delta, sh->sh_size - delta);
	}
	return false;
}

static void crel_close(CrelInfo *info) {
	r_unref (info->b);
}

static bool crel_leb_complete(const ut8 *data, int bytes_read) {
	return bytes_read > 0 && !(data[bytes_read - 1] & 0x80);
}

static int crel_read_avail(CrelInfo *info, ut8 *buf, int buf_size) {
	ut64 size = r_buf_size (info->b);
	if (info->current_pos >= size) {
		return 0;
	}
	int avail = (int)R_MIN ((ut64)buf_size, size - info->current_pos);
	return r_buf_read_at (info->b, info->current_pos, buf, avail) == avail? avail: 0;
}

static bool read_crel_header(CrelInfo *info) {
	if (!info || info->header_read) {
		return false;
	}
	ut8 header_buf[16] = {0}; // Max ULEB128 size for 64-bit
	int avail = crel_read_avail (info, header_buf, sizeof (header_buf));
	if (avail <= 0) {
		return false;
	}
	ut64 header_val = 0;
	int bytes_read = 0;
	read_uleb128 (header_buf, avail, &header_val, &bytes_read);
	if (!crel_leb_complete (header_buf, bytes_read)) {
		return false;
	}
	info->count = R_MIN (header_val >> 3, r_buf_size (info->b));
	info->addend_bit = (header_val >> 2) & 1;
	info->shift = header_val & 3;
	info->current_pos += bytes_read;
	info->header_read = true;
	return true;
}

// decodes the next entry of the CREL stream held by info
static bool read_crel_reloc(CrelInfo *info, RBinElfReloc *r) {
	if (!info->header_read) {
		if (!read_crel_header (info)) {
			return false;
		}
	}
	if (info->count <= 0) {
		return false;
	}
	ut8 buf[64] = {0};
	int avail = crel_read_avail (info, buf, sizeof (buf));
	if (avail <= 0) {
		return false;
	}
	int read_pos = 0;
	ut8 b = buf[read_pos++];
	int flag_bits = info->addend_bit ? 3 : 2;
	ut8 flags = b & ((1 << flag_bits) - 1);
	ut64 delta_offset = b >> flag_bits;
	if (b & 0x80) {
		int bytes_read = 0;
		ut64 high_bits = 0;
		read_uleb128 (&buf[read_pos], avail - read_pos, &high_bits, &bytes_read);
		if (!crel_leb_complete (&buf[read_pos], bytes_read)) {
			return false;
		}
		read_pos += bytes_read;
		delta_offset = delta_offset | (high_bits << (7 - flag_bits));
		delta_offset -= (0x80 >> flag_bits);
	}
	info->offset += (delta_offset << info->shift);
	if (flags & 1) {
		st64 delta_symidx = 0;
		int bytes_read = 0;
		read_sleb128 (&buf[read_pos], avail - read_pos, &delta_symidx, &bytes_read);
		if (!crel_leb_complete (&buf[read_pos], bytes_read)) {
			return false;
		}
		read_pos += bytes_read;
		info->symidx += delta_symidx;
	}
	if (flags & 2) {
		st64 delta_type = 0;
		int bytes_read = 0;
		read_sleb128 (&buf[read_pos], avail - read_pos, &delta_type, &bytes_read);
		if (!crel_leb_complete (&buf[read_pos], bytes_read)) {
			return false;
		}
		read_pos += bytes_read;
		info->type += delta_type;
	}
	if ((flags & 4) && info->addend_bit) {
		st64 delta_addend = 0;
		int bytes_read = 0;
		read_sleb128 (&buf[read_pos], avail - read_pos, &delta_addend, &bytes_read);
		if (!crel_leb_complete (&buf[read_pos], bytes_read)) {
			return false;
		}
		read_pos += bytes_read;
		info->addend += delta_addend;
	}
	info->current_pos += read_pos;
	info->count--;
	r->mode = DT_CREL;
	r->implicit_addend = !info->addend_bit;
	r->offset = info->offset;
	// a file offset, not an rva yet: the callers fix it up
	r->rva = info->offset;
	r->sym = info->symidx;
	r->type = info->type;
	r->addend = info->addend_bit ? info->addend : 0;
	return true;
}

// read one address-sized RELR word at a virtual address
static bool relr_word(ELFOBJ *eo, ut64 vaddr, ut64 *out) {
	ut64 paddr = Elf_(v2p) (eo, vaddr);
	if (paddr == UT64_MAX) {
		return false;
	}
	ut8 b[sizeof (Elf_(Addr))] = {0};
	if (r_buf_read_at (eo->b, paddr, b, sizeof (b)) != (int)sizeof (b)) {
		return false;
	}
#if R_BIN_ELF64
	*out = r_read_ble64 (b, eo->endian);
#else
	*out = (ut64) r_read_ble32 (b, eo->endian);
#endif
	return true;
}

// exact number of relocs a RELR table encodes: one per even (address) word plus
// one per set bit (minus the marker) of each odd (bitmap) word
static size_t get_num_relocs_relr_at(ELFOBJ *eo, ut64 vaddr, ut64 vsize) {
	const int ws = sizeof (Elf_(Addr));
	size_t count = 0;
	ut64 off;
	for (off = 0; off + ws <= vsize; off += ws) {
		ut64 entry;
		if (!relr_word (eo, vaddr + off, &entry)) {
			break;
		}
		if (entry & 1) {
			for (entry >>= 1; entry; entry >>= 1) {
				count += entry & 1;
			}
		} else {
			count++;
		}
	}
	return count;
}

// relr holds only relative relocs; the type number is per-machine, 0 = unknown
static int relr_reloc_type(ut16 machine) {
	switch (machine) {
	case EM_AARCH64: return R_AARCH64_RELATIVE;
	case EM_ARM: return R_ARM_RELATIVE;
	case EM_386: return R_386_RELATIVE;
	case EM_X86_64: return R_X86_64_RELATIVE;
	case EM_PPC:
	case EM_PPC64: return R_PPC_RELATIVE;
	case EM_RISCV: return R_RISCV_RELATIVE;
	case EM_S390: return R_390_RELATIVE;
	case EM_SPARC:
	case EM_SPARCV9: return R_SPARC_RELATIVE;
	case EM_68K: return R_68K_RELATIVE;
	case EM_MIPS: return R_MIPS_REL32;
	}
	return 0;
}

static void rel_cache_add(ELFOBJ *eo, const RBinElfReloc *reloc) {
	// sym is unvalidated file data, widen before +1 to avoid overflow
	ht_uu_insert (eo->rel_cache, (ut64)reloc->sym + 1, RVecRBinElfReloc_length (&eo->g_relocs));
}

static size_t add_relr_reloc(ELFOBJ *eo, ut64 vaddr, int type, size_t pos) {
	RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
	reloc->mode = DT_RELR;
	reloc->implicit_addend = true;
	reloc->type = type;
	reloc->offset = vaddr;
	reloc->rva = vaddr;
	rel_cache_add (eo, reloc);
	fix_rva_and_offset_exec_file (eo, reloc);
	return pos + 1;
}

// RELR: an even entry is an address to relocate that also arms the cursor at the
// next word; an odd entry is a bitmap whose set bits 1..N-1 relocate cursor +
// (bit-1) words, after which the cursor advances by (N-1) words.
static size_t populate_relr_at(ELFOBJ *eo, ut64 vaddr, ut64 vsize, size_t pos, size_t num_relocs) {
	const int ws = sizeof (Elf_(Addr));
	const int type = relr_reloc_type (eo->ehdr.e_machine);
	ut64 cursor = 0;
	bool armed = false;
	ut64 off;
	for (off = 0; off + ws <= vsize && pos < num_relocs; off += ws) {
		ut64 entry;
		if (!relr_word (eo, vaddr + off, &entry)) {
			break;
		}
		if (!(entry & 1)) {
			pos = add_relr_reloc (eo, entry, type, pos);
			cursor = entry + ws;
			armed = true;
			continue;
		}
		if (!armed) {
			// a bitmap with no preceding address word can't be placed
			continue;
		}
		int bit;
		for (bit = 1; bit < ws * 8 && pos < num_relocs; bit++) {
			if (entry & (1ULL << bit)) {
				pos = add_relr_reloc (eo, cursor + (ut64)(bit - 1) * ws, type, pos);
			}
		}
		cursor += (ut64)(ws * 8 - 1) * ws;
	}
	return pos;
}

static bool read_reloc_at(ELFOBJ *eo, RBuffer *b, RBinElfReloc *r, Elf_(Xword) rel_mode, ut64 offset) {
	size_t size_struct = get_size_rel_mode (rel_mode);
	ut8 buf[sizeof (Elf_(Rela))] = {0};
	int res = r_buf_read_at (b, offset, buf, size_struct);
	if (res != size_struct) {
		return false;
	}
	size_t i = 0;
	Elf_(Rela) reloc_info;
	reloc_info.r_offset = R_BIN_ELF_READWORD (buf, i);
	reloc_info.r_info = R_BIN_ELF_READWORD (buf, i);
	if (rel_mode == DT_RELA) {
		reloc_info.r_addend = R_BIN_ELF_READWORD (buf, i);
		r->addend = reloc_info.r_addend;
	}
	r->mode = rel_mode;
	r->implicit_addend = rel_mode != DT_RELA;
	r->offset = reloc_info.r_offset;
	r->sym = ELF_R_SYM (reloc_info.r_info);
	r->type = ELF_R_TYPE (reloc_info.r_info);
	return true;
}

static bool read_reloc(ELFOBJ *eo, RBinElfReloc *r, Elf_(Xword) rel_mode, ut64 vaddr) {
	// RELR is fully expanded by populate_relr_at, not one entry at a time
	if (rel_mode == DT_CREL) {
		// one entry only, so decoder state does not outlive the call
		CrelInfo crel;
		bool ok = crel_open_at (eo, &crel, vaddr) && read_crel_reloc (&crel, r);
		crel_close (&crel);
		return ok;
	}
	ut64 offset = Elf_(v2p) (eo, vaddr);
	if (offset == UT64_MAX) {
		return false;
	}
	return read_reloc_at (eo, eo->b, r, rel_mode, offset);
}

static size_t get_num_relocs_mips_got(ELFOBJ *eo) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (eo->ehdr.e_machine != EM_MIPS || di->dt_pltgot == R_BIN_ELF_ADDR_MAX || di->dt_mips_gotsym == R_BIN_ELF_XWORD_MAX || di->dt_mips_symtabno <= di->dt_mips_gotsym) {
		return 0;
	}
	return di->dt_mips_symtabno - di->dt_mips_gotsym;
}

// the APS2 header stores the total reloc count as its first sleb128 field
static size_t get_num_relocs_android(ELFOBJ *eo) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (di->dt_android_rel == R_BIN_ELF_ADDR_MAX || di->androidrelsz_read < 5) {
		return 0;
	}
	ut64 paddr = Elf_(v2p) (eo, di->dt_android_rel);
	if (paddr == UT64_MAX) {
		return 0;
	}
	ut8 hdr[16] = {0};
	int n = r_buf_read_at (eo->b, paddr, hdr, sizeof (hdr));
	if (n < 5 || memcmp (hdr, "APS2", 4)) {
		return 0;
	}
	st64 count = 0;
	read_sleb128 (hdr + 4, n - 4, &count, NULL);
	return (count > 0)? (size_t)count: 0;
}

static size_t get_num_relocs_crel(CrelInfo *crel) {
	size_t count = read_crel_header (crel)? crel->count: 0;
	crel_close (crel);
	return count;
}

static size_t get_num_relocs_dynamic(ELFOBJ *eo) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	size_t res = get_num_relocs_android (eo);

	// ET_CORE and unknown machines never reach the dynamic parser, so the
	// strides can still be their zero default here
	if (di->dt_relaent) {
		res += di->relasz_read / di->dt_relaent;
	}
	if (di->dt_relent) {
		res += di->relsz_read / di->dt_relent;
	}
	// RELR bitmap words each encode up to wordsize*8-1 relocations, so scan the
	// table for the exact count instead of assuming one reloc per entry
	if (di->dt_relr != R_BIN_ELF_ADDR_MAX && di->relrsz_read) {
		res += get_num_relocs_relr_at (eo, di->dt_relr, di->relrsz_read);
	}
	if (di->dt_crel != R_BIN_ELF_ADDR_MAX) {
		CrelInfo crel;
		if (crel_open_at (eo, &crel, di->dt_crel)) {
			res += get_num_relocs_crel (&crel);
		}
	}
	return res + get_num_relocs_dynamic_plt (eo) + get_num_relocs_mips_got (eo);
}

static Elf_(Xword) get_section_mode(ELFOBJ *eo, size_t pos) {
	RBinElfSection *section = RVecRBinElfSection_at (&eo->g_sections, pos);
	if (r_str_startswith (section->name, ".rela.")) {
		return DT_RELA;
	}
	if (r_str_startswith (section->name, ".rel.")) {
		return DT_REL;
	}
	if ((section->type & 0xff) == SHT_CREL) {
		// Check for .crel. prefix to ensure we're dealing with CREL sections
		if (r_str_startswith (section->name, ".crel.")) {
			return DT_CREL;
		}
	}
	if (r_str_startswith (section->name, ".relr.") || section->type == SHT_RELR) {
		return DT_RELR;
	}
	return 0;
}

static bool is_reloc_section(Elf_(Xword) rel_mode) {
	return rel_mode == DT_REL || rel_mode == DT_RELA || rel_mode == DT_CREL || rel_mode == DT_RELR;
}

static int cmp_off(const Elf_(Off) *a, const Elf_(Off) *b) {
	return (*a > *b) - (*a < *b);
}

static void alloc_section_offsets(ELFOBJ *eo, RVecElfOff *starts) {
	if (!eo->shdr || is_bin_etrel (eo)) {
		return;
	}
	size_t i;
	for (i = 0; i < eo->shnum; i++) {
		const Elf_(Shdr) *sh = &eo->shdr[i];
		if ((sh->sh_flags & SHF_ALLOC) && sh->sh_size && sh->sh_type != SHT_NOBITS) {
			RVecElfOff_push_back (starts, &sh->sh_offset);
		}
	}
	RVecElfOff_sort (starts, cmp_off);
}

// sections do not overlap in the file, so the next one bounds a corrupt size
static ut64 reloc_section_bound(RVecElfOff *starts, RBinElfSection *section) {
	Elf_(Off) off = section->offset;
	if (!section->rva || !(section->flags & SHF_ALLOC)) {
		return section->size;
	}
	const size_t i = RVecElfOff_upper_bound (starts, &off, cmp_off);
	if (i == RVecElfOff_length (starts)) {
		return section->size;
	}
	return R_MIN (section->size, *RVecElfOff_at (starts, i) - off);
}

static ut64 reloc_section_extent(ELFOBJ *eo, RVecElfOff *starts, size_t i, Elf_(Xword) *rel_mode) {
	RBinElfSection *section = RVecRBinElfSection_at (&eo->g_sections, i);
	*rel_mode = get_section_mode (eo, i);
	if (!is_reloc_section (*rel_mode) || section->offset > eo->size) {
		return 0;
	}
	const ut64 ssize = reloc_section_bound (starts, section);
	return ssize <= eo->size - section->offset? ssize: 0;
}

static size_t get_num_relocs_sections(ELFOBJ *eo, RVecElfOff *starts) {
	if (!eo->sections_loaded) {
		return 0;
	}

	size_t ret = 0;
	size_t i = 0;
	RBinElfSection *section;
	R_VEC_FOREACH (&eo->g_sections, section) {
		Elf_(Xword) rel_mode;
		const ut64 ssize = reloc_section_extent (eo, starts, i, &rel_mode);
		if (!ssize) {
			i++;
			continue;
		}
		if (rel_mode == DT_RELR) {
			// bitmap words expand to many relocs, so count them exactly
			ret += get_num_relocs_relr_at (eo, section->rva, ssize);
			i++;
			continue;
		}
		if (rel_mode == DT_CREL) {
			CrelInfo crel;
			if (crel_open (eo, &crel, section->offset, ssize)) {
				ret += get_num_relocs_crel (&crel);
			}
			i++;
			continue;
		}
		size_t size = get_size_rel_mode (rel_mode);
		if (size > 0) {
			ret += NUMENTRIES_ROUNDUP (ssize, size);
		}
		i++;
	}
	return ret;
}

static size_t get_num_relocs_approx(ELFOBJ *eo, RVecElfOff *starts) {
	size_t total = get_num_relocs_dynamic (eo) + get_num_relocs_sections (eo, starts);
	if (total > eo->size) {
		return eo->size / 2;
	}
	return total;
}

// Android packed relocations (APS2): a delta+group encoded RELA/REL stream.
// See bionic's packed_reloc_iterator for the reference decoder.
#define ANDROID_GROUPED_BY_INFO_FLAG         1
#define ANDROID_GROUPED_BY_OFFSET_DELTA_FLAG 2
#define ANDROID_GROUPED_BY_ADDEND_FLAG       4
#define ANDROID_GROUP_HAS_ADDEND_FLAG        8

static size_t populate_relocs_record_from_android(ELFOBJ *eo, size_t pos, size_t num_relocs) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	const ut64 relsz = di->androidrelsz_read;
	// relsz is unvalidated file data, cap it before it narrows to int
	if (di->dt_android_rel == R_BIN_ELF_ADDR_MAX || relsz < 5 || relsz > r_buf_size (eo->b)) {
		return pos;
	}
	ut64 paddr = Elf_(v2p) (eo, di->dt_android_rel);
	if (paddr == UT64_MAX) {
		return pos;
	}
	const int size = (int)relsz;
	ut8 *buf = malloc (size);
	if (!buf) {
		return pos;
	}
	if (r_buf_read_at (eo->b, paddr, buf, size) != size || memcmp (buf, "APS2", 4)) {
		free (buf);
		return pos;
	}
	const bool is_rela = di->dt_android_is_rela;
	int cur = 4;
	st64 v = 0;
	// pop one sleb128 out of the stream, jumping to `done` when it runs dry
#define POP(dst) do { \
		int _rb = 0; \
		if (cur >= size) { goto done; } \
		read_sleb128 (buf + cur, size - cur, &v, &_rb); \
		if (_rb < 1) { goto done; } \
		cur += _rb; (dst) = v; \
	} while (0)
	st64 relocation_count = 0, r_offset = 0, r_addend = 0, idx = 0;
	POP (relocation_count);
	POP (r_offset);
	while (idx < relocation_count) {
		st64 group_size = 0, group_flags = 0, group_offset_delta = 0, group_info = 0;
		POP (group_size);
		POP (group_flags);
		const bool g_by_offset = group_flags & ANDROID_GROUPED_BY_OFFSET_DELTA_FLAG;
		const bool g_by_info = group_flags & ANDROID_GROUPED_BY_INFO_FLAG;
		const bool g_by_addend = group_flags & ANDROID_GROUPED_BY_ADDEND_FLAG;
		const bool g_has_addend = group_flags & ANDROID_GROUP_HAS_ADDEND_FLAG;
		if (g_by_offset) {
			POP (group_offset_delta);
		}
		if (g_by_info) {
			POP (group_info);
		}
		if (g_has_addend && g_by_addend) {
			st64 delta = 0;
			POP (delta);
			r_addend += delta;
		}
		st64 g;
		for (g = 0; g < group_size && idx < relocation_count; g++, idx++) {
			if (pos >= num_relocs) {
				goto done;
			}
			if (g_by_offset) {
				r_offset += group_offset_delta;
			} else {
				st64 delta = 0;
				POP (delta);
				r_offset += delta;
			}
			st64 info = group_info;
			if (!g_by_info) {
				POP (info);
			}
			if (g_has_addend) {
				if (!g_by_addend) {
					st64 delta = 0;
					POP (delta);
					r_addend += delta;
				}
			} else {
				r_addend = 0;
			}
			RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
			reloc->mode = is_rela? DT_RELA: DT_REL;
			reloc->offset = r_offset;
			reloc->rva = r_offset;
			reloc->sym = ELF_R_SYM ((Elf_(Xword))info);
			reloc->type = ELF_R_TYPE ((Elf_(Xword))info);
			reloc->addend = is_rela? r_addend: 0;
			reloc->implicit_addend = !is_rela;
			rel_cache_add (eo, reloc);
			fix_rva_and_offset_exec_file (eo, reloc);
			pos++;
		}
	}
done:
#undef POP
	free (buf);
	return pos;
}

static inline bool in_table(ut64 addr, ut64 base, ut64 size) {
	return base != R_BIN_ELF_ADDR_MAX && addr >= base && addr - base < size;
}

static inline bool has_entry(ut64 offset, ut64 size, ut64 read) {
	return offset <= read && size <= read - offset;
}

// JMPREL usually points inside RELA/REL, so its entries reparse in that pass
static inline bool in_pltrel_range(const RBinElfDynamicInfo *di, ut64 addr) {
	return in_table (addr, di->dt_jmprel, di->pltrelsz_read);
}

static size_t populate_relocs_record_from_dynamic(ELFOBJ *eo, size_t pos, size_t num_relocs) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	const size_t size = get_size_rel_mode (di->dt_pltrel);
	ut64 offset;
	// order matters
	// parse pltrel
	for (offset = 0; size && has_entry (offset, size, di->pltrelsz_read) && pos < num_relocs;
		offset += size, pos++) {
		RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
		if (!read_reloc (eo, reloc, di->dt_pltrel, di->dt_jmprel + offset)) {
			RVecRBinElfReloc_pop_back (&eo->g_relocs);
			break;
		}

		// XXX reloc is a weak pointer we can't own it!
		rel_cache_add (eo, reloc);
		fix_rva_and_offset_exec_file (eo, reloc);
	}
	// parse relr - Relative relocations
	if (di->dt_relr != R_BIN_ELF_ADDR_MAX) {
		pos = populate_relr_at (eo, di->dt_relr, di->relrsz_read, pos, num_relocs);
	}
	// parse rela
	for (offset = 0; has_entry (offset, sizeof (Elf_(Rela)), di->relasz_read) && pos < num_relocs;
		offset += di->dt_relaent, pos++) {
		// skip re-read but keep pos++ so the num_relocs budget stays intact
		if (in_pltrel_range (di, di->dt_rela + offset)) {
			continue;
		}
		RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
		if (!read_reloc (eo, reloc, DT_RELA, di->dt_rela + offset)) {
			RVecRBinElfReloc_pop_back (&eo->g_relocs);
			break;
		}
		rel_cache_add (eo, reloc);
		fix_rva_and_offset_exec_file (eo, reloc);
	}

	for (offset = 0; has_entry (offset, sizeof (Elf_(Rel)), di->relsz_read) && pos < num_relocs;
		offset += di->dt_relent, pos++) {
		if (in_pltrel_range (di, di->dt_rel + offset)) {
			continue;
		}
		RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
		if (!read_reloc (eo, reloc, DT_REL, di->dt_rel + offset)) {
			RVecRBinElfReloc_pop_back (&eo->g_relocs);
			break;
		}
		rel_cache_add (eo, reloc);
		fix_rva_and_offset_exec_file (eo, reloc);
	}
	// parse crel - Compact Relocations
	if (di->dt_crel != R_BIN_ELF_ADDR_MAX) {
		// CREL uses variable-length encoding, so we can't use the same approach as above
		CrelInfo crel;
		crel_open_at (eo, &crel, di->dt_crel);
		while (crel.b && pos < num_relocs) {
			RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
			if (!read_crel_reloc (&crel, reloc)) {
				RVecRBinElfReloc_pop_back (&eo->g_relocs);
				break;
			}
			rel_cache_add (eo, reloc);
			ut64 vaddr = Elf_(p2v) (eo, reloc->offset);
			if (vaddr != UT64_MAX) {
				reloc->rva = vaddr;
			}
			fix_rva_and_offset_exec_file (eo, reloc);
			pos++;
		}
		crel_close (&crel);
	}
	return pos;
}

// MIPS has no explicit relocs for its global GOT (dynsym [gotsym, symtabno)); synthesize them so cbin names the slots
static size_t populate_relocs_record_from_mips_got(ELFOBJ *eo, size_t pos, size_t num_relocs) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (!get_num_relocs_mips_got (eo)) {
		return pos;
	}
	const ut64 wordsize = sizeof (Elf_(Addr));
	const ut64 gotsym = di->dt_mips_gotsym;
	const ut64 symtabno = di->dt_mips_symtabno;
	const ut64 global_got = di->dt_pltgot + di->dt_mips_local_gotno * wordsize;
	ut64 i;
	for (i = gotsym; i < symtabno && pos < num_relocs; i++) {
		// skip entries already covered by an explicit reloc to avoid a duplicate flag
		if (ht_uu_find (eo->rel_cache, i + 1, NULL) > 0) {
			continue;
		}
		RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
		if (!reloc) {
			break;
		}
		reloc->sym = (int)i;
		reloc->type = R_MIPS_REL32;
		reloc->mode = DT_REL;
		reloc->implicit_addend = true;
		reloc->offset = global_got + (i - gotsym) * wordsize;
		fix_rva_and_offset_exec_file (eo, reloc);
		rel_cache_add (eo, reloc);
		pos++;
	}
	return pos;
}

static ut64 get_next_not_analysed_offset(ELFOBJ *eo, size_t section_vaddr, size_t offset) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	const size_t gvaddr = section_vaddr + offset;

	if (in_table (gvaddr, di->dt_rela, di->relasz_read)) {
		return di->dt_rela + di->relasz_read - section_vaddr;
	}
	if (in_table (gvaddr, di->dt_rel, di->relsz_read)) {
		return di->dt_rel + di->relsz_read - section_vaddr;
	}
	if (in_table (gvaddr, di->dt_jmprel, di->pltrelsz_read)) {
		return di->dt_jmprel + di->pltrelsz_read - section_vaddr;
	}
	// Add support for CREL sections
	if (di->dt_crel != R_BIN_ELF_ADDR_MAX && gvaddr >= di->dt_crel) {
		// Since CREL sections use variable-length encoding, we can't easily
		// determine the end offset. For now, we'll just skip the section entirely.
		return UT64_MAX;
	}
	// Add support for RELR sections
	if (in_table (gvaddr, di->dt_relr, di->relrsz_read)) {
		return di->dt_relr + di->relrsz_read - section_vaddr;
	}
	// the APS2 packed stream is decoded from the dynamic pass, so a .rela.dyn
	// section overlapping it must be skipped here or it reparses as raw RELA
	if (in_table (gvaddr, di->dt_android_rel, di->androidrelsz_read)) {
		return di->dt_android_rel + di->androidrelsz_read - section_vaddr;
	}
	return offset;
}

#if 0
static bool populate_relocs_record_from_section(ELFOBJ *eo, Elf_(Shdr) *shdr) {
	if (!eo || !shdr) {
		return false;
	}

	switch (shdr->sh_type) {
	case SHT_REL:
	case SHT_RELA:
		return read_reloc (eo, shdr);

	case SHT_CREL: // New section type for compact reloc
		return parse_crel_section (eo, shdr);
	default:
		return false;
	}
}
#endif

static size_t populate_relocs_record_from_section(ELFOBJ *eo, RVecElfOff *starts, size_t pos, size_t num_relocs) {
	if (!eo->sections_loaded) {
		return pos;
	}

	size_t i = 0;
	RBinElfSection *section;
	R_VEC_FOREACH (&eo->g_sections, section) {
		Elf_(Xword) rel_mode;
		const ut64 ssize = reloc_section_extent (eo, starts, i, &rel_mode);
		if (!ssize) {
			i++;
			continue;
		}

		// RELR bitmaps expand to many relocs; skip sections already covered by
		// the dynamic dt_relr pass, otherwise expand them here
		if (rel_mode == DT_RELR) {
			const RBinElfDynamicInfo *di = &eo->dyn_info;
			bool aliases_dynamic = in_table (section->rva, di->dt_relr, di->relrsz_read);
			if (!aliases_dynamic) {
				pos = populate_relr_at (eo, section->rva, ssize, pos, num_relocs);
			}
			i++;
			continue;
		}
		if (rel_mode == DT_CREL) {
			const RBinElfDynamicInfo *di = &eo->dyn_info;
			// already decoded by the dynamic dt_crel pass
			if (di->dt_crel != R_BIN_ELF_ADDR_MAX && in_table (di->dt_crel, section->rva, ssize)) {
				i++;
				continue;
			}
			CrelInfo crel;
			crel_open (eo, &crel, section->offset, ssize);
			while (crel.b && pos < num_relocs) {
				RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
				if (!read_crel_reloc (&crel, reloc)) {
					RVecRBinElfReloc_pop_back (&eo->g_relocs);
					break;
				}
				reloc->uses_section_symtab = eo->shdr && section->link < eo->shnum && eo->shdr[section->link].sh_type == SHT_SYMTAB;

				rel_cache_add (eo, reloc);
				if (is_bin_etrel (eo)) {
					// ET_REL offsets are section-relative
					if (has_valid_section_header (eo, i)) {
						RBinElfSection *target_section = RVecRBinElfSection_at (&eo->g_sections, i);
						size_t idx = target_section->info;
						if (idx < eo->shnum) {
							reloc->rva = eo->shdr[idx].sh_addr + reloc->offset;
						}
					}
				} else {
					reloc->rva = reloc->offset;
				}
				fix_rva_and_offset (eo, reloc, i);
				pos++;
			}
			crel_close (&crel);
		} else {
			// Standard REL/RELA handling
			size_t size = get_size_rel_mode (rel_mode);
			if (!size) {
				continue;
			}
			RBuffer *section_bytes = r_buf_new_slice (eo->b, section->offset, ssize);
			const bool is_alloc = section->flags & SHF_ALLOC;
			ut64 j;
			for (j = get_next_not_analysed_offset (eo, section->rva, 0);
				section_bytes && has_entry (j, size, ssize) && pos < num_relocs;
				j = get_next_not_analysed_offset (eo, section->rva, j + size)) {

				RBinElfReloc *reloc = RVecRBinElfReloc_emplace_back (&eo->g_relocs);
				// an allocated entry at an address no segment maps stays unread
				if ((is_alloc && Elf_(v2p) (eo, section->rva + j) == UT64_MAX) || !read_reloc_at (eo, section_bytes, reloc, rel_mode, j)) {
					RVecRBinElfReloc_pop_back (&eo->g_relocs);
					break;
				}
				reloc->uses_section_symtab = eo->shdr && section->link < eo->shnum && eo->shdr[section->link].sh_type == SHT_SYMTAB;

				rel_cache_add (eo, reloc);
				fix_rva_and_offset (eo, reloc, i);
				pos++;
			}
			r_unref (section_bytes);
		}

		i++;
	}

	return pos;
}

// a rel or relr relative keeps its addend in the slot it patches
static void load_implicit_addends(ELFOBJ *eo) {
	const int type = relr_reloc_type (eo->ehdr.e_machine);
	if (!type) {
		return;
	}
	RBinElfReloc *r;
	R_VEC_FOREACH (&eo->g_relocs, r) {
		ut64 word;
		if (r->type == type && !r->sym && r->implicit_addend && relr_word (eo, r->rva, &word)) {
			r->addend = word;
		}
	}
}

static bool populate_relocs_record(ELFOBJ *eo) {
	RVecRBinElfReloc_init (&eo->g_relocs);
	RVecElfOff starts;
	RVecElfOff_init (&starts);
	alloc_section_offsets (eo, &starts);
	size_t num_relocs = get_num_relocs_approx (eo, &starts);

	if (!RVecRBinElfReloc_reserve (&eo->g_relocs, num_relocs)) {
		// In case we can't allocate enough memory for all the claimed
		// relocation entries, try to parse only the ones specified in
		// the dynamic segment.
		num_relocs = get_num_relocs_dynamic (eo);
		if (!RVecRBinElfReloc_reserve (&eo->g_relocs, num_relocs)) {
			RVecElfOff_fini (&starts);
			return false;
		}
	}

	size_t i = 0;
	// the plt relocs go first, so an import's own jump slot names its plt entry
	i = populate_relocs_record_from_dynamic (eo, i, num_relocs);
	i = populate_relocs_record_from_android (eo, i, num_relocs);
	i = populate_relocs_record_from_mips_got (eo, i, num_relocs);
	i = populate_relocs_record_from_section (eo, &starts, i, num_relocs);
	RVecElfOff_fini (&starts);
	load_implicit_addends (eo);
	eo->g_reloc_num = RVecRBinElfReloc_length (&eo->g_relocs);
	return true;
}

const RVecRBinElfReloc *Elf_(load_relocs) (ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);
	if (eo->relocs_loaded) {
		return &eo->g_relocs;
	}
	eo->relocs_loaded = true;
	if (!populate_relocs_record (eo)) {
		return NULL;
	}
	return &eo->g_relocs;
}

const RVecRBinElfLib* Elf_(load_libs)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	if (eo->libs_loaded) {
		return &eo->g_libs;
	}

	eo->libs_loaded = true;
	RVecRBinElfLib_init (&eo->g_libs);

	if (!eo->phdr || !eo->strtab || (eo->strtab[0] && eo->strtab[1] == '0')) {
		return NULL;
	}

	Elf_(Off) *it = NULL;
	R_VEC_FOREACH (&eo->dyn_info.dt_needed, it) {
		const char *name = strtab_str (eo->strtab, eo->strtab_size, *it);
		if (!name) {
			RVecRBinElfLib_clear (&eo->g_libs);
			return NULL;
		}
		if (!*name) {
			continue;
		}
		RBinElfLib *lib = RVecRBinElfLib_emplace_back (&eo->g_libs);
		r_str_ncpy (lib->name, name, ELF_STRING_LENGTH);
	}

	return &eo->g_libs;
}

static void create_section_from_phdr(ELFOBJ *eo, const char *name, ut64 addr, ut64 sz) {
	R_RETURN_IF_FAIL (eo);
	if (addr && addr != UT64_MAX) {
		RBinElfSection *section = RVecRBinElfSection_emplace_back (&eo->g_sections);
		section->offset = Elf_(v2p) (eo, addr);
		section->rva = addr;
		section->size = sz;
		r_str_ncpy (section->name, name, R_ARRAY_SIZE (section->name) - 1);
	}
}

static const RVecRBinElfSection *load_sections_from_phdr(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo && eo->phdr, NULL);

	if (!eo->phnum) {
		return NULL;
	}

	size_t num_sections = 0;
	ut64 reldyn = 0, relava = 0, pltgotva = 0, relva = 0, relr = 0;
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	// the tables span what the dynamic pass reads, not the declared size
	const ut64 reldynsz = di->relsz_read;
	const ut64 relrsz = di->relrsz_read;
	const ut64 relasz = di->relasz_read;
	const ut64 pltrelsz = di->pltrelsz_read;

	if (di->dt_rel != R_BIN_ELF_ADDR_MAX) {
		reldyn = di->dt_rel;
		num_sections++;
	}
	if (di->dt_rela != R_BIN_ELF_ADDR_MAX) {
		relva = di->dt_rela;
		num_sections++;
	}
	if (di->dt_relr != R_BIN_ELF_ADDR_MAX) {
		relr = di->dt_relr;
		num_sections++;
	}
	if (di->dt_pltgot != R_BIN_ELF_ADDR_MAX) {
		pltgotva = di->dt_pltgot;
		num_sections++;
	}
	if (di->dt_jmprel != R_BIN_ELF_ADDR_MAX) {
		relava = di->dt_jmprel;
		num_sections++;
	}

	if (!RVecRBinElfSection_reserve (&eo->g_sections, num_sections)) {
		return NULL;
	}

	create_section_from_phdr (eo, ".rel.dyn", reldyn, reldynsz);
	create_section_from_phdr (eo, ".rela.plt", relava, pltrelsz);
	create_section_from_phdr (eo, ".relr.dyn", relr, relrsz);
	create_section_from_phdr (eo, ".rel.plt", relva, relasz);
	create_section_from_phdr (eo, ".got.plt", pltgotva, pltrelsz);
	return &eo->g_sections;
}

static const RVecRBinElfSection *_load_elf_sections(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);
	if (eo->sections_loaded) {
		return &eo->g_sections;
	}

	eo->sections_loaded = true;
	RVecRBinElfSection_init (&eo->g_sections);

	if (!eo->shdr && eo->phdr) {
		// we don't give up search in phdr section
		return load_sections_from_phdr (eo);
	}

	if (!eo->shdr) {
		return NULL;
	}

	ut32 count = eo->shnum;
	if (!RVecRBinElfSection_reserve (&eo->g_sections, count)) {
		return NULL;
	}

	int unknown_count = 0, invalid_count = 0;
	const bool etrel = is_bin_etrel (eo);
	int i;
	for (i = 0; i < count; i++) {
		Elf_(Shdr) *sh = &eo->shdr[i];
		RBinElfSection *section = RVecRBinElfSection_emplace_back (&eo->g_sections);
		section->offset = sh->sh_offset;
		section->size = sh->sh_size;
		section->align = sh->sh_addralign;
		section->flags = sh->sh_flags;
		section->link = sh->sh_link;
		section->info = sh->sh_info;
		section->type = sh->sh_type;
		section->rva = etrel? (eo->baddr + sh->sh_offset): sh->sh_addr;

		const int SHNAME = (int)sh->sh_name;
		const int SHSIZE = (int)eo->shstrtab_size;
		int nidx = SHNAME;
		if (nidx < 0 || !eo->shstrtab_section || !eo->shstrtab_size || nidx > eo->shstrtab_size) {
			char invalid_s[32];
			snprintf (invalid_s, sizeof (invalid_s), "invalid%d", invalid_count);
			strncpy (section->name, invalid_s, sizeof (section->name) - 1);
			invalid_count++;
		} else if (eo->shstrtab && (SHNAME > 0) && (SHNAME < SHSIZE)) {
			strncpy (section->name, &eo->shstrtab[SHNAME], sizeof (section->name) - 1);
		} else if (sh->sh_type == SHT_NULL) {
			//to follow the same behaviour as readelf
			section->name[0] = '\0';
		} else {
			char unknown_s[32];
			snprintf (unknown_s, sizeof (unknown_s), "unknown%d", unknown_count);
			strncpy (section->name, unknown_s, sizeof (section->name) - 1);
			unknown_count++;
		}
		section->name[ELF_STRING_LENGTH - 1] = '\0';
	}

	return &eo->g_sections;
}

static int elf_flags_to_section_perms(int flags) {
	int perm = 0;
	if (R_BIN_ELF_SCN_IS_EXECUTABLE (flags)) {
		perm |= R_PERM_X;
	}
	if (R_BIN_ELF_SCN_IS_WRITABLE (flags)) {
		perm |= R_PERM_W;
	}
	if (R_BIN_ELF_SCN_IS_READABLE (flags)) {
		perm |= R_PERM_R;
	}
	return perm;
}

static bool is_data_section(const char *name) {
	if (strstr (name, "data") && !strstr (name, "rel") && !strstr (name, "pydata")) {
		return true;
	}
#if 0
	// we use Css in this section->format to avoid the flags and just add the meta
	if (!strcmp (name, ".dynstr")) {
		return true;
	}
#endif
	if (!strcmp (name, "C")) {
		return true;
	}
	return false;
}

static bool is_wordable_section(const char *name) {
	// R2R db/cmd/cmd_ie
	const char *sections[] = {
		".init_array",
		".fini_array",
		".data.rel.ro",
		".hash",
		".dynsym",
		".dynamic",
		".rel.plt",
		".got",
		".rela.plt"
	};
	int i;
	for (i = 0; i < R_ARRAY_SIZE (sections); i++) {
		if (!strcmp (name, sections[i])) {
			return true;
		}
	}

	return !!strstr (name, ".rela.");
}

static void dtproceed(RBinFile *bf, ut64 preinit_addr, ut64 preinit_size, int symtype) {
	ELFOBJ *eo = R_UNWRAP3 (bf, bo, bin_obj);
	int big_endian = Elf_(is_big_endian) (eo);
	ut64 _baddr = Elf_(get_baddr) (bf->bo->bin_obj);
	ut64 from = Elf_(v2p) (eo, preinit_addr);
	if (from == UT64_MAX) {
		return;
	}
	ut64 to = from + preinit_size;
	if (to > eo->size) {
		to = eo->size;
	}
	ut64 at;
	for (at = from; at < to; at += R_BIN_ELF_WORDSIZE) {
		ut64 addr = 0;
		if (R_BIN_ELF_WORDSIZE == 8) {
			addr = r_buf_read_ble64_at (bf->buf, at, big_endian);
		} else {
			addr = r_buf_read_ble32_at (bf->buf, at, big_endian);
		}
		if (!addr || addr == UT64_MAX) {
			R_LOG_DEBUG ("invalid dynamic init address at 0x%08"PFMT64x, at);
			break;
		}
		ut64 caddr = Elf_(v2p) (eo, addr);
		if (!caddr || caddr == UT64_MAX) {
			R_LOG_DEBUG ("v2p failed for 0x%08"PFMT64x, addr);
			break;
		}
		RBinAddr *ba = R_NEW0 (RBinAddr);
		ba->paddr = caddr;
		ba->vaddr = addr;
		ba->hpaddr = at;
		ba->hvaddr = at + _baddr;
		ba->bits = R_BIN_ELF_WORDSIZE * 8;
		ba->type = symtype;
		r_list_append (eo->inits, ba);
	}
}

// DT_INIT and DT_FINI hold the hook address itself, slot is its value's offset in PT_DYNAMIC
static void dthook(RBinFile *bf, RBinSection *dyn, ut64 addr, ut64 slot, int symtype) {
	ELFOBJ *eo = R_UNWRAP3 (bf, bo, bin_obj);
	int bits = R_BIN_ELF_WORDSIZE * 8;
	if (eo->ehdr.e_machine == EM_ARM && (addr & 1)) {
		// bit 0 selects Thumb, it is no part of the hook address
		addr &= ~1ULL;
		bits = 16;
	}
	ut64 caddr = Elf_(v2p) (eo, addr);
	if (!addr || caddr == UT64_MAX) {
		return;
	}
	RBinAddr *ba = R_NEW0 (RBinAddr);
	ba->paddr = caddr;
	ba->vaddr = addr;
	ba->hpaddr = dyn->paddr + slot;
	ba->hvaddr = dyn->vaddr + slot;
	ba->bits = bits;
	ba->type = symtype;
	r_list_append (eo->inits, ba);
}

static bool parse_pt_dynamic(RBinFile *bf, RBinSection *ptr) {
	ELFOBJ *eo = R_UNWRAP3 (bf, bo, bin_obj);
	int big_endian = Elf_(is_big_endian) (eo);
	Elf_(Dyn) entry;
	ut64 preinit_addr = UT64_MAX;
	ut64 preinit_size = UT64_MAX;
	ut64 init_addr = UT64_MAX;
	ut64 init_size = UT64_MAX;
	ut64 fini_addr = UT64_MAX;
	ut64 fini_size = UT64_MAX;
	ut64 init_hook = 0, init_slot = UT64_MAX;
	ut64 fini_hook = 0, fini_slot = UT64_MAX;

	ut64 paddr = ptr->paddr;
	ut64 paddr_end = paddr + ptr->size;
	if (paddr_end > eo->size) {
		paddr_end = eo->size;
	}
	ut64 at;
	for (at = paddr; at < paddr_end; at += sizeof (Elf_(Dyn))) {
#if R_BIN_ELF64
		entry.d_tag = r_buf_read_ble64_at (bf->buf, at, big_endian);
		if (entry.d_tag == UT64_MAX) {
			R_LOG_DEBUG ("Corrupted elf tag");
			break;
		}
		entry.d_un.d_val = r_buf_read_ble64_at (bf->buf, at + sizeof (entry.d_tag), big_endian);
#else
		entry.d_tag = r_buf_read_ble32_at (bf->buf, at, big_endian);
		if (entry.d_tag == UT32_MAX) {
			R_LOG_DEBUG ("Corrupted elf tag");
			break;
		}
		entry.d_un.d_val = r_buf_read_ble32_at (bf->buf, at + sizeof (entry.d_tag), big_endian);
#endif
		if (entry.d_tag == DT_NULL) {
			break;
		}
		switch (entry.d_tag) {
		case DT_RELR:
			R_LOG_DEBUG ("RELR section found at 0x%08"PFMT64x, (ut64)entry.d_un.d_ptr);
			eo->dyn_info.dt_relr = dyn_link_ptr (eo, entry.d_tag, entry.d_un.d_ptr);
			break;
		case DT_RELRSZ:
			R_LOG_DEBUG ("RELR section size: 0x%08"PFMT64x, (ut64)entry.d_un.d_val);
			eo->dyn_info.dt_relrsz = entry.d_un.d_val;
			break;
		case DT_RELRENT:
			R_LOG_DEBUG ("RELR entry size: 0x%08"PFMT64x, (ut64)entry.d_un.d_val);
			eo->dyn_info.dt_relrent = entry.d_un.d_val;
			break;
		// the last value of a repeated tag wins, like in the dynamic linker
		case DT_INIT:
			init_hook = entry.d_un.d_ptr;
			init_slot = at - paddr + sizeof (entry.d_tag);
			break;
		case DT_FINI:
			fini_hook = entry.d_un.d_ptr;
			fini_slot = at - paddr + sizeof (entry.d_tag);
			break;
		case DT_INIT_ARRAY:
			init_addr = entry.d_un.d_val;
			break;
		case DT_INIT_ARRAYSZ:
			init_size = entry.d_un.d_val;
			break;
		case DT_FINI_ARRAY:
			fini_addr = entry.d_un.d_val;
			break;
		case DT_FINI_ARRAYSZ:
			fini_size = entry.d_un.d_val;
			break;
		case DT_PREINIT_ARRAY:
			preinit_addr = entry.d_un.d_val;
			break;
		case DT_PREINIT_ARRAYSZ:
			preinit_size = entry.d_un.d_val;
			break;
		default:
			R_LOG_DEBUG ("add dt.dyn.entry tag=%" PFMT64d " value=0x%08"PFMT64x, (st64)entry.d_tag, (ut64)entry.d_un.d_val);
			break;
		}
	}
	// expand each array once, repeated tags must not read it again
	if (preinit_addr != UT64_MAX && preinit_size != UT64_MAX) {
		dtproceed (bf, preinit_addr, preinit_size, R_BIN_ENTRY_TYPE_PREINIT);
	}
	if (init_addr != UT64_MAX && init_size != UT64_MAX) {
		dtproceed (bf, init_addr, init_size, R_BIN_ENTRY_TYPE_INIT);
	}
	if (fini_addr != UT64_MAX && fini_size != UT64_MAX) {
		dtproceed (bf, fini_addr, fini_size, R_BIN_ENTRY_TYPE_FINI);
	}
	if (init_slot != UT64_MAX) {
		dthook (bf, ptr, init_hook, init_slot, R_BIN_ENTRY_TYPE_INIT);
	}
	if (fini_slot != UT64_MAX) {
		dthook (bf, ptr, fini_hook, fini_slot, R_BIN_ENTRY_TYPE_FINI);
	}
	return true;
}

static const char *elf_section_type_tostring(int shtype) {
	switch (shtype) {
	case SHT_NULL: return "NULL";
	case SHT_DYNAMIC: return "DYNAMIC";
	case SHT_GNU_versym: return "GNU_VERSYM";
	case SHT_GNU_verneed: return "GNU_VERNEED";
	case SHT_GNU_verdef: return "GNU_VERDEF";
	case SHT_GNU_ATTRIBUTES: return "GNU_ATTR";
	case SHT_GNU_LIBLIST: return "GNU_LIBLIST";
	case SHT_CHECKSUM: return "SHT_CHECKSUM";
	case SHT_LOSUNW: return "SHT_LOSUNW";
	case SHT_GNU_HASH: return "GNU_HASH";
	case SHT_SYMTAB: return "SYMTAB";
	case SHT_PROGBITS: return "PROGBITS";
	case SHT_NOTE: return "NOTE";
	case SHT_STRTAB: return "STRTAB";
	case SHT_RELA: return "RELA";
	case SHT_HASH: return "HASH";
	case SHT_NOBITS: return "NOBITS";
	case SHT_REL: return "REL";
	case SHT_SHLIB: return "SHLIB";
	case SHT_DYNSYM: return "DYNSYM";
	case SHT_LOPROC: return "LOPROC";
	case SHT_HIPROC: return "HIPROC";
	case SHT_LOUSER: return "LOUSER";
	case SHT_HIUSER: return "HIUSER";
	case SHT_PREINIT_ARRAY: return "PREINIT_ARRAY";
	case SHT_GROUP: return "GROUP";
	case SHT_SYMTAB_SHNDX: return "SYMTAB_SHNDX";
	case SHT_NUM: return "NUM";
	case SHT_INIT_ARRAY: return "INIT_ARRAY";
	case SHT_FINI_ARRAY: return "FINI_ARRAY";
	case SHT_RELR: return "RELR";
	case SHT_ANDROID_REL: return "ANDROID_REL";
	case SHT_ANDROID_RELA: return "ANDROID_RELA";
	case SHT_ANDROID_RELR: return "ANDROID_RELR";
	}
	return "";
}

static char *setphname(ut16 mach, Elf_(Word) ptyp) {
	const char *s = "UNKNOWN";
	// TODO to complete over time
	if (mach == EM_ARM) {
		if (ptyp == SHT_ARM_EXIDX) {
			s = "EXIDX";
		}
	} else if (mach == EM_MIPS) {
		if (ptyp == PT_MIPS_ABIFLAGS) {
			s = "ABIFLAGS";
		} else if (ptyp == PT_MIPS_REGINFO) {
			s = "REGINFO";
		}
	}
	return strdup (s);
}

static void _store_bin_sections(ELFOBJ *eo, const RVecRBinElfSection *elf_bin_sections) {
	RVecRBinSection_reserve (&eo->cached_sections, RVecRBinElfSection_length (elf_bin_sections));

	RBinElfSection *section;
	R_VEC_FOREACH (elf_bin_sections, section) {
		RBinSection *ptr = RVecRBinSection_emplace_back (&eo->cached_sections);
		ptr->name = strdup ((char*)section->name);
		ptr->is_data = is_data_section (ptr->name);
		if (is_wordable_section (ptr->name)) {
			ptr->format = r_str_newf ("Cd %d[%"PFMT64d"]",
				R_BIN_ELF_WORDSIZE, section->size / R_BIN_ELF_WORDSIZE);
		} else if (!strcmp (ptr->name, ".dynstr")) {
			ptr->format = r_str_newf ("Css %"PFMT64d, section->size);
		}
		ptr->size = section->type != SHT_NOBITS ? section->size : 0;
		ptr->vsize = section->size;
		ptr->paddr = section->offset;
		ptr->vaddr = section->rva;
		ptr->type = elf_section_type_tostring (section->type);
		ptr->add = !eo->phdr; // Load sections if there is no PHDR
		ptr->perm = elf_flags_to_section_perms (section->flags);
		ptr->flags = section->flags;
#if 0
TODO: ptr->flags = elf_flags_tostring (section->flags);
#define SHF_WRITE	     (1 << 0)	/* Writable */
#define SHF_ALLOC	     (1 << 1)	/* Occupies memory during execution */
#define SHF_EXECINSTR	     (1 << 2)	/* Executable */
#define SHF_MERGE	     (1 << 4)	/* Might be merged */
#define SHF_STRINGS	     (1 << 5)	/* Contains nul-terminated strings */
#define SHF_INFO_LINK	     (1 << 6)	/* `sh_info' contains SHT index */
#define SHF_LINK_ORDER	     (1 << 7)	/* Preserve order after combining */
#define SHF_OS_NONCONFORMING (1 << 8)	/* Non-standard OS specific handling
					   required */
#define SHF_GROUP	     (1 << 9)	/* Section is member of a group.  */
#define SHF_TLS		     (1 << 10)	/* Section hold thread-local data.  */
#define SHF_COMPRESSED	     (1 << 11)	/* Section with compressed data. */
#define SHF_MASKOS	     0x0ff00000	/* OS-specific.  */
#define SHF_MASKPROC	     0xf0000000	/* Processor-specific */
#define SHF_ORDERED	     (1 << 30)	/* Special ordering requirement (Solaris) */
#define SHF_EXCLUDE	     (1U << 31)	/* Section is excluded unless */
#endif
	}
}

static bool _add_sections_from_phdr(RBinFile *bf, ELFOBJ *eo, bool *found_load) {
	Elf_(Phdr) *phdr = eo->phdr;
	bool found_dynamic = false;
	// program headers is another section
	ut16 mach = eo->ehdr.e_machine;

	ut64 num = eo->phnum;
	const int limit = bf->rbin->options.limit;
	if (limit > 0 && num > limit) {
		R_LOG_WARN ("eo.limit reached for sections");
		num = limit;
	}
	if (!RVecRBinSection_reserve (&eo->cached_sections, RVecRBinSection_length (&eo->cached_sections) + num)) {
		return false;
	}

	int i = 0, n = 0;

	for (i = 0; i < num; i++) {
		RBinSection *ptr = RVecRBinSection_emplace_back (&eo->cached_sections);
		ptr->add = false;
		ptr->size = phdr[i].p_filesz;
		ptr->vsize = phdr[i].p_memsz;
		ptr->paddr = phdr[i].p_offset;
		ptr->vaddr = phdr[i].p_vaddr;
		if (eo->inmem) {
			ut64 left = 0;
			const bool backed = phdr[i].p_type == PT_LOAD
				? segment_backing (eo, &phdr[i], ptr->vaddr, &ptr->paddr, &left)
				: backing_at (eo, ptr->vaddr, &ptr->paddr, &left);
			if (!backed && ptr->vaddr >= eo->memory_base) {
				ptr->paddr = ptr->vaddr - eo->memory_base;
			}
			ptr->size = phdr[i].p_type == PT_LOAD? left: R_MIN (ptr->size, left);
		}

		ptr->perm = phdr[i].p_flags; // perm  are rwx like x=1, w=2, r=4, aka no need to convert from r2's R_PERM
		ptr->is_segment = true;
		switch (phdr[i].p_type) {
		case PT_DYNAMIC:
			ptr->name = strdup ("DYNAMIC");
			// only the first one counts, like in get_dynamic_segment
			if (!found_dynamic) {
				found_dynamic = true;
				parse_pt_dynamic (bf, ptr);
			}
			break;
		case PT_LOOS:
			ptr->name = r_str_newf ("LOOS");
			break;
		case PT_LOAD:
			ptr->name = r_str_newf ("LOAD%d", n++);
			ptr->perm |= R_PERM_R;
			*found_load = true;
			ptr->add = true;
			break;
		case PT_INTERP:
			ptr->name = strdup ("INTERP");
			break;
		case PT_GNU_STACK:
			ptr->name = strdup ("GNU_STACK");
			break;
		case PT_GNU_RELRO:
			ptr->name = strdup ("GNU_RELRO");
			break;
		case PT_GNU_PROPERTY:
			ptr->name = strdup ("GNU_PROPERTY");
			break;
		case PT_GNU_EH_FRAME:
			ptr->name = strdup ("GNU_EH_FRAME");
			break;
		case PT_PHDR:
			ptr->name = strdup ("PHDR");
			break;
		case PT_TLS:
			ptr->name = strdup ("TLS");
			break;
		case PT_NOTE:
			ptr->name = strdup ("NOTE");
			break;
		case PT_LOPROC:
			ptr->name = strdup ("LOPROC");
			break;
		case PT_SUNWBSS:
			ptr->name = strdup ("SUNWBSS");
			break;
		case PT_HISUNW:
			ptr->name = strdup ("HISUNW");
			break;
		case PT_SUNWSTACK:
			ptr->name = strdup ("SUNWSTACK");
			break;
		case PT_HIPROC:
			ptr->name = strdup ("HIPROC");
			break;
		case PT_OPENBSD_NOBTCFI:
			ptr->name = strdup ("OPENBSD_NOBTCFI");
			break;
		case PT_OPENBSD_RANDOMIZE:
			ptr->name = strdup ("OPENBSD_RANDOMIZE");
			break;
		case PT_OPENBSD_WXNEEDED:
			ptr->name = strdup ("OPENBSD_WXNEEDED");
			break;
		case PT_OPENBSD_BOOTDATA:
			ptr->name = strdup ("OPENBSD_BOOTDATA");
			break;
		default:
			if (ptr->size == 0 && ptr->vsize == 0) {
				ptr->name = strdup ("NONE");
			} else {
				ptr->name = setphname (mach, phdr[i].p_type);
			}
			break;
		}
	}

	return true;
}

static void _add_ehdr_section(RBinFile *bf, ELFOBJ *eo) {
	// add entry for ehdr
	RBinSection *ptr = RVecRBinSection_emplace_back (&eo->cached_sections);

	ut64 ehdr_size = sizeof (eo->ehdr);
	if (bf->size < ehdr_size) {
		ehdr_size = bf->size;
	}
	ptr->name = strdup ("ehdr");
	ptr->paddr = 0;
	ptr->vaddr = eo->baddr;
	ptr->size = ehdr_size;
	ptr->vsize = ehdr_size;
	ptr->add = eo->ehdr.e_type == ET_REL;
	ptr->perm = R_PERM_RW;
	ptr->is_segment = true;
}

static void add_core_sections(ELFOBJ *eo) {
	const reginfo_t *regs = core_reginfo (eo);
	if (eo->ehdr.e_type != ET_CORE || !eo->phdr) {
		return;
	}
	ut32 first_tid = 0, tid = 0;
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type != PT_NOTE) {
			continue;
		}
		ut64 offset = 0, desc;
		Elf_(Nhdr) note;
		while (read_core_note (eo, p, &offset, &note, &desc)) {
			const char *name;
			ut64 size = note.n_descsz;
			// A signal descriptor can be present without any thread notes.
			// Do not attribute it to the most recently seen PRSTATUS.
			const bool signal_info = note.n_type == NT_SIGINFO;
			switch (note.n_type) {
			case NT_SIGINFO:
				if (size < 12) { // signo, errno and code
					continue;
				}
				name = ".note.siginfo";
				break;
			case NT_PRSTATUS:
				tid = 0;
				if (!regs || size < regs->regoffset + regs->regsize) {
					continue;
				}
				tid = r_buf_read_ble32_at (eo->b, desc + (regs->regoffset == 112? 32: 24), eo->endian);
				if (!first_tid) {
					first_tid = tid;
				}
				desc += regs->regoffset;
				size = regs->regsize;
				name = ".reg";
				break;
			case NT_FPREGSET:
				name = ".reg2";
				break;
			case NT_X86_XSTATE:
				if (eo->ehdr.e_machine != EM_386 && eo->ehdr.e_machine != EM_X86_64) {
					continue;
				}
				name = ".reg-xstate";
				break;
			default:
				continue;
			}
			if ((!signal_info && !tid) || !size) {
				continue;
			}
			int alias;
			for (alias = 0; alias < (!signal_info && tid == first_tid? 2: 1); alias++) {
				RBinSection *section = RVecRBinSection_emplace_back (&eo->cached_sections);
				if (!section) {
					return;
				}
				section->name = (signal_info || alias)? strdup (name): r_str_newf ("%s/%u", name, tid);
				section->paddr = desc;
				section->vaddr = desc;
				section->size = section->vsize = size;
				section->perm = R_PERM_R;
			}
		}
	}
}

static void _cache_bin_sections(RBinFile *bf, ELFOBJ *eo, const RVecRBinElfSection *elf_bin_sections) {
	if (elf_bin_sections) {
		_store_bin_sections (eo, elf_bin_sections);
	}

	eo->inits = r_list_newf ((RListFree) free);

	bool found_load = false;
	if (eo->phdr) {
		if (!_add_sections_from_phdr (bf, eo, &found_load)) {
			return;
		}
	}

	if (RVecRBinSection_empty (&eo->cached_sections)) {
		if (!bf->size) {
			ELFOBJ *eo = bf->bo->bin_obj;
			bf->size = eo? eo->size: 0x9999;
		}
		if (!found_load) {
			RBinSection *ptr = RVecRBinSection_emplace_back (&eo->cached_sections);
			ptr->name = strdup ("uphdr");
			ptr->size = bf->size;
			ptr->vsize = bf->size;
			ptr->paddr = 0;
			ptr->vaddr = 0x10000;
			ptr->add = true;
			ptr->perm = R_PERM_RWX;
		}
	}

	add_core_sections (eo);
	_add_ehdr_section (bf, eo);
}

const RVecRBinSection* Elf_(load_sections)(RBinFile *bf, ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (bf && eo, NULL);
	if (!eo->sections_cached) {
		const RVecRBinElfSection *sections = _load_elf_sections (eo);
		RVecRBinSection_init (&eo->cached_sections);
		_cache_bin_sections (bf, eo, sections);
		eo->sections_cached = true;
	}
	return &eo->cached_sections;
}

static bool is_special_arm_symbol(ELFOBJ *eo, Elf_(Sym) *sym, const char *name) {
	R_RETURN_VAL_IF_FAIL (eo && sym && name, false);
	const char ch0 = name[0];
	const char ch1 = name[1];
	if (!ch0 || !ch1) {
		return false;
	}
	if (ch0 != '$') {
		return false;
	}
	if (ch1 == 'a' || ch1 == 't' || ch1 == 'd' || ch1 == 'x') {
		const char ch2 = name[2];
		return (!ch2 || ch2 == '.') &&
			ELF_ST_TYPE (sym->st_info) == STT_NOTYPE &&
			ELF_ST_BIND (sym->st_info) == STB_LOCAL &&
			ELF_ST_VISIBILITY (sym->st_info) == STV_DEFAULT;
	}
	return false;
}

static bool is_special_symbol(ELFOBJ *eo, Elf_(Sym) *sym, const char *name) {
	switch (eo->ehdr.e_machine) {
	case EM_ARM:
	case EM_AARCH64:
		return is_special_arm_symbol (eo, sym, name);
	default:
		return false;
	}
}

static const char *bind2str(Elf_(Sym) *sym) {
	switch (ELF_ST_BIND (sym->st_info)) {
	case STB_LOCAL:  return R_BIN_BIND_LOCAL_STR;
	case STB_GLOBAL: return R_BIN_BIND_GLOBAL_STR;
	case STB_WEAK:   return R_BIN_BIND_WEAK_STR;
	case STB_NUM:    return R_BIN_BIND_NUM_STR;
	case STB_LOOS:   return R_BIN_BIND_LOOS_STR;
	case STB_HIOS:   return R_BIN_BIND_HIOS_STR;
	case STB_LOPROC: return R_BIN_BIND_LOPROC_STR;
	case STB_HIPROC: return R_BIN_BIND_HIPROC_STR;
	default:         return R_BIN_BIND_UNKNOWN_STR;
	}
}

static const char *type2str(ELFOBJ *eo, struct r_bin_elf_symbol_t *ret, Elf_(Sym) *sym) {
	if (eo && ret && is_special_symbol (eo, sym, ret->name)) {
		return R_BIN_TYPE_SPECIAL_SYM_STR;
	}
	switch (ELF_ST_TYPE (sym->st_info)) {
	case STT_NOTYPE: return R_BIN_TYPE_NOTYPE_STR;
	case STT_OBJECT: return R_BIN_TYPE_OBJECT_STR;
	case STT_FUNC: return R_BIN_TYPE_FUNC_STR;
	case STT_SECTION: return R_BIN_TYPE_SECTION_STR;
	case STT_FILE: return R_BIN_TYPE_FILE_STR;
	case STT_COMMON: return R_BIN_TYPE_COMMON_STR;
	case STT_TLS: return R_BIN_TYPE_TLS_STR;
	case STT_NUM: return R_BIN_TYPE_NUM_STR;
	case STT_LOOS: return R_BIN_TYPE_LOOS_STR;
	case STT_HIOS: return R_BIN_TYPE_HIOS_STR;
	case STT_LOPROC: return R_BIN_TYPE_LOPROC_STR;
	case STT_HIPROC: return R_BIN_TYPE_HIPROC_STR;
	default: return R_BIN_TYPE_UNKNOWN_STR;
	}
}

static void fill_symbol_bind_and_type(ELFOBJ *eo, struct r_bin_elf_symbol_t *ret, Elf_(Sym) *sym) {
	ret->bind = bind2str (sym);
	ret->type = type2str (eo, ret, sym);
}

// a symtab without an exact size ends at the first entry with an unknown bind or type
static bool is_invalid_dynsym(Elf_(Sym) *sym) {
	return !strcmp (bind2str (sym), R_BIN_BIND_UNKNOWN_STR) ||
		!strcmp (type2str (NULL, NULL, sym), R_BIN_TYPE_UNKNOWN_STR);
}

// a defined global or weak dynamic symbol, which a dynamic linker can bind to
static bool is_dynamic_export(const Elf_(Sym) *sym) {
	const int bind = ELF_ST_BIND (sym->st_info);
	const int type = ELF_ST_TYPE (sym->st_info);
	const bool global = bind == STB_GLOBAL || bind == STB_WEAK || bind == STB_GNU_UNIQUE;
	return global && sym->st_shndx != SHN_UNDEF && type != STT_SECTION && type != STT_FILE;
}

static bool read_dynsym(ELFOBJ *eo, ut64 at, Elf_(Sym) *sym) {
	ut8 s[sizeof (Elf_(Sym))] = {0};
	if (r_buf_read_at (eo->b, at, s, sizeof (Elf_(Sym))) < 1) {
		return false;
	}
	int j = 0;
#if R_BIN_ELF64
	sym->st_name = READ32 (s, j);
	sym->st_info = READ8 (s, j);
	sym->st_other = READ8 (s, j);
	sym->st_shndx = READ16 (s, j);
	sym->st_value = READ64 (s, j);
	sym->st_size = READ64 (s, j);
#else
	sym->st_name = READ32 (s, j);
	sym->st_value = READ32 (s, j);
	sym->st_size = READ32 (s, j);
	sym->st_info = READ8 (s, j);
	sym->st_other = READ8 (s, j);
	sym->st_shndx = READ16 (s, j);
#endif
	return true;
}

typedef struct {
	int type;
	int nsym;
	int import_count;
	RVecRBinElfSymbol *ret;
	ut64 addr_sym_table;
	ut64 max_ordinal; // highest retained dynsym ordinal, 0 when none
	bool truncated; // nsym was cut by eo->limit
} ReadPhdrSymbolState;

static bool _read_symbols_from_phdr(ELFOBJ *eo, ReadPhdrSymbolState *state) {
	int type = state->type;
	RVecRBinElfSymbol *ret = state->ret; // TODO: rename to elf_symbols_vec
	ut64 addr_sym_table = state->addr_sym_table;
	int i;
	// the all-symbols walk records the export flag, and records none only when it saw the whole table
	const bool harvest = type == R_BIN_ELF_ALL_SYMBOLS;
	bool whole_table = !state->truncated;
	for (i = 1; i < state->nsym; i++) {
		Elf_(Sym) new_symbol = {0};
		if (!read_dynsym (eo, addr_sym_table + i * sizeof (Elf_(Sym)), &new_symbol)) {
			return false;
		}
		bool is_vaddr = false;
		bool is_imported = new_symbol.st_shndx == STN_UNDEF;
		ut64 tsize = 0;
		ut64 toffset = 0;
		// Zero symbol is always empty
		// Examine entry and maybe store
		if (type == R_BIN_ELF_IMPORT_SYMBOLS && is_imported) {
			if (new_symbol.st_value) {
				toffset = new_symbol.st_value;
			} else if ((toffset = Elf_(plt_get_import_addr) (eo, i)) == UT64_MAX) {
				// toffset = 0;
			}
			tsize = 16;
		} else if (type == R_BIN_ELF_ALL_SYMBOLS) {
			tsize = new_symbol.st_size;
			toffset = (ut64) new_symbol.st_value;
#if R_BIN_ELF64
			if (ELF64_ST_TYPE (new_symbol.st_info) == STT_FUNC) {
				ut64 code_addr = ppc64v1_opd_deref (eo, toffset);
				if (code_addr != UT64_MAX) {
					toffset = code_addr;
				}
			}
#endif
		} else {
			// why continue here?
			continue;
		}

		if (is_invalid_dynsym (&new_symbol)) {
			break;
		}
		if (harvest && is_dynamic_export (&new_symbol)) {
			eo->dyn_exports = R_BIN_ELF_EXPORTS_SOME;
		}

		ut64 tmp_offset = Elf_(v2p) (eo, toffset);
		if (tmp_offset == UT64_MAX) {
			tmp_offset = toffset;
			is_vaddr = true;
		}

		// get name before allocating it in the vector
		const char *symname = strtab_str (eo->strtab, eo->strtab_size, new_symbol.st_name);
		if (!symname) {
			// an entry dereferencing the strtab beyond its capacity
			// can't be a symbol, so this is the end of the table
			R_LOG_DEBUG ("Symbol name outside the strtab section");
			whole_table = false;
			break;
		}
		if (!*symname) {
#if PERMIT_UNNAMED_SYMBOLS
			symname = "unksym";
#else
			R_LOG_DEBUG ("empty symbol name");
			continue;
#endif
		}

		RBinElfSymbol *psym = RVecRBinElfSymbol_emplace_back (ret);

		memset (psym, 0, sizeof (RBinElfSymbol));
		psym->offset = tmp_offset;
		psym->size = tsize;
		r_str_ncpy (psym->name, symname, ELF_STRING_LENGTH);

		psym->ordinal = i;
		state->max_ordinal = i;
		psym->in_shdr = false;
		fill_symbol_bind_and_type (eo, psym, &new_symbol);
		psym->is_vaddr = is_vaddr;
		psym->st_shndx = new_symbol.st_shndx;
		psym->st_value = new_symbol.st_value;
		if (type == R_BIN_ELF_IMPORT_SYMBOLS && is_imported) {
			const int limit = eo->limit;
			if (limit > 0 && ++state->import_count >= limit) {
				if (!eo->shdr || !eo->shnum) {
					R_LOG_WARN ("eo.limit reached for imports");
				}
				break;
			}
		}
	}
	if (harvest && whole_table && eo->dyn_exports == R_BIN_ELF_EXPORTS_UNKNOWN) {
		eo->dyn_exports = R_BIN_ELF_EXPORTS_NONE;
	}
	return true;
}

// exact symtab entry count for the layouts that state one, 0 when none does
static ut64 get_phdr_symtab_count(ELFOBJ *eo) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (eo->ehdr.e_machine == EM_MIPS && di->dt_mips_symtabno) {
		return di->dt_mips_symtabno;
	}
	if (di->dt_hash != R_BIN_ELF_ADDR_MAX) {
		const ut64 off = Elf_(v2p) (eo, di->dt_hash);
		// sysv hash is nbucket, nchain, and nchain counts the symtab entries
		if (off != UT64_MAX && off + 8 <= eo->size) {
			return r_buf_read_ble32_at (eo->b, off + 4, eo->endian);
		}
	}
	return 0;
}

static ut64 get_phdr_symtab_upper_bound(ELFOBJ *eo, ut64 addr_sym_table) {
	ut64 bound = eo->size;
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	// with no exact count the symtab ends where the next table starts
	const ut64 vsym = eo->version_info[DT_VERSIONTAGIDX (DT_VERSYM)];
	const Elf_(Addr) table_vaddrs[] = {
		di->dt_strtab, di->dt_gnu_hash, di->dt_hash,
		vsym? (Elf_(Addr))vsym: R_BIN_ELF_ADDR_MAX
	};
	size_t t;
	for (t = 0; t < R_ARRAY_SIZE (table_vaddrs); t++) {
		if (table_vaddrs[t] == R_BIN_ELF_ADDR_MAX) {
			continue;
		}
		const ut64 table_off = Elf_(v2p) (eo, table_vaddrs[t]);
		if (table_off != UT64_MAX && table_off > addr_sym_table) {
			bound = R_MIN (bound, table_off);
		}
	}
	if (eo->shdr && eo->shnum) {
		int i;
		for (i = 0; i < eo->shnum; i++) {
			ut64 sh_offset = eo->shdr[i].sh_offset;
			if (sh_offset > addr_sym_table) {
				bound = R_MIN (bound, sh_offset);
			}
		}
	}
	return bound;
}

// DT_SYMTAB entry count up to the next table, so no adjacent metadata decodes as symbols; 0 when unreadable
static ut64 get_phdr_symtab_nsym(ELFOBJ *eo, ut64 *addr_sym_table) {
	const RBinElfDynamicInfo *di = &eo->dyn_info;
	if (di->dt_symtab == R_BIN_ELF_ADDR_MAX) {
		return 0;
	}
	const ut64 start = Elf_(v2p) (eo, di->dt_symtab);
	if (start == UT64_MAX || start >= eo->size) {
		return 0;
	}
	const ut64 end = get_phdr_symtab_upper_bound (eo, start);
	if (end <= start) {
		return 0;
	}
	// the class fixes the entry size, a DT_SYMENT that differs is malformed
	ut64 nsym = (end - start) / sizeof (Elf_(Sym));
	const ut64 nexact = get_phdr_symtab_count (eo);
	if (nexact && nexact < nsym) {
		nsym = nexact;
	}
	*addr_sym_table = start;
	return nsym;
}

// the dynsym walk of load_symbols usually records the flag, this scan covers files it skipped
static bool has_dynamic_exports(ELFOBJ *eo) {
	if (eo->dyn_exports == R_BIN_ELF_EXPORTS_UNKNOWN) {
		ut64 start = 0;
		const ut64 nsym = get_phdr_symtab_nsym (eo, &start);
		eo->dyn_exports = R_BIN_ELF_EXPORTS_NONE;
		ut64 i;
		for (i = 1; i < nsym; i++) {
			Elf_(Sym) sym = {0};
			if (!read_dynsym (eo, start + i * sizeof (Elf_(Sym)), &sym) || is_invalid_dynsym (&sym)) {
				break;
			}
			if (is_dynamic_export (&sym)) {
				eo->dyn_exports = R_BIN_ELF_EXPORTS_SOME;
				break;
			}
		}
	}
	return eo->dyn_exports == R_BIN_ELF_EXPORTS_SOME;
}

static RVecRBinElfSymbol* load_symbols_from_phdr(ELFOBJ *eo, int type) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	if (!eo->phdr || !eo->phnum) {
		return NULL;
	}
	ut64 addr_sym_table = 0;
	const ut64 nsym_table = get_phdr_symtab_nsym (eo, &addr_sym_table);
	if (nsym_table < 1 || nsym_table > ST32_MAX) {
		return NULL;
	}
	int nsym = (int)nsym_table;
	ut32 size = 0;
	if (!UT32_MUL (&size, nsym, sizeof (Elf_ (Sym)))) {
		return NULL;
	}
	if (size < 1 || addr_sym_table > eo->size || addr_sym_table + size > eo->size || nsym < 1) {
		return NULL;
	}

	// we reserve room for 4096 and grow as needed.
	// const size_t initial_capacity = 4096;
	// RVector *ret = r_vector_new (sizeof (RBinElfSymbol), NULL, NULL);
	RVecRBinElfSymbol *ret = RVecRBinElfSymbol_new ();
	if (!ret) { //  || !r_vector_reserve (ret, initial_capacity))
		return NULL;
	}

	const int limit = eo->limit;
	bool truncated = false;
	if (type != R_BIN_ELF_IMPORT_SYMBOLS && limit > 0 && nsym > limit) {
		R_LOG_WARN ("eo.limit reached for phdr symbols");
		nsym = limit;
		truncated = true;
	}
	ReadPhdrSymbolState state = { .type = type, .ret = ret, .nsym = nsym, .addr_sym_table = addr_sym_table, .max_ordinal = 0, .truncated = truncated, };
	if (!_read_symbols_from_phdr (eo, &state)) {
		RVecRBinElfSymbol_free (ret);
		return NULL;
	}
	RVecRBinElfSymbol_shrink_to_fit (ret);
	// XXX refactor this code, also allocated in another place, but this is used in other situations..
	// Ordinals are 1-based dynsym indexes, and skipped entries leave holes, so
	// size the lookup by the highest retained ordinal instead of the count.
	size_t ret_size = state.max_ordinal + 1;
	if (type == R_BIN_ELF_IMPORT_SYMBOLS && !eo->imports_by_ord_size) {
		eo->imports_by_ord = (RBinImport**) calloc (ret_size, sizeof (RBinImport*));
		if (eo->imports_by_ord) {
			eo->imports_by_ord_size = ret_size;
		}
	} else if (type == R_BIN_ELF_ALL_SYMBOLS && !eo->symbols_by_ord_size) {
		eo->symbols_by_ord = (RBinSymbol**) calloc (ret_size, sizeof (RBinSymbol*));
		if (eo->symbols_by_ord) {
			eo->symbols_by_ord_size = ret_size;
		}
	}

	return ret;
}

static int Elf_(fix_symbols)(ELFOBJ *eo, int nsym, int type, RVecRBinElfSymbol *symbols) {
	int result = -1;
	HtUP *phd_offset_map = ht_up_new0 ();
	HtUP *phd_ordinal_map = ht_up_new0 ();
	RVecRBinElfSymbol *uhsymbols = load_symbols_from_phdr (eo, type);
	if (uhsymbols) {
		RBinElfSymbol *symbol;
		R_VEC_FOREACH (symbols, symbol) {
			ht_up_insert (phd_offset_map, symbol->offset, symbol);
			ht_up_insert (phd_ordinal_map, symbol->ordinal, symbol);
		}
		R_VEC_FOREACH (uhsymbols, symbol) {
			// find match in phdr
			RBinElfSymbol *d = ht_up_find (phd_offset_map, symbol->offset, NULL);
			if (!d) {
				d = ht_up_find (phd_ordinal_map, symbol->ordinal, NULL);
			}
			if (d) {
				symbol->in_shdr = true;
				if (*symbol->name && *d->name == '$') {
					r_str_ncpy (d->name, symbol->name, ELF_STRING_LENGTH - 1);
				}
			}
		}

		int count = 0;
		R_VEC_FOREACH (uhsymbols, symbol) {
			if (!symbol->in_shdr) {
				count++;
			}
		}

		// Take those symbols that are not present in the shdr but are present in phdr
		// This should only should happen with fucked up binaries
		if (count > 0) {
			// what happens if a shdr says it has only one symbol? we should look anyway into phdr
			if (!RVecRBinElfSymbol_reserve (symbols, nsym + count)) {
				result = -1;
				ht_up_free (phd_offset_map);
				ht_up_free (phd_ordinal_map);
				RVecRBinElfSymbol_free (uhsymbols);
				return result;
			}
			R_VEC_FOREACH (uhsymbols, symbol) {
				if (!symbol->in_shdr) {
					RVecRBinElfSymbol_push_back (symbols, symbol);
					// memcpy (r_vector_end (symbols), symbol, sizeof (RBinElfSymbol));
					nsym++;
				}
			}
		}
	}
	result = nsym;
	ht_up_free (phd_offset_map);
	ht_up_free (phd_ordinal_map);
	RVecRBinElfSymbol_free (uhsymbols);
	return result;
}

static bool is_section_local_sym(ELFOBJ *eo, Elf_(Sym) *sym) {
	if (sym->st_name != 0) {
		return false;
	}
	if (ELF_ST_TYPE (sym->st_info) != STT_SECTION) {
		return false;
	}
	if (ELF_ST_BIND (sym->st_info) != STB_LOCAL) {
		return false;
	}
	return is_shidx_valid (eo, sym->st_shndx);
}

static bool clear_thumb_bit(ut64 *addr) {
	if (*addr != UT64_MAX && (*addr & 1)) {
		(*addr)--;
		return true;
	}
	return false;
}

static void _set_arm_thumb_bits(struct Elf_(obj_t) *eo, RBinSymbol *sym) {
	int bin_bits = Elf_(get_bits) (eo);
	const char *name = r_bin_name_tostring2 (sym->name, 'o');
	int len = strlen (name);
	if (name[0] == '$' && len >= 2 && (!name[2] || name[2] == '.')) {
		switch (name[1]) {
		case 'a' : // arm
			sym->bits = 32;
			return;
		case 't': // thumb
			sym->bits = 16;
			clear_thumb_bit (&sym->vaddr);
			clear_thumb_bit (&sym->paddr);
			return;
		case 'd': // data
			return;
		case 'x': // aarch64
			sym->bits = 64;
			return;
		default:
			break;
		}
	}
	sym->bits = bin_bits;
	if (bin_bits != 64) {
		sym->bits = 32;
		// STT_ARM_TFUNC (STT_LOPROC) indicates a Thumb function in ARM ELF
		if (sym->type && !strcmp (sym->type, R_BIN_TYPE_LOPROC_STR)) {
			sym->bits = 16;
		}
		if (is_arm_function_symbol (eo, sym->type)) {
			const bool thumb_vaddr = clear_thumb_bit (&sym->vaddr);
			const bool thumb_paddr = clear_thumb_bit (&sym->paddr);
			if (thumb_vaddr || thumb_paddr) {
				sym->bits = 16;
			}
		}
	}
}

#ifndef SHN_X86_64_LCOMMON
#define SHN_X86_64_LCOMMON 0xff02
#endif

static inline bool is_common_shndx(ELFOBJ *eo, ut16 shndx) {
	return shndx == SHN_COMMON || (eo->ehdr.e_machine == EM_X86_64 && shndx == SHN_X86_64_LCOMMON) || (eo->ehdr.e_machine == EM_MIPS && shndx == SHN_MIPS_SCOMMON);
}

static void special_kv_free(HtUPKv *kv) {
	free (kv->value);
}

static void set_special_by_ord(ELFOBJ *eo, const RBinElfSymbol *symbol) {
	const bool common = is_common_shndx (eo, symbol->st_shndx);
	if (!common && symbol->st_shndx != SHN_ABS) {
		return;
	}
	if (!eo->special_by_ord) {
		eo->special_by_ord = ht_up_new (NULL, special_kv_free, NULL);
	}
	RBinElfSpecialSym *ss = R_NEW (RBinElfSpecialSym);
	ss->value = symbol->st_value;
	ss->size = symbol->size;
	ss->common = common;
	if (!eo->special_by_ord || !ht_up_update (eo->special_by_ord, symbol->ordinal, ss)) {
		free (ss);
	}
}

// Fill sym with converted symbol data, returns true on success
static void fill_symbol(ELFOBJ *eo, RBinElfSymbol *symbol, RBinSymbol *sym) {
	ut64 paddr, vaddr;
	const ut64 baddr = Elf_(get_baddr) (eo);
	if (baddr && baddr != UT64_MAX && symbol->offset && symbol->offset != UT64_MAX) {
		if (symbol->is_vaddr && symbol->offset < baddr) {
			symbol->is_vaddr = false;
		}
	}
	if (is_common_shndx (eo, symbol->st_shndx)) {
		// gABI: a common symbol's value is its alignment; it has no address until the link allocates it
		vaddr = UT64_MAX;
		paddr = UT64_MAX;
	} else if (symbol->st_shndx == SHN_ABS) {
		// gABI: no relocation moves an absolute value; only a typed one aliasing the file keeps an offset
		vaddr = symbol->st_value;
		paddr = UT64_MAX;
		const char *type = symbol->type;
		if (type && (!strcmp (type, R_BIN_TYPE_FUNC_STR) || !strcmp (type, R_BIN_TYPE_OBJECT_STR))) {
			const ut64 offset = Elf_(v2p) (eo, vaddr);
			if (offset < eo->size) {
				paddr = offset;
			}
		}
	} else if (symbol->st_shndx != SHN_UNDEF && symbol->type && !strcmp (symbol->type, R_BIN_TYPE_TLS_STR) && !is_bin_etrel (eo)) {
		// gABI: an STT_TLS value is an offset in the TLS block, so no file offset holds it
		vaddr = symbol->st_value;
		paddr = UT64_MAX;
	} else if (symbol->is_vaddr) {
		paddr = UT64_MAX;
		vaddr = symbol->offset;
	} else {
		paddr = symbol->offset;
		ut64 va = Elf_(p2v) (eo, paddr);
		vaddr = (va != UT64_MAX) ? va : paddr;
	}
	if (is_bin_etrel (eo) && eo->shdr && is_shidx_valid (eo, symbol->st_shndx)
			&& eo->shdr[symbol->st_shndx].sh_type == SHT_NOBITS) {
		paddr = UT64_MAX;
	}
	memset (sym, 0, sizeof (RBinSymbol));
	sym->name = r_bin_name_new (symbol->name);
	sym->forwarder = "NONE";
	sym->bind = symbol->bind;
	sym->type = symbol->type;
	sym->is_imported = symbol->st_shndx == SHN_UNDEF;
	sym->paddr = paddr;
	sym->vaddr = vaddr;
	sym->attr.size = symbol->size;
	if (symbol->st_shndx == SHN_ABS) {
		sym->attr.flags |= R_BIN_ATTR_ABSOLUTE;
	} else if (symbol->type && !strcmp (symbol->type, R_BIN_TYPE_TLS_STR)) {
		sym->attr.flags |= R_BIN_ATTR_TLS;
	}
	sym->ordinal = symbol->ordinal;
	if (eo->ehdr.e_machine == EM_ARM) {
		_set_arm_thumb_bits (eo, sym);
	}
}

static RBinElfSection *getsection_byname(ELFOBJ *eo, const char *name) {
	RBinElfSection *s;
	R_VEC_FOREACH (&eo->g_sections, s) {
		if (!strcmp (s->name, name)) {
			return s;
		}
	}
	return NULL;
}

// the mini debuginfo is a stripped down copy of the file carrying it, so that file bounds its unpacked size
#define GNU_DEBUGDATA_MAXRATIO 4

static RVecRBinElfSymbol *parse_gnu_debugdata(ELFOBJ *eo, size_t *ret_size) {
	if (ret_size) {
		*ret_size = 0;
	}
	if (eo->is_debugdata || eo->debugdata_rejected) {
		return NULL;
	}
	if (!eo->sections_loaded) {
		// parse sections pls
		_load_elf_sections (eo);
	}
	RBinElfSection *section = getsection_byname (eo, ".gnu_debugdata");
	if (!section) {
		return NULL;
	}
	ut64 addr = section->offset;
	ut64 size = section->size;
	if (size < 10 || addr > eo->size || size > eo->size - addr) {
		return NULL;
	}
	ut8 *data = malloc (size + 1);
	if (!data) {
		return NULL;
	}
	if (r_buf_read_at (eo->b, addr, data, size) != size) {
		R_LOG_ERROR ("Cannot read");
		free (data);
		return NULL;
	}
	size_t osize;
	ut8 *odata = r_sys_unxz (data, size, &osize);
	if (odata && osize / GNU_DEBUGDATA_MAXRATIO > eo->size) {
		R_LOG_WARN ("Ignoring .gnu_debugdata, it unpacks to %"PFMT64u" bytes (xzbomb)", (ut64)osize);
		R_FREE (odata);
	}
	if (odata) {
		RBuffer *newelf = r_buf_new_with_pointers (odata, osize, false);
		ELFOBJ* newobj = Elf_(new_buf) (newelf, eo->user_baddr, false, false);
		RVecRBinElfSymbol *symbols = NULL;
		if (newobj) {
			newobj->limit = eo->limit;
			newobj->is_debugdata = true;
			if (Elf_(load_symbols) (newobj)) {
				symbols = newobj->g_symbols_vec;
				newobj->g_symbols_vec = NULL;
				HtSU *seen = ht_su_new0 ();
				RBinElfSymbol *symbol, *dst = symbols->_start;
				R_VEC_FOREACH (symbols, symbol) {
					// Debug ELF file offsets belong to its own section layout.
					ut64 vaddr = symbol->is_vaddr? symbol->offset: Elf_(p2v) (newobj, symbol->offset);
					if (vaddr == UT64_MAX) {
						vaddr = symbol->offset;
					}
					ut64 paddr = Elf_(v2p) (eo, vaddr);
					symbol->is_vaddr = paddr == UT64_MAX;
					symbol->offset = symbol->is_vaddr? vaddr: paddr;
					char *key = r_str_newf ("%"PFMT64x":%"PFMT64x":%d:%s:%s:%s",
						vaddr, symbol->size, symbol->st_shndx == SHN_UNDEF,
						symbol->bind, symbol->type, symbol->name);
					bool duplicate = seen && key && ht_su_find (seen, key, NULL);
					if (!duplicate) {
						if (seen && key) {
							ht_su_insert (seen, key, 1);
						}
						*dst++ = *symbol;
					}
					free (key);
				}
				symbols->_end = dst;
				ht_su_free (seen);
			}
			Elf_(free)(newobj);
		}
		if (ret_size && symbols) {
			*ret_size = RVecRBinElfSymbol_length (symbols);
		}
		r_unref (newelf);
		free (odata);
		free (data);
		return symbols;
	}
	eo->debugdata_rejected = true;
	free (data);
	return NULL;
}

static bool section_matters(ELFOBJ *eo, int i, int type, ut64 shdr_size) {
	const Elf_(Shdr) *sh = &eo->shdr[i];
	const bool is_symtab = ((type & R_BIN_ELF_SYMTAB_SYMBOLS) && (sh->sh_type == SHT_SYMTAB));
	const bool is_dyntab = ((type & R_BIN_ELF_DYNSYM_SYMBOLS) && (sh->sh_type == SHT_DYNSYM));
	if (is_symtab || is_dyntab) {
		if (sh->sh_link < 1 || (ut64)sh->sh_link * sizeof (Elf_(Shdr)) >= shdr_size) {
			// oops. fix out of range pointers
			return false;
		}
		return true;
	}
	return false;
}

static int _find_max_symbol_ordinal(const RVecRBinElfSymbol *symbols) {
	int max = 0;
	RBinElfSymbol *symbol;
	R_VEC_FOREACH (symbols, symbol) {
		int ordinal = (int) symbol->ordinal;
		if (ordinal > max) {
			max = ordinal;
		}
	}
	return max;
}

typedef struct import_info_t {
	RVecRBinElfSymbol *symbols_vec;
	size_t ret_ctr;
	size_t import_ret_ctr;
} ImportInfo;

static RVecRBinElfSymbol *_load_additional_imported_symbols(ELFOBJ *eo, ImportInfo *ii) {
	// Elf_(fix_symbols) may find additional symbols, some of which could be
	// imported symbols. Let's reserve additional space for them.
	const size_t ret_ctr = ii->ret_ctr;
	const int max_ord = _find_max_symbol_ordinal (ii->symbols_vec);
	if (max_ord < 0) {
		return NULL;
	}

	const size_t ord_size = (size_t)max_ord + 1;
	RBinImport **imports_by_ord = (RBinImport **)calloc (ord_size, sizeof (RBinImport *));
	RBinSymbol **symbols_by_ord = (RBinSymbol **)calloc (ord_size, sizeof (RBinSymbol *));
	free (eo->imports_by_ord);
	eo->imports_by_ord = imports_by_ord;
	eo->imports_by_ord_size = imports_by_ord? ord_size: 0;
	free (eo->symbols_by_ord);
	eo->symbols_by_ord = symbols_by_ord;
	eo->symbols_by_ord_size = symbols_by_ord? ord_size: 0;
	eo->symbols_by_ord_from_phdr = false;
	ht_up_free (eo->special_by_ord);
	eo->special_by_ord = NULL;
	if (ret_ctr > ii->import_ret_ctr + max_ord) {
		return NULL;
	}

	RVecRBinElfSymbol *imports = RVecRBinElfSymbol_new ();
	const size_t import_ret_ctr = ii->import_ret_ctr + max_ord - ret_ctr;
	if (!imports || !RVecRBinElfSymbol_reserve (imports, import_ret_ctr)) {
		R_LOG_DEBUG ("Cannot allocate %d symbols", max_ord);
		RVecRBinElfSymbol_free (imports);
		return NULL;
	}

	RBinElfSymbol *symbol;
	const int limit = eo->limit;
	int count = 0;
	R_VEC_FOREACH (ii->symbols_vec, symbol) {
		if (!eo->load_unnamed && r_bin_name_is_unnamed (symbol->name)) {
			continue;
		}
		RBinSymbol *isym = R_NEW0 (RBinSymbol);
		bool keep_symbol = true;
		fill_symbol (eo, symbol, isym);
		const bool can_store = symbols_by_ord && isym->ordinal < ord_size;
		if (symbol->st_shndx == SHN_UNDEF) {
			if (limit > 0 && count >= limit) {
				keep_symbol = false;
			} else {
				RVecRBinElfSymbol_push_back (imports, symbol);
				count++;
			}
		}
		if (can_store && keep_symbol) {
			const ut32 ord = isym->ordinal;
			r_bin_symbol_free (symbols_by_ord[ord]);
			symbols_by_ord[ord] = isym;
			set_special_by_ord (eo, symbol);
		} else {
			r_bin_symbol_free (isym);
		}
		if (!keep_symbol) {
			break;
		}
	}

	return imports;
}

typedef struct process_section_state_t {
	int i;
	RVecRBinElfSymbol **ret;
	size_t *const ret_ctr;
	size_t *const import_ret_ctr;
} ProcessSectionState;

static bool _process_symbols_and_imports_in_section(ELFOBJ *eo, int type, ProcessSectionState *state) {
	int i = state->i;
	size_t *const ret_ctr = state->ret_ctr;
	size_t *const import_ret_ctr = state->import_ret_ctr;

	Elf_(Shdr) *sh = &eo->shdr[i];
	if (!sh->sh_size) {
		if (!*state->ret) {
			*state->ret = RVecRBinElfSymbol_new ();
		}
		return *state->ret != NULL;
	}
	Elf_(Shdr) *strtab_section = &eo->shdr[sh->sh_link];
	if (strtab_section->sh_size > ST32_MAX || strtab_section->sh_size + 8 > eo->size) {
		R_LOG_ERROR ("size (syms strtab)");
		return false;
	}
	int nsym = (int)(sh->sh_size / sizeof (Elf_(Sym)));
	if (nsym < 1) {
		R_LOG_ERROR ("nsym < 1");
		return false;
	}

	if (strtab_section->sh_offset > eo->size || strtab_section->sh_offset + strtab_section->sh_size > eo->size) {
		R_LOG_ERROR ("invalid sh size");
		return false;
	}

	// TODO don't calloc and copy from buf, read from buf directly
	char *strtab = calloc (1, 8 + strtab_section->sh_size);
	if (!strtab) {
		R_LOG_ERROR ("malloc (syms strtab)");
		return false;
	}

	if (r_buf_read_at (eo->b, strtab_section->sh_offset, (ut8*)strtab, strtab_section->sh_size) == -1) {
		R_LOG_ERROR ("read (syms strtab)");
		free (strtab);
		return false;
	}

	// bounds check
	int newsize = 1 + sh->sh_size;
	if (newsize < 0 || newsize > eo->size) {
		R_LOG_ERROR ("invalid shdr %d size", i);
		free (strtab);
		return false;
	}

	const ut64 sh_begin = sh->sh_offset;
	const ut64 sh_end = sh_begin + sh->sh_size;
	if (sh_begin > eo->size) {
		R_LOG_ERROR ("invalid sh egin");
		free (strtab);
		return false;
	}

	if (sh_end > eo->size) {
		st64 newshsize = eo->size - sh_begin;
		nsym = (int)(newshsize / sizeof (Elf_(Sym)));
		if (nsym < 1) {
			R_LOG_ERROR ("nsym < 1 again");
			free (strtab);
			return false;
		}
	}
	const int limit = eo->limit;
	if (type != R_BIN_ELF_IMPORT_SYMBOLS && limit > 0 && nsym > limit) {
		R_LOG_WARN ("eo.limit for symbols");
		nsym = limit;
	}

	if (!(*state->ret)) {
		RVecRBinElfSymbol *ret = RVecRBinElfSymbol_new ();
		if (!ret) {
			free (strtab);
			return false;
		}
		*state->ret = ret;
	}

	RVecRBinElfSymbol *ret = *state->ret;
	ut64 len = RVecRBinElfSymbol_length (ret);
	if (!RVecRBinElfSymbol_reserve (ret, nsym + len)) {
		R_LOG_ERROR ("Cannot allocate %d symbols", (int)(nsym + len));
		free (strtab);
		return false;
	}

	int k;
	for (k = 1; k < nsym; k++) {
		int j = 0;
		ut8 s[sizeof (Elf_(Sym))] = {0};
		Elf_(Sym) sym = {0};
		ut64 toffset;
		ut64 tsize;
		ut64 sym_addr = sh->sh_offset + (k * sizeof (Elf_(Sym)));
		int r = r_buf_read_at (eo->b, sym_addr, s, sizeof (Elf_(Sym)));
		if (r < 1) {
			R_LOG_ERROR ("read (sym)");
			free (strtab);
			return false;
		}
#if R_BIN_ELF64
		sym.st_name = READ32 (s, j);
		sym.st_info = READ8 (s, j);
		sym.st_other = READ8 (s, j);
		sym.st_shndx = READ16 (s, j);
		sym.st_value = READ64 (s, j);
		sym.st_size = READ64 (s, j);
#else
		sym.st_name = READ32 (s, j);
		sym.st_value = READ32 (s, j);
		sym.st_size = READ32 (s, j);
		sym.st_info = READ8 (s, j);
		sym.st_other = READ8 (s, j);
		sym.st_shndx = READ16 (s, j);
#endif
		bool is_vaddr = false;
		bool is_imported = sym.st_shndx == STN_UNDEF;
		ut64 offset = 0;

		if (type == R_BIN_ELF_IMPORT_SYMBOLS && is_imported) {
			if (sym.st_value) {
				toffset = sym.st_value;
			} else if ((toffset = Elf_(plt_get_import_addr) (eo, k)) == UT64_MAX) {
				// toffset = 0;
			}
			tsize = 16;
		} else {
			tsize = sym.st_size;
			toffset = (ut64)sym.st_value;
#if R_BIN_ELF64
			if (ELF64_ST_TYPE (sym.st_info) == STT_FUNC) {
				ut64 code_addr = ppc64v1_opd_deref (eo, toffset);
				if (code_addr != UT64_MAX) {
					toffset = code_addr;
				}
			}
#endif
		}

		if (is_bin_etrel (eo)) {
			if (sym.st_shndx < eo->shnum) {
				offset = etrel_symbol_offset (eo, &sym);
			}
		} else {
			offset = Elf_(v2p) (eo, toffset);
			if (offset == UT64_MAX) {
				offset = toffset;
				is_vaddr = true;
			}
		}

		const char *symname = strtab_str (strtab, strtab_section->sh_size, sym.st_name);
		if (!symname) {
			R_LOG_DEBUG ("index out of strtab range (%"PFMT64d" / %"PFMT64d")",
				(ut64)sym.st_name, (ut64)strtab_section->sh_size);
			continue;
		}

		char name[ELF_STRING_LENGTH] = {0};
		if (is_section_local_sym (eo, &sym)) {
			const size_t sym_section = sym.st_shndx;
			if (eo->shstrtab) {
				size_t ss = eo->shstrtab_size;
				size_t name_off = eo->shdr[sym_section].sh_name;
				if (name_off > 0 && name_off < ss) {
					const char *shname = eo->shstrtab + name_off;
					size_t left = R_MIN (ELF_STRING_LENGTH - 1, ss - name_off);
					r_str_ncpy (name, shname, left);
				}
			} else {
				const ut64 at = strtab_section->sh_offset + eo->shdr[sym_section].sh_name;
				r_buf_read_at (eo->b, at, (ut8*)name, sizeof (name));
			}
		} else if (sym.st_name) {
			r_str_ncpy (name, symname, sizeof (name));
		}
		if (!eo->load_unnamed && r_bin_name_is_unnamed (name)) {
			continue;
		}

		RBinElfSymbol *es = RVecRBinElfSymbol_emplace_back (ret);
		memset (es, 0, sizeof (RBinElfSymbol));
		es->offset = offset;
		es->size = tsize;
		r_str_ncpy (es->name, name, ELF_STRING_LENGTH);
		if (!is_section_local_sym (eo, &sym) && sym.st_name) {
			es->type = type2str (eo, es, &sym);
		}

		es->ordinal = k;
		fill_symbol_bind_and_type (eo, es, &sym);
		es->is_vaddr = is_vaddr;
		es->st_shndx = sym.st_shndx;
		es->st_value = sym.st_value;
		(*ret_ctr)++;
		if (type == R_BIN_ELF_IMPORT_SYMBOLS && is_imported) {
			(*import_ret_ctr)++;
			if (limit > 0 && *import_ret_ctr >= limit) {
				R_LOG_WARN ("eo.limit reached for imports");
				break;
			}
		}
	}
	free (strtab);
	return true;
}

static RVecRBinElfSymbol *load_primary_symbols_from_phdr(ELFOBJ *eo, int type) {
	RVecRBinElfSymbol *ret = load_symbols_from_phdr (eo, type);
	if (ret && type == R_BIN_ELF_ALL_SYMBOLS) {
		eo->symbols_by_ord_from_phdr = true;
	}
	return ret;
}

static void load_section_symbols_by_ord(ELFOBJ *eo, RVecRBinElfSymbol *symbols, size_t start, size_t end) {
	if (start == end) {
		return;
	}
	size_t ord_size = 1;
	size_t i;
	for (i = start; i < end; i++) {
		RBinElfSymbol *symbol = RVecRBinElfSymbol_at (symbols, i);
		ord_size = R_MAX (ord_size, (size_t)symbol->ordinal + 1);
	}
	RBinSymbol **sbo = calloc (ord_size, sizeof (RBinSymbol *));
	if (!sbo) {
		return;
	}
	for (i = start; i < end; i++) {
		RBinElfSymbol *symbol = RVecRBinElfSymbol_at (symbols, i);
		if (sbo[symbol->ordinal]) {
			continue;
		}
		RBinSymbol *sym = R_NEW0 (RBinSymbol);
		fill_symbol (eo, symbol, sym);
		sbo[symbol->ordinal] = sym;
		set_special_by_ord (eo, symbol);
	}
	eo->section_symbols_by_ord = sbo;
	eo->section_symbols_by_ord_size = ord_size;
	eo->section_special_by_ord = eo->special_by_ord;
	eo->special_by_ord = NULL;
}

// reloc->sym indexes DT_SYMTAB, so a section-less dynsym takes its ordinals from the phdrs
static void load_symbols_by_ord_from_phdr(ELFOBJ *eo, RVecRBinElfSymbol *symbols, size_t symtab_start, size_t symtab_end) {
	RVecRBinElfSymbol *dynsyms = load_symbols_from_phdr (eo, R_BIN_ELF_ALL_SYMBOLS);
	if (!dynsyms) {
		return;
	}
	const size_t ord_size = (size_t)_find_max_symbol_ordinal (dynsyms) + 1;
	RBinSymbol **sbo = calloc (ord_size, sizeof (RBinSymbol *));
	if (!sbo) {
		RVecRBinElfSymbol_free (dynsyms);
		return;
	}
	load_section_symbols_by_ord (eo, symbols, symtab_start, symtab_end);
	size_t i;
	for (i = 0; i < eo->symbols_by_ord_size; i++) {
		r_bin_symbol_free (eo->symbols_by_ord[i]);
	}
	free (eo->symbols_by_ord);
	ht_up_free (eo->special_by_ord);
	eo->special_by_ord = NULL;
	eo->symbols_by_ord = sbo;
	eo->symbols_by_ord_size = ord_size;
	RBinElfSymbol *symbol;
	R_VEC_FOREACH (dynsyms, symbol) {
		if (symbol->st_shndx == SHN_UNDEF || symbol->ordinal >= ord_size || sbo[symbol->ordinal]) {
			continue;
		}
		RBinSymbol *sym = R_NEW0 (RBinSymbol);
		fill_symbol (eo, symbol, sym);
		sbo[symbol->ordinal] = sym;
		set_special_by_ord (eo, symbol);
	}
	RVecRBinElfSymbol_free (dynsyms);
}

// TODO: return RList<RBinSymbol*> .. or run a callback with that symbol constructed, so we don't have to do it twice
static RVecRBinElfSymbol *Elf_(load_symbols_from)(ELFOBJ *eo, int type) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	if (!eo->shdr || !eo->shnum) {
		R_LOG_DEBUG ("invalid section header value");
		return load_primary_symbols_from_phdr (eo, type);
	}

	ut64 shdr_size = 0;
	if (!UT64_MUL (&shdr_size, eo->shnum, sizeof (Elf_(Shdr)))) {
		R_LOG_DEBUG ("shnum mul overflow");
		return NULL;
	}
	if (shdr_size + 8 > eo->size) {
		R_LOG_DEBUG ("skipping section headers after file size");
		return NULL;
	}

	size_t import_ret_ctr = 0;
	size_t ret_ctr = 0; // amount of symbols stored in ret
	RVecRBinElfSymbol *ret = type == R_BIN_ELF_ALL_SYMBOLS? parse_gnu_debugdata (eo, &ret_ctr): NULL;
	int i;
	size_t shnum = eo->shnum;
	ut64 symtabs_size = 0;
	bool has_dynsym_section = false;
	size_t symtab_start = 0;
	size_t symtab_end = 0;
	for (i = 0; i < shnum; i++) {
		if (!section_matters (eo, i, type, shdr_size)) {
			continue;
		}
		const Elf_(Shdr) *sh = &eo->shdr[i];
		if (sh->sh_type == SHT_DYNSYM) {
			has_dynsym_section = true;
		}
		// sections do not overlap in the file, so all the symbol tables fit in it
		if (sh->sh_offset < eo->size) {
			symtabs_size += R_MIN (sh->sh_size, eo->size - sh->sh_offset);
		}
		if (symtabs_size > eo->size) {
			R_LOG_WARN ("Ignoring overlapping symbol tables");
			break;
		}
		ProcessSectionState state = {
			.i = i,
			.ret = &ret,
			.ret_ctr = &ret_ctr,
			.import_ret_ctr = &import_ret_ctr,
		};
		const size_t section_start = ret? RVecRBinElfSymbol_length (ret): 0;
		if (!_process_symbols_and_imports_in_section (eo, type, &state)) {
			R_LOG_ERROR ("failed parsing imports in section");
			RVecRBinElfSymbol_free (ret);
			return NULL;
		}
		if (sh->sh_type == SHT_SYMTAB && symtab_start == symtab_end) {
			symtab_start = section_start;
			symtab_end = RVecRBinElfSymbol_length (ret);
		}

		if (type == R_BIN_ELF_IMPORT_SYMBOLS) {
			break;
		}
	}

	if (!ret) {
		return load_primary_symbols_from_phdr (eo, type);
	}

	int nsym = Elf_(fix_symbols) (eo, ret_ctr, type, ret);
	if (nsym == -1) {
		RVecRBinElfSymbol_free (ret);
		return NULL;
	}

	if (type == R_BIN_ELF_IMPORT_SYMBOLS) {
		ImportInfo ii = {
			.symbols_vec = ret,
			.ret_ctr = ret_ctr,
			.import_ret_ctr = import_ret_ctr,
		};
		RVecRBinElfSymbol *res = _load_additional_imported_symbols (eo, &ii);
		RVecRBinElfSymbol_free (ret);
		return res;
	}
	if (type == R_BIN_ELF_ALL_SYMBOLS && !has_dynsym_section) {
		load_symbols_by_ord_from_phdr (eo, ret, symtab_start, symtab_end);
	}
	return ret;
}

bool Elf_(load_symbols)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, false);
	if (!eo->symbols_loaded) {
		eo->symbols_loaded = true;
		eo->g_symbols_vec = Elf_(load_symbols_from) (eo, R_BIN_ELF_ALL_SYMBOLS);
	}
	return eo->g_symbols_vec != NULL;
}

bool Elf_(load_imports)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, false);
	if (!eo->imports_loaded) {
		eo->imports_loaded = true;
		eo->g_imports_vec = Elf_(load_symbols_from) (eo, R_BIN_ELF_IMPORT_SYMBOLS);
	}
	return eo->g_imports_vec != NULL;
}

RVecRBinSymbol *Elf_(load_symbols_vec)(RBinFile *bf, ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (bf && eo, NULL);
	if (eo->symbols_cached) {
		return &eo->symbols_cache;
	}
	if (!Elf_(load_symbols) (eo)) {
		return NULL;
	}
	RVecRBinSymbol_init (&eo->symbols_cache);
	RVecRBinElfSymbol *elf_symbols = eo->g_symbols_vec;
	if (!RVecRBinSymbol_reserve (&eo->symbols_cache, RVecRBinElfSymbol_length (elf_symbols))) {
		return NULL;
	}
	RBinElfSymbol *symbol;
	// the phdr symbol path does not fill symbols_by_ord; its dynsym ordinals equal reloc->sym, so name defined slots here
	RBinSymbol **sbo = eo->symbols_by_ord_from_phdr? eo->symbols_by_ord: NULL;
	const size_t sbo_size = eo->symbols_by_ord_size;
	R_VEC_FOREACH (elf_symbols, symbol) {
		if (symbol->st_shndx == SHN_UNDEF) {
			continue;
		}
		if (!eo->load_unnamed && r_bin_name_is_unnamed (symbol->name)) {
			continue;
		}
		RBinSymbol sym;
		fill_symbol (eo, symbol, &sym);
		r_bin_register_symbol_language (bf, &sym);
		if (sbo && symbol->ordinal < sbo_size && !sbo[symbol->ordinal]) {
			sbo[symbol->ordinal] = r_bin_symbol_clone (&sym);
			set_special_by_ord (eo, symbol);
		}
		RVecRBinSymbol_push_back (&eo->symbols_cache, &sym);
	}
	eo->symbols_cached = true;
	return &eo->symbols_cache;
}

RVecRBinImport *Elf_(load_imports_vec)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);
	if (eo->imports_cached) {
		return &eo->imports_cache;
	}
	if (!Elf_(load_imports) (eo)) {
		return NULL;
	}
	RVecRBinImport_init (&eo->imports_cache);
	RVecRBinElfSymbol *elf_imports = eo->g_imports_vec;
	if (!RVecRBinImport_reserve (&eo->imports_cache, RVecRBinElfSymbol_length (elf_imports))) {
		return NULL;
	}
	RBinElfSymbol *is;
	R_VEC_FOREACH (elf_imports, is) {
		if (!eo->load_unnamed && r_bin_name_is_unnamed (is->name)) {
			continue;
		}
		RBinImport *imp = RVecRBinImport_emplace_back (&eo->imports_cache);
		memset (imp, 0, sizeof (RBinImport));
		imp->name = r_bin_name_new (is->name);
		imp->bind = is->bind;
		imp->type = is->type;
		imp->ordinal = is->ordinal;
		// Populate imports_by_ord directly instead of cloning later
		if (eo->imports_by_ord && is->ordinal < eo->imports_by_ord_size) {
			r_bin_import_free (eo->imports_by_ord[is->ordinal]);
			eo->imports_by_ord[is->ordinal] = r_bin_import_clone (imp);
		}
	}
	eo->imports_cached = true;
	return &eo->imports_cache;
}

RVecRBinSymbol *Elf_(load_plt_symbols_vec)(RBinFile *bf, ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (bf && eo, NULL);
	if (eo->plt_symbols_cached) {
		return &eo->plt_symbols_cache;
	}
	if (!Elf_(load_imports) (eo)) {
		return NULL;
	}
	RVecRBinSymbol_init (&eo->plt_symbols_cache);
	RVecRBinElfSymbol *elf_imports = eo->g_imports_vec;
	RBinElfSymbol *is;
	R_VEC_FOREACH (elf_imports, is) {
		if (!is->size) {
			continue;
		}
		if (!eo->load_unnamed && r_bin_name_is_unnamed (is->name)) {
			continue;
		}
		RBinSymbol sym;
		fill_symbol (eo, is, &sym);
		sym.is_imported = true;
		if (sym.paddr == 0) {
			sym.paddr = UT64_MAX;
			sym.vaddr = UT64_MAX;
		}
		if (sym.vaddr == UT32_MAX) {
			sym.paddr = 0;
			sym.vaddr = 0;
		}
		RVecRBinSymbol_push_back (&eo->plt_symbols_cache, &sym);
	}
#if R_BIN_ELF64
	Elf_(plt_ppc64v1_load_text_stubs) (bf, eo);
#endif
	eo->plt_symbols_cached = true;
	return &eo->plt_symbols_cache;
}

const RVecRBinElfField* Elf_(load_fields)(ELFOBJ *eo) {
	R_RETURN_VAL_IF_FAIL (eo, NULL);

	if (eo->fields_loaded) {
		return &eo->g_fields;
	}

	eo->fields_loaded = true;
	RVecRBinElfField_init (&eo->g_fields);

	ut64 num_fields = eo->phnum + 3;
	if (!(RVecRBinElfField_reserve (&eo->g_fields, num_fields))) {
		return NULL;
	}

	RBinElfField *new_field = RVecRBinElfField_emplace_back (&eo->g_fields);
	r_str_ncpy (new_field->name, "ehdr", ELF_STRING_LENGTH);
	new_field->offset = 0;

	new_field = RVecRBinElfField_emplace_back (&eo->g_fields);
	r_str_ncpy (new_field->name, "shoff", ELF_STRING_LENGTH);
	new_field->offset = eo->ehdr.e_shoff;

	new_field = RVecRBinElfField_emplace_back (&eo->g_fields);
	r_str_ncpy (new_field->name, "phoff", ELF_STRING_LENGTH);
	new_field->offset = eo->ehdr.e_phoff;

	size_t i;
	for (i = 0; eo->phdr && i < eo->phnum; i++) {
		new_field = RVecRBinElfField_emplace_back (&eo->g_fields);
		snprintf (new_field->name, ELF_STRING_LENGTH, "phdr_%zu", i);
		new_field->offset = eo->phdr[i].p_offset;
	}
	return &eo->g_fields;
}

void Elf_(free)(ELFOBJ* eo) {
	if (!eo) {
		return;
	}
	if (eo->imports_by_ord) {
		size_t i;
		for (i = 0; i < eo->imports_by_ord_size; i++) {
			r_bin_import_free (eo->imports_by_ord[i]);
		}
		R_FREE (eo->imports_by_ord);
	}
	if (eo->symbols_by_ord) {
		size_t i;
		for (i = 0; i < eo->symbols_by_ord_size; i++) {
			r_bin_symbol_free (eo->symbols_by_ord[i]);
		}
		free (eo->symbols_by_ord);
	}
	if (eo->section_symbols_by_ord) {
		size_t i;
		for (i = 0; i < eo->section_symbols_by_ord_size; i++) {
			r_bin_symbol_free (eo->section_symbols_by_ord[i]);
		}
		free (eo->section_symbols_by_ord);
	}
	ht_up_free (eo->section_special_by_ord);
	free (eo->osabi);
	free (eo->phdr);
	free (eo->shdr);
	free (eo->strtab);
	free (eo->shstrtab);
	free (eo->dynstr);
	RVecElfOff_fini (&eo->dyn_info.dt_needed);
	r_unref (eo->b);
	RVecRBinElfSymbol_free (eo->g_symbols_vec);
	RVecRBinElfSymbol_free (eo->g_imports_vec);
	if (eo->sections_loaded) {
		RVecRBinElfSection_fini (&eo->g_sections);
	}
	if (eo->sections_cached) {
		RVecRBinSection_fini (&eo->cached_sections);
	}
	if (eo->libs_loaded) {
		RVecRBinElfLib_fini (&eo->g_libs);
	}
	if (eo->relocs_loaded) {
		RVecRBinElfReloc_fini (&eo->g_relocs);
	}
	if (eo->fields_loaded) {
		RVecRBinElfField_fini (&eo->g_fields);
	}
	if (eo->symbols_cached) {
		RVecRBinSymbol_fini (&eo->symbols_cache);
	}
	if (eo->imports_cached) {
		RVecRBinImport_fini (&eo->imports_cache);
	}
	if (eo->plt_symbols_cached) {
		RVecRBinSymbol_fini (&eo->plt_symbols_cache);
	}
	ht_uu_free (eo->rel_cache);
	ht_uu_free (eo->ppc64_plt_stubs);
	ht_uu_free (eo->x86_pltgot_stubs);
	ht_up_free (eo->special_by_ord);
	free (eo->ppc32_thunks);
	sdb_free (eo->kv);
	r_list_free (eo->inits);
	RVecRBinTrycatch_fini (&eo->trycatch);
	free (eo);
}

ELFOBJ* Elf_(new_buf)(RBuffer *buf, ut64 baddr, bool verbose, bool inmem) {
	ELFOBJ *eo = R_NEW0 (ELFOBJ);
	RVecRBinTrycatch_init (&eo->trycatch);
	eo->kv = sdb_new0 ();
	eo->size = r_buf_size (buf);
	eo->verbose = verbose;
	eo->b = r_ref (buf);
	eo->user_baddr = baddr;
	eo->inmem = inmem;
	if (!elf_init (eo)) {
		Elf_(free) (eo);
		return NULL;
	}
	return eo;
}

static int is_in_pphdr(Elf_(Phdr) *p, ut64 addr) {
	return addr >= p->p_offset && addr < p->p_offset + p->p_filesz;
}

static int is_in_vphdr(Elf_(Phdr) *p, ut64 addr) {
	return addr >= p->p_vaddr && addr < p->p_vaddr + p->p_filesz;
}

ut64 Elf_(p2v)(ELFOBJ *eo, ut64 paddr) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);
	if (eo->inmem) {
		const ut64 vaddr = paddr + eo->memory_base;
		return Elf_(v2p) (eo, vaddr) == paddr? vaddr: UT64_MAX;
	}
	if (eo->phdr) {
		// When multiple PT_LOAD segments overlap in file-offset space (UPX)
		// p_vaddr match so p2v/v2p round-trip at the real code region.
		Elf_(Phdr) *best = NULL;
		size_t i;
		for (i = 0; i < eo->phnum; i++) {
			Elf_(Phdr) *p = &eo->phdr[i];
			if (p->p_type == PT_LOAD && is_in_pphdr (p, paddr)) {
				if (!best || p->p_vaddr > best->p_vaddr) {
					best = p;
				}
			}
		}
		if (best) {
			return best->p_vaddr + paddr - best->p_offset;
		}
		return UT64_MAX;
	}
	if (is_bin_etrel (eo)) {
		return eo->baddr + paddr;
	}
	if (eo->shdr) {
		size_t i;
		for (i = 0; i < eo->shnum; i++) {
			Elf_(Shdr) *s = &eo->shdr[i];
			if ((s->sh_flags & SHF_ALLOC) && s->sh_size > 0
					&& paddr >= s->sh_offset
					&& paddr < s->sh_offset + s->sh_size) {
				return s->sh_addr + paddr - s->sh_offset;
			}
		}
	}
	return UT64_MAX;
}

ut64 Elf_(v2p)(ELFOBJ *eo, ut64 vaddr) {
	R_RETURN_VAL_IF_FAIL (eo, UT64_MAX);
	if (eo->inmem) {
		ut64 off, left;
		return backing_at (eo, vaddr, &off, &left)? off: UT64_MAX;
	}
	if (eo->phdr) {
		size_t i;
		for (i = 0; i < eo->phnum; i++) {
			Elf_(Phdr) *p = &eo->phdr[i];
			if (p->p_type == PT_LOAD && is_in_vphdr (p, vaddr)) {
				return p->p_offset + vaddr - p->p_vaddr;
			}
		}
		return UT64_MAX;
	}
	if (is_bin_etrel (eo)) {
		return vaddr - eo->baddr;
	}
	if (eo->shdr) {
		size_t i;
		for (i = 0; i < eo->shnum; i++) {
			Elf_(Shdr) *s = &eo->shdr[i];
			if ((s->sh_flags & SHF_ALLOC) && s->sh_size > 0
					&& vaddr >= s->sh_addr
					&& vaddr < s->sh_addr + s->sh_size) {
				return s->sh_offset + vaddr - s->sh_addr;
			}
		}
	}
	return UT64_MAX;
}

static bool get_nt_file_maps(ELFOBJ *eo, HtUP *maps_by_addr) {
	size_t ph;
	for (ph = 0; ph < eo->phnum; ph++) {
		Elf_(Phdr) *p = &eo->phdr[ph];
		if (p->p_type != PT_NOTE) {
			continue;
		}

		const size_t elf_nhdr_size = sizeof (Elf_(Nhdr));
		void *elf_nhdr = calloc (elf_nhdr_size, 1);
		if (!elf_nhdr) {
			return false;
		}

		ut64 offset = 0;
		bool found = false;
		const ut64 seg_size = p->p_filesz;
		while (!found) {
			if (offset + elf_nhdr_size > seg_size) {
				free (elf_nhdr);
				return false;
			}
			int ret = r_buf_read_at (eo->b, p->p_offset + offset, elf_nhdr, elf_nhdr_size);
			if (ret != elf_nhdr_size) {
				R_LOG_ERROR ("Cannot read more NOTES header from CORE");
				free (elf_nhdr);
				return false;
			}

			ut8 *nhdr = (ut8 *)elf_nhdr;
			ut32 n_descsz = round_up (r_read_ble32 (nhdr + 4, eo->endian));
			ut32 n_namesz = round_up (r_read_ble32 (nhdr, eo->endian));
			ut32 n_type = r_read_ble32 (nhdr + 8, eo->endian);

			// round_up can overflow to 0 for values near UT32_MAX
			if (!n_descsz || !n_namesz) {
				free (elf_nhdr);
				return false;
			}
			if (n_type == NT_FILE) {
				found = true;
				offset += elf_nhdr_size + n_namesz;
				free (elf_nhdr);
			} else {
				offset += elf_nhdr_size + n_descsz + n_namesz;
			}
		}
		ut64 i = p->p_offset + offset;
		ut64 n_maps = R_BIN_ELF_BREADWORD (eo->b, i);
		(void)R_BIN_ELF_BREADWORD (eo->b, i);

		const size_t size_of = sizeof (Elf_(Addr));
		if (n_maps > seg_size / (size_of * 3)) {
			return false;
		}
		const ut64 jump = ((size_of * 3) * n_maps) + i;
		int len_str = 0;
		while (n_maps > 0) {
			ut64 addr = R_BIN_ELF_BREADWORD (eo->b, i);
			if (addr == R_BIN_ELF_ADDR_MAX) {
				break;
			}
			char str[512] = {0};
			(void)r_buf_read_at (eo->b, jump + len_str, (ut8*)str, sizeof (str) - 1);
			str[sizeof (str) - 1] = 0; // null terminate string
			RBinMap *map = ht_up_find (maps_by_addr, addr, NULL);
			if (map) {
				free (map->file);
				map->file = strdup (str);
			}
			len_str += strlen (str) + 1;
			n_maps--;
			i += (size_of * 2);
		}
		// a core has a single NT_FILE note
		break;
	}

	return true;
}

static void r_bin_elf_map_free(RBinMap *map) {
	if (map) {
		free (map->file);
		free (map);
	}
}

RList *Elf_(get_maps)(ELFOBJ *eo) {
	if (!eo->phdr) {
		return NULL;
	}

	RList *maps = r_list_newf ((RListFree)r_bin_elf_map_free);
	HtUP *maps_by_addr = ht_up_new0 ();
	size_t ph_num = eo->phnum; //Skip PT_NOTE
	size_t ph;
	for (ph = 0; ph < ph_num; ph++) {
		Elf_(Phdr) *p = &eo->phdr[ph];
		if (p->p_type != PT_LOAD) {
			continue;
		}

		RBinMap *map = R_NEW0 (RBinMap);
		map->addr = p->p_vaddr;
		map->size = p->p_memsz;
		map->perms = p->p_flags;
		map->offset = p->p_offset;
		map->file = NULL;
		r_list_append (maps, map);
		ht_up_insert (maps_by_addr, map->addr, map);
	}

	if (!r_list_empty (maps)) {
		if (!get_nt_file_maps (eo, maps_by_addr)) {
			R_LOG_ERROR ("Could not retrieve the names of all maps from NT_FILE");
		}
	}
	ht_up_free (maps_by_addr);

	return maps;
}

char *Elf_(compiler)(ELFOBJ *eo) {
	RBinElfSection *section = get_section_by_name (eo, ".comment");
	if (!section) {
		return NULL;
	}
	// .comment holds NUL-separated strings, sometimes with padding between them
	const ut32 sz = R_MIN (section->size, 4096);
	if (sz < 1) {
		return NULL;
	}
	char *buf = malloc (sz + 1);
	if (!buf) {
		return NULL;
	}
	if (r_buf_read_at (eo->b, section->offset, (ut8*)buf, sz) != sz) {
		free (buf);
		return NULL;
	}
	buf[sz] = 0;
	RStrBuf *sb = r_strbuf_new ("");
	ut32 i = 0;
	while (i < sz) {
		char *s = buf + i;
		const size_t len = strlen (s);
		i += len + 1;
		r_str_trim (s);
		if (!*s) {
			continue;
		}
		// skip entries already emitted (linkers often repeat the same line per object)
		const char *prev = r_strbuf_get (sb);
		const char *hit = strstr (prev, s);
		const size_t slen = strlen (s);
		if (hit && (hit == prev || hit[-1] == ' ') && (!hit[slen] || hit[slen] == ' ')) {
			continue;
		}
		if (r_strbuf_length (sb) > 0) {
			r_strbuf_append (sb, " ");
		}
		r_strbuf_append (sb, s);
	}
	free (buf);
	char *str = r_strbuf_drain (sb);
	if (!*str) {
		free (str);
		return NULL;
	}
	char *res = r_str_escape (str);
	free (str);
	return res;
}

bool Elf_(is_executable)(ELFOBJ *eo) {
	const int t = eo->ehdr.e_type;
	return t == ET_EXEC || t == ET_DYN;
}

typedef struct {
	bool got;
	ut64 got_min;
	ut64 got_max;
	ut64 got_va;
	bool plt;
	ut64 plt_min;
	ut64 plt_max;
	ut64 plt_va;
} GotPltBounds;

static bool is_important(RBinElfReloc *reloc) {
	switch (reloc->type) {
	case 21:
	case 22:
	case 28: // R_ARM_CALL
	case 1026:
		return true;
	}
	// ignored
	switch (reloc->type) {
	case 7:
		return false;
	}

	R_LOG_DEBUG ("Reloc type %d not used for imports", reloc->type);
	return false;
}

static bool reloc_fill_local_address(ELFOBJ *eo) {
	RBinElfReloc *reloc;
	GotPltBounds ri = {0};
	RBinElfSection *s;

	// find got/plt section bounadries
	R_VEC_FOREACH (&eo->g_sections, s) {
		if (!strcmp (s->name, ".got")) {
			ri.got = true;
			ri.got_min = s->offset;
			ri.got_max = s->offset + s->size;
			ri.got_va = s->rva;
		}
		if (!strcmp (s->name, ".plt")) {
			ri.plt_min = s->offset;
			ri.plt_max = s->offset + s->size;
			ri.plt_va = s->rva;
			ri.plt = true;
		}
		if (ri.got && ri.plt) {
			break;
		}
	}
	if (!ri.got || !ri.plt) {
		return false;
	}
	ut64 baddr = eo->user_baddr; // 0x10000;
	if (baddr == UT64_MAX) {
		baddr = eo->baddr;
	}
	int index = -2;
	// resolve got and plt
	R_VEC_FOREACH (&eo->g_relocs, reloc) {
		const ut64 raddr = reloc->offset;
		if (raddr < ri.got_min || raddr >= ri.got_max) {
			continue;
		}
		ut64 rvaddr = reloc->offset; // rva (eo, reloc->offset, reloc->rva);
		ut64 pltptr = UT64_MAX; // relocated buf tells the section to look at
#if R_BIN_ELF64
		pltptr = r_buf_read_ble64_at (eo->b, rvaddr, eo->endian);
#else
		pltptr = r_buf_read_ble32_at (eo->b, rvaddr, eo->endian);
#endif
		if (pltptr == UT64_MAX) {
			continue;
		}
		bool ismagic = is_important (reloc);
		if (ismagic) {
			// text goes after the plt. so its possible that some symbols are pointed locally, thats all lsym is about
			if (pltptr > baddr) {
				pltptr -= baddr;
			}
			if (pltptr >= ri.plt_min && pltptr < ri.plt_max) {
#if 0
				ut64 saddr = reloc->rva - ri.got_va;
				if ((int)saddr < 4) {
					index = 0;
					continue;
				} else {
					index = (saddr / 4) - 4;
				}
#else
				index++;
#endif
				// TODO: if (reloc->type == 22) { // on arm!  // extra check of bounds
				ut64 naddr = baddr + pltptr + (index * 12) + 0x20;
				if (reloc->type == 1026) {
					naddr = baddr + pltptr + (index * 16) + 64 - 16;
				}
				if (naddr != UT64_MAX) {
					// this thing registers an 'rsym.${importname}' as a flag when loading the relocs from core/cbin.c
					reloc->laddr = naddr;
				} else {
					R_LOG_DEBUG ("Cannot resolve reloc reference");
				}
			}
		}
	}
	return true;
}

static void sdb_init_dtypes(ELFOBJ *eo) {
	sdb_set (eo->kv, "elf_type.cparse",
		"enum elf_type {"
			"ET_NONE=0,"
			"ET_REL=1,"
			"ET_EXEC=2,"
			"ET_DYN=3,"
			"ET_CORE=4,"
			"ET_LOOS=0xfe00,"
			"ET_HIOS=0xfeff,"
			"ET_LOPROC=0xff00,"
			"ET_HIPROC=0xffff"
		"};", 0);

	sdb_set (eo->kv, "elf_machine.cparse",
		"enum elf_machine {"
			"EM_NONE=0,"
			"EM_M32=1,"
			"EM_SPARC=2,"
			"EM_386=3,"
			"EM_68K=4,"
			"EM_88K=5,"
			"EM_IAMCU=6,"
			"EM_860=7,"
			"EM_MIPS=8,"
			"EM_S370=9,"
			"EM_MIPS_RS3_LE=10,"
			"EM_RS6000=11,"
			"EM_PARISC=15,"
			"EM_nCUBE=16,"
			"EM_VPP500=17,"
			"EM_SPARC32PLUS=18,"
			"EM_960=19,"
			"EM_PPC=20,"
			"EM_PPC64=21,"
			"EM_S390=22,"
			"EM_SPU=23,"
			"EM_V800=36,"
			"EM_FR20=37,"
			"EM_RH32=38,"
			"EM_RCE=39,"
			"EM_ARM=40,"
			"EM_ALPHA=41,"
			"EM_SH=42,"
			"EM_SPARCV9=43,"
			"EM_TRICORE=44,"
			"EM_ARC=45,"
			"EM_H8_300=46,"
			"EM_H8_300H=47,"
			"EM_H8S=48,"
			"EM_H8_500=49,"
			"EM_IA_64=50,"
			"EM_MIPS_X=51,"
			"EM_COLDFIRE=52,"
			"EM_68HC12=53,"
			"EM_MMA=54,"
			"EM_PCP=55,"
			"EM_NCPU=56,"
			"EM_NDR1=57,"
			"EM_STARCORE=58,"
			"EM_ME16=59,"
			"EM_ST100=60,"
			"EM_TINYJ=61,"
			"EM_X86_64=62,"
			"EM_PDSP=63,"
			"EM_PDP10=64,"
			"EM_PDP11=65,"
			"EM_FX66=66,"
			"EM_ST9PLUS=67,"
			"EM_ST7=68,"
			"EM_68HC16=69,"
			"EM_68HC11=70,"
			"EM_68HC08=71,"
			"EM_68HC05=72,"
			"EM_SVX=73,"
			"EM_ST19=74,"
			"EM_VAX=75,"
			"EM_CRIS=76,"
			"EM_JAVELIN=77,"
			"EM_FIREPATH=78,"
			"EM_ZSP=79,"
			"EM_MMIX=80,"
			"EM_HUANY=81,"
			"EM_PRISM=82,"
			"EM_AVR=83,"
			"EM_FR30=84,"
			"EM_D10V=85,"
			"EM_D30V=86,"
			"EM_V850=87,"
			"EM_M32R=88,"
			"EM_MN10300=89,"
			"EM_MN10200=90,"
			"EM_PJ=91,"
			"EM_OPENRISC=92,"
			"EM_ARC_COMPACT=93,"
			"EM_XTENSA=94,"
			"EM_VIDEOCORE=95,"
			"EM_TMM_GPP=96,"
			"EM_NS32K=97,"
			"EM_TPC=98,"
			"EM_SNP1K=99,"
			"EM_ST200=100,"
			"EM_IP2K=101,"
			"EM_MAX=102,"
			"EM_CR=103,"
			"EM_F2MC16=104,"
			"EM_MSP430=105,"
			"EM_BLACKFIN=106,"
			"EM_SE_C33=107,"
			"EM_SEP=108,"
			"EM_ARCA=109,"
			"EM_UNICORE=110,"
			"EM_EXCESS=111,"
			"EM_DXP=112,"
			"EM_ALTERA_NIOS2=113,"
			"EM_CRX=114,"
			"EM_XGATE=115,"
			"EM_C166=116,"
			"EM_M16C=117,"
			"EM_DSPIC30F=118,"
			"EM_CE=119,"
			"EM_M32C=120,"
			"EM_TSK3000=131,"
			"EM_RS08=132,"
			"EM_SHARC=133,"
			"EM_ECOG2=134,"
			"EM_SCORE7=135,"
			"EM_DSP24=136,"
			"EM_VIDEOCORE3=137,"
			"EM_LATTICEMICO32=138,"
			"EM_SE_C17=139,"
			"EM_TI_C6000=140,"
			"EM_TI_C2000=141,"
			"EM_TI_C5500=142,"
			"EM_TI_ARP32=143,"
			"EM_TI_PRU=144,"
			"EM_MMDSP_PLUS=160,"
			"EM_CYPRESS_M8C=161,"
			"EM_R32C=162,"
			"EM_TRIMEDIA=163,"
			"EM_QDSP6=164,"
			"EM_8051=165,"
			"EM_STXP7X=166,"
			"EM_NDS32=167,"
			"EM_ECOG1X=168,"
			"EM_MAXQ30=169,"
			"EM_XIMO16=170,"
			"EM_MANIK=171,"
			"EM_CRAYNV2=172,"
			"EM_RX=173,"
			"EM_METAG=174,"
			"EM_MCST_ELBRUS=175,"
			"EM_ECOG16=176,"
			"EM_CR16=177,"
			"EM_ETPU=178,"
			"EM_SLE9X=179,"
			"EM_L10M=180,"
			"EM_K10M=181,"
			"EM_AARCH64=183,"
			"EM_AVR32=185,"
			"EM_STM8=186,"
			"EM_TILE64=187,"
			"EM_TILEPRO=188,"
			"EM_CUDA=190,"
			"EM_TILEGX=191,"
			"EM_CLOUDSHIELD=192,"
			"EM_COREA_1ST=193,"
			"EM_COREA_2ND=194,"
			"EM_ARC_COMPACT2=195,"
			"EM_OPEN8=196,"
			"EM_RL78=197,"
			"EM_VIDEOCORE5=198,"
			"EM_78KOR=199,"
			"EM_56800EX=200,"
			"EM_BA1=201,"
			"EM_BA2=202,"
			"EM_XCORE=203,"
			"EM_MCHP_PIC=204,"
			"EM_INTEL205=205,"
			"EM_INTEL206=206,"
			"EM_INTEL207=207,"
			"EM_INTEL208=208,"
			"EM_INTEL209=209,"
			"EM_KM32=210,"
			"EM_KMX32=211,"
			"EM_KMX16=212,"
			"EM_KMX8=213,"
			"EM_KVARC=214,"
			"EM_CDP=215,"
			"EM_COGE=216,"
			"EM_COOL=217,"
			"EM_NORC=218,"
			"EM_CSR_KALIMBA=219,"
			"EM_AMDGPU=224,"
			"EM_RISCV=243,"
			"EM_LANAI=244,"
			"EM_BPF=247,"
			"EM_SBPF=263,"
			"EM_CSKY=252,"
			"EM_KVX=256,"
			"EM_LOONGARCH=258"
		"}", 0);

	sdb_set (eo->kv, "elf_class.cparse",
		"enum elf_class {"
			"ELFCLASSNONE=0,"
			"ELFCLASS32=1,"
			"ELFCLASS64=2"
		"};", 0);

	sdb_set (eo->kv, "elf_data.cparse",
		"enum elf_data {"
			"ELFDATANONE=0,"
			"ELFDATA2LSB=1,"
			"ELFDATA2MSB=2"
		"};", 0);

	sdb_set (eo->kv, "elf_hdr_version.cparse",
		"enum elf_hdr_version {"
			"EV_NONE=0,"
			"EV_CURRENT=1"
		"};", 0);

	sdb_set (eo->kv, "elf_obj_version.cparse",
		"enum elf_obj_version {"
			"EV_NONE=0,"
			"EV_CURRENT=1"
		"};", 0);
}

static void sdb_init_fmt(ELFOBJ *eo) {
	sdb_set (eo->kv, "elf_ident.format", "[4]z[1]E[1]E[1]E.::"
			" magic (elf_class)class (elf_data)data (elf_hdr_version)version", 0);

#if R_BIN_ELF64
	sdb_set (eo->kv, "elf_header.format", "?[2]E[2]E[4]EqqqxN2N2N2N2N2N2"
			" (elf_ident)ident (elf_type)type (elf_machine)machine (elf_obj_version)version"
			" entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx", 0);
#else
	sdb_set (eo->kv, "elf_header.format", "?[2]E[2]E[4]ExxxxN2N2N2N2N2N2"
			" (elf_ident)ident (elf_type)type (elf_machine)machine (elf_obj_version)version"
			" entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx", 0);
#endif
}

static void sdb_init_const(ELFOBJ *eo) {
	sdb_init_dtypes (eo);
	sdb_init_fmt (eo);
}

#include "gres.c"
