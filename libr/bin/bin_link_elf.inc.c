/* radare - LGPL - Copyright 2026 - pancake */

#include "format/elf/elf_specs.h"

#define ELF_LE(field, value) r_write_ble (&(field), value, false, sizeof (field) * 8)

static void link_elf_phdr(Elf64_Phdr *ph, ut32 type, ut32 flags, ut64 offset, ut64 base, ut64 size, ut64 align) {
	ELF_LE (ph->p_type, type);
	ELF_LE (ph->p_flags, flags);
	ELF_LE (ph->p_offset, offset);
	ELF_LE (ph->p_vaddr, base + offset);
	ELF_LE (ph->p_paddr, base + offset);
	ELF_LE (ph->p_filesz, size);
	ELF_LE (ph->p_memsz, size);
	ELF_LE (ph->p_align, align);
}

static void link_elf_dyn(Elf64_Dyn *dyn, ut64 tag, ut64 value) {
	ELF_LE (dyn->d_tag, tag);
	ELF_LE (dyn->d_un.d_val, value);
}

static RBuffer *link_elf64(const RBinCreateOptions *opt, const RList *libraries, const RList *imports) {
	const bool arm = !strcmp (opt->arch, "arm");
	if (!arm && strcmp (opt->arch, "x86")) {
		R_LOG_ERROR ("ELF64 imports require x86 or ARM64");
		return NULL;
	}
	const ut64 page = 4096;
	const ut64 text = page;
	const ut64 data = text + (R_ROUND ((ut64)opt->codelen, page));
	const ut64 base = 0x400000;
	const ut32 library_count = r_list_length (libraries);
	const ut32 import_count = r_list_length (imports);
	RStrBuf strings = {0};
	RListIter *iter;
	const char *name;
	const RBinLinkImport *import;
	bool ok = r_strbuf_append_n (&strings, "", 1);
	r_list_foreach (libraries, iter, name) {
		ok = ok && r_strbuf_append_n (&strings, name, strlen (name) + 1);
	}
	r_list_foreach (imports, iter, import) {
		if (import->offset < data - text || opt->datalen < 8
				|| import->offset - (data - text) > (ut64)opt->datalen - 8) {
			R_LOG_ERROR ("Import '%s' needs a pointer slot in .data", import->name);
			ok = false;
			break;
		}
		ok = ok && r_strbuf_append_n (&strings, import->name, strlen (import->name) + 1);
	}
	const ut64 dynstr = data + opt->datalen;
	const ut64 dynsym = R_ROUND (dynstr + r_strbuf_length (&strings), 8);
	const ut64 hash = dynsym + ((ut64)import_count + 1) * sizeof (Elf64_Sym);
	const ut64 rela = R_ROUND (hash + ((ut64)import_count + 4) * 4, 8);
	const ut64 relasz = (ut64)import_count * sizeof (Elf64_Rela);
	const ut64 dynamic = rela + relasz;
	const ut64 dynsz = ((ut64)library_count + 9) * sizeof (Elf64_Dyn);
	const ut64 end = dynamic + dynsz;
	ut8 *image = ok && end <= UT32_MAX? calloc (1, end): NULL;
	if (!image) {
		r_strbuf_fini (&strings);
		return NULL;
	}
	memcpy (image + text, opt->code, opt->codelen);
	if (opt->datalen) {
		memcpy (image + data, opt->data, opt->datalen);
	}
	memcpy (image + dynstr, r_strbuf_get (&strings), r_strbuf_length (&strings));
	Elf64_Ehdr *eh = (Elf64_Ehdr *)image;
	Elf64_Phdr *ph = (Elf64_Phdr *)(eh + 1);
	const char *interp = arm? "/lib/ld-linux-aarch64.so.1": "/lib64/ld-linux-x86-64.so.2";
	const ut64 interp_at = sizeof (*eh) + 5 * sizeof (*ph);
	const size_t interp_len = strlen (interp) + 1;
	memcpy (image + interp_at, interp, interp_len);
	memcpy (eh->e_ident, "\177ELF\2\1\1", 7);
	ELF_LE (eh->e_type, ET_EXEC);
	ELF_LE (eh->e_machine, arm? EM_AARCH64: EM_X86_64);
	ELF_LE (eh->e_version, EV_CURRENT);
	ELF_LE (eh->e_entry, base + text);
	ELF_LE (eh->e_phoff, sizeof (*eh));
	ELF_LE (eh->e_ehsize, sizeof (*eh));
	ELF_LE (eh->e_phentsize, sizeof (*ph));
	ELF_LE (eh->e_phnum, 5);
	link_elf_phdr (ph++, PT_PHDR, PF_R, sizeof (*eh), base, 5 * sizeof (*ph), 8);
	link_elf_phdr (ph++, PT_INTERP, PF_R, interp_at, base, interp_len, 1);
	link_elf_phdr (ph++, PT_LOAD, PF_R | PF_X, 0, base, data, page);
	link_elf_phdr (ph++, PT_LOAD, PF_R | PF_W, data, base, end - data, page);
	link_elf_phdr (ph, PT_DYNAMIC, PF_R | PF_W, dynamic, base, dynsz, 8);
	Elf64_Dyn *dyn = (Elf64_Dyn *)(image + dynamic);
	ut32 stridx = 1;
	r_list_foreach (libraries, iter, name) {
		link_elf_dyn (dyn++, DT_NEEDED, stridx);
		stridx += strlen (name) + 1;
	}
	link_elf_dyn (dyn++, DT_STRTAB, base + dynstr);
	link_elf_dyn (dyn++, DT_STRSZ, r_strbuf_length (&strings));
	link_elf_dyn (dyn++, DT_SYMTAB, base + dynsym);
	link_elf_dyn (dyn++, DT_SYMENT, sizeof (Elf64_Sym));
	link_elf_dyn (dyn++, DT_HASH, base + hash);
	link_elf_dyn (dyn++, DT_RELA, base + rela);
	link_elf_dyn (dyn++, DT_RELASZ, relasz);
	link_elf_dyn (dyn, DT_RELAENT, sizeof (Elf64_Rela));
	// Undefined symbols need no hash buckets. The chain count describes .dynsym.
	r_write_le32 (image + hash, 1);
	r_write_le32 (image + hash + 4, import_count + 1);
	Elf64_Sym *sym = (Elf64_Sym *)(image + dynsym) + 1;
	Elf64_Rela *rel = (Elf64_Rela *)(image + rela);
	ut32 index = 1;
	r_list_foreach (imports, iter, import) {
		ELF_LE (sym->st_name, stridx);
		sym->st_info = ELF64_ST_INFO (STB_GLOBAL, STT_NOTYPE);
		ELF_LE (rel->r_offset, base + text + import->offset);
		ELF_LE (rel->r_info, ELF64_R_INFO (index, arm? R_AARCH64_ABS64: R_X86_64_64));
		stridx += strlen (import->name) + 1;
		index++;
		sym++;
		rel++;
	}
	r_strbuf_fini (&strings);
	RBuffer *buf = r_buf_new_with_pointers (image, end, true);
	if (!buf) {
		free (image);
	}
	return buf;
}

#undef ELF_LE
