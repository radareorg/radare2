/* radare2 - MIT - Copyright 2026 - codebyangelo */

#ifndef R2_BIN_GO_H
#define R2_BIN_GO_H

#include <r_bin.h>

typedef struct r_bin_go_loader_t {
	RBinFile *bf;
	const RVecRBinSection *sections;
	void *user;
	bool scan_data_sections; // true for PE where buildinfo/pclntab live inside .rdata/.data
	bool big_endian;
	// Optional virtual-to-physical resolver; if NULL, falls back to section vaddr/paddr lookup.
	ut64 (*v2p)(void *user, ut64 va);
} RBinGoLoader;

R_IPI bool r_bin_go_load_buildinfo(RBinGoLoader *ld, RBinInfo *info);
R_IPI bool r_bin_go_load_symbols(RBinGoLoader *ld, RVecRBinSymbol *symbols);
R_IPI R_OWNED char *r_bin_go_cmd(RBinFile *bf, const char *input);

#endif
