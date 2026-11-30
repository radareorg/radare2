/* radare2 - LGPL - Copyright 2026 - pancake */

#ifndef R2_CORE_CBIN_H
#define R2_CORE_CBIN_H

#include <r_core.h>

// internal API of cbin.c shared with other compilation units of libr_core
R_IPI bool bin_strings(RCore *core, PJ *pj, int mode, int va, ut64 skip, ut64 count, int type_filter);
R_IPI bool bin_raw_strings(RCore *core, PJ *pj, int mode, int va, ut64 skip, ut64 count, int type_filter);
R_IPI void bin_trycatch_flag(RCore *core, const RBinTrycatch *tc, size_t index, bool set);
R_IPI int bin_trycatch_json(PJ *pj, RBinFile *bf, ut64 source);
R_IPI bool bin_pdb_info(RCore *core, const char *file, PJ *pj, int mode, bool require_match);

static inline bool class_member_preserves_vaddr(const RBinAttr *attr, ut64 vaddr) {
	return (attr->flags & R_BIN_ATTR_FIXED_VADDR) || (attr->kind == R_BIN_FIELD_KIND_PROPERTY && !vaddr);
}

#endif
