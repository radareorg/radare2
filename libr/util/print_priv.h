#ifndef R_PRINT_PRIVATE_H
#define R_PRINT_PRIVATE_H

#include <r_util/r_print.h>

enum { R_PRINT_IMM_COLORS = 7 };

typedef struct {
	ut8 palette[R_PRINT_IMM_COLORS];
	HtUU *assignments;
	size_t count;
	ut64 available;
	bool initialized;
} RPrintImmColors;

// The caller owns the zero-initialized state and frees its assignments after rendering.
R_API char *r_print_colorize_opcode_scoped(RPrint *print, char *p, const char *reg, const char *num, bool partial_reset, ut64 func_addr, RPrintImmColors *colors);

#endif
