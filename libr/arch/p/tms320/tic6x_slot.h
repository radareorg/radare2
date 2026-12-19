/* radare2 - GPL - Copyright 2026 */

#ifndef R_TIC6X_SLOT_H
#define R_TIC6X_SLOT_H

typedef struct {
	PJ *pj;
	const char *name;
	char unit[8];
	char predicate[4];
	bool negated;
	bool more;
	bool header;
	bool has_target;
	ut64 target;
} Tic6xSlot;

#endif
