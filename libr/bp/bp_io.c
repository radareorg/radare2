/* radare - LGPL - Copyright 2009-2018 pancake */

#include <r_bp.h>
#include <config.h>

R_API void r_bp_restore_one(RBreakpoint *bp, RBreakpointItem *b, bool set) {
	const ut8 *bytes = set? b->bbytes: b->obytes;
	if (b->hw || !bytes) {
		R_LOG_DEBUG ("hw breakpoints not yet supported");
		return;
	}
	RIOBind *iob = &bp->iob;
	if (b->obytes && b->bbytes) {
		// sync with live memory so patches written while stopped are kept
		ut8 *cur = malloc (b->size);
		if (cur && iob->read_at (iob->io, b->addr, cur, b->size) == b->size) {
			const bool installed = !memcmp (cur, b->bbytes, b->size);
			if (set && !installed) {
				memcpy (b->obytes, cur, b->size);
			}
			if (installed == set) {
				free (cur);
				return;
			}
		}
		free (cur);
	}
	iob->write_at (iob->io, b->addr, bytes, b->size);
}

/**
 * reflect all r_bp stuff in the process using dbg->bp_write or ->breakpoint
 */
R_API int r_bp_restore(RBreakpoint *bp, bool set) {
	R_RETURN_VAL_IF_FAIL (bp, false);
	return r_bp_restore_except (bp, set, UT64_MAX);
}

/**
 * reflect all r_bp stuff in the process using dbg->bp_write or ->breakpoint
 *
 * except the specified breakpoint...
 */
R_API bool r_bp_restore_except(RBreakpoint *bp, bool set, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (bp, false);
	bool rc = true;
	RListIter *iter;
	RBreakpointItem *b;

	if (set && bp->bpinmaps) {
		bp->coreb.syncDebugMaps (bp->coreb.core);
	}

	r_list_foreach (bp->bps, iter, b) {
		if (addr && b->addr == addr) {
			continue;
		}
		// Avoid restoring disabled breakpoints
		if (set && !b->enabled) {
			continue;
		}
		// Check if the breakpoint is in a valid map
		if (set && bp->bpinmaps && !r_bp_is_valid (bp, b)) {
			continue;
		}
		if (bp->breakpoint && bp->breakpoint (bp, b, set)) {
			continue;
		}

		/* write (o|b)bytes from every breakpoint in r_bp if not handled by plugin */
		r_bp_restore_one (bp, b, set);
		rc = true;
	}
	return rc;
}
