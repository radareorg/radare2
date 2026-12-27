/* 2017 - montekki - LGPL3 */

#include <r_debug.h>
#include "../bp_index.h"
#include "debug_evm.h"

typedef struct {
	RIOEvm *rio;
	RDebugBpIndex breakpoints;
} EvmSession;

static bool r_debug_evm_step(RDebug *dbg) {
	EvmSession *session = dbg->current->plugin_data;
	if (!session || session->rio->curr_op >= session->rio->ops_size) {
		return false;
	}
	session->rio->curr_op++;
	return true;
}

static RList* r_debug_evm_threads(RDebug *dbg, int pid) {
	return NULL;
}

static bool r_debug_evm_reg_read(RDebug *dbg, int type, ut8 *buf, int size) {
	EvmSession *session = dbg->current->plugin_data;
	if (!session || session->rio->curr_op >= session->rio->ops_size) {
		return false;
	}
	RIOEvm *rio = session->rio;
	((ut16*)(buf))[0] = (ut16)rio->ops[rio->curr_op].pc;
	((ut16*)(buf))[1] = (ut16)0x8fff;
	return true;
}

static RList *r_debug_evm_map_get(RDebug *dbg) {
	EvmSession *session = dbg->current->plugin_data;
	if (session && !session->rio->ops_size) {
		return NULL;
	}

	RList *list = r_list_new();
	RDebugMap *map;

	map = r_debug_map_new ("code", 0x0000, 0x7FFF, r_str_rwx("rwx"), 0);
	r_list_append (list, map);

	map = r_debug_map_new ("stack", 0x8FFF, 0xFFFF, r_str_rwx("rwx"), 0);
	r_list_append (list, map);

	map = r_debug_map_new ("memory", 0x10000, 0x1FFFF, r_str_rwx("rwx"), 0);
	r_list_append (list, map);

	return list;
}

static bool r_debug_evm_reg_write(RDebug *dbg, int type, const ut8 *buf, int size) {
	return false;
}

static bool r_debug_evm_continue(RDebug *dbg, int pid, int tid, int sig) {
	EvmSession *session = dbg->current->plugin_data;
	if (!session || session->rio->curr_op >= session->rio->ops_size) {
		return false;
	}
	RIOEvm *rio = session->rio;
	RDebugBpIndex *breakpoints = &session->breakpoints;
	if (RDebugBpIndex_empty (breakpoints)) {
		return true;
	}
	size_t i;
	for (i = rio->curr_op + 1; i < rio->ops_size; i++) {
		if (bp_index_find (breakpoints, rio->ops[i].pc, NULL)) {
			rio->curr_op = i;
			break;
		}
	}
	return true;
}

static RDebugReasonType r_debug_evm_wait(RDebug *dbg, int pid) {
	return R_DEBUG_REASON_UNKNOWN;
}

static bool r_debug_evm_fini(RDebug *dbg, RDebugPluginSession *ds) {
	EvmSession *session = ds->plugin_data;
	if (session) {
		RDebugBpIndex_fini (&session->breakpoints);
		R_FREE (ds->plugin_data);
	}
	return true;
}

static bool r_debug_evm_attach(RDebug *dbg, int pid) {
	RIODesc *d = R_UNWRAP3 (dbg, iob.io, desc);
	if (!d || !d->plugin || !d->plugin->meta.name || strcmp (d->plugin->meta.name, "evm") || !d->data) {
		return false;
	}
	EvmSession *session = dbg->current->plugin_data;
	if (session && session->rio == d->data) {
		return true;
	}
	r_debug_evm_fini (dbg, dbg->current);
	session = R_NEW0 (EvmSession);
	session->rio = d->data;
	RDebugBpIndex_init (&session->breakpoints);
	dbg->current->plugin_data = session;
	return true;
}

static bool r_debug_evm_detach(RDebug *dbg, int pid) {
	return r_debug_evm_fini (dbg, dbg->current);
}

static const char *r_debug_evm_reg_profile(RDebug *dbg, int pid) {
	return strdup (
			"=PC	pc\n"
			"=SP    sp\n"
			"gpr	pc .16 0 0\n"
			"gpr    sp .16 2 0\n"
		      );
}

static bool r_debug_evm_breakpoint(RBreakpoint *bp, RBreakpointItem *b, bool set) {
	RDebug *dbg = bp->user;
	EvmSession *session = dbg->current->plugin_data;
	if (!b || !session || !session->rio->ops_size) {
		return false;
	}
	return bp_index_update (&session->breakpoints, b->addr, set);
}

static bool r_debug_evm_kill(RDebug *dbg, int pid, int tid, int sig) {
	return true;
}

static bool r_debug_evm_select(RDebug *dbg, int pid, int tid) {
	return true;
}

static RDebugInfo* r_debug_evm_info(RDebug *dbg, const char *arg) {
	RDebugInfo *rdi = R_NEW0 (RDebugInfo);
	// meh
	return rdi;
}

static RList* r_debug_evm_frames(RDebug *dbg, ut64 at) {
	return NULL;
}

RDebugPlugin r_debug_plugin_evm = {
	.meta = {
		.name = "evm",
		.license = "LGPL-3.0-only",
		.author = "montekki",
		.desc = "evm debugger backend",
	},
	.arch = "evm",
	.bits = R_SYS_BITS_PACK2 (8, 16),
	.fini_plugin = r_debug_evm_fini,
	.step = r_debug_evm_step,
	.cont = r_debug_evm_continue,
	.attach = &r_debug_evm_attach,
	.detach = &r_debug_evm_detach,
	.threads = &r_debug_evm_threads,
	.canstep = 1,
	.wait = &r_debug_evm_wait,
	.map_get = r_debug_evm_map_get,
	.breakpoint = r_debug_evm_breakpoint,
	.reg_read = r_debug_evm_reg_read,
	.reg_write = r_debug_evm_reg_write,
	.reg_profile = (void *)r_debug_evm_reg_profile,
	.kill = &r_debug_evm_kill,
	.info = &r_debug_evm_info,
	.select = &r_debug_evm_select,
	.frames = &r_debug_evm_frames,
};

#ifndef R2_PLUGIN_INCORE
RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_DBG,
	.data = &r_debug_plugin_evm,
	.version = R2_VERSION
};
#endif
