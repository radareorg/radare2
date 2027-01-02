/* radare - LGPL - Copyright 2024-2026 - pancake */

#include "r_core.h"

#ifndef R2_CORE_PRIV_H
#define R2_CORE_PRIV_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	void (*cb)(const RAGraph *graph, void *user);
	void *user;
} RCoreGraphCapture;

typedef struct r_core_file_open_t {
	RIODesc *first;
	RList *pending;
	struct r_core_file_open_t *prev;
} RCoreFileOpen;

typedef struct r_core_priv_t {
#if R2__UNIX__ && !__wasi__
	bool signals_enabled;
#if HAVE_SIGACTION
	struct sigaction old_usr1, old_usr2;
#else
	void (*old_usr1)(int);
	void (*old_usr2)(int);
#endif
#endif
	// arch cache
	int old_bits;
	char *old_arch;
	int base_bits; // asm.bits replaced by a hint or section, 0 when none is applied
	const char *saved_cc; // interned default before a binary selected its own convention
	// rtr
	RSocket *s;
	RThread *httpthread;
	RThread *rapthread;
	const char *listenport;
	char *errmsg_tmpfile; // fifo that replaces stderr after ===errmsg
	int errmsg_fd;
	int errmsg_stderr; // original stderr, restored by ===-errmsg
	bool regnums;
	bool tags_loaded;
	bool autocomplete_loaded;
	RDebugSession *debug_replay_session;
	HtUP *debug_replay;
	RList *cmdqueue;
	RThreadLock *cmdqueue_lock;
	RThreadCond *chan_idle;
	size_t chan_users;
	ut32 sandbox_grain;
	// disasm cache
	ut64 goaddr;
	char *section;
	HtPP *pdc_cache;
	int panel_pdc_rows;
	void (*panels_open)(RCore *core);
	RCoreGraphCapture *graph_capture; // borrowed while capturing graph output
	const ut64 *panel_cursor; // borrowed while rendering a panels frame
	RCoreFileOpen *opening; // nested opens across cmd.open and cmd.load
	int gadgets_running; // pg is running gadget commands
	int watchers_running; // cw is running watcher commands
	int visual_title_row;
	int visual_tabs_row;
} RCorePriv;

// Function-scoped map of block addresses to owned RStrBuf values; release with ht_up_free.
R_IPI ut32 r_core_anal_op_json_mask(RArchSession *session);
R_IPI void r_core_anal_op_detail_json(PJ *pj, RAnalOp *op, const char *opcode);
R_IPI HtUP *r_core_pdc_blocks(RCore *core, RAnalFunction *fcn);
R_VEC_TYPE_WITH_FINI (RVecDisasmOp, RAnalOp, r_anal_op_fini);

typedef struct {
	RVecDisasmOp *ops;
	bool assembly;
	bool (*on_op)(void *user, RAnal *anal, RAnalOp *op);
	void (*on_reg)(void *user, RAnal *anal, const char *name, bool write);
	void *user;
} RCoreDisasmCapture;

static inline int r_core_disasm_op_cmp(const RAnalOp *op, const void *value) {
	const ut64 addr = *(const ut64 *)value;
	return (op->addr > addr) - (op->addr < addr);
}

R_IPI void r_core_anal_update_args(RCore *core, RAnalFunction *fcn);
R_IPI R_OWNED char *r_core_anal_golang_apply(RCore *core);
typedef struct {
	RCore *core;
	RNum *num;
	ut64 at;
	RAnalOp * R_NULLABLE op;
} RCoreNumContext;

typedef struct {
	const char *spec;
	RPrint printer;
	RNum num;
	RCoreNumContext ctx;
} RCoreFormat;
// Keep format and op alive while using the returned printer.
R_IPI R_UNOWNED RPrint *core_format_init(R_OUT RCoreFormat *format, RCore *core, ut64 addr, const char *fmt, RAnalOp * R_NULLABLE op);

// Writes missing_addr only when a partial 6502 instruction fetch fails.
R_IPI bool r_core_esil_decode_op(RCore *core, RAnalOp *op, ut64 addr, ut64 * R_NULLABLE missing_addr);
R_IPI bool r_core_esil_step_op(RCore *core, RAnalOp * R_NULLABLE decoded);
R_IPI void r_core_esil_sync_addr_size(RCore *core);
R_IPI void r_core_esil_init_mem(RCore *core, RArch *arch, REsil *esil);
R_IPI REsil *r_core_esil_new(RCore *core, RArch *arch, REsilOptions *opt);

static inline ut64 core_esil_addr_mask(RConfig *config, RArch *arch) {
	const RConfigNode *node = r_config_node_get (config, "esil.addr.size");
	if (node && node->i_value) {
		return r_num_bitmask (node->i_value);
	}
	const int arch_width = r_arch_info (arch, R_ARCH_INFO_DATA_ADDR_BITS);
	return arch_width > 0? r_num_bitmask (arch_width): UT64_MAX;
}

static inline bool core_esil_at_6502_bus_end(RArchSession *session, ut64 addr) {
	return R_UNLIKELY (addr >= UT16_MAX - 2 && addr <= UT16_MAX)
		&& session && !strcmp (session->plugin->meta.name, "6502");
}

R_IPI bool isVisualDisasm(RCore *core);
R_IPI int r_core_vmark_select(RCore *core, bool delete_mark);
typedef int (*RCoreVisualDefineReadCallback)(RCore *core, const char **lines);
R_IPI void r_core_visual_define_input(RCore *core, const char *args, int distance, RCoreVisualDefineReadCallback readchar);
R_IPI R_OWNED char * R_NULLABLE r_core_get_radare2rc(void);
R_IPI void r_core_list_decompilers(RCore *core, PJ *R_NULLABLE pj, RConfigNode *R_NULLABLE node);
typedef enum {
	R_CMD_ARGS_DEFAULT = 0,
	R_CMD_ARGS_ATTACHED = 1, // Parse arguments immediately after the registered prefix.
	R_CMD_ARGS_VERBATIM = 2, // Skip decoding; subcmd.b borrows the untouched argument tail.
} RCmdArgFlags;

R_IPI bool r_cmd_register_args(RCmd *cmd, const char *name, RCmdCtxCb callback, void *user, RCmdArgFlags flags);

typedef enum {
	R_CMD_ROW_ARGS_MASK = 3, // RCmdArgFlags bits
	R_CMD_ROW_SETS_VALUE = 4, // run owns $?: successful calls leave it untouched
} RCmdRowFlags;

// One command of a statically allocated table, reached through ctx->handler_user
typedef struct r_cmd_row_t {
	const char *name; // complete command name: "ytf"
	bool (*run)(RCmdContext *ctx); // NULL delegates this prefix to plugin and legacy dispatch
	const char *usage; // argument synopsis printed after the name on usage errors
	const char * const *help; // printed on "name?"; NULL matches name in the table help
	ut8 min_args;
	ut8 max_args; // UT8_MAX for no limit
	ut8 flags; // RCmdRowFlags
} RCmdRow;

typedef struct r_cmd_table_t {
	const char * const *help;
	const RCmdRow *rows;
	size_t count;
} RCmdTable;
R_IPI bool r_cmd_handler_is_recursive(void);

struct r_core_project_t;
R_IPI void r_project_vc_close(struct r_core_project_t *p, bool save);
R_IPI void r_project_vc_commit(struct r_core_project_t *p, char *path, const char *message, const char *author);

// One trie entry dispatches every row starting with key; rows are matched by longest name
R_IPI bool r_cmd_register_table(RCmd *cmd, const char *key, const RCmdTable *table);
R_IPI RCmdResult r_cmd_call_result(RCmd *cmd, RCmdContext *parent, const char *input, bool raw);
R_IPI int r_cmd_call_context(RCmd *cmd, RCmdContext *parent, const char *input, bool raw);

#ifdef __cplusplus
}
#endif

#endif
