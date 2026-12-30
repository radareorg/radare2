/* radare - LGPL - Copyright 2009-2026 - nibble, pancake, dso, lazula */

#define R_LOG_ORIGIN "disasm"

#include <r_core.h>
#include <r_core_priv.h>
#include <r_vec.h>
#include "../anal/signature_priv.h"
#include "../util/print_priv.h"
#include "switch.h"

#define HASRETRY 1
#define HAVE_LOCALS 1
#define DEFAULT_NARGS 4
// max bytes of referenced text shown as a comment, as pd shows with the default block size
#define DS_PTR_STRLEN 512
#define FLAG_PREFIX ";-- "

#define COLOR(ds, field)       ((ds)->show_color? (ds)->field: "")
#define COLOR_ARG(ds, field)   ((ds)->show_color && (ds)->show_color_args? (ds)->field: "")
#define COLOR_CONST(ds, color) ((ds)->show_color? Color_##color: "")
#define COLOR_RESET(ds)        COLOR_CONST (ds, RESET)

#define ds_offset(ds) ((ds)->index * (ds)->addrbytes)
#define ds_bufat(ds)  ((ds)->buf + ds_offset (ds))
#define ds_left(ds)   ((ds)->len - ds_offset (ds))

static bool isarm(RCore *core) {
	return r_str_startswith (r_config_get (core->config, "asm.arch"), "arm");
}

static const char* r_vline_a[] = {
	"|",  // LINE_VERT
	"|-", // LINE_CROSS
	"-",  // LINE_HORIZ
	":",  // LINE_UP
	",",  // LUP_CORNER
	"\\", // RDWN_CORNER
	"/",  // RUP_CORNER
	"`",  // LDWN_CORNER
	"->", // ARROW_RIGHT
	"=<", // ARROW_LEFT
};

static const char* r_vline_u[] = {
	"│", // LINE_VERT
	"├", // LINE_CROSS
	"─", // LINE_HORIZ
	"╎", // LINE_UP
	// "↑", // LINE_UP
	//"┌", // LUP_CORNER
	"┘", // LUP_CORNER
	"└", // RDWN_CORNER
	"┌", // RUP_CORNER
	"┐", // LDWN_CORNER
	">", // ARROW_RIGHT
	"<", // ARROW_LEFT
};

static const char* r_vline_uc[] = {
	"│", // LINE_VERT
	"├", // LINE_CROSS
	"─", // LINE_HORIZ
	// "↑", // LINE_UP
	"╎", // LINE_UP
	// "≀", // LINE_UP
	//"┌", // LUP_CORNER
	"╯", // LUP_CORNER
	"╰", // RDWN_CORNER
	"╭", // RUP_CORNER
	"╮", // LDWN_CORNER
	">", // ARROW_RIGHT
	"<", // ARROW_LEFT
};

#define DS_PRE_NONE         0
#define DS_PRE_EMPTY        1
#define DS_PRE_FCN_HEAD     2
#define DS_PRE_FCN_MIDDLE   3
#define DS_PRE_FCN_TAIL     4

// TODO: what about using bit shifting and enum for keys? see libr/util/bitmap.c
// the problem of this is that the fields will be more opaque to bindings, but we will earn some bits
// imho this should be moved to RAsm
typedef struct r_disasm_state_t {
	RCore *core;
	RCoreDisasmCapture *capture;
	bool capture_regs;
	bool observe_regs;
	// char str[1024];
	bool immtrim;
	bool immstr;
	bool use_esil;
	bool show_color;
	bool show_color_bytes;
	bool show_color_args;
	bool colorop;
	bool color_mnemonics;
	int acase;
	bool capitalize;
	bool show_flgoff;
	bool hasMidflag;
	bool hasMidbb;
	ut64 mid_at;
	int mid_oplen;
	int midflag_skip;
	int midbb_skip;
	int atabs;
	bool atabsonce;
	int atabsoff;
	bool decode;
	ut32 decode_mask; // computed once based on display settings
	bool pseudo;
	bool sparse;
	bool subnames;
	bool interactive;
	bool subjmp;
	bool subvar;
	bool show_lines;
	bool show_lines_jmp;
	bool show_lines_split;
	bool show_lines_ret;
	bool show_lines_call;
	bool show_lines_fcn;
	bool function_line;
	bool show_switch;
	RList *trycatches;
	bool in_try;
	bool linesright;
	int tracespace;
	int cyclespace;
	int cmtfold;
	int show_indent;
	bool show_dwarf;
	bool show_size;
	bool show_trace;
	bool show_trace_stats;
	bool show_trace_color;
	bool show_family;
	bool asm_describe;
	int linesout;
	int adistrick;
	bool asm_meta;
	bool flags_prefix;
	bool asm_xrefs_code;
	int asm_demangle;
	bool asm_instr;
	bool show_offset;
	bool show_offset_focus;
	bool show_offdec; // dupe for r_print->flags
	bool show_bbline;
	bool show_emu;
	bool pre_emu;
	bool show_emu_bb;
	bool show_anos;
	bool show_emu_str;
	bool show_emu_stroff;
	bool show_emu_strinv;
	bool show_emu_strflag;
	bool show_emu_strlea;
	bool show_emu_stack;
	bool show_emu_write;
	bool show_optype;
	bool show_emu_ssa;
	bool show_section;
	int show_section_col;
	bool show_section_perm;
	bool show_section_name;
	bool show_symbols;
	int show_symbols_col;
	int default_immbase;
	bool show_offseg;
	bool show_flags;
	bool flags_inline;
	RSpace *flagspace_ports;
	bool asm_flags_right;
	int midflags;
	bool bblined;
	bool show_bytes;
	bool show_bytes_align;
	bool show_bytes_ascii;
	bool show_bytes_asbits;
	bool show_bytes_ascmt;
	bool show_bytes_right;
	bool show_bytes_opcolor;
	bool show_reloff;
	ut32 show_reloff_to;
	bool show_comments;
	bool asm_hints;
	bool asm_hint_jmp;
	bool asm_hint_cdiv;
	bool asm_hint_call;
	bool asm_hint_call_indirect;
	bool asm_hint_lea;
	bool asm_hint_imm;
	bool asm_hint_emu;
	int  asm_hint_pos;
	ut64 emuptr;
	bool show_slow;
	Sdb *ssa;
	int cmtcol;
	bool show_calls;
	bool show_cmt_flgrefs;
	bool show_cmt_user;
	bool show_cmt_esil;
	bool show_cmt_pseudo;
	bool show_cmt_reguse;
	bool show_cmt_strings;
	bool show_cmt_invalid;
	bool show_cycles;
	bool show_refptr;
	bool show_stackptr;
	int stackFd;
	bool show_xrefs;
	bool show_cmtrefs;
	const char *show_cmtoff;
	bool show_functions;
	bool show_marks;
	bool show_asciidot;
	RStrEnc strenc;
	int cursor;
	int show_cmt_right_default;
	bool show_flag_in_bytes;
	bool show_flag_in_offset;
	int lbytes;
	int show_cmt_right;
	int pre;
	const char *ocomment; // weak pointer
	bool cmt_wrap;
	int linesopts;
	int lastfail;
	int ocols;
	int lcols;
	int nb, nbytes;
	bool show_utf8;
	int lines;
	int oplen;
	int vliw_count;
	bool show_varaccess;
	bool show_vars;
	bool show_fcnsig;
	bool hinted_line;
	int show_varsum;
	bool midbb;
	bool midcursor;
	bool show_noisy_comments;
	ut64 asm_highlight;
	RAnalSwitchOp *cursor_switch_op;
	const char *pal_hint;
	const char *pal_comment; // dupe with color_comment??
	const char *color_comment;
	const char *color_usrcmt;
	const char *color_fname;
	const char *color_floc;
	const char *color_fline;
	const char *color_flow;
	const char *color_flow2;
	const char *color_flag;
	const char *color_label;
	const char *color_offset;
	const char *color_other;
	const char *color_nop;
	const char *color_bin;
	const char *color_math;
	const char *color_btext;
	const char *color_jmp;
	const char *color_cjmp;
	const char *color_call;
	const char *color_cmp;
	const char *color_swi;
	const char *color_trap;
	const char *color_ret;
	const char *color_push;
	const char *color_pop;
	const char *color_reg;
	const char *color_num;
	const char *color_mov;
	const char *color_invalid;
	const char *color_gui_cflow;
	const char *color_gui_dataoffset;
	const char *color_gui_background;
	const char *color_gui_background2;
	const char *color_gui_border;
	const char *color_linehl;
	const char *color_var;
	const char *color_var_name;
	const char *color_var_type;
	const char *color_var_addr;
	const char *cmtoken; // ";"
	const char *font_addr;
	const char *font_asm;
	const char *font_cmt;
	const char *font_flag;
	bool pal_batch_save;
	bool pal_dirty_save;
	RPrintImmColors immediate_colors;

	RFlagItem *lastflag;
	RFlagItem *colorflag;
	char *flagcolor;
	ut64 flagcolor_from, flagcolor_next;
	RAnalHint *hint;
	RPrint *print;

	ut64 esil_old_pc;
	ut8* esil_regstate;
	int esil_regstate_size;
	bool esil_likely;
	bool offset_focus;

	int count;
	int middle;
	int indent_level;
	int indent_space;
	char *lineup;
	char *lineup_col;
	char *line;
	char *line_col, *prev_line_col;
	char *refline;
	char *refline2;
	char *comment;
	char *opstr;
	char *osl, *sl;
	int stackptr, ostackptr;
	int index, addrbytes;
	ut64 at, vat, addr, dest;
	int tries;
	bool count_bytes;
	char chref;
	RAnalOp asmop;
	RAnalOp analop;
	RAnalFunction *fcn;
	RAnalFunction *pdf;
	RAnalFunction *_bbget_fcn;
	RAnalBlock *_bbget_bb;
	int _bbget_op;
	const ut8 *buf;
	ut8 *saved_block;
	ut32 saved_blocksize;
	int len;
	int maxrefs;
	int foldxrefs;
	char *prev_ins;
	bool prev_ins_eq;
	int prev_ins_count;
	bool show_nodup;
	bool has_description;
	// caches
	char *_tabsbuf;
	int _tabsoff;
	bool dwarfFile;
	bool dwarfAbspath;
	bool showpayloads;
	bool showrelocs;
	int cmtcount;
	bool asm_anal;
	ut64 printed_str_addr;
	ut64 printed_flag_addr;
	ut64 min_ref_addr;

	PJ *pj; // not null if printing json
	size_t buf_line_begin;
	const char *strip;
	int maxflags;
	int asm_types;
	RFlagItem sfi;
	char *hint_syntax;
	// ugly ones but at least not globals
	ut64 emustack_min;
	ut64 emustack_max;
	int skiplines; // for smooth scrolling in visual disasm
} RDisasmState;

static void ds_setup_print_pre(RDisasmState *ds, bool tail, bool middle);
static void ds_setup_pre(RDisasmState *ds, bool tail, bool middle);
static void ds_print_pre(RDisasmState *ds, bool fcnline);
static void ds_pre_line(RDisasmState *ds);
static void ds_begin_line(RDisasmState *ds);
static void ds_newline(RDisasmState *ds);
static void ds_begin_cont(RDisasmState *ds);
static void ds_print_esil_anal(RDisasmState *ds);
static void ds_reflines_init(RDisasmState *ds);
static void ds_align_comment(RDisasmState *ds);
static RDisasmState * ds_init(RCore *core, bool for_json);
static void ds_build_op_str(RDisasmState *ds, bool print_color);
static void ds_print_bytes(RDisasmState *ds);
static char *ds_getstring(RDisasmState *ds, const char *str, int len, const char **prefix);
static void ds_pre_xrefs(RDisasmState *ds, bool no_fcnlines);
static void ds_show_xrefs(RDisasmState *ds);
static void ds_show_anos(RDisasmState *ds);
static void ds_atabs_option(RDisasmState *ds);
static void ds_show_functions(RDisasmState *ds);
static void ds_control_flow_comments(RDisasmState *ds);
static void ds_adistrick_comments(RDisasmState *ds);

// TODO: if those two functions do the same should be unified
static void ds_print_comments_right(RDisasmState *ds);
static void ds_show_comments_right(RDisasmState *ds);

static bool ds_show_flags(RDisasmState *ds, bool overlapped);
static void ds_update_ref_lines(RDisasmState *ds);
static int ds_disassemble(RDisasmState *ds, ut8 *buf, int len);
static void ds_print_lines_right(RDisasmState *ds);
static void ds_print_lines_split (RDisasmState *ds);
static void ds_print_lines_left(RDisasmState *ds);
static void ds_print_cycles(RDisasmState *ds);
static void ds_print_family(RDisasmState *ds);
static void ds_print_stackptr(RDisasmState *ds);
static void ds_print_offset(RDisasmState *ds);
static void ds_print_op_size(RDisasmState *ds);
static void ds_print_trace(RDisasmState *ds);
static void ds_print_opstr(RDisasmState *ds);
static void ds_print_color_reset(RDisasmState *ds);
static int ds_print_middle(RDisasmState *ds, int ret);
static bool ds_print_labels(RDisasmState *ds, RAnalFunction *f);
static void ds_print_sysregs(RDisasmState *ds);
static void ds_print_fcn_name(RDisasmState *ds);
static void ds_print_as_string(RDisasmState *ds);
static bool ds_print_core_vmode(RDisasmState *ds, int pos);
static void ds_print_dwarf(RDisasmState *ds);
static void ds_print_asmop_payload(RDisasmState *ds, const ut8 *buf);
static char *ds_esc_str(RDisasmState *ds, const char *str, int len, const char **prefix_out, bool is_comment);
static void ds_print_ptr(RDisasmState *ds, int len, int idx);
static void ds_print_demangled(RDisasmState *ds);
static void ds_print_str(RDisasmState *ds, const char *str, int len, ut64 refaddr);
static char *ds_sub_jumps(RDisasmState *ds, const char *str);
static void ds_start_line_highlight(RDisasmState *ds);
static void ds_end_line_highlight(RDisasmState *ds);
static bool line_highlighted(RDisasmState *ds);
static int ds_print_shortcut(RDisasmState *ds, ut64 addr, int pos);

R_API ut64 r_core_pava(RCore *core, ut64 addr) {
	if (core->print->pava) {
		RIOMap *map = r_io_map_get_paddr (core->io, addr);
		if (map) {
			const ut64 base = r_io_map_begin (map);
			return base + (addr - map->delta);
		}
	}
	return addr;
}

static RAnalFunction *fcnIn(RDisasmState *ds, ut64 at, int type) {
	if (ds->fcn && r_anal_function_contains (ds->fcn, at)) {
		return ds->fcn;
	}
	return r_anal_get_fcn_in (ds->core->anal, at, type);
}

static RAnalBlock *ds_bbat(RDisasmState *ds, RAnalFunction *fcn, ut64 addr) {
	if (!fcn || addr == UT64_MAX) {
		return NULL;
	}
	RCore *core = ds->core;
	RAnalBlock *bb = ds->_bbget_bb;
	if (bb && ds->_bbget_fcn == fcn && r_anal_block_contains (bb, addr)) {
		const bool aligned = r_anal_is_aligned (core->anal, addr);
		if (!core->anal->opt.jmpmid || !aligned) {
			return bb;
		}
		// Sequential disassembly asks for the same or the next instruction.
		const ut64 offset = addr - bb->addr;
		const int i = ds->_bbget_op;
		if (i < bb->ninstr && r_anal_bb_offset_inst (bb, i) == offset) {
			return bb;
		}
		if (i + 1 < bb->ninstr && r_anal_bb_offset_inst (bb, i + 1) == offset) {
			ds->_bbget_op++;
			return bb;
		}
		if (r_anal_block_op_starts_at (bb, addr)) {
			return bb;
		}
	}
	bb = r_anal_function_bbget_in (core->anal, fcn, addr);
	ds->_bbget_fcn = bb? fcn: NULL;
	ds->_bbget_bb = bb;
	ds->_bbget_op = 0;
	return bb;
}

typedef const char *(*fn_utf8char)(const char line, RDisasmState *ds);

static const char *get_utf8_char(const char line, RDisasmState *ds) {
	switch (line) {
	case '<': return ds->core->cons->vline[ARROW_LEFT];
	case '>': return ds->core->cons->vline[ARROW_RIGHT];
	case ':': return ds->core->cons->vline[LINE_UP];
	case '|': return ds->core->cons->vline[LINE_VERT];
	case '!': return "!";
	case '=':
	case '-': return ds->core->cons->vline[LINE_HORIZ];
	case ',': return ds->core->cons->vline[CORNER_TL];
	case '.': return ds->core->cons->vline[CORNER_TR];
	case '`': return ds->core->cons->vline[CORNER_BL];
	default: return " ";
	}
}

static const char *get_utf8_char_split(const char line, RDisasmState *ds) {
	switch (line) {
	case '<': return ds->core->cons->vline[ARROW_RIGHT]; //LEFT];
	case '>': return ds->core->cons->vline[ARROW_LEFT];
	case ':': return ds->core->cons->vline[LINE_UP];
	case '|': return ds->core->cons->vline[LINE_VERT];
	case '!': return "!";
	case '=':
	case '-': return ds->core->cons->vline[LINE_HORIZ];
	case ',': return ds->core->cons->vline[CORNER_TL];
	case '.': return RUNE_CORNER_TR; // ds->core->cons->vline[CORNER_TR]; // XXX
	case '`': return ds->core->cons->vline[CORNER_BR];
	default: return " ";
	}
}

static void ds_print_ref_lines(RDisasmState *ds, char *line, char *line_col, bool split) {
	RCons *cons = ds->core->cons;
	fn_utf8char utf8char = split? get_utf8_char_split: get_utf8_char;
	int i;
	int len = strlen (line);
	if (cons->use_utf8 || ds->linesopts & R_ANAL_REFLINE_TYPE_UTF8) {
		if (ds->show_color) {
			for (i = 0; i < len; i++) {
				if (line[i] == ' ') {
					r_cons_printf (cons, " ");
					continue;
				}
				const char *flow_tint = (line_col[i] == 'd')? COLOR (ds, color_flow): COLOR (ds, color_flow2);
				r_cons_printf (cons, "%s%s%s", flow_tint, utf8char (line[i], ds), COLOR_RESET (ds));
			}
		} else {
			len = strlen (line);
			for (i = 0; i < len; i++) {
				r_cons_printf (cons, "%s", utf8char (line[i], ds));
			}
		}
	} else {
		if (ds->show_color) {
			for (i = 0; i < len; i++) {
				if (line[i] == ' ') {
					r_cons_printf (cons, " ");
					continue;
				}
				const char *flow_tint = (line_col[i] == 'd')? COLOR (ds, color_flow): COLOR (ds, color_flow2);
				r_cons_printf (cons, "%s%c%s", flow_tint, line[i], COLOR_RESET (ds));
			}
		} else {
			r_cons_printf (cons, "%s", line);
		}
	}
}

static void get_bits_comment(RCore *core, RAnalFunction *f, char *cmt, int cmt_size) {
	if (core && f && cmt && cmt_size > 0 && f->bits && f->bits != core->rasm->config->bits) {
		if (isarm (core)) {
			switch (f->bits) {
			case 16: strcpy (cmt, " (thumb)"); break;
			case 32: strcpy (cmt, " (arm)"); break;
			case 64: strcpy (cmt, " (aarch64)"); break;
			}
		} else {
			snprintf (cmt, cmt_size, " (%d bits)", f->bits);
		}
	} else {
		if (cmt) {
			*cmt = 0;
		}
	}
}

R_API const char *r_core_get_section_name(RCore *core, ut64 addr) {
	RCorePriv *priv = core->priv;
	if (addr == UT64_MAX) {
		return NULL;
	}
	if (priv->section && priv->goaddr == addr) {
		return priv->section;
	}
	if (r_config_get_b (core->config, "cfg.debug")) {
		char *rv = r_core_cmd_str_at (core, addr, "dmi.");
		if (rv) {
			r_str_replace_char (rv, '\n', ' ');
			free (priv->section);
			priv->section = r_str_trim_dup (rv);
			return priv->section;
		}
		return NULL;
	}
	RBinObject *bo = r_bin_cur_object (core->bin);
	RBinSection *s = bo? r_bin_get_section_at (bo, addr, core->io->va): NULL;
	if (s && R_STR_ISNOTEMPTY (s->name)) {
		free (priv->section);
		priv->section = r_str_newf ("%10s ", s->name);
	} else {
		RListIter *iter;
		RDebugMap *map;
		R_FREE (priv->section);
		r_list_foreach (core->dbg->maps, iter, map) {
			if (addr >= map->addr && addr < map->addr_end) {
				const char *mn = r_str_lchr (map->name, '/');
				priv->section = strdup (mn? mn + 1: map->name);
				break;
			}
		}
	}
	priv->goaddr = addr;
	return priv->section? priv->section: NULL;
}

static const char *get_section_name(RDisasmState *ds) {
	return r_core_get_section_name (ds->core, ds->at);
}

static void ds_print_font(RDisasmState *ds, const char *s, const char *font) {
	if (!s) {
		return;
	}
	if (R_STR_ISNOTEMPTY (font)) {
		char *rendered = r_font_render (s, font);
		if (rendered) {
			r_cons_print (ds->core->cons, rendered);
			free (rendered);
			return;
		}
	}
	r_cons_print (ds->core->cons, s);
}

static void ds_printf_font(RDisasmState *ds, const char *font, const char *format, ...) {
	va_list ap;
	va_start (ap, format);
	char *s = r_str_newvf (format, ap);
	va_end (ap);
	ds_print_font (ds, s, font);
	free (s);
}

static void print_offset_font(RCore *core, const char *font, ut64 off, int invert, int delta, const char *label) {
	if (R_STR_ISEMPTY (font)) {
		r_print_offset (core->print, off, invert, delta, label);
		return;
	}
	RStrBuf sb;
	r_strbuf_init (&sb);
	if (r_print_offset_strbuf (core->print, &sb, off, invert, delta, label) && !r_strbuf_is_empty (&sb)) {
		char *rendered = r_font_render (r_strbuf_get (&sb), font);
		r_cons_print (core->cons, rendered? rendered: r_strbuf_get (&sb));
		free (rendered);
	}
	r_strbuf_fini (&sb);
}

static void ds_comment_align(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	if (ds->show_cmt_right) {
		if (ds->show_color) {
			r_cons_print (cons, ds->pal_comment);
		}
	} else {
		const char *ss =get_section_name (ds);
		const char *sn = (ds->show_section && ss)? ss: "";
		ds_align_comment (ds);
		r_cons_print (cons, COLOR_RESET (ds));
		ds_print_pre (ds, true);
		r_cons_print (cons, sn);
		ds_print_ref_lines (ds, ds->refline, ds->line_col, false);
		r_cons_printf (cons, "   %s", COLOR (ds, color_comment));
	}
}

static void ds_comment_lineup(RDisasmState *ds) {
	ds_comment_align (ds);
}

static void ds_comment_(RDisasmState *ds, bool align, bool donl, const char *format, va_list ap) {
	RCons *cons = ds->core->cons;
	char *s = r_str_newvf (format, ap);
	char *p = s;
	bool multiline = strchr (p, '\n');
	bool first = true;
	while (true) {
		char *nl = strchr (p, '\n');
		if (nl) {
			*nl = 0;
		}
		if (ds->show_comments) {
			if (ds->show_cmt_right && align) {
				ds_align_comment (ds);
			}
		}
		r_cons_printf (cons, "%s", COLOR (ds, color_comment));
		if (multiline) {
			if (!first) {
				ds_begin_line (ds);
				// ds_print_labels (ds, f);
				ds_setup_print_pre (ds, false, false);
				ds_print_lines_left (ds);
				// core->print->resetbg = (ds->asm_highlight == UT64_MAX);
				r_cons_printf (cons, "%s ", ds->cmtoken);
			}
		}
		ds_print_font (ds, p, ds->font_cmt);
		if (!nl) {
			break;
		}
		if (!ds->show_cmt_right) {
			r_cons_newline (cons);
		}
		first = false;
		p = nl + 1;
	}
	free (s);
	if (!ds->show_cmt_right && donl) {
		ds_newline (ds);
	}
}

static void ds_comment(RDisasmState *ds, bool align, const char *format, ...) {
	va_list ap;
	va_start (ap, format);
	ds->cmtcount++;
	ds_comment_ (ds, align, align, format, ap);
	va_end (ap);
}

#define DS_COMMENT_FUNC(name, align, nl) \
	static void ds_comment_##name(RDisasmState *ds, const char *format, ...) { \
		va_list ap; \
		va_start (ap, format); \
		ds_comment_ (ds, align, nl, format, ap); \
		va_end (ap); \
	}

DS_COMMENT_FUNC (start, true, false)
DS_COMMENT_FUNC (middle, false, false)
DS_COMMENT_FUNC (end, false, true)

static void ds_comment_esil(RDisasmState *ds, bool up, bool end, const char *format, ...) {
	va_list ap;
	va_start (ap, format);

	RCons *cons = ds->core->cons;
	if (ds->show_comments && up) {
		ds->show_cmt_right ? ds_align_comment (ds) : ds_comment_lineup (ds);
	}
	r_cons_printf_list (cons, format, ap);
	va_end (ap);

	if (end && ds->show_comments && !ds->show_cmt_right) {
		ds_newline (ds);
	}
}

static void ds_print_esil_anal_fini(RDisasmState *ds) {
	RCore *core = ds->core;
	if (ds->show_emu && ds->esil_regstate) {
		RCore* core = ds->core;
		core->anal->last_disasm_reg = r_reg_arena_save (core->anal->reg);
		RRegSet *regset = r_reg_regset_get (ds->core->anal->reg, R_REG_TYPE_GPR);
		if (ds->esil_regstate_size == regset->arena->size) {
			r_reg_arena_poke (core->anal->reg, ds->esil_regstate, ds->esil_regstate_size);
		}
		r_reg_setv (core->anal->reg, "PC", ds->esil_old_pc);
		R_FREE (ds->esil_regstate);
	}
	if (core && core->anal && core->anal->esil) {
		// make sure to remove reference to ds to avoid UAF
		core->anal->esil->user = NULL;
		ds->core->anal->esil->cb.user = NULL;
	}
}
static RStrEnc encstrtype(const char *es) {
	if (es) {
		if (!strcmp (es, "latin1")) {
			return R_STRING_ENC_LATIN1;
		}
		if (r_str_startswith (es, "utf")) {
			if (!strcmp (es, "utf8")) {
				return R_STRING_ENC_UTF8;
			} else if (!strcmp (es, "utf16le")) {
				return R_STRING_ENC_UTF16LE;
			} else if (!strcmp (es, "utf32le")) {
				return R_STRING_ENC_UTF32LE;
			} else if (!strcmp (es, "utf16be")) {
				return R_STRING_ENC_UTF16BE;
			} else if (!strcmp (es, "utf32be")) {
				return R_STRING_ENC_UTF32BE;
			}
		}
	}
	return R_STRING_ENC_GUESS;
}

static void ds_refresh_refs(RDisasmState *ds) {
	RCore *core = ds->core;
	ds->strip = r_config_get (core->config, "asm.strip");
	ds->cmtoken = r_config_get (core->config, "asm.cmt.token");
	ds->font_addr = r_config_get (core->config, "scr.font.addr");
	ds->font_asm = r_config_get (core->config, "scr.font.asm");
	ds->font_cmt = r_config_get (core->config, "scr.font.cmt");
	ds->font_flag = r_config_get (core->config, "scr.font.flag");
	ds->show_cmtoff = r_config_get (core->config, "asm.cmt.off");
	if (!ds->show_cmtoff) {
		ds->show_cmtoff = "nodup";
	}
	ds->flagspace_ports = r_flag_space_get (core->flags, "ports");
}

#define DS_MAX_COLS 1024
// column settings turn into padding on every line, keep them within what a screen can show
static int ds_config_cols(RCore *core, const char *key) {
	const st64 cols = (st64)r_config_get_i (core->config, key);
	return (int)R_CLAMP (cols, 0, DS_MAX_COLS);
}

static RDisasmState *ds_init(RCore *core, bool for_json) {
	RDisasmState *ds = R_NEW0 (RDisasmState);
	ds->mid_oplen = -1;
	ds->ssa = sdb_new0 ();
	ds->core = core;
	ds->addrbytes = core->io->addrbytes;
	ds_refresh_refs (ds);
	ds->pal_hint = core->cons->context->pal.jmp;
	ds->pal_comment = core->cons->context->pal.comment;
	ds->color_comment = R_CONS_COLOR_DEF (comment, Color_CYAN);
	ds->color_usrcmt = R_CONS_COLOR_DEF (usercomment, Color_CYAN);
	ds->color_fname = R_CONS_COLOR_DEF (fname, Color_RED);
	ds->color_floc = R_CONS_COLOR_DEF (floc, Color_MAGENTA);
	ds->color_fline = R_CONS_COLOR_DEF (fline, Color_CYAN);
	ds->color_flow = R_CONS_COLOR_DEF (flow, Color_CYAN);
	ds->color_flow2 = R_CONS_COLOR_DEF (flow2, Color_BLUE);
	ds->color_flag = R_CONS_COLOR_DEF (flag, Color_CYAN);
	ds->color_label = R_CONS_COLOR_DEF (label, Color_CYAN);
	ds->color_offset = R_CONS_COLOR_DEF (addr, Color_GREEN);
	ds->color_other = R_CONS_COLOR_DEF (other, Color_WHITE);
	ds->color_nop = R_CONS_COLOR_DEF (nop, Color_BLUE);
	ds->color_bin = R_CONS_COLOR_DEF (bin, Color_YELLOW);
	ds->color_math = R_CONS_COLOR_DEF (math, Color_YELLOW);
	ds->color_btext = R_CONS_COLOR_DEF (btext, Color_YELLOW);
	ds->color_jmp = R_CONS_COLOR_DEF (jmp, Color_GREEN);
	ds->color_cjmp = R_CONS_COLOR_DEF (cjmp, Color_GREEN);
	ds->color_call = R_CONS_COLOR_DEF (call, Color_BGREEN);
	ds->color_cmp = R_CONS_COLOR_DEF (cmp, Color_MAGENTA);
	ds->color_swi = R_CONS_COLOR_DEF (swi, Color_MAGENTA);
	ds->color_trap = R_CONS_COLOR_DEF (trap, Color_BRED);
	ds->color_ret = R_CONS_COLOR_DEF (ret, Color_RED);
	ds->color_push = R_CONS_COLOR_DEF (push, Color_YELLOW);
	ds->color_pop = R_CONS_COLOR_DEF (pop, Color_BYELLOW);
	ds->color_reg = R_CONS_COLOR_DEF (reg, Color_YELLOW);
	ds->color_num = R_CONS_COLOR_DEF (num, Color_CYAN);
	ds->color_mov = R_CONS_COLOR_DEF (mov, Color_WHITE);
	ds->color_invalid = R_CONS_COLOR_DEF (invalid, Color_BRED);
	ds->color_gui_cflow = R_CONS_COLOR_DEF (gui_cflow, Color_YELLOW);
	ds->color_gui_dataoffset = R_CONS_COLOR_DEF (gui_dataoffset, Color_YELLOW);
	ds->color_gui_background = R_CONS_COLOR_DEF (gui_background, Color_BLACK);
	ds->color_gui_background2 = R_CONS_COLOR_DEF (gui_background2, Color_GRAY);
	ds->color_gui_border = R_CONS_COLOR_DEF (gui_border, Color_BGGRAY);
	ds->color_linehl = R_CONS_COLOR_DEF (linehl, Color_BGBLUE);
	ds->color_var = R_CONS_COLOR_DEF (var, Color_WHITE);
	ds->color_var_type = R_CONS_COLOR_DEF (var_type, Color_BLUE);
	ds->color_var_addr = R_CONS_COLOR_DEF (var_addr, Color_CYAN);
	ds->color_var_name = R_CONS_COLOR_DEF (var_name, Color_RED);

	ds->immstr = r_config_get_i (core->config, "asm.imm.str");
	ds->immtrim = r_config_get_i (core->config, "asm.imm.trim");
	ds->use_esil = r_config_get_i (core->config, "asm.esil");
	ds->pre_emu = r_config_get_i (core->config, "emu.pre");
	ds->show_flgoff = r_config_get_i (core->config, "asm.flags.offset");
	ds->show_nodup = r_config_get_i (core->config, "asm.nodup");
	const char *ah = r_config_get (core->config, "asm.highlight");
	ds->asm_highlight = R_STR_ISNOTEMPTY (ah)? r_num_math (core->num, ah): UT64_MAX;
	ds->asm_anal = r_config_get_i (core->config, "asm.anal");
	ds->show_color = r_config_get_i (core->config, "scr.color");
	ds->show_color_bytes = r_config_get_i (core->config, "scr.color.bytes");
	ds->show_color_args = r_config_get_i (core->config, "scr.color.args");
	ds->colorop = r_config_get_b (core->config, "scr.color.ops");
	ds->color_mnemonics = ds->colorop && r_config_get_b (core->config, "scr.color.mnemonics");
	ds->show_utf8 = r_config_get_i (core->config, "scr.utf8");
	ds->acase = r_config_get_b (core->config, "asm.ucase");
	ds->capitalize = r_config_get_b (core->config, "asm.capitalize");
	ds->atabs = ds_config_cols (core, "asm.tabs");
	ds->atabsonce = r_config_get_b (core->config, "asm.tabs.once");
	ds->atabsoff = ds_config_cols (core, "asm.tabs.off");
	ds->midflags = r_config_get_i (core->config, "asm.flags.middle");
	ds->asm_flags_right = r_config_get_i (core->config, "asm.flags.right");
	ds->midbb = r_config_get_i (core->config, "asm.bbmiddle");
	ds->midcursor = r_config_get_i (core->config, "asm.midcursor");
	ds->decode = r_config_get_b (core->config, "asm.decode");
	core->rasm->parse->pseudo = ds->pseudo = r_config_get_b (core->config, "asm.pseudo");
	if (ds->pseudo) {
		ds->atabs = 0;
	}
	ds->subnames = r_config_get_b (core->config, "asm.sub.names");
	ds->interactive = r_cons_is_interactive (ds->core->cons);
	ds->subjmp = r_config_get_b (core->config, "asm.sub.jmp");
	ds->subvar = r_config_get_b (core->config, "asm.sub.var");
	core->rasm->parse->subrel = r_config_get_b (core->config, "asm.sub.rel");
	core->rasm->parse->subreg = r_config_get_b (core->config, "asm.sub.reg");
	core->rasm->parse->localvar_only = r_config_get_b (core->config, "asm.sub.varonly");
	core->rasm->parse->retleave_asm = NULL;
	ds->show_fcnsig = r_config_get_b (core->config, "asm.fcnsig");
	ds->show_vars = r_config_get_b (core->config, "asm.var");
	ds->cmt_wrap = r_config_get_b (core->config, "asm.cmt.wrap");
	ds->show_varsum = r_config_get_i (core->config, "asm.var.summary");
	ds->show_varaccess = r_config_get_i (core->config, "asm.var.access");
	ds->maxrefs = r_config_get_i (core->config, "asm.xrefs.max");
	ds->maxflags = r_config_get_i (core->config, "asm.flags.limit");
	ds->flags_inline = r_config_get_i (core->config, "asm.flags.inline");
	ds->asm_types = r_config_get_i (core->config, "asm.types");
	ds->foldxrefs = r_config_get_i (core->config, "asm.xrefs.fold");
	ds->show_lines = r_config_get_b (core->config, "asm.lines");
	ds->show_lines_jmp = ds->show_lines ? r_config_get_b (core->config, "asm.lines.jmp") : false;
	ds->show_lines_split = r_config_get_b (core->config, "asm.lines.split");
	ds->linesright = r_config_get_i (core->config, "asm.lines.right");
	ds->show_indent = r_config_get_i (core->config, "asm.indent");
	ds->indent_space = r_config_get_i (core->config, "asm.indentspace");
	ds->tracespace = r_config_get_i (core->config, "asm.trace.space");
	ds->cyclespace = r_config_get_i (core->config, "asm.cyclespace");
	ds->show_dwarf = r_config_get_i (core->config, "asm.dwarf");
	ds->dwarfFile = r_config_get_i (ds->core->config, "asm.dwarf.file");
	ds->dwarfAbspath = r_config_get_i (ds->core->config, "asm.dwarf.abspath");
	ds->show_lines_call = ds->show_lines ? r_config_get_i (core->config, "asm.lines.call") : false;
	ds->show_lines_ret = ds->show_lines ? r_config_get_i (core->config, "asm.lines.ret") : false;
	ds->show_size = r_config_get_i (core->config, "asm.size");
	ds->show_trace = r_config_get_b (core->config, "asm.trace");
	ds->show_trace_stats = r_config_get_b (core->config, "asm.trace.stats");
	ds->show_trace_color = r_config_get_b (core->config, "asm.trace.color");
	ds->linesout = r_config_get_i (core->config, "asm.lines.out");
	ds->adistrick = r_config_get_i (core->config, "asm.middle"); // TODO: find better name
	ds->asm_demangle = r_config_get_b (core->config, "asm.demangle");
	ds->asm_describe = r_config_get_b (core->config, "asm.describe");
	ds->show_offset = r_config_get_b (core->config, "asm.addr");
	ds->show_offset_focus = r_config_get_b (core->config, "asm.addr.focus");
	ds->show_offdec = r_config_get_i (core->config, "asm.addr.base") == 10;
	ds->show_bbline = r_config_get_i (core->config, "asm.lines.bb");
	ds->show_section = r_config_get_i (core->config, "asm.section");
	ds->show_section_col = ds_config_cols (core, "asm.section.col");
	ds->show_section_perm = r_config_get_i (core->config, "asm.section.perm");
	ds->show_section_name = r_config_get_i (core->config, "asm.section.name");
	ds->show_symbols = r_config_get_i (core->config, "asm.symbol");
	ds->show_symbols_col = ds_config_cols (core, "asm.symbol.col");
	ds->asm_instr = r_config_get_i (core->config, "asm.instr");
	ds->show_switch = r_config_get_b (core->config, "asm.switch");
	ds->show_emu = r_config_get_b (core->config, "asm.emu");
	ds->show_emu_bb = r_config_get_b (core->config, "emu.bb");
	ds->show_emu_str = r_config_get_b (core->config, "emu.str");
	ds->show_emu_stroff = r_config_get_b (core->config, "emu.str.off");
	ds->show_emu_strinv = r_config_get_b (core->config, "emu.str.inv");
	ds->show_emu_strflag = r_config_get_b (core->config, "emu.str.flag");
	ds->show_emu_strlea = r_config_get_b (core->config, "emu.str.lea");
	ds->show_emu_write = r_config_get_b (core->config, "emu.write");
	ds->show_emu_ssa = r_config_get_b (core->config, "emu.ssa");
	ds->show_emu_stack = r_config_get_b (core->config, "emu.stack");
	ds->stackFd = -1;
	if (ds->show_emu_stack) {
		// TODO: initialize fake stack in here
		const char *uri = "malloc://32K";
		ut64 size = r_num_get (core->num, "32K");
		ut64 addr = r_reg_getv (core->anal->reg, "SP") - (size / 2);
		ds->emustack_min = addr;
		ds->emustack_max = addr + size;
		ds->stackFd = r_io_fd_open (core->io, uri, R_PERM_RW, 0);
		RIOMap *map = r_io_map_add (core->io, ds->stackFd, R_PERM_RW, 0LL, addr, size);
		if (map) {
			r_io_map_set_name (map, "fake.stack");
		} else {
			r_io_fd_close (core->io, ds->stackFd);
			R_LOG_ERROR ("Cannot create map for tha stack, fd %d got closed again", ds->stackFd);
			ds->stackFd = -1;
		}
	}
	ds->stackptr = core->anal->stackptr;
	ds->show_offseg = r_config_get_b (core->config, "asm.addr.segment");
	ds->default_immbase = r_config_get_i (core->config, "asm.imm.base");
	ds->show_flags = r_config_get_b (core->config, "asm.flags");
	ds->show_bytes = r_config_get_b (core->config, "asm.bytes");
	ds->show_bytes_ascii = r_config_get_b (core->config, "asm.bytes.ascii");
	ds->show_bytes_asbits = r_config_get_i (core->config, "asm.bytes.asbits");
	ds->show_bytes_align = r_config_get_i (core->config, "asm.bytes.align");
	ds->show_bytes_right = r_config_get_i (core->config, "asm.bytes.right");
	ds->show_bytes_ascmt = r_config_get_i (core->config, "asm.bytes.ascmt");
	ds->show_bytes_opcolor = r_config_get_i (core->config, "asm.bytes.opcolor");
	ds->show_optype = r_config_get_i (core->config, "asm.optype");
	ds->asm_meta = r_config_get_i (core->config, "asm.meta");
	ds->asm_xrefs_code = r_config_get_i (core->config, "asm.xrefs.code");
	{
		const char *relto = r_config_get (core->config, "asm.addr.relto");
		ds->show_reloff_to = 0;
		ds->show_reloff_to |= strstr (relto, "fu")? RELOFF_TO_FUNC: 0;
		ds->show_reloff_to |= strstr (relto, "fl")? RELOFF_TO_FLAG: 0;
		ds->show_reloff_to |= strstr (relto, "ma")? RELOFF_TO_MAPS: 0;
		ds->show_reloff_to |= strstr (relto, "dm")? RELOFF_TO_DMAP: 0;
		ds->show_reloff_to |= strstr (relto, "se")? RELOFF_TO_SECT: 0;
		ds->show_reloff_to |= strstr (relto, "sy")? RELOFF_TO_SYMB: 0;
		ds->show_reloff_to |= strstr (relto, "fi")? RELOFF_TO_FILE: 0;
		ds->show_reloff_to |= strstr (relto, "fm")? RELOFF_TO_FMAP: 0;
		ds->show_reloff_to |= strstr (relto, "li")? RELOFF_TO_LIBS: 0;
	}
	ds->show_reloff = ds->show_reloff_to != 0; // r_config_get_i (core->config, "asm.addr.rel");
	ds->show_lines_fcn = ds->show_lines ? r_config_get_i (core->config, "asm.lines.fcn") : false;
	ds->show_comments = r_config_get_b (core->config, "asm.comments");
	ds->show_cmt_user = r_config_get_b (core->config, "asm.cmt.user");
	ds->asm_hint_jmp = r_config_get_i (core->config, "asm.hint.jmp");
	ds->asm_hint_call = r_config_get_i (core->config, "asm.hint.call");
	ds->asm_hint_call_indirect = r_config_get_i (core->config, "asm.hint.call.indirect");
	ds->asm_hint_lea = r_config_get_i (core->config, "asm.hint.lea");
	ds->asm_hint_imm = r_config_get_i (core->config, "asm.hint.imm");
	ds->asm_hint_emu = r_config_get_i (core->config, "asm.hint.emu");
	ds->asm_hint_cdiv = r_config_get_i (core->config, "asm.hint.cdiv");
	ds->asm_hint_pos = r_config_get_i (core->config, "asm.hint.pos");
	ds->asm_hints = r_config_get_i (core->config, "asm.hints"); // only for cdiv wtf
	ds->show_slow = r_config_get_i (core->config, "asm.slow");
	ds->show_refptr = r_config_get_i (core->config, "asm.refptr");
	ds->show_calls = r_config_get_i (core->config, "asm.cmt.calls");
	ds->show_family = r_config_get_i (core->config, "asm.family");
	ds->cmtcol = ds_config_cols (core, "asm.cmt.col");
	ds->show_cmt_esil = r_config_get_b (core->config, "asm.cmt.esil");
	ds->show_cmt_pseudo = r_config_get_b (core->config, "asm.cmt.pseudo");
	ds->show_cmt_reguse = r_config_get_b (core->config, "asm.cmt.reguse");
	ds->show_cmt_invalid = r_config_get_b (core->config, "asm.cmt.invalid");
	ds->show_cmt_strings = r_config_get_b (core->config, "asm.cmt.strings");
	ds->show_cmt_flgrefs = r_config_get_b (core->config, "asm.cmt.flgrefs");
	ds->show_cycles = r_config_get_i (core->config, "asm.cycles");
	ds->show_stackptr = r_config_get_i (core->config, "asm.stackptr");
	ds->show_xrefs = r_config_get_b (core->config, "asm.xrefs");
	ds->show_anos = r_config_get_b (core->config, "asm.anos");
	ds->show_cmtrefs = r_config_get_i (core->config, "asm.cmt.refs");
	ds->cmtfold = r_config_get_i (core->config, "asm.cmt.fold");
	ds->show_functions = r_config_get_b (core->config, "asm.functions");
	ds->nbytes = r_config_get_i (core->config, "asm.nbytes");
	ds->show_asciidot = !strcmp (core->print->strconv_mode, "asciidot");
	ds->strenc = encstrtype (r_config_get (core->config, "bin.str.enc"));
	core->print->bytespace = r_config_get_i (core->config, "asm.bytes.space");
	ds->cursor = 0;
	ds->nb = 0;
	ds->lbytes = r_config_get_i (core->config, "asm.lbytes");
	ds->show_cmt_right_default = r_config_get_b (core->config, "asm.cmt.right");
	ds->show_cmt_right = ds->show_cmt_right_default;
	ds->show_flag_in_bytes = r_config_get_i (core->config, "asm.flags.inbytes");
	ds->show_flag_in_offset = r_config_get_i (core->config, "asm.flags.inoffset");
	ds->show_marks = r_config_get_i (core->config, "asm.marks");
	ds->show_noisy_comments = r_config_get_i (core->config, "asm.noisy");
	ds->pre = DS_PRE_NONE;
	ds->flags_prefix = r_config_get_b (ds->core->config, "asm.flags.prefix");
	ds->ocomment = NULL;
	ds->linesopts = 0;
	ds->lastfail = 0;
	ds->ocols = 0;
	ds->lcols = 0;
	ds->printed_str_addr = UT64_MAX;
	ds->printed_flag_addr = UT64_MAX;

	ds->esil_old_pc = UT64_MAX;
	ds->esil_regstate = NULL;
	ds->esil_likely = false;

	ds->showpayloads = r_config_get_i (ds->core->config, "asm.payloads");
	ds->showrelocs = r_config_get_i (core->config, "bin.relocs");
	ds->min_ref_addr = r_config_get_i (core->config, "asm.sub.varmin");

	if (ds->show_flag_in_bytes) {
		ds->show_flags = false;
	}
	if (r_config_get_i (core->config, "asm.lines.wide")) {
		ds->linesopts |= R_ANAL_REFLINE_TYPE_WIDE;
	}
	if (core->cons->vline) {
		if (ds->show_utf8) {
			ds->linesopts |= R_ANAL_REFLINE_TYPE_UTF8;
		}
	}
	if (ds->show_lines_jmp) {
		ds->ocols += 10; // XXX
	}
	if (ds->show_offset) {
		ds->ocols += 14;
	}
	ds->lcols = ds->ocols + 2;
	if (ds->show_bytes) {
		ds->ocols += 20;
	}
	if (ds->show_trace) {
		ds->ocols += 8;
	}
	if (ds->show_stackptr) {
		ds->ocols += 4;
	}
	/* disasm */ ds->ocols += 20;
	ds->nb = ds->nbytes? (1 + ds->nbytes * 2): 0;
	ds->tries = 3;
	if (core->print->cur_enabled) {
		if (core->print->cur < 0) {
			core->print->cur = 0;
		}
		ds->cursor = core->print->cur;
	} else {
		ds->cursor = -1;
	}
	if (r_config_get_b (core->config, "asm.lines.wide")) {
		ds->linesopts |= R_ANAL_REFLINE_TYPE_WIDE;
	}
	if (core->cons->vline) {
		if (ds->show_utf8) {
			ds->linesopts |= R_ANAL_REFLINE_TYPE_UTF8;
		}
	}
	// Prevent palette reload during disassembly to avoid UAF of cached color pointers
	RConsContext *ctx = core->cons->context;
	ds->pal_batch_save = ctx->pal_batch;
	ds->pal_dirty_save = ctx->pal_dirty;
	ctx->pal_batch = true;
	ctx->pal_dirty = false;
	// Compute the decode mask once based on display settings to avoid unnecessary work.
	ds->decode_mask = R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT | R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_DISASM;
	if (for_json) {
		ds->decode_mask |= R_ARCH_OP_MASK_PACKET;
	}
	if (for_json || ds->use_esil || ds->show_emu || ds->show_cmt_esil || ds->show_emu_bb || (ds->asm_hints && ds->asm_hint_cdiv)) {
		ds->decode_mask |= R_ARCH_OP_MASK_ESIL;
	}
	if (core->anal->opt.stateful && core->anal->arch->session) {
		ds->decode_mask |= R_ARCH_OP_MASK_STATEFUL;
		r_arch_session_reset (core->anal->arch->session);
	}
	return ds;
}

static void ds_reflines_fini(RDisasmState *ds) {
	RAnal *anal = ds->core->anal;
	r_list_free (anal->reflines);
	anal->reflines = NULL;
	r_list_free (anal->reflines2);
	anal->reflines2 = NULL;
	R_FREE (ds->refline);
	R_FREE (ds->refline2);
	R_FREE (ds->prev_line_col);
}

static void ds_reflines_init(RDisasmState *ds) {
	RAnal *anal = ds->core->anal;
	st64 limit = r_config_get_i (ds->core->config, "asm.lines.limit");
	bool split = r_config_get_b (ds->core->config, "asm.lines.split");
	const bool inlimit = (limit > 0 && ds->len < limit);

	if (inlimit && (ds->show_lines_jmp || ds->pj)) {
		ds_reflines_fini (ds);
		if (split) {
			anal->reflines = r_anal_reflines_get (anal,
				ds->addr, ds->buf, ds->len, ds->count,
				ds->linesout, ds->show_lines_call, 1);
			anal->reflines2 = r_anal_reflines_get (anal,
				ds->addr, ds->buf, ds->len, ds->count,
				ds->linesout, ds->show_lines_call, -1);
		} else {
			anal->reflines = r_anal_reflines_get (anal,
				ds->addr, ds->buf, ds->len, ds->count,
				ds->linesout, ds->show_lines_call, 0);
			anal->reflines2 = NULL;
		}
	} else {
		r_list_free (anal->reflines);
		anal->reflines = NULL;
		r_list_free (anal->reflines2);
		anal->reflines2 = NULL;
	}
}

static void ds_free(RDisasmState *ds) {
	if (!ds) {
		return;
	}
	if (ds->show_emu_stack) {
		R_LOG_TODO ("destroy fake stack");
		if (ds->stackFd != -1) {
			r_io_fd_close (ds->core->io, ds->stackFd);
		}
	}
	r_anal_op_fini (&ds->asmop);
	r_anal_op_fini (&ds->analop);
	r_anal_hint_free (ds->hint);
	ds_reflines_fini (ds);
	ds_print_esil_anal_fini (ds);
	r_list_free (ds->trycatches);
	sdb_free (ds->ssa);
	free (ds->comment);
	free (ds->line);
	free (ds->line_col);
	free (ds->refline);
	free (ds->refline2);
	free (ds->prev_line_col);
	free (ds->opstr);
	free (ds->osl);
	free (ds->sl);
	free (ds->_tabsbuf);
	free (ds->flagcolor);
	ht_uu_free (ds->immediate_colors.assignments);
	RCons *cons = ds->core->cons;
	RConsContext *ctx = cons->context;
	ctx->pal_batch = ds->pal_batch_save;
	if (ctx->pal_dirty && !ctx->pal_batch) {
		r_cons_pal_reload (cons);
	}
	ctx->pal_dirty |= ds->pal_dirty_save;
	if (ds->saved_block) {
		RCore *core = ds->core;
		free (core->block);
		core->block = ds->saved_block;
		core->blocksize = ds->saved_blocksize;
		r_core_block_size (core, core->blocksize);
	}
	R_FREE (ds);
}

/* XXX move to r_asm_parse */
static char *colorize_asm_string(RCore *core, RDisasmState *ds, bool print_color) {
	char *source = ds->opstr? ds->opstr: ds->asmop.mnemonic;
	const char *hlstr = r_meta_get_string (ds->core->anal, R_META_TYPE_HIGHLIGHT, ds->at);
	bool partial_reset = line_highlighted (ds) ? true : ((hlstr && *hlstr) ? true : false);
	RAnalFunction *f = ds->show_color_args ? fcnIn (ds, ds->vat, R_ANAL_FCN_TYPE_NULL) : NULL;
	if (!ds->asm_meta && *source == '.') {
		return strdup (source);
	}
	if (!ds->show_color) {
		return strdup (source);
	}
	// When scr.color.ops is false, only colorize if scr.color.regs or scr.color.args is enabled
	bool colorize_regs = r_config_get_b (core->config, "scr.color.regs");
	if (!ds->colorop && !colorize_regs && !ds->show_color_args) {
		return strdup (source);
	}

	if (print_color && ds->color_mnemonics) {
		r_cons_print (core->cons, r_print_color_op_type (core->print, ds->analop.type));
	}
	// When scr.color.ops is false, use input color for ops but still allow register rainbow coloring
	const char *color_reg = ds->colorop ? ds->color_reg : core->cons->context->pal.input;
	const char *color_num = ds->colorop ? ds->color_num : core->cons->context->pal.input;
	// workaround dummy colorizer in case of paired commands (tms320 & friends)
	char *spacer = strstr (source, "||");
	if (spacer) {
		char *scol1, *s1 = r_str_ndup (source, spacer - source);
		char *scol2, *s2 = strdup (spacer + 2);

		scol1 = r_print_colorize_opcode_scoped (core->print, s1, color_reg, color_num, partial_reset, f? f->addr: 0, &ds->immediate_colors);
		free (s1);
		scol2 = r_print_colorize_opcode_scoped (core->print, s2, color_reg, color_num, partial_reset, f? f->addr: 0, &ds->immediate_colors);
		free (s2);
		if (!scol1) {
			scol1 = strdup ("");
		}
		if (!scol2) {
			scol2 = strdup ("");
		}
		source = r_str_newf ("%s||%s", scol1, scol2);
		free (scol1);
		free (scol2);
		return source;
	}
	return r_print_colorize_opcode_scoped (core->print, source, color_reg, color_num, partial_reset, f? f->addr: 0, &ds->immediate_colors);
}

static bool ds_must_strip(RDisasmState *ds) {
	if (ds && ds->strip && *ds->strip) {
		const char * optype = r_anal_optype_tostring (ds->analop.type);
		if (optype && *optype) {
			return strstr (ds->strip, optype);
		}
	}
	return false;
}

static void ds_highlight_word(RDisasmState *ds, char *word, char *color) {
	char *source = ds->opstr? ds->opstr: ds->asmop.mnemonic;
	const char *color_reset = line_highlighted (ds) ? ds->color_linehl : Color_RESET_BG;
	char *asm_str = r_str_highlight (source, word, color, color_reset);
	if (asm_str) {
		if (source == ds->opstr) {
			free (ds->opstr);
		}
		ds->opstr = asm_str;
	}
}

static void __replaceImports(RDisasmState *ds) {
	if (ds->core->anal->imports) {
		char *imp;
		RListIter *iter;
		r_list_foreach (ds->core->anal->imports, iter, imp) {
			ds->opstr = r_str_replace (ds->opstr, imp,  ".", 1);
		}
	}
	if (ds->fcn && ds->fcn->imports) {
		char *imp;
		RListIter *iter;
		r_list_foreach (ds->fcn->imports, iter, imp) {
			ds->opstr = r_str_replace (ds->opstr, imp,  ".", 1);
		}
	}
}

static char *get_op_ireg(void *user, ut64 addr) {
	RCore *core = (RCore *)user;
	char *res = NULL;
	RAnalOp *op = r_core_anal_op (core, addr, 0);
	if (op && op->ireg) {
		res = strdup (op->ireg);
	}
	r_anal_op_free (op);
	return res;
}

static st64 get_ptr_at(RAnalFunction *fcn, st64 delta, ut64 addr) {
	return r_anal_function_get_var_stackptr_at (fcn, delta, addr);
}

static const char *get_reg_at(RAnalFunction *fcn, st64 delta, ut64 addr) {
	return r_anal_function_get_var_reg_at (fcn, delta, addr);
}

static const char *ds_call_type_at(RAnal *anal, ut64 addr) {
	return sdb_const_getf (anal->sdb_types, NULL,
		"calllink.%08" PFMT64x, addr);
}

static char *ds_typed_call_pseudo(RDisasmState *ds) {
	const char *name = ds_call_type_at (ds->core->anal, ds->at);
	if (!name) {
		return NULL;
	}
	const ut32 type = ds->analop.type & R_ANAL_OP_TYPE_MASK;
	if (type != R_ANAL_OP_TYPE_UCALL
			&& type != R_ANAL_OP_TYPE_UCCALL) {
		return NULL;
	}
	Sdb *TDB = ds->core->anal->sdb_types;
	const char *cc = r_anal_cc_func (ds->core->anal, name);
	int argc;
	if (!cc || !r_type_func_args_count (TDB, name, &argc)) {
		return NULL;
	}
	RStrBuf *sb = r_strbuf_new (name);
	r_strbuf_append (sb, " (");
	int i;
	for (i = 0; i < argc; i++) {
		const char *loc = r_anal_cc_argloc (ds->core->anal,
			cc, i, 0, argc);
		if (!loc) {
			loc = r_type_func_args_name (TDB, name, i);
		}
		if (i > 0) {
			r_strbuf_append (sb, ", ");
		}
		r_strbuf_append (sb, r_str_get (loc));
	}
	r_strbuf_append (sb, ")");
	return r_strbuf_drain (sb);
}

static void ds_build_op_str(RDisasmState *ds, bool print_color) {
	RCore *core = ds->core;
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ds->core->rasm->config);
	// if (ds->show_trace_color && ds->show_trace) {
	if (ds->show_trace_color && ds->show_color) {
		bool extraspace = true;
		if (ds->fcn) {
			RAnalBlock *bb = ds_bbat (ds, ds->fcn, ds->at);
			if (bb && (bb->color.r || bb->color.g || bb->color.b)) {
				RColor bg = { .r2 = bb->color.r, .g2 = bb->color.g, .b2 = bb->color.b, };
				bg.a = ALPHA_FGBG;
				bg.r2 = bb->color.r;
				bg.g2 = bb->color.g;
				bg.b2 = bb->color.b;
				// RColor bg = { .r2 = bb->color.r, .g2 = bb->color.g, .b2 = bb->color.b, };
				char *color = r_cons_rgb_str (core->cons, NULL, -1, &bg); // &bb->color);
				r_cons_printf (core->cons, "%s_%s ", color, Color_RESET);
				free (color);
				extraspace = false;
			}
		}
		if (!ds->show_trace) {
			extraspace = false;
		}
		if (extraspace) {
			r_cons_printf (core->cons, "  ");
		}
	}
	if (ds->use_esil) {
		free (ds->opstr);
		if (*R_STRBUF_SAFEGET (&ds->analop.esil)) {
			ds->opstr = strdup (R_STRBUF_SAFEGET (&ds->analop.esil));
		} else {
			ds->opstr = strdup (",");
		}
		return;
	}
	if (ds->decode) {
		free (ds->opstr);
		ds->opstr = r_anal_op_tostring (core->anal, &ds->analop);
		return;
	}
	if (!ds->opstr) {
		// asmop works, analop fails hard
		ds->opstr = strdup (r_str_get (ds->asmop.mnemonic));
	}
	if (ds->pseudo) {
		// applied before any substitution: subvar and flag names must land on pseudo output
		char *res = r_asm_parse_pseudo (core->rasm, ds->opstr);
		if (res) {
			free (ds->opstr);
			ds->opstr = res;
		}
		char *call = ds_typed_call_pseudo (ds);
		if (call) {
			free (ds->opstr);
			ds->opstr = call;
		}
	}
	/* initialize */
	core->rasm->parse->subrel = r_config_get_b (core->config, "asm.sub.rel");
	core->rasm->parse->subreg = r_config_get_b (core->config, "asm.sub.reg");
	core->rasm->parse->subrel_addr = 0;
	if (core->rasm->parse->subrel
			&& (ds->analop.type == R_ANAL_OP_TYPE_LEA
				|| ds->analop.type == R_ANAL_OP_TYPE_MOV
				|| ds->analop.type == R_ANAL_OP_TYPE_CMP)
			&& ds->analop.ptr != UT64_MAX) {
		core->rasm->parse->subrel_addr = ds->analop.ptr;
	}
	if (ds->subvar && ds->opstr) {
		ut64 at = ds->vat;
		RAnalFunction *f = fcnIn (ds, at, R_ANAL_FCN_TYPE_NULL);
		core->rasm->parse->get_op_ireg = get_op_ireg;
		core->rasm->parse->get_ptr_at = get_ptr_at;
		core->rasm->parse->get_reg_at = get_reg_at;
		char *res = r_asm_parse_subvar (core->rasm, f, at, ds->analop.size, ds->opstr);
		if (res) {
			free (ds->opstr);
			ds->opstr = res;
		}
		if (core->rasm->parse->subrel) {
			RVecAnalRef *refs = r_anal_refs_get (core->anal, at);
			if (refs) {
				RAnalRef *ref;
				R_VEC_FOREACH (refs, ref) {
					int rt = R_ANAL_REF_TYPE_MASK (ref->type);
					if ((rt == R_ANAL_REF_TYPE_DATA || rt == R_ANAL_REF_TYPE_STRN) && ds->analop.type == R_ANAL_OP_TYPE_LEA) {
						core->rasm->parse->subrel_addr = ref->addr;
						break;
					}
				}
			}
			RVecAnalRef_free (refs);
		}
	}
	char *res = ds_sub_jumps (ds, ds->opstr);
	if (res) {
		free (ds->opstr);
		ds->opstr = res;
	}
	if (ds->immtrim) {
		char *res = r_asm_parse_immtrim (core->rasm, ds->opstr);
		if (res) {
			free (ds->opstr);
			ds->opstr = res;
		}
		return;
	}
	if (ds->hint && ds->hint->opcode) {
		free (ds->opstr);
		ds->opstr = strdup (ds->hint->opcode);
	}
	if (ds->subnames) {
		RSpace *ofs = core->rasm->parse->flagspace;
		RSpace *fs = ds->flagspace_ports;
		if (ds->analop.type == R_ANAL_OP_TYPE_IO) {
			core->rasm->parse->notin_flagspace = NULL;
			core->rasm->parse->flagspace = fs;
		} else {
			if (fs) {
				core->rasm->parse->notin_flagspace = fs;
				core->rasm->parse->flagspace = fs;
			} else {
				core->rasm->parse->notin_flagspace = NULL;
				core->rasm->parse->flagspace = NULL;
			}
		}
		if (core->rasm->parse->subrel && ds->analop.refptr) {
			if (core->rasm->parse->subrel_addr == 0) {
				ut64 killme = UT64_MAX;
				r_io_read_i (core->io, ds->analop.ptr, &killme, ds->analop.refptr, be);
				core->rasm->parse->subrel_addr = killme;
			}
		}
		bool isjmp = false;
		if (ds->subjmp) {
			char *str = r_asm_parse_filter (core->rasm, ds->vat, core->flags, ds->hint, ds->opstr);
			if (str) {
				// isjmp = true;
				free (ds->opstr);
				ds->opstr = str;
			}
		}
		switch (ds->analop.type & R_ANAL_OP_TYPE_MASK) {
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_JMP:
			isjmp = true;
			break;
		}
		if (ds->subvar && !isjmp) {
			// R2_600 - HACK to do subvar outside rparse becacuse the whole rparse api must be rewritten
			char *ox = strstr (ds->opstr, "0x");
			if (ox && ox > ds->opstr) {
				// if opcode contains "switch.0x" we wont replace it again "switch.switch.0x"
				char *pox = ox - 1;
				if (*pox == '.') {
					ox = NULL;
				} else if (!strcmp (core->rasm->config->arch, "m68k")) {
					// Leave displacement operands to the m68k filter.
					const char *digits = ox + 2;
					if (digits[strspn (digits, "0123456789abcdefABCDEF")] == '(') {
						ox = NULL;
					}
				}
			}
			if (ox) {
				char *e = strchr (ox, ']');
				if (!e) {
					e = strchr (ox, ',');
					if (!e) {
						e = strchr (ox, ')');
						if (!e) {
							e = "";
						}
					}
				}
				e = strdup (e);
				ut64 addr = r_num_get (NULL, ox);
				if (addr > ds->min_ref_addr) {
					const RVecFlagItemPtr *ls = r_flag_get_vec (ds->core->flags, addr);
					RFlagItem *fi;
					RFlagItem **iter;
					r_flag_item_vec_foreach (ls, iter, fi) {
						const char *fsname = R_UNWRAP3 (fi, space, name);
						if (fsname && R_STR_CMP_ANY (fsname, "format", "segments", "sections", R_FLAGS_FS_REGISTERS)) {
							// ignore
						} else {
							const char *n = (core->flags->realnames) ? fi->realname? fi->realname: fi->name: fi->name;
							if (strlen (n) > 3) {
								char *opstrx = r_str_ndup (ds->opstr, ox - ds->opstr);
								char *newox = r_str_newf ("%s%s%s", opstrx, n, e);
								free (ds->opstr);
								ds->opstr = newox;
								free (opstrx);
								break;
							}
						}
					}
				}
				free (e);
			}
		}
		core->rasm->parse->flagspace = ofs;
	} else {
		r_str_trim (ds->opstr); // trim before coloring git
	}
	__replaceImports (ds);
	char *asm_str = colorize_asm_string (core, ds, print_color);
	if (asm_str) {
		free (ds->opstr);
		ds->opstr = asm_str;
	}
	r_str_trim (ds->opstr);
	if (ds->show_color) {
		const char *wcdata = r_meta_get_string (ds->core->anal, R_META_TYPE_HIGHLIGHT, ds->at);
		int i, argc = 0;
		char **wc_array = r_str_argv (wcdata, &argc);
		for (i = 0; i < argc; i++) {
			char *bgcolor = strchr (wc_array[i], '\x1b');
			if (bgcolor) {
				char *word = r_str_ndup (wc_array[i], bgcolor - wc_array[i]);
				ds_highlight_word (ds, word, bgcolor);
				free (word);
			}
		}
		r_str_argv_free (wc_array);
	}
}

static void ds_hint_begin(RDisasmState *ds, ut64 at) {
	RCore *core = ds->core;
	r_anal_hint_free (ds->hint);
	ds->hint = r_anal_hint_get (core->anal, at);
	if (ds->hint_syntax) {
		r_config_set (core->config, "asm.syntax", ds->hint_syntax);
		ds->hint_syntax = NULL;
	}
	if (ds->hint) {
		/* syntax */
		if (ds->hint->syntax) {
			if (!ds->hint_syntax) {
				ds->hint_syntax = strdup (r_config_get (core->config, "asm.syntax"));
			}
			r_config_set (core->config, "asm.syntax", ds->hint->syntax);
		}
		if (ds->hint->high) {
			/* TODO: do something here */
		}
	}
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, at, 0);
	if (fcn && (fcn->bits == 16 || fcn->bits == 32)) {
		if (!ds->hint) {
			ds->hint = R_NEW0 (RAnalHint);
		}
		ds->hint->bits = fcn->bits;
		ds->hint->new_bits = fcn->bits;
	}
	if (ds->default_immbase) {
		if (!ds->hint) {
			ds->hint = R_NEW0 (RAnalHint);
			ds->hint->type = R_ANAL_ADDR_HINT_TYPE_IMMBASE;
		}
		ds->hint->immbase = ds->default_immbase;
	}
}

static void ds_pre_line(RDisasmState *ds) {
	ds_setup_pre (ds, false, false);
	ds_print_pre (ds, true);
	char *tmp = ds->line;
	char *tmp_col = ds->line_col;
	ds->line = ds->refline2;
	ds->line_col = ds->prev_line_col;
	ds_print_lines_left (ds);
	ds->line = tmp;
	ds->line_col = tmp_col;
}

static void ds_begin_line_with_arrow(RDisasmState *ds, ut64 arrow) {
	if (ds->pj) {
		pj_o (ds->pj);
		pj_kn (ds->pj, "addr", ds->vat);
		if (arrow != UT64_MAX) {
			pj_kn (ds->pj, "arrow", arrow);
		}
	}
	size_t buflen;
	r_cons_get_buffer (ds->core->cons, &buflen);
	ds->buf_line_begin = buflen;
	ds->function_line = false;
}

static void ds_begin_line(RDisasmState *ds) {
	ut64 arrow = UT64_MAX;
	if (ds->pj) {
		RAnalRefline *ref;
		RListIter *iter;
		r_list_foreach (ds->core->anal->reflines, iter, ref) {
			if (ref->from == ds->vat) {
				arrow = ref->to;
				break;
			}
		}
	}
	ds_begin_line_with_arrow (ds, arrow);
	if (!ds->pj && ds->asm_hint_pos == -1) {
		if (!ds_print_core_vmode (ds, ds->asm_hint_pos)) {
			r_cons_printf (ds->core->cons, "    ");
		}
	}
}

static void ds_begin_function_line(RDisasmState *ds) {
	ds_begin_line (ds);
	ds->function_line = true;
}

static void ds_color_function_line(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	const char *bg = cons->context->pal.fcn_bg;
	if (!ds->show_color || cons->context->cpal.fcn_bg.a == ALPHA_RESET || R_STR_ISEMPTY (bg)) {
		return;
	}
	size_t len;
	const char *buf = r_cons_get_buffer (cons, &len);
	if (!buf || ds->buf_line_begin >= len || len - ds->buf_line_begin > ST32_MAX) {
		return;
	}
	char *line = r_str_ansi_resetbg (buf + ds->buf_line_begin, bg);
	if (line) {
		r_cons_drop (cons, len - ds->buf_line_begin);
		r_cons_printf (cons, "%s%s%s", bg, line, Color_RESET);
		if (ds->pj) {
			const RColor color = cons->context->cpal.fcn_bg;
			char *rgb = r_str_newf ("#%02x%02x%02x", color.r, color.g, color.b);
			pj_ks (ds->pj, "background", rgb);
			free (rgb);
		}
		free (line);
	}
}

static void ds_newline(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	if (ds->function_line) {
		ds->function_line = false;
		ds_color_function_line (ds);
	}
	if (ds->pj) {
		const bool is_html = r_config_get_b (ds->core->config, "scr.html");
		if (is_html) {
			char *s = r_str_html_strip (r_cons_get_buffer (cons, NULL), NULL);
			pj_ks (ds->pj, "text", s);
			free (s);
		} else {
			pj_ks (ds->pj, "text", r_cons_get_buffer (cons, NULL));
		}
		r_cons_reset (cons);
		pj_end (ds->pj);
	} else {
		r_cons_newline (cons);
	}
}

static void ds_begin_cont(RDisasmState *ds) {
	ds_begin_line (ds);
	ds_setup_print_pre (ds, false, false);
	if (!ds->linesright && ds->show_lines_jmp && ds->line) {
		RAnalRefStr *refstr = r_anal_reflines_str (ds->core, ds->at,
				ds->linesopts | R_ANAL_REFLINE_TYPE_MIDDLE_AFTER);
		ds_print_ref_lines (ds, refstr->str, refstr->cols, false);
		r_anal_reflines_str_free (refstr);
	}
}

static void ds_begin_comment(RDisasmState *ds) {
	if (ds->show_cmt_right) {
		ds_comment_align (ds);
	} else {
		ds_begin_line (ds);
		ds_pre_xrefs (ds, false);
	}
}

// Commands may invalidate every borrowed analysis or configuration pointer.
static char *ds_run_core_command(RDisasmState *ds, const char *str, bool capture) {
	RCore *core = ds->core;
	char *cmd = strdup (r_str_get (str));
	if (!cmd) {
		return NULL;
	}
	if (!ds->saved_block) {
		ut8 *block = r_mem_dup (core->block, core->blocksize);
		if (!block) {
			free (cmd);
			return NULL;
		}
		ds->saved_block = core->block;
		ds->saved_blocksize = core->blocksize;
		core->block = block;
	}
	const ut64 pdf_addr = ds->pdf? ds->pdf->addr: UT64_MAX;
	const int blocksize = core->blocksize;
	char *output = NULL;
	if (capture) {
		output = r_core_cmd_str_at (core, ds->at, cmd);
	} else {
		const ut64 addr = core->addr;
		r_core_cmd0 (core, cmd);
		r_core_seek (core, addr, true);
	}
	free (cmd);
	r_core_block_size (core, blocksize);
	if (ds->pdf) {
		ds->pdf = r_anal_get_function_at (core->anal, pdf_addr);
		if (!ds->pdf) {
			ds->count = ds->lines + 1;
		}
	}
	ds->fcn = r_anal_get_fcn_in (core->anal, ds->at, R_ANAL_FCN_TYPE_NULL);
	ds->_bbget_fcn = NULL;
	ds->_bbget_bb = NULL;
	ds->lastflag = NULL;
	ds->sfi.name = NULL;
	ds->ocomment = NULL;
	ds->cursor_switch_op = NULL;
	ds->mid_oplen = -1;
	ds_refresh_refs (ds);
	return output;
}

// Embedded commands come from metadata and must not run inside the sandbox.
static char *ds_run_command(RDisasmState *ds, const char *str, bool capture) {
	if (!r_sandbox_check (R_SANDBOX_GRAIN_EXEC)) {
		return NULL;
	}
	return ds_run_core_command (ds, str, capture);
}

static void ds_print_pins(RDisasmState *ds) {
	RCore *core = ds->core;
	const char *lepin = r_anal_pin_at (core->anal, ds->at);
	if (R_STR_ISNOTEMPTY (lepin)) {
	 	ds_begin_comment (ds);
		ds_comment (ds, true, "%s [aep: %s]", ds->cmtoken, lepin);
		if (r_str_startswith (lepin, "soft.")) {
			const char *cmd = r_anal_pin_get (core->anal, lepin);
			if (cmd) {
				r_cons_newline (ds->core->cons);
				ds_run_command (ds, cmd, false);
			}
		}
	}
}

static void ds_show_refs(RDisasmState *ds) {
	if (!ds->show_cmtrefs) {
		return;
	}

	RVecAnalRef *refs = r_anal_xrefs_get_from (ds->core->anal, ds->at);
	if (!refs) {
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		const char *cmt = r_meta_get_string (ds->core->anal, R_META_TYPE_COMMENT, ref->addr);
		const RVecFlagItemPtr *fls = r_flag_get_vec (ds->core->flags, ref->addr);
		RFlagItem **iter2;
		RFlagItem *fis;
		r_flag_item_vec_foreach (fls, iter2, fis) {
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s (%s)", ds->cmtoken, fis->name);
		}

		// ds_align_comment (ds);
		if (ds->show_color) {
			r_cons_print (ds->core->cons, ds->color_comment);
		}
		if (cmt) {
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s (%s)", ds->cmtoken, cmt);
		}
		if (R_ANAL_REF_TYPE_MASK (ref->type) == R_ANAL_REF_TYPE_CALL) {
			RAnalOp aop;
			ut8 buf[12];
			r_io_read_at (ds->core->io, ref->at, buf, sizeof (buf));
			int opsz = r_anal_op (ds->core->anal, &aop, ref->at, buf, sizeof (buf), R_ARCH_OP_MASK_BASIC);
			if (opsz > 0 && (aop.type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_UCALL) {
				RAnalFunction *fcn = r_anal_get_function_at (ds->core->anal, ref->addr);
				ds_begin_comment (ds);
				if (fcn) {
					ds_comment (ds, true, "%s %s", ds->cmtoken, fcn->name);
				} else {
					ds_comment (ds, true, "%s 0x%" PFMT64x, ds->cmtoken, ref->addr);
				}
			}
			r_anal_op_fini (&aop);
		}
		ds_print_color_reset (ds);
	}
	RVecAnalRef_free (refs);
}

static void ds_show_anos(RDisasmState *ds) {
	if (ds->show_anos && r_anal_get_function_at (ds->core->anal, ds->at)) {
		r_core_call_at (ds->core, ds->at, "anol");
	}
}

// exception region markers describe a range, they don't name the code they cover
static RFlagItem *closest_named_flag(RCore *core, ut64 addr) {
	RFlagItem *f = r_flag_get_at (core->flags, addr, true);
	while (f && f->addr > 0 && f->space && !strcmp (f->space->name, R_FLAGS_FS_TRYCATCH)) {
		f = r_flag_get_at (core->flags, f->addr - 1, true);
	}
	return f;
}

static void ds_begin_xref_line(RDisasmState *ds, bool at_entry) {
	ds_begin_line (ds);
	ds->function_line = at_entry;
	ds_pre_xrefs (ds, at_entry);
}

typedef struct {
	ut64 addr;
	char perm;
} RDisasmXref;

R_VEC_TYPE (RVecDisasmXref, RDisasmXref);

static void ds_xref_group_append(RVecDisasmXref *group, RAnalRef *ref, ut64 addr) {
	const RDisasmXref xref = { .addr = addr, .perm = r_anal_ref_perm_tochar (ref) };
	RVecDisasmXref_push_back (group, &xref);
}

static void ds_show_xrefs(RDisasmState *ds) {
	RCore *core = ds->core;
	char *name, *realname;
	if (!ds->show_xrefs || !ds->show_comments) {
		return;
	}
	char keyhint[64] = " ";
	if (core->vmode && core->addr == ds->at && r_config_get_b (core->config, "scr.interactive")) {
		const char *hintcolor = ds->pal_hint;
		const char *commentcolor = ds->color_comment;
		snprintf (keyhint, sizeof (keyhint), "%s[x] %s", hintcolor, commentcolor);
	} else {
		strcpy (keyhint, " ");
	}
	/* show xrefs */
	RVecAnalRef *xrefs = r_anal_xrefs_get (core->anal, ds->at);
	if (!xrefs) {
		return;
	}
	RAnalRef *refi;
	if (!ds->asm_xrefs_code) {
		RAnalRef *visible = R_VEC_START_ITER (xrefs);
		R_VEC_FOREACH (xrefs, refi) {
			if (R_ANAL_REF_TYPE_MASK (refi->type) == R_ANAL_REF_TYPE_CODE) {
				continue;
			}
			if (visible != refi) {
				*visible = *refi;
			}
			visible++;
		}
		RVecAnalRef_erase_back (xrefs, visible);
	}
	const size_t length = RVecAnalRef_length (xrefs);
	if (!length) {
		RVecAnalRef_free (xrefs);
		return;
	}
	// only show fcnline in xrefs when addr is not the beginning of a function
	const bool at_entry = ds->fcn && ds->fcn->addr == ds->at;
	if (length > ds->maxrefs) {
		ds_begin_xref_line (ds, at_entry);
		ds_comment (ds, false, "%s;%sXREFS(%zu)",
			ds->show_color? ds->pal_comment: "", keyhint, length);
		if (ds->show_color) {
			ds_print_color_reset (ds);
		}
		ds_newline (ds);
		RVecAnalRef_free (xrefs);
		return;
	}
	const RAnalRef *end = R_VEC_END_ITER (xrefs);
	if (length > ds->foldxrefs) {
		int cols = r_cons_get_size (ds->core->cons, NULL);
		cols -= 15;
		cols /= 23;
		cols = cols > 5 ? 5 : cols;
		ds_begin_xref_line (ds, at_entry);
		ds_comment (ds, false, "%s;%sXREFS: ", ds->show_color? ds->pal_comment: "", keyhint);
		int count = 0;
		R_VEC_FOREACH (xrefs, refi) {
			const char *t = r_anal_ref_type_tostring (refi->type);
			if (t && strcmp (t, "NULL")) {
				ds_comment (ds, false, "%s 0x%08"PFMT64x"  ", t, refi->addr);
			} else {
				ds_comment (ds, false, "0x%08"PFMT64x"  ", refi->addr);
			}
			if (count == cols) {
				if (refi + 1 != end) {
					ds_print_color_reset (ds);
					ds_newline (ds);
					ds_begin_xref_line (ds, at_entry);
					ds_comment (ds, false, "%s; XREFS: ", ds->show_color? ds->pal_comment: "");
				}
				count = 0;
			} else {
				count++;
			}
		}
		ds_print_color_reset (ds);
		ds_newline (ds);
		RVecAnalRef_free (xrefs);
		return;
	}

	RVecDisasmXref group = {0};
	if (!RVecDisasmXref_reserve (&group, length)) {
		RVecAnalRef_free (xrefs);
		return;
	}
	RAnalFunction *next_fun = fcnIn (ds, R_VEC_START_ITER (xrefs)->addr, -1);
	R_VEC_FOREACH (xrefs, refi) {
		RAnalFunction *fun = next_fun;
		const RAnalRef *next = refi + 1;
		const bool has_next = next != end && next->at == ds->at;
		next_fun = has_next ? fcnIn (ds, next->addr, -1) : NULL;
		if (refi->at == ds->at) {
			realname = NULL;
			if (fun) {
				ds_xref_group_append (&group, refi, refi->addr);
				if (next_fun && next_fun->addr == fun->addr) {
					continue;
				}
				if (ds->asm_demangle) {
					RFlagItem *f = r_flag_get_by_spaces (core->flags, false, fun->addr, R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL);
					if (f && f->demangled && f->realname) {
						realname = strdup (f->realname);
					}
				}
				name = strdup (fun->name);
			} else {
				RFlagItem *f = closest_named_flag (core, refi->addr);
				if (f) {
					ds_xref_group_append (&group, refi, refi->addr - f->addr);
					const RFlagItem *next_f = has_next && !next_fun ? closest_named_flag (core, next->addr) : NULL;
					if (next_f && f->addr == next_f->addr) {
						continue;
					}
					if (ds->asm_demangle) {
						RFlagItem *f_sym = f;
						if (!r_str_startswith (f_sym->name, "sym.")) {
							f_sym = r_flag_get_by_spaces (core->flags, false, f->addr,
									R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL);
						}
						if (f_sym && f_sym->demangled && f_sym->realname) {
							f = f_sym;
							realname = strdup (f->realname);
						}
					}
					name = strdup (f->name);
				} else {
					name = strdup ("unk");
				}
			}
			ds_begin_xref_line (ds, at_entry);
			const char *plural = RVecDisasmXref_length (&group) > 1 ? "S" : "";
			const char* plus = fun ? "" : "+";
			ds_comment (ds, false, "%s%s%s%s XREF%s from %s%s",
				COLOR (ds, pal_comment), ds->cmtoken, keyhint, r_anal_ref_type_tostring (refi->type), plural,
				realname ? realname : name, RVecDisasmXref_empty (&group)? "": " @ ");
			const RDisasmXref *xref;
			R_VEC_FOREACH (&group, xref) {
				ds_comment (ds, false, "%s%s0x%"PFMT64x"(%c)",
					xref == R_VEC_START_ITER (&group)? "": ", ", plus, xref->addr, xref->perm);
			}
			if (realname && (!fun || r_anal_get_function_at (core->anal, ds->at))) {
				const char *pad = ds->show_cmt_right ? "" : " ";
				if (!ds->show_cmt_right) {
					ds_newline (ds);
					ds_begin_xref_line (ds, at_entry);
				}
				ds_comment (ds, false, " %s%s %s", pad, ds->cmtoken, name);
			}
			ds_comment (ds, false, "%s", COLOR_RESET (ds));
			ds_newline (ds);
			RVecDisasmXref_clear (&group);
			R_FREE (name);
			free (realname);
		} else {
			R_LOG_ERROR ("Corrupted database?");
		}
	}
	RVecDisasmXref_fini (&group);
	RVecAnalRef_free (xrefs);
}

static void ds_atabs_option(RDisasmState *ds) {
	R_RETURN_IF_FAIL (ds);
	int n, i = 0, word = 0;
	bool comma = false;
	int brackets = 0;

	if (!ds->atabs) {
		return;
	}
	size_t bufasm_len = strlen (ds->asmop.mnemonic);
	size_t size = (bufasm_len * (ds->atabs + 1)) + 8;
	if (size < 1 || size < bufasm_len) {
		return;
	}
	RStrBuf *sb = r_strbuf_new ("");
	char *b, *ob = (ds->opstr)? strdup (ds->opstr): strdup (ds->asmop.mnemonic);
	for (b = ob; b && *b; b++, i++) {
		r_strbuf_append_n (sb, b, 1);
		if (*b == '(' || *b == '[') {
			brackets++;
		}
		if (*b == ')' || *b == ']') {
			brackets--;
		}
		if (*b == ',') {
			comma = true;
		}
		if (*b != ' ') {
			continue;
		}
		if (word > 0 && !comma) {
			continue;
		}
		if (brackets > 0) {
			continue;
		}
		comma = false;
		brackets = 0;
		n = (ds->atabs - i);
		if (n < 1) {
			n = 1;
		}
		r_strbuf_pad (sb, ' ', n);
		i = 0;
		word++;
		if (ds->atabsonce) {
			r_strbuf_append (sb, b + 1);
			break;
		}
	}
	free (ob);
	free (ds->opstr);
	ds->opstr = r_strbuf_drain (sb);
}

static int handleMidFlags(RCore *core, RDisasmState *ds, bool print) {
	int i;

	ds->midflags = r_config_get_i (core->config, "asm.flags.middle");
	ds->hasMidflag = false;
	if (ds->midcursor && core->print->cur != -1) {
		ut64 cur = core->addr + core->print->cur;
		ut64 from = ds->at;
		ut64 to = ds->at + ds->oplen;
		if (cur > from && cur < to) {
			return cur - from;
		}
	}
	if (ds->midflags == R_MIDFLAGS_HIDE) {
		return 0;
	}

	const bool jump = ds->oplen > 2 && !core->flags->mask && ds->at <= UT64_MAX - ds->oplen;
	for (i = 1; i < ds->oplen; i++) {
		if (jump) {
			const RFlagsAtOffset *next = r_skiplist_get_geq_key (core->flags->by_addr, ds->at + i);
			if (!next || next->addr - ds->at >= (ut64)ds->oplen) {
				return 0;
			}
			i = next->addr - ds->at;
		}
		RFlagItem *fi = r_flag_get_in (core->flags, ds->at + i);
		if (fi && fi->name) {
			const char *finame = fi->name;
			if (r_anal_get_block_at (core->anal, ds->at)) {
				ds->midflags = ds->midflags? R_MIDFLAGS_SHOW: R_MIDFLAGS_HIDE;
			}
			if (ds->midflags == R_MIDFLAGS_REALIGN && ((finame[0] == '$') || (fi->realname && fi->realname[0] == '$'))) {
				i = 0;
			} else if (r_str_startswith (finame, "hit.")) { // use search.prefix ?
				i = 0;
			} else if (r_str_startswith (finame, "str.")) {
				ut64 flag_meta_size = 0;
				RAnalMetaItem *flag_mi = r_meta_get_at (core->anal, ds->at + i, R_META_TYPE_STRING, &flag_meta_size);
				if (flag_mi) {
					ds->midflags = R_MIDFLAGS_REALIGN;
				} else {
					ut64 meta_size = 0;
					RAnalMetaItem *mi = r_meta_get_at (core->anal, ds->at, R_META_TYPE_STRING, &meta_size);
					if (mi && meta_size > 0 && (ds->at + i) < (ds->at + meta_size)) {
						continue;
					}
					ds->midflags = R_MIDFLAGS_REALIGN;
				}
			} else if (r_str_startswith (finame, "reloc.")) {
				continue;
			}
			if (ds->midflags == R_MIDFLAGS_SYMALIGN) {
				if (!r_str_startswith (finame, "sym.")) {
					continue;
				}
			}
			ds->hasMidflag = true;
			return i;
		}
	}
	return 0;
}

static int bb_addr_cmp(const void *incoming, const RBNode *in_tree, void *user) {
	const ut64 addr = *(const ut64 *)incoming;
	const RAnalBlock *bb = container_of (in_tree, const RAnalBlock, _rb);
	return (addr > bb->addr) - (addr < bb->addr);
}

static int handleMidBB(RCore *core, RDisasmState *ds) {
	ds->hasMidbb = false;
	R_RETURN_VAL_IF_FAIL (core->anal, 0);
	if (ds->oplen < 2 || ds->at == UT64_MAX) {
		return 0;
	}
	// find the first block starting after the first byte of the instruction
	ut64 addr = ds->at + 1;
	RBNode *node = r_rbtree_lower_bound (core->anal->bb_tree, &addr, bb_addr_cmp, NULL);
	if (node) {
		const ut64 delta = container_of (node, RAnalBlock, _rb)->addr - ds->at;
		if (delta < ds->oplen) {
			ds->hasMidbb = true;
			return (int)delta;
		}
	}
	return 0;
}

static void ds_update_mid_marks(RDisasmState *ds) {
	if (ds->mid_at == ds->at && ds->mid_oplen == ds->oplen) {
		return;
	}
	ds->midflag_skip = handleMidFlags (ds->core, ds, true);
	ds->hasMidbb = false;
	ds->midbb_skip = ds->midbb? handleMidBB (ds->core, ds): 0;
	ds->mid_at = ds->at;
	ds->mid_oplen = ds->oplen;
}

R_API int r_core_flag_in_middle(RCore *core, ut64 at, int oplen, int *midflags) {
	R_RETURN_VAL_IF_FAIL (midflags, 0);
	RDisasmState ds = {
		.at = at,
		.oplen = oplen,
		.midflags = *midflags
	};
	int ret = handleMidFlags (core, &ds, true);
	*midflags = ds.midflags;
	return ret;
}

R_API int r_core_bb_starts_in_middle(RCore *core, ut64 at, int oplen) {
	RDisasmState ds = {
		.core = core,
		.at = at,
		.oplen = oplen
	};
	return handleMidBB (core, &ds);
}

static void ds_print_show_cursor(RDisasmState *ds) {
	RCore *core = ds->core;
	if (!ds->show_marks) {
		return;
	}
	RCons *cons = core->cons;
	ut64 cursor_addr = core->addr + ds->cursor;
	bool has_cursor = core->print->cur_enabled &&
		cursor_addr >= ds->at &&
		cursor_addr < (ds->at + ds->asmop.size);

	bool has_bp = r_bp_get_at (core->dbg->bp, ds->at);
	ds_update_mid_marks (ds);

	const bool use_utf = cons->use_utf8;
	const bool has_mid = ds->hasMidflag || ds->hasMidbb;
	const char *bp = use_utf ? (ds->show_color ? Color_RED"●"Color_RESET : "●") : "b";
	RStrBuf sb;
	r_strbuf_init (&sb);
	r_strbuf_append (&sb, has_bp ? bp : " ");
	r_strbuf_append (&sb, has_mid ? "~" : " ");

	int cols = 1;
	if (has_cursor) {
		int diff = cursor_addr - ds->at;
		r_cons_mark (cons, UT64_MAX, "cursor");
		if (use_utf) {
			if (diff) {
				if (diff < 10) {
					r_strbuf_appendf (&sb, "%d", diff);
				} else {
					r_strbuf_append (&sb, "?");
				}
			} else {
				r_strbuf_append (&sb, " ");
			}
			r_strbuf_append (&sb, "▶ ");
			cols = 8;
		} else {
			if (diff == 0) {
				r_strbuf_append (&sb, "*");
			} else if (diff < 10) {
				r_strbuf_appendf (&sb, "%d", diff);
			} else {
				r_strbuf_append (&sb, "?");
			}
		}
	}
	r_strbuf_pad (&sb, ' ', 4 - cols);
	r_cons_print (cons, r_strbuf_get (&sb));
	r_strbuf_fini (&sb);
}

static void ds_pre_xrefs(RDisasmState *ds, bool no_fcnlines) {
	ds_setup_pre (ds, false, false);
	if (ds->pre != DS_PRE_NONE && ds->pre != DS_PRE_EMPTY) {
		ds->pre = no_fcnlines ? DS_PRE_EMPTY : DS_PRE_FCN_MIDDLE;
	}
	ds_print_pre (ds, !no_fcnlines);
	char *tmp = ds->line;
	char *tmp_col = ds->line_col;
	ds->line = ds->refline2;
	ds->line_col = ds->prev_line_col;
	ds_print_lines_left (ds);
	if (!ds->show_offset && ds->show_marks) {
		ds_print_show_cursor (ds);
	}
	ds->line = tmp;
	ds->line_col = tmp_col;
}

//TODO: this function is a temporary fix. All analysis should be based on realsize. However, now for same architectures realisze is not used
static ut32 tmp_get_realsize(RAnalFunction *f) {
	ut32 size = r_anal_function_realsize (f);
	return (size > 0) ? size : r_anal_function_linear_size (f);
}

static void ds_show_functions_argvar(RDisasmState *ds, RAnalFunction *fcn, RAnalVar *var, const char *base, bool is_var, char sign) {
	int delta = var->kind == 'b' ? R_ABS (var->delta + fcn->bp_off) : R_ABS (var->delta);
	const char *pfx = is_var ? VARPREFIX: ARGPREFIX;
	char *constr = r_anal_var_get_constraints_readable (var);
	r_cons_printf (ds->core->cons, "%s%s %s%s%s%s%s %s%s%s%s@ %s%c0x%x",
			COLOR_ARG (ds, color_var), pfx,
			COLOR_ARG (ds, color_var_type), var->type, r_str_endswith (var->type, "*") ? "" : " ",
			COLOR_ARG (ds, color_var_name), var->name,
			COLOR_ARG (ds, color_var_addr), constr? " { ":"", r_str_get (constr), constr? " } ":"",
			base, sign, delta);
	if (ds->show_varsum == -1) {
		char *val = core_varvalue (ds->core, var->name);
		if (val) {
			r_str_replace_char (val, '\n', '\0');
			r_cons_printf (ds->core->cons, " = %s", val);
			free (val);
		}
	}
	free (constr);
}

static void print_var_summary(RDisasmState *ds, RAnalFcnVarsCache *cache) {
	const char *numColor = ds->core->cons->context->pal.num;
	int bp_vars = 0;
	int sp_vars = 0;
	int rg_vars = 0;
	int bp_args = 0;
	int sp_args = 0;
	int rg_args = 0;
	const char *bp_vars_color = COLOR_RESET (ds);
	const char *sp_vars_color = COLOR_RESET (ds);
	const char *rg_vars_color = COLOR_RESET (ds);
	const char *bp_args_color = COLOR_RESET (ds);
	const char *sp_args_color = COLOR_RESET (ds);
	const char *rg_args_color = COLOR_RESET (ds);
	RAnalVar **it;
	R_VEC_FOREACH_VARS_CACHE (cache, it) {
		RAnalVar *var = *it;
		if (var->isarg) {
			switch (var->kind) {
			case 'b':
				bp_args++;
				break;
			case 's':
				sp_args++;
				break;
			case 'r':
				rg_args++;
				break;
			}
		} else {
			switch (var->kind) {
			case 'b':
				bp_vars++;
				break;
			case 's':
				sp_vars++;
				break;
			case 'r':
				rg_vars++;
				break;
			}
		}
	}
	RCons *cons = ds->core->cons;
	if (bp_vars) { bp_vars_color = numColor; }
	if (sp_vars) { sp_vars_color = numColor; }
	if (rg_vars) { rg_vars_color = numColor; }
	if (bp_args) { bp_args_color = numColor; }
	if (sp_args) { sp_args_color = numColor; }
	if (rg_args) { rg_args_color = numColor; }
	if (ds->show_varsum == 4) {
		int total_args = bp_args + sp_args + rg_args;
		int total_vars = bp_vars + sp_vars + rg_vars;
		if (total_args > 0 || total_vars > 0) {
			ds_begin_function_line (ds);
			ds_print_pre (ds, true);
		}
		if (total_args > 0) {
			r_cons_printf (cons, "`- args(");
			const char *comma = "";
			int minsprange = ST32_MAX;
			int maxsprange = 0;
			R_VEC_FOREACH_VARS_CACHE (cache, it) {
				RAnalVar *var = *it;
				if (var->isarg) {
					if (var->kind == 'r') {
						r_cons_printf (cons, "%s%s", comma, var->regname);
						comma = ", ";
					} else {
						ut64 v = R_ABS (var->delta);
						if (v > maxsprange) {
							maxsprange = v;
						}
						if (v < minsprange) {
							minsprange = v;
						}
					}
				}
			}
			if (maxsprange > 0) {
				r_cons_printf (cons, "%ssp[0x%x..0x%x]", comma, minsprange, maxsprange);
			}
			if (total_vars > 0) {
				r_cons_printf (cons, ") ");
			} else {
				r_cons_printf (cons, ")");
			}
		}
		if (total_vars > 0) {
			if (total_args < 1) {
				r_cons_printf (cons, "afv: ");
			}
			const char *comma = "";
			r_cons_printf (cons, "vars(");
			int minsprange = ST32_MAX;
			int maxsprange = 0;
			R_VEC_FOREACH_VARS_CACHE (cache, it) {
				RAnalVar *var = *it;
				if (!var->isarg) {
					if (var->kind == 'r') {
						r_cons_printf (cons, "%s%s", comma, var->regname);
						comma = ", ";
					} else {
						ut64 v = R_ABS (var->delta);
						if (v > maxsprange) {
							maxsprange = v;
						}
						if (v < minsprange) {
							minsprange = v;
						}
					}
				}
			}
			if (maxsprange > 0) {
				r_cons_printf (cons, "%s%d:sp[0x%x..0x%x]", comma, total_vars, minsprange, maxsprange);
			}
			r_cons_printf (cons, ")");
		}
		if (total_args > 0 || total_vars > 0) {
			ds_newline (ds);
		}
		return;
	}
	if (ds->show_varsum == 3) {
		ds_begin_function_line (ds);
		ds_print_pre (ds, true);
		int total_args = bp_args + sp_args + rg_args;
		if (total_args > 0) {
			r_cons_printf (cons, "afv: args(");
			const char *comma = "";
			if (rg_args) {
				r_cons_printf (cons, "reg:%d", rg_args);
				comma = ",";
			}
			if (sp_args) {
				r_cons_printf (cons, "%ssp:%d", comma, sp_args);
			}
			if (bp_args) {
				r_cons_printf (cons, "%sbp:%d", comma, rg_args);
			}
			r_cons_printf (cons, ") ");
		}
		int total_vars = bp_vars + sp_vars + rg_vars;
		if (total_vars > 0) {
			if (total_args < 1) {
				r_cons_printf (cons, "afv: ");
			}
			const char *comma = "";
			r_cons_printf (cons, "vars(");
			if (rg_vars) {
				r_cons_printf (cons, "reg:%d", rg_vars);
			}
			if (sp_vars) {
				r_cons_printf (cons, "%ssp:%d", comma, sp_vars);
			}
			if (bp_vars) {
				r_cons_printf (cons, "%sbp:%d", comma, rg_vars);
			}
			r_cons_printf (cons, ")");
		}
		ds_newline (ds);
		return;
	}
	if (ds->show_varsum == 2) {
		ds_begin_function_line (ds);
		ds_print_pre (ds, true);
		r_cons_printf (cons, "args: %s%d%s %s%d%s %s%d%s",
				bp_args_color, bp_args, COLOR_RESET (ds),
				sp_args_color, sp_args, COLOR_RESET (ds),
				rg_args_color, rg_args, COLOR_RESET (ds));
		ds_newline (ds);
		ds_begin_function_line (ds);
		ds_print_pre (ds, true);
		r_cons_printf (cons, "vars: %s%d%s %s%d%s %s%d%s",
				bp_vars_color, bp_vars, COLOR_RESET (ds),
				sp_vars_color, sp_vars, COLOR_RESET (ds),
				rg_vars_color, rg_vars, COLOR_RESET (ds));
		ds_newline (ds);
		return;
	}
	ds_begin_function_line (ds);
	ds_print_pre (ds, true);
	r_cons_printf (cons, "rg: %s%d%s (vars %s%d%s, args %s%d%s)",
			rg_args || rg_vars ? numColor : COLOR_RESET (ds), rg_args+rg_vars, COLOR_RESET (ds),
			rg_vars_color, rg_vars, COLOR_RESET (ds),
			rg_args_color, rg_args, COLOR_RESET (ds));
	ds_newline (ds);
	ds_begin_function_line (ds);
	ds_print_pre (ds, true);
	r_cons_printf (cons, "bp: %s%d%s (vars %s%d%s, args %s%d%s)",
			bp_args || bp_vars ? numColor : COLOR_RESET (ds), bp_args + bp_vars, COLOR_RESET (ds),
			bp_vars_color, bp_vars, COLOR_RESET (ds),
			bp_args_color, bp_args, COLOR_RESET (ds));
	ds_newline (ds);
	ds_begin_function_line (ds);
	ds_print_pre (ds, true);
	r_cons_printf (cons, "sp: %s%d%s (vars %s%d%s, args %s%d%s)",
			sp_args || sp_vars ? numColor : COLOR_RESET (ds), sp_args+sp_vars, COLOR_RESET (ds),
			sp_vars_color, sp_vars, COLOR_RESET (ds),
			sp_args_color, sp_args, COLOR_RESET (ds));
	ds_newline (ds);

}

static bool empty_signature(const char *s) {
	return (s && !strncmp (s, "void ", 5) && strstr (s, "()"));
}

static void ds_show_functions(RDisasmState *ds) {
	RCore *core = ds->core;
	if (!ds->show_functions) {
		return;
	}
	bool demangle = r_config_get_i (core->config, "bin.demangle");
	bool keep_lib = r_config_get_i (core->config, "bin.demangle.pfxlib");
	bool showSig = ds->show_fcnsig && ds->show_calls;
	bool call = r_config_get_i (core->config, "asm.cmt.calls");
	const char *lang = demangle ? r_config_get (core->config, "bin.lang") : NULL;
	RAnalFunction *f = r_anal_get_function_at (core->anal, ds->at);
	if (!f) {
		return;
	}
	char *fcn_name;
	bool fcn_name_alloc = false; // whether fcn_name needs to be freed by this function
	if (demangle) {
		fcn_name = r_bin_demangle (core->bin->cur, lang, f->name, f->addr, keep_lib);
		if (fcn_name) {
			fcn_name_alloc = true;
		} else {
			fcn_name = f->name;
		}
	} else {
		fcn_name = f->name;
	}
	RCons *cons = ds->core->cons;
	ds_begin_function_line (ds);
	const char *pinstr = f->pin? f->pin: "";
	const char *pinsep = f->pin? " ": "";
	if (f->type == R_ANAL_FCN_TYPE_LOC) {
		r_cons_printf (cons, "%s%s ", COLOR (ds, color_fline), core->cons->vline[LINE_CROSS]); // |-
		if (!showSig) {
			r_cons_printf (cons, "%s%s%s%s%s %"PFMT64u, COLOR (ds, color_floc),
					pinstr, pinsep, fcn_name, COLOR_RESET (ds), r_anal_function_linear_size (f));
			ds_newline (ds);
		}
	} else {
		const char *fcntype;
		char cmt[32];
		get_bits_comment (core, f, cmt, sizeof (cmt));

		switch (f->type) {
		case R_ANAL_FCN_TYPE_FCN:
		case R_ANAL_FCN_TYPE_SYM:
			fcntype = "fcn";
			break;
		case R_ANAL_FCN_TYPE_IMP:
			fcntype = "imp";
			break;
		default:
			fcntype = "loc";
			break;
		}
		// ds_set_pre (ds, core->cons->vline[CORNER_TL]);
		if (ds->show_lines_fcn) {
			ds->pre = DS_PRE_FCN_HEAD;
		}
		ds_print_pre (ds, true);
		if (ds->show_flgoff) {
			ds_print_lines_left (ds);
			ds_print_offset (ds);
		}
		if (!showSig) {
			r_cons_printf (cons, "%s(%s) %s%s%s%s%s %d", COLOR (ds, color_fname),
					fcntype, pinstr, pinsep, fcn_name, cmt, COLOR_RESET (ds), tmp_get_realsize (f));
			ds_newline (ds);
		}
	}
	if (!showSig) {
		char *sign = r_anal_function_get_signature_string (f);
		if (sign && !empty_signature (sign)) {
			ds_begin_function_line (ds);
			r_cons_printf (cons, "// %s", sign);
			ds_newline (ds);
		}
		free (sign);
	}
	if (ds->show_lines_fcn) {
		ds->pre = DS_PRE_FCN_MIDDLE;
	}
	ds->stackptr = core->anal->stackptr;
	RAnalFcnVarsCache vars_cache;
	r_anal_function_vars_cache_init (core->anal, &vars_cache, f);

	int o_varsum = ds->show_varsum;
	if (ds->interactive && !o_varsum) {
		int padding = 10;
		int numvars = (int)(RVecAnalVarPtr_length (vars_cache.bvars)
			+ RVecAnalVarPtr_length (vars_cache.rvars)
			+ RVecAnalVarPtr_length (vars_cache.svars)) + padding;
		if (numvars > ds->count) {
			ds->show_varsum = 1;
		} else {
			ds->show_varsum = 0;
		}
	}

	if (call) {
		if (!showSig) {
			ds_begin_function_line (ds);
			r_cons_print (cons, COLOR (ds, color_fline));
			ds_print_pre (ds, true);
			r_cons_printf (cons, "%s  ", COLOR_RESET (ds));
		}
		r_cons_printf (cons, "%" PFMT64d ": ", r_anal_function_realsize (f));

		// show function's realname in the signature if realnames are enabled
		if (core->flags->realnames) {
			RFlagItem *flag = r_flag_get (core->flags, fcn_name);
			if (flag && flag->realname) {
				fcn_name = flag->realname;
			}
		}

		char *sig = r_anal_function_format_sig (core->anal, f, fcn_name, &vars_cache, COLOR (ds, color_fname), COLOR_RESET (ds));
		if (sig) {
			if (f->pin) {
				r_cons_printf (cons, "%s ", f->pin);
			}
			r_cons_print (cons, sig);
			const bool noreturn = function_noreturn (f, NULL);
			const bool inlined = f->attrs & R_ANAL_FCN_ATTR_INLINE;
			if (noreturn || inlined) {
				r_cons_printf (cons, " // %s%s%s", noreturn? "noreturn": "",
					noreturn && inlined? " ": "", inlined? "inline": "");
			}
			free (sig);
		}
		ds_newline (ds);
	}

	if (ds->show_vars) {
		if (ds->show_varsum && ds->show_varsum != -1) {
			print_var_summary (ds, &vars_cache);
		} else {
			char spaces[32];

			int skipped = 0;
			if (f->addr == core->addr) {
				skipped = core->skiplines;
			}
			RAnalVar **it;
			R_VEC_FOREACH_VARS_CACHE (&vars_cache, it) {
				RAnalVar *var = *it;
				if (skipped > 0) {
					skipped--;
					continue;
				}
				ds_begin_function_line (ds);
				int idx;
				RAnal *anal = ds->core->anal;
				memset (spaces, ' ', sizeof (spaces));
				idx = 12 - strlen (var->name);
				if (idx < 0) {
					idx = 0;
				}
				spaces[idx] = 0;
				ds_pre_xrefs (ds, false);

				if (ds->show_flgoff) {
					ds_print_offset (ds);
				}
				r_cons_printf (cons, "%s; ", COLOR_ARG (ds, color_var));
				switch (var->kind) {
				case R_ANAL_VAR_KIND_BPV:
					{
						const char *bpreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
						char sign = var->isarg || (-var->delta <= f->bp_off) ? '+' : '-';
						bool is_var = !var->isarg;
						ds_show_functions_argvar (ds, f, var, bpreg? bpreg: "BP", is_var, sign);
					}
					break;
				case R_ANAL_VAR_KIND_REG: {
					RRegItem *i = r_reg_index_get (anal->reg, var->delta);
					if (!i) {
						R_LOG_ERROR ("Register not found");
						break;
					}
					r_cons_printf (cons, "%sarg %s%s%s%s%s %s@ %s", COLOR_ARG (ds, color_var),
						COLOR_ARG (ds, color_var_type),
						var->type, r_str_endswith (var->type, "*") ? "" : " ",
						COLOR_ARG (ds, color_var_name), var->name,
						COLOR_ARG (ds, color_var_addr), i->name);
					if (ds->show_varsum == -1) {
						char *val = core_varvalue (ds->core, var->name);
						if (val) {
							r_str_replace_char (val, '\n', '\0');
							r_cons_printf (cons, "%s", val);
							free (val);
						}
					}
					}
					break;
				case R_ANAL_VAR_KIND_SPV:
					{
						bool is_var = !var->isarg;
						int saved_delta = var->delta;
						const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
						var->delta = f->maxstack + var->delta;
						char sign = var->isarg || (-var->delta <= f->maxstack) ? '+' : '-';
						ds_show_functions_argvar (ds, f, var, spreg? spreg: "SP", is_var, sign);
						var->delta = saved_delta;
					}
					break;
				}
				if (var->comment) {
					r_cons_printf (cons, "    %s%s %s", COLOR (ds, color_comment), ds->cmtoken, var->comment);
				}
				r_cons_print (cons, COLOR_RESET (ds));
				ds_newline (ds);
			}
		}
	}
	ds->show_varsum = o_varsum;
	r_anal_function_vars_cache_fini (&vars_cache);
	if (fcn_name_alloc) {
		free (fcn_name);
	}
	{
		RListIter *iter;
		char *imp;
		if (ds->fcn && ds->fcn->imports) {
			r_list_foreach (ds->fcn->imports, iter, imp) {
				ds_print_pre (ds, true);
				ds_print_lines_left(ds);
				r_cons_printf (cons, ".import %s", imp);
				ds_newline (ds);
			}
		}
		r_list_foreach (ds->core->anal->imports, iter, imp) {
			ds_print_pre (ds, true);
			ds_print_lines_left(ds);
			r_cons_printf (cons, ".globalimport %s", imp);
			ds_newline (ds);
		}
	}
}

static void ds_setup_print_pre(RDisasmState *ds, bool tail, bool middle) {
	ds_setup_pre (ds, tail, middle);
	ds_print_pre (ds, true);
}

static void ds_setup_pre(RDisasmState *ds, bool tail, bool middle) {
	ds->cmtcount = 0;
	if (!ds->show_functions || !ds->show_lines_fcn) {
		ds->pre = DS_PRE_NONE;
		return;
	}
	ds->pre = DS_PRE_EMPTY;
	RAnalFunction *f = fcnIn (ds, ds->at, R_ANAL_FCN_TYPE_NULL);
	if (f) {
		if (f->addr == ds->at) {
			if (ds->analop.size == r_anal_function_linear_size (f) && !middle) {
				ds->pre = DS_PRE_FCN_TAIL;
			} else {
				ds->pre = DS_PRE_FCN_MIDDLE;
			}
		} else if (r_anal_function_max_addr (f) - ds->analop.size == ds->at && f->addr == r_anal_function_min_addr (f)) {
			ds->pre = DS_PRE_FCN_TAIL;
		} else if (r_anal_function_contains (f, ds->at)) {
			ds->pre = DS_PRE_FCN_MIDDLE;
		}
		if (tail) {
			if (ds->pre == DS_PRE_FCN_TAIL) {
				ds->pre = DS_PRE_EMPTY;
			}
			if (ds->pre == DS_PRE_FCN_MIDDLE) {
				ds->pre = DS_PRE_FCN_TAIL;
			}
		}
	}
}

static void ds_print_pre(RDisasmState *ds, bool fcnline) {
	RCore *core = ds->core;
	RCons *cons = ds->core->cons;
	int pre = ds->pre;
	const char *c = NULL;
	if (!fcnline) {
		pre = DS_PRE_EMPTY;
	}
	switch (pre) {
	case DS_PRE_FCN_HEAD:
		c = cons->vline[CORNER_TL];
		break;
	case DS_PRE_FCN_MIDDLE:
		c = cons->vline[LINE_VERT];
		break;
	case DS_PRE_FCN_TAIL:
		c = cons->vline[CORNER_BL];
		break;
	case DS_PRE_EMPTY:
		r_cons_print (cons, "  ");
		return;
	case DS_PRE_NONE:
	default:
		return;
	}
	char *kolor = strdup (ds->color_fline);
	RAnalBlock *bb;
	RList *list = r_anal_get_blocks_in (core->anal, ds->at);
	RListIter *iter;
	r_list_foreach (list, iter, bb) {
		if (bb->color.r || bb->color.g || bb->color.b) {
			free (kolor);
			kolor = r_cons_rgb_str (cons, NULL, -1, &bb->color);
			break;
		}
	}
	r_cons_printf (cons, "%s%s%s ", kolor, c, COLOR_RESET (ds));
	r_list_free (list);
	free (kolor);
}

static void ds_show_comments_describe(RDisasmState *ds) {
	/* respect asm.describe */
	char *desc = NULL;
	if (ds->asm_describe && !ds->has_description) {
		char *op, *locase = strdup (ds->asmop.mnemonic);
		if (!locase) {
			return;
		}
		op = strchr (locase, ' ');
		if (op) {
			*op = 0;
		}
		r_str_case (locase, 0);
		desc = r_asm_describe (ds->core->rasm, locase);
		free (locase);
	}
	if (desc && *desc) {
		ds_begin_comment (ds);
		ds_align_comment (ds);
		if (ds->show_color) {
			r_cons_print (ds->core->cons, ds->color_comment);
		}
		r_cons_printf (ds->core->cons, "%s %s", ds->cmtoken, desc);
		ds_print_color_reset (ds);
		ds_newline (ds);
		free (desc);
	}
}

//XXX review this with asm.cmt.right
static void ds_show_comments_right(RDisasmState *ds) {
	int linelen;
	RCore *core = ds->core;
	RCons *cons = core->cons;
	/* show comment at right? */
	int scr = ds->show_cmt_right;
	if (!ds->show_comments && !ds->show_cmt_user) {
		return;
	}
	RFlagItem *item = r_flag_get_in (core->flags, ds->at);
	if (!item && ds->analop.ptr && ds->analop.ptr != UT64_MAX) {
		item = r_flag_get_in (core->flags, ds->analop.ptr);
	}
	const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, ds->at);
	// vartype also contains varname, so we use varname color to display it
	const char *vartype = r_meta_get_string (core->anal, R_META_TYPE_VARTYPE, ds->at);
	const char *reguse = ds->show_cmt_reguse && ds->hint? ds->hint->reguse: NULL;
	if (!comment) {
		if (vartype) {
			R_FREE (ds->comment);
			ds->comment = r_str_newf ("%s%s %s", COLOR_ARG (ds, color_usrcmt), ds->cmtoken, vartype);
		} else if (item) {
			const char *cmt = r_flag_item_set_comment (core->flags, item, NULL);
			if (cmt) {
				R_FREE (ds->comment);
				ds->ocomment = cmt;
				ds->comment = strdup (cmt);
			}
		}
	} else if (vartype) {
		ds->comment = r_str_newf ("%s%s %s %s%s%s %s",
			COLOR_ARG (ds, color_usrcmt), ds->cmtoken, vartype, COLOR_RESET (ds),
			COLOR (ds, color_usrcmt), ds->cmtoken, comment);
	} else {
		ds->comment = r_str_newf ("%s%s %s", COLOR_ARG (ds, color_usrcmt), ds->cmtoken, comment);
	}
	if (reguse) {
		if (R_STR_ISEMPTY (ds->comment)) {
			free (ds->comment);
			ds->comment = r_str_newf ("%s%s reguse: %s", COLOR_ARG (ds, color_usrcmt), ds->cmtoken, reguse);
		} else {
			ds->comment = r_str_appendf (ds->comment, "; reguse: %s", reguse);
		}
	}
	if (R_STR_ISEMPTY (ds->comment)) {
		R_FREE (ds->comment);
		return;
	}
	linelen = strlen (ds->comment) + 5;
	if (ds->show_cmt_right_default) {
		if (ds->ocols + linelen < core->cons->columns) {
			if (!strchr (ds->comment, '\n')) { // more than one line?
				ds->show_cmt_right = true;
			}
		}
	}
	if (!ds->show_cmt_right) {
		ds_begin_line (ds);
		int mycols = ds->lcols;
		if ((mycols + linelen + 10) > core->cons->columns) {
			mycols = 0;
		}
		mycols /= 2;
		if (ds->show_color) {
			r_cons_print (cons, ds->pal_comment);
		}
		/* print multiline comment */
		if (ds->cmtfold) {
			char *p = strdup (ds->comment);
			char *q = strchr (p, '\n');
			if (q) {
				*q = 0;
				r_cons_printf (cons, "%s ; [z] unfold", p);
			}
			free (p);
		} else {
			ds_pre_xrefs (ds, false);
			if (ds->show_color) {
				r_cons_print (cons, ds->color_usrcmt);
			}
			ds_comment (ds, false, "%s", ds->comment);
		}
		if (ds->show_color) {
			ds_print_color_reset (ds);
		}
		R_FREE (ds->comment);
		ds_newline (ds);
		/* flag comments */
		if (item) {
			const char *item_comment = r_flag_item_set_comment (core->flags, item, NULL);
			if (item_comment && ds->ocomment != item_comment) {
				ds_begin_line (ds);
				ds_newline (ds);
				ds_begin_line (ds);
				if (ds->show_color) {
					r_cons_print (cons, ds->pal_comment);
				}
				r_cons_print (cons, "  ;  ");
				r_cons_print_justify (cons, item_comment, mycols, ';');
				ds_newline (ds);
				if (ds->show_color) {
					ds_print_color_reset (ds);
				}
			}
		}
	}
	ds->show_cmt_right = scr;
}

static void __preline_flag(RDisasmState *ds, RFlagItem *fi) {
	R_RETURN_IF_FAIL (ds && fi);
	ds_newline (ds);
	ds_begin_line (ds);
	ds_pre_line (ds);
	RCons *cons = ds->core->cons;
	if (ds->show_color) {
		bool hasColor = false;
		const RFlagItemMeta *fim = r_flag_get_meta (ds->core->flags, fi->id);
		if (fim && fim->color) {
			char *color = r_cons_pal_parse (cons, fim->color, NULL);
			if (color) {
				r_cons_print (cons, color);
				free (color);
				ds->lastflag = fi;
				hasColor = true;
			}
		}
		if (!hasColor) {
			r_cons_print (cons, ds->color_flag);
		}
	}
	if (!ds->show_offset) {
		r_cons_printf (ds->core->cons, "     ");
	}
}

static bool is_first(const char *fs) {
	return fs && (strstr (fs, "segment") || strstr (fs, "section") || strstr (fs, "format") || strstr (fs, "class"));
}

static bool flag_vec_has_name(const RVecFlagItemPtr *list, const char *name) {
	RFlagItem **iter;
	R_VEC_FOREACH (list, iter) {
		const RFlagItem *fi = *iter;
		if (!strcmp (name, fi->realname? fi->realname: fi->name)) {
			return true;
		}
	}
	return false;
}

static void custom_sorted_flags(RVecFlagItemPtr *res, const RVecFlagItemPtr *flaglist) {
	RVecFlagItemPtr rest = {0};
	RVecFlagItemPtr tail = {0};
	RVecFlagItemPtr_reserve (res, RVecFlagItemPtr_length (flaglist));
	RFlagItem **iter;
	RFlagItem *fi;
	r_flag_item_vec_foreach (flaglist, iter, fi) {
		const char *name = fi->realname? fi->realname: fi->name;
		if (flag_vec_has_name (res, name) || flag_vec_has_name (&rest, name)) {
			continue;
		}
		const char *fs = fi->space? fi->space->name: NULL;
		if (is_first (fs)) {
			RVecFlagItemPtr_push_back (res, &fi);
		} else {
			RVecFlagItemPtr_push_back (&rest, &fi);
		}
	}
	R_VEC_FOREACH (&rest, iter) {
		fi = *iter;
		const char *fs = R_UNWRAP3 (fi, space, name);
		if (fs && !strcmp (fs, "registers")) {
			RVecFlagItemPtr_push_back (&tail, &fi);
		} else {
			RVecFlagItemPtr_push_back (res, &fi);
		}
	}
	RVecFlagItemPtr_append (res, &tail, NULL);
	RVecFlagItemPtr_fini (&tail);
	RVecFlagItemPtr_fini (&rest);
}

#define printPre (outline || !*comma)
static bool ds_show_flags(RDisasmState *ds, bool overlapped) {
	RCons *cons = ds->core->cons;
	RFlagItem *flag;

	if (ds->asm_flags_right || !ds->show_flags) {
		return false;
	}
	RCore *core = ds->core;
	const RVecFlagItemPtr *flaglist = r_flag_get_vec (core->flags, ds->at);
	if (!flaglist) {
		return false;
	}
	RVecFlagItemPtr sorted = {0};
	if (RVecFlagItemPtr_length (flaglist) > 1) {
		custom_sorted_flags (&sorted, flaglist);
		flaglist = &sorted;
	}
	char addr[64] = {0};
	ut64 switch_addr = UT64_MAX;
	int case_start = -1, case_prev = 0, case_current = 0;
	RAnalFunction *f = r_anal_get_function_at (ds->core->anal, ds->at);
	const char *ellipsis = r_print_ellipsis (core->print, NULL, NULL);
	int count = 0;
	bool outline = !ds->flags_inline;
	const char *comma = "";
	bool keep_lib = r_config_get_b (core->config, "bin.demangle.pfxlib");
	bool docolon = true;
	int nth = 0;
	bool any = false;
	size_t i;
	for (i = 0; i < r_flag_item_vec_length (flaglist); i++) {
		flag = *RVecFlagItemPtr_at (flaglist, i);
		bool last = i + 1 == r_flag_item_vec_length (flaglist);
		if (!overlapped && f && f->addr == flag->addr && !strcmp (flag->name, f->name)) {
			// do not show non-overlapped flags that have the same name as the function
			// do not show flags that have the same name as the function
			continue;
		}
		bool no_fcn_lines = (!overlapped && f && f->addr == flag->addr);
		if (ds->maxflags && count >= ds->maxflags) {
			if (printPre) {
				ds_pre_xrefs (ds, no_fcn_lines);
			}
			r_cons_print (cons, ellipsis);
			break;
		}
		count++;
		if (r_str_startswith (flag->name, "case.")) {
			char *chop = strdup (flag->name + strlen ("case."));
			char *dot = strchr (chop, '.');
			if (dot) {
				int mul = 1;
				*dot++ = 0;
				if (*dot == '_') {
					mul = -1;
					dot++;
				}
				ut64 saddr = r_num_get (core->num, chop);
				case_current = mul * atoi (dot);
				snprintf (addr, sizeof (addr), "0x%08"PFMT64x, saddr);
				R_FREE (chop);
				if (case_start == -1) {
					switch_addr = saddr;
					case_prev = case_current;
					case_start = case_current;
					if (!last) {
						continue;
					}
				}
				if (case_current == case_prev + 1 && switch_addr == saddr) {
					case_prev = case_current;
					if (!last) {
						continue;
					}
				}
			}
			R_FREE (chop);
		}
		if (printPre) {
			ds_begin_line (ds);
		}

		bool fake_flag_marks = (!ds->show_offset && ds->show_marks);
		if (printPre) {
			if (ds->show_flgoff) {
				ds_pre_line (ds);
				ds_print_offset (ds);
				if (!fake_flag_marks) {
					r_cons_printf (cons, " ");
				}
			} else {
				ds_pre_xrefs (ds, no_fcn_lines);
			}
		}

		bool hasColor = false;
		char *color = NULL;
		if (ds->show_color) {
			const char *fcolor = r_flag_item_set_color (core->flags, flag, NULL);
			if (fcolor) {
				color = r_cons_pal_parse (core->cons, fcolor, NULL);
				if (color) {
					r_cons_print (cons, color);
					ds->lastflag = flag;
					hasColor = true;
				}
			}
			if (!hasColor) {
				r_cons_print (cons, ds->color_flag);
			}
		}
			any = true;

		if (ds->asm_demangle && flag->realname) {
			if (!strncmp (flag->name, "switch.", 7)) {
				if (ds->flags_prefix) {
					r_cons_printf (cons, FLAG_PREFIX);
				}
				ds_print_font (ds, "switch:", ds->font_flag);
			} else if (r_str_startswith (flag->name, "case.")) {
				if (nth > 0) {
					__preline_flag (ds, flag);
				}
				if (ds->flags_prefix) {
					r_cons_printf (cons, FLAG_PREFIX);
				}
				if (!strncmp (flag->name + 5, "default", 7)) {
					ds_print_font (ds, "default:", ds->font_flag); // %s:", flag->name);
					r_str_ncpy (addr, flag->name + 5 + strlen ("default."), sizeof (addr));
					nth = 0;
				} else {
					const int base = core_switch_case_base (core, switch_addr);
					char *end = core_switch_case_format (case_prev, base);
					if (case_prev != case_start) {
						char *start = core_switch_case_format (case_start, base);
						ds_printf_font (ds, ds->font_flag, "case %s...%s:", start, end);
						free (start);
						if (i > 0 && !last) {
							i--;
						}
						case_start = case_current;
					} else {
						ds_printf_font (ds, ds->font_flag, "case %s:", end);
						case_start = -1;
					}
					free (end);
				}
				case_prev = case_current;
				ds_align_comment (ds);
				r_cons_printf (cons, "%s", ds->show_color ? ds->pal_comment : "");
				ds_printf_font (ds, ds->font_cmt, "%s from %s", ds->cmtoken, addr);
				outline = false;
				docolon = false;
			} else {
				const char *lang = r_config_get (core->config, "bin.lang");
				char *name = r_bin_demangle (core->bin->cur, lang, flag->realname, flag->addr, keep_lib);
				if (!name) {
					const char *n = flag->realname? flag->realname: flag->name;
					if (n) {
						name = strdup (n);
					}
				}
				if (name) {
					r_str_ansi_strip (name);
					if (!ds->flags_inline || nth == 0) {
						if (ds->flags_prefix) {
							r_cons_printf (cons, FLAG_PREFIX);
						}
						if (overlapped) {
							r_cons_printf (cons, "%s(0x%08"PFMT64x")%s ",
									ds->show_color ? ds->color_offset : "", ds->at,
									ds->show_color ? (hasColor ? color : ds->color_flag): "");
						}
					}
					if (outline) {
						ds_printf_font (ds, ds->font_flag, "%s:", name);
					} else {
						ds_printf_font (ds, ds->font_flag, "%s%s", comma, flag->name);
					}
					R_FREE (name);
				}
			}
		} else {
			if (outline) {
				ds_print_font (ds, flag->name, ds->font_flag);
			} else {
				ds_printf_font (ds, ds->font_flag, "%s%s", comma, flag->name);
			}
		}
		if (ds->show_color) {
			r_cons_print (cons, Color_RESET);
		}
		if (outline) {
			ds_newline (ds);
		} else {
			comma = ", ";
		}
		nth++;
		free (color);
	}
	if (!outline && *comma) {
		if (nth > 0 && docolon) {
			r_cons_printf (cons, ":");
		}
		ds_newline (ds);
	}
	RVecFlagItemPtr_fini (&sorted);
	return any;
}

static void ds_update_ref_lines(RDisasmState *ds) {
	if (ds->show_lines_jmp) {
		free (ds->line);
		free (ds->line_col);
		if (ds->show_lines_split) {
			RAnalRefStr *line2 = r_anal_reflines_str (ds->core, ds->at, ds->linesopts | R_ANAL_REFLINE_TYPE_SPLIT);
			if (line2) {
				free (ds->lineup);
				ds->lineup = strdup (line2->str);
				r_str_reverse (ds->lineup);
				r_str_replace_char (ds->lineup, ':', '|');
				r_str_replace_char (ds->lineup, '=', '-');
				ds->lineup_col = strdup (line2->cols);
			} else {
				ds->lineup = NULL;
			}
			r_anal_reflines_str_free (line2);
		}
		RAnalRefStr *line = r_anal_reflines_str (ds->core, ds->at, ds->linesopts);
		if (!line) {
			return;
		}
		ds->line = line->str;
		ds->line_col = line->cols;
		free (ds->refline);
		ds->refline = ds->line? strdup (ds->line): NULL;
		free (ds->refline2);
		free (ds->prev_line_col);
		free (line);
		line = r_anal_reflines_str (ds->core, ds->at,
			ds->linesopts | R_ANAL_REFLINE_TYPE_MIDDLE_BEFORE);
		ds->refline2 = line->str;
		ds->prev_line_col = line->cols;
		if (ds->line) {
			if (strchr (ds->line, '<')) {
				ds->indent_level++;
			}
			if (strchr (ds->line, '>')) {
				ds->indent_level--;
			}
		} else {
			ds->indent_level = 0;
		}
		free (line);
	} else {
		R_FREE (ds->line);
		R_FREE (ds->line_col);
		R_FREE (ds->prev_line_col);
		free (ds->refline);
		free (ds->refline2);
		free (ds->prev_line_col);
		ds->refline = strdup ("");
		ds->refline2 = strdup ("");
		ds->line = NULL;
		ds->line_col = NULL;
		ds->prev_line_col = NULL;
	}
}

// the Cr command may delete any meta item, including its own: callers must not use it after this
static void ds_print_meta_run(RDisasmState *ds, const char *str, ut64 size) {
	RCore *core = ds->core;
	r_cons_printf (core->cons, "%s (Cr %d %s)\n", ds->cmtoken, (int)size, r_str_get (str));
	char *s = ds_run_command (ds, str, true);
	if (s) {
		r_str_trim (s);
		r_cons_print (core->cons, s);
		free (s);
	}
}

static int ds_disassemble(RDisasmState *ds, ut8 *buf, int len) {
	RCore *core = ds->core;
	RCons *cons = core->cons;
	int ellipsis_width, ret;
	const char *ellipsis = r_print_ellipsis (core->print, &ellipsis_width, NULL);

	// find the meta item at this offset if any
	RVecIntervalNodePtr *metas = r_meta_get_all_at (ds->core->anal, ds->at); // TODO: do in range
	RAnalMetaItem *meta = NULL;
	ut64 meta_size = UT64_MAX;
	if (metas) {
		RIntervalNode **it;
		R_VEC_FOREACH (metas, it) {
			RIntervalNode *node = *it;
			RAnalMetaItem *mi = node->data;
			switch (mi->type) {
			case R_META_TYPE_DATA:
			case R_META_TYPE_STRING:
			case R_META_TYPE_FORMAT:
			case R_META_TYPE_MAGIC:
			case R_META_TYPE_HIDE:
			case R_META_TYPE_RUN:
				meta = mi;
				meta_size = r_meta_item_size (node->start, node->end);
				break;
			default:
				break;
			}
		}
		RVecIntervalNodePtr_free (metas);
	}
	if (ds->hint) {
		if (ds->hint->bits) {
			if (!ds->core->anal->opt.ignbithints && ds->hint->bits != core->anal->config->bits) {
				r_config_set_i (core->config, "asm.bits", ds->hint->bits);
			}
		}
		if (ds->hint->size) {
			ds->oplen = ds->hint->size;
		}
		if (ds->hint->opcode) {
			free (ds->opstr);
			ds->opstr = strdup (ds->hint->opcode);
		}
	}
	r_anal_op_fini (&ds->asmop);
	const int left = len;
	// keep the mnemonic raw; ds_build_op_str applies the pseudo filter once
	const bool opseudo = core->rasm->pseudo;
	core->rasm->pseudo = false;
	ret = r_asm_disassemble (core->rasm, &ds->asmop, buf, len);
	core->rasm->pseudo = opseudo;
	if (len > ds->asmop.size) {
		len = ds->asmop.size;
	}
	if (!ds->asmop.bytes && buf && len > 0) {
		// this happens only when the instruction is truncated
		r_anal_op_set_bytes (&ds->asmop, ds->at, buf, len);
	}
	// handle meta here //
	if (!ds->asm_meta) {
		if (meta && meta_size > 0 && meta->type != R_META_TYPE_HIDE) {
			const int meta_type = meta->type;
			switch (meta_type) {
			case R_META_TYPE_FORMAT:
				r_cons_printf (cons, ".format : %s\n", meta->str);
				break;
			case R_META_TYPE_MAGIC:
				r_cons_printf (cons, ".magic : %s\n", meta->str);
				break;
			case R_META_TYPE_RUN:
				ds_print_meta_run (ds, meta->str, meta_size);
				break;
			default:
				break;
			}
			const int max_meta = 16 + ((3 - ellipsis_width) / 2);
			int sz = R_MIN (max_meta, meta_size);
			ut8 meta_buf[32];
			if (sz > left) {
				// the item ends after buf
				r_io_read_at (core->io, ds->at, meta_buf, sz);
				buf = meta_buf;
			}
			ds->asmop.size = sz;
			r_anal_op_set_bytes (&ds->asmop, 0, buf, sz);
			const char *tail = (meta_size > max_meta)? ellipsis: "";
			r_strf_buffer (256);
			switch (meta_type) {
			case R_META_TYPE_STRING:
				r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".string \"%s%s\"", meta->str, tail));
				break;
			default: {
				char *op_hex = r_hex_bin2strdup (ds->asmop.bytes, ds->asmop.size);
				if (!op_hex) {
					R_LOG_ERROR ("Cannot get hex");
					break;
				}
				r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".hex %s%s", op_hex, tail));
				const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
				const int immbase = (ds->hint && ds->hint->immbase)? ds->hint->immbase: 0;
				switch (meta_size) {
				case 2:
					ds->analop.val = r_read_ble16 (buf, be);
					r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".word 0x%04hx%s", (ut16)ds->analop.val, tail));
					break;
				case 4:
					ds->analop.val = r_read_ble32 (buf, be);
					switch (immbase) {
					case 10:
						r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".int32 %d%s", (st32)ds->analop.val, tail));
						break;
					case 32:
						{
							ut32 eval = r_read_le32 (buf);
							r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".ipaddr 0x%08x%s", (ut32)eval, tail));
						}
						break;
					default:
						r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".dword 0x%08x%s", (ut32)ds->analop.val, tail));
						break;
					}
					break;
				case 8:
					ds->analop.val = r_read_ble64 (buf, be);
					r_anal_op_set_mnemonic (&ds->asmop, 0, r_strf (".qword 0x%016"PFMT64x"%s", ds->analop.val, tail));
					break;
				}
				free (op_hex);
				break;
			}
			}
			ds->oplen = (int)R_MIN (meta_size, ST32_MAX);
			return ds->oplen;
		}
	}

	if (ds->show_nodup) {
		const char *opname = (ret < 1)? "invalid": ds->asmop.mnemonic;
		if (ds->prev_ins && !strcmp (ds->prev_ins, opname)) {
			if (!ds->prev_ins_eq) {
				ds->prev_ins_eq = true;
				r_cons_print (cons, ellipsis);
			}
			ds->prev_ins_count++;
			return -31337;
		}
		if (ds->prev_ins_eq) {
			r_cons_printf (cons, "dup (%d)\n", ds->prev_ins_count);
		}
		ds->prev_ins_count = 0;
		ds->prev_ins_eq = false;
		if (ds->prev_ins) {
			R_FREE (ds->prev_ins);
		}
		ds->prev_ins = strdup (ds->asmop.mnemonic);
	}
	ds->oplen = ds->asmop.size;

	if (ret < 1) {
		ret = -1;
#if HASRETRY
		if (!ds->count_bytes && ds->tries > 0) {
			ds->at = core->rasm->pc;
			ds->index = ds->at - ds->addr;
			ds->tries--;
			return ret;
		}
#endif
		ds->lastfail = 1;
		ds->asmop.size = (ds->hint && ds->hint->size) ? ds->hint->size : 1;
	} else {
		ds->lastfail = 0;
		if (ds->hint && ds->hint->size) {
			ds->asmop.size = ds->hint->size;
		}
	}
	ds->oplen = ds->asmop.size;
	if (ds->acase) {
		r_str_case (ds->asmop.mnemonic, 1);
	} else if (ds->capitalize) {
		char *ba = ds->asmop.mnemonic;
		*ba = toupper ((ut8)*ba);
	}
	if (meta && meta_size != UT64_MAX) {
		ds->oplen = (int)R_MIN (meta_size, ST32_MAX);
	}
	return ret;
}

static void ds_control_flow_comments(RDisasmState *ds) {
	if (ds->show_comments && ds->show_cmt_flgrefs) {
		RFlagItem *item;
		if (ds->asm_anal) {
			switch (ds->analop.type) {
			case R_ANAL_OP_TYPE_CALL:
				{
					// af runs the cmd.fcn.new hook
					r_strf_var (cmd, 64, "af @ 0x%"PFMT64x, ds->analop.jump);
					ds_run_core_command (ds, cmd, false);
				}
				break;
			}
		}
		switch (ds->analop.type) {
		case R_ANAL_OP_TYPE_SWI:
			if (ds->analop.jump == UT64_MAX) {
				break;
			}
		case R_ANAL_OP_TYPE_JMP:
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_CALL:
			item = r_flag_get_in (ds->core->flags, ds->analop.jump);
			if (item) {
				const char *cmt = r_flag_item_set_comment (ds->core->flags, item, NULL);
				if (cmt) {
					RCons *cons = ds->core->cons;
					if (ds->show_color) {
						r_cons_print (cons, ds->pal_comment);
					}
					ds_align_comment (ds);
					const char *cmt = r_flag_item_set_comment (ds->core->flags, item, NULL);
					r_cons_printf (cons, "  ; ref to %s: %s\n", item->name, cmt);
					ds_print_color_reset (ds);
				}
			}
			break;
		}
	}
}

static void ds_print_lines_split(RDisasmState *ds) {
	if (ds->show_lines_split && ds->lineup) {
		ds_print_ref_lines (ds, ds->lineup, ds->lineup_col, true);
	}
}

static void ds_print_lines_right(RDisasmState *ds) {
#if 0
	if (ds->show_lines_split) {
		ds_print_ref_lines (ds, ds->lineup, ds->lineup_col);
		r_cons_printf (ds->core->cons, "--");
	}
#endif
	if (ds->linesright && ds->show_lines_jmp && ds->line) {
		ds_print_ref_lines (ds, ds->line, ds->line_col, false);
	}
}

static void printCol(RDisasmState *ds, char *sect, int cols, const char *color) {
	if (cols < 8) {
		cols = 8;
	}
	int sect_len = strlen (sect);

	if (sect_len > cols) {
		sect[cols - 2] = '.';
		sect[cols - 1] = '.';
		sect[cols] = 0;
	}
	if (ds->show_color) {
		r_cons_printf (ds->core->cons, "%s %s"Color_RESET" ", color, sect);
	} else {
		r_cons_printf (ds->core->cons, " %s ", sect);
	}
}

static void ds_print_lines_left(RDisasmState *ds) {
	if (ds->linesright) {
		return;
	}
	RCore *core = ds->core;
	if (ds->show_section) {
		char *str = NULL;
		if (ds->show_section_perm) {
			// iosections must die, this should be rbin_section_get
			RIOMap *map = r_io_map_get_at (core->io, ds->at);
			str = strdup (map? r_str_rwx_i (map->perm): "---");
		}
		if (ds->show_section_name) {
			const char *ss = get_section_name (ds);
			str = r_str_appendf (str, " %s", ss? ss: "");
		}
		char *sect = str? str: strdup ("");
		printCol (ds, sect, ds->show_section_col, ds->color_reg);
		free (sect);
	}
	if (ds->show_symbols) {
		const char *name = "";
		int delta = 0;
		if (ds->fcn) {
			ds->sfi.addr = ds->fcn->addr;
			ds->sfi.name = ds->fcn->name;
			ds->lastflag = &ds->sfi;
		} else {
			RFlagItem *fi = r_flag_get_at (core->flags, ds->at, !ds->lastflag);
			if (fi) {
				ds->sfi.addr = fi->addr;
				ds->sfi.name = fi->name;
				ds->lastflag = &ds->sfi;
			}
		}
		if (ds->lastflag && ds->lastflag->name) {
			name = ds->lastflag->name;
			delta = ds->at - ds->lastflag->addr;
		}
		{
			char *str = r_str_newf ("%s + %-4d", name, delta);
			printCol (ds, str, ds->show_symbols_col, ds->color_num);
			free (str);
		}
	}
	if (ds->line) {
		ds_print_ref_lines (ds, ds->line, ds->line_col, false);
	}
}

static void ds_print_family(RDisasmState *ds) {
	if (ds->show_family) {
		const char *familystr = r_anal_op_family_tostring (ds->analop.family);
		r_cons_printf (ds->core->cons, "%5s ", r_str_get (familystr));
	}
}

static void ds_print_cycles(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	if (ds->show_cycles) {
		if (!ds->analop.failcycles) {
			r_cons_printf (cons, "%3d     ", ds->analop.cycles);
		} else {
			r_cons_printf (cons, "%3d %3d ", ds->analop.cycles, ds->analop.failcycles);
		}
	}
	if (ds->cyclespace) {
		char spaces [32];
		int times = R_MIN (ds->analop.cycles/4, 30); // limit to 30
		memset (spaces, ' ', sizeof (spaces));
		spaces[times] = 0;
		r_cons_print (cons, spaces);
	}
}

#define R_INCLUDE_BEGIN 1
#include "disasm_stackptr.inc.c"
#undef R_INCLUDE_BEGIN

R_API char *r_core_get_reloff(RCore *core, int type, ut64 at, st64 *delta) {
	char *label = NULL;
	if (!label && type & RELOFF_TO_FUNC) {
		RAnalFunction *f = r_anal_get_function_at (core->anal, at);
		if (!f) {
			f = r_anal_get_fcn_in (core->anal, at, R_ANAL_FCN_TYPE_NULL);
		}
		if (f) {
			*delta = at - f->addr;
			label = strdup (f->name);
		}
	}
	if (!label && type & RELOFF_TO_FLAG) {
		RFlagItem *fi = r_flag_get_at (core->flags, at, true);
		if (fi) {
			*delta = at - fi->addr;
			label = strdup (fi->name);
		}
	}
	if (!label && type & RELOFF_TO_MAPS) {
		RIOMap *map = r_io_map_get_at (core->io, at);
		if (map) {
			*delta = at - r_io_map_begin (map);
			if (map->name) {
				label = strdup (map->name);
			} else {
				label = r_str_newf ("map(%d)", map->id);
			}
		}
	}
	if (!label && type & RELOFF_TO_FILE) {
		RIOMap *map = r_io_map_get_at (core->io, at);
		if (map) {
			*delta = at - r_io_map_begin (map) + map->delta;
			label = r_str_newf ("fd(%d)", map->fd);
		}
	}
	if (!label && type & RELOFF_TO_FMAP) {
		RFlag *f = core->flags;
		r_flag_space_push (f, "maps");
		RFlagItem *fi = r_flag_get_at (f, at, true);
		if (fi) {
			*delta = at - fi->addr;
			label = r_str_trim_dup (fi->name);
		}
		r_flag_space_pop (f);
	}
	if (!label && type & RELOFF_TO_LIBS) {
		RFlag *f = core->flags;
		r_flag_space_push (f, "libs");
		RFlagItem *fi = r_flag_get_at (f, at, true);
		if (fi) {
			*delta = at - fi->addr;
			label = strdup (fi->name);
			r_str_trim (label);
		}
		r_flag_space_pop (f);
	}
	if (!label && type & RELOFF_TO_SYMB) {
#if 0
		// TODO
#endif
	}
	if (!label && type & RELOFF_TO_SECT) {
		RBinObject *bo = r_bin_cur_object (core->bin);
		RBinSection *s = bo? r_bin_get_section_at (bo, at, core->io->va): NULL;
		if (s) {
			*delta = at - s->vaddr;
			label = strdup (s->name);
		}
	}
	if (!label && type & RELOFF_TO_DMAP) {
		RDebugMap *dmap = r_debug_map_get (core->dbg, at);
		if (dmap) {
			*delta = at - dmap->addr;
			label = strdup (dmap->name);
		}
	}
	return label;
}

static char *get_reloff(RDisasmState *ds, ut64 at, st64 *delta) {
	char *label = NULL;
	RCore *core = ds->core;
	int type = ds->show_reloff_to;
	// this is dupped from the public api because we do some caching here
	if (!label && type & RELOFF_TO_FUNC) {
		RAnalFunction *f = r_anal_get_function_at (core->anal, at);
		if (!f) {
			f = fcnIn (ds, at, R_ANAL_FCN_TYPE_NULL); // r_anal_get_fcn_in (core->anal, at, R_ANAL_FCN_TYPE_NULL);
		}
		if (f) {
			*delta = at - f->addr;
			ds->sfi.name = f->name;
			ds->sfi.addr = f->addr;
			ds->lastflag = &ds->sfi;
			label = strdup (f->name);
		}
		if (!ds->lastflag) {
			*delta = 0;
		}
	}
	if (!label && type & RELOFF_TO_FLAG) {
		RFlagItem *fi = r_flag_get_in (core->flags, at);
		if (fi) {
			ds->lastflag = fi;
		}
		if (ds->lastflag) {
			if (ds->lastflag->addr == at) {
				*delta = 0;
			} else {
				*delta = at - ds->lastflag->addr;
			}
		} else {
			*delta = at - core->addr;
		}
		if (ds->lastflag) {
			label = strdup (ds->lastflag->name);
		}
	}
	if (label) {
		return label;
	}
	return r_core_get_reloff (ds->core, ds->show_reloff_to, at, delta);
}

static const char *ds_flag_color(RDisasmState *ds, ut64 at, bool instruction) {
	RFlag *flags = ds->core->flags;
	if (RVecFlagItemPtr_empty (&flags->colored)) {
		return NULL;
	}
	if (at < ds->flagcolor_from || at >= ds->flagcolor_next) {
		RFlagItem *flag = r_flag_get_at (flags, at, true);
		RFlagsAtOffset *next = at == UT64_MAX? NULL: r_skiplist_get_geq_key (flags->by_addr, at + 1);
		ds->flagcolor_from = flag? flag->addr: 0;
		ds->flagcolor_next = next? next->addr: UT64_MAX;
		if (flag != ds->colorflag) {
			ds->colorflag = flag;
			R_FREE (ds->flagcolor);
			const char *color = flag? r_flag_item_set_color (flags, flag, NULL): NULL;
			if (R_STR_ISNOTEMPTY (color)) {
				ds->flagcolor = r_cons_pal_parse (ds->core->cons, color, NULL);
			}
		}
	}
	RFlagItem *flag = ds->colorflag;
	ut64 start = instruction? ds->at: at;
	return flag && flag->size && (start < flag->addr || start - flag->addr < flag->size)? ds->flagcolor: NULL;
}

static const char *ds_byte_color(void *user, ut64 offset, ut8 ch, bool verbose) {
	RDisasmState *ds = user;
	const char *patched = r_core_patched_byte_color (ds->core, ds->core->addr + offset);
	return patched? patched: ds_flag_color (ds, ds->core->addr + offset, false);
}

static void ds_print_offset(RDisasmState *ds) {
	RCore *core = ds->core;
	RCons *cons = core->cons;
	ut64 at = ds->vat;

	bool hasCustomColor = false;
	// Match the indexed address before evaluating flag aliases.
	RFlagItem *f = ds->show_flag_in_offset? r_flag_get_at (core->flags, at, false): NULL;
	const char *fcolor = NULL;
	if (f && ds->show_flag_in_offset && f->addr == at) {
		ds_newline (ds);
		if (ds_show_flags (ds, false)) {
			ds_begin_cont (ds);
		}
	}
	if (ds->show_color && ds->show_offset) {
		fcolor = ds_flag_color (ds, ds->at + R_MAX (ds->oplen - 1, 0), true);
		if (R_STR_ISNOTEMPTY (fcolor)) {
			r_cons_print (cons, fcolor);
			hasCustomColor = true;
		}
	}
	// r_print_set_screenbounds (core->print, at);
	if (ds->show_offset) {
		char *label = NULL;
		st64 delta = -1;
		bool show_trace = false;

		if (ds->show_reloff) {
			label = get_reloff (ds, at, &delta);
			// label = r_core_get_reloff (ds->core, ds->show_reloff_to, at, &delta);
		}
		if (ds->show_trace) {
			RDebugTracepointItem *tp = r_debug_trace_get (ds->core->dbg, ds->at);
			show_trace = (tp? !!tp->count: false);
		}
		if (ds->hint && ds->hint->high) {
			show_trace = true;
		}
		if (hasCustomColor) {
			int of = core->print->flags;
			core->print->flags = 0;
			print_offset_font (core, ds->font_addr, at, (at == ds->dest) || show_trace, delta, label);
			core->print->flags = of;
			r_cons_print (core->cons, core->print->resetbg? Color_RESET: Color_RESET_NOBG);
		} else {
			if (ds->show_offset_focus) {
				ut64 bb = r_anal_get_bbaddr (core->anal, at);
				bool incur = core->print->cur_enabled && (at == core->addr + ds->cursor);
				if (incur || bb == at || bb == UT64_MAX || ds->analop.jump != UT64_MAX) {
					print_offset_font (core, ds->font_addr, at, (at == ds->dest) || show_trace, delta, label);
				} else {
					char atstr[64];
					snprintf (atstr, sizeof (atstr), " 0x%08"PFMT64x, at);
					memset (atstr, ' ', strlen (atstr));
					r_cons_print (core->cons, atstr);
				}
			} else {
				print_offset_font (core, ds->font_addr, at, (at == ds->dest) || show_trace, delta, label);
			}
		}
		free (label);
	}
	if (ds->atabsoff > 0 && ds->show_offset) {
		if (ds->_tabsoff != ds->atabsoff) {
			// TODO optimize to avoid down resizing
			char *b = malloc (ds->atabsoff + 1);
			if (b) {
				memset (b, ' ', ds->atabsoff);
				b[ds->atabsoff] = 0;
				free (ds->_tabsbuf);
				ds->_tabsbuf = b;
				ds->_tabsoff = ds->atabsoff;
			}
		}
		r_cons_print (ds->core->cons, ds->_tabsbuf);
	}
}

static void ds_print_op_size(RDisasmState *ds) {
	if (ds->show_size) {
		int size = ds->oplen;
		r_cons_printf (ds->core->cons, "%d ", size);
	}
}

static void ds_print_trace(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	RDebugTracepointItem *tp = NULL;
	if (ds->show_trace && ds->show_trace_stats) {
		tp = r_debug_trace_get (ds->core->dbg, ds->at);
		r_cons_printf (cons, "%02x:%04x ", tp? tp->times: 0, tp? tp->count: 0);
	}
	if (ds->tracespace) {
		if (!tp) {
			tp = r_debug_trace_get (ds->core->dbg, ds->at);
		}
		if (tp) {
			char spaces[32];
			int times = R_MIN (tp->times, 30); // limit to 30
			memset (spaces, ' ', sizeof (spaces));
			spaces[times] = 0;
			r_cons_print (cons, spaces);
		}
	}
}

static void ds_adistrick_comments(RDisasmState *ds) {
	if (ds->adistrick) {
		ds->middle = r_anal_reflines_middle (ds->core->anal,
			ds->core->anal->reflines, ds->at, ds->analop.size);
	}
}

// ahi b sets 2, binary as for instructions. 1 (now ahi s, a string for instructions) stays binary for data,
// as when ahi b set 1
static bool data_type_is_binary(int ib) {
	return ib == 1 || ib == 2;
}

static const char *data_type_name(int ib, int size) {
	const bool isSigned = (data_type_is_binary (ib) || ib == 8 || ib == 10);
	switch (size) {
	case 1: return isSigned? ".char": ".byte";
	case 2: return isSigned? ".int16": ".word";
	case 4: return isSigned? ".int32": ".dword";
	case 8: return isSigned? ".int64": ".qword";
	}
	// 3 (htons) and 31 (smi) are ahi bases, not sizes
	return NULL;
}

// ".int64 ", 64 binary digits, "b" and the terminator
#define DATA_TYPE_STRSZ 80

// write the text pd shows for a data item into out, false when pd shows a hexdump instead
static bool data_type_tostring(char *out, size_t outsz, const ut8 *obuf, int ib, int size, bool be, ut64 *value) {
	const char *type = data_type_name (ib, size);
	if (!type || size < 1 || (size_t)size > sizeof (ut64)) {
		return false;
	}
	ut8 buf[sizeof (ut64)] = {0};
	memcpy (buf, obuf, size);
	const ut64 n = r_read_ble (buf, be, size * 8);
	if (value) {
		*value = n;
	}
	char bits[(sizeof (ut64) * 8) + 1];
	if (data_type_is_binary (ib)) {
		// most significant byte first, so the digits show the value as in the other bases
		r_write_ble (buf, n, true, size * 8);
		r_str_bits (bits, buf, size * 8, NULL);
		snprintf (out, outsz, "%s %sb", type, bits);
		return true;
	}
	switch (ib) {
	case 3:
		snprintf (out, outsz, "%s %d", type, ntohs (n & 0xFFFF));
		break;
	case 8:
		snprintf (out, outsz, "%s %" PFMT64o "o", type, n);
		break;
	case 10:
		snprintf (out, outsz, "%s %" PFMT64d, type, n);
		break;
	case 31:
		snprintf (out, outsz, "%s 0x%02x", type, (ut32)(n & UT32_MAX) >> 1);
		break;
	default:
		snprintf (out, outsz, "%s 0x%0*" PFMT64x, type, size * 2, n);
		break;
	}
	return true;
}

// whether assembling the text from data_type_tostring gives back the same bytes
static bool data_type_assembles(int ib, int size, ut64 n) {
	switch (ib) {
	case 3:
	case 8:
	case 31:
		return false;
	case 1:
	case 2:
	case 10:
		if (size == 1) {
			return false; // there is no .char directive
		}
		break;
	}
	// the assembler takes .word, .dword, .int16 and .int32 as signed values
	switch (size) {
	case 2: return n <= ST16_MAX;
	case 4: return n <= ST32_MAX;
	}
	return true;
}

// TODO move into RAnal.meta
static bool ds_print_data_type(RDisasmState *ds, const ut8 *obuf, int ib, int size) {
	RCore *core = ds->core;
	// adjust alignment
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
	char str[DATA_TYPE_STRSZ];
	ut64 n = 0;
	if (!data_type_tostring (str, sizeof (str), obuf, ib, size, be, &n)) {
		return false;
	}
	if (ds->asm_hint_imm) { // thats not really an imm.. but well dont add more hints for now
		(void) ds_print_shortcut (ds, n, ds->asm_hint_pos);
	}
	RCons *cons = core->cons;
	if (r_config_get_b (core->config, "asm.marks")) {
		r_cons_printf (cons, "  ");
		int q = core->print->cur_enabled &&
			ds->cursor >= ds->index &&
			ds->cursor < (ds->index + size);
		if (q) {
			if (ds->cursor > ds->index) {
				int diff = ds->cursor - ds->index;
				r_cons_printf (cons, "%d  ", diff);
			} else if (ds->cursor == ds->index) {
				r_cons_mark (cons, ds->at, "cursor");
				r_cons_printf (cons, "*  ");
			} else {
				r_cons_printf (cons, "   ");
			}
		} else {
			r_cons_printf (cons, "   ");
		}
	}
	if (R_STR_ISNOTEMPTY (ds->color_mov)) {
		r_cons_print (cons, ds->color_mov);
	}
	r_cons_printf (cons, "%s", str);

	if (size == 4 || size == 8) {
		if (isarm (core)) {
			ut64 bits = r_config_get_i (core->config, "asm.bits");
			// adjust address for arm/thumb address
			if ((bits < 64) && (n & 1)) {
				n--;
			}
		}
		if (n >= ds->min_ref_addr) {
			const RVecFlagItemPtr *flags = r_flag_get_vec (core->flags, n);
			RFlagItem **iter;
			RFlagItem *fi;
			r_flag_item_vec_foreach (flags, iter, fi) {
				r_cons_printf (cons, " %s %s", ds->cmtoken, fi->name);
			}
		}
	}
	return true;
}

static bool ds_print_meta_infos(RDisasmState *ds, ut8* buf, int len, int idx, int *mi_type) {
	bool ret = false;
	RAnalMetaItem *fmi;
	RCore *core = ds->core;
	RCons *cons = core->cons;
	if (!ds->asm_meta) {
		return false;
	}
	RVecIntervalNodePtr *metas = r_meta_get_all_in (core->anal, ds->at, R_META_TYPE_ANY);
	if (!metas) {
		return false;
	}
	bool once = true;
	fmi = NULL;
	RIntervalNode **it;
	R_VEC_FOREACH (metas, it) {
		RIntervalNode *node = *it;
		RAnalMetaItem *mi = node->data;
		switch (mi->type) {
		case R_META_TYPE_BIND:
			if (ds->at == node->start) {
				ut64 n = r_num_get (NULL, mi->str);
				if (n != 0 && n != UT64_MAX) {
					ds_print_shortcut (ds, n, 0);
				}
			}
			break;
		case R_META_TYPE_DATA:
			if (once) {
				// TODO: check in range if (ds->at == node->start) {
				if (ds->asm_hint_pos == 0) {
					if (ds->asm_hint_lea) {
						ds_print_shortcut (ds, node->start, 0);
					} else {
						r_cons_print (cons, "   ");
					}
				}
				once = false;
			}
			break;
		case R_META_TYPE_STRING:
			if (ds->at == node->start) {
				fmi = mi;
			}
			break;
		default:
			break;
		}
	}
	R_VEC_FOREACH (metas, it) {
		RIntervalNode *node = *it;
		RAnalMetaItem *mi = node->data;
		ut64 mi_size = r_meta_node_size (node);
		// the listing counts bytes with int
		const int mi_len = (int)R_MIN (mi_size, ST32_MAX);
		const int mi_left = (int)R_MIN (mi_size - (ds->at - node->start), ST32_MAX);
		char *out = NULL;
		if (fmi && mi != fmi) {
			continue;
		}
		if (mi_type) {
			*mi_type = mi->type;
		}
		switch (mi->type) {
		case R_META_TYPE_STRING:
		if (mi->str) {
			bool esc_bslash = core->print->esc_bslash;
			switch (mi->subtype) {
			case R_STRING_ENC_UTF8:
				out = r_str_escape_utf8 (mi->str, false, esc_bslash);
				break;
			case 0:  /* temporary legacy workaround */
				esc_bslash = false;
				/* fallthrough */
			default:
				out = r_str_escape_latin1 (mi->str, false, esc_bslash, false);
			}
			if (!out) {
				break;
			}
			r_cons_printf (cons, "    .string %s\"%s\"%s ; len=%"PFMT64d,
					COLOR (ds, color_btext), out, COLOR_RESET (ds),
					mi_size);
			free (out);
			ds->oplen = mi_left;
			if (mi_left > 1) {
				// stop at the next string that starts inside this one
				RVecIntervalNodePtr *nexts = r_meta_get_all_intersect (core->anal, ds->at + 1, mi_left - 1, R_META_TYPE_STRING);
				if (nexts) {
					RIntervalNode **next;
					R_VEC_FOREACH (nexts, next) {
						const ut64 start = (*next)->start;
						if (start > ds->at && start - ds->at < ds->oplen) {
							ds->oplen = (int)(start - ds->at);
						}
					}
					RVecIntervalNodePtr_free (nexts);
				}
			}
			ds->asmop.size = ds->oplen;
			//i += mi->size-1; // wtf?
			R_FREE (ds->line);
			R_FREE (ds->line_col);
			R_FREE (ds->refline);
			R_FREE (ds->refline2);
			R_FREE (ds->prev_line_col);
			ret = true;
			break;
		}
		case R_META_TYPE_HIDE:
			r_cons_printf (cons, "(%"PFMT64d" bytes hidden)", mi_size);
			ds->asmop.size = mi_len;
			ds->oplen = mi_len;
			ret = true;
			break;
		case R_META_TYPE_RUN:
			ds_print_meta_run (ds, mi->str, mi_size);
			ds->asmop.size = mi_len;
			ds->oplen = mi_len;
			// the remaining nodes may be gone
			RVecIntervalNodePtr_free (metas);
			return true;
		case R_META_TYPE_DATA:
			core->print->flags &= ~R_PRINT_FLAGS_HEADER;
			int size = mi_len;
			ut8 word[sizeof (ut64)] = {0};
			r_io_read_at (core->io, ds->at, word, R_MIN (mi_len, (int)sizeof (word)));
			if (!ds_print_data_type (ds, word, ds->hint? ds->hint->immbase: 0, mi_len)) {
				const ut64 delta = ds->at - node->start;
				const int cols = r_config_get_i (core->config, "hex.cols");
				size = R_MIN (R_MAX (cols, 1), mi_left);
				RPrint p = *core->print;
				p.flags &= ~R_PRINT_FLAGS_OFFSET;
				p.flags |= R_PRINT_FLAGS_TRIMLAST;
				if (size > len - idx) {
					// the line ends after buf
					ut8 *b = calloc (1, size);
					if (b) {
						r_io_read_at (core->io, ds->at, b, size);
						r_print_hexdump (&p, ds->at, b, size, 16, 1, 1);
						free (b);
					}
				} else {
					r_print_hexdump (&p, ds->at, buf + idx, size, 16, 1, 1);
				}
				if (delta > 0) {
					ds->at -= delta;
					r_cons_printf (cons, " ; +%" PFMT64u "  (%d)", delta, size);
				} else {
					r_cons_printf (cons, " ; +0 ");
				}
			}
			core->print->flags |= R_PRINT_FLAGS_HEADER;
			ds->asmop.size = size; // (int)size - (node->start - ds->at);
			ds->oplen = size;
			// ds->asmop.size = 16;
			// ds->oplen = 16;
			R_FREE (ds->line);
			R_FREE (ds->line_col);
			R_FREE (ds->refline);
			R_FREE (ds->refline2);
			R_FREE (ds->prev_line_col);
			ret = true;
			break;
		case R_META_TYPE_FORMAT:
			{
				r_cons_printf (cons, "pf %s # size=%" PFMT64d "\n", mi->str, mi_size);
				size_t len_before, len_after;
				r_cons_get_buffer (core->cons, &len_before);
				r_print_format (core->print, ds->at, buf + idx,
						len - idx, mi->str, R_PRINT_MUSTSEE, NULL, NULL);
				const char *cons_buf = r_cons_get_buffer (core->cons, &len_after);
				if (len_after > len_before && cons_buf && cons_buf[len_after - 1] == '\n') {
					r_cons_drop (cons, 1);
				}
				ds->oplen = ds->asmop.size = mi_len;
				R_FREE (ds->line);
				R_FREE (ds->refline);
				R_FREE (ds->refline2);
				R_FREE (ds->prev_line_col);
				ret = true;
			}
			break;
		default:
			break;
		}
	}
	RVecIntervalNodePtr_free (metas);
	return ret;
}

static st64 revert_cdiv_magic(st64 magic) {
	ut64 amagic = llabs (magic);
	const st64 N = ST64_MAX;
	st64 E, candidate;
	short s;

	if (amagic < 0xFFFFFF || amagic > UT32_MAX) {
		return 0;
	}
	if (magic < 0) {
		magic += 1LL << 32;
	}
	for (s = 0; s < 16; s++) {
		E = 1LL << (32 + s);
		candidate = (E + magic - 1) / magic;
		if (candidate > 0) {
			if (((N * magic) >> (32 + s)) == (N / candidate) ) {
				return candidate;
			}
		}
	}
	return 0;
}

static void ds_cdiv_optimization(RDisasmState *ds) {
	char *esil;
	char *end, *comma;
	st64 imm;
	st64 divisor;
	if (!ds->asm_hints || !ds->asm_hint_cdiv) {
		return;
	}
	switch (ds->analop.type) {
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_MUL:
		esil = R_STRBUF_SAFEGET (&ds->analop.esil);
		while (esil) {
			comma = strchr (esil, ',');
			if (!comma) {
				break;
			}
			imm = strtol (esil, &end, 10);
			if (comma == end) {
				divisor = revert_cdiv_magic (imm);
				if (divisor) {
					r_cons_printf (ds->core->cons, " ; CDIV: %"PFMT64d" * 2^n", divisor);
					break;
				}
			}
			esil = comma + 1;
		}
	}
	// TODO: check following SHR instructions
}

static void ds_print_bytes(RDisasmState *ds) {
	if (!ds->show_bytes || ds->nb < 1) {
		return;
	}
	RCore* core = ds->core;
	char pad[128];
	size_t maxpad = sizeof (pad);
	char *nstr, *str = NULL;
	char *flagstr = NULL;
	int oldFlags = core->print->flags;
	char extra[128];
	int j, k;
	int n = ds->at - core->addr;

	if (!ds->show_color_bytes) {
		core->print->flags &= ~R_PRINT_FLAGS_COLOR;
	} else if (ds->show_bytes_ascmt) {
		core->print->flags &= ~R_PRINT_FLAGS_COLOR;
	}
	strcpy (extra, " ");
	if (ds->show_flag_in_bytes) {
		flagstr = r_flag_get_liststr (core->flags, ds->at);
	}
	bool off = false;
	int nb = R_MIN (100, ds->nb);
	if (flagstr) {
		if (nb > 3 && strlen (flagstr) >= nb) {
			flagstr[nb - 3] = '.';
			flagstr[nb - 2] = 0;
		}
		str = r_str_newf ("%s:", flagstr);
		if (nb > 0) {
			k = nb - r_str_ansi_len (str) - 1;
			if (k < 0) {
				k = 0;
			} else if (k >= maxpad) {
				k = maxpad - 1;
			}
			for (j = 0; j < k; j++) {
				pad[j] = ' ';
			}
			pad[j] = '\0';
		} else {
			pad[0] = 0;
		}
		R_FREE (flagstr);
	} else {
		if (ds->show_flag_in_bytes) {
			k = nb - 1;
			if (k < 0 || k > maxpad) {
				k = maxpad;
			}
			for (j = 0; j < k; j++) {
				pad[j] = ' ';
			}
			pad[j] = '\0';
			str = strdup ("");
		} else if (ds->show_bytes_ascii) {
			int i;
			const int bb = nb / 2;
			const int chrlen = R_MAX (R_MIN (ds->oplen, bb), 0);
			const int padlen = bb - chrlen;
			for (i = 0; i < padlen; i++) {
				pad[i] = ' ';
			}
			pad[padlen] = 0;
			str = malloc (chrlen + 1);
			ut8 bytes[64] = {0};
			if (chrlen > 0) {
				r_io_read_at (core->io, ds->at, bytes, chrlen);
			}
			for (i = 0; i < chrlen; i++) {
				if (IS_PRINTABLE (bytes[i])) {
					str[i] = bytes[i];
				} else {
					str[i] = '.';
				}
			}
			str[chrlen] = 0;
		} else if (ds->show_bytes_asbits) {
			// TODO: use C api instead of calling commands
			char *_opsize = r_core_cmd_strf (core, "aos@0x%08"PFMT64x, ds->at);
			int opsize = atoi (_opsize);
			const int len = 8 * R_MIN (opsize, nb);
			*pad = 0;
			str = r_core_cmd_strf (core, "pb1 %d @ 0x%08"PFMT64x, len, ds->at);
			r_str_trim (str);
			free (_opsize);
		} else {
#if 0
			str = r_hex_bin2strdup (&ds->asmop->bytes, &ds->asmop->size);
#else
			if (ds->oplen < 1) {
				int minopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
				ds->oplen = minopsz;
			}
			// the column is cut at nb chars, do not read the whole item
			ut8 bytes[128] = {0};
			const int count = R_MAX (R_MIN (ds->oplen, nb), 0);
			if (count > 0) {
				r_io_read_at (core->io, ds->at, bytes, count);
			}
			str = r_hex_bin2strdup (bytes, count);
#endif
			ds->print->cur_enabled = (ds->cursor != -1);
			if (ds->show_bytes_opcolor) {
				ds->print->nbcolor = (ds->analop.nopcode > 1)? ds->analop.nopcode: 1;
			} else {
				ds->print->nbcolor = 0;
			}
			// R2R db/cmd/cmd_disassembly
			RPrint print = *ds->print;
			print.user = ds;
			print.colorfor = ds_byte_color;
			nstr = r_print_hexpair (&print, str, n);
			if (r_str_ansi_len (nstr) > nb) {
				if (!core->print->bytespace) { //  && !ds->show_bytes_align) {
					if (nb % 2) {
						nb--;
						if (ds->show_bytes_align) {
							r_cons_printf (core->cons, " ");
						}
					}
				}
				const char *cp = r_str_ansi_chrn (nstr, nb);
				if (cp) {
					if (cp > nstr && !core->print->bytespace) {
						cp--;
					}
					const size_t cut = cp - nstr;
					const char *reset = "";
					if ((ds->print->flags & R_PRINT_FLAGS_COLOR) || ds->print->cur_enabled) {
						reset = ds->print->resetbg? Color_RESET: Color_RESET_NOBG;
					}
					const size_t reset_len = strlen (reset);
					// the ellipsis and padding land after the cut
					char *tmp = realloc (nstr, cut + reset_len + ds->nbytes + 4);
					if (tmp) {
						off = true;
						nstr = tmp;
						char *p = nstr + cut;
						p[0] = '.';
						p[1] = '.';
						memcpy (p + 2, reset, reset_len);
						p += 2 + reset_len;
						if (ds->show_bytes_align) {
							p[0] = '\0';
						} else if (core->print->bytespace) {
							memset (p, ' ', ds->nbytes);
							p[ds->nbytes] = 0;
						} else {
							p[0] = ' ';
							p[1] = '\0';
						}
					}
				}
			}
			ds->print->nbcolor = 0;
			if (ds->print->bytespace) {
				k = (nb + (nb / 2)) - r_str_ansi_len (nstr) + 2;
			} else {
				k = nb - r_str_ansi_len (nstr) + 1;
			}
  			if (k > 0) {
				// setting to sizeof screw up the disasm
				if (k >= maxpad) {
					k = maxpad - 1;
				}
				for (j = 0; j < k; j++) {
					pad[j] = ' ';
				}
				pad[j] = 0;
				if (ds->lbytes) {
					// hack to align bytes left
					strcpy (extra, pad);
					*pad = 0;
				}
			} else {
				pad[0] = 0;
			}
			free (str);
			if (ds->show_color && ds->show_color_bytes && !ds->show_bytes_ascmt) {
				if (ds->color_mnemonics) {
					str = nstr;
				} else {
					str = r_str_newf ("%s"Color_RESET, nstr);
					R_FREE (nstr);
				}
			} else {
				str = nstr;
			}
		}
	}
	if (ds->show_bytes_align) {
		if (core->print->bytespace) {
			const int d = off? 2: 1;
			const char *air = off? " ":"";
			r_cons_printf (core->cons, "%s%s%s %s", (extra[0] && extra[1])? extra + d: extra, str, pad, air);
		} else {
			r_cons_printf (core->cons, "%s%s%s  ", (extra[0])? extra + 1: extra, str, pad);
		}
	} else {
		r_cons_printf (core->cons, "%s%s %s", pad, str, extra);
	}
	free (str);
	core->print->flags = oldFlags;
}

R_VEC_TYPE(RVecUT64, ut64);

static int cmp_ut64(const ut64 *a, const ut64 *b) {
	return (*a > *b)? 1: (*a < *b)? -1: 0;
}

static int cmp_ut64_find(const ut64 *a, const void *_b) {
	const ut64 *b = (const ut64 *)_b;
	return cmp_ut64 (a, b);
}

static bool vec_ut64_insert_sorted(RVecUT64 *vec, ut64 addr) {
	size_t index = RVecUT64_lower_bound (vec, &addr, cmp_ut64);
	ut64 *slot = RVecUT64_emplace_back (vec);
	ut64 *dst = R_VEC_START_ITER (vec) + index;
	memmove (dst + 1, dst, (slot - dst) * sizeof (ut64));
	*dst = addr;
	return true;
}

static int inbounds(RVecAnalBlockPtr *bbs, ut64 addr) {
	int count = 0;
	RAnalBlock *bb;
	RAnalBlock **iter;
	RVecUT64 vec;
	RVecUT64_init (&vec);
	R_VEC_FOREACH (bbs, iter) {
		bb = *iter;
		if (bb->jump == UT64_MAX) {
			continue;
		}
		ut64 *found = RVecUT64_find_sorted (&vec, &bb->jump, cmp_ut64_find);
		if (found) {
			// ignore duplicated destinations
			continue;
		}
		vec_ut64_insert_sorted (&vec, bb->jump);
		if (bb->jump < bb->addr) {
			if (addr >= bb->jump && addr < bb->addr) {
				count++;
			}
		} else {
			if (addr >= (bb->addr + bb->size) && addr < bb->jump) {
				count++;
			}
		}
	}
	RVecUT64_fini (&vec);
	return count;
}

static int instruction_depth(RCore *core, RAnalFunction *f, RAnalBlock *obb) {
	if (!obb->depth && f) {
		RAnalBlock *bb;
		RAnalBlock **iter;
		r_anal_function_sort_blocks (f);
		R_VEC_FOREACH (&f->bbs, iter) {
			bb = *iter;
			if (bb->depth) {
				// dont compute twice
				break;
			}
			bb->depth = inbounds (&f->bbs, bb->addr);
		}
	}
	return obb->depth;
}

static void ds_print_indent(RDisasmState *ds) {
	if (ds->show_indent) {
		int num = 0;
		RAnalBlock *bb = ds->fcn? ds_bbat (ds, ds->fcn, ds->at): NULL;
		if (bb) {
			if (bb->depth) {
				num = bb->depth;
			} else {
				num = instruction_depth (ds->core, ds->fcn, bb);
			}
#if 0
			// find how many bbs since start need to be traversed to reach here
			char *res = r_core_cmd_strf (ds->core, "abp 0x%08"PFMT64x" @ $F~?", bb->addr);
			if (res) {
				num = atoi (res);
				free (res);
			}
#endif
		} else {
			num = 0; // ds->indent_level;
		}
		char indent[128];
		if (num < 0) {
			num = 0;
		}
		num *= ds->indent_space;
		if (num >= sizeof (indent)) {
			num = sizeof (indent) - 1;
		}
		memset (indent, ' ', num);
		indent[num] = 0;
		r_cons_print (ds->core->cons, indent);
	}
}

static void ds_print_vliw(RDisasmState *ds, bool after) {
	const int c = ds->vliw_count;
	const int v = ds->analop.vliw;
	if (after) {
		if (c > 0) {
			ds->vliw_count--;
			if (c == 1) {
				r_cons_printf (ds->core->cons, "}");
			}
		}
	} else {
		if (v > 0) {
			r_cons_printf (ds->core->cons, (c > 0)? "}{": "{");
			ds->vliw_count = v;
		}
	}
}

static void ds_print_optype(RDisasmState *ds) {
	if (ds->show_optype) {
		const char *optype = r_anal_optype_tostring (ds->analop.type);
		ds_print_color_reset (ds);
		char padstr[32];
		const char *pad = r_str_pad (padstr, sizeof (padstr), ' ', 8 - strlen (optype));
		r_cons_printf (ds->core->cons, "[%s]%s", optype, pad);
	}
}

static void ds_print_opstr(RDisasmState *ds) {
	ds_print_indent (ds);
	if (ds->asm_instr) {
		ds_print_font (ds, ds->opstr, ds->font_asm);
	}
}

static void ds_print_color_reset(RDisasmState *ds) {
	if (ds->show_color) {
		r_cons_print (ds->core->cons, Color_RESET);
	}
}

static int ds_print_middle(RDisasmState *ds, int ret) {
	if (ds->middle != 0) {
		ret -= ds->middle;
		ds_align_comment (ds);
		RCons *cons = ds->core->cons;
		if (ds->show_color) {
			r_cons_print (cons, ds->pal_comment);
		}
		r_cons_printf (cons, " ; *middle* %d", ret);
		if (ds->show_color) {
			r_cons_print (cons, Color_RESET);
		}
	}
	return ret;
}

static bool ds_print_labels(RDisasmState *ds, RAnalFunction *f) {
	const char *label;
	if (!f) {
		// f = r_anal_get_fcn_in (core->anal, ds->at, 0);
		f = fcnIn (ds, ds->at, 0);
	}
	if (!f) {
		return false;
	}
	label = r_anal_function_get_label_at (f, ds->at);
	if (!label) {
		return false;
	}
	ds_pre_line (ds);
	RCons *cons = ds->core->cons;
	if (ds->show_color) {
		r_cons_print (cons, ds->color_label);
		r_cons_printf (cons, " .%s:\n", label);
		ds_print_color_reset (ds);
	} else {
		r_cons_printf (cons, " .%s:\n", label);
	}
	return true;
}

static void ds_print_sysregs(RDisasmState *ds) {
	RCore *core = ds->core;
	if (!ds->show_comments) {
		return;
	}
	switch (ds->analop.type) {
	// Syscalls first
	case R_ANAL_OP_TYPE_IO:
		{
			const int imm = (int)ds->analop.val;
			RSyscall *sc = core->anal->syscall;
			const char *ioname = r_syscall_get_io (sc, imm);
			if (ioname && *ioname) {
				ds_comment_align (ds);
				ds_comment (ds, true, "%s IO %s", ds->cmtoken, ioname);
				ds->has_description = true;
			}
		}
		break;
	// Then sysregs
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_LOAD:
	case R_ANAL_OP_TYPE_STORE:
		{
			const int imm = (int)ds->analop.ptr;
			const char *sr = r_syscall_sysreg (core->anal->syscall, "reg", imm);
			if (sr) {
				ds_comment_align (ds);
				ds_comment (ds, true, "%s REG %s - %s", ds->cmtoken, sr, "");
				// TODO: add register description description
				ds->has_description = true;
			}
		}
		break;
	}
}

static void ds_print_fcn_name(RDisasmState *ds) {
	if (!ds->show_comments) {
		return;
	}
	ut32 optype = ds->analop.type;
	if (optype != R_ANAL_OP_TYPE_JMP
		&& optype != R_ANAL_OP_TYPE_CJMP
		&& optype != R_ANAL_OP_TYPE_CALL) {
		return;
	}
	RAnalFunction *f = fcnIn (ds, ds->analop.jump, R_ANAL_FCN_TYPE_NULL);
	if (!f && ds->core->flags && (!ds->core->vmode || (!ds->subjmp && !ds->subnames))) {
		const char *arch;
		RFlagItem *flag = r_flag_get_by_spaces (ds->core->flags, false, ds->analop.jump,
				R_FLAGS_FS_CLASSES, R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL);
		if (flag && flag->name
				&& ds->opstr && !r_strstr_ansi (ds->opstr, flag->name)
				&& (r_str_startswith (flag->name, "sym.")
					|| r_str_startswith (flag->name, "method."))
				&& (arch = r_config_get (ds->core->config, "asm.arch"))
				&& strcmp (arch, "dalvik")) {
			RFlagItem *flag_sym = flag;
			if (flag_sym->demangled && ds->core->vmode && ds->asm_demangle
					&& (r_str_startswith (flag->name, "sym.")
						|| (flag_sym = r_flag_get_by_spaces (ds->core->flags, false,
							ds->analop.jump, R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL)))) {
				return;
			}
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s %s", ds->cmtoken, flag->name);
			return;
		}
	}
	if (!f || !f->name) {
		return;
	}
	st64 delta = ds->analop.jump - f->addr;
	const char *label = r_anal_function_get_label_at (f, ds->analop.jump);
	if (label) {
		ds_begin_comment (ds);
		ds_comment (ds, true, "%s %s.%s", ds->cmtoken, f->name, label);
	} else {
		RAnalFunction *f2 = fcnIn (ds, ds->at, 0);
		if (f == f2) {
			return;
		}
		if (delta > 0) {
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s %s+0x%x", ds->cmtoken, f->name, (unsigned int)delta);
		} else if (delta < 0) {
			ds_begin_comment (ds);
			unsigned int udelta = (unsigned int) -delta;
			ds_comment (ds, true, "%s %s-0x%x", ds->cmtoken, f->name, udelta);
		} else if ((!ds->core->vmode || (!ds->subjmp && !ds->subnames))
			   && (!ds->opstr || !r_strstr_ansi (ds->opstr, f->name))) {
			RFlagItem *flag_sym;
			if (ds->core->vmode
					&& ds->asm_demangle
					&& (flag_sym = r_flag_get_by_spaces (ds->core->flags, false,
						ds->analop.jump,
						R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL))
					&& flag_sym->demangled) {
				return;
			}
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s %s", ds->cmtoken, f->name);
		}
	}
}

static int ds_print_shortcut(RDisasmState *ds, ut64 addr, int pos) {
	RCons *cons = ds->core->cons;
	char *shortcut = r_core_add_asmqjmp (ds->core, addr);
	int slen = shortcut? strlen (shortcut): 0;
	if (ds->asm_hint_pos > 0) {
		if (pos) {
			ds_align_comment (ds);
		}
	}
	const char *ch = (pos)? ds->cmtoken: "";
	if (ds->asm_hint_pos == -1) {
		ch = " ";
	}
	if (ds->show_color) {
		r_cons_print (cons, ds->pal_hint);
	}
	if (*ch) {
		slen++;
	}
	if (shortcut) {
		if (ds->core->is_asmqjmps_letter) {
			r_cons_printf (cons, "%s[o%s]", ch, shortcut);
			slen++;
		} else {
			r_cons_printf (cons, "%s[%s]", ch, shortcut);
		}
		free (shortcut);
	} else {
		r_cons_printf (cons, "%s[?]", ch);
	}
	if (ds->show_color) {
		if (ds->core->print->resetbg) {
			r_cons_print (cons, Color_RESET);
		} else {
			r_cons_print (cons, Color_RESET_NOBG);
		}
	}
	slen++;
	return slen;
}

static bool ds_print_core_vmode_jump_hit(RDisasmState *ds, int pos) {
	RCore *core = ds->core;
	RAnal *a = core->anal;
	RAnalHint *hint = r_anal_hint_get (a, ds->at);
	bool res = false;
	if (hint) {
		if (hint->jump != UT64_MAX) {
			ds_print_shortcut (ds, hint->jump, pos);
			res = true;
		}
		r_anal_hint_free (hint);
	}
	return res;
}

static ut64 get_ptr(RDisasmState *ds, ut64 addr) {
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ds->core->rasm->config);
	const int bits = r_config_get_i (ds->core->config, "asm.bits");

	if (bits == 64) {
		ut8 buf[sizeof (ut64)] = {0};
		r_io_read_at (ds->core->io, addr, buf, sizeof (buf));
		return r_read_ble64 (buf, be);
	}
	ut8 buf[sizeof (ut32)] = {0};
	r_io_read_at (ds->core->io, addr, buf, sizeof (buf));
	return (ut64) r_read_ble32 (buf, be);
}

static ut64 get_ptr_ble(RDisasmState *ds, ut64 addr) {
	ut8 buf[sizeof (ut64)] = {0};
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ds->core->rasm->config);
	ut64 n64_32;
	r_io_read_at (ds->core->io, addr, buf, sizeof (buf));
	if (ds->core->rasm->config->bits == 64) {
		n64_32 = r_read_ble64 (buf, be);
	} else {
		n64_32 = r_read_ble32 (buf, be);
	}
	return n64_32;
}

static bool meta_is_data_like(const RAnalMetaItem *mi) {
	return mi && (mi->type == R_META_TYPE_DATA
		|| mi->type == R_META_TYPE_STRING
		|| mi->type == R_META_TYPE_FORMAT);
}

static bool ds_print_core_vmode(RDisasmState *ds, int pos) {
	RCore *core = ds->core;
	RCons *cons = core->cons;
	bool gotShortcut = false;
	int i, slen = 0;

	if (!core->vmode) {
		return false;
	}
	if (!ds->asm_hints) {
		return false;
	}
	if (ds->asm_hint_emu) {
		if (ds->emuptr && r_io_is_valid_offset (core->io, ds->emuptr, 0)) {
			ds_print_shortcut (ds, ds->emuptr, pos);
			ds->emuptr = 0;
			ds->hinted_line = true;
			gotShortcut = true;
			goto beach;
		}
	}
	if (ds->asm_hint_lea) {
		ut64 size;
		RAnalMetaItem *mi = r_meta_get_at (ds->core->anal, ds->at, R_META_TYPE_ANY, &size);
		if (meta_is_data_like (mi)) {
			int obits = ds->core->rasm->config->bits;
			r_arch_config_set_bits (ds->core->rasm->config, size * 8);
			slen = ds_print_shortcut (ds, get_ptr (ds, ds->at), pos);
			r_arch_config_set_bits (ds->core->rasm->config, obits);
			gotShortcut = true;
		}
	}
	switch (ds->analop.type) {
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_UJMP | R_ANAL_OP_TYPE_IND:
	case R_ANAL_OP_TYPE_UJMP | R_ANAL_OP_TYPE_IND | R_ANAL_OP_TYPE_COND:
	case R_ANAL_OP_TYPE_UJMP | R_ANAL_OP_TYPE_IND | R_ANAL_OP_TYPE_REG:
		if (ds->asm_hint_lea) {
			if (ds->analop.ptr != UT64_MAX && ds->analop.ptr != UT32_MAX) {
				slen = ds_print_shortcut (ds, get_ptr (ds, ds->analop.ptr), pos);
				gotShortcut = true;
			}
		}
		break;
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_LOAD:
	case R_ANAL_OP_TYPE_PUSH:
		if (ds->asm_hint_imm) {
			if (ds->analop.val != UT64_MAX && ds->analop.val != UT32_MAX && ds->analop.val > 256) {
				slen = ds_print_shortcut (ds, ds->analop.val, pos);
				gotShortcut = true;
			}
		} else if (ds->asm_hint_lea) {
			if (ds->analop.ptr != UT64_MAX && ds->analop.ptr != UT32_MAX && ds->analop.ptr > 256) {
				slen = ds_print_shortcut (ds, ds->analop.ptr, pos);
				gotShortcut = true;
			}
		}
		break;
	case R_ANAL_OP_TYPE_UCALL:
	case R_ANAL_OP_TYPE_UCALL | R_ANAL_OP_TYPE_REG | R_ANAL_OP_TYPE_IND:
	case R_ANAL_OP_TYPE_UCALL | R_ANAL_OP_TYPE_IND:
		if (ds->asm_hint_call) {
			if (ds->analop.jump != UT64_MAX) {
				slen = ds_print_shortcut (ds, ds->analop.jump, pos);
			} else {
				ut64 addr;
				if (ds->asm_hint_call_indirect) {
					addr = get_ptr_ble (ds, ds->analop.ptr);
				} else {
					addr = ds->analop.ptr;
				}
				slen = ds_print_shortcut (ds, addr, pos);
			}
			gotShortcut = true;
		}
		break;
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_RCALL:
		if (ds->analop.jump != UT64_MAX && ds->analop.jump != UT32_MAX) {
			slen = ds_print_shortcut (ds, ds->analop.jump, pos);
			gotShortcut = true;
		}
		break;
	case R_ANAL_OP_TYPE_SWI:
		if (ds->analop.jump == UT64_MAX) {
			break;
		}
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CJMP:
		if (ds->asm_hint_jmp) {
			slen = ds_print_shortcut (ds, ds->analop.jump, pos);
			gotShortcut = true;
		}
		break;
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_COND | R_ANAL_OP_TYPE_CALL:
		if (ds->asm_hint_call) {
			slen = ds_print_shortcut (ds, ds->analop.jump, pos);
			gotShortcut = true;
		}
		break;
	default:
		if (ds_print_core_vmode_jump_hit (ds, pos)) {
			gotShortcut = true;
		}
		break;
	}
beach:
	if (ds->asm_hint_pos > 0) {
		const int begin = gotShortcut ? 2: 3;
		for (i = begin - slen; i > 0; i--) {
			r_cons_print (cons, " ");
		}
	} else if (ds->asm_hint_pos == 0 && !gotShortcut) {
		r_cons_print (cons, "   ");
	}
	ds->hinted_line = gotShortcut;
	return gotShortcut;
}

static void ds_begin_nl_comment(RDisasmState *ds) {
	if (ds->cmtcount > 0 && ds->show_cmt_right) {
		ds_newline (ds);
		ds_begin_cont (ds);
	} else if (ds->cmtcount > 0 || !ds->show_cmt_right) {
		ds_begin_line (ds);
		ds_pre_xrefs (ds, false);
	}
	if (ds->show_color && (ds->cmtcount > 0 || ds->show_cmt_right)) {
		r_cons_print (ds->core->cons, ds->pal_comment);
	}
}

// align for comment
static void ds_align_comment(RDisasmState *ds) {
	if (!ds->show_cmt_right_default) {
		return;
	}
	RCons *cons = ds->core->cons;
	const int cmtcol = ds->cmtcol - 1;
	const char *ll = r_cons_get_buffer (cons, NULL);
	if (!ll) {
		return;
	}
	ll += ds->buf_line_begin;
	int cells = r_str_len_utf8_ansi (ll);
	int cols = ds->interactive ? cons->columns : 1024;
	if (cells < cmtcol) {
		int len = cmtcol - cells;
		if (len > 0 && len < cols) {
			r_cons_memset (cons, ' ', len);
		}
	}
	r_cons_print (cons, " ");
}

static void ds_print_dwarf(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	if (!ds->show_dwarf) {
		return;
	}
	// TODO: cache value in ds
	int dwarfFile = (int)ds->dwarfFile + (int)ds->dwarfAbspath;
	free (ds->sl);
	ds->sl = r_bin_addrline_tostring (ds->core->bin, ds->at, dwarfFile);
	if (ds->sl && (!ds->osl || (ds->osl && strcmp (ds->sl, ds->osl)))) {
		char *line = strdup (ds->sl);
		if (!line) {
			return;
		}
		r_str_replace_char (line, '\x1b', ' ');
		r_str_replace_char (line, '\n', '\x00');
		r_str_sanitize_space (line);
		if (!*line) {
			free (line);
			return;
		}
		// handle_set_pre (ds, "  ");
		ds_align_comment (ds);
		if (ds->show_color) {
			r_cons_printf (cons, "%s%s %s"Color_RESET, ds->pal_comment, ds->cmtoken, line);
		} else {
			r_cons_printf (cons, "%s %s", ds->cmtoken, line);
		}
		free (ds->osl);
		ds->osl = ds->sl;
		ds->sl = NULL;
		free (line);
	}
}

static void ds_print_asmop_payload(RDisasmState *ds, const ut8 *buf) {
	if (ds->show_varaccess) {
		RCons *cons = ds->core->cons;
		int v = ds->analop.ptr;
		switch (ds->analop.stackop) {
		case R_ANAL_STACK_GET:
			if (v < 0) {
				r_cons_printf (cons, " ; local.get %d", -v);
			} else {
				r_cons_printf (cons, " ; arg.get %d", v);
			}
			break;
		case R_ANAL_STACK_SET:
			if (v < 0) {
				r_cons_printf (cons, " ; local.set %d", -v);
			} else {
				r_cons_printf (cons, " ; arg.set %d", v);
			}
			break;
		default:
			break;
		}
	}
	if (ds->asmop.payload != 0) {
		RCons *cons = ds->core->cons;
		r_cons_printf (cons, "\n; .. payload of %d byte(s)", ds->asmop.payload);
		if (ds->showpayloads) {
			int mod = ds->asmop.payload % ds->core->rasm->dataalign;
			int x;
			for (x = 0; x < ds->asmop.payload; x++) {
				r_cons_printf (cons, "\n        0x%02x", buf[ds->oplen + x]);
			}
			for (x = 0; x < mod; x++) {
				r_cons_printf (cons, "\n        0x%02x ; alignment", buf[ds->oplen + ds->asmop.payload + x]);
			}
		}
	}
}

/* Do not use this function for escaping JSON! */
// XXX overseeded by ds_getstring()
static char *ds_esc_str(RDisasmState *ds, const char *str, int len, const char **prefix_out, bool is_comment) {
	int str_len;
	char *escstr = NULL;
	const char *prefix = "";
	const bool esc_bslash = ds->core->print->esc_bslash;
	RStrEnc strenc = ds->strenc;
	if (strenc == R_STRING_ENC_GUESS) {
		strenc = r_utf_bom_encoding ((ut8 *)str, len);
	}
	switch (strenc) {
	case R_STRING_ENC_LATIN1:
		escstr = r_str_escape_latin1 (str, ds->show_asciidot, esc_bslash, is_comment);
		break;
	case R_STRING_ENC_UTF8:
		escstr = r_str_escape_utf8 (str, ds->show_asciidot, esc_bslash);
		break;
	case R_STRING_ENC_UTF16LE:
		escstr = r_str_escape_utf16le (str, len, ds->show_asciidot, esc_bslash);
		prefix = "u";
		break;
	case R_STRING_ENC_UTF32LE:
		escstr = r_str_escape_utf32le (str, len, ds->show_asciidot, esc_bslash);
		prefix = "U";
		break;
	case R_STRING_ENC_UTF16BE:
		escstr = r_str_escape_utf16be (str, len, ds->show_asciidot, esc_bslash);
		prefix = "ub";
		break;
	case R_STRING_ENC_UTF32BE:
		escstr = r_str_escape_utf32be (str, len, ds->show_asciidot, esc_bslash);
		prefix = "Ub";
		break;
	default:
		str_len = strlen (str);
		if ((str_len == 1 && len > 3 && str[2] && !str[3])
		    || (str_len == 3 && len > 5 && !memcmp (str, "\xff\xfe", 2) && str[4] && !str[5])) {
			RRune ch;
			bool is_ascii = true;
			const char *ptr, *end;
			end = (const char *)r_mem_mem_aligned ((ut8 *)str, len, (ut8 *)"\0\0", 2, 2);
			if (!end) {
				end = str + len - 1;
			}
			for (ptr = str; ptr < end; ptr += 2) {
				if (r_utf16le_decode ((ut8 *)ptr, end - ptr, &ch) > 0 && ch > 0x7f) {
					is_ascii = false;
					break;
				}
			}
			escstr = r_str_escape_utf16le (str, len, ds->show_asciidot, esc_bslash);
			if (!is_ascii) {
				prefix = "u";
			}
		} else if (str_len == 1 && len > 7 && !str[2] && !str[3] && str[4] && !str[5]) {
			RStrEnc enc = R_STRING_ENC_UTF32LE;
			RRune ch;
			bool is_ascii = true;
			const char *ptr, *end;
			end = (const char *)r_mem_mem_aligned ((ut8 *)str, len, (ut8 *)"\0\0\0\0", 4, 4);
			if (!end) {
				end = str + len - 1;
			}
			for (ptr = str; ptr < end; ptr += 4) {
				if (r_utf32le_decode ((ut8 *)ptr, end - ptr, &ch) > 0) {
					if (ch > 0x10ffff) {
						enc = R_STRING_ENC_LATIN1;
						break;
					}
					if (ch > 0x7f) {
						is_ascii = false;
					}
				}
			}
			if (enc == R_STRING_ENC_UTF32LE) {
				escstr = r_str_escape_utf32le (str, len, ds->show_asciidot, esc_bslash);
				if (!is_ascii) {
					prefix = "U";
				}
			} else {
				escstr = r_str_escape_latin1 (str, ds->show_asciidot, esc_bslash, is_comment);
			}
		} else {
			RStrEnc enc = R_STRING_ENC_LATIN1;
			const char *ptr = str;
			const char *end = str + str_len;
			for (; ptr < end; ptr++) {
				if (r_utf8_decode ((ut8 *)ptr, end - ptr, NULL) > 1) {
					enc = R_STRING_ENC_UTF8;
					break;
				}
			}
			escstr = (enc == R_STRING_ENC_UTF8 ?
				r_str_escape_utf8 (str, ds->show_asciidot, esc_bslash) :
				r_str_escape_latin1 (str, ds->show_asciidot, esc_bslash, is_comment));
		}
	}
	if (prefix_out) {
		*prefix_out = prefix;
	}
	char *ffff = strstr (escstr, "\\xff\\xff\\xff");
	if (ffff) {
		*ffff = 0;
	}
	return escstr;
}

static RFlagItem *ds_sized_str_flag(RDisasmState *ds, ut64 addr) {
	RFlag *flags = ds->core->flags;
	int size = ds->analop.ptrsize;
	if (size <= 0) {
		return NULL;
	}
	RFlagItem *match = NULL;
	int count = 0;
	const RVecFlagItemPtr *list = r_flag_get_vec (flags, addr);
	RFlagItem **iter;
	RFlagItem *fi;
	r_flag_item_vec_foreach (list, iter, fi) {
		if (fi->addr == addr && fi->name && r_str_startswith (fi->name, "str.")) {
			count++;
			if ((int)fi->size == size) {
				match = fi;
			}
		}
	}
	return count > 1? match: NULL;
}

static RFlagItem *ds_flag_get_in(RDisasmState *ds, ut64 addr) {
	RFlagItem *fi = ds_sized_str_flag (ds, addr);
	return fi? fi: r_flag_get_in (ds->core->flags, addr);
}

static int ds_str_flag_len(RFlagItem *fi, int len) {
	if (fi && fi->size > 1 && fi->size < (ut64)len) {
		return (int)fi->size;
	}
	return len;
}

static char *ds_getstring_bound(RDisasmState *ds, const char *str, int len, const char **prefix) {
	char *s = calloc ((size_t)len + 1, 1);
	if (!s) {
		return NULL;
	}
	memcpy (s, str, len);
	char *res = ds_getstring (ds, s, len, prefix);
	free (s);
	return res;
}

static void ds_print_str(RDisasmState *ds, const char *str, int len, ut64 refaddr) {
	if (!ds->show_cmt_strings) {
		return;
	}
	if (ds->core->flags->realnames || !r_bin_string_filter (ds->core->bin, str, refaddr)) {
		return;
	}
	// do not resolve strings on arm64 pointed with ADRP
	if (ds->analop.type == R_ANAL_OP_TYPE_LEA) {
		if (ds->core->rasm->config->bits == 64 && isarm (ds->core)) {
			return;
		}
	}
	const char *prefix = "";
	char *escstr = NULL;
	int flag_len = ds_str_flag_len (ds_sized_str_flag (ds, refaddr), len);
	if (flag_len == len && ds->strenc == R_STRING_ENC_GUESS) {
		const char *meta_str = r_meta_get_string (ds->core->anal, R_META_TYPE_STRING, refaddr);
		if (R_STR_ISNOTEMPTY (meta_str)) {
			// a raw \n in the meta string would split the line; the bin strings come escaped already
			escstr = r_str_escape_utf8_keep_printable (meta_str, ds->show_asciidot, false);
		}
	}
	if (!escstr) {
		if (flag_len < len) {
			escstr = ds_getstring_bound (ds, str, flag_len, &prefix);
		} else {
			RFlagItem *fi = r_flag_get_at (ds->core->flags, refaddr, false);
			if (fi && fi->size > 1 && (int)fi->size < len) {
				len = (int)fi->size;
			}
			escstr = ds_getstring (ds, str, len, &prefix);
		}
	}
	if (escstr) {
		bool inv = ds->show_color && !ds->show_emu_strinv;
		ds_begin_comment (ds);
		ds_comment (ds, true, "%s %s%s\"%s\"%s", ds->cmtoken,
				inv? Color_INVERT: "", prefix, escstr,
				inv? Color_INVERT_RESET: "");
		ds->printed_str_addr = refaddr;
		free (escstr);
	}
}

static inline bool is_filtered_flag(RDisasmState *ds, const char *name) {
	if (ds->show_noisy_comments || strncmp (name, "str.", 4)) {
		return false;
	}
	ut64 refaddr = ds->analop.ptr;
	const char *anal_flag = r_meta_get_string (ds->core->anal, R_META_TYPE_STRING, refaddr);
	if (anal_flag) {
		char *dupped = strdup (anal_flag);
		if (dupped) {
			r_name_filter (dupped, -1);
			if (!strcmp (&name[4], dupped)) {
				return true;
			}
		}
	}
	return false;
}

static bool flag_name_in_opstr(RFlagItem *f, const char *opstr) {
	return f && opstr && (strstr (opstr, f->name) || (f->realname && strstr (opstr, f->realname)));
}

// a reloc here means the slot holds an address, not text
static bool ds_is_ptr_slot(RDisasmState *ds, ut64 addr) {
	return r_core_getreloc (ds->core, addr, 1)
		&& !r_meta_get_in (ds->core->anal, addr, R_META_TYPE_STRING);
}

/* convert numeric value in opcode to ascii char or number */
static void ds_print_ptr(RDisasmState *ds, int len, int idx) {
	R_RETURN_IF_FAIL (ds);
	RCore *core = ds->core;
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
	ut64 p = ds->analop.ptr;
	ut64 v = ds->analop.val;
	ut64 refaddr = p;
	bool aligned = false;
	int refptr = ds->analop.refptr;
	RFlagItem *f = NULL, *f2 = NULL;
	bool f2_in_opstr = false; /* Also if true, f exists */
	if (!ds->show_comments || !ds->show_slow) {
		return;
	}
	const int opType = ds->analop.type & R_ANAL_OP_TYPE_MASK;
	bool canHaveChar = false;
	switch (opType) {
	case R_ANAL_OP_TYPE_PUSH:
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_CMP:
		canHaveChar = true;
		break;
	}
	const bool scalar_stack_imm = ds->analop.stackop == R_ANAL_STACK_SET
		&& ds->analop.refptr <= 1 && ds->analop.val == ds->analop.ptr
		&& ds->analop.val <= UT8_MAX;

	ds->chref = 0;
	if ((char)v > 0 && (v >= '!' || (scalar_stack_imm && v == ' '))) {
		ds->chref = (char)v;
		if (ds->immstr) {
			char *str = r_str_from_ut64 (r_read_ble64 (&v, be));
			if (R_STR_ISNOTEMPTY (str)) {
				bool printable = true;
				const signed char *ptr = (const signed char *)str;
				for (; *ptr ; ptr++) {
					if (*ptr < 10) {
						printable = false;
					}
				}
				if (printable && r_flag_get_in (core->flags, v)) {
					printable = false;
				}
				if (canHaveChar && printable) {
					char *s = r_str_escape (str);
					s = r_str_replace (s, "'", "\\'", true);
					ds_begin_comment (ds);
					ds_comment (ds, true, "%s '%s'", ds->cmtoken, s);
					free (s);
				}
			}
			free (str);
		} else {
			if (canHaveChar && (char)v > 0 && v >= (int)' ' && v <= (int)'~') {
				ds_begin_comment (ds);
				aligned = true;
				if (v != ds->analop.ptr) {
					ds_comment (ds, true, "%s '%c'", ds->cmtoken, (char)v);
				}
			}
		}
	}
	if (canHaveChar && scalar_stack_imm) {
		refaddr = UT64_MAX;
	}

	if (!scalar_stack_imm) {
		RVecAnalRef *refs = r_anal_refs_get (core->anal, ds->at);
		if (refs) {
			RAnalRef *ref;
			R_VEC_FOREACH (refs, ref) {
				int rt = R_ANAL_REF_TYPE_MASK (ref->type);
				if (rt == R_ANAL_REF_TYPE_STRN || rt == R_ANAL_REF_TYPE_DATA) {
					if ((f = ds_flag_get_in (ds, ref->addr))) {
						refaddr = ref->addr;
						break;
					}
				}
			}
			RVecAnalRef_free (refs);
		}
	}

	if (!scalar_stack_imm
	    && ds->analop.type == (R_ANAL_OP_TYPE_MOV | R_ANAL_OP_TYPE_REG)
	    && ds->analop.stackop == R_ANAL_STACK_SET
	    && ds->analop.val != UT64_MAX && ds->analop.val > 10) {
		const char *arch = r_config_get (core->config, "asm.arch");
		if (arch && !strcmp (arch, "x86")) {
			p = refaddr = ds->analop.val;
			refptr = 0;
		}
	}
	bool flag_printed = false;
	bool refaddr_printed = false;
	bool string_printed = false;
	if (refaddr == UT64_MAX) {
		/* do nothing */
	} else if (((st64)p) > 0 || ((st64)refaddr) > 0) {
		const char *kind;
		// len is the size of the disassembled range, not of the referenced string
		len = R_MIN (len, DS_PTR_STRLEN);
		char *msg = calloc (sizeof (char), len);
		ut64 last_flag_addr = UT64_MAX;
		if (((st64)p) > 0) {
			f = ds_flag_get_in (ds, p);
			last_flag_addr = p;
			if (f) {
				ut64 subrel_addr = core->rasm->parse->subrel_addr;
				if (subrel_addr && subrel_addr != p) {
					f2 = r_core_flag_get_by_spaces (core->flags, false, subrel_addr);
					f2_in_opstr = flag_name_in_opstr (f2, ds->opstr);
				}
				refaddr = p;
				if (!flag_printed && !is_filtered_flag (ds, f->name)
				    && !flag_name_in_opstr (f, ds->opstr)
				    && !f2_in_opstr) {
					ds_begin_comment (ds);
					ds_comment (ds, true, "%s %s", ds->cmtoken, f->name);
					ds->printed_flag_addr = p;
					flag_printed = true;
				}
			}
		}
		r_io_read_at (core->io, refaddr, (ut8*)msg, len - 1);
		if (refptr && ds->show_refptr) {
			ut64 num = r_read_ble (msg, be, refptr * 8);
			st64 n = (st64)num;
			st32 n32 = (st32)(n & UT32_MAX);
			if (ds->analop.type == R_ANAL_OP_TYPE_LEA) {
				char str[128] = {0};
				if (last_flag_addr != refaddr) {
					f = ds_flag_get_in (ds, refaddr);
					last_flag_addr = refaddr;
				}
				if (!f && ds->show_slow) {
					r_io_read_at (ds->core->io, ds->analop.ptr,
						      (ut8 *)str, sizeof (str) - 1);
					str[sizeof (str) - 1] = 0;
					if (!string_printed && str[0]
						&& r_str_is_printable_incl_newlines (str)
						&& !ds_is_ptr_slot (ds, ds->analop.ptr)) {
						ds_print_str (ds, str, sizeof (str), ds->analop.ptr);
						string_printed = true;
					}
				}
			} else {
				if (n == UT32_MAX || n == UT64_MAX) {
					ds_begin_nl_comment (ds);
					ds_comment (ds, true, "%s [0x%" PFMT64x":%d]=-1",
							ds->cmtoken, refaddr, refptr);
				} else if (n == n32 && (n32 > -512 && n32 < 512)) {
					ds_begin_nl_comment (ds);
					ds_comment (ds, true, "%s [0x%" PFMT64x
							  ":%d]=%"PFMT64d, ds->cmtoken, refaddr, refptr, n);
				} else {
					const char *kind, *flag = "";
					char *msg2 = NULL;
					RFlagItem *f2_ = r_flag_get_in (core->flags, n);
					if (f2_) {
						flag = f2_->name;
					} else {
						msg2 = calloc (sizeof (char), len);
						r_io_read_at (core->io, n, (ut8*)msg2, len - 1);
						msg2[len - 1] = 0;
						kind = r_anal_data_kind (core->anal, refaddr, (const ut8*)msg2, len - 1);
						if (kind && !strcmp (kind, "text")) {
							r_str_filter (msg2, 0);
							if (*msg2) {
								char *lala = r_str_newf ("\"%s\"", msg2);
								free (msg2);
								flag = msg2 = lala;
							}
						}
					}
					//ds_align_comment (ds);
					{
						const char *refptrstr = "";
						if (core->print->flags & R_PRINT_FLAGS_SECSUB) {
							RBinObject *bo = r_bin_cur_object (core->bin);
							RBinSection *s = bo? r_bin_get_section_at (bo, n, core->io->va): NULL;
							if (s) {
								refptrstr = s->name;
							}
						}
						ds_begin_nl_comment (ds);
						ds_comment_start (ds, "%s [", ds->cmtoken);
						if (f && f2_in_opstr) {
							ds_comment_middle (ds, "%s", f->name);
							flag_printed = true;
						} else {
							ds_comment_middle (ds, "0x%" PFMT64x, refaddr);
						}
						ds_comment_end (ds, ":%d]=%s%s0x%" PFMT64x "%s%s",
								refptr, refptrstr, *refptrstr ? "." : "",
								n, (flag && *flag) ? " " : "", flag);
					}
					free (msg2);
				}
				refaddr_printed = true;
			}
		}
		if (!strcmp (ds->show_cmtoff, "true")) {
			ds_begin_comment (ds);
			ds_comment (ds, true, "%s 0x%" PFMT64x, ds->cmtoken, refaddr);
			refaddr_printed = true;
		} else if (!refaddr_printed && strcmp (ds->show_cmtoff, "false")) {
			char addrstr[32] = {0};
			snprintf (addrstr, sizeof (addrstr), "0x%" PFMT64x, refaddr);
			if (!ds->opstr || !strstr (ds->opstr, addrstr)) {
				snprintf (addrstr, sizeof (addrstr), "0x%08" PFMT64x, refaddr);
				if (!ds->opstr || !strstr (ds->opstr, addrstr)) {
					bool print_refaddr = true;
					if (refaddr < 10) {
						snprintf (addrstr, sizeof (addrstr), "%" PFMT64u, refaddr);
						if (ds->opstr && strstr (ds->opstr, addrstr)) {
							print_refaddr = false;
						}
					}
					if (print_refaddr) {
						if (!aligned) {
							ds_begin_nl_comment (ds);
						}
						ds_comment (ds, true, "%s 0x%" PFMT64x, ds->cmtoken, refaddr);
						refaddr_printed = true;
					}
				}
			}
		}
		bool print_msg = true;
#if 1
		if (ds->strenc == R_STRING_ENC_GUESS
		    && r_utf_bom_encoding ((ut8 *)msg, len) == R_STRING_ENC_GUESS
		    && !(IS_PRINTABLE (*msg) || IS_WHITECHAR (*msg))) {
			print_msg = false;
		} else {
			msg[len - 1] = 0;
		}
#endif
		if (last_flag_addr != refaddr) {
			f = ds_flag_get_in (ds, refaddr);
			last_flag_addr = refaddr;
		}
		if (f) {
			if (strlen (msg) != 1) {
				char *msg2 = strdup (msg);
				if (msg2) {
					r_str_filter (msg2, 0);
					if (!strncmp (msg2, "UH..", 4)) {
						print_msg = false;
					}
					free (msg2);
				}
			}
			if (print_msg) {
				if (!string_printed && !ds_is_ptr_slot (ds, refaddr)) {
					ds_print_str (ds, msg, len, refaddr);
					string_printed = true;
				}
			} else if (!flag_printed && (!ds->opstr ||
						!flag_name_in_opstr (f, ds->opstr))) {
				ds_begin_nl_comment (ds);
				ds_comment (ds, true, "%s %s", ds->cmtoken, f->name);
				const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, refaddr);
				if (R_STR_ISNOTEMPTY (comment)) {
					ds_begin_nl_comment (ds);
					ds_begin_comment (ds);
					ds_comment (ds, true, "%s", comment);
				}

				ds->printed_flag_addr = refaddr;
				flag_printed = true;
			}
		} else {
			if (refaddr == UT64_MAX || refaddr == UT32_MAX) {
				ds_begin_comment (ds);
				ds_comment (ds, true, "%s -1", ds->cmtoken);
			} else if (((char)refaddr > 0) && refaddr >= (int)'!' && refaddr <= (int)'~') {
				int ch = refaddr;
				if (ch != ds->chref && canHaveChar) {
					ds_begin_comment (ds);
					if (ch != ds->analop.ptr) {
						ds_comment (ds, true, "%s '%c'", ds->cmtoken, (char)ch);
					}
				}
			} else if (refaddr > 10) {
				if ((st64)refaddr < 0) {
					// resolve local var if possible
					RAnalFunction *fcn = r_anal_get_function_at (core->anal, ds->at);
					RAnalVar *v = fcn ? r_anal_function_get_var (fcn, 'v', (int)refaddr) : NULL;
					ds_begin_comment (ds);
					if (v) {
						ds_comment (ds, true, "%s var %s", ds->cmtoken, v->name);
					} else {
						ds_comment (ds, true, "%s var %d", ds->cmtoken, -(int)refaddr);
					}
				} else {
					if (r_core_anal_address (core, refaddr) & R_ANAL_ADDR_TYPE_ASCII) {
						if (!string_printed && print_msg && !ds_is_ptr_slot (ds, refaddr)) {
							ds_print_str (ds, msg, len, refaddr);
							string_printed = true;
						}
					}
				}
			}
			//XXX this should be refactored with along the above
			kind = r_anal_data_kind (core->anal, refaddr, (const ut8*)msg, len - 1);
			if (kind) {
				if (!strcmp (kind, "text")) {
					if (!string_printed && print_msg && !ds_is_ptr_slot (ds, refaddr)) {
						ds_print_str (ds, msg, len, refaddr);
						string_printed = true;
					}
				} else if (!strcmp (kind, "invalid")) {
					int n32 = (int)refaddr;
					int *n = &n32; // (int*)&refaddr;
					ut64 p = ds->analop.val;
					if (p == UT64_MAX || p == UT32_MAX) {
						p = ds->analop.ptr;
					}
					/* avoid double ; -1 */
					if (p && p != UT64_MAX && p != UT32_MAX) {
						if (*n > -0xfff && *n < 0xfff) {
							if (!aligned) {
								ds_begin_comment (ds);
							}
							ds_comment (ds, true, "%s %"PFMT64d, ds->cmtoken, p);
						}
					}
				} else {
					// r_cons_printf (ds->core->cons, " ; %s", kind);
				}
				// TODO: check for more data kinds
			}
		}
		free (msg);
	} else {
		ds_print_as_string (ds);
	}
	if (!ds->show_cmt_right && ds->cmtcount > 0) {
		size_t len;
		const char *p = r_cons_get_buffer (core->cons, &len);
		if (p && len > 0) {
			if (p[len - 1] != '\n') {
				ds_newline (ds);
			}
		}
	}
#if DEADCODE
	if (aligned && ds->show_color) {
		r_cons_print (ds->core->cons, Color_RESET);
	}
#endif
}

static void ds_print_demangled(RDisasmState *ds) {
	if (!ds->show_comments || !ds->asm_demangle) {
		return;
	}
	RCore *core = ds->core;
	RFlagItem *f;
	int optype = ds->analop.type & 0xFFFF;
	switch (optype) {
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_CALL:
		f = r_flag_get_by_spaces (core->flags, false, ds->analop.jump, R_FLAGS_FS_SYMBOLS, R_FLAGS_FS_IMPORTS, NULL);
		if (f && f->demangled && f->realname && ds->opstr && !r_strstr_ansi (ds->opstr, f->realname)) {
			ds_begin_nl_comment (ds);
			ds_comment (ds, true, "%s %s", ds->cmtoken, f->realname);
		}
	}
}

static void ds_print_relocs(RDisasmState *ds) {
	char *demname = NULL;
	if (!ds->showrelocs || !ds->show_slow) {
		return;
	}
	RCore *core = ds->core;
	RCons *cons = core->cons;
	// const char *lang = r_config_get (core->config, "bin.lang");
	const bool demangle = r_config_get_i (core->config, "asm.demangle");
	// bool keep_lib = r_config_get_i (core->config, "bin.demangle.pfxlib");
	RBinReloc *rel = r_core_getreloc (core, ds->at, ds->analop.size);
#if 0
	if (!rel) {
		ut8 buf[8];
		r_io_read_at (core->io, ds->at, buf, 8);
		ut64 n = r_read_le64 (buf);
		rel = r_core_getreloc (core, n, ds->analop.size);
	}
#endif
	if (rel) {
		int cstrlen = 0;
		char *ll = r_cons_lastline (cons, &cstrlen);
		if (!ll) {
			return;
		}
		int ansilen = r_str_ansi_len (ll);
		int utf8len = r_utf8_strlen ((const ut8*)ll);
		int cells = utf8len - (cstrlen - ansilen);
		int len = ds->cmtcol - cells;
		if (len > 0) {
			r_cons_memset (cons, ' ', len);
		}
		int pref = demangle? 'd': 0;
		// if (demangle) { demname = r_bin_demangle (core->bin->cur, lang, rel->import->name, rel->vaddr, keep_lib); }
		// demname = r_bin_demangle (core->bin->cur, lang, rel->symbol->name, rel->symbol->vaddr, keep_lib);
		// demname ? demname : rel->symbol->name,
		if (rel->import) {
			const char *rel_imp_name = r_bin_name_tostring2 (rel->import->name, pref);
			r_cons_printf (cons, "%s RELOC %d %s", ds->cmtoken, rel->type, rel_imp_name);
		} else if (rel->symbol) {
			RBinSymbol *sym = rel->symbol;
			const char *rel_sym_name = r_bin_name_tostring2 (sym->name, pref);
			// a symbol without a file offset (NOBITS) is relocated by the file helper, the rest keep the thumb realignment
			const ut64 sym_addr = sym->paddr == UT64_MAX
				? r_bin_file_get_symbol_vaddr (core->bin->cur, sym)
				: r_bin_get_vaddr (core->bin, sym->paddr, sym->vaddr);
			r_cons_printf (cons, "%s RELOC %d %s", ds->cmtoken, rel->type, rel_sym_name);
			// an unplaced symbol (a common one before the link) has no address to show
			if (sym_addr != UT64_MAX) {
				r_cons_printf (cons, " @ 0x%08" PFMT64x, sym_addr);
			}
			if (rel->addend) {
				if (rel->addend > 0) {
					r_cons_printf (cons, " + 0x%" PFMT64x, rel->addend);
				} else {
					r_cons_printf (cons, " - 0x%" PFMT64x, -rel->addend);
				}
			}
		} else {
			r_cons_printf (cons, "%s RELOC %d ", ds->cmtoken, rel->type);
		}
		free (demname);
	}
}

static bool mymemwrite1(REsil *esil, ut64 addr, const ut8 *buf, int len) {
	RDisasmState *ds = esil->cb.user;
	const bool be = false;
	ut64 v = 0;
	switch (len) {
	case 1:
		v = buf[0];
		break;
	case 2:
		v = r_read_ble16 (buf, be);
		break;
	case 4:
		v = r_read_ble32 (buf, be);
		break;
	case 8:
		v = r_read_ble64 (buf, be);
		break;
	}
	if (!ds->show_emu_str) {
		ds_comment_esil (ds, true, true, "; [0x%08"PFMT64x":%d] = 0x%"PFMT64x, addr, len, v);
	}
	return true;
}

static bool mymemwrite0(REsil *esil, ut64 addr, const ut8 *buf, int len) {
	(void)mymemwrite1 (esil, addr, buf, len);
	return false;
}

static bool mymemwrite2(REsil *esil, ut64 addr, const ut8 *buf, int len) {
	RDisasmState *ds = esil->cb.user;
	const ut64 min = ds->emustack_min;
	const ut64 max = ds->emustack_max;
	return (addr >= min && addr < max);
}

static char *ssa_get(REsil *esil, const char *reg) {
	//RCore *core = esil->user;
	RDisasmState *ds = esil->cb.user;
	if (isdigit ((ut8)*reg)) {
		return strdup (reg);
	}
	int n = sdb_num_get (ds->ssa, reg, NULL);
	return r_str_newf ("%s_%d", reg, n);
}

static void ssa_set(REsil *esil, const char *reg) {
	RDisasmState *ds = esil->cb.user;
	(void)sdb_num_inc (ds->ssa, reg, 1, 0);
}

static bool myregread(REsil *esil, const char *name, ut64 *res, int *size) {
	RDisasmState *ds = esil->cb.user;
	if (ds && ds->capture_regs) {
		ds->capture->on_reg (ds->capture->user, ds->core->anal, name, false);
	}
	if (ds && ds->show_emu_ssa && name) {
		if (!isdigit ((ut8)*name)) {
			char *r = ssa_get (esil, name);
			ds_comment_esil (ds, true, false, "<%s", r);
			free (r);
		}
	}
	return false;
}

static char *ds_getstring(RDisasmState *ds, const char *str, int len, const char **prefix) {
	char *escstr = NULL;
	*prefix = "";
	const char *strconv = r_config_get (ds->core->config, "scr.str.conv");
	if (R_STR_ISNOTEMPTY (strconv)) {
		if (strstr (strconv, "esc")) {
			escstr = ds_esc_str (ds, str, (int)len, prefix, false);
		} else if (strstr (strconv, "pascal")) {
			int slen = str[0]; // TODO: support pascal16, pascal32, ..
			escstr = r_str_ndup (str + 1, slen);
		} else if (strstr (strconv, "dot")) {
			escstr = ds_esc_str (ds, str, (int)len, prefix, false);
			int i;
			for (i = 0; i < len ; i++) {
				if (!escstr[i]) {
					break;
				}
				if (!IS_PRINTABLE (escstr[i])) {
					escstr[i] = '.';
				}
			}
		} else {
			// raw string (null terminated) - works for chinese/russian/..
			escstr = r_str_ndup (str, len);
			r_str_trim (escstr);
		}
	} else {
		escstr = r_str_ndup (str, len);
	}
	return escstr;
}

static bool unresolved_addr(ut64 addr) {
	return !addr || addr == UT32_MAX || addr == UT64_MAX;
}

static bool myregwrite(REsil *esil, const char *name, ut64 *val) {
	char str[64], *msg = NULL;
	RDisasmState *ds = esil->user;
	if (!ds) {
		return false;
	}
	if (ds->capture_regs) {
		ds->capture->on_reg (ds->capture->user, ds->core->anal, name, true);
	}
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ds->core->rasm->config);
	if (!ds->show_emu_strlea && ds->analop.type == R_ANAL_OP_TYPE_LEA) {
		// useful for ARM64
		// reduce false positives in emu.str=true when loading strings via adrp+add
		return false;
	}
	if (ds->pj) {
		// "pdJ" -> reg: value
		pj_kn (ds->pj, name, *val);
	}
	ds->esil_likely = true;
	if (ds->show_emu_ssa) {
		ssa_set (esil, name);
		char *r = ssa_get (esil, name);
		ds_comment_esil (ds, true, false, ">%s", r);
		free (r);
		return false;
	}
	if (!ds->show_slow) {
		return false;
	}
	memset (str, 0, sizeof (str));
	if (*val) {
		bool emu_str_printed = false;
		char *type = NULL;
		(void)r_io_read_at (esil->anal->iob.io, *val, (ut8*)str, sizeof (str)-1);
		str[sizeof (str) - 1] = 0;
		ds->emuptr = *val;
		// support cstring here
		{
			const ut64 mask = (*val >> 32)? UT64_MAX: UT32_MAX;
			const ut64 cstr0 = r_read_ble64 (str, be);
			const ut64 cstr1 = r_read_ble64 (str + 8, be);
			const ut64 cstr2 = r_read_ble64 (str + 16, be);
			const ut64 addr = cstr0 & mask;
			const ut64 cstr_addr = cstr2 & mask;
			if (cstr0 == 0 && cstr1 < 0x1000 && !unresolved_addr (cstr_addr)) {
				(void)r_io_read_at (esil->anal->iob.io, cstr_addr,
					(ut8*)str, sizeof (str)-1);
			//	eprintf ("IS CSTRING 0x%llx %s\n", addr, str);
				type = r_str_newf ("(cstr 0x%08"PFMT64x") ", cstr_addr);
				ds->printed_str_addr = cstr2;
			} else if (!unresolved_addr (addr) && r_io_is_valid_offset (esil->anal->iob.io, addr, 0)) {
				ds->printed_str_addr = cstr0;
				type = r_str_newf ("(pstr 0x%08"PFMT64x") ", addr);
				(void)r_io_read_at (esil->anal->iob.io, addr,
					(ut8*)str, sizeof (str) - 1);
			//	eprintf ("IS PSTRING 0x%llx %s\n", addr, str);
			}
		}

		if (*str && !r_bin_strpurge (ds->core->bin, str, *val) && r_str_is_printable_incl_newlines (str)
		    && (ds->printed_str_addr == UT64_MAX || *val != ds->printed_str_addr)) {
			bool jump_op = false;
			bool ignored = false;
			switch (ds->analop.type) {
			case R_ANAL_OP_TYPE_JMP:
			case R_ANAL_OP_TYPE_UJMP:
			case R_ANAL_OP_TYPE_RJMP:
			case R_ANAL_OP_TYPE_IJMP:
			case R_ANAL_OP_TYPE_IRJMP:
			case R_ANAL_OP_TYPE_CJMP:
			case R_ANAL_OP_TYPE_MJMP:
			case R_ANAL_OP_TYPE_UCJMP:
			// case R_ANAL_OP_TYPE_RCALL:
			// case R_ANAL_OP_TYPE_UCALL:
				jump_op = true;
				break;
			case R_ANAL_OP_TYPE_CALL:
			case R_ANAL_OP_TYPE_TRAP:
			case R_ANAL_OP_TYPE_RET:
				ignored = true;
				break;
			// case R_ANAL_OP_TYPE_STORE:
			// case R_ANAL_OP_TYPE_LOAD:
				ignored = true;
				break;
			case R_ANAL_OP_TYPE_LEA:
				if (ds->core->rasm->config->bits == 64 && isarm (ds->core)) {
					ignored = true;
				}
				break;
			}
			if (!jump_op && !ignored) {
				ut32 len = sizeof (str) -1;
				ds->emuptr = *val;
				if (ds->pj) {
					// "pdJ"
					pj_ks (ds->pj, "str", str);
				}
				const char *prefix = "";
				char *escstr = ds_getstring (ds, str, len, &prefix);
				if (escstr) {
					char *m;
					if (ds->show_color) {
						bool inv = ds->show_emu_strinv;
						m = r_str_newf ("%s%s%s\"%s\"%s",
								prefix, r_str_get (type), inv? Color_INVERT: "",
								escstr, inv? Color_INVERT_RESET: "");
					} else {
						m = r_str_newf ("%s%s\"%s\"", prefix, r_str_get (type), escstr);
					}
					msg = r_str_append_owned (msg, m);
					emu_str_printed = true;
					free (escstr);
				}
			}
		} else {
			ut32 n32 = r_read_ble32 (str, be);
			if (!n32) {
				// msg = strdup ("NULL");
			} else if (n32 == UT32_MAX) {
				/* nothing */
			} else {
				if (!ds->show_emu_str) {
					msg = r_str_appendf (msg, "-> 0x%x", n32);
				}
			}
		}
		R_FREE (type);
		if ((ds->printed_flag_addr == UT64_MAX || *val != ds->printed_flag_addr)
		    && (ds->show_emu_strflag || !emu_str_printed)) {
			RFlagItem *fi = r_flag_get_in (esil->anal->flb.f, *val);
			if (fi && (!ds->opstr || !strstr (ds->opstr, fi->name))) {
				msg = r_str_appendf (msg, "%s%s", R_STR_ISNOTEMPTY (msg)? " " : "", fi->name);
				if (ds->pj) {
					pj_ks (ds->pj, "flag", fi->name);
				}
			}
		}
	}
	if (ds->show_emu_str) {
		if (R_STR_ISNOTEMPTY (msg)) {
			ds->emuptr = *val;
			if (ds->show_emu_stroff && *msg == '"') {
				ds_comment_esil (ds, true, false, "%s 0x%"PFMT64x" %s", ds->cmtoken, *val, msg);
			} else {
				ds_comment_esil (ds, true, false, "%s %s", ds->cmtoken, msg);
			}
			if (ds->show_comments && !ds->show_cmt_right) {
				ds_newline (ds);
			}
		}
	} else {
		if (R_STR_ISEMPTY (msg)) {
			ds_comment_esil (ds, true, false, "%s %s=0x%"PFMT64x, ds->cmtoken, name, *val);
		} else {
			ds_comment_esil (ds, true, false, "%s %s=0x%"PFMT64x" %s", ds->cmtoken, name, *val, msg);
		}
		if (ds->show_comments && !ds->show_cmt_right) {
			ds_newline (ds);
		}
	}
	free (msg);
	return false;
}

static void ds_pre_emulation(RDisasmState *ds) {
	bool do_esil = ds->show_emu;
	if (!ds->pre_emu) {
		return;
	}
	RFlagItem *f = closest_named_flag (ds->core, ds->core->addr);
	if (!f) {
		return;
	}
	ut64 base = f->addr;
	REsil *esil = ds->core->anal->esil;
	int i, end = ds->core->addr - base;
	int maxemu = 1024 * 1024;
	REsilHookRegWriteCB orig_cb = esil->cb.hook_reg_write;
	if (end < 0 || end > maxemu) {
		return;
	}
	ds->stackptr = ds->core->anal->stackptr;
	esil->cb.hook_reg_write = NULL;
	const ut64 pc = r_reg_getv (ds->core->anal->reg, "PC");
	for (i = 0; i < end; i++) {
		ut64 addr = base + i;
		RAnalOp* op = r_core_anal_op (ds->core, addr, R_ARCH_OP_MASK_ESIL | R_ARCH_OP_MASK_HINT);
		if (op) {
			if (do_esil) {
				// underlying assumption of esil expressions is pc register is set prior to emulation
				r_esil_set_pc (esil, addr);
				r_reg_setv (ds->core->anal->reg, "PC", addr + op->size);
				r_esil_parse (esil, R_STRBUF_SAFEGET (&op->esil));
				if (op->size > 0) {
					i += R_MIN (op->size, end - i) - 1;
				}
			}
			ds_update_stackptr (ds, op);
			r_anal_op_free (op);
		}
	}
	r_reg_setv (ds->core->anal->reg, "PC", pc);
	esil->cb.hook_reg_write = orig_cb;
}

static void ds_print_esil_anal_init(RDisasmState *ds) {
	RCore *core = ds->core;
	r_esil_setup (core->anal->esil, core->anal, 0, 0, 1);
	ds->esil_old_pc = r_reg_getv (core->anal->reg, "PC");
	if (!ds->esil_old_pc || ds->esil_old_pc == UT64_MAX) {
		ds->esil_old_pc = core->addr;
	}
	if (!ds->show_emu) {
		// XXX. stackptr not computed without asm.emu, when its not required
		return;
	}
	core->anal->esil->user = ds;
	free (ds->esil_regstate);
	r_reg_arena_free (core->anal->last_disasm_reg);
	core->anal->last_disasm_reg = NULL;
	if (core->anal->gp) {
		r_reg_setv (core->anal->reg, "gp", core->anal->gp);
	}
	ds->esil_regstate = r_reg_arena_peek (core->anal->reg, &ds->esil_regstate_size);
	RRegSet *regset = r_reg_regset_get (core->anal->reg, R_REG_TYPE_GPR);
	if (ds->esil_regstate && regset) {
		ds->esil_regstate_size = regset->arena->size;
	}

	// TODO: emulate N instructions BEFORE the current offset to get proper full function emulation
	ds_pre_emulation (ds);
}

static void ds_print_bbline(RDisasmState *ds) {
	if (!ds->show_bbline || !ds->at) {
		return;
	}
	RAnalBlock *bb = NULL;
	RAnalFunction *f_before = NULL;
	if (ds->fcn) {
		bb = r_anal_function_bbget_at (ds->core->anal, ds->fcn, ds->at);
	} else {
		f_before = fcnIn (ds, ds->at - 1, R_ANAL_FCN_TYPE_NULL);
	}
	if ((ds->fcn && bb && ds->fcn->addr != ds->at) || (!ds->fcn && f_before)) {
		ds_begin_line (ds);
		// adapted from ds_setup_pre ()
		ds->cmtcount = 0;
		if (!ds->show_functions || !ds->show_lines_fcn) {
			ds->pre = DS_PRE_NONE;
		} else {
			ds->pre = DS_PRE_EMPTY;
			if (!f_before) {
				f_before = fcnIn (ds, ds->at - 1, R_ANAL_FCN_TYPE_NULL);
			}
			if (f_before == ds->fcn) {
				ds->pre = DS_PRE_FCN_MIDDLE;
			}
		}
		ds_print_pre (ds, true);
		if (ds->show_section && ds->line_col) {
			const char *sn = get_section_name (ds);
			char padstr[16];
			size_t snl = sn? strlen (sn) + 4: 4;
			r_cons_printf (ds->core->cons, "%s", r_str_pad (padstr, sizeof (padstr), ' ', R_MAX (10, snl - 1)));
		}
		if (!ds->linesright && ds->show_lines_jmp && ds->line) {
			ds_update_ref_lines (ds);
			char *refline = ds->refline2;
			char *reflinecol = ds->prev_line_col;
			ds_print_ref_lines (ds, refline, reflinecol, false);
		}
		r_cons_printf (ds->core->cons, "|");
		ds_newline (ds);
	}
}

static const char *cc_arg_reg(RAnal *anal, const char *loc) {
	const char *first = loc? r_anal_cc_location_first (anal, loc): NULL;
	return first && *first != '^'? first: NULL;
}

static const char *getarg(RCore *core, const char *cc, int nth) {
	const char *loc = r_anal_cc_argloc (core->anal, cc, nth, 0, 0);
	const char *reg = cc_arg_reg (core->anal, loc);
	if (reg) {
		return reg;
	}
	if (!loc && isarm (core) && core->rasm->config->bits == 32) {
		// workaround for arm32
		static const char *ccargs[] = {"r0", "r1", "r2", "r3"};
		if (nth >= 0 && nth < 4) {
			return ccargs[nth];
		}
		return NULL;
	}
	return NULL;
}

// print function arguments when emu.str=true; -1 is the unresolved marker, so a real value never prints as one
static void print_arg_val(RCore *core, ut64 rv, bool resolved, bool is_signed) {
	if (!resolved) {
		r_cons_printf (core->cons, "-1");
	} else if (rv < 64 || (is_signed && (st64)rv < 0)) {
		r_cons_printf (core->cons, "%"PFMT64d, (st64)rv);
	} else {
		r_cons_printf (core->cons, "0x%"PFMT64x, rv);
	}
}

static void print_fcn_arg(RCore *core, int nth, const RAnalFuncArg *arg, int asm_types) {
	const char *fmt = arg->fmt;
	ut64 addr = arg->src;
	if (arg->on_stack && asm_types > 1) {
		r_cons_printf (core->cons, "%s", r_str_get (arg->orig_c_type));
	}
	if (unresolved_addr (addr)) {
		// if argument address cannot be resolved, fallback to use the calling convention
		const char *reg = getarg (core, r_config_get (core->config, "anal.cc"), nth); // XXX
		const ut64 rv = reg? r_reg_getv (core->anal->reg, reg): UT64_MAX;
		// a tiny or negative value is not an address worth formatting
		if (rv >> 63 || rv < 64) {
			fmt = NULL;
		} else {
			addr = rv;
		}
	}
	if (arg->on_stack && !arg->value_set) {
		fmt = NULL; // the slot is unmapped, so pf would format io fill bytes into a fabricated value
	} else if (fmt && (strcmp (fmt, "z") || !r_io_is_valid_offset (core->io, arg->on_stack? arg->value: addr, R_PERM_R))) {
		fmt = NULL; // arguments hold values; only readable string pointers should be dereferenced
	}
	if (fmt) {
		char *res = NULL;
		char *safe_name = r_str_sanitize_r2 (arg->name);
		const bool is_z = !strcmp (fmt, "z");
		const char *strconv = is_z ? r_config_get (core->config, "scr.str.conv") : NULL;
		if (is_z && strconv && strstr (strconv, "raw")) { // TODO. raw or none?
			// dupe from ds_getstring
			char *s = r_core_cmd_strf (core, "prz@0x%08"PFMT64x, addr);
			r_str_trim (s);
			res = r_str_newf ("\"%s\"", s);
			free (s);
		} else {
			char *cmd = r_str_newf ("pf%s %s%s %s",
				(asm_types == 2)? "": "q", arg->on_stack? "*": "", fmt, safe_name);
			res = r_core_call_str_at (core, addr, cmd);
			free (cmd);
		}
		if (is_z && strconv && strstr (strconv, "dot")) {
			int i;
			size_t len = strlen (res);
			for (i = 0; i < len; i++) {
				if (!IS_PRINTABLE (res[i])) {
					res[i] = '.';
				}
			}
		}
		free (safe_name);
		r_str_trim (res);
		if (r_str_startswith (res, "\"\\xff\\xff")) {
			r_cons_printf (core->cons, "\"\"");
		} else {
			r_cons_printf (core->cons, "%s", res);
		}
		free (res);
	} else {
		ut64 v = arg->value;
		// a mapped stack slot is evidence; an all-ones register is just one the emulation never wrote
		bool resolved = arg->value_set && (arg->on_stack || v != UT64_MAX);
		if (!arg->value_set) {
			// the callee has no usable convention, so fall back to the configured one
			const char *reg = getarg (core, r_config_get (core->config, "anal.cc"), nth); // XXX
			if (reg) {
				v = r_reg_getv (core->anal->reg, reg);
				resolved = v != UT64_MAX;
			}
		}
		print_arg_val (core, v, resolved, arg->value_signed);
	}
	r_cons_trim (core->cons);
}

static void delete_last_comment(RDisasmState *ds) {
	if (!ds->show_cmt_right_default) {
		return;
	}
	const char *ll = r_cons_get_buffer (ds->core->cons, NULL);
	if (ll) {
		ll += ds->buf_line_begin;
		const char *begin = ll;
		if (begin) {
			ds_newline (ds);
			ds_begin_cont (ds);
		}
	}
}

static bool can_emulate_metadata(RCore *core, ut64 at) {
	// check if there is a meta at the addr that is unemulateable
	const char *emuskipmeta = r_config_get (core->config, "emu.skip");
	bool ret = true;
	RVecIntervalNodePtr *metas = r_meta_get_all_at (core->anal, at);
	RIntervalNode **it;
	R_VEC_FOREACH (metas, it) {
		RAnalMetaItem *item = (*it)->data;
		if (strchr (emuskipmeta, (char)item->type)) {
			ret = false;
			break;
		}
	}
	RVecIntervalNodePtr_free (metas);
	return ret;
}

static void mipsTweak(RDisasmState *ds) {
	RCore *core = ds->core;
	const char *asm_arch = r_config_get (core->config, "asm.arch");
	if (r_str_startswith (asm_arch, "mips")) {
		if (r_config_get_b (core->config, "anal.fixed.gp")) {
			ut64 gp = r_config_get_i (core->config, "anal.gp");
			r_reg_setv (core->anal->reg, "gp", gp);
		}
	}
}

// dupe from `afsv` - avoid code duplication
static void ds_comment_call(RDisasmState *ds) {
	RCore *core = ds->core;
	REsil *esil = core->anal->esil;
	RAnalFuncArg *arg;
	RListIter *iter;
	RListIter *nextele;
	const char *fcn_name = ds_call_type_at (core->anal, ds->at);
	char *key = NULL;
	ut64 pcv = ds->analop.jump;
	if (ds->analop.type == R_ANAL_OP_TYPE_RCALL) {
		pcv = UT64_MAX;
	}
	if (pcv == UT64_MAX) {
		pcv = ds->analop.ptr; // call [reloc-addr] // windows style
		if (pcv == UT64_MAX || !pcv) {
			if (R_STR_ISEMPTY (r_strbuf_get (&ds->analop.esil))) {
				return;
			}
			r_esil_reg_read (esil, "$jt", &pcv, NULL);
			if (pcv == UT64_MAX || !pcv) {
				pcv = r_reg_getv (core->anal->reg, "PC");
			}
		}
	}
	RAnalFunction *fcn = r_anal_get_function_at (core->anal, pcv);
	if (!fcn_name) {
		if (fcn) {
			fcn_name = fcn->name;
		} else {
			RFlagItem *item = r_flag_get_in (core->flags, pcv);
			if (item) {
				fcn_name = item->name;
			}
		}
	}
	if (fcn_name) {
		key = r_type_func_name (core->anal->sdb_types, fcn_name);
	}
	int nargs = DEFAULT_NARGS;
	if (key && !r_type_func_args_count (core->anal->sdb_types, key, &nargs)) {
		R_FREE (key);
	}
	if (key) {
		if (ds->asm_types < 1) {
			free (key);
			return;
		}
		const char *fcn_type = r_type_func_ret (core->anal->sdb_types, key);
		// remove other comments
		delete_last_comment (ds);
		// ds_comment_start (ds, "");
		ds_comment_esil (ds, true, false, "%s", ds->show_color ? ds->pal_comment : "");
		if (fcn_type) {
			// XXX this makes some emu.str function signature + call arguments to be displayed one line below the call
			ds_comment_middle (ds, "%s %s%s%s(", ds->cmtoken, r_str_getf (fcn_type),
					(*fcn_type && fcn_type[strlen (fcn_type) - 1] == '*') ? "" : " ",
					r_str_getf (key));
			if (!nargs) {
				ds_comment_end (ds, "void)");
				free (key);
				return;
			}
		}
	}
	RList *list = r_core_get_func_args (core, fcn_name, true);
	// show function arguments
	if (!r_list_empty (list)) {
		int nth = 0;
		r_list_foreach (list, iter, arg) {
			nextele = r_list_iter_get_next (iter);
			print_fcn_arg (core, nth, arg, ds->asm_types);
			ds_comment_middle (ds, nextele?", ":")");
			nth++;
		}
		ds_comment_end (ds, "");
		r_list_free (list);
		free (key);
		return;
	}
	r_list_free (list);
	// function name not resolved
	R_WARN_IF_FAIL (!key);
	free (key);
	if (fcn) {
		// @TODO: fcn->nargs should be updated somewhere and used here instead
		nargs = r_anal_var_count_args (fcn);
		if (nargs < 1) {
			// arg vars may not be recovered yet, but a dyncc carries the argcount
			const char *fcncc = r_anal_function_cc (fcn);
			if (fcncc && r_str_startswith (fcncc, "dyncc:")) {
				nargs = r_anal_cc_max_arg (core->anal, fcncc);
			}
		}
	}
	if (nargs > 0) {
		ds_comment_esil (ds, true, false, "%s", ds->show_color? ds->pal_comment : "");
		if (fcn_name) {
			if (ds->pj) {
				// "pdJ"
				pj_ks (ds->pj, "call", fcn_name);
			}
			ds_comment_middle (ds, "%s %s(", ds->cmtoken, fcn_name);
		} else {
			ds_comment_middle (ds, "%s 0x%"PFMT64x"(", ds->cmtoken, pcv);
			if (ds->pj) {
				// "pdJ"
				pj_kn (ds->pj, "call", pcv);
			}
		}
		const char *cc = r_anal_syscc_default (core->anal);
		int i;
		for (i = 0; i < nargs; i++) {
			ut64 v = r_debug_arg_get (core->dbg, cc, i);
			if (v == UT64_MAX || v == UT32_MAX) {
				ds_comment_middle (ds, "%s-1", i?", ":"");
			} else {
				ds_comment_middle (ds, "%s0x%"PFMT64x, i?", ":"", v);
			}
		}
		ds_comment_end (ds, ")");
	}
}

// modifies anal register state
static void ds_print_esil_anal(RDisasmState *ds) {
	RCore *core = ds->core;
	REsil *esil = core->anal->esil;
	bool (*hook_mem_write)(REsil *esil, ut64 addr, const ut8 *buf, int len) = NULL;
	ut64 at = r_core_pava (core, ds->at);
	if (!ds->show_comments) {
		return;
	}
	RConfigHold *hc = r_config_hold_new (core->config);
	if (!esil) {
		ds_print_esil_anal_init (ds);
		esil = core->anal->esil;
	}
	if (!ds->show_emu) {
		goto beach;
	}
	if (!can_emulate_metadata (core, at)) {
		goto beach;
	}
	if (ds->show_color && ds->show_comments) {
		r_cons_print (core->cons, ds->pal_comment);
	}
	esil = core->anal->esil;
	r_reg_setv (core->anal->reg, "PC", at + ds->analop.size);
	esil->cb.user = ds;
	esil->cb.hook_reg_write = myregwrite;
	esil->cb.hook_reg_read = myregread;
	hook_mem_write = esil->cb.hook_mem_write;
	if (ds->show_emu_stack) {
		esil->cb.hook_mem_write = mymemwrite2;
	} else {
		if (ds->show_emu_write) {
			esil->cb.hook_mem_write = mymemwrite0;
		} else {
			esil->cb.hook_mem_write = mymemwrite1;
		}
	}
	ds->esil_likely = 0;
	const char *esilstr = R_STRBUF_SAFEGET (&ds->analop.esil);
	if (R_STR_ISNOTEMPTY (esilstr)) {
		mipsTweak (ds);
		r_esil_set_pc (esil, at);
		r_reg_setv (core->anal->reg, "PC", at + ds->analop.size);
		if (ds->pj) {
			pj_ko (ds->pj, "esil");
			pj_ks (ds->pj, "expr", esilstr);
		}
		ds->capture_regs = ds->observe_regs;
		r_esil_parse (esil, esilstr);
		ds->capture_regs = false;
		if (ds->pj) {
			pj_end (ds->pj);
		}
	}
	r_esil_stack_free (esil);
	r_config_hold (hc, "io.cache", NULL);
	r_config_set_b (core->config, "io.cache", true);
	if (!ds->show_comments) {
		goto beach;
	}
	switch (ds->analop.type) {
	case R_ANAL_OP_TYPE_SWI: {
		char *s = cmd_syscall_dostr (core, ds->analop.val, at);
		if (s) {
			ds_comment_esil (ds, true, true, "%s %s", ds->cmtoken, s);
			free (s);
		}
		} break;
	case R_ANAL_OP_TYPE_CJMP:
		ds_comment_esil (ds, true, true, ds->esil_likely? "%s likely" : "%s unlikely", ds->cmtoken);
		break;
	case R_ANAL_OP_TYPE_JMP:
		{
			ut64 addr = ds->analop.jump;
			if (!r_anal_get_function_at (ds->core->anal, addr) && !r_flag_get_at (core->flags, addr, false)) {
				break;
			}
		}
		// fallthrough for failcalls
	case R_ANAL_OP_TYPE_UCALL:
	case R_ANAL_OP_TYPE_ICALL:
	case R_ANAL_OP_TYPE_RCALL:
	case R_ANAL_OP_TYPE_IRCALL:
	case R_ANAL_OP_TYPE_CALL:
		ds_comment_call (ds);
		break;
	}
	ds_print_color_reset (ds);
beach:
	if (esil) {
		esil->cb.hook_mem_write = hook_mem_write;
	}
	r_config_hold_restore (hc);
	r_config_hold_free (hc);
}

static void ds_print_calls_hints(RDisasmState *ds) {
	bool emu = r_config_get_b (ds->core->config, "asm.emu");
	bool emuwrite = r_config_get_b (ds->core->config, "emu.write");
	if (emu && emuwrite) {
		// this is done by ESIL
		return;
	}
	RAnal *anal = ds->core->anal;
	Sdb *TDB = anal->sdb_types;
	char *name;
	const char *full_name = NULL;
	const char *call_type = ds_call_type_at (anal, ds->at);
	if (call_type) {
		full_name = call_type;
	} else if (ds->analop.type == R_ANAL_OP_TYPE_CALL) {
		// RAnalFunction *fcn = r_anal_get_fcn_in (anal, ds->analop.jump, -1);
		RAnalFunction *fcn = r_anal_get_function_at (anal, ds->analop.jump);
		if (!fcn) {
			fcn = fcnIn (ds, ds->analop.jump, -1);
		}
		if (fcn) {
			full_name = fcn->name;
		}
	} else if (ds->analop.ptr != UT64_MAX) {
		RFlagItem *flag = r_flag_get_in (ds->core->flags, ds->analop.ptr);
		if (flag && flag->space && !strcmp (flag->space->name, R_FLAGS_FS_IMPORTS)) {
			full_name = flag->realname;
		}
	}
	if (!full_name) {
		return;
	}
	if (r_type_func_exist (TDB, full_name)) {
		name = strdup (full_name);
	} else if (!(name = r_type_func_guess (TDB, full_name))) {
		return;
	}
	const char *fcn_type = r_type_func_ret (TDB, name);
	int arg_max;
	if (R_STR_ISEMPTY (fcn_type) || !r_type_func_args_count (TDB, name, &arg_max)) {
		free (name);
		return;
	}
	ds_begin_comment (ds);
	char *cmt = r_str_newf ("%s %s%s%s(", ds->cmtoken, fcn_type,
		fcn_type[strlen (fcn_type) - 1] == '*' ? "" : " ",
		name);
	int i;
	if (!arg_max) {
		cmt = r_str_append (cmt, "void)");
	} else {
		for (i = 0; i < arg_max; i++) {
			char *type = r_type_func_args_type (TDB, name, i);
			const char *tname = r_type_func_args_name (TDB, name, i);
			if (type && *type) {
				cmt = r_str_appendf (cmt, "%s%s%s%s%s", i == 0 ? "": " ", type,
						type[strlen (type) - 1] == '*' ? "": " ",
						tname, i == arg_max - 1 ? ")": ",");
			} else if (tname && !strcmp (tname, "...")) {
				cmt = r_str_appendf (cmt, "%s%s%s", i == 0 ? "": " ",
						tname, i == arg_max - 1 ? ")": ",");
			}
			free (type);
		}
	}
	ds_comment (ds, true, "%s", cmt);
	ds_print_color_reset (ds);
	free (cmt);
	free (name);
}

static void ds_print_comments_right(RDisasmState *ds) {
	char *desc = NULL;
	RCore *core = ds->core;
	ds_print_relocs (ds);
	ds_print_pins (ds);
	bool is_code = (!ds->hint) || (ds->hint && ds->hint->type != 'd');
	RAnalMetaItem *mi = r_meta_get_at (ds->core->anal, ds->at, R_META_TYPE_ANY, NULL);
	if (ds->show_cmt_invalid) {
		if (ds->analop.type == R_ANAL_OP_TYPE_ILL) {
			ut8 data[8];
			const bool be = r_config_get_b (core->config, "cfg.bigendian");
			r_io_read_at (core->io, ds->analop.addr, data, 8);
			ut32 dw = r_read_ble32 (data, be);
#if 0
			ut64 dq = r_read_ble64 (data, be);
			char *kind = r_core_cmd_strf (core, "adk 0x%08"PFMT64x, dq);
#endif
			if ((st32)dw > 1024) {
				r_cons_printf (ds->core->cons, "; 0x%x", UT32_MAX & (ut32)dw);
			} else {
				r_cons_printf (ds->core->cons, "; %d", dw);
			}
		}
	}
	if (mi) {
		switch (mi->type) {
		case 'd':
		case 'h':
		case 'm':
		case 's':
		case 'f':
			is_code = false;
			break;
		default:
			break;
		}
		mi = NULL;
	}
	if (ds->asm_flags_right) {
		const RVecFlagItemPtr *flaglist = r_flag_get_vec (core->flags, ds->at);
		RFlagItem *fi;
		RFlagItem **iter;
		if (flaglist && !RVecFlagItemPtr_empty (flaglist)) {
			ds_align_comment (ds);
			if (ds->show_color) {
				r_cons_print (core->cons, ds->color_comment);
			}
			r_cons_print (core->cons, ";-- ");
			r_flag_item_vec_foreach (flaglist, iter, fi) {
				ds_printf_font (ds, ds->font_flag, "%s%s", fi->name,
					iter + 1 != R_VEC_END_ITER (flaglist)? ", ": " ");
			}
		}
		return;
	}
	if (is_code && ds->asm_describe && !ds->has_description) {
		const char *asmstr = ds->asmop.mnemonic;
		if (R_STR_ISNOTEMPTY (asmstr)) {
			char *locase = strdup (asmstr);
			r_str_after (locase, ' ');
			r_str_case (locase, 0);
			desc = r_asm_describe (core->rasm, locase);
			free (locase);
		}
	}
	if (ds->show_cmt_user || ds->show_comments) {
		if (R_STR_ISNOTEMPTY (desc)) {
			ds_align_comment (ds);
			if (ds->show_color) {
				r_cons_print (core->cons, ds->color_comment);
			}
			ds_printf_font (ds, ds->font_cmt, "%s %s", ds->cmtoken, desc);
			ds_print_color_reset (ds);
		}
		if (ds->show_cmt_right && ds->comment) {
			char *comment = ds->comment;
			r_str_trim (comment);
			if (*comment) {
				if (!desc) {
					ds_align_comment (ds);
				}
				if (strchr (comment, '\n')) {
					comment = strdup (comment);
					if (comment) {
						ds_newline (ds);
						ds_begin_line (ds);
						size_t lines_count;
						size_t *line_indexes = r_str_split_lines (comment, &lines_count);
						if (line_indexes) {
							int i;
							for (i = 0; i < lines_count; i++) {
								char *c = comment + line_indexes[i];
								ds_print_pre (ds, true);
								ds_align_comment (ds);
								if (ds->show_color) {
									r_cons_print (core->cons, ds->color_usrcmt);
								}
								if (i == 0) {
									ds_print_font (ds, c, ds->font_cmt);
								} else {
									ds_printf_font (ds, ds->font_cmt, "%s %s", ds->cmtoken, c);
								}
								if (i < lines_count - 1) {
									ds_newline (ds);
									ds_begin_line (ds);
								}
							}
						}
						free (line_indexes);
					}
					free (comment);
				} else {
					ds_print_font (ds, comment, ds->font_cmt);
				}
			}
			// r_cons_print_justify (core->cons, comment, strlen (ds->refline) + 5, ';');
			ds_print_color_reset (ds);
			R_FREE (ds->comment);
		}
	}
	free (desc);
#if 1
	// TODO: if0 this block
	if ((ds->analop.type == R_ANAL_OP_TYPE_CALL || ds->analop.type & R_ANAL_OP_TYPE_UCALL) && ds->show_calls) {
		ds_print_calls_hints (ds);
	}
#else
	if (ds->show_calls) {
		switch (ds->analop.type) {
		case R_ANAL_OP_TYPE_CALL:
		case R_ANAL_OP_TYPE_ICALL:
		case R_ANAL_OP_TYPE_CCALL:
		case R_ANAL_OP_TYPE_UCCALL:
		case R_ANAL_OP_TYPE_UCALL:
		case R_ANAL_OP_TYPE_RCALL:
			ds_print_calls_hints (ds);
			break;
		}
	}
#endif
}

static void ds_print_as_string(RDisasmState *ds) {
	char *str = r_num_as_string (NULL, ds->analop.ptr, true);
	if (str) {
		ds_comment (ds, false, "%s; \"%s\"%s", COLOR (ds, pal_comment),
			str, COLOR_RESET (ds));
		free (str);
	}
}

static char *_find_next_number(char *op) {
	char *p = op;
	if (p) {
		while (*p) {
			// look for start of next separator or ANSI sequence
			while (*p && !IS_SEPARATOR (*p) && *p != 0x1b) {
				p++;
			}
			if (*p == 0x1b) {
				// skip to end of ANSI sequence (lower or uppercase char)
				while (*p && !(*p >= 'A' && *p <= 'Z') && !(*p >= 'a' && *p <= 'z')) {
					p++;
				}
				if (*p) {
					p++;
				}
			}
			if (IS_SEPARATOR (*p)) {
				// skip to end of separator
				while (*p && IS_SEPARATOR (*p)) {
					p++;
				}
			}
			if (*p == '@') {
				p++;
			}
			if (isdigit (*p)) {
				// we found the start of the next number
				return p;
			}
		}
	}
	return NULL;
}

#if 0
static bool set_jump_realname(RDisasmState *ds, ut64 addr, const char **kw, const char **name) {
return true;
	RFlag *f = ds->core->flags;
	if (!f) {
		return false;
	}
	if (!ds->asm_demangle && !f->realnames) {
		// nothing to do, neither demangled nor regular realnames should be shown
		return false;
	}
	RFlagItem *flag_sym = r_flag_get_by_spaces (f, true, addr, R_FLAGS_FS_SYMBOLS, NULL);
	if (!flag_sym || !flag_sym->realname) {
		// nothing to replace
		return false;
	}
	if (!flag_sym->demangled && !f->realnames) {
		// realname is not demangled and we don't want to show non-demangled realnames
		return false;
	}
	*name = flag_sym->realname;
	RFlagItem *flag_mthd = r_flag_get_by_spaces (f, false, addr, R_FLAGS_FS_CLASSES, NULL);
	if (!f->realnames) {
#if 1
		// for asm.flags.real, we don't want these prefixes
		if (flag_mthd && flag_mthd->name && r_str_startswith (flag_mthd->name, "method.")) {
			*kw = "method,";
		} else {
			*kw = "sym,";
		}
#endif
	}
	return true;
}
#endif

// encoded destination of a branch whose jump was replaced by a hint (see anal.chain)
static ut64 ds_unhinted_jump(RDisasmState *ds, ut64 addr) {
	const RAnalHint *hint = ds->hint;
	if (!hint || hint->addr != ds->analop.addr || hint->jump != addr || addr == UT64_MAX) {
		return UT64_MAX;
	}
	ut8 buf[32];
	if (!r_io_read_at (ds->core->io, hint->addr, buf, sizeof (buf))) {
		return UT64_MAX;
	}
	RAnalOp op;
	r_anal_op_init (&op);
	const int len = r_anal_op (ds->core->anal, &op, hint->addr, buf, sizeof (buf), R_ARCH_OP_MASK_BASIC);
	const ut64 jump = (len > 0 && op.jump != addr)? op.jump: UT64_MAX;
	r_anal_op_fini (&op);
	return jump;
}

// R2_600 - TODO: this should be moved into r_parse
static char *ds_sub_jumps(RDisasmState *ds, const char *str) {
	RAnal *anal = ds->core->anal;
	RFlag *f = ds->core->flags;
	const char* arch = r_config_get (ds->core->config, "asm.arch");
	const bool x86 = r_str_startswith (arch, "x86");
	const char *name = NULL;
	const char *kw = "";
	if (!ds->subjmp || !anal) {
		return NULL;
	}
	ut64 addr = ds->analop.jump;
#if 1
	int optype = ds->analop.type & R_ANAL_OP_TYPE_MASK;
	switch (optype) {
	case R_ANAL_OP_TYPE_LEA:
		if (x86) {
			// let the pseudo plugin trim the '[]'
			return NULL;
		}
		// for ARM adrp, section is better than adrp, segment
		break;
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_MJMP:
		break;
	case R_ANAL_OP_TYPE_PUSH:
		addr = ds->analop.val;
		if (addr < 10) {
			// ignore push 0
			return NULL;
		}
		break;
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_UCALL:
		break;
	//	return NULL;
	default:
		return NULL;
	}
#endif
	RBinReloc *rel = NULL;
	RBinObject *bo = r_bin_cur_object (ds->core->bin);
	if (bo) {
		rel = r_core_getreloc (ds->core, ds->analop.addr, ds->analop.size);
		if (rel && bo->is_reloc_patched && !rel->unwritten) {
			rel = NULL;
		}
	}
	if (!rel) {
		rel = r_core_getreloc (ds->core, addr, ds->analop.size);
		if (!rel) {
			// some jmp 0 are actually relocs, so we can just ignore it
			if (!addr || addr == UT64_MAX) {
				rel = r_core_getreloc (ds->core, ds->analop.ptr, ds->analop.size);
				if (rel) {
					addr = ds->analop.ptr;
				}
			}
		}
	}
	if (addr == UT64_MAX) {
		if (rel) {
			addr = 0;
		} else {
			addr = ds->analop.ptr;
		}
	}
	RAnalFunction *fcn = r_anal_get_function_at (anal, addr);
	if (fcn) {
	//	if (!set_jump_realname (ds, addr, &kw, &name)) {
			name = fcn->name;
	//	}
	} else {
		if (rel) {
			if (rel->import && rel->import->name) {
				name = r_bin_name_tostring (rel->import->name);
			} else if (rel->symbol && rel->symbol->name) {
				name = r_bin_name_tostring (rel->symbol->name);
			}
			if (addr) { //  && *name == '.') {
				RFlagItem *flag = r_core_flag_get_by_spaces (f, false, addr);
				if (flag) {
					if (!r_str_startswith (flag->name, "section")) {
						name = flag->name;
						if (f->realnames && flag->realname) {
							name = flag->realname;
						}
					}
				}
			}
		} else {
			RFlagItem *flag = r_core_flag_get_by_spaces (f, false, addr);
			if (flag) {
				// R2R db/anal/jmptbl
				// adrp x0, segment.DATA //instead-of// adrp x0, section.20.__DATA.__objc_const
				if (!r_str_startswith (flag->name, "section")) {
					name = flag->name;
					if (f->realnames && flag->realname) {
						name = flag->realname;
					}
				}
			}
		}
	}
	if (name) {
		char *nptr;
		ut64 numval;
		const ut64 encoded = (optype == R_ANAL_OP_TYPE_CALL || optype == R_ANAL_OP_TYPE_JMP)? ds_unhinted_jump (ds, addr): UT64_MAX;
		char *hstr = strdup (str);
		char *ptr = hstr;
		const int bits = ds->core->rasm->config->bits;
		const int seggrn = ds->core->rasm->config->seggrn;
		while ((nptr = _find_next_number (ptr))) {
			ptr = nptr;
			char *colon = strchr (ptr, ':');
			bool size_suffix = false;
			char *suffix_end = NULL;
			if (colon) {
				if (x86 && bits == 16) {
					*colon = '\0';
					ut64 seg = r_num_get (NULL, ptr);
					ut64 off = r_num_get (NULL, colon + 1);
					*colon = ':';
					numval = (seg << seggrn) + off;
				} else {
					char *s = colon + 1;
					if (s && isdigit ((ut8)*s)) {
						char *e = s;
						e = r_str_trim_head_digits (e);
						if (!*e || IS_SEPARATOR (*e) || *e == 0x1b) {
							size_suffix = true;
							suffix_end = e;
						}
					}
					if (size_suffix) {
						*colon = '\0';
						numval = r_num_get (NULL, ptr);
						*colon = ':';
					} else {
						numval = r_num_get (NULL, ptr);
					}
				}
			} else {
				numval = r_num_get (NULL, ptr);
			}
			if (numval == addr || numval == encoded) {
				if (size_suffix && suffix_end) {
					nptr = suffix_end;
				} else {
					while ((*nptr && !IS_SEPARATOR (*nptr) && *nptr != 0x1b) || (x86 && bits == 16 && colon && *nptr == ':')) {
						nptr++;
					}
				}
				char *kwname = NULL;
				if (size_suffix && colon && suffix_end) {
					kwname = r_str_newf ("%s%s %.*s", kw, name, (int)(suffix_end - colon), colon);
				} else {
					kwname = r_str_newf ("%s%s", kw, name);
				}
				if (kwname) {
					char *numstart = ptr;
					if (numstart > hstr && numstart[-1] == '@') {
						numstart--;
					}
					// replace the number found here, not its first occurrence: `movw r0, 0` holds a 0 in `r0`
					char *res = r_str_newf ("%.*s%s%s", (int)(numstart - hstr), hstr, kwname, nptr);
					if (res) {
						free (hstr);
						hstr = res;
					}
					free (kwname);
				}
				break;
			}
		}
		return hstr;
	}
	return NULL;
}

static void ds_trycatch_init(RDisasmState *ds) {
	r_list_free (ds->trycatches);
	ds->trycatches = NULL;
	if (!ds->show_lines || ds->pj || !r_config_get_b (ds->core->config, "asm.trycatch")) {
		return;
	}
	RBinFile *bf = r_bin_cur (ds->core->bin);
	const RVecRBinTrycatch *regions = bf? r_bin_file_get_trycatch (bf): NULL;
	if (!regions) {
		return;
	}
	ds->trycatches = r_list_new ();
	ut64 start = r_core_pava (ds->core, ds->addr);
	const RBinTrycatch *tc;
	R_VEC_FOREACH (regions, tc) {
		if (tc->from < tc->to && tc->to > start
				&& (tc->from <= start || tc->from - start < ds->len)) {
			r_list_append (ds->trycatches, (void *)tc);
		}
	}
}

static void ds_print_trycatch(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	RListIter *iter;
	const RBinTrycatch *tc;
	r_list_foreach (ds->trycatches, iter, tc) {
		bool inside = ds->vat >= tc->from && ds->vat < tc->to;
		ds->in_try |= inside;
		if (!inside || !ds->show_comments || (ds->vat != tc->from && ds->lines)) {
			continue;
		}
		ds_begin_line (ds);
		ds_pre_line (ds);
		if (ds->show_color) {
			r_cons_print (cons, ds->pal_comment);
		}
		const char *kind = r_bin_trycatch_kind_tostring (tc->kind);
		r_cons_printf (cons, "; try 0x%08" PFMT64x "-0x%08" PFMT64x " %s", tc->from, tc->to, kind);
		if (tc->type || tc->catch_all) {
			r_cons_printf (cons, " (%s)", tc->type? tc->type: "...");
		}
		r_cons_printf (cons, " -> 0x%08" PFMT64x, tc->handler);
		if (ds->core->vmode && ds->asm_hints && ds->asm_hint_jmp) {
			r_cons_print (cons, " ");
			ds_print_shortcut (ds, tc->handler, 0);
		}
		if (ds->show_color) {
			r_cons_print (cons, Color_RESET);
		}
		ds_newline (ds);
	}
}

static bool line_highlighted(RDisasmState *ds) {
	if (ds->in_try) {
		return true;
	}
	if (ds->asm_highlight != UT64_MAX && ds->vat == ds->asm_highlight) {
		return true;
	}
	return ds->cursor != -1 && ds->cursor_switch_op && r_anal_switch_op_has_dep (ds->cursor_switch_op, ds->vat);
}

static bool is_indirect_switch_jump(RAnalOp *op) {
	const int optype = op->type & R_ANAL_OP_TYPE_MASK;
	return optype == R_ANAL_OP_TYPE_RJMP || optype == R_ANAL_OP_TYPE_MJMP || optype == R_ANAL_OP_TYPE_IRJMP;
}

static RAnalSwitchOp *switch_op_for_cursor(RCore *core, ut64 cursor_addr, RAnalOp *op) {
	RAnalBlock *bb = r_anal_bb_from_offset (core->anal, cursor_addr);
	if (bb && bb->switch_op) {
		RAnalSwitchOp *sop = bb->switch_op;
		if (sop->addr == cursor_addr || sop->jump_addr == cursor_addr || r_anal_switch_op_has_dep (sop, cursor_addr)) {
			return sop;
		}
	}
	if (!is_indirect_switch_jump (op)) {
		return NULL;
	}
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, cursor_addr, R_ANAL_FCN_TYPE_NULL);
	if (!fcn) {
		return NULL;
	}
	RAnalBlock **iter;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		RAnalSwitchOp *sop = bb->switch_op;
		if (sop && sop->jump_addr == cursor_addr) {
			return sop;
		}
	}
	return NULL;
}

static bool switch_has_many_targets(const RAnalSwitchOp *sw) {
	ut64 first = sw->def_val? sw->def_val: UT64_MAX;
	ut64 second = UT64_MAX;
	RListIter *iter;
	RAnalCaseOp *caseop;
	r_list_foreach (sw->cases, iter, caseop) {
		const ut64 target = caseop->jump;
		if (target == UT64_MAX || target == first || target == second) {
			continue;
		}
		if (first == UT64_MAX) {
			first = target;
		} else if (second == UT64_MAX) {
			second = target;
		} else {
			return true;
		}
	}
	return false;
}

typedef struct {
	ut64 addr;
	RVecUT64 values;
	char *text;
	size_t width;
} RDisasmSwitchTarget;

static void ds_switch_target_free(void *ptr) {
	RDisasmSwitchTarget *target = ptr;
	RVecUT64_fini (&target->values);
	free (target->text);
	free (target);
}

static int cmp_signed_case(const ut64 *a, const ut64 *b) {
	const st64 left = *a;
	const st64 right = *b;
	return (left > right) - (left < right);
}

static bool ds_switch_append_range(RStrBuf *ranges, ut64 first, ut64 last, int base) {
	char *start = core_switch_case_format (first, base);
	char *end = first == last? NULL: core_switch_case_format (last, base);
	const bool ok = start && (first == last || end)
		&& r_strbuf_appendf (ranges, "%s%s%s%s", r_strbuf_is_empty (ranges)? "": ",",
			start, end? "..": "", r_str_get (end));
	free (start);
	free (end);
	return ok;
}

static bool ds_format_switch_target(RDisasmState *ds, RDisasmSwitchTarget *target, int base, bool is_default) {
	RStrBuf ranges;
	r_strbuf_init (&ranges);
	const bool has_cases = !RVecUT64_empty (&target->values);
	const char *label = "";
	if (has_cases) {
		const bool unsigned_values = base == 8 || base == 11 || base == 16;
		const ut64 max_value = unsigned_values? UT64_MAX: (ut64)ST64_MAX;
		RVecUT64_sort (&target->values, unsigned_values? cmp_ut64: cmp_signed_case);
		const ut64 *value = R_VEC_START_ITER (&target->values);
		ut64 first = *value;
		ut64 last = first;
		for (value++; value != R_VEC_END_ITER (&target->values); value++) {
			if (*value == last) {
				continue;
			}
			if (last == max_value || *value != last + 1) {
				if (!ds_switch_append_range (&ranges, first, last, base)) {
					goto cleanup;
				}
				first = *value;
			}
			last = *value;
		}
		label = first != last || !r_strbuf_is_empty (&ranges)? " cases ": " case ";
		if (!ds_switch_append_range (&ranges, first, last, base)) {
			goto cleanup;
		}
	}
	const char *suffix = is_default? (has_cases? ", default": " default"): "";
	target->text = r_str_newf ("%s0x%08" PFMT64x "%s%s%s%s",
		COLOR (ds, color_offset), target->addr, COLOR (ds, pal_comment),
		label, r_strbuf_get (&ranges), suffix);
	if (target->text) {
		target->width = r_str_len_utf8_ansi (target->text);
	}
cleanup:
	r_strbuf_fini (&ranges);
	return target->text != NULL;
}

static void ds_print_switch_prefix(RDisasmState *ds) {
	RCons *cons = ds->core->cons;
	if (ds->pre == DS_PRE_FCN_MIDDLE) {
		r_cons_printf (cons, "%s%s%s ", COLOR (ds, color_fline), cons->vline[LINE_VERT], COLOR_RESET (ds));
	} else if (ds->pre != DS_PRE_NONE) {
		r_cons_print (cons, "  ");
	}
	if (!ds->linesright && ds->show_lines_jmp && ds->refline2) {
		ds_print_ref_lines (ds, ds->refline2, ds->prev_line_col, false);
	}
	r_cons_printf (cons, "    %s%s ", COLOR (ds, pal_comment), ds->cmtoken);
}

static void ds_print_switch_rows(RDisasmState *ds, RList *targets) {
	RCons *cons = ds->core->cons;
	const size_t width = ds->interactive || ds->pj || cons->force_columns > 0 || r_cons_isatty (1)
		? r_cons_get_size (cons, NULL): 0;
	const char gap[] = "   ";
	const size_t gap_width = sizeof (gap) - 1;
	RListIter *iter = targets->head;
	while (iter && !r_cons_is_breaked (cons)) {
		const RDisasmSwitchTarget *first = iter->data;
		ds_begin_line_with_arrow (ds, first->addr);
		ds_print_switch_prefix (ds);
		const char *buffer = width? r_cons_get_buffer (cons, NULL): NULL;
		const size_t prefix_width = buffer? r_str_len_utf8_ansi (buffer + ds->buf_line_begin): 0;
		const size_t used = prefix_width + first->width;
		size_t remaining = width > used? width - used: 0;
		r_cons_print (cons, first->text);
		bool packed = false;
		for (iter = iter->n; iter && remaining >= gap_width; iter = iter->n) {
			const RDisasmSwitchTarget *target = iter->data;
			if (target->width > remaining - gap_width) {
				break;
			}
			if (ds->pj) {
				if (!packed) {
					pj_ka (ds->pj, "arrows");
					pj_n (ds->pj, first->addr);
					packed = true;
				}
				pj_n (ds->pj, target->addr);
			}
			r_cons_print (cons, gap);
			r_cons_print (cons, target->text);
			remaining -= target->width + gap_width;
		}
		if (packed) {
			pj_end (ds->pj);
		}
		ds_print_color_reset (ds);
		ds_newline (ds);
	}
}

static void ds_print_switch(RDisasmState *ds) {
	RAnalBlock *bb = ds->fcn? ds_bbat (ds, ds->fcn, ds->at): r_anal_bb_from_offset (ds->core->anal, ds->at);
	const RAnalSwitchOp *sw = bb? bb->switch_op: NULL;
	if (!sw || core_switch_dispatch_addr (sw) != ds->at) {
		sw = ds->analop.switch_op;
	}
	if (!sw || !switch_has_many_targets (sw)) {
		return;
	}
	const int base = core_switch_case_base (ds->core, ds->at);
	HtUP *by_addr = ht_up_new0 ();
	if (!by_addr) {
		return;
	}
	RList *targets = r_list_newf (ds_switch_target_free);
	RListIter *iter;
	RAnalCaseOp *caseop;
	r_list_foreach (sw->cases, iter, caseop) {
		if (r_cons_is_breaked (ds->core->cons)) {
			goto cleanup;
		}
		if (caseop->jump == UT64_MAX) {
			continue;
		}
		RDisasmSwitchTarget *target = ht_up_find (by_addr, caseop->jump, NULL);
		if (!target) {
			target = R_NEW0 (RDisasmSwitchTarget);
			target->addr = caseop->jump;
			r_list_append (targets, target);
			if (!ht_up_insert (by_addr, target->addr, target)) {
				goto cleanup;
			}
		}
		ut64 *slot = RVecUT64_emplace_back (&target->values);
		if (!slot) {
			goto cleanup;
		}
		*slot = caseop->value;
	}
	const bool has_default = sw->def_val && sw->def_val != UT64_MAX;
	if (has_default && !ht_up_find (by_addr, sw->def_val, NULL)) {
		RDisasmSwitchTarget *target = R_NEW0 (RDisasmSwitchTarget);
		target->addr = sw->def_val;
		r_list_append (targets, target);
	}
	RDisasmSwitchTarget *target;
	r_list_foreach (targets, iter, target) {
		if (r_cons_is_breaked (ds->core->cons)
				|| !ds_format_switch_target (ds, target, base, has_default && target->addr == sw->def_val)) {
			goto cleanup;
		}
	}
	ds_print_switch_rows (ds, targets);
cleanup:
	ht_up_free (by_addr);
	r_list_free (targets);
}

static void ds_start_line_highlight(RDisasmState *ds) {
	if (ds->show_color && line_highlighted (ds)) {
		r_cons_print (ds->core->cons, ds->color_linehl);
	}
}

static void ds_end_line_highlight(RDisasmState *ds) {
	if (ds->show_color && line_highlighted (ds)) {
		r_cons_print (ds->core->cons, Color_RESET);
	}
}

static void ds_instruction_text(RDisasmState *ds, bool decoded) {
	RCore *core = ds->core;
	char *text;
	if (ds->hint && ds->hint->opcode) {
		text = strdup (ds->hint->opcode);
	} else if (ds->immtrim) {
		text = r_asm_parse_immtrim (core->rasm, ds->analop.mnemonic);
	} else if (ds->decode) {
		char *opstr = r_anal_op_tostring (core->anal, &ds->analop);
		text = opstr? opstr: strdup (ds->asmop.mnemonic);
	} else if (ds->use_esil) {
		const char *esil = r_strbuf_get (&ds->analop.esil);
		if (!*esil) {
			return;
		}
		text = strdup (esil);
	} else if (ds->subnames) {
		RParse *parse = core->rasm->parse;
		RSpace *ofs = parse->flagspace;
		RSpace *fs = ds->flagspace_ports;
		parse->notin_flagspace = ds->analop.type == R_ANAL_OP_TYPE_IO? NULL: fs;
		parse->flagspace = fs;
		ds_build_op_str (ds, true);
		if (!decoded) {
			free (ds->opstr);
			ds->opstr = strdup (ds->analop.mnemonic);
		}
		text = colorize_asm_string (core, ds, true);
		if (!text) {
			return;
		}
		parse->flagspace = ofs;
	} else {
		text = strdup (r_str_get (ds->analop.mnemonic));
	}
	free (ds->opstr);
	ds->opstr = text;
}

static void ds_capture_op(RDisasmState *ds, RVecDisasmOp *ops, bool assembly) {
	RArchSession *session = ds->core->anal->arch->session;
	const bool stateful = (ds->decode_mask & R_ARCH_OP_MASK_STATEFUL) && R_UNWRAP3 (session, plugin, reset);
	if (ds->hint || stateful) {
		return;
	}
	RAnalOp *op = &ds->analop;
	RAnalOp *entry = RVecDisasmOp_emplace_back (ops);
	if (!entry) {
		return;
	}
	*entry = (RAnalOp) {
		.addr = op->addr, .type = op->type, .stackop = op->stackop,
		.size = op->size, .delay = op->delay, .vliw = op->vliw,
	};
	// A referenced value can change during the emulation pass.
	if (assembly && ds->asm_instr && op->mnemonic && !op->refptr) {
		RAsm *rasm = ds->core->rasm;
		const RParse parse = *rasm->parse;
		const bool pseudo = rasm->pseudo;
		RDisasmState plain = *ds;
		plain.fcn = NULL;
		plain.pseudo = false;
		plain.opstr = strdup (op->mnemonic);
		rasm->pseudo = false;
		ds_instruction_text (&plain, true);
		rasm->pseudo = pseudo;
		*rasm->parse = parse;
		entry->mnemonic = plain.opstr;
		if (entry->mnemonic) {
			r_str_trim (entry->mnemonic);
		}
	}
	if (!r_strbuf_copy (&entry->esil, &op->esil)) {
		RVecDisasmOp_pop_back (ops);
	}
}

static void ds_print_type_link(RDisasmState *ds, const char *fmt, int size, bool decoded) {
	const int left = ds_left (ds);
	const bool valid = decoded && ds->analop.type != R_ANAL_OP_TYPE_ILL && ds->analop.size <= left;
	RCoreFormat format;
	RPrint *p = core_format_init (&format, ds->core, ds->at, fmt, valid? &ds->analop: NULL);
	const char *spec = format.spec;
	if (!size || (*spec && spec[1]) || *spec == 'p') {
		const int format_size = r_print_format_sizeof (p, fmt, R_PRINT_MUSTSEE, 0);
		if (format_size < 0) {
			return;
		}
		size = R_MAX (size, format_size);
	}
	if (strpbrk (spec, "zZ*sSuDT")) {
		const int preview = *spec == 'T'? 10: DS_PTR_STRLEN;
		size = R_MAX (size, R_MIN (left, preview));
	}
	r_print_format (p, ds->at, size <= left? ds_bufat (ds): NULL, size, fmt, R_PRINT_MUSTSEE, NULL, NULL);
}

// sizes come from hints, types, metadata and blocks: always advance without overflowing the counters
static int ds_step(RDisasmState *ds, st64 size) {
	const int left = (ST32_MAX - 1) / R_MAX (1, ds->addrbytes) - ds->index;
	return (int)R_MAX (1, R_MIN (size, left));
}

/* Disassemble `count` instructions, or bytes if `count_bytes` is enabled
 *
 * pdu_condition_type is only used if pdu_condition is not NULL
 */
R_IPI int r_core_print_disasm_with_ops(RCore *core, ut64 addr, ut8 *buf, int len, int count, enum r_pdu_condition_t pdu_condition_type, const void *pdu_condition, bool count_bytes, bool json, PJ *pj, RAnalFunction *pdf, RCoreDisasmCapture *capture) {
	RPrint *p = core->print;
	RCons *cons = core->cons;
	RAnalFunction *of = NULL;
	RAnalFunction *f = NULL;
	bool calc_row_offsets = p->calc_row_offsets;
	int skip_bytes_flag = 0, skip_bytes_bb = 0;
	ut8 *nbuf = NULL;
	const int max_op_size = r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE);

	/* pdu vars */
	bool pdu_condition_met = false;
	char *opstr_nocolor = NULL;
	int opcode_len = -1;
	const char *pdu_condition_instruction = NULL;
	const char *pdu_condition_opcode = NULL;

	// TODO: All those ds must be print flags
	RDisasmState *ds = ds_init (core, false);
	ds->capture = capture;
	ds->count_bytes = count_bytes;
	ds->print = p;
	ds->count = count? count: core->blocksize;
	ds->buf = buf;
	ds->len = len;
	ds->addr = addr;
	ds->hint = NULL;
	ds->buf_line_begin = 0;
	ds->pdf = pdf;

	int minopsz = 4;
	if (pdu_condition) {
		ds->count_bytes = false;
		ds->count = INT_MAX;
		if (pdu_condition_type == pdu_instruction) {
			pdu_condition_instruction = (const char *)pdu_condition;
		} else if (pdu_condition_type == pdu_opcode) {
			pdu_condition_opcode = (const char *)pdu_condition;
			opcode_len = strlen (pdu_condition_opcode);
		}
	}

	if (json) {
		ds->pj = pj? pj: r_core_pj_new (core);
		if (!ds->pj) {
			ds_free (ds);
			return 0;
		}
		r_cons_push (cons);
	} else {
		ds->pj = NULL;
	}

	// disable row_offsets to prevent other commands to overwrite computed info
	p->calc_row_offsets = false;

	//r_cons_printf (ds->core->cons, "len=%d count=%d limit=%d\n", len, count, p->limit);
	// TODO: import values from debugger is possible
	// TODO: allow to get those register snapshots from traces
	// TODO: per-function register state trace
	// XXX - is there a better way to reset a the analysis counter so that
	// when code is disassembled, it can actually find the correct offsets
	{ /* used by asm.emu */
		r_reg_arena_push (core->anal->reg);
	}

	ds_reflines_init (ds);
	/* reset jmp table if not asked to keep it */
	if (!core->keep_asmqjmps) { // hack
		core->asmqjmps_count = 0;
		ut64 *p = realloc (core->asmqjmps, R_CORE_ASMQJMPS_NUM * sizeof (ut64));
		if (p) {
			core->asmqjmps_size = R_CORE_ASMQJMPS_NUM;
			core->asmqjmps = p;
			int i;
			for (i = 0; i < R_CORE_ASMQJMPS_NUM; i++) {
				core->asmqjmps[i] = UT64_MAX;
			}
		}
	}
	if (ds->pj && !pj) {
		pj_a (ds->pj);
	}
toro:
	ds_trycatch_init (ds);
	// uhm... is this necessary? imho can be removed
	r_asm_set_pc (core->rasm, r_core_pava (core, ds->addr));
	core->cons->vline = r_config_get_b (core->config, "scr.utf8")
		? (r_config_get_b (core->config, "scr.utf8.curvy")
			? r_vline_uc
			: r_vline_u)
		: r_vline_a;

	if (core->print->cur_enabled) {
		// TODO: support in-the-middle-of-instruction too
		ut64 cursor_addr = core->addr + core->print->cur;
		r_anal_op_fini (&ds->analop);
		if (r_anal_op (core->anal, &ds->analop, cursor_addr,
			buf + core->print->cur, (int)(len - core->print->cur), R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT)) {
			// TODO: check for ds->analop.type and ret
			ds->dest = ds->analop.jump;
			ds->cursor_switch_op = switch_op_for_cursor (core, cursor_addr, &ds->analop);
		}
		r_anal_op_fini (&ds->analop);
	} else {
		ds->dest = r_reg_getv (core->anal->reg, "PC");
#if 0
		/* highlight the program counter */
		const char *pc = core->anal->reg->name[R_REG_ALIAS_PC];
		if (pc) {
			RFlagItem *item = r_flag_get (core->flags, pc);
			if (item) {
				ds->dest = item->offset;
			}
		}
#endif
	}

	ds_print_esil_anal_init (ds);
	r_cons_break_push (cons, NULL, NULL);

	ds->fcn = fcnIn (ds, ds->at, R_ANAL_FCN_TYPE_NULL);

	if (ds->show_emu_bb) {
		// check if we are in the middle of a basic block, so we can emulate the previous instructions
		RList *list = r_anal_get_blocks_in (core->anal, ds->addr);
		if (!r_list_empty (list)) {
			RAnalBlock *bb = r_list_first (list);
			if (bb) {
				REsil *esil = core->anal->esil;
				esil->cb.hook_reg_write = NULL;
				if (bb->esil) {
					r_esil_parse (core->anal->esil, bb->esil);
				}
				// set regstate from here
				if (ds->addr != bb->addr) {
					int i;
					for (i = 0; i < bb->ninstr; i++) {
						if (i >= bb->op_pos_size) {
							R_LOG_ERROR ("Prevent op_pos overflow on large basic block at 0x%08"PFMT64x, bb->addr);
							break;
						}
						ut64 addr = bb->addr + (i > 0? bb->op_pos[i - 1]: 0);
						if (ds->addr == addr) {
							break;
						}
						RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_ESIL);
						if (op) {
							const char *esilstr = R_STRBUF_SAFEGET (&op->esil);
							if (R_STR_ISNOTEMPTY (esilstr)) {
								r_esil_parse (core->anal->esil, esilstr);
							}
						}
						r_anal_op_free (op);
					}
				}
				esil->cb.hook_reg_write = myregwrite;
			}
		}
		r_list_free (list);
	}
	int inc = 0;
	int ret = 0;
	for (ds->index = 0; ds_left (ds) > 0 && ds->lines < ds->count
				&& (pdu_condition? !pdu_condition_met: true);
			ds->index += inc, count_bytes? ds->lines += inc: ds->lines++) {
		ds->at = ds->addr + ds->index;
		ds->vat = r_core_pava (core, ds->at);
		ds->in_try = false;

		if (r_cons_is_breaked (cons) || r_cons_was_breaked (cons)) {
			R_FREE (nbuf);
			if (ds->pj) {
				r_cons_pop (cons);
			}
			r_cons_break_pop (cons);
			ds_free (ds);
			return 0; //break;
		}
		if (ds->show_emu_bb) {
			RAnalBlock *bb = r_anal_get_block_at (core->anal, ds->at);
			if (bb && ds->at == bb->addr) {
				if (bb->esil) {
					REsil *esil = core->anal->esil;
					// disable emulation callbacks
					esil->cb.hook_reg_write = NULL;
					r_esil_parse (core->anal->esil, bb->esil);
					esil->cb.hook_reg_write = myregwrite;
				}
			}
		}
		if (core->print->flags & R_PRINT_FLAGS_UNALLOC) {
			if (!core->anal->iob.is_valid_offset (core->anal->iob.io, ds->at, 0)) {
				ds_begin_line (ds);
				ds_print_labels (ds, ds->fcn);
				ds_setup_print_pre (ds, false, false);
				ds_print_lines_left (ds);
				core->print->resetbg = (ds->asm_highlight == UT64_MAX);
				ds_start_line_highlight (ds);
				ds_print_offset (ds);
				r_cons_printf (ds->core->cons, "  unmapped\n");
				inc = 1;
				continue;
			}
		}
		r_core_seek_arch_bits (core, ds->at); // slow but safe
		ds->has_description = false;
		ds_hint_begin (ds, ds->at);
		ds->printed_str_addr = UT64_MAX;
		ds->printed_flag_addr = UT64_MAX;
		// XXX. this must be done in ds_update_pc()
		// ds_update_pc (ds, ds->at);
		r_asm_set_pc (core->rasm, ds->at);
		ds_update_ref_lines (ds);
		r_anal_op_fini (&ds->analop);
		ret = r_anal_op (core->anal, &ds->analop, ds->at, ds_bufat (ds), ds_left (ds), ds->decode_mask);
		const bool decoded = ret > 0;
		if (!decoded) {
			ret = ds->analop.size;
			inc = minopsz;
		}
		ds->oplen = ds->analop.size;
		if (ds_must_strip (ds)) {
			inc = ds_step (ds, ds->analop.size);
			// inc = ds->asmop.payload + (ds->asmop.payload % ds->core->rasm->dataalign);
			continue;
		}
		ds->observe_regs = false;
		if (capture && decoded) {
			if (capture->on_op) {
				ds->observe_regs = capture->on_op (capture->user, core->anal, &ds->analop) && capture->on_reg;
			}
			if (capture->ops) {
				ds_capture_op (ds, capture->ops, capture->assembly);
			}
		}
		if (!ds->show_cmt_right) {
			if (ds->show_cmt_pseudo) {
				char *res = r_asm_parse_pseudo (core->rasm, ds->analop.mnemonic);
				if (res) {
					ds_comment (ds, true, "%s", res);
					free (res);
				}
			}
			if (ds->show_cmt_esil) {
				const char *esil = R_STRBUF_SAFEGET (&ds->analop.esil);
				ds_pre_line (ds);
				ds_setup_print_pre (ds, false, false);
				r_cons_print (ds->core->cons, "      ");
				ds_print_lines_left (ds);
				ds_begin_comment (ds);
				if (ds->show_color) {
					ds_comment (ds, true, "%s %s%s%s", ds->cmtoken,
						ds->pal_comment, esil, Color_RESET);
				} else {
					ds_comment (ds, true, "%s %s", ds->cmtoken, esil);
				}
			}
		}
		f = ds->fcn = fcnIn (ds, ds->at, R_ANAL_FCN_TYPE_NULL);
		if (f && f->folded && r_anal_function_contains (f, ds->at)) {
			int delta = (ds->at <= f->addr)? (ds->at - r_anal_function_max_addr (f)): 0;
			if (of != f) {
				char cmt[32];
				get_bits_comment (core, f, cmt, sizeof (cmt));
				const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, ds->at);
				if (comment) {
					ds_pre_xrefs (ds, true);
					r_cons_printf (ds->core->cons, "%s %s\n", ds->cmtoken, comment);
				}
				r_cons_printf (ds->core->cons, "%s%s%s (fcn) %s%s%s%s%s\n",
					COLOR (ds, color_fline), core->cons->vline[CORNER_TL],
					COLOR (ds, color_fname), f->pin? f->pin: "", f->pin? " ": "",
					f->name, cmt, COLOR_RESET (ds));
				ds_setup_print_pre (ds, true, false);
				ds_print_lines_left (ds);
				ds_print_offset (ds);
				r_cons_printf (ds->core->cons, "(%" PFMT64d " byte folded function)\n", r_anal_function_linear_size (f));
				if (delta < 0) {
					delta = -delta;
				}
				ds->addr += delta + ds->index;
				r_io_read_at (core->io, ds->addr, buf, len);
				inc = 0; //delta;
				ds->index = 0;
				of = f;
				if (count_bytes) {
					break;
				}
			} else {
				ds->lines--;
				ds->addr++;
				r_io_read_at (core->io, ds->addr, buf, len);
				inc = 0; //delta;
				ds->index = 0;
			}
			continue;
		}
		ds_show_comments_right (ds);
		const char *link_type = sdb_const_getf (core->anal->sdb_types, NULL, "link.%08" PFMT64x, ds->at);
		if (link_type) {
			char *fmt = r_type_format (core->anal->sdb_types, link_type);
			if (fmt) {
				r_cons_printf (core->cons, "(%s)\n", link_type);
				const ut64 bits = r_anal_type_bitsize (core->anal, link_type);
				const ut64 size = (bits >> 3) + !!(bits & 7);
				if (size <= ST32_MAX - ds->index) {
					ds_print_type_link (ds, fmt, size, decoded);
				}
				inc = ds_step (ds, size);
				free (fmt);
				continue;
			}
		}
		int left = ds_left (ds);
		R_LOG_DEBUG ("BEFORE: ds->index=%#x len=%#x left=%#x ds->addr=%#" PFMT64x " ds->at=%#" PFMT64x " ds->count=%#x ds->lines=%#x",
			ds->index, len, left, ds->addr, ds->at, ds->count, ds->lines);
		if (left < max_op_size && !count_bytes) {
			R_LOG_DEBUG ("Not enough bytes to disassemble, going to retry");
			goto retry;
		}
		const int real_oplen = ds->oplen;
		int disasm_ret = ds_disassemble (ds, (ut8 *)ds_bufat (ds), left);
		// hack over hack, this tracks metadata size vs instruction size vs padding
		if (disasm_ret == ds->oplen) {
			ds->oplen = disasm_ret;
		} else {
			ds->oplen = real_oplen; // overwritten by ds_disassemble
		}
		R_LOG_DEBUG ("AFTER: ret=%d len=%#x left=%#x ds->addr=%#" PFMT64x " ds->at=%#" PFMT64x " ds->count=%#x ds->lines=%#x",
			disasm_ret, len, left, ds->addr, ds->at, ds->count, ds->lines);
		if (disasm_ret == -31337) {
			inc = ds_step (ds, ds->oplen); // minopsz maybe? or we should add invopsz
			continue;
		}

		ds_atabs_option (ds);
		if (ds->analop.addr != ds->at) {
			// TODO : check for error
			r_anal_op_fini (&ds->analop);
			r_anal_op (core->anal, &ds->analop, ds->at, ds_bufat (ds), ds_left (ds), ds->decode_mask);
		}
		if (ret < 1) {
			r_strbuf_fini (&ds->analop.esil);
			r_strbuf_init (&ds->analop.esil);
			ds->asmop.type = R_ANAL_OP_TYPE_ILL;
			ds->analop.type = R_ANAL_OP_TYPE_ILL;
		}

		if (ds->hint) {
			if (ds->hint->size) {
				ds->analop.size = ds->hint->size;
			}
			if (ds->hint->ptr) {
				ds->analop.ptr = ds->hint->ptr;
			}
		}
		ds_print_bbline (ds);
		if (ds->at >= addr) {
			r_print_set_rowoff (core->print, ds->lines, ds->at - addr, calc_row_offsets);
		}
		ds_update_mid_marks (ds);
		skip_bytes_flag = ds->midflag_skip;
		skip_bytes_bb = ds->midbb_skip;
		ds_show_anos (ds);
		if (!ds->show_flag_in_offset) {
			ds_show_flags (ds, false);
		}
		ds_show_xrefs (ds);
		if (skip_bytes_flag && ds->midflags == R_MIDFLAGS_SHOW &&
				(!ds->midbb || !skip_bytes_bb || skip_bytes_bb > skip_bytes_flag)) {
			ds->at += skip_bytes_flag;
			if (!ds->show_flag_in_offset) {
				ds_show_flags (ds, true);
			}
			ds_show_xrefs (ds);
			ds->at -= skip_bytes_flag;
		}
		if (ds->pdf) {
			RAnalBlock *bb = ds_bbat (ds, ds->pdf, ds->at);
			if (!bb) {
				for (inc = 1; inc < ds->oplen; inc++) {
					RAnalBlock *bb = ds_bbat (ds, ds->pdf, ds->at + inc);
					if (bb) {
						break;
					}
				}
				inc = ds_step (ds, inc);
				if (!ds->sparse) {
					r_cons_printf (ds->core->cons, "..\n");
					ds->sparse = true;
				}
				r_anal_op_fini (&ds->analop);
				continue;
			}
			ds->sparse = false;
		}
		ds_control_flow_comments (ds);
		ds_adistrick_comments (ds);
		/* XXX: This is really cpu consuming.. need to be fixed */
		ds_show_functions (ds);
		ds_print_trycatch (ds);
		if (ds->cmt_wrap && ds->comment) {
			const int maxcols = 70; // XXX maybe configurable?
			size_t clen = strlen (ds->comment);
			if (clen > maxcols) {
				r_str_ansi_strip (ds->comment);
				r_str_trim (ds->comment);
				int off = 0;
				while (ds->comment) {
					char *c = r_str_ndup (ds->comment + off, maxcols);
					char *nl = strchr (c, '\n');
					if (nl) {
						*nl = 0;
					}
					size_t clen = strlen (c);
					r_str_trim (c);
					if (clen > 1) {
						if (ds->show_color) {
							r_cons_print (cons, ds->color_usrcmt);
						}
						r_cons_printf (cons, "%s%s\n", off? "; ": "", c);
						off += clen;
					} else {
						off++;
					}
					free (c);
					if (clen < maxcols && !nl) {
						R_FREE (ds->comment);
					}
				}
			}
		}
		if (ds->show_comments && !ds->show_cmt_right) {
			ds_show_refs (ds);
			ds_build_op_str (ds, false);
			ds_print_ptr (ds, len + 256, ds->index);
			ds_print_sysregs (ds);
			ds_print_fcn_name (ds);
			ds_print_demangled (ds);
			ds_print_pins (ds);
			ds_print_color_reset (ds);
			// drop the built opstr so the next ds_build_op_str starts from the raw mnemonic
			R_FREE (ds->opstr);
			if (ds->show_emu) {
				ds_print_esil_anal (ds);
			}
			if ((ds->analop.type == R_ANAL_OP_TYPE_CALL || ds->analop.type & R_ANAL_OP_TYPE_UCALL) && ds->show_calls) {
				ds_print_calls_hints (ds);
			}
			ds_show_comments_describe (ds);
		}

		f = fcnIn (ds, ds->addr, 0);
		ds_begin_line (ds);
		ds_print_labels (ds, f);
		ds_setup_print_pre (ds, false, false);
		ds_print_lines_left (ds);
		core->print->resetbg = (ds->asm_highlight == UT64_MAX) && !ds->in_try;
		ds_start_line_highlight (ds);
		if (ds->show_offseg) {
			core->print->flags |= R_PRINT_FLAGS_SEGOFF;
		} else {
			core->print->flags &= ~(R_PRINT_FLAGS_SEGOFF);
		}
		ds_print_offset (ds);
		////
		RAnalFunction *fcn = f;
		if (fcn) {
			RAnalBlock *bb = ds_bbat (ds, fcn, ds->at);
			if (!bb) {
				fcn = r_anal_get_function_at (core->anal, ds->at);
				if (fcn) {
					bb = ds_bbat (ds, fcn, ds->at);
				}
			}
			if (bb) {
				if (bb->folded) {
					r_cons_printf (core->cons, "[+] Folded BB [..0x%08"PFMT64x"]\n", ds->at + bb->size);
					inc = ds_step (ds, bb->size);
		r_anal_op_fini (&ds->analop);
					continue;
				}
			}
		}
		////
		int mi_type;
		bool mi_found = ds_print_meta_infos (ds, buf, len, ds->index, &mi_type);
		if (ds->asm_hint_pos == 0) {
			if (mi_found) {
				r_cons_printf (core->cons, "      ");
			} else {
				ds_print_core_vmode (ds, ds->asm_hint_pos);
			}
		}
		ds_print_lines_split (ds);
		ds_print_op_size (ds);
		ds_print_trace (ds);
		ds_print_cycles (ds);
		ds_print_family (ds);
		ds_print_stackptr (ds);
		if (mi_found) {
			ds_print_dwarf (ds);
			ret = ds_print_middle (ds, ret);

			ds_print_asmop_payload (ds, ds_bufat (ds));
			if (core->rasm->config->syntax != R_ARCH_SYNTAX_INTEL) {
				RAnalOp ao; /* disassemble for the vm .. */
				int os = core->rasm->config->syntax;
				// r_asm_set_syntax (core->rasm, R_ARCH_SYNTAX_INTEL);
				r_arch_config_set_syntax (core->rasm->config, R_ARCH_SYNTAX_INTEL);
				r_asm_disassemble (core->rasm, &ao, ds_bufat (ds), ds_left (ds));
				// r_asm_set_syntax (core->rasm, os);
				r_arch_config_set_syntax (core->anal->config, os);
				r_anal_op_fini (&ao);
			}
#if 0
			if (mi_type == R_META_TYPE_FORMAT) {
				if ((ds->show_comments || ds->show_cmt_user) && ds->show_cmt_right) {
			//		haveMeta = false;
				}
			}
#endif
			if (mi_type != R_META_TYPE_FORMAT) {
				if (ds->asm_hint_pos > 0) {
					ds_print_core_vmode (ds, ds->asm_hint_pos);
				}
			}
			ds_end_line_highlight (ds);
			if ((ds->show_comments || ds->show_cmt_user) && ds->show_cmt_right) {
				ds_print_color_reset (ds);
				ds_print_comments_right (ds);
			}
		} else {
			// show cursor
			ds_print_show_cursor (ds);
			if (!ds->show_bytes_right) {
				if (ds->show_bytes_ascmt) {
					if (ds->show_color) {
						r_cons_printf (ds->core->cons, "%s;;", COLOR (ds, color_comment));
					} else {
						r_cons_print (ds->core->cons, ";;");
					}
				}
				ds_print_bytes (ds);
				if (ds->show_bytes_ascmt && ds->show_color) {
					r_cons_print (ds->core->cons, Color_RESET);
				}
			}
			ds_print_lines_right (ds);
			ds_print_optype (ds);
			ds_print_vliw (ds, false);
			ds_build_op_str (ds, true);
			ds_print_opstr (ds);
			ds_print_vliw (ds, true);
			ds_end_line_highlight (ds);
			ds_print_dwarf (ds);
			ret = ds_print_middle (ds, ret);

			ds_print_asmop_payload (ds, ds_bufat (ds));
			if (core->rasm->config->syntax != R_ARCH_SYNTAX_INTEL) {
				RAnalOp ao = {0}; // disassemble for the vm ..
				int os = core->rasm->config->syntax;
				// r_asm_set_syntax (core->rasm, R_ARCH_SYNTAX_INTEL);
				r_arch_config_set_syntax (core->anal->config, R_ARCH_SYNTAX_INTEL);
				r_asm_disassemble (core->rasm, &ao, ds_bufat (ds), ds_left (ds));
				// r_asm_set_syntax (core->rasm, os);
				r_arch_config_set_syntax (core->anal->config, os);
				r_anal_op_fini (&ao);
			}
			if (ds->show_bytes_right && ds->show_bytes) {
				const char *pfx = ds->show_bytes_ascmt? ";;": "";
				ds_comment (ds, true, pfx);
				ds_print_bytes (ds);
			}
			if (ds->asm_hint_emu) {
				ds_print_esil_anal (ds);
			}
			if (ds->asm_hint_pos > 0) {
				ds_print_core_vmode (ds, ds->asm_hint_pos);
			}
			// ds_print_cc_update (ds);

			ds_cdiv_optimization (ds);
			if ((ds->show_comments || ds->show_cmt_user) && ds->show_cmt_right) {
				if (ds->show_cmt_pseudo) {
					char *res = r_asm_parse_pseudo (core->rasm, ds->analop.mnemonic);
					if (res) {
						ds_comment (ds, true, "%s", res);
						free (res);
					}
				}
				if (ds->show_cmt_esil) {
					const char *esil = R_STRBUF_SAFEGET (&ds->analop.esil);
					if (ds->show_color) {
						ds_comment (ds, true, "%s %s%s%s", ds->cmtoken,
							ds->pal_comment, esil, Color_RESET);
					} else {
						ds_comment (ds, true, "%s %s", ds->cmtoken, esil);
					}
				}
				ds_print_ptr (ds, len + 256, ds->index);
				ds_print_sysregs (ds);
				ds_print_fcn_name (ds);
				ds_print_demangled (ds);
				ds_print_color_reset (ds);
				ds_print_comments_right (ds);
				if (!ds->asm_hint_emu) {
					ds_print_esil_anal (ds);
				}
				ds_show_refs (ds);
			}
		}
		core->print->resetbg = true;
		ds_newline (ds);
		if (ds->show_switch && ds->asm_instr && !mi_found) {
			ds_print_switch (ds);
		}
		if (ds->line) {
			if (ds->show_lines_ret && ds->analop.type == R_ANAL_OP_TYPE_RET) {
				if (strchr (ds->line, '>')) {
					memset (ds->line, ' ', r_str_len_utf8 (ds->line));
				}
				ds_begin_line (ds);
				ds_print_pre (ds, true);
				ds_print_ref_lines (ds, ds->line, ds->line_col, false);
				r_cons_printf (ds->core->cons, "%s --------------------------------------", ds->cmtoken);
				ds_newline (ds);
			}
			R_FREE (ds->line);
			R_FREE (ds->line_col);
			R_FREE (ds->refline);
			R_FREE (ds->refline2);
			R_FREE (ds->prev_line_col);
		}
		if (pdu_condition) {
			if (ds->opstr) {
				opstr_nocolor = ds->opstr;
				// we can't strcmp with color codes interfering
				r_str_ansi_filter (opstr_nocolor, &ds->opstr, NULL, -1);
				switch (pdu_condition_type) {
#if 0
				case esil:
					pdu_condition_met = true;
					break;
#endif
				case pdu_instruction:
					// match full instruction
					if (!strcmp (pdu_condition_instruction, opstr_nocolor)) {
						pdu_condition_met = true;
					}
					break;
				case pdu_opcode:
					// opcode must be followed by space or end of string
					if (!strncmp (pdu_condition_opcode, opstr_nocolor, opcode_len)
							&& (opstr_nocolor[opcode_len] == ' '
								|| !opstr_nocolor[opcode_len])) {
						pdu_condition_met = true;
					}
				}
			} else {
				// no more bytes - give up
				r_cons_reset (cons);
				r_cons_printf (cons, "Failed to find instruction meeting pdu condition.\n");
				pdu_condition_met = true;
			}
		}

		R_FREE (opstr_nocolor);
		R_FREE (ds->opstr);

		inc = ds->oplen;
		if (ds->midflags == R_MIDFLAGS_REALIGN && skip_bytes_flag) {
			inc = skip_bytes_flag;
		}
		if (skip_bytes_bb && skip_bytes_bb < inc) {
			inc = skip_bytes_bb;
		}
		if (inc < 1) {
			inc = 1;
		}
		inc = ds_step (ds, (st64)inc + ds->asmop.payload + (ds->asmop.payload % ds->core->rasm->dataalign));
		r_anal_op_fini (&ds->analop);
	}

	R_FREE (nbuf);
	r_cons_break_pop (cons);

#if HASRETRY
	// if we come here without goto, never retry with count_bytes
	if (!count_bytes && ds->lines < ds->count
			&& (pdu_condition? !pdu_condition_met: true)) {
		ds->at = ds->addr = ds->at + inc;
		ds->index = 0;
	retry:
		R_LOG_DEBUG ("Retrying. ds->at,ds->addr=%#" PFMT64x ", ds->index=%d", ds->at, ds->index);
		if (len < max_op_size) {
			ds->len = len = max_op_size + 32;
		}
		R_FREE (nbuf);
		ds->buf = buf = nbuf = malloc (len);

		// only try again if we still need more lines
		if (buf && !count_bytes && ds->lines < ds->count) {
			ds->addr += ds->index;
			r_io_read_at (core->io, ds->addr, buf, len);

			goto toro;
		}
	}
#endif
	if (ds->pj) {
		r_cons_pop (ds->core->cons);
		if (!pj) {
			pj_end (ds->pj);
			r_cons_printf (ds->core->cons, "%s", pj_string (ds->pj));
			pj_free (ds->pj);
		}
	}
	r_print_set_rowoff (core->print, ds->lines, ds->at - addr, calc_row_offsets);
	r_print_set_rowoff (core->print, ds->lines + 1, UT32_MAX, calc_row_offsets);
	// TODO: this too (must review)
	ds_print_esil_anal_fini (ds);
	ds_reflines_fini (ds);
	R_FREE (nbuf);
	p->calc_row_offsets = calc_row_offsets;
	/* used by asm.emu */
	r_reg_arena_pop (core->anal->reg);
	ut64 res = ds_offset (ds); //-ds->lastfail;
	ds_free (ds);
	r_core_seek_arch_bits (core, core->addr);
	return res;
}

R_API int r_core_print_disasm(RCore *core, ut64 addr, ut8 *buf, int len, int count, enum r_pdu_condition_t pdu_condition_type, const void *pdu_condition, bool count_bytes, bool json, PJ *pj, RAnalFunction *pdf) {
	return r_core_print_disasm_with_ops (core, addr, buf, len, count, pdu_condition_type, pdu_condition, count_bytes, json, pj, pdf, NULL);
}

R_API int r_core_print_disasm_instructions_with_buf(RCore *core, ut64 address, ut8 *buf, int nb_bytes, int nb_opcodes) {
	if (nb_bytes < 0 || nb_opcodes < 0 || (!nb_bytes && (buf || !nb_opcodes))) {
		return 0;
	}
	ut8 window[512];
	const size_t addrbytes = buf? 1: R_MAX (1, core->io->addrbytes);
	const int arch_size = buf? 0: r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE);
	// r_arch_info returns 1 when the plugin has no maximum instruction size.
	const size_t maxop = R_MIN ((arch_size > 1? arch_size: 64) * addrbytes, sizeof (window) / 2);
	const ut8 *bytes = buf? buf: window;
	bool refill = !buf;
	ut64 base = 0, i = 0;
	int available = buf? nb_bytes: 0;
	int j, opsize = 0, len = 0;
	int skip_bytes_flag = 0, skip_bytes_bb = 0;

	r_reg_arena_push (core->anal->reg);
	RDisasmState *ds = ds_init (core, false);
	ds->count = nb_opcodes;
	r_cons_break_push (core->cons, NULL, NULL);
	for (j = 0; !nb_opcodes || j < nb_opcodes; i += R_MAX (1, opsize), j++) {
		const ut64 delta = addrbytes * i;
		if (((buf || !nb_opcodes) && delta >= nb_bytes) || i > UT64_MAX - address || r_cons_is_breaked (core->cons)) {
			break;
		}
		ds->at = address + i;
		// Refill at an instruction boundary so a split instruction is decoded once.
		if (refill && delta - base + maxop > available) {
			const ut64 wanted = nb_opcodes? (ut64)(nb_opcodes - j) * maxop: nb_bytes - delta;
			available = r_io_nread_at (core->io, ds->at, window, R_MIN (sizeof (window), wanted));
			if (available < 1) {
				break;
			}
			base = delta;
			refill = available == sizeof (window) && wanted > sizeof (window);
		}
		const ut64 offset = delta - base;
		if (offset >= available) {
			break;
		}
		ds->vat = r_core_pava (core, ds->at);
		r_core_seek_arch_bits (core, ds->at);
		r_asm_set_pc (core->rasm, ds->at);
		ds_hint_begin (ds, ds->at);
		ds->has_description = false;
		r_anal_op_fini (&ds->analop);
		r_anal_op_init (&ds->analop);
		const int oret = r_anal_op (core->anal, &ds->analop, ds->at,
			bytes + offset, available - offset, ds->decode_mask);
		int ret = oret;
		ds->oplen = ds->analop.size;
		if (ret > 0) {
			ret = ds->oplen;
			if (ds->analop.mnemonic) {
				free (ds->opstr);
				ds->opstr = strdup (ds->analop.mnemonic);
			}
		} else {
			if (!ds->opstr) {
				ds->opstr = strdup ("invalid");
			}
		}
		opsize = ds->oplen;
		skip_bytes_flag = handleMidFlags (core, ds, true);
		if (ds->midbb) {
			skip_bytes_bb = handleMidBB (core, ds);
		}
		if (skip_bytes_flag && ds->midflags > R_MIDFLAGS_SHOW) {
			ret = skip_bytes_flag;
			opsize = ret;
		}
		if (skip_bytes_bb && skip_bytes_bb < ret) {
			ret = skip_bytes_bb;
			opsize = ret;
		}
		if (ds_must_strip (ds)) {
			continue;
		}
		if (ds->hint && ds->hint->size > 0) {
			ret = ds->hint->size;
			ds->oplen = ret;
			ds->analop.size = ret;
			ds->asmop.size = ret;
		}
		ret = R_MAX (1, ret);
		if (ret > ST32_MAX - len) {
			break;
		}
		len += ret;
		int codealign = core->anal->config->codealign;
		bool unaligned = (codealign > 1 && (ds->at % codealign));
		if (unaligned) {
			ds->analop.type = R_ANAL_OP_TYPE_ILL;
		}
		ds_instruction_text (ds, oret > 0);
		if (ds->asm_instr) {
			const char *opcolor = NULL;
			if (R_STR_ISEMPTY (ds->opstr)) {
				free (ds->opstr);
				ds->opstr = strdup (unaligned? "unaligned": "invalid");
			}
			if (ds->show_color) {
				opcolor = ds->color_mnemonics? r_print_color_op_type (core->print, ds->analop.type): Color_RESET;
				r_cons_printf (core->cons, "%s%s" Color_RESET "\n", opcolor, ds->opstr);
			} else {
				r_cons_println (core->cons, ds->opstr);
			}
			R_FREE (ds->opstr);
		}
		if (ds->hint) {
			r_anal_hint_free (ds->hint);
			ds->hint = NULL;
		}
	}
	r_cons_break_pop (core->cons);
	ds_free (ds);
	r_reg_arena_pop (core->anal->reg);
	r_core_seek_arch_bits (core, core->addr);

	return len;
}

// bb-aware start of the window of nb_opcodes instructions ending at `from`; *nbytes is the span (0 at the map start)
static ut64 bwdisasm_window(RCore *core, ut64 from, int nb_opcodes, int *nbytes) {
	const ut64 start = r_core_prevop_addr_force (core, from, nb_opcodes);
	*nbytes = (start < from)? (int)(from - start): 0;
	return start;
}

// fill the block with n bytes from the current address, growing it if needed
static bool read_block(RCore *core, int n) {
	if (n > core->blocksize && !r_core_block_size (core, n)) {
		R_LOG_ERROR ("Cannot read that much!");
		return false;
	}
	r_io_read_at (core->io, core->addr, core->block, n);
	return true;
}

static bool handle_backwards_disasm(RCore *core, int *nb_opcodes, int *nb_bytes) {
	if (!*nb_opcodes && !*nb_bytes) {
		return false;
	}
	if (!*nb_bytes) {
		*nb_bytes = core->blocksize;
		if (*nb_opcodes < 0) {
			*nb_opcodes = -*nb_opcodes;
			if (*nb_opcodes > 0xffff) {
				R_LOG_ERROR ("Too many backward instructions");
				return false;
			}

			const ut64 old_offset = core->addr;
			int nbytes = 0;

			// same backward walk as pd, so all backward disasm commands agree
			core->addr = bwdisasm_window (core, old_offset, *nb_opcodes, &nbytes);
			if (nbytes < 1) {
				// nothing before the cursor (map start): show the window forward, like pd
				core->addr = old_offset;
				nbytes = core->blocksize;
			}
			return read_block (core, nbytes);
		}
	} else {
		if (*nb_bytes < 0) { // Disassemble backward `nb_bytes` bytes
			*nb_bytes = -*nb_bytes;
			core->addr -= *nb_bytes;
			return read_block (core, *nb_bytes);
		}
		if (*nb_bytes > core->blocksize) {
			return read_block (core, *nb_bytes);
		}
	}
	return true;
}

/* Disassemble either `nb_opcodes` instructions, or
 * `nb_bytes` bytes; both can be negative.
 * Set to 0 the parameter you don't use */
R_API int r_core_print_disasm_instructions(RCore *core, int nb_bytes, int nb_opcodes) {
	if (nb_bytes >= 0 && nb_opcodes >= 0) {
		return (nb_bytes || nb_opcodes)? r_core_print_disasm_instructions_with_buf (core, core->addr, NULL, nb_bytes, nb_opcodes): -1;
	}
	const ut64 ocore_offset = core->addr;
	int ret = -1;
	if (handle_backwards_disasm (core, &nb_opcodes, &nb_bytes)) {
		ret = r_core_print_disasm_instructions_with_buf (core, core->addr, NULL, nb_bytes, nb_opcodes);
	}
	r_core_seek (core, ocore_offset, true);
	r_core_seek_arch_bits (core, ocore_offset);
	return ret;
}


// flags, comment, refs and xrefs of the pdj entry at `at`
static void json_flags_comment_refs(RCore *core, PJ *pj, ut64 at) {
	/* add flags */
	{
		const RVecFlagItemPtr *flags = r_flag_get_vec (core->flags, at);
		RFlagItem *flag;
		RFlagItem **iter;
		if (flags && !RVecFlagItemPtr_empty (flags)) {
			pj_k (pj, "flags");
			pj_a (pj);
			r_flag_item_vec_foreach (flags, iter, flag) {
				pj_s (pj, flag->name);
			}
			pj_end (pj);
		}
	}
	/* add comments */
	{
		// TODO: slow because we are encoding b64
		const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, at);
		if (comment) {
			char *b64comment = sdb_encode ((const ut8*)comment, -1);
			if (b64comment) {
				pj_ks (pj, "comment", b64comment);
				free (b64comment);
			}
		}
	}
	/* add refs */
	{
		RVecAnalRef *refs = r_anal_refs_get (core->anal, at);
		if (refs && !RVecAnalRef_empty (refs)) {
			pj_k (pj, "refs");
			pj_a (pj);
			RAnalRef *ref;
			R_VEC_FOREACH (refs, ref) {
				pj_o (pj);
				pj_kn (pj, "addr", ref->addr);
				pj_ks (pj, "type", r_anal_ref_type_tostring (ref->type));
				pj_ks (pj, "perm", r_anal_ref_perm_tostring (ref));
				pj_end (pj);
			}
			pj_end (pj);
		}
		RVecAnalRef_free (refs);
	}
	/* add xrefs */
	{
		RVecAnalRef *xrefs = r_anal_xrefs_get (core->anal, at);
		if (xrefs && !RVecAnalRef_empty (xrefs)) {
			pj_k (pj, "xrefs");
			pj_a (pj);
			RAnalRef *ref;
			R_VEC_FOREACH (xrefs, ref) {
				pj_o (pj);
				pj_kn (pj, "addr", ref->addr);
				pj_ks (pj, "type", r_anal_ref_type_tostring (ref->type));
				pj_ks (pj, "perm", r_anal_ref_perm_tostring (ref));
				pj_end (pj);
			}
			pj_end (pj);
		}
		RVecAnalRef_free (xrefs);
	}
}

/* Disassemble `nb_opcodes` instructions, or bytes if `nb_bytes` is enabled (as JSON) */
R_IPI int r_core_print_disasm_json_ipi(RCore *core, ut64 addr, ut8 *buf, int nb_bytes, int nb_opcodes, PJ *pj, const void *pdu_condition) {
	RDisasmState *ds;
	RAnalFunction *f;
	int i, j, k, line;
	ut64 old_offset = core->addr;
	ut64 at;
	int dis_opcodes = 0;
	int limit_by = 'b';

	const char *pdu_condition_opcode = pdu_condition ? (const char *)pdu_condition : "";
	int opcode_len = strlen (pdu_condition_opcode);

	if (nb_opcodes != 0) {
		limit_by = 'o';
	}
	if (nb_opcodes) { // Disassemble `nb_opcodes` opcodes.
		if (nb_opcodes < 0) {
			nb_opcodes = -nb_opcodes;
			if (nb_opcodes > 0xffff) {
				R_LOG_ERROR ("Too many backward instructions");
				return false;
			}
			// same bb-aware backward walk as pd
			int nbytes;
			addr = bwdisasm_window (core, old_offset, nb_opcodes, &nbytes);
			if (nbytes < 1) {
				// nothing before the cursor (map start): show the window forward, like pd
				addr = old_offset;
			}
			const int count = R_MIN (nb_bytes, nbytes);
			r_io_read_at (core->io, addr, buf, count);
			r_io_read_at (core->io, addr + count, buf + count, nb_bytes - count);
		} else {
			// If we are disassembling a positive number of lines, enable dis_opcodes
			// to be used to finish the loop
			// If we are disasembling a negative number of lines, we just calculate
			// the equivalent addr and nb_size and scan a positive number of BYTES
			// so keep dis_opcodes = 0;
			dis_opcodes = 1;
			r_io_read_at (core->io, addr, buf, nb_bytes);
		}
	} else { // Disassemble `nb_bytes` bytes
		if (nb_bytes < 0) {
			//Backward disassembly of `nb_bytes` bytes
			nb_bytes = -nb_bytes;
			addr -= nb_bytes;
			r_io_read_at (core->io, addr, buf, nb_bytes);
		}
	}
	core->addr = addr;
	r_core_seek_arch_bits (core, addr);

	// If using #bytes i = j
	// If using #opcodes, j is the offset from start address. i is the
	// offset in current disassembly buffer (256 by default)
	i = k = j = line = 0;
	// i = number of bytes
	// j = number of instructions
	// k = delta from addr
	ds = ds_init (core, true);
	bool result = false;

	r_cons_break_push (core->cons, NULL, NULL);
	for (;;) {
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		RAnalOp asmop;
		bool end_nbopcodes, end_nbbytes, end_pdu_condition;
		int skip_bytes_flag = 0, skip_bytes_bb = 0;

		at = addr + k;
		r_core_seek_arch_bits (core, at);
		ds->at = at;
		ds_hint_begin (ds, at);
		const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
		r_asm_set_pc (core->rasm, at);
		// 32 is the biggest opcode length in intel
		// Make sure we have room for it
		if (dis_opcodes == 1 && i >= nb_bytes - 32) {
			// Read another nb_bytes bytes into buf from current offset
			r_io_read_at (core->io, at, buf, nb_bytes);
			i = 0;
		}

		if (limit_by == 'o') {
			if (j >= nb_opcodes) {
				break;
			}
			if (!dis_opcodes && i >= nb_bytes) {
				// backward mode never refills buf, stop at its end
				break;
			}
		} else if (i >= nb_bytes) {
			break;
		}
		RIntervalNode *data = ds->asm_meta? r_meta_get_in (core->anal, at, R_META_TYPE_DATA): NULL;
		if (data) {
			// Cd data is shown as data like pd does: a typed value or hex.cols sized lines
			const ut64 left = r_meta_node_size (data) - (at - data->start);
			const int ib = ds->hint? ds->hint->immbase: 0;
			const int cols = R_MAX (core->print->cols, 1);
			// pd shows a typed item in one line whatever hex.cols is
			const bool whole = at == data->start && left <= sizeof (ut64) && data_type_name (ib, (int)left);
			int size = whole? (int)left: (int)R_MIN (left, (ut64)cols);
			if (dis_opcodes == 1 && i > 0 && size > nb_bytes - i) {
				// refill buf so the whole line is in it
				r_io_read_at (core->io, at, buf, nb_bytes);
				i = 0;
			}
			// stay inside buf and the requested bytes
			size = R_MIN (size, nb_bytes - i);
			if (size < 1) {
				break;
			}
			const ut8 *bytes = buf + i;
			// ".hex " followed by the bytes, which are also the "bytes" field
			char *hexop = malloc (6 + ((size_t)size * 2));
			if (!hexop) {
				break;
			}
			memcpy (hexop, ".hex ", 5);
			r_hex_bin2str (bytes, size, hexop + 5);
			char str[DATA_TYPE_STRSZ];
			ut64 n = 0;
			const bool typed = whole && (ut64)size == left
				&& data_type_tostring (str, sizeof (str), bytes, ib, size, be, &n);
			pj_o (pj);
			pj_kn (pj, "addr", at);
			pj_ki (pj, "size", size);
			pj_ks (pj, "opcode", (typed && data_type_assembles (ib, size, n))? str: hexop);
			pj_ks (pj, "disasm", typed? str: hexop);
			pj_ks (pj, "bytes", hexop + 5);
			pj_ks (pj, "type", "data");
			json_flags_comment_refs (core, pj, at);
			pj_end (pj);
			free (hexop);
			i += size;
			k += size;
			j++;
			line++;
			result = true;
			continue;
		}
		const bool opseudo = core->rasm->pseudo;
		core->rasm->pseudo = false;
		int ret = r_asm_disassemble (core->rasm, &asmop, buf + i, nb_bytes - i);
		if (ret < 1) {
			pj_o (pj);
			pj_kn (pj, "addr", at);
			pj_ki (pj, "size", 1);
			if (asmop.bytes) {
				char *hex = r_hex_bin2strdup (asmop.bytes, asmop.size);
				pj_ks (pj, "bytes", hex);
				free (hex);
			}
			pj_ks (pj, "type", "invalid");
			pj_end (pj);
			i++;
			k++;
			j++;
			result = true;
			r_anal_op_fini (&asmop);
			continue;
		}

		char *opstr = strdup (asmop.mnemonic? asmop.mnemonic: "");
		core->rasm->pseudo = opseudo;

		ds->has_description = false;
		r_anal_op_fini (&ds->analop);
		r_anal_op (core->anal, &ds->analop, at, buf + i, nb_bytes - i, ds->decode_mask);

		if (ds->pseudo) {
			char *res = r_asm_parse_pseudo (core->rasm, opstr);
			if (res) {
				free (opstr);
				opstr = res;
			}
		}

		// f = r_anal_get_fcn_in (core->anal, at,
		f = fcnIn (ds, at, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM | R_ANAL_FCN_TYPE_LOC);
		if (ds->subvar && f) {
			char *res = r_asm_parse_subvar (core->rasm, f, at, ds->analop.size, asmop.mnemonic);
			if (res) {
				r_anal_op_set_mnemonic (&asmop, 0, res);
				free (res);
			}
		}
		ds->oplen = asmop.size;
		skip_bytes_flag = handleMidFlags (core, ds, false);
		if (ds->midbb) {
			skip_bytes_bb = handleMidBB (core, ds);
		}
		if (skip_bytes_flag && ds->midflags > R_MIDFLAGS_SHOW) {
			ds->oplen = skip_bytes_flag;
		}
		if (skip_bytes_bb && skip_bytes_bb < ret) {
			ds->oplen = skip_bytes_bb;
		}
		{
			ut64 killme = UT64_MAX;
			if (r_io_read_i (core->io, ds->analop.ptr, &killme, ds->analop.refptr, be)) {
				core->rasm->parse->subrel_addr = killme;
			}
		}
		char *disasm = strdup (asmop.mnemonic? asmop.mnemonic: "");
		{
			char *buf = ds_sub_jumps (ds, disasm);
			if (buf) {
				free (disasm);
				disasm = buf;
			}
			char *res = r_asm_parse_filter (core->rasm, ds->vat, core->flags, ds->hint, disasm);
			if (res) {
				r_anal_op_set_mnemonic (&asmop, 0, res);
				free (disasm);
				disasm = res;
			}
		}

		pj_o (pj);
		pj_kn (pj, "addr", at);
		if (ds->hint && ds->hint->immbase) {
			pj_ki (pj, "immbase", ds->hint->immbase);
			pj_ki (pj, "nword", ds->hint->nword);
		}
		if (ds->analop.ptr != UT64_MAX) {
			pj_kn (pj, "ptr", ds->analop.ptr);
		}
		if (ds->analop.val != UT64_MAX) {
			pj_kn (pj, "val", ds->analop.val);
		}
		if (ds->analop.vliw < 0 && r_strbuf_length (&ds->analop.opex)) {
			pj_k (pj, "opex");
			pj_j (pj, r_strbuf_get (&ds->analop.opex));
		}
		pj_k (pj, "esil"); // split key and value to allow empty strings
		pj_s (pj, R_STRBUF_SAFEGET (&ds->analop.esil));
		pj_ki (pj, "refptr", ds->analop.refptr);
		pj_kn (pj, "fcn_addr", f ? f->addr : 0);
		pj_kn (pj, "fcn_last", f ? r_anal_function_max_addr (f) - ds->oplen : 0);
		pj_ki (pj, "size", ds->analop.size);
		pj_ks (pj, "opcode", opstr);
		pj_ks (pj, "disasm", disasm);
		free (disasm);
		{
			char *hex = r_hex_bin2strdup (asmop.bytes, asmop.size);
			pj_ks (pj, "bytes", hex);
			free (hex);
		}
		pj_ks (pj, "family", r_anal_op_family_tostring (ds->analop.family));
		pj_ks (pj, "type", r_anal_optype_tostring (ds->analop.type));
		// indicate a relocated address
		RBinReloc *rel = r_core_getreloc (core, ds->at, ds->analop.size);
		// reloc is true if address in reloc table
		pj_kb (pj, "reloc", rel);
		// wanted the numerical values of the type information
		pj_kn (pj, "type_num", (ut64)(ds->analop.type & UT64_MAX));
		pj_kn (pj, "type2_num", (ut64)(ds->analop.type2 & UT64_MAX));
		// addr addrline info here
		{
			const RBinAddrline *al = r_bin_addrline_get (core->bin, at);
			if (al) {
				pj_ko (pj, "addrline");
				pj_ks (pj, "file", r_bin_addrline_str (core->bin, al->file));
				pj_kn (pj, "line", al->line);
				pj_end (pj);
			}
		}
		// handle switch statements
		if (ds->analop.switch_op && r_list_length (ds->analop.switch_op->cases) > 0) {
			// XXX - the java caseop will still be reported in the assembly,
			// this is an artifact to make ensure the disassembly is properly
			// represented during the analysis
			RListIter *iter;
			RAnalCaseOp *caseop;
			pj_k (pj, "switch");
			pj_a (pj);
			r_list_foreach (ds->analop.switch_op->cases, iter, caseop ) {
				pj_o (pj);
				pj_kn (pj, "addr", caseop->addr);
				pj_kN (pj, "value", (st64) caseop->value);
				pj_kn (pj, "jump", caseop->jump);
				pj_end (pj);
			}
			pj_end (pj);
		}
		if (ds->analop.jump != UT64_MAX ) {
			pj_kn (pj, "jump", ds->analop.jump);
			if (ds->analop.fail != UT64_MAX) {
				pj_kn (pj, "fail", ds->analop.fail);
			}
		}
		json_flags_comment_refs (core, pj, at);

		pj_end (pj);
		i += ds->oplen + asmop.payload + (ds->asmop.payload % ds->core->rasm->dataalign); // bytes
		k += ds->oplen + asmop.payload + (ds->asmop.payload % ds->core->rasm->dataalign); // delta from addr
		j++; // instructions
		line++;

		end_nbopcodes = dis_opcodes == 1 && nb_opcodes > 0 && line>=nb_opcodes;
		end_nbbytes = dis_opcodes == 0 && nb_bytes > 0 && i>=nb_bytes;
		end_pdu_condition = (!strncmp (pdu_condition_opcode, opstr, opcode_len)
					&& (opstr[opcode_len] == ' '
						|| !opstr[opcode_len]));
		result = true;
		r_anal_op_fini (&asmop);
		if (end_nbopcodes || end_nbbytes || end_pdu_condition) {
			free (opstr);
			break;
		}
		free (opstr);
	}

	r_cons_break_pop (core->cons);
	r_anal_op_fini (&ds->analop);
	core->addr = old_offset;
	ds_free (ds);
	r_core_seek_arch_bits (core, old_offset);
	if (!result) {
		pj_o (pj);
		pj_end (pj);
		result = true;
	}
	return result;
}

R_API int r_core_print_disasm_all(RCore *core, ut64 addr, int l, int len, int mode) {
	const bool scr_color = r_config_get_i (core->config, "scr.color") > 0;
	int i, ret, count = 0;
	ut8 *buf = core->block;
	if (l < 1) {
		l = len;
	}
	RDisasmState *ds = ds_init (core, false);
	if (l > core->blocksize || addr != core->addr) {
		buf = malloc (l + 1);
		if (!buf) {
			ds_free (ds);
			return 0;
		}
		r_io_read_at (core->io, addr, buf, l);
	}
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	int minopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
	int opalign = r_arch_info (core->anal->arch, R_ARCH_INFO_CODE_ALIGN);
	r_cons_break_push (core->cons, NULL, NULL);
	for (i = 0; i < l; i += minopsz) {
		RAnalOp asmop;
		ds->at = addr + i;
		if (opalign > 1) {
			// skip unaligned addresses
			if ((ds->at % opalign)) {
				i += (ds->at % opalign) - minopsz;
				continue;
			}
		}
		ds->vat = r_core_pava (core, ds->at);
		r_asm_set_pc (core->rasm, ds->vat);
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		ret = r_asm_disassemble (core->rasm, &asmop, buf + i, l - i);
		if (ret < 1) {
			const char *invcolor = ds->color_mnemonics? r_print_color_op_type (core->print, R_ANAL_OP_TYPE_ILL): Color_RESET;
			ret = asmop.size;
			switch (mode) {
			case 'j':
			case '=':
				break;
			case 'i':
				if (scr_color) {
					r_cons_printf (core->cons, "%sinvalid%s\n", invcolor, Color_RESET);
				} else {
					r_cons_printf (core->cons, "invalid\n");
				}
				break;
			default:
				if (scr_color) {
					r_cons_printf (core->cons, "0x%08"PFMT64x" %sinvalid%s\n",
							ds->vat, invcolor, Color_RESET);
				} else {
					r_cons_printf (core->cons, "0x%08"PFMT64x" invalid\n", ds->vat);
				}
				break;
			}
		} else {
			count ++;
			switch (mode) {
			case 'i':
				{
					char *res = r_asm_parse_filter (core->rasm, ds->vat, core->flags, ds->hint, asmop.mnemonic);

					if (scr_color) {
						RAnalOp aop;
						RAnalFunction *f = fcnIn (ds, ds->vat, R_ANAL_FCN_TYPE_NULL);
						r_anal_op_init (&aop);
						r_anal_op (core->anal, &aop, addr, buf + i, l - i, R_ARCH_OP_MASK_BASIC);
						char *buf_asm = r_print_colorize_opcode_scoped (core->print, res? res: asmop.mnemonic,
							core->cons->context->pal.reg, core->cons->context->pal.num, false, f? f->addr: 0, &ds->immediate_colors);
						if (buf_asm) {
							const char *opcolor = ds->color_mnemonics? r_print_color_op_type (core->print, aop.type): Color_RESET;
							r_cons_printf (core->cons, "%s%s\n", opcolor, buf_asm);
							free (buf_asm);
						}
						r_anal_op_fini (&aop);
					} else {
						r_cons_println (core->cons, asmop.mnemonic);
					}
					free (res);
				}
				break;
			case '=':
				if (i < 28) {
					char *str = r_str_newf ("0x%08"PFMT64x" %60s  %s\n", ds->vat, "", asmop.mnemonic);
					char *sp = strchr (str, ' ');
					if (sp) {
						char *end = sp + 60 + 1;
						char *src = r_hex_bin2strdup (asmop.bytes, asmop.size);
						char *dst = sp + 1 + (i * 2);
						int len = strlen (src);
						if (dst < end) {
							if (dst + len >= end) {
								len = end - dst;
								dst[len] = '.';
							}
							memcpy (dst, src, len);
						}
						free (src);
					}
					r_cons_print (core->cons, str);
					free (str);
				}
				break;
			case 'j': {
				char *op_hex = r_hex_bin2strdup (asmop.bytes, asmop.size);
				pj_o (pj);
				pj_kn (pj, "addr", addr + i);
				pj_ks (pj, "bytes", op_hex);
				pj_ks (pj, "inst", asmop.mnemonic);
				pj_end (pj);
				free (op_hex);
				break;
			}
			default: {
				char *op_hex = r_hex_bin2strdup (asmop.bytes, asmop.size);
				r_cons_printf (core->cons, "0x%08"PFMT64x" %20s  %s\n",
						addr + i, op_hex,
						asmop.mnemonic);
				free (op_hex);
			}
			}
		}
		r_anal_op_fini (&asmop);
	}
	r_cons_break_pop (core->cons);
	if (buf != core->block) {
		free (buf);
	}
	if (mode == 'j') {
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
	}
	ds_free (ds);
	return count;
}

R_API int r_core_disasm_pdi_with_buf(RCore *core, ut64 address, ut8 *buf, ut32 nb_opcodes, ut32 nb_bytes, int fmt) {
	if (!nb_bytes) {
		return 0;
	}
	const size_t addrbytes = buf? 1: core->io->addrbytes;
	if (!addrbytes || nb_bytes > ST32_MAX) {
		return -1;
	}
	const bool mybuf = !buf;
	if (mybuf) {
		buf = malloc (nb_bytes);
		if (!buf) {
			return -1;
		}
	}
	bool show_offset = r_config_get_b (core->config, "asm.addr");
	bool show_bytes = r_config_get_b (core->config, "asm.bytes");
	bool decode = r_config_get_b (core->config, "asm.decode");
	bool subnames = r_config_get_b (core->config, "asm.sub.names");
	bool show_color = r_config_get_i (core->config, "scr.color") > 0;
	bool color_mnemonics = r_config_get_b (core->config, "scr.color.mnemonics");
	bool asm_ucase = r_config_get_b (core->config, "asm.ucase");
	bool asm_instr = r_config_get_i (core->config, "asm.instr");
	bool esil = r_config_get_b (core->config, "asm.esil");
	bool flags = r_config_get_b (core->config, "asm.flags");
	bool asm_immtrim = r_config_get_b (core->config, "asm.imm.trim");
	int err = 0;
	const char *color_reg = R_CONS_COLOR_DEF (reg, Color_YELLOW);
	const char *color_num = R_CONS_COLOR_DEF (num, Color_CYAN);

	if (fmt == 'e') {
		show_bytes = false;
		decode = 1;
	}

	r_cons_break_push (core->cons, NULL, NULL);
	int midflags = r_config_get_i (core->config, "asm.flags.middle");
	int midbb = r_config_get_i (core->config, "asm.bbmiddle");
	bool asmmarks = r_config_get_i (core->config, "asm.marks");
	r_config_set_b (core->config, "asm.marks", false);
	RDisasmState ds = {
		.core = core,
		.cmtoken = r_config_get (core->config, "asm.cmt.token")
	};
	RAnalOp asmop = {0};
	RPrintImmColors immediate_colors = {0};
	const ut32 maxinstrsz = 32;
	const ut64 limit = 1 + (nb_bytes - 1) / addrbytes;
	bool refill = mybuf;
	ut32 available = mybuf? 0: nb_bytes;
	ut32 scan_bytes = available;
	ut64 base = 0, i = 0;
	ut32 j;
	for (j = 0; !nb_opcodes || j < nb_opcodes; j++) {
		if (base + i > UT64_MAX - address || r_cons_is_breaked (core->cons)) {
			err = 1;
			break;
		}
		const ut64 at = address + base + i;
		if (i * addrbytes >= scan_bytes) {
			if (!refill || base + i >= limit) {
				break;
			}
			const int n = r_io_nread_at (core->io, at, buf, nb_bytes);
			if (n < 1) {
				break;
			}
			available = n;
			// Refill at an instruction boundary unless this is the last chunk.
			refill = nb_opcodes && available == nb_bytes && available > maxinstrsz;
			scan_bytes = refill? available - maxinstrsz: available;
			base += i;
			i = 0;
		}
		const size_t offset = addrbytes * i;
		const ut32 left = available - offset;
		ds.at = at;
		if (flags && fmt != 'e') {
			RFlagItem *item = r_flag_get_in (core->flags, at);
			if (item) {
				if (show_offset) {
					print_offset_font (core, r_config_get (core->config, "scr.font.addr"), at, 0, 0, NULL);
				}
				r_cons_printf (core->cons, "  %s:\n", item->name);
			}
		}
		if (show_offset) {
			print_offset_font (core, r_config_get (core->config, "scr.font.addr"), at, 0, 0, NULL);
		}
		ut64 meta_size = 0;
		RAnalMetaItem *meta = r_meta_get_at (core->anal, at, R_META_TYPE_ANY, &meta_size);
		if (meta) {
			switch (meta->type) {
			case R_META_TYPE_DATA:
				if (meta_size && meta_size <= left && !ds_print_data_type (&ds, buf + offset, 0, meta_size)) {
					RPrint p = *core->print;
					p.flags &= ~(R_PRINT_FLAGS_HEADER | R_PRINT_FLAGS_OFFSET);
					r_print_hexdump (&p, at, buf + offset, meta_size, 16, 1, 1);
				} else {
					r_cons_newline (core->cons);
				}
				// fallthrough
			case R_META_TYPE_STRING:
			case R_META_TYPE_FORMAT:
			case R_META_TYPE_MAGIC:
				i += R_MIN (R_MAX (meta_size, 1), limit - i);
				continue;
			default:
				break;
			}
		}
		r_asm_set_pc (core->rasm, at);
		r_core_seek_arch_bits (core, at);
		r_asm_disassemble (core->rasm, &asmop, buf + offset, left);
		int ret = asmop.size;
		if (midflags || midbb) {
			ds.oplen = ret;
			const int skip_bytes_flag = midflags? handleMidFlags (core, &ds, true): 0;
			const int skip_bytes_bb = midbb? handleMidBB (core, &ds): 0;
			if (skip_bytes_flag && midflags > R_MIDFLAGS_SHOW) {
				ret = skip_bytes_flag;
			}
			if (skip_bytes_bb && skip_bytes_bb < ret) {
				ret = skip_bytes_bb;
			}
		}
		if (fmt == 'C') {
			const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, at);
			if (comment) {
				r_cons_printf (core->cons, "0x%08" PFMT64x " %s\n", at, comment);
			}
			i += R_MAX (ret, 1);
			r_anal_op_fini (&asmop);
			continue;
		}
		if (ret < 1) {
			err = 1;
			ret = 1;
			if (show_bytes) {
				r_cons_printf (core->cons, "%18s%02x  ", "", buf[offset]);
			}
			r_cons_println (core->cons, "invalid");
		} else {
			if (show_bytes && asmop.bytes) {
				char *op_hex = r_hex_bin2strdup (asmop.bytes, asmop.size);
				if (op_hex) {
					r_cons_printf (core->cons, "%20s  ", op_hex);
					free (op_hex);
				}
			}
			asmop.size = ret;
			if (!asm_instr) {
				r_cons_newline (core->cons);
			} else if (!asm_immtrim && (decode || esil)) {
				RAnalOp analop = {
					0
				};
				char *opstr = NULL;
				r_anal_op (core->anal, &analop, at, buf + offset, left, R_ARCH_OP_MASK_ALL);
				char *tmpopstr = r_anal_op_tostring (core->anal, &analop);
				if (fmt == 'e') { // pie
					const char *esil = R_STRBUF_SAFEGET (&analop.esil);
					r_cons_println (core->cons, esil);
				} else {
					if (decode) {
						opstr = tmpopstr? tmpopstr: asmop.mnemonic;
					} else if (esil) {
						opstr = (R_STRBUF_SAFEGET (&analop.esil));
					}
					if (asm_immtrim) {
						char *res = r_asm_parse_immtrim (core->rasm, opstr);
						if (res) {
							opstr = res;
						}
					}
					r_cons_println (core->cons, opstr);
				}
				free (tmpopstr);
				r_anal_op_fini (&analop);
			} else {
				char *asm_str = strdup (asmop.mnemonic);
				if (asm_ucase) {
					r_str_case (asm_str, 1);
				}
				if (asm_immtrim) {
					char *res = r_asm_parse_immtrim (core->rasm, asm_str);
					if (res) {
						free (asm_str);
						asm_str = res;
					}
				}
				if (subnames) {
					RAnalHint *hint = r_anal_hint_get (core->anal, at);
					char *res = r_asm_parse_filter (core->rasm, at, core->flags, hint, asm_str);
					if (res) {
						free (asm_str);
						asm_str = res;
					}
					r_anal_hint_free (hint);
				}
				if (show_color) {
					RAnalOp aop = { 0 };
					RAnalFunction *f = r_anal_get_fcn_in (core->anal, at, R_ANAL_FCN_TYPE_NULL);
					r_anal_op_init (&aop);
					r_anal_op (core->anal, &aop, at, buf + offset, left, R_ARCH_OP_MASK_BASIC);
					char *colored = r_print_colorize_opcode_scoped (core->print, asm_str, color_reg, color_num, false, f? f->addr: 0, &immediate_colors);
					const char *opcolor = color_mnemonics? r_print_color_op_type (core->print, aop.type): Color_RESET;
					r_cons_printf (core->cons, "%s%s"Color_RESET "\n", opcolor, colored? colored: asm_str);
					r_anal_op_fini (&aop);
					free (colored);
					free (asm_str);
				} else {
					r_cons_println (core->cons, asm_str);
					free (asm_str);
				}
			}
		}
		r_anal_op_fini (&asmop);
		i += ret;
	}
	r_anal_op_fini (&asmop);
	if (mybuf) {
		free (buf);
	}
	ht_uu_free (immediate_colors.assignments);
	r_config_set_b (core->config, "asm.marks", asmmarks);
	r_cons_break_pop (core->cons);
	r_core_seek_arch_bits (core, core->addr);
	return err;
}

R_API int r_core_disasm_pdi(RCore *core, int nb_opcodes, int nb_bytes, int fmt) {
	const ut64 ocore_offset = core->addr;
	int ret = -1;
	if (handle_backwards_disasm(core, &nb_opcodes, &nb_bytes)) {
		ret = r_core_disasm_pdi_with_buf (core, core->addr, NULL, nb_opcodes, nb_bytes, fmt);
	}
	r_core_seek (core, ocore_offset, true);
	r_core_seek_arch_bits (core, ocore_offset);
	return ret;
}

static bool read_ahead(RIO *io, ut8 **buf, size_t *buf_sz, ut64 address, size_t offset_into_buf, size_t bytes_to_read) {
	size_t needed_sz;
	// the block is handed to the disassembler with an int length
	if (r_add_overflow (offset_into_buf, bytes_to_read, &needed_sz) || needed_sz > ST32_MAX) {
		R_LOG_ERROR ("Cannot read that much!");
		return false;
	}
	if (needed_sz > *buf_sz) {
		// a single read can be larger than the whole buffer
		const size_t new_sz = R_MAX (*buf_sz * 2, needed_sz);
		ut8 *tmp = realloc (*buf, new_sz);
		if (!tmp) {
			return false;
		}
		*buf_sz = new_sz;
		*buf = tmp;
	}
	return r_io_read_at (io, address, *buf + offset_into_buf, bytes_to_read);
}

static RRegItem *pde_refresh_pc(RCore *core, RReg **reg, RRegItem *pc) {
	r_unref (pc);
	*reg = core->anal->reg;
	return r_reg_get (*reg, "PC", R_REG_TYPE_ALL);
}

R_API int r_core_disasm_pde(RCore *core, int nb_opcodes, int mode) {
	// R2R db/cmd/cmd_pde
	if (nb_opcodes < 1) {
		return 0;
	}
	RReg *reg;
	RRegItem *pc = pde_refresh_pc (core, &reg, NULL);
	if (!pc) {
		return -1;
	}
	PJ *pj = NULL;
	if (mode == R_MODE_JSON) {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	REsil *esil = core->anal->esil;
	RConfigHold *chold = r_config_hold_new (core->config);
	r_config_hold (chold, "io.cache", "asm.lines", NULL);
	r_config_set_b (core->config, "io.cache", true);
	r_config_set_b (core->config, "asm.lines", false);
	r_io_cache_push (core->io);
	const char *strip = r_config_get (core->config, "asm.strip");
	const int max_op_size = r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE);
	int min_op_size = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
	min_op_size = min_op_size > 0 ? min_op_size : 1;
	const ut64 read_len = max_op_size > 0 ? max_op_size : 32;
	size_t buf_sz = 0x100, block_sz = 0, block_instr = 0;
	ut64 pcv = r_reg_get_value (reg, pc);
	ut64 block_start = pcv;
	size_t i = 0;
	ut8 *buf = malloc (buf_sz);
	if (pcv == 0) {
		const RList *entries = r_bin_get_entries (core->bin);
		if (entries && !r_list_empty (entries)) {
			RBinAddr *entry = (RBinAddr *)r_list_get_n (entries, 0);
			RBinInfo *info = r_bin_get_info (core->bin);
			block_start = (info && info->has_va)? entry->vaddr: entry->paddr;
			pcv = block_start;
			r_reg_set_value (reg, pc, pcv);
			r_core_cmd0 (core, ".dr*");
		}
	}
	r_reg_arena_push (reg);
	if (!buf) {
		goto leave;
	}
	for (i = 0; i < nb_opcodes; i++) {
		const ut64 op_addr = pcv;
		if (!read_ahead (core->io, &buf, &buf_sz, op_addr, block_sz, read_len)) {
			break;
		}
		RAnalOp op;
		int ret = r_anal_op (core->anal, &op, op_addr, buf + block_sz, read_len, R_ARCH_OP_MASK_ESIL);
		const bool invalid_instr = ret < 1 || op.size < 1 || op.type == R_ANAL_OP_TYPE_ILL;
		// the block must hold every byte of the instructions it counts
		if (!invalid_instr && op.size > read_len && !read_ahead (core->io, &buf, &buf_sz, op_addr, block_sz, op.size)) {
			r_anal_op_fini (&op);
			break;
		}
		bool end_of_block = false;
		switch (op.type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_HINT_MASK) {
		case R_ANAL_OP_TYPE_JMP:
		case R_ANAL_OP_TYPE_UJMP:
		case R_ANAL_OP_TYPE_CALL:
		case R_ANAL_OP_TYPE_UCALL:
		case R_ANAL_OP_TYPE_RET:
			end_of_block = true;
			break;
		}
		if (R_STR_ISNOTEMPTY (strip) && strstr (strip, r_anal_optype_tostring (op.type))) {
			i--;
		} else {
			block_sz += invalid_instr? min_op_size: op.size;
			if (invalid_instr || (i + 1 >= nb_opcodes)) {
				end_of_block = true;
			}
			block_instr++;
		}
		if (end_of_block) {
			if (block_instr) {
				switch (mode) {
				case R_MODE_JSON:
					r_core_print_disasm_json_ipi (core, block_start, buf, block_sz, block_instr, pj, NULL);
					break;
				case R_MODE_SIMPLE:
					r_core_disasm_pdi_with_buf (core, block_start, buf, -1, block_sz, 0);
					break;
				case R_MODE_SIMPLEST:
					r_core_print_disasm_instructions_with_buf (core, block_start, buf, block_sz, block_instr);
					break;
				default:
					// ok
					r_core_print_disasm (core, block_start, buf, block_sz, block_instr, 0, NULL, false, false, NULL, NULL);
					break;
				}
			}
			block_sz = 0;
			block_instr = 0;
		}
		if (invalid_instr) {
			break;
		}
		pc = pde_refresh_pc (core, &reg, pc);
		if (!pc) {
			r_anal_op_fini (&op);
			break;
		}
		r_esil_set_pc (core->anal->esil, op_addr);
		pcv = op_addr + op.size;
		r_reg_set_value (reg, pc, pcv);
		const char *e = r_strbuf_get (&op.esil);
		if (R_STR_ISNOTEMPTY (e)) {
			r_esil_parse (esil, e);
			pc = pde_refresh_pc (core, &reg, pc);
			if (!pc) {
				r_anal_op_fini (&op);
				break;
			}
			pcv = r_reg_get_value (reg, pc);
		}
		r_anal_op_fini (&op);

		if (end_of_block) {
			block_start = pcv;
			r_core_seek_arch_bits (core, block_start);
			pc = pde_refresh_pc (core, &reg, pc);
			if (!pc) {
				break;
			}
			r_reg_set_value (reg, pc, pcv);
		}
	}
	if (mode == R_MODE_JSON) {
		pj_end (pj);
		r_cons_print (core->cons, pj_string (pj));
		pj_free (pj);
	}
leave:
	free (buf);
	r_unref (pc);
	r_reg_arena_pop (reg);
	r_io_cache_pop (core->io);
	r_config_hold_restore (chold);
	r_config_hold_free (chold);
	return i;
}
