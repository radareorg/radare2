/* radare - LGPL - Copyright 2025 - pancake */

#include "visual_modes.h"

static const char back_button[] = "[q] Back <-";

typedef enum {
	MATRIX_FLAGS, MATRIX_SPACES, MATRIX_FUNCTIONS, MATRIX_SYMBOLS,
	MATRIX_IMPORTS, MATRIX_COMMENTS, MATRIX_SECTIONS
} MatrixCategory;

static const char *const categories[] = {
	"flags", "flagspaces", "functions", "symbols", "imports", "comments", "sections"
};

typedef struct {
	const char *name;
	ut64 addr;
} MatrixItem;

R_VEC_TYPE (RVecMatrixItem, MatrixItem);

typedef struct {
	RCore *core;
	RConsCanvas *can;
	int cols, box_h, w, h;
	int level;
	int selection[3];
	st64 scroll[3];
	MatrixCategory category;
	RVecMatrixItem items;
	int count;
	size_t totals[R_ARRAY_SIZE (categories)];
	bool dragging_bar;
	bool disassembly;
	ut64 selected_addr;
	ut64 original_addr;
	char *selected_flagspace;
	char *filter[3];
} RVMatrix;

static st64 max_scroll(RVMatrix *rvm) {
	st64 rows = ((st64)rvm->count + rvm->cols - 1) / rvm->cols;
	return R_MAX (0, rows * rvm->box_h - (rvm->h - 1));
}

static int box_width(RVMatrix *rvm) {
	return R_MAX (1, (rvm->w - 3) / rvm->cols - 1);
}

static bool add_item(RVMatrix *rvm, const char *name, ut64 addr) {
	const char *filter = rvm->filter[rvm->level];
	if (!name || (filter && !r_str_casestr (name, filter))) {
		return true;
	}
	MatrixItem *item = RVecMatrixItem_emplace_back (&rvm->items);
	if (!item) {
		return false;
	}
	if (rvm->level == 1 && rvm->category == MATRIX_IMPORTS) {
		addr = r_core_bin_impaddr (rvm->core->bin, rvm->core->io->va, name);
	}
	item->name = name;
	item->addr = addr;
	return RVecMatrixItem_length (&rvm->items) < INT_MAX;
}

static bool add_flag(RFlagItem *flag, void *user) {
	return add_item (user, flag->name, flag->addr);
}

static void collect_binary_items(RVMatrix *rvm) {
	RBin *bin = rvm->core->bin;
	if (rvm->category == MATRIX_SYMBOLS) {
		RBinSymbol *sym;
		RVecRBinSymbol *symbols = r_bin_get_symbols_vec (bin);
		if (symbols) {
			R_VEC_FOREACH (symbols, sym) {
				if (!add_item (rvm, r_bin_name_tostring (sym->name), sym->vaddr)) {
					break;
				}
			}
		}
	} else if (rvm->category == MATRIX_IMPORTS) {
		RBinImport *imp;
		RVecRBinImport *imports = r_bin_get_imports_vec (bin);
		if (imports) {
			R_VEC_FOREACH (imports, imp) {
				const char *name = r_bin_name_tostring (imp->name);
				if (!add_item (rvm, name, UT64_MAX)) {
					break;
				}
			}
		}
	} else {
		RBinSection *section;
		RVecRBinSection *sections = r_bin_get_sections_vec (bin);
		if (sections) {
			R_VEC_FOREACH (sections, section) {
				if (!add_item (rvm, section->name, section->vaddr)) {
					break;
				}
			}
		}
	}
}

static void collect_categories(RVMatrix *rvm) {
	RCore *core = rvm->core;
	RVecRBinSymbol *symbols = r_bin_get_symbols_vec (core->bin);
	RVecRBinImport *imports = r_bin_get_imports_vec (core->bin);
	RVecRBinSection *sections = r_bin_get_sections_vec (core->bin);
	rvm->totals[MATRIX_FLAGS] = r_flag_count (core->flags, NULL);
	rvm->totals[MATRIX_SPACES] = core->flags->spaces.spaces->size;
	rvm->totals[MATRIX_FUNCTIONS] = r_list_length (core->anal->fcns);
	rvm->totals[MATRIX_SYMBOLS] = symbols? RVecRBinSymbol_length (symbols): 0;
	rvm->totals[MATRIX_IMPORTS] = imports? RVecRBinImport_length (imports): 0;
	rvm->totals[MATRIX_SECTIONS] = sections? RVecRBinSection_length (sections): 0;
	rvm->totals[MATRIX_COMMENTS] = 0;
	RIntervalTreeIter it;
	RAnalMetaItem *item;
	r_interval_tree_foreach (&core->anal->meta, it, item) {
		if (item->type == R_META_TYPE_COMMENT && item->str) {
			rvm->totals[MATRIX_COMMENTS]++;
		}
	}
	int i;
	for (i = 0; i < R_ARRAY_SIZE (categories); i++) {
		add_item (rvm, categories[i], i);
	}
}

static void collect_items(RVMatrix *rvm) {
	RCore *core = rvm->core;
	if (!rvm->level) {
		collect_categories (rvm);
		return;
	}
	if (rvm->selected_flagspace) {
		RSpace *space = r_flag_space_get (core->flags, rvm->selected_flagspace);
		if (space) {
			r_flag_foreach_space (core->flags, space, add_flag, rvm);
		}
		return;
	}
	switch (rvm->category) {
	case MATRIX_FLAGS:
		r_flag_foreach (core->flags, add_flag, rvm);
		break;
	case MATRIX_SPACES: {
		RSpaceIter *it;
		RSpace *space;
		r_flag_space_foreach (core->flags, it, space) {
			if (!add_item (rvm, space->name, 0)) {
				break;
			}
		}
		break;
	}
	case MATRIX_FUNCTIONS: {
		RListIter *iter;
		RAnalFunction *f;
		r_list_foreach (core->anal->fcns, iter, f) {
			if (!add_item (rvm, f->name, f->addr)) {
				break;
			}
		}
		break;
	}
	case MATRIX_COMMENTS: {
		RIntervalTreeIter it;
		RAnalMetaItem *item;
		r_interval_tree_foreach (&core->anal->meta, it, item) {
			if (item->type == R_META_TYPE_COMMENT && !add_item (rvm, item->str, r_interval_tree_iter_get (&it)->start)) {
				break;
			}
		}
		break;
	}
	default:
		collect_binary_items (rvm);
		break;
	}
}

static void draw_scrollbar(RVMatrix *rvm) {
	int x = rvm->w - 3;
	int h = rvm->h - 1;
	st64 bottom = max_scroll (rvm);
	int pos = bottom? 1 + (rvm->scroll[rvm->level] * (h - 3) + bottom / 2) / bottom: 1;
	int i;
	r_cons_canvas_write_at (rvm->can, "[^]", x, 0);
	for (i = 1; i < h - 1; i++) {
		r_cons_canvas_write_at (rvm->can, i == pos? "|#|": "|.|", x, i);
	}
	r_cons_canvas_write_at (rvm->can, Color_INVERT "[v]" Color_RESET, x, h - 1);
}

static void draw_item(RVMatrix *rvm, int index, int x, int y) {
	RConsCanvas *can = rvm->can;
	int width = box_width (rvm);
	bool selected = index == rvm->selection[rvm->level];
	r_cons_canvas_box (can, x, y, width, rvm->box_h, selected? Color_RED: "");
	if (selected && width > 2) {
		char *line = r_str_pad (NULL, 0, '#', width - 2);
		r_cons_canvas_write_at (can, line, x + 1, y);
		free (line);
	}
	if (width <= 4) {
		return;
	}
	MatrixItem *item = RVecMatrixItem_at (&rvm->items, index);
	char label[256];
	int len = R_MIN (width - 4, (int)sizeof (label) - 1);
	if (!rvm->level) {
		size_t total = rvm->totals[item->addr];
		if (snprintf (label, len + 1, "%s (%zu)", item->name, total) > len && rvm->box_h >= 4) {
			snprintf (label, len + 1, "%s", item->name);
			r_cons_canvas_write_at (can, label, x + 2, y + 1);
			y++;
			snprintf (label, len + 1, "%zu", total);
		}
		r_cons_canvas_write_at (can, label, x + 2, y + 1);
		return;
	}
	if (rvm->level == 1 && rvm->category == MATRIX_SPACES) {
		int count = r_flag_space_count (rvm->core->flags, item->name);
		snprintf (label, len + 1, "%s (%d flags)", item->name, count);
		r_cons_canvas_write_at (can, label, x + 2, y + 1);
		return;
	}
	if (rvm->box_h >= 4) {
		if (item->addr == UT64_MAX) {
			snprintf (label, len + 1, "unresolved");
		} else {
			snprintf (label, len + 1, "0x%" PFMT64x, item->addr);
		}
		r_cons_canvas_write_at (can, label, x + 2, y + 1);
		y++;
	}
	snprintf (label, len + 1, "%s", item->name);
	r_cons_canvas_write_at (can, label, x + 2, y + 1);
}

static void draw_grid(RVMatrix *rvm) {
	if (!rvm->count) {
		RVecMatrixItem_clear (&rvm->items);
		collect_items (rvm);
		rvm->count = RVecMatrixItem_length (&rvm->items);
	}
	int level = rvm->level;
	if (!rvm->count) {
		const char *msg = rvm->filter[level]? "No matches (f to edit, F to clear)": "No entries (q to go back)";
		r_cons_canvas_write_at (rvm->can, msg, 2, 1);
		return;
	}
	int last = rvm->count - 1;
	st64 bottom = max_scroll (rvm);
	rvm->selection[level] = R_MIN (rvm->selection[level], last);
	rvm->scroll[level] = R_CLAMP (rvm->scroll[level], 0, bottom);
	int i, first = rvm->scroll[level] / rvm->box_h * rvm->cols;
	for (i = first; i < rvm->count; i++) {
		int y = (st64)(i / rvm->cols) * rvm->box_h - rvm->scroll[level];
		if (y >= rvm->h - 1) {
			break;
		}
		draw_item (rvm, i, i % rvm->cols * (box_width (rvm) + 1), y);
	}
	draw_scrollbar (rvm);
}

static void draw_disassembly(RVMatrix *rvm) {
	int w = rvm->can->w;
	int h = rvm->can->h;
	r_cons_canvas_box (rvm->can, 0, 0, w, h, Color_YELLOW);
	char title[64];
	snprintf (title, R_MIN (sizeof (title), w - 3), " Disassembly at 0x%" PFMT64x " ", rvm->selected_addr);
	r_cons_canvas_write_at (rvm->can, title, 2, 0);
	char cmd[32];
	snprintf (cmd, sizeof (cmd), "pd %d", h - 2);
	char *disasm = r_core_cmd_str_at (rvm->core, rvm->selected_addr, cmd);
	if (disasm) {
		char *body = r_str_ansi_crop (disasm, 0, 0, w - 2, h - 2);
		if (body) {
			r_cons_canvas_write_at (rvm->can, body, 1, 1);
			free (body);
		}
		free (disasm);
	}
}

static int back_column(RVMatrix *rvm) {
	int width = sizeof (back_button) - 1;
	return R_MAX (0, rvm->w - width - 1);
}

static const char *filter_button(RVMatrix *rvm) {
	if (rvm->disassembly || back_column (rvm) < 22) {
		return "";
	}
	return rvm->filter[rvm->level]? "[F] Clear  ": "[f] Filter  ";
}

static void print_matrix(RVMatrix *rvm, const char *body) {
	RCore *core = rvm->core;
	RCons *cons = core->cons;
	RStrBuf bar;
	r_strbuf_init (&bar);
	if (rvm->disassembly) {
		r_strbuf_appendf (&bar, "0x%" PFMT64x, rvm->selected_addr);
	} else if (!rvm->level) {
		const MatrixItem *item = RVecMatrixItem_at (&rvm->items, rvm->selection[0]);
		r_strbuf_append (&bar, item? item->name: "No matches");
	} else {
		const char *name = rvm->selected_flagspace? rvm->selected_flagspace: categories[rvm->category];
		int current = rvm->count? rvm->selection[rvm->level] + 1: 0;
		r_strbuf_appendf (&bar, "%s %d/%d", name, current, rvm->count);
	}
	const char *filter = rvm->filter[rvm->level];
	if (filter && !rvm->disassembly) {
		r_strbuf_appendf (&bar, " [filter: %s]", filter);
	}
	r_strbuf_appendf (&bar, " | 0x%08" PFMT64x " Level:%d Cols:%d %s",
		core->addr, rvm->disassembly? 2: rvm->level, rvm->cols, core->print->cur_enabled? "CURSOR": "NORMAL");
	const char *button = filter_button (rvm);
	int col = back_column (rvm) - strlen (button);
	char *text = col > 1? r_str_ansi_crop (r_strbuf_get (&bar), 0, 0, col - 1, 1): NULL;
	int pad = col - (text? r_str_display_width (text): 0);
	r_cons_clear00 (cons);
	r_cons_printf (cons, "%s%*s%s%.*s\n%s\n", r_str_get (text), pad, "", button, rvm->w - 1, back_button, body);
	r_cons_visual_flush (cons);
	free (text);
	r_strbuf_fini (&bar);
}

static void vmatrix_refresh(void *user) {
	RVMatrix *rvm = user;
	RCons *cons = rvm->core->cons;
	int h, w = r_cons_get_size (cons, &h);
	rvm->w = R_MIN (w, 10000);
	rvm->h = R_MIN (h, 10000);
	if (rvm->w < 7 || rvm->h < 5) {
		return;
	}
	RConsCanvas *can = r_cons_canvas_new (cons, rvm->w, rvm->h - 1, -2);
	if (!can) {
		return;
	}
	r_cons_canvas_fill (can, 0, 0, rvm->w, rvm->h - 1, ' ');
	can->linemode = r_config_get_i (rvm->core->config, "graph.linemode");
	can->color = r_config_get_i (rvm->core->config, "scr.color");
	rvm->can = can;
	if (rvm->disassembly) {
		draw_disassembly (rvm);
	} else {
		draw_grid (rvm);
	}
	char *body = r_cons_canvas_tostring (can);
	r_cons_canvas_free (can);
	rvm->can = NULL;
	if (body) {
		print_matrix (rvm, body);
		free (body);
	}
}

static void vmatrix_show_help(RCore *core) {
	const char *help_text =
		"Visual Matrix Mode Help\n"
		"======================\n\n"
		"Navigation:\n"
		"  h/l       - Move left/right\n"
		"  j/k       - Move down/up one row\n"
		"  J/K       - Page down/up\n"
		"  g/G       - Go to top/bottom\n"
		"  Tab/Z     - Next/previous item\n\n"
		"Level Navigation:\n"
		"  d/Enter   - Go down one level (activate selected item)\n"
		"  u         - Go up one level\n"
		"  q         - Quit or go up one level\n\n"
		"Layout Control:\n"
		"  1-9       - Set number of columns (1-9)\n"
		"  [/]       - Decrease/increase columns\n"
		"  +/-       - Decrease/increase box height\n\n"
		"Mouse Controls:\n"
		"  Left click - Open item\n"
		"  [q] Back <- - Go back or quit\n"
		"  Scrollbar - Click or drag to scroll\n\n"
		"Special Commands:\n"
		"  :         - Run r2 command\n"
		"  !         - Open panels mode\n"
		"  /         - Set highlight from clipboard\n"
		"  f/|       - Filter this grid by name (case-insensitive)\n"
		"  F         - Clear this grid's filter\n"
		"  .         - Go back to original address (level 2)\n"
		"  _         - Search flags and comments in the HUD\n"
		"  ?         - Show this help\n\n";
	r_cons_less_str (core->cons, help_text, NULL);
}

static void open_disassembly(RVMatrix *rvm, ut64 addr) {
	rvm->selected_addr = addr;
	rvm->original_addr = addr;
	rvm->disassembly = true;
	rvm->count = 0;
}

static void activate_item(RVMatrix *rvm) {
	if (!rvm->count) {
		return;
	}
	MatrixItem *item = RVecMatrixItem_at (&rvm->items, rvm->selection[rvm->level]);
	if (!rvm->level) {
		if (rvm->category != item->addr) {
			rvm->selection[1] = 0;
			rvm->scroll[1] = 0;
			R_FREE (rvm->filter[1]);
		}
		rvm->count = 0;
		rvm->category = (MatrixCategory)item->addr;
		rvm->level = 1;
		return;
	}
	if (rvm->level == 1 && rvm->category == MATRIX_SPACES) {
		rvm->selected_flagspace = strdup (item->name);
		if (!rvm->selected_flagspace) {
			return;
		}
		rvm->selection[2] = 0;
		rvm->scroll[2] = 0;
		R_FREE (rvm->filter[2]);
		rvm->count = 0;
		rvm->level = 2;
	} else if (item->addr != UT64_MAX) {
		open_disassembly (rvm, item->addr);
	}
}

static void go_back(RVMatrix *rvm) {
	if (rvm->disassembly) {
		rvm->disassembly = false;
	} else if (rvm->level) {
		R_FREE (rvm->selected_flagspace);
		rvm->count = 0;
		rvm->level--;
	}
}

static void scroll_to_pointer(RVMatrix *rvm, int y) {
	int track = rvm->h - 4;
	if (!rvm->count || track <= 0) {
		return;
	}
	int level = rvm->level;
	int pos = R_CLAMP (y - 1, 0, track);
	st64 offset = pos * max_scroll (rvm) / track;
	rvm->scroll[level] = offset;
	int col = rvm->selection[level] % rvm->cols;
	st64 row = (offset + rvm->box_h - 1) / rvm->box_h;
	rvm->selection[level] = R_MIN (row * rvm->cols + col, rvm->count - 1);
}

static int mouse_key(RVMatrix *rvm, int ch) {
	RCons *cons = rvm->core->cons;
	int notch = r_config_get_i (rvm->core->config, "scr.notch");
	int x, y;
	if (cons->dragging) {
		x = cons->drag_x - 1;
		y = cons->drag_y - notch - 2;
		if (!cons->drag_event && !ch) {
			rvm->dragging_bar = rvm->count && x >= rvm->w - 3 && y >= 0;
		}
		if (rvm->dragging_bar) {
			scroll_to_pointer (rvm, y);
			return 0;
		}
		return ch;
	}
	rvm->dragging_bar = false;
	if (!r_cons_get_click (cons, &x, &y)) {
		return ch;
	}
	x--;
	y -= notch + 2;
	if (x < 0 || x >= rvm->w || y >= rvm->h - 1) {
		return 0;
	}
	if (y == -1) {
		int back = back_column (rvm);
		if (x >= back) {
			return 'q';
		}
		const char *button = filter_button (rvm);
		if (*button && x >= back - (int)strlen (button)) {
			return rvm->filter[rvm->level]? 'F': 'f';
		}
		return 'u';
	}
	if (y < 0 || !rvm->count) {
		return 0;
	}
	if (x >= rvm->w - 3) {
		scroll_to_pointer (rvm, y);
		return 0;
	}
	int stride = box_width (rvm) + 1;
	int col = x / stride;
	st64 row = (y + rvm->scroll[rvm->level]) / rvm->box_h;
	st64 index = row * rvm->cols + col;
	if (x % stride == stride - 1 || col >= rvm->cols || index >= rvm->count) {
		return 0;
	}
	rvm->selection[rvm->level] = index;
	return 'd';
}

static void move_selection(RVMatrix *rvm, int ch) {
	if (!rvm->count || ch == '.') {
		return;
	}
	int level = rvm->level;
	int last = rvm->count - 1;
	st64 next = rvm->selection[level];
	int height = rvm->h - 1;
	switch (ch) {
	case 'j':
	case 'k':
	case 'J':
	case 'K': {
		int rows = ch == 'j' || ch == 'k'? 1: R_MAX (1, height / rvm->box_h);
		int row = next / rvm->cols + (ch == 'j' || ch == 'J'? rows: -rows);
		row = R_CLAMP (row, 0, last / rvm->cols);
		next = (st64)row * rvm->cols + next % rvm->cols;
		break;
	}
	case 'g':
		next = 0;
		break;
	case 'G':
		next = last;
		break;
	default:
		next += ch == 'h' || ch == 'Z'? -1: 1;
		if (level && (ch == '\t' || ch == 'Z')) {
			next = (next + rvm->count) % rvm->count;
		}
		break;
	}
	rvm->selection[level] = R_CLAMP (next, 0, last);
	st64 top = (st64)(rvm->selection[level] / rvm->cols) * rvm->box_h;
	st64 min_scroll = top + R_MIN (height, rvm->box_h) - height;
	rvm->scroll[level] = R_CLAMP (rvm->scroll[level], min_scroll, top);
}

static void scroll_disassembly(RVMatrix *rvm, int ch) {
	ut64 step = ch == 'J' || ch == 'K'? 16: 4;
	switch (ch) {
	case 'g':
	case '.':
		rvm->selected_addr = rvm->original_addr;
		break;
	case 'G':
		rvm->selected_addr += 100;
		break;
	case 'j':
	case 'J':
		rvm->selected_addr += step;
		break;
	case 'k':
	case 'K':
		if (rvm->selected_addr >= step) {
			rvm->selected_addr -= step;
		}
		break;
	}
}

static void set_filter(RVMatrix *rvm, bool clear) {
	if (rvm->disassembly) {
		return;
	}
	int level = rvm->level;
	char *filter = clear? NULL: r_cons_input (rvm->core->cons, "Filter boxes: ");
	if (R_STR_ISEMPTY (filter)) {
		R_FREE (filter);
	}
	free (rvm->filter[level]);
	rvm->count = 0;
	rvm->filter[level] = filter;
	rvm->selection[level] = 0;
	rvm->scroll[level] = 0;
}

static bool handle_key(RVMatrix *rvm, int ch) {
	RCore *core = rvm->core;
	if (R_BETWEEN ('1', ch, '9')) {
		rvm->cols = ch - '0';
		return true;
	}
	if (core->cons->mouse_event || !ch) {
		ch = mouse_key (rvm, ch);
	}
	switch (ch) {
	case '[':
	case ']':
		rvm->cols += ch == '['? -1: 1;
		rvm->cols = R_CLAMP (rvm->cols, 1, 9);
		break;
	case '+':
	case '-':
		rvm->box_h += ch == '+'? 1: -1;
		rvm->box_h = R_CLAMP (rvm->box_h, 3, 10000);
		break;
	case 'j':
	case 'k':
	case 'J':
	case 'K':
	case 'g':
	case 'G':
	case '.':
	case 'h':
	case 'l':
	case '\t':
	case 'Z':
		if (rvm->disassembly) {
			scroll_disassembly (rvm, ch);
		} else {
			move_selection (rvm, ch);
		}
		break;
	case 'd':
	case '\r':
	case '\n':
		activate_item (rvm);
		break;
	case 'q':
	case 'u':
		if (!rvm->disassembly && !rvm->level && ch == 'q') {
			return false;
		}
		go_back (rvm);
		break;
	case ':':
		r_core_visual_prompt_input (core);
		rvm->count = 0;
		break;
	case '!':
		if (core->panels) {
			return false;
		}
		visual_panels_open (core);
		rvm->count = 0;
		break;
	case '/':
		r_core_cmd0 (core, "?i highlight;e scr.highlight=`yp`");
		rvm->count = 0;
		break;
	case '_':
		if (r_core_visual_hudstuff (core)) {
			open_disassembly (rvm, core->addr);
		}
		break;
	case 'f':
	case 'F':
	case '|':
		set_filter (rvm, ch == 'F');
		break;
	case '?':
		vmatrix_show_help (core);
		break;
	}
	return true;
}

R_API void r_core_visual_matrix(RCore *core) {
	R_RETURN_IF_FAIL (core);
	RVMatrix rvm = {
		.core = core,
		.cols = 4,
		.box_h = 10,
		.selected_addr = core->addr,
	};
	RCons *cons = core->cons;
	RConsEvent old_resize = cons->event_resize;
	void *old_data = cons->event_data;
	r_cons_set_raw (cons, true);
	bool mouse = cons->mouse;
	r_cons_break_push (cons, vmatrix_refresh, &rvm);
	int ch;
	do {
		r_cons_enable_mouse (cons, true);
		cons->event_resize = NULL;
		cons->event_data = &rvm;
		cons->event_resize = vmatrix_refresh;
		vmatrix_refresh (&rvm);
		ch = r_cons_readchar (cons);
	} while (ch != -1 && handle_key (&rvm, r_cons_arrow_to_hjkl (cons, ch)));
	r_cons_break_pop (cons);
	cons->event_resize = NULL;
	cons->event_data = old_data;
	cons->event_resize = old_resize;
	r_cons_enable_mouse (cons, mouse);
	r_cons_set_raw (cons, false);
	RVecMatrixItem_fini (&rvm.items);
	free (rvm.selected_flagspace);
	int i;
	for (i = 0; i < R_ARRAY_SIZE (rvm.filter); i++) {
		free (rvm.filter[i]);
	}
}
