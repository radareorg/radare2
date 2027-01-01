/* radare2 - LGPL - Copyright 2014-2026 - pancake, vane11ope */

static void r_panels_release_edge(RPanels *panels) {
	panels->mouse_on_edge_x = false;
	panels->mouse_on_edge_y = false;
	panels->mouse_edge_grabbed = false;
	panels->mouse_orig_x = -1;
	panels->mouse_orig_y = -1;
}

static bool r_panels_drag_and_resize(RCore *core, int key) {
	RPanels *panels = core->panels;
	if (panels->mode == PANEL_MODE_ZOOM || panels->mode == PANEL_MODE_MENU) {
		r_panels_release_edge (panels);
		return false;
	}
	if (!panels->mouse_on_edge_x && !panels->mouse_on_edge_y) {
		return false;
	}
	RCons *cons = core->cons;
	if (cons->drag_event) {
		if (panels->mouse_on_edge_x) {
			if (key == 'h') {
				r_panels_update_edge_x (core, 1);
			} else if (key == 'l') {
				r_panels_update_edge_x (core, -1);
			}
		}
		if (panels->mouse_on_edge_y) {
			if (key == 'k') {
				r_panels_update_edge_y (core, 1);
			} else if (key == 'j') {
				r_panels_update_edge_y (core, -1);
			}
		}
		return true;
	}
	if (cons->dragging) {
		return true;
	}
	int x, y;
	const bool clicked = r_cons_get_click (cons, &x, &y);
	if (!cons->mouse_event) {
		r_panels_release_edge (panels);
		return false;
	}
	if (cons->drag_moved) {
		r_panels_release_edge (panels);
		return true;
	}
	if (!clicked) {
		return true;
	}
	// touch terminals like termux never report motion: tap the edge, then tap the target
	if (!panels->mouse_edge_grabbed) {
		panels->mouse_edge_grabbed = true;
		return true;
	}
	y -= r_config_get_i (core->config, "scr.notch");
	if (panels->mouse_on_edge_x) {
		r_panels_update_edge_x (core, x - 1 - panels->mouse_orig_x);
	}
	if (panels->mouse_on_edge_y) {
		r_panels_update_edge_y (core, y - 1 - panels->mouse_orig_y);
	}
	r_panels_release_edge (panels);
	return true;
}

static char *r_panels_get_word_from_canvas(RPanels *panels, int x, int y) {
	RStrBuf rsb;
	r_strbuf_init (&rsb);
	char *cs = r_cons_canvas_tostring (panels->can);
	r_strbuf_setf (&rsb, " %s", cs);
	char *R = r_str_ansi_crop (r_strbuf_get (&rsb), 0, y - 1, x + 1024, y);
	r_str_ansi_filter (R, NULL, NULL, -1);
	char *r = r_str_ansi_crop (r_strbuf_get (&rsb), x - 1, y - 1, x + 1024, y);
	r_str_ansi_filter (r, NULL, NULL, -1);
	if (R_STR_ISEMPTY (r) || *r == ' ' || *r == '\t') {
		free (r);
		free (R);
		free (cs);
		r_strbuf_fini (&rsb);
		return strdup ("");
	}
	char *pos = strstr (R, r);
	if (!pos) {
		pos = R;
	}
#define TOkENs ":=*+-/()[,] "
	const char *sp = r_str_rsep (R, pos, TOkENs);
	if (sp) {
		sp++;
	} else {
		sp = pos;
	}
	char *sp2 = (char *)r_str_sep (sp, TOkENs);
	if (sp2) {
		*sp2 = 0;
	}
	char *res = strdup (sp);
	free (r);
	free (R);
	free (cs);
	r_strbuf_fini (&rsb);
	return res;
}

static int r_panels_menu_bar_index(RPanels *panels, int x) {
	RPanelsMenuItem *root = panels->panels_menu->root;
	// The first four cells contain the leading space and [M].
	if (x < 5) {
		return x >= 2? root->selectedIndex: -1;
	}
	int first, last, i;
	r_panels_menu_bar_range (root, root->selectedIndex, panels->can->w - 4, &first, &last);
	x -= 5;
	if (first > 0) {
		if (x < 2) {
			return first - 1;
		}
		x -= 2;
	}
	for (i = first; i <= last; i++) {
		x -= strlen (root->sub[i]->name) + 2;
		if (x < 0) {
			return i;
		}
	}
	return x < 2 && i < root->n_sub? i: -1;
}

static bool r_panels_handle_mouse_on_top(RCore *core, int x) {
	RPanels *panels = core->panels;
	RPanelsMenu *menu = panels->panels_menu;
	RPanelsMenuItem *root = menu->root;
	const bool in_menu = panels->mode == PANEL_MODE_MENU;
	if ((in_menu? panels->frame_mode: panels->mode) == PANEL_MODE_WINDOW) {
		return false;
	}
	const int i = r_panels_menu_bar_index (panels, x);
	if (i < 0) {
		return false;
	}
	if (in_menu && menu->depth > 1 && root->selectedIndex == i && !r_panels_frame_menu_is_open (panels)) {
		r_panels_close_menu (core);
		return true;
	}
	r_panels_set_mode (core, PANEL_MODE_MENU);
	r_panels_clear_panels_menu (core);
	root->selectedIndex = i;
	(void)root->sub[i]->cb (core);
	return true;
}

static bool r_panels_navbar_hit(int x, int start, int width) {
	return start > 0 && x >= start && x < start + width;
}

// returns the root when index is a valid tab, closing the menu first
static RPanelsRoot *r_panels_navbar_tab_root(RCore *core, int index) {
	RPanelsRoot *root = core->panels_root;
	if (!root || index < 0 || index >= root->n_panels) {
		return NULL;
	}
	if (core->panels->mode == PANEL_MODE_MENU) {
		r_panels_close_menu (core);
	}
	return root;
}

static void r_panels_navbar_select_tab(RCore *core, int index) {
	RPanelsRoot *root = r_panels_navbar_tab_root (core, index);
	if (root && index != root->cur_panels) {
		root->cur_panels = index;
		r_panels_set_root_state (core, ROTATE);
	}
}

static bool r_panels_handle_mouse_on_tabs(RCore *core, int x, RPanelsNavLayout *layout) {
	RPanelsRoot *root = core->panels_root;
	if (r_panels_navbar_hit (x, layout->menu_x, 3)) {
		if (r_panels_tab_menu_is_open (core->panels)) {
			r_panels_close_menu (core);
		} else {
			r_panels_open_tab_menu (core);
		}
		return true;
	}
	if (r_panels_navbar_hit (x, layout->prev_tabs_x, 1)) {
		r_panels_navbar_select_tab (core, layout->prev_tab);
		return true;
	}
	if (r_panels_navbar_hit (x, layout->next_tabs_x, 1)) {
		r_panels_navbar_select_tab (core, layout->next_tab);
		return true;
	}
	int i;
	for (i = 0; root && i < root->n_panels; i++) {
		if (r_panels_navbar_hit (x, layout->tab_x[i], layout->tab_w[i])) {
			r_panels_navbar_select_tab (core, i);
			return true;
		}
	}
	return true;
}

static bool r_panels_handle_mouse_on_navbar(RCore *core, int x, int *key) {
	RPanelsNavLayout layout;
	r_strbuf_free (r_panels_navbar (core, core->panels->can->w, &layout));
	int action = 0;
	if (r_panels_navbar_hit (x, layout.undo_x, 3)) {
		action = 'u';
	} else if (r_panels_navbar_hit (x, layout.redo_x, 3)) {
		action = 'U';
	} else if (r_panels_navbar_hit (x, layout.address_x, layout.address_w)) {
		action = 'g';
	}
	if (action) {
		if (core->panels->mode == PANEL_MODE_MENU) {
			r_panels_close_menu (core);
		}
		*key = action;
		return false;
	}
	return r_panels_handle_mouse_on_tabs (core, x, &layout);
}

static bool r_panels_handle_mouse_on_menu(RCore *core, int x, int y) {
	RPanelsMenu *menu = core->panels->panels_menu;
	// mouse coordinates are 1-based terminal cells, menu positions are canvas cells
	x--;
	y--;
	while (menu->depth > 1) {
		RPanelsMenuItem *parent = menu->history[menu->depth - 1];
		const int idx = r_panels_menu_item_at (core, parent, x, y);
		if (idx == -2) {
			return true;
		}
		if (idx >= 0) {
			parent->selectedIndex = idx;
			r_panels_update_menu_contents (core, menu, parent);
			(void)(parent->sub[idx]->cb (core));
			return true;
		}
		r_panels_del_menu (core);
	}
	r_panels_close_menu (core);
	return false;
}

static int r_panels_select_mouse_panel(RCore *core, int idx) {
	RPanels *panels = core->panels;
	if (idx == -1 || idx == panels->curnode) {
		return idx;
	}
	RPanel *old = r_panels_get_cur_panel (panels);
	RPanel *cur = r_panels_get_panel (panels, idx);
	old->view->refresh = true;
	r_panels_set_cursor (core, false);
	r_panels_set_curnode (core, idx);
	cur->view->refresh = true;
	return idx;
}

enum {
	PANEL_DRAG_SCROLL_X = -2,
	PANEL_DRAG_SCROLL_Y = -3
};

static void r_panels_scrollbar_seek(RPanel *panel, const RPanelsScrollbar *bar, int position) {
	const int travel = bar->length - bar->thumb_size;
	int *scroll = bar->horizontal? &panel->view->sx: &panel->view->sy;
	*scroll = travel? (st64)R_MIN (R_MAX (position, 0), travel) * bar->max_scroll / travel: 0;
	if (!bar->horizontal) {
		panel->view->curpos = *scroll;
	}
	panel->view->refresh = true;
}

static bool r_panels_scrollbar_click(RCore *core, int idx, int x, int y) {
	if (idx < 0) {
		return false;
	}
	RPanels *panels = core->panels;
	RPanel *panel = r_panels_get_panel (panels, idx);
	int axis;
	for (axis = 0; axis < 2; axis++) {
		RPanelsScrollbar bar;
		if (!r_panels_scrollbar_layout (panel, &bar, axis)) {
			continue;
		}
		const int position = axis? x - bar.x - 1: y - bar.y - 1;
		if ((axis? y != bar.y + 1: x != bar.x + 1) || position < 0 || position >= bar.length) {
			continue;
		}
		r_panels_select_mouse_panel (core, idx);
		r_panels_set_cursor (core, false);
		r_panels_release_edge (panels);
		panels->mouse_orig_x = axis? PANEL_DRAG_SCROLL_X: PANEL_DRAG_SCROLL_Y;
		const bool on_thumb = position >= bar.thumb && position < bar.thumb + bar.thumb_size;
		panels->mouse_orig_y = on_thumb? position - bar.thumb: bar.thumb_size / 2;
		if (!on_thumb) {
			r_panels_scrollbar_seek (panel, &bar, position - panels->mouse_orig_y);
		}
		if (!core->cons->dragging) {
			r_panels_release_edge (panels);
		}
		return true;
	}
	return false;
}

static bool r_panels_scrollbar_drag(RCore *core) {
	RPanels *panels = core->panels;
	RCons *cons = core->cons;
	const bool horizontal = panels->mouse_orig_x == PANEL_DRAG_SCROLL_X;
	RPanelsScrollbar bar;
	RPanel *panel = r_panels_get_cur_panel (panels);
	if (!cons->mouse_event || panels->mode == PANEL_MODE_MENU || panels->mouse_on_edge_x || panels->mouse_on_edge_y
			|| (!horizontal && panels->mouse_orig_x != PANEL_DRAG_SCROLL_Y)
			|| !r_panels_scrollbar_layout (panel, &bar, horizontal)) {
		return false;
	}
	if (cons->drag_event) {
		const int position = horizontal? cons->drag_x - bar.x - 1
			: cons->drag_y - r_config_get_i (core->config, "scr.notch") - bar.y - 1;
		r_panels_scrollbar_seek (panel, &bar, position - panels->mouse_orig_y);
		return true;
	}
	if (!cons->dragging) {
		int x, y;
		r_cons_get_click (cons, &x, &y);
		r_panels_release_edge (panels);
		return cons->mouse_event;
	}
	return false;
}

static bool r_panels_frame_button_at(const RPanelPos *pos, int x, int y) {
	return y == pos->y + 2 && x > pos->x + 1 && x <= pos->x + 1 + strlen (PANEL_FRAME_BUTTON);
}

static bool r_panels_handle_mouse_on_title(RCore *core, int idx, int x, int y) {
	RPanels *panels = core->panels;
	if (idx == -1) {
		return false;
	}
	RPanelPos *pos = &r_panels_get_panel (panels, idx)->view->pos;
	if (y != pos->y + 2) {
		return false;
	}
	(void)r_panels_select_mouse_panel (core, idx);
	if (r_panels_frame_button_at (pos, x, y)) {
		r_panels_open_frame_menu (core);
	}
	return true;
}

static int r_panels_context_config_cb(void *user) {
	RCore *core = user;
	RPanelsMenu *menu = core->panels->panels_menu;
	RPanelsMenuItem *parent = menu->history[menu->depth - 1];
	RPanelsMenuItem *item = parent->sub[parent->selectedIndex];
	RConfigNode *node = r_config_node_get (core->config, item->args);
	if (r_config_node_is_bool (node)) {
		r_config_toggle (core->config, item->args);
	} else {
		char *value = r_panels_show_status_input (core, "New value: ");
		if (R_STR_ISNOTEMPTY (value)) {
			r_config_set (core->config, item->args, value);
		}
		free (value);
	}
	free (item->name);
	item->name = r_str_newf ("%s: %s", item->args, r_config_get (core->config, item->args));
	r_panels_set_refresh_all (core, true, false);
	r_panels_update_menu_contents (core, menu, parent);
	return 0;
}

static int r_panels_clipboard_format_cb(void *user) {
	RCore *core = user;
	RPanelsMenu *menu = core->panels->panels_menu;
	RPanelsMenuItem *parent = menu->history[menu->depth - 1];
	RPanelsMenuItem *item = parent->sub[parent->selectedIndex];
	replace_cmd (core, "Clipboard", item->args);
	r_panels_reset_scroll_pos (r_panels_get_cur_panel (core->panels));
	r_panels_close_menu (core);
	return 0;
}

static int r_panels_context_copy_cb(void *user) {
	RCore *core = user;
	RPrint *print = core->print;
	int length = print->cur_enabled && print->ocur >= 0
		? R_MIN (R_ABS ((st64)print->cur - print->ocur) + 1, INT_MAX): 1;
	r_panels_close_menu (core);
	if (!r_core_yank (core, r_panels_edit_addr (core), length)) {
		r_cons_any_key (core->cons, NULL);
	}
	r_panels_set_refresh_all (core, true, false);
	return 0;
}

static int r_panels_context_paste_cb(void *user) {
	RCore *core = user;
	r_panels_close_menu (core);
	ut64 addr = r_panels_edit_addr (core);
	if (r_panels_prepare_write (core, addr) && r_core_yank_paste (core, addr, 0)) {
		r_panels_set_refresh_all (core, true, false);
	}
	return 0;
}

static int r_panels_context_insert_cb(void *user) {
	RCore *core = user;
	r_panels_close_menu (core);
	insert_value (core, 'x');
	return 0;
}

static RPanelsMenuItem *r_panels_context_menu_new(RCore *core, RPanel *panel) {
	static const char *hex_settings[] = {
		"hex.cols", "hex.pairs", "hex.ascii", "hex.header", "hex.addr", "hex.comments", "hex.section"
	};
	static const char *disasm_settings[] = {
		"asm.bytes", "asm.addr", "asm.comments", "asm.cmt.right", "asm.pseudo", "asm.esil", "asm.emu"
	};
	static const char *other_settings[] = { "scr.color", "scr.utf8" };
	const char **settings = other_settings;
	size_t count = R_ARRAY_SIZE (other_settings);
	if (r_panels_check_panel_type (panel, "xc") || r_panels_check_panel_type (panel, "px")) {
		settings = hex_settings;
		count = R_ARRAY_SIZE (hex_settings);
	} else if (r_panels_check_panel_type (panel, "pd")) {
		settings = disasm_settings;
		count = R_ARRAY_SIZE (disasm_settings);
	}
	RPanelsMenuItem *context = r_panels_menu_item_new ("Panel settings", NULL, NULL, NULL);
	if (!panel->model->readOnly && r_panels_is_byte_hexdump (panel)) {
		r_panels_menu_item_add (context, "Copy", "Copy selected bytes to the yank clipboard", NULL, r_panels_context_copy_cb);
		r_panels_menu_item_add (context, "Paste", "Overwrite selected bytes from the yank clipboard", NULL, r_panels_context_paste_cb);
		r_panels_menu_item_add (context, "Insert", "Overwrite hex bytes or text at the selection", NULL, r_panels_context_insert_cb);
	}
	if (!panel->model->readOnly && r_panels_is_graph_panel (panel)) {
		r_panels_menu_item_add (context, "Analyze function", "Analyze the function at the current address", "af", context_analyze_cb);
		RPanelsMenuItem *item = r_panels_menu_item_add (context, "Graph options", "Change the graph display", NULL, open_menu_cb);
		if (item) {
			r_panels_graph_menu_fill (core, panel, item);
		}
		return context;
	}
	if (!panel->model->readOnly && r_panels_check_panel_type (panel, "afl")) {
		r_panels_menu_item_add (context, "Analyze program", "Analyze functions, calls and references", "aaa", context_analyze_cb);
	}
	if (!strcmp (panel->model->cmd, "y") || !strcmp (panel->model->cmd, "yx") || !strcmp (panel->model->cmd, "ys")) {
		static const char *names[] = { "Summary", "Hexdump", "String" };
		static const char *commands[] = { "y", "yx", "ys" };
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (names); i++) {
			RPanelsMenuItem *item = r_panels_menu_item_new (names[i], "Change the clipboard display format",
				commands[i], r_panels_clipboard_format_cb);
			if (!r_panels_menu_item_append (context, item)) {
				r_panels_free_menu_item (item);
				break;
			}
		}
		return context;
	}
	size_t i;
	for (i = 0; i < count; i++) {
		RConfigNode *node = r_config_node_get (core->config, settings[i]);
		char *name = r_str_newf ("%s: %s", settings[i], node->value);
		RPanelsMenuItem *item = r_panels_menu_item_new (name, node->desc, settings[i], r_panels_context_config_cb);
		free (name);
		if (!r_panels_menu_item_append (context, item)) {
			r_panels_free_menu_item (item);
			break;
		}
	}
	return context;
}

static int r_panels_hexdump_byte_at(RCore *core, RPanel *panel, int x, int y, int *hit_column) {
	RPanelPos *pos = &panel->view->pos;
	if (!r_panels_is_byte_hexdump (panel) || !panel->model->cmdStrCache
			|| x < pos->x + 3 || x >= pos->x + pos->w
			|| y < pos->y + 3 || y >= pos->y + pos->h) {
		return -1;
	}
	int row = y - pos->y - 3 + panel->view->sy;
	int column = x - pos->x - 3 + panel->view->sx;
	char *line = r_str_ansi_crop (panel->model->cmdStrCache, 0, row, INT_MAX, row + 1);
	if (!line) {
		return -1;
	}
	r_str_ansi_filter (line, NULL, NULL, -1);
	const int length = strlen (line);
	const int cols = R_MAX (core->print->cols, 2);
	int start = 0, result = -1;
	ut64 addr = panel->model->addr;
	if (core->print->flags & R_PRINT_FLAGS_OFFSET) {
		start = (core->print->flags & R_PRINT_FLAGS_SECTION)? 21: 0;
		if (start >= length || strncmp (line + start, "0x", 2)) {
			goto beach;
		}
		char *end;
		addr = strtoull (line + start, &end, 16);
		start = end - line;
	} else {
		int data_row = row - (core->print->cols >= 2 && (core->print->flags & R_PRINT_FLAGS_HEADER));
		if (data_row < 0) {
			goto beach;
		}
		addr += (ut64)data_row * (core->print->stride? core->print->stride: cols);
	}
	if (addr < panel->model->addr || addr - panel->model->addr > INT_MAX - cols) {
		goto beach;
	}
	while (start < length && (line[start] == ' ' || line[start] == '|')) {
		start++;
	}
	const int hex_start = start;
	int i;
	for (i = 0; i < cols; i++) {
		if (i && start < length && line[start] == ' ') {
			start++;
		}
		if (start + 1 >= length || !isxdigit ((ut8)line[start]) || !isxdigit ((ut8)line[start + 1])) {
			break;
		}
		if (column == start || column == start + 1) {
			*hit_column = 1;
			result = addr - panel->model->addr + i;
			goto beach;
		}
		start += 2;
	}
	if (!(core->print->flags & R_PRINT_FLAGS_NONASCII)) {
		bool compact = core->print->flags & R_PRINT_FLAGS_COMPACT;
		int padding = compact? 0: (core->print->pairs? cols / 2: cols);
		int separator = compact && core->print->col == 1 && core->print->pairs && (cols & 1)? 0: 1;
		start = hex_start + cols * 2 + padding + separator;
		if (column >= start && column < start + i && column < length) {
			*hit_column = 2;
			result = addr - panel->model->addr + column - start;
		}
	}
beach:
	free (line);
	return result;
}

static bool r_panels_select_byte(RCore *core, RPanel *panel, int x, int y, bool extend) {
	int hit_column;
	int offset = r_panels_hexdump_byte_at (core, panel, x, y, &hit_column);
	if (offset < 0) {
		return false;
	}
	if (panel->model->cache) {
		panel->model->cache = false;
		set_dcb (core, panel);
	}
	if (!extend) {
		core->print->ocur = offset;
	}
	core->print->cur_enabled = true;
	core->print->col = hit_column;
	core->print->cur = offset;
	panel->view->curpos = offset;
	panel->view->refresh = true;
	return true;
}

static bool r_panels_handle_mouse_on_panel(RCore *core, int idx, int x, int y, int *key) {
	RPanels *panels = core->panels;
	if (r_panels_select_mouse_panel (core, idx) == -1) {
		return false;
	}
	RPanel *ppos = r_panels_get_panel (panels, idx);
	const RPanelPos *pos = &ppos->view->pos;
	if (r_panels_is_byte_hexdump (ppos)) {
		r_panels_select_byte (core, ppos, x, y, false);
		return true;
	}
	// click coordinates are 1-based, skip the frame borders
	if (y <= pos->y + 1 || y >= pos->y + pos->h || x <= pos->x + 1 || x >= pos->x + pos->w) {
		return true;
	}
	char *word = r_panels_get_word_from_canvas (panels, x, y);
	if (R_STR_ISEMPTY (word)) {
		free (word);
		return true;
	}
	if (R_STR_ISNOTEMPTY (word)) {
		const ut64 addr = r_num_math (core->num, word);
		if (r_panels_check_panel_type (ppos, "afl") &&
				r_panels_check_if_addr (word, strlen (word))) {
			r_core_seek (core, addr, true);
			set_addr_by_type (core, "pd", addr);
		}
	//	r_flag_set (core->flags, "panel.addr", addr, 1);
		r_config_set (core->config, "scr.highlight", word);
		const bool zero = !addr && r_str_startswith (word, "0x0") && !word[2 + strspn (word + 2, "0")];
		if ((addr || zero) && addr != UT64_MAX) {
			r_io_sundo_push (core->io, core->addr, 0);
			r_panels_set_panel_addr (core, ppos, addr);
			r_core_seek (core, addr, true);
			r_panels_seek_all (core, addr);
			if (r_panels_check_panel_type (ppos, "pd")) {
				r_panels_reset_scroll_pos (ppos);
				ppos->view->curpos = 0;
				if (ppos->model->cache) {
					r_panels_set_cmd_str_cache (core, ppos, NULL);
				}
			}
		}
	}
	free (word);
	if (x >= ppos->view->pos.x && x < ppos->view->pos.x + 4) {
		*key = 'c';
		return false;
	}
	return true;
}

static bool r_panels_handle_mouse_press(RCore *core) {
	RPanels *panels = core->panels;
	RCons *cons = core->cons;
	if (!cons->mouse_event || !cons->dragging || cons->drag_event ||
			panels->mode == PANEL_MODE_MENU) {
		return false;
	}
	const int x = cons->drag_x;
	const int y = cons->drag_y - r_config_get_i (core->config, "scr.notch");
	if (y <= PANEL_HEADER_H || y >= panels->can->h) {
		return false;
	}
	const int idx = r_panels_get_panel_idx_in_pos (core, x, y);
	if (r_panels_scrollbar_click (core, idx, x, y)) {
		return true;
	}
	r_panels_release_edge (panels);
	if (panels->mode != PANEL_MODE_ZOOM) {
		if (idx >= 0 && r_panels_frame_button_at (&r_panels_get_panel (panels, idx)->view->pos, x, y)) {
			return true;
		}
		(void)r_panels_check_if_mouse_x_on_edge (core, x, y);
		(void)r_panels_check_if_mouse_y_on_edge (core, x, y);
	}
	if (panels->mouse_on_edge_x || panels->mouse_on_edge_y) {
		return true;
	}
	if (r_panels_select_mouse_panel (core, idx) == -1) {
		return false;
	}
	RPanel *panel = r_panels_get_cur_panel (panels);
	core->print->ocur = -1;
	r_panels_select_byte (core, panel, x, y, false);
	return true;
}

static bool r_panels_handle_mouse(RCore *core, int *key) {
	RPanels *panels = core->panels;
	RCons *cons = core->cons;
	if (key && (*key == INT8_MAX || *key == -INT8_MAX)) {
		int x, y;
		r_cons_get_click (cons, &x, &y);
		if (*key == INT8_MAX && panels->mode != PANEL_MODE_MENU && cons->mouse_event) {
			y -= r_config_get_i (core->config, "scr.notch");
			if (y > PANEL_HEADER_H && y < panels->can->h
					&& r_panels_select_mouse_panel (core, r_panels_get_panel_idx_in_pos (core, x, y)) != -1) {
				RPanel *panel = r_panels_get_cur_panel (panels);
				r_panels_release_edge (panels);
				if (!core->print->cur_enabled) {
					r_panels_select_byte (core, panel, x, y, false);
				}
				r_panels_open_popup (core, r_panels_context_menu_new (core, panel), x - 1, y - 1);
			}
		}
		return true;
	}
	if (r_panels_scrollbar_drag (core) || r_panels_drag_and_resize (core, key? *key: 0)) {
		return true;
	}
	if (cons->drag_event && panels->mode != PANEL_MODE_MENU) {
		RPanel *panel = r_panels_get_cur_panel (panels);
		if (r_panels_is_byte_hexdump (panel)) {
			if (core->print->cur_enabled && core->print->ocur >= 0) {
				r_panels_select_byte (core, panel, cons->drag_x,
					cons->drag_y - r_config_get_i (core->config, "scr.notch"), true);
				return true;
			}
			r_panels_set_cursor (core, false);
		}
	}
	if (r_panels_handle_mouse_press (core)) {
		return true;
	}
	if (key && !*key) {
		int x, y;
		if (!r_cons_get_click (core->cons, &x, &y)) {
			return false;
		}
		y -= r_config_get_i (core->config, "scr.notch");
		if (y == MENU_Y && r_panels_handle_mouse_on_top (core, x)) {
			return true;
		}
		if (y == panels->can->h && (panels->mode != PANEL_MODE_MENU || r_panels_tab_menu_is_open (panels))) {
			return r_panels_handle_mouse_on_navbar (core, x, key);
		}
		if (panels->mode == PANEL_MODE_MENU) {
			const bool same_button = r_panels_frame_menu_is_open (panels)
				&& !strcmp (panels->panels_menu->frame->name, "Frame")
				&& r_panels_frame_button_at (&r_panels_get_cur_panel (panels)->view->pos, x, y);
			if (!r_panels_handle_mouse_on_menu (core, x, y) && !same_button) {
				const int idx = r_panels_get_panel_idx_in_pos (core, x, y);
				r_panels_handle_mouse_on_title (core, idx, x, y);
			}
			return true;
		}
		if (y <= PANEL_HEADER_H) {
			return true;
		}
		const int idx = r_panels_get_panel_idx_in_pos (core, x, y);
		if (r_panels_scrollbar_click (core, idx, x, y)) {
			return true;
		}
		if (r_panels_handle_mouse_on_title (core, idx, x, y)) {
			return true;
		}
		if (r_panels_check_if_mouse_x_illegal (core, x) || r_panels_check_if_mouse_y_illegal (core, y)) {
			panels->mouse_on_edge_x = false;
			panels->mouse_on_edge_y = false;
			return true;
		}
		if (r_panels_handle_mouse_on_panel (core, idx, x, y, key)) {
			return true;
		}
		int h, w = r_cons_get_size (core->cons, &h);
		if (y == h) {
			RPanel *p = r_panels_get_cur_panel (panels);
			r_panels_split_panel (core, p, p->model->title, p->model->cmd, false);
		} else if (x == w) {
			RPanel *p = r_panels_get_cur_panel (panels);
			r_panels_split_panel (core, p, p->model->title, p->model->cmd, true);
		}
	}
	return false;
}

static bool r_panels_wheel_is_bounded(RCore *core, RPanel *panel, int direction) {
	RPanelDirectionCallback cb = panel->model->directionCb;
	const bool horizontal = direction == 'h' || direction == 'l';
	const bool view_scroll = cb == direction_default_cb || cb == direction_graph_cb;
	if (horizontal) {
		return view_scroll || cb == direction_hexdump_cb || !core->print->cur_enabled;
	}
	return view_scroll || (!core->print->cur_enabled && cb == direction_panels_cursor_cb);
}

static void r_panels_wheel_direction(RCore *core, RPanel *panel, int direction) {
	RPanelDirectionCallback cb = panel->model->directionCb;
	if (!cb || !r_panels_wheel_is_bounded (core, panel, direction)) {
		if (cb) {
			cb (core, direction);
		}
		return;
	}
	RPanelsModel *model = r_panels_content_index (panel, r_panels_rendered_content (panel));
	if (!model) {
		return;
	}
	const bool horizontal = direction == 'h' || direction == 'l';
	RPanelsScrollbar bar;
	int viewport = (horizontal? panel->view->pos.w: panel->view->pos.h) - 3
		- r_panels_scrollbar_layout (panel, &bar, !horizontal);
	if (viewport < 1) {
		cb (core, direction);
		return;
	}
	const int extent = horizontal? model->width: model->height;
	const int max_scroll = R_MAX (extent - viewport, 0);
	int *scroll = horizontal? &panel->view->sx: &panel->view->sy;
	const bool forward = direction == 'l' || direction == 'j';
	if ((forward && *scroll >= max_scroll) || (!forward && *scroll <= 0)) {
		return;
	}
	if (horizontal && cb == direction_hexdump_cb) {
		*scroll += forward? 1: -1;
		panel->view->refresh = true;
	} else {
		cb (core, direction);
	}
	*scroll = R_MAX (0, R_MIN (*scroll, max_scroll));
}
