/* radare - LGPL - Copyright 2026 - pancake */

R_VEC_TYPE (PackageMatches, PackageRow *);

typedef struct {
	PackageRows rows;
	PackageMatches matches;
	RCons *cons;
	char *filter;
	int page, start, selected;
	int filters, marked, name_width;
	bool initialized;
} PackageView;

static PackageRow *package_at(PackageView *view, int index) {
	PackageRow **row = PackageMatches_at (&view->matches, index);
	return row? *row: NULL;
}

static void filter_packages(PackageView *view) {
	static const char *fields[] = { "name:", "installed:", "binary:", "platform:", "desc:" };
	const char *filter = view->filter;
	int col;
	for (col = 0; col < R_ARRAY_SIZE (fields); col++) {
		if (r_str_startswith (filter, fields[col])) {
			filter += strlen (fields[col]);
			break;
		}
	}
	PackageMatches_clear (&view->matches);
	view->name_width = 4;
	PackageRow *row;
	R_VEC_FOREACH (&view->rows, row) {
		if ((row->attrs & view->filters) != view->filters) {
			continue;
		}
		const char *values[] = { row->name, row->attrs & PKG_INSTALLED? "yes": "-", row->attrs & PKG_BINARY? "yes": "-", row->systems, row->description };
		int i;
		for (i = 0; i < R_ARRAY_SIZE (values); i++) {
			if (!*filter || ((col == i || col == R_ARRAY_SIZE (fields)) && r_str_casestr (values[i], filter))) {
				view->name_width = R_MAX (view->name_width, (int)strlen (row->name));
				PackageMatches_push_back (&view->matches, &row);
				break;
			}
		}
	}
}

static bool package_targets(PackageView *view, int key, PackageRow *current, RList *targets) {
	RCons *cons = view->cons;
	PackageRow *row;
	R_VEC_FOREACH (&view->rows, row) {
		if (view->marked? !row->marked: current != row) {
			continue;
		}
		char *name = row->name;
		if (key == 'b' && !(row->attrs & PKG_BINARY)) {
			r_cons_printf (cons, "%s has no binary installer. Use i to install from source.\n", name);
			r_cons_any_key (cons, NULL);
			return false;
		}
		if (key == 'u' && !(row->attrs & PKG_INSTALLED)) {
			r_cons_printf (cons, "%s is not registered as installed. Its uninstall hook can still run.\n", name);
		}
		r_list_append (targets, name);
	}
	return !r_list_empty (targets);
}

static bool package_action(PackageView *view, int key, PackageRow *row) {
	RCons *cons = view->cons;
	const char *action = key == 'U'? "Update database": key == 'u'? "Uninstall":
		key == 'b'? "Install binary": "Install/update";
	RList *targets = r_list_new ();
	char *names = NULL;
	bool ran = false;
	r_cons_clear00 (cons);
	if (key != 'U') {
		if (!package_targets (view, key, row, targets)) {
			goto beach;
		}
		names = r_str_list_join (targets, ", ");
		r_cons_flush (cons);
		if (!names || !r_cons_yesno (cons, 'n', "%s %s? [y/N] ", action, names)) {
			goto beach;
		}
	}
	r_cons_set_raw (cons, false);
	r_cons_show_cursor (cons, true);
	r_cons_printf (cons, "[r2pm] %s %s\n", action, r_str_get (names));
	r_cons_flush (cons);
	if (!view->initialized) {
		r2pm_setenv (&(R2Pm){ 0 });
		view->initialized = true;
	}
	int rc = key == 'U'? r2pm_update (false): key == 'u'? r2pm_uninstall (targets, false):
		r2pm_install (targets, false, false, true, false, key == 'b');
	fflush (stdout);
	r_cons_printf (cons, "\n[r2pm] %s %s\n", action, rc? "failed": "completed");
	r_cons_any_key (cons, NULL);
	ran = true;
beach:
	free (names);
	r_list_free (targets);
	return ran;
}

enum { PACKAGE_FIRST_ROW = 4 };

// x is a one-based click column, or zero to draw the bar.
static int package_bar(PackageView *view, bool filters, int x) {
	static const char *names[] = { "Installed", "Binary", "Platform", NULL };
	static const char *actions[] = {
		"[?]Help", "[q]Quit", "[i]Install", "[b]Binary", "[u]Remove", "[U]Sync", "[r]Reload", "[X]Unmark", NULL
	};
	RCons *cons = view->cons;
	RConsContext *ctx = cons->context;
	const char **labels = filters? names: actions;
	int i, col = filters? 7: 1;
	for (i = 0; labels[i]; i++) {
		const char *label = labels[i];
		const int len = strlen (label) + (filters? 4: 0);
		if (!filters && col + len - 1 > cons->columns) {
			break;
		}
		if (x) {
			if (x >= col && x < col + len) {
				return filters? '1' + i: label[1];
			}
		} else if (filters) {
			const bool on = view->filters & (1 << i);
			r_cons_printf (cons, "%s%d[%c]%s%s ", on && ctx->color_mode? Color_INVERT: "",
				i + 1, on? 'x': ' ', label, on && ctx->color_mode? Color_INVERT_RESET: "");
		} else {
			r_cons_printf (cons, "%s%.3s%s%s ", ctx->color_mode? ctx->pal.help: "", label,
				ctx->color_mode? Color_RESET: "", label + 3);
		}
		col += len + 1;
	}
	return 0;
}

static void draw_packages(void *user) {
	PackageView *view = user;
	RCons *cons = view->cons;
	const RConsPrintablePalette *pal = &cons->context->pal;
	const bool color = cons->context->color_mode;
	const char *reset = color? Color_RESET: "";
	const char *accent = color? pal->prompt: "";
	int i, count = PackageMatches_length (&view->matches);
	int height;
	int width = r_cons_get_size (cons, &height);
	int name_width = R_MIN (view->name_width, R_MAX (8, width / 3));
	view->page = R_MAX (1, height - PACKAGE_FIRST_ROW);
	view->selected = R_CLAMP (view->selected, 0, R_MAX (0, count - 1));
	view->start = R_CLAMP (view->start, R_MAX (0, view->selected - view->page + 1), view->selected);
	view->start = R_MIN (view->start, R_MAX (0, count - view->page));
	r_cons_show_cursor (cons, false);
	r_cons_clear (cons);
	r_cons_gotoxy (cons, 1, 1);
	r_cons_printf (cons, "%sr2pm  ", accent);
	package_bar (view, true, 0);
	r_cons_printf (cons, "%s %s%d/%d   %d marked%s\n%s[/] Filter:%s %s\n", reset, color? pal->num: "",
		count? view->selected + 1: 0, count, view->marked, reset, accent, reset, view->filter);
	r_cons_printf (cons, "%s  [x] %-*s ibuwrj Description%s\n", color? pal->label: "", name_width, "Name", reset);
	for (i = view->start; i < count && i < view->start + view->page; i++) {
		PackageRow *row = package_at (view, i);
		bool active = i == view->selected;
		r_cons_printf (cons, "%s%s%c [%c] %-*.*s %s %s%s\n", active? accent: row->marked && color? pal->flag: "",
			active && color? Color_INVERT: "", active? '>': ' ', row->marked? 'x': ' ',
			name_width, name_width, row->name, row->flags, row->description, reset);
	}
	if (!count) {
		r_cons_println (cons, PackageRows_empty (&view->rows)
			? "No packages. Press U to initialize the database.": "No matching packages.");
		i++;
	}
	for (; i < view->start + view->page; i++) {
		r_cons_newline (cons);
	}
	package_bar (view, false, 0);
	r_cons_newline (cons);
	r_cons_visual_flush (cons);
}

static bool browse_packages(PackageView *view, bool interactive) {
	RCons *cons = view->cons;
	RCore *core = cons->user;
	filter_packages (view);
	if (!interactive) {
		int i, count = PackageMatches_length (&view->matches);
		r_cons_printf (cons, "%-*s ibuwrj Description\n", view->name_width, "Name");
		for (i = 0; i < count; i++) {
			PackageRow *row = package_at (view, i);
			r_cons_printf (cons, "%-*s %s %s\n", view->name_width, row->name, row->flags, row->description);
		}
		return false;
	}
	for (;;) {
		draw_packages (view);
		r_cons_enable_mouse (cons, r_config_get_b (core->config, "scr.wheel"));
		cons->event_resize = draw_packages;
		int key, x, y;
		do {
			key = r_cons_arrow_to_hjkl (cons, r_cons_readchar (cons));
		} while (key == 'h' || key == 'l' || (!key && !r_cons_get_click (cons, &x, &y)));
		cons->event_resize = NULL;
		if (!key) {
			int index = view->start + y - PACKAGE_FIRST_ROW;
			if (y == 1 || y == view->page + PACKAGE_FIRST_ROW) {
				key = package_bar (view, y == 1, x);
			} else if (y == 2) {
				key = '/';
			} else if (y >= PACKAGE_FIRST_ROW && y < view->page + PACKAGE_FIRST_ROW && package_at (view, index)) {
				view->selected = index;
				key = ' ';
			}
		}
		if (key >= '0' && key <= '3') {
			view->filters = key == '0'? 0: view->filters ^ (1 << (key - '1'));
			view->selected = 0;
			filter_packages (view);
			continue;
		}
		PackageRow *row = package_at (view, view->selected);
		switch (key) {
		case ' ':
			if (row) {
				row->marked = !row->marked;
				view->marked += row->marked? 1: -1;
			}
			continue;
		case 'X':
			R_VEC_FOREACH (&view->rows, row) {
				row->marked = false;
			}
			view->marked = 0;
			continue;
		case 'j':
		case 'k':
		case 'J':
		case 'K': {
			int step = IS_UPPER (key)? view->page: 1;
			view->selected += key == 'j' || key == 'J'? step: -step;
			continue;
		}
		case 'g':
		case 'G':
			view->selected = key == 'g'? 0: (int)PackageMatches_length (&view->matches) - 1;
			continue;
		case '/':
		case 'x': {
			const char *input = "";
			if (key == '/') {
				r_cons_enable_mouse (cons, false);
				r_cons_gotoxy (cons, 1, 2);
				r_cons_flush (cons);
				const char *prefill = strlen (view->filter) < R_LINE_BUFSIZE? view->filter: NULL;
				input = r_cons_visual_readln (cons, "[/] Filter: ", prefill);
			}
			if (input) {
				free (view->filter);
				view->filter = r_str_escape_utf8_keep_printable (input, false, false);
				view->selected = 0;
				filter_packages (view);
			}
			continue;
		}
		case '\r':
		case '\n':
			if (row) {
				char *details = r_str_newf ("%s\n\n%s\n\nPlatforms: %s\nSupported: %s\nInstalled: %s\nBinary: %s\n",
					row->name, row->description, row->systems, (row->attrs & PKG_PLATFORM)? "yes": "no",
					(row->attrs & PKG_INSTALLED)? "yes": "no", (row->attrs & PKG_BINARY)? "yes": "no");
				r_cons_less_str (cons, details, NULL);
				free (details);
			}
			continue;
		case '?':
			r_cons_less_str (cons, "r2pm -V\n"
				"1/2/3   Toggle Installed, Binary, Platform (combine filters)\n"
				"0       Clear toggles    x   Clear text filter\n"
				"j/k     Down/up (arrows, wheel)    J/K   Page down/up (PgDn/PgUp)\n"
				"g/G     First/last    Enter   Package details and full platforms\n"
				"/       Search text or name:, desc:, platform:, installed:, binary:\n"
				"Space   Toggle mark (or click row)    X   Clear all marks\n"
				"i/b/u   Install/update, install binary, uninstall\n"
				"        Acts on all marks (including hidden) or current package\n"
				"U       Update database now    r   Reload and clear marks\n"
				":       r2 commands (empty line returns)    ?   Help    q/Ctrl-C   Quit\n"
				"ibuwrj  Installed, binary, Unix, Windows, r2, QuickJS\n", NULL);
			continue;
		case ':': {
			bool vmode = core->vmode;
			r_core_visual_prompt_input (core);
			core->vmode = vmode;
			cons->event_data = view;
			continue;
		}
		case 'i':
		case 'b':
		case 'u':
		case 'U':
			r_cons_enable_mouse (cons, false);
			if (package_action (view, key, row)) {
				return true;
			}
			continue;
		case 'r':
			return true;
		case -1:
		case 3:
		case 'q':
			return false;
		}
	}
}

static void r2pm_visual(RCons *cons, RCore *standalone, const char *initial, bool tty) {
	bool interactive = tty && cons->user && (standalone || r_cons_is_interactive (cons));
	bool mouse = cons->mouse;
	bool wrap = cons->break_lines, echo = cons->line->echo;
	char *prompt = interactive? r_line_get_prompt (cons->line): NULL;
	if (standalone) {
		char *color = r_sys_getenv ("R2_COLOR");
		int mode = R_STR_ISNOTEMPTY (color)? atoi (color): COLOR_MODE_16;
		r_config_set_i (standalone->config, "scr.color", R_CLAMP (mode, 0, COLOR_MODE_16M));
		free (color);
		r_cons_set_interactive (cons, true);
		r_cons_set_cup (true);
	}
	RConsEvent resize = cons->event_resize;
	void *event_data = cons->event_data;
	int width = cons->columns, height = cons->rows;
	PackageView view = {
		.cons = cons,
		.filters = PKG_PLATFORM,
		.filter = r_str_escape_utf8_keep_printable (initial, false, false)
	};
	if (interactive) {
		cons->event_resize = NULL;
		cons->event_data = &view;
		cons->break_lines = false;
		cons->line->echo = true;
	}
	const R2Pm pm = { .search = true, .all = interactive };
	do {
		PackageRows_clear (&view.rows);
		view.marked = 0;
		r2pm_list (cons, &pm, NULL, &view.rows);
	} while (browse_packages (&view, interactive));
	PackageMatches_fini (&view.matches);
	PackageRows_fini (&view.rows);
	free (view.filter);
	if (interactive) {
		cons->break_lines = wrap;
		cons->line->echo = echo;
		cons->event_data = event_data;
		cons->event_resize = resize;
		r_line_set_prompt (cons->line, prompt);
		free (prompt);
		r_cons_clear00 (cons);
		r_cons_flush (cons);
		r_cons_set_raw (cons, false);
		r_cons_show_cursor (cons, true);
		if (standalone) {
			r_cons_set_cup (false);
		}
		r_cons_enable_mouse (cons, mouse);
		if (resize && (width != cons->columns || height != cons->rows)) {
			resize (event_data);
		}
	}
}
