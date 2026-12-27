/* radare - LGPL - Copyright 2026 - pancake */

#include <sdb/set.h>

typedef struct {
	RList *items;
	const char *line;
} PackageRow;

R_VEC_TYPE (PackageRows, PackageRow);

typedef struct {
	PackageRows matches;
	RCons *cons;
	RTable *table;
	SetP *marked;
	char *text;
	size_t *lines;
	char *filter;
	int page;
	int tab;
	int selected;
	bool interactive;
	bool initialized;
} PackageView;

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
	PackageRows_clear (&view->matches);
	RListIter *it;
	RTableRow *row;
	size_t index = 2;
	r_list_foreach (view->table->rows, it, row) {
		PackageRow pkg = { row->items, view->text + view->lines[index++] };
		if (view->tab && strcmp (r_list_get_n (pkg.items, view->tab), "yes")) {
			continue;
		}
		const char *value = col < R_ARRAY_SIZE (fields)? r_list_get_n (pkg.items, col): pkg.line;
		if (!*filter || r_str_casestr (value, filter)) {
			PackageRows_push_back (&view->matches, &pkg);
		}
	}
}

static bool package_targets(PackageView *view, int key, PackageRow *current, RList *targets) {
	RCons *cons = view->cons;
	RListIter *it;
	RTableRow *row;
	r_list_foreach (view->table->rows, it, row) {
		RList *items = row->items;
		bool selected = view->marked->count? set_p_contains (view->marked, items): current && current->items == items;
		if (!selected) {
			continue;
		}
		char *name = r_list_get_n (items, 0);
		if (key == 'b' && strcmp (r_list_get_n (items, 2), "yes")) {
			r_cons_printf (cons, "%s has no binary installer. Use i to install from source.\n", name);
			r_cons_any_key (cons, NULL);
			return false;
		}
		if (key == 'u' && strcmp (r_list_get_n (items, 1), "yes")) {
			r_cons_printf (cons, "%s is not registered as installed. Its uninstall hook can still run.\n", name);
		}
		r_list_append (targets, name);
	}
	if (r_list_empty (targets)) {
		r_cons_any_key (cons, "No package selected");
		return false;
	}
	return true;
}

static bool package_action(PackageView *view, int key, PackageRow *row) {
	RCons *cons = view->cons;
	const char *action = key == 'U'? "Update database": key == 'u'? "Uninstall":
		key == 'b'? "Install binary": "Install/update";
	RList *targets = r_list_new ();
	char *names = NULL;
	bool ran = false;
	r_cons_clear00 (cons);
	if (key == 'U') {
		r_cons_set_raw (cons, false);
	} else {
		if (!package_targets (view, key, row, targets)) {
			goto beach;
		}
		names = r_str_list_join (targets, ", ");
		r_cons_flush (cons);
		if (!names || !r_cons_yesno (cons, 'n', "%s %s? [y/N] ", action, names)) {
			goto beach;
		}
	}
	r_cons_show_cursor (cons, true);
	r_cons_printf (cons, "[r2pm] %s %s\n", action, r_str_get (names));
	r_cons_flush (cons);
	if (!view->initialized) {
		R2Pm pm = { 0 };
		r2pm_setenv (&pm);
		view->initialized = true;
	}
	int rc;
	if (key == 'U') {
		rc = r2pm_update (false);
	} else if (key == 'u') {
		rc = r2pm_uninstall (targets, false);
	} else {
		rc = r2pm_install (targets, false, false, true, false, key == 'b');
	}
	fflush (stdout);
	r_cons_printf (cons, "\n[r2pm] %s %s\n", action, rc? "failed": "completed");
	r_cons_any_key (cons, NULL);
	ran = true;
beach:
	free (names);
	r_list_free (targets);
	return ran;
}

static void draw_packages(void *user) {
	PackageView *view = user;
	RCons *cons = view->cons;
	bool interactive = view->interactive;
	int count = PackageRows_length (&view->matches);
	int height;
	r_cons_get_size (cons, &height);
	int page = R_MAX (1, height - 7);
	view->page = page;
	int pos = R_CLAMP (view->selected, 0, R_MAX (0, count - 1));
	view->selected = pos;
	int start = interactive? (pos / page) * page: 0;
	if (interactive) {
		r_cons_show_cursor (cons, false);
		r_cons_clear00 (cons);
		r_cons_printf (cons, "r2pm   %s   %s   %s    %d/%d   %u marked\nFilter: %s\n",
			view->tab == 0? "[All]": " All ", view->tab == 1? "[Installed]": " Installed ",
			view->tab == 2? "[Binary]": " Binary ", count? pos + 1: 0, count, view->marked->count, view->filter);
	}
	r_cons_printf (cons, "%s%s\n%s%s\n", interactive? "  [x] ": "", view->text,
		interactive? "  ----": "", view->text + view->lines[1]);
	int i;
	for (i = start; i < count && (!interactive || i - start < page); i++) {
		bool active = interactive && i == pos;
		PackageRow *row = PackageRows_at (&view->matches, i);
		if (interactive) {
			r_cons_printf (cons, "%s[%c] ", active? Color_INVERT "> ": "  ",
				set_p_contains (view->marked, row->items)? 'x': ' ');
		}
		r_cons_printf (cons, "%s%s\n", row->line, active? Color_INVERT_RESET: "");
	}
	if (!interactive) {
		return;
	}
	if (!count) {
		r_cons_println (cons, r_list_empty (view->table->rows)
			? "No packages. Press U to initialize the database.": "No matching packages.");
	}
	r_cons_print (cons, "Tab/Shift-Tab  j/k move  Space mark  X unmark all  / filter  ? help  q quit\n"
		"i install/update  b binary  u uninstall  U update database  r refresh\n");
	r_cons_visual_flush (cons);
}

static bool browse_packages(PackageView *view) {
	RCons *cons = view->cons;
	bool reload = false;
	bool refilter = true;
	for (;;) {
		if (refilter) {
			filter_packages (view);
			refilter = false;
		}
		draw_packages (view);
		if (!view->interactive) {
			break;
		}
		cons->event_resize = draw_packages;
		int key = r_cons_arrow_to_hjkl (cons, r_cons_readchar (cons));
		cons->event_resize = NULL;
		int count = PackageRows_length (&view->matches);
		PackageRow *row = count? PackageRows_at (&view->matches, view->selected): NULL;
		switch (key) {
		case ' ':
			if (row) {
				if (set_p_contains (view->marked, row->items)) {
					set_p_delete (view->marked, row->items);
				} else {
					set_p_add (view->marked, row->items);
				}
			}
			continue;
		case 'X':
			set_p_free (view->marked);
			view->marked = set_p_new ();
			continue;
		case 'j':
		case 'k':
			view->selected += key == 'j'? 1: -1;
			continue;
		case 'J':
		case 'K':
			view->selected += key == 'J'? view->page: -view->page;
			continue;
		case 'g':
		case 'G':
			view->selected = key == 'g'? 0: count - 1;
			continue;
		case 'Z': // Shift-Tab
		case 'h':
		case 'l':
		case '\t':
			view->tab = (view->tab + (key == 'h' || key == 'Z'? 2: 1)) % 3;
			view->selected = 0;
			refilter = true;
			continue;
		case '/':
		case 'x': {
			const char *input = "";
			if (key == '/') {
				r_cons_gotoxy (cons, 1, 2);
				r_cons_flush (cons);
				bool echo = cons->line->echo;
				cons->line->echo = true;
				const char *prefill = strlen (view->filter) < R_LINE_BUFSIZE? view->filter: NULL;
				input = r_cons_visual_readln (cons, "Filter: ", prefill);
				cons->line->echo = echo;
			}
			if (input) {
				free (view->filter);
				view->filter = r_str_escape_utf8_keep_printable (input, false, false);
				view->selected = 0;
				refilter = true;
			}
			continue;
		}
		case '\r':
		case '\n':
			if (row) {
				char *details = r_str_newf ("%s\n\n%s\n\nPlatforms: %s\nInstalled: %s\nBinary: %s\n",
					(char *)r_list_get_n (row->items, 0), (char *)r_list_get_n (row->items, 4),
					(char *)r_list_get_n (row->items, 3), (char *)r_list_get_n (row->items, 1),
					(char *)r_list_get_n (row->items, 2));
				r_cons_less_str (cons, details, NULL);
				free (details);
			}
			continue;
		case '?':
			r_cons_less_str (cons, "r2pm -V\n"
				"Tab/Shift-Tab or h/l   All supported, installed or binary packages\n"
				"j/k   Move   J/K   Page   g/G   First/last   Enter   Details\n"
				"/   Case-insensitive match across the row. Limit to one field with\n"
				"    name:, desc:, platform:, installed:yes or binary:yes\n"
				"Space   Toggle mark   X   Unmark all\n"
				"i/b/u act on all marked packages, including hidden rows, or the cursor\n"
				"x   Clear filter   r   Refresh   U   Update database\n"
				"i   Install/update   b   Install binary   u   Uninstall   q   Return\n", NULL);
			continue;
		case 'i':
		case 'b':
		case 'u':
		case 'U':
		case 'r':
			reload = key == 'r' || package_action (view, key, row);
			if (!reload) {
				continue;
			}
			break;
		case -1:
		case 3:
		case 'q':
			break;
		default:
			continue;
		}
		break;
	}
	return reload;
}

static int r2pm_visual(RCons *cons, bool standalone, const char *initial) {
	bool interactive = r_cons_isatty (0) && r_cons_isatty (1) && (standalone || r_cons_is_interactive (cons));
	bool mouse = interactive && r_cons_enable_mouse (cons, false);
	char *prompt = interactive? r_line_get_prompt (cons->line): NULL;
	if (interactive && standalone) {
		r_cons_set_interactive (cons, true);
		r_cons_set_cup (true);
	}
	RConsEvent resize = cons->event_resize;
	void *event_data = cons->event_data;
	int width = cons->columns;
	int height = cons->rows;
	PackageView view = {
		.cons = cons,
		.interactive = interactive,
		.filter = r_str_escape_utf8_keep_printable (initial, false, false)
	};
	if (interactive) {
		cons->event_resize = NULL;
		cons->event_data = &view;
	}
	bool reload;
	int rc = 0;
	do {
		view.table = r_table_new ("packages", NULL);
		r_table_set_columnsf (view.table, "sssss", "Name", "Installed", "Binary", "Platforms", "Description");
		const R2Pm pm = { .search = true };
		r2pm_list (cons, &pm, NULL, view.table);
		view.text = r_table_tosimplestring (view.table);
		size_t count;
		view.lines = r_str_split_lines (view.text, &count);
		rc = !view.lines || count < (size_t)r_list_length (view.table->rows) + 2;
		view.marked = set_p_new ();
		reload = !rc && browse_packages (&view);
		set_p_free (view.marked);
		free (view.lines);
		free (view.text);
		r_table_free (view.table);
	} while (reload);
	PackageRows_fini (&view.matches);
	free (view.filter);
	if (interactive) {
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
	return rc;
}
