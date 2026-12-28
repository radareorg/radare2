#if R_INCLUDE_BEGIN

static void r_core_visual_tab_free(RCoreVisualTab *tab) {
	free (tab);
}

static int __core_visual_tab_count(RCore *core) {
	return core->visual.tabs? r_list_length (core->visual.tabs): 0;
}

static int visual_tab_bar(RCore *core, RStrBuf *sb, int x) {
	const bool color = core->visual.color;
	const char *kolor = core->cons->context->pal.prompt;
	if (color) {
		r_strbuf_appendf (sb, "%s-+__", kolor);
	} else {
		r_strbuf_append (sb, "___");
	}
	int i = 0;
	RListIter *iter;
	RCoreVisualTab *tab;
	if (x > 0) {
		x -= r_str_display_width (r_strbuf_get (sb));
		if (x <= 0) {
			return -1;
		}
	}
	r_list_foreach (core->visual.tabs, iter, tab) {
		const size_t start = r_strbuf_length (sb);
		const char *name = *tab->name? tab->name: NULL;
		if (color) {
			if (i == core->visual.tab) {
				r_strbuf_appendf (sb, Color_WHITE "_/ %s \\_%s", r_str_get_fail (name, "t="), kolor);
			} else {
				r_strbuf_appendf (sb, "_%s(%d)_", r_str_get (name), i + 1);
			}
		} else if (i == core->visual.tab) {
			r_strbuf_appendf (sb, "_/ %d:%s \\_", i + 1, r_str_get_fail (name, "'="));
		} else {
			r_strbuf_appendf (sb, "_(t%d%s%s)__", i + 1, name? ":": "", r_str_get (name));
		}
		if (x > 0) {
			x -= r_str_display_width (r_strbuf_get (sb) + start);
			if (x <= 0) {
				return i;
			}
		}
		i++;
	}
	return -1;
}

static char *__core_visual_tab_string(RCore *core) {
	RStrBuf *sb = r_strbuf_new (NULL);
	visual_tab_bar (core, sb, 0);
	int n = 79 - r_str_ansi_len (r_strbuf_get (sb));
	if (n > 0) {
		r_strbuf_pad (sb, '_', n);
	}
	r_strbuf_append (sb, "\n" Color_RESET);
	return r_strbuf_drain (sb);
}

static void visual_tabset(RCore *core, RCoreVisualTab *tab) {
	R_RETURN_IF_FAIL (core && tab);

	r_core_seek (core, tab->addr, true);
	core->visual.printidx = tab->printidx;
	core->print->cur_enabled = tab->cur_enabled;
	core->print->cur = tab->cur;
	core->print->ocur = tab->ocur;
	core->visual.disMode = tab->disMode;
	core->visual.hexMode = tab->hexMode;
	core->visual.printMode = tab->printMode;
	core->visual.current3format = tab->current3format;
	core->visual.current4format = tab->current4format;
	core->visual.current5format = tab->current5format;
	applyDisMode (core);
	applyHexMode (core);
	core->visual.currentFormat = visual_format (&core->visual);
	r_config_set_i (core->config, "asm.addr", tab->asm_addr);
	r_config_set_i (core->config, "asm.instr", tab->asm_instr);
	r_config_set_i (core->config, "asm.bytes", tab->asm_bytes);
	r_config_set_i (core->config, "asm.indent", tab->asm_indent);
	r_config_set_i (core->config, "asm.cmt.col", tab->asm_cmt_col);
	r_config_set_i (core->config, "hex.cols", tab->cols);
	r_config_set_b (core->config, "scr.dumpcols", tab->dumpCols);
	printfmtSingle[0] = printHexFormats[R_ABS (core->visual.hexMode) % PRINT_HEX_FORMATS];
	printfmtSingle[3] = print4Formats[R_ABS (core->visual.current4format) % PRINT_4_FORMATS];
	printfmtSingle[4] = print5Formats[R_ABS (core->visual.current5format) % PRINT_5_FORMATS];
}

static void visual_tabget(RCore *core, RCoreVisualTab *tab) {
	R_RETURN_IF_FAIL (core && tab);

	tab->addr = core->addr;
	tab->printidx = core->visual.printidx;
	tab->asm_addr = r_config_get_b (core->config, "asm.addr");
	tab->asm_instr = r_config_get_i (core->config, "asm.instr");
	tab->asm_indent = r_config_get_i (core->config, "asm.indent");
	tab->asm_bytes = r_config_get_b (core->config, "asm.bytes");
	tab->asm_cmt_col = r_config_get_i (core->config, "asm.cmt.col");
	tab->cur_enabled = core->print->cur_enabled;
	tab->cur = core->print->cur;
	tab->ocur = core->print->ocur;
	tab->cols = r_config_get_i (core->config, "hex.cols");
	tab->dumpCols = r_config_get_b (core->config, "scr.dumpcols");
	tab->disMode = core->visual.disMode;
	tab->hexMode = core->visual.hexMode;
	tab->printMode = core->visual.printMode;
	tab->current3format = core->visual.current3format;
	tab->current4format = core->visual.current4format;
	tab->current5format = core->visual.current5format;
	// tab->cols = core->print->cols;
}

static RCoreVisualTab *r_core_visual_tab_new(RCore *core) {
	RCoreVisualTab *tab = R_NEW0 (RCoreVisualTab);
	visual_tabget (core, tab);
	return tab;
}

static void r_core_visual_tab_update(RCore *core) {
	if (!core->visual.tabs) {
		return;
	}
	RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
	if (tab) {
		visual_tabget (core, tab);
	}
}

static RCoreVisualTab *visual_newtab(RCore *core) {
	if (!core->visual.tabs) {
		core->visual.tabs = r_list_newf ((RListFree)r_core_visual_tab_free);
		if (!core->visual.tabs) {
			return NULL;
		}
		r_list_append (core->visual.tabs, r_core_visual_tab_new (core));
	}
	RCoreVisualTab *tab = r_core_visual_tab_new (core);
	r_list_append (core->visual.tabs, tab);
	core->visual.tab = r_list_length (core->visual.tabs) - 1;
	visual_tabset (core, tab);
	return tab;
}

static void visual_nthtab(RCore *core, int n) {
	if (!core->visual.tabs || n < 0 || n >= r_list_length (core->visual.tabs)) {
		return;
	}
	core->visual.tab = n;
	RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
	if (tab) {
		visual_tabset (core, tab);
	}
}

static void visual_tabname(RCore *core) {
	if (!core->visual.tabs) {
		return;
	}
	const char *tmp = r_cons_visual_readln (core->cons, "tab name: ", NULL);
	if (R_STR_ISNOTEMPTY (tmp)) {
		RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
		if (tab) {
			r_str_ncpy (tab->name, tmp, sizeof (tab->name));
		}
	}
}

static void visual_nexttab(RCore *core) {
	if (!core->visual.tabs) {
		return;
	}
	if (core->visual.tab >= r_list_length (core->visual.tabs) - 1) {
		core->visual.tab = -1;
	}
	core->visual.tab++;
	RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
	if (tab) {
		visual_tabset (core, tab);
	}
}

static void visual_prevtab(RCore *core) {
	if (!core->visual.tabs) {
		return;
	}
	if (core->visual.tab < 1) {
		core->visual.tab = r_list_length (core->visual.tabs) - 1;
	} else {
		core->visual.tab--;
	}
	RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
	if (tab) {
		visual_tabset (core, tab);
	}
}

static void visual_closetab(RCore *core) {
	if (!core->visual.tabs) {
		return;
	}
	RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
	if (tab) {
		r_list_delete_data (core->visual.tabs, tab);
		const int tabsCount = r_list_length (core->visual.tabs);
		if (tabsCount > 0) {
			if (core->visual.tab > 0) {
				core->visual.tab--;
			}
			RCoreVisualTab *tab = r_list_get_n (core->visual.tabs, core->visual.tab);
			if (tab) {
				visual_tabset (core, tab);
			}
		} else {
			r_list_free (core->visual.tabs);
			core->visual.tabs = NULL;
		}
	}
}

#endif
