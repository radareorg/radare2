/* radare2 - LGPL - Copyright 2026 */

#include <r_asm.h>

static void pseudo_slot(RStrBuf *sb, char *slot) {
	char *args = strchr (slot, ' ');
	if (!args) {
		r_strbuf_append (sb, !strcmp (slot, "ret")? "return": slot);
		return;
	}
	*args++ = 0;
	r_str_trim (args);
	r_str_remove_char (args, '$');
	if (!strcmp (slot, "copyd") || !strcmp (slot, "make") || !strcmp (slot, "get") || !strcmp (slot, "set")) {
		r_strbuf_append (sb, args);
		return;
	}
	char *comma = strchr (args, ',');
	if (comma && (!strcmp (slot, "addd") || !strcmp (slot, "andd") || !strcmp (slot, "ord") || !strcmp (slot, "xord"))) {
		*comma++ = 0;
		const char *op = !strcmp (slot, "addd")? "+": !strcmp (slot, "andd")? "&": !strcmp (slot, "ord")? "|": "^";
		r_strbuf_appendf (sb, "%s %s %s", args, op, r_str_trim_head_ro (comma));
		return;
	}
	char *cond = strchr (args, '?');
	if (cond && (!strcmp (slot, "cb.dnez") || !strcmp (slot, "cb.deqz"))) {
		*cond++ = 0;
		r_strbuf_appendf (sb, "if (%s %s 0) goto %s", args, slot[4] == 'n'? "!=": "==", r_str_trim_head_ro (cond));
		return;
	}
	if (!strcmp (slot, "ld") || !strcmp (slot, "sd")) {
		char *eq = strstr (args, " = ");
		char *open = strchr (args, '[');
		char *close = strchr (args, ']');
		if (eq && open && close && open < close && (*slot == 'l'? eq < open: close < eq)) {
			*eq = *open = *close = 0;
			if (*slot == 'l') {
				r_strbuf_appendf (sb, "%s = *(ut64 *)(%s + %s)", args, open + 1, eq + 3);
			} else {
				r_strbuf_appendf (sb, "*(ut64 *)(%s + %s) = %s", open + 1, args, eq + 3);
			}
			return;
		}
	}
	r_strbuf_appendf (sb, "%s %s", slot, args);
}

static char *parse(RAsmPluginSession *aps, const char *data) {
	char *text = strdup (data);
	char *end = strstr (text, ";;");
	if (end) {
		*end = 0;
	}
	RList *slots = r_str_split_list (text, "||", 0);
	bool parallel = r_list_length (slots) > 1;
	RStrBuf sb = {0};
	RListIter *iter;
	char *slot;
	if (parallel) {
		r_strbuf_append (&sb, "parallel { ");
	}
	r_list_foreach (slots, iter, slot) {
		if (iter->p) {
			r_strbuf_append (&sb, " || ");
		}
		r_str_trim (slot);
		pseudo_slot (&sb, slot);
	}
	if (parallel) {
		r_strbuf_append (&sb, " }");
	}
	r_list_free (slots);
	free (text);
	return r_strbuf_drain_nofree (&sb);
}

RAsmPlugin r_asm_plugin_kvx = {
	.meta = {
		.name = "kvx",
		.desc = "Kalray KVX packet pseudo syntax",
		.license = "LGPL-3.0-only",
	},
	.parse = parse,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ASM,
	.data = &r_asm_plugin_kvx,
	.version = R2_VERSION
};
#endif
