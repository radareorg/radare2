/* radare - LGPL - Copyright 2020-2024 - pancake */

#include <r_lib.h>
#include <r_flag.h>
#include <r_anal.h>
#include <r_asm.h>

// https://www.ti.com/lit/ug/spru732j/spru732j.pdf

static char *replace(int argc, const char *argv[]) {
	int i, j;
	struct {
		int narg;
		const char *op;
		const char *str;
	} ops[] = {
		{3, "add", "3 = 1 + 2" },    // add b12, b1, b9 -> b9 = b12 + b1
		{3, "addu", "3 = 1 + 2" },
		{3, "addw", "3 = 1 + 2" },
		{3, "addaw", "3 = 1 + 2" },
		{3, "addab", "3 = 1 + 2" },
		{3, "addah", "3 = 1 + 2" },
		{2, "addk", "2 += 1" },      // addk 123, b0 -> b0 += 123
		{3, "sadd", "3 = 1 + 2" },   // sadd b12, b1, b9 -> b9 = b12 + b1
		{3, "sadd2", "3 = 1 + 2" },  // sadd2 b12, b1, b9 -> b9 = b12 + b1
		{3, "sub", "3 = 1 - 2" },    // sub b12, b1, b9 -> b9 = b12 - b1
		{3, "subu", "3 = 1 - 2" },   // sub b12, b1, b9 -> b9 = b12 - b1
		{3, "sub2", "3 = 1 - 2" },   // sub b12, b1, b9 -> b9 = b12 - b1
		{3, "subab", "3 = 1 - 2" },  // sub b12, b1, b9 -> b9 = b12 - b1
		{3, "ssub", "3 = 1 - 2" },   // ssub b12, b1, b9 -> b9 = b12 - b1
		{2, "mv", "2 = 1" },
		{2, "mvk", "2 = 1" },        // mvk 1, a0 -> a0 = 1
		{2, "mvklh", "2 = (half) 1" },// mvk 1, a0 -> a0 = 1
		{3, "band", "3 = 1 & 2" },   //
		{1, "zero", "1 = zero" },
		{3, "and", "3 = 1 & 2" },
		{3, "xor", "3 = 1 ^ 2" },
		{3, "andn", "3 = 1 & ~2" }, //
		{3, "cmpgtu", "3 = 1 cmpgtu 2" }, //
		{3, "cmpeq", "3 = 1 == 2" }, //
		{3, "cmpge", "3 = 1 >= 2" }, //
		{3, "cmplt", "3 = 1 < 2" }, //
		{3, "cmpgt", "3 = 1 > 2" },
		{3, "smpylh", "3 = 1 * 2" }, //
		{3, "smpy", "3 = 1 * 2" }, //
		{3, "smpyh", "3 = 1 * 2" }, //
		{3, "mpyu4", "3 = 1 * 2" }, //
		{3, "avg2", "3 = 1 avg 2" }, //
		{3, "pack2", "3 = 1 pack 2" }, //
		{3, "smpy", "3 = 1 * 2" }, //
		{3, "max2", "3 = max(1, 2)" }, //
		{3, "mpy", "3 = 1 * 2" }, //
		{3, "mpy2", "3 = 1 * 2" }, //
		{3, "mpyu", "3 = 1 * 2" }, //
		{3, "mpyh", "3 = 1 * 2" }, //
		{3, "mpyhl", "3 = 1 * 2" }, //
		{3, "mpyhl", "3 = 1 * 2" }, //
		{3, "mpylh", "3 = 1 * 2" }, //
		{3, "mpysu", "3 = 1 * 2" }, //
		{3, "smpyhl", "3 = 1 * 2" }, //
		{3, "mpyhlu", "3 = 1 * 2" }, //
		{3, "mpyhslu", "3 = 1 * 2" }, //
		{3, "mpyluhs", "3 = 1 * 2" }, //
		{3, "mpyhi", "3 = 1 * 2" }, //
		{3, "mpyhu", "3 = 1 * 2" }, //
		{3, "mpyhus", "3 = 1 * 2" }, //
		{3, "mpyhsu", "3 = 1 * 2" }, //
		{3, "mpyhul", "3 = 1 * 2" }, //
		{3, "mpyhuls", "3 = 1 * 2" }, //
		{3, "mpyhir", "3 = 1 * 2" }, //
		{3, "mpyli", "3 = 1 * 2" }, //
		{3, "mpylir", "3 = 1 * 2" }, //
		{4, "ext", "4 = 1 ext 2 .. 3" },  //
		{4, "extu", "4 = 1 ext 2 .. 3" },  //
		{0, "reti", "ret" },         // reti -> ret
		{2, "lddw", "2 = (dword)1" }, // lddw
		{2, "ldhu", "2 = (half)1" }, // ldhu
		{2, "ldb", "2 = (byte)1" },  // ldb
		{2, "ldbu", "2 = (byte)1" }, // ldbu
		{2, "ldndw", "2 = 1" }, // ldbu
		{2, "ldnw", "2 = 1" }, // ldbu
		{2, "ldw", "2 = (word)1" },  // ldw
		{2, "ldh", "2 = (half)1" },  // ldw
		{2, "stb", "2 = (byte)1" },  // stb
		{2, "stw", "2 = (word)1" },  // stw
		{2, "sth", "2 = (half)1" },  // stw
		{2, "stnw", "2 = (word)1" },  // stw
		{2, "stdw", "2 = (dword)1" },
		{2, "stndw", "2 = (dword)1" },
		{3, "or", "3 = 2 | 1" },
		{3, "shl", "3 = 1 << 2" },
		{3, "shr", "3 = 1 >> 2" },
		{3, "shru", "3 = 1 >> 2" },
		{3, "shlmb", "3 = 1 shlmb 2" },
		{4, "set", "4 = 1 .bitset 2 .. 3" }, // set a29,0x1a, 1, a19
		{4, "clr", "4 = 1 .bitclear 2 .. 3" }, // clr a29,0x1a, 1, a19
		{0, NULL}
	};
	RStrBuf *sb = r_strbuf_new ("");
	for (i = 0; ops[i].op; i++) {
		if (ops[i].narg) {
			if (argc - 1 != ops[i].narg) {
				continue;
			}
		}
		if (!strcmp (ops[i].op, argv[0])) {
			const char *str = ops[i].str;
			for (j = 0; str[j]; j++) {
				if (isdigit (str[j])) {
					int index = str[j] - '0';
					if (index < argc && R_STR_ISNOTEMPTY (argv[index])) {
						r_strbuf_append (sb, argv[index]);
					}
				} else {
					r_strbuf_append_n (sb, str + j, 1);
				}
			}
			if (argc == 4 && argv[2][0] == '[') {
				r_strbuf_append (sb, "+");
			}
			return r_strbuf_drain (sb);
		}
	}
	for (i = 0; i < argc; i++) {
		if (i > 0) {
			r_strbuf_append (sb, (i == 1)? " ": ", ");
		}
		r_strbuf_append (sb, argv[i]);
	}
	return r_strbuf_drain (sb);
}

static char *parse_slot(const char *data) {
	if (r_str_startswith (data, "|| ")) {
		data += 3;
	}
	if (R_STR_ISEMPTY (data)) {
		return NULL;
	}

	char *buf = strdup (data);

	RListIter *iter;
	char *sp = strchr (buf, ' ');
	size_t nw = 1;
	const char *wa[5] = {0};
	wa[0] = buf;
	RList *list = NULL;
	if (sp) {
		*sp++ = 0;
		if (*sp == '.' && sp[1] && strchr ("DLMS", sp[1])) {
			char *unit_end = strchr (sp, ' ');
			if (unit_end) {
				sp = unit_end + 1;
			}
		}
		list = r_str_split_list (sp, ",", 0);
		if (r_list_length (list) > 4) {
			// no template takes that many operands, keep them all
			r_list_free (list);
			free (buf);
			return strdup (data);
		}
		char *w;
		r_list_foreach (list, iter, w) {
			wa[nw++] = w;
		}
	}
	char *str = replace (nw, wa);

	free (buf);
	r_list_free (list);

	return str;
}

static char *parse(RAsmPluginSession *aps, const char *data) {
	if (!strstr (data, " || ") && *data != '[') {
		return parse_slot (data);
	}
	RList *slots = r_str_split_duplist (data, " || ", true);
	RListIter *it;
	char *slot;
	RStrBuf sb = {0};
	r_list_foreach (slots, it, slot) {
		if (it->p) {
			r_strbuf_append (&sb, " || ");
		}
		char *end = *slot == '['? strstr (slot, "] "): NULL;
		if (end) {
			*end = 0;
			r_strbuf_appendf (&sb, "if (%s) ", slot + 1);
			slot = end + 2;
		}
		char *parsed = parse_slot (slot);
		r_strbuf_append (&sb, parsed? parsed: slot);
		free (parsed);
	}
	r_list_free (slots);
	return r_strbuf_drain_nofree (&sb);
}

RAsmPlugin r_asm_plugin_tms320 = {
	.meta = {
		.name = "tms320",
		.desc = "tms320 pseudo syntax",
		.author = "pancake",
		.license = "LGPL-3.0-only",
	},
	.parse = parse,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ASM,
	.data = &r_asm_plugin_tms320,
	.version = R2_VERSION};
#endif
