/* radare2 - LGPL - Copyright 2026 - pancake */

static void x86_esil_finish_addr(RStrBuf *sb, int offset_bits, const char *segment) {
	if (offset_bits < 64) {
		r_strbuf_appendf (sb, ",0x%" PFMT64x ",&", r_num_bitmask (offset_bits));
	}
	if (segment) {
		r_strbuf_appendf (sb, ",4,%s,<<,+", segment);
	}
}
