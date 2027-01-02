/* radare2 - LGPL - Copyright 2009-2026 - pancake, nibble, dso */

#include <r_bin.h>
#include <r_muta.h>
#include "i/private.h"
#include "i/ascii.h"
#include "i/debase64.h"

// maybe too big sometimes? 2KB of stack eaten here..
#define R_STRING_SCAN_BUFFER_SIZE 4096
#define R_STRING_BASE64_LIMIT (1024 * 1024)
#define R_STRING_MAX_UNI_BLOCKS 4

typedef struct {
	RBinFile *bf;
	RVecRBinString *strings;
	RIntervalTree *pointer_ranges;
	RStrBuf *output;
	int min, raw;
} RBinStringScanOptions;

static void print_string(const RBinStringScanOptions *options, RBinString *string, PJ *pj) {
	RBinFile *bf = options->bf;
	RBin *bin = bf->rbin;
	if (!bin) {
		return;
	}
	RIO *io = bin->iob.io;
	if (!io) {
		return;
	}
	RBinSection *s = r_bin_get_section_at (bf->bo, string->paddr, false);
	if (s) {
		string->vaddr = s->vaddr + (string->paddr - s->paddr);
	}
	const char *section_name = s ? s->name : "";
	const char *type_string = r_bin_string_type (string->type);
	ut64 vaddr = io->va ? r_bin_get_vaddr (bin, string->paddr, string->vaddr) : string->paddr;

	switch (bf->strmode) {
	case R_MODE_JSON | R_MODE_SIMPLE:
		if (pj) {
			pj_o (pj);
			pj_kn (pj, "vaddr", vaddr);
			pj_ks (pj, "string", string->string);
			pj_end (pj);
		}
		break;
	case R_MODE_JSON:
		if (pj) {
			pj_o (pj);
			pj_kn (pj, "vaddr", vaddr);
			pj_kn (pj, "paddr", string->paddr);
			pj_kn (pj, "ordinal", string->ordinal);
			pj_kn (pj, "size", string->size);
			pj_kn (pj, "length", string->length);
			pj_ks (pj, "section", section_name);
			pj_ks (pj, "type", type_string);
			pj_ks (pj, "string", string->string);
			pj_end (pj);
		}
		break;
	case R_MODE_SIMPLE:
		if (options->raw == 2) {
			r_strbuf_appendf (options->output, "0x%08"PFMT64x" %s\n", vaddr, string->string);
		} else {
			r_strbuf_appendf (options->output, "%s\n", string->string);
		}
		break;
	case R_MODE_RADARE: {
		char *f_name = strdup (string->string);
		r_name_filter (f_name, -1);
		if (bin->prefix) {
			r_strbuf_appendf (options->output, "'0x%08"PFMT64x"'f %s.str.%s %u\n"
					"'0x%08"PFMT64x"'Cs %u\n",
					vaddr, bin->prefix, f_name, string->size,
					vaddr, string->size);
		} else {
			r_strbuf_appendf (options->output, "'0x%08"PFMT64x"'f str.%s %u\n"
					"'0x%08"PFMT64x"'Cs %u\n",
					vaddr, f_name, string->size,
					vaddr, string->size);
		}
		free (f_name);
		break;
		}
	case R_MODE_PRINT:
		r_strbuf_appendf (options->output, "%03u 0x%08" PFMT64x " 0x%08" PFMT64x " %3u %3u "
			       "(%s) %5s %s\n",
			string->ordinal, string->paddr, vaddr,
			string->length, string->size,
			section_name, type_string, string->string);
		break;
	}
}

static void string_set_addrs(RBinString *bs, ut64 str_start, ut64 pdelta, ut64 vdelta, ut64 baddr, ut64 maddr) {
	ut64 addr = 0;
	bs->paddr = r_add_overflow (str_start, baddr, &addr) ? str_start : addr;
	if (r_sub_overflow (str_start, pdelta, &addr) ||
			r_add_overflow (addr, vdelta, &addr) ||
			r_add_overflow (addr, baddr, &addr) ||
			r_add_overflow (addr, maddr, &addr)) {
		addr = str_start;
	}
	bs->vaddr = addr;
}

static void string_pointer_ranges_init(RBinFile *bf, RIntervalTree *ranges) {
	RBinObject *bo = bf->bo;
	r_interval_tree_init (ranges, NULL);
	if (!bo || !bo->info || bo->info->bits != 64) {
		return;
	}
	const ut64 file_baddr = bo->baddr - (ut64)bo->baddr_shift;
	RBinSection *section;
	R_VEC_FOREACH (&bo->sections_vec, section) {
		if (!section->vsize || (section->is_segment && !section->add)) {
			continue;
		}
		ut64 start = section->vaddr, end;
		if (bf->inmem && (start < file_baddr ||
				r_add_overflow (bo->baddr, start - file_baddr, &start))) {
			continue;
		}
		if (r_add_overflow (start, section->vsize - 1, &end)) {
			continue;
		}
		if (!r_interval_tree_insert (ranges, start, end, NULL)) {
			r_interval_tree_fini (ranges);
			r_interval_tree_init (ranges, NULL);
			return;
		}
	}
}

static bool string_pointer_range_found(RIntervalNode *node, void *user) {
	return false;
}

static bool string_is_pointer(const RBinStringScanOptions *options, const ut8 *buf, ut64 from, ut64 to, ut64 str_start, ut64 size) {
	if (!options->pointer_ranges->root || !size) {
		return false;
	}
	const bool big_endian = options->bf->bo->info->big_endian;
	const ut64 slot = str_start & ~7ULL;
	const ut64 offset = str_start - slot;
	if ((!big_endian && offset) || slot < from || slot > to || to - slot < 8 ||
			size > 8 - offset + (big_endian? 1: 0)) {
		return false;
	}
	ut64 ptr = r_read_ble64 (buf + slot - from, big_endian);
	// Low addresses are indistinguishable from ordinary short terminated strings.
	return ptr > UT32_MAX && !r_interval_tree_all_in (options->pointer_ranges,
		ptr, true, string_pointer_range_found, NULL);
}

// Probe only the start of a run. Never join arbitrary chunks or cross a section boundary.
static int extended_base64_length(const ut8 *p, int available) {
	const int first = R_STRING_SCAN_BUFFER_SIZE;
	const int limit = R_MIN (available, R_STRING_BASE64_LIMIT);
	const int len = first + ascii_run (p + first, limit - first, true);
	if (len == first || (len < available && p[len])) {
		return first;
	}
	// The raw string API needs the original bytes, not the decoded probe.
	int size;
	ut8 *layer = decode_base64_layer ((const char *)p, len, &size);
	if (!layer) {
		return first;
	}
	size = normalize_base64_text (&layer, size);
	free (layer);
	return size? len: first;
}

// TODO: this code must be implemented in RSearch as options for the strings mode
static void string_scan_range(const RBinStringScanOptions *options, const ut64 from, const ut64 to, int type, RBinSection *section) {
	RBinFile *bf = options->bf;
	RBin *bin = bf->rbin;
	const int min = options->min;
	const bool strings_nofp = bin->strings_nofp;
	const bool text_only = options->output && bf->strmode == R_MODE_SIMPLEST;
	const bool decode = options->output && bin->options.debase64;
	const ut8 noise = bin->options.strnoise;
	RStrNoise noise_cache = {0};
	ut8 tmp[64]; // temporal buffer to encode characters in utf8 form
	ut64 str_start, needle = from;
	int i, rc, runes;
	int str_type = R_STRING_TYPE_DETECT;
	const int limit = bf->rbin->options.limit;
	int maxstr = bin->options.maxstrlen;
	if (maxstr < 1) {
		maxstr = R_STRING_SCAN_BUFFER_SIZE;
	}

	if (from == UT64_MAX || from == to) {
		return;
	}
	if (from > to) {
		R_LOG_ERROR ("Invalid range to find strings 0x%"PFMT64x" .. 0x%"PFMT64x, from, to);
		return;
	}
	st64 len = (st64)(to - from);
	if (len < 1 || len > ST32_MAX) {
		R_LOG_ERROR ("String scan range is invalid (%"PFMT64d" bytes)", len);
		return;
	}
	ut8 *buf = calloc (len, 1);
	if (!buf) {
		return;
	}
	RStrBuf sb = {0};
	st64 vdelta = 0, pdelta = 0;
	RBinSection *s = NULL;
	bool ascii_only = false;
	PJ *pj = NULL;
	if ((bf->strmode & R_MODE_JSON) && options->output) {
		pj = pj_new ();
		pj_a (pj);
	}
	st64 bytes_read = r_buf_read_at (bf->buf, from, buf, len);
	const ut64 raw_to = from + (bytes_read > 0? R_MIN ((ut64)bytes_read, (ut64)len): 0);
	ut8 *raw_buf = NULL;
	const char *charset = sdb_const_get (bin->sdb, "bin.charset", NULL);
	if (R_STR_ISEMPTY (charset)) {
		charset = getenv ("RABIN2_CHARSET");
	}
	if (R_STR_ISEMPTY (charset) && bf->bo && bf->bo->info) {
		charset = bf->bo->info->charset;
	}
	if (R_STR_ISNOTEMPTY (charset) && strcmp (charset, "none") && bin->mb.muta) {
		// Decode the buffer using the specified charset
		RMutaSession *ms = bin->mb.muta_use (bin->mb.muta, charset);
		if (ms && ms->h->type != R_MUTA_TYPE_CHARSET) {
			bin->mb.muta_session_free (ms);
			ms = NULL;
		}
		if (ms) {
			ms->dir = R_MUTA_OP_DECRYPT;
			r_muta_session_update (ms, buf, len);
			int outlen = 0;
			ut8 *obuf = bin->mb.muta_session_get_output (ms, &outlen);
			if (outlen > 0 && obuf) {
				ut8 *out = calloc (len, 1);
				if (out) {
					int cpy = R_MIN ((int)len, outlen);
					memcpy (out, obuf, cpy);
					if (options->pointer_ranges->root) {
						raw_buf = buf;
					} else {
						free (buf);
					}
					buf = out;
				}
			}
			free (obuf);
			bin->mb.muta_session_free (ms);
		} else {
			R_LOG_ERROR ("Unknown string charset '%s'", charset);
		}
	}
	RCons *cons = bin->consb.cons;
	RConsIsBreaked is_breaked = (bin && bin->consb.is_breaked)? bin->consb.is_breaked: NULL;
	// may oobread
	while (needle < to && needle < UT64_MAX - 4) {
		if (is_breaked && is_breaked (cons)) {
			break;
		}
		// smol optimization
		if (to > 4 && needle < to - 4) {
			ut32 n1 = r_read_le32 (buf + needle - from);
			if (!n1) {
				needle += 4;
				continue;
			}
		}
		rc = r_utf8_decode (buf + needle - from, to - needle, NULL);
		if (!rc) {
			needle++;
			continue;
		}
		const bool addr_aligned = !(needle % 4);

		if (type == R_STRING_TYPE_DETECT) {
			char *w = (char *)buf + needle + rc - from;
			if (((to - needle) > 8 + rc)) {
				// TODO: support le and be
				bool is_wide32le = (needle + rc + 2 < to) && (!w[0] && !w[1] && !w[2] && w[3] && !w[4]);
				// reduce false positives
				if (is_wide32le) {
					if (!w[5] && !w[6] && w[7] && w[8]) {
						is_wide32le = false;
					}
				}
				if (!addr_aligned) {
					is_wide32le = false;
				}
				if (is_wide32le && addr_aligned) {
					str_type = R_STRING_TYPE_WIDE32; // asume big endian,is there little endian w32?
				} else {
					// bool is_wide = (n1 && n2 && n1 < 0xff && (!n2 || n2 < 0xff));
					bool is_wide = needle + rc + 4 < to && !w[0] && w[1] && !w[2] && w[3] && !w[4];
					str_type = is_wide? R_STRING_TYPE_WIDE: R_STRING_TYPE_ASCII;
				}
			} else {
				str_type = (rc > 1)
					? R_STRING_TYPE_UTF8
					: R_STRING_TYPE_ASCII;
			}
		} else if (type == R_STRING_TYPE_UTF8) {
			str_type = R_STRING_TYPE_ASCII; // initial assumption
		} else {
			str_type = type;
		}
		runes = 0;
		str_start = needle;
		bool terminated = false;
		bool has_surrogate_pair = false;

		const char *plain = NULL;
		if (sb.len) {
			r_strbuf_set (&sb, "");
		}
		/* Eat a whole C string */
		for (i = 0; i < maxstr && needle < to; i += rc) {
			RRune r = {0};
			if (str_type == R_STRING_TYPE_WIDE32) {
				rc = r_utf32le_decode (buf + needle - from, to - needle, &r);
				if (rc) {
					rc = 4;
				}
			} else if (str_type == R_STRING_TYPE_WIDE) {
				rc = r_utf16le_decode (buf + needle - from, to - needle, &r);
				has_surrogate_pair |= rc == 4;
				if (rc == 1) {
					rc = 2;
				}
			} else {
				const ut8 *p = buf + (needle - from);
				if (IS_PRINTABLE (*p) && *p != '\\') {
					const int left = R_MIN (maxstr - i, to - needle);
					rc = ascii_run (p, left, true);
					// A complete ASCII run can borrow the snapshot until it passes the filters.
					if (!i && str_type == R_STRING_TYPE_ASCII && (rc == left || !p[rc])) {
						plain = (const char *)p;
						terminated = rc < left;
						if (rc == R_STRING_SCAN_BUFFER_SIZE && !bin->options.maxstrlen
								&& bin->options.debase64 && rc < to - needle
								&& (needle == from || !IS_PRINTABLE (p[-1]))) {
							rc = extended_base64_length (p, (int)(to - needle));
							terminated = rc < to - needle && !p[rc];
						}
						runes = rc;
						needle += rc + (terminated? 1: 0);
						break;
					}
					r_strbuf_append_n (&sb, (const char *)p, rc);
					needle += rc;
					runes += rc;
					continue;
				}
				rc = r_utf8_decode (p, to - needle, &r);
				if (rc > 1) {
					str_type = R_STRING_TYPE_UTF8;
				}
			}

			/* Invalid sequence detected */
			if (!rc || (ascii_only && r > 0x7f)) {
				needle++;
				break;
			}

			needle += rc;

			if (r_isprint (r) && r != '\\') {
				if (str_type == R_STRING_TYPE_WIDE32) {
					if (r == 0xff) {
						r = 0;
					}
				}
				rc = r_utf8_encode (tmp, r);
				tmp[rc] = 0;
				r_strbuf_append (&sb, (const char *)tmp);
				runes++;
			} else if (r && r < 0x100 && strchr ("\b\v\f\n\r\t\a\033\\", (char)r)) {
				/* Print the escape code */
				if (strings_nofp && !strchr ("\n\r\t\033\\", (char)r)) {
					break;
				}
				if (r < 93) {
					tmp[0] = '\\';
					tmp[1] = "       abtnvfr             e  "
						"                              "
						"                              "
						"  \\"[r];
				} else {
					// string too long
					break;
				}
				rc = 2;
				tmp[rc] = 0;
				r_strbuf_append (&sb, (const char *)tmp);
				runes++;
			} else {
				/* \0 marks the end of C-strings */
				terminated = !r;
				break;
			}
		}

		i++;

		if (runes < min && runes >= 2 && str_type == R_STRING_TYPE_ASCII && needle < to && needle - str_start > 2) {
			// back up past the \0 to the last char just in case it starts a wide string
			needle -= 2;
		}
		const bool wide = str_type == R_STRING_TYPE_WIDE || str_type == R_STRING_TYPE_WIDE32;
		if (runes >= min && (noise >= 100 || !r_str_isnoise (buf, len,
				str_start - from, !wide || terminated? runes: 0, noise, &noise_cache))) {
			// discard unaligned strings
			const int str_align = bin->options.str_align;
			if (str_align > 0 && (str_start % str_align)) {
				continue;
			}
			// reduce false positives
			int j, num_blocks;
			int *freq_list = NULL, expected_ascii, actual_ascii, num_chars;
			switch (str_type) {
			case R_STRING_TYPE_UTF8:
			case R_STRING_TYPE_WIDE:
			case R_STRING_TYPE_WIDE32:
				num_blocks = 0;
				int *block_list = r_utf_block_list ((const ut8 *)r_strbuf_get (&sb), sb.len,
						str_type == R_STRING_TYPE_WIDE? &freq_list: NULL);
				if (block_list) {
					for (j = 0; block_list[j] != -1; j++) {
						num_blocks++;
					}
				}
				if (freq_list) {
					num_chars = 0;
					actual_ascii = 0;
					for (j = 0; freq_list[j] != -1; j++) {
						num_chars += freq_list[j];
						if (block_list && !block_list[j]) { // ASCII
							actual_ascii = freq_list[j];
						}
					}
					free (freq_list);
					expected_ascii = num_blocks ? num_chars / num_blocks : 0;
					const bool confirmed_utf16 = terminated && !(str_start & 1) && has_surrogate_pair;
					if (actual_ascii > expected_ascii && !confirmed_utf16) {
						ascii_only = true;
						needle = str_start;
						R_FREE (block_list);
						continue;
					}
				}
				R_FREE (block_list);
				if (num_blocks > R_STRING_MAX_UNI_BLOCKS) {
					continue;
				}
			}
			if (string_is_pointer (options, raw_buf? raw_buf: buf, from, raw_to, str_start, needle - str_start)) {
				continue;
			}
			RBinString bs = { 0 };
			bs.type = str_type;
			bs.size = needle - str_start;
			bs.ordinal = bf->string_count++;
			if (limit > 0 && bf->string_count > limit) {
				R_LOG_WARN ("el.limit for strings");
				break;
			}
			const char *text = plain? plain: r_strbuf_get (&sb);
			const size_t before = plain? runes: sb.len;
			size_t length = before;
			while (length && IS_WHITECHAR (text[length - 1])) {
				length--;
			}
			if (strings_nofp) {
				while (length && IS_WHITECHAR (*text)) {
					text++;
					length--;
				}
			}
			bs.length = runes - (before - length);
			if (decode) {
				int decoded_length;
				bs.string = r_bin_string_decode_base64_len (text, length, &decoded_length);
				if (bs.string) {
					bs.type = R_STRING_TYPE_BASE64;
					text = bs.string;
					length = decoded_length;
				}
			}
			if (text_only) {
				bool ok = r_strbuf_append_n (options->output, text, length)
					&& r_strbuf_append_n (options->output, "\n", 1);
				free (bs.string);
				if (!ok) {
					break;
				}
				ascii_only = false;
				continue;
			}
			if (!bs.string) {
				bs.string = !plain && length == before? r_strbuf_drain_nofree (&sb): r_str_ndup (text, length);
				if (!bs.string) {
					break;
				}
			}
			// TODO: move into adjust_offset
			switch (str_type) {
			case R_STRING_TYPE_WIDE:
				if (str_start - from > 1) {
					const ut8 *p = buf + str_start - 2 - from;
					if (p[0] == 0xff && p[1] == 0xfe) {
						str_start -= 2; // \xff\xfe
					}
				}
				break;
			case R_STRING_TYPE_WIDE32:
				if (str_start - from > 3) {
					const ut8 *p = buf + str_start - 4 - from;
					if (p[0] == 0xff && p[1] == 0xfe) {
						str_start -= 4; // \xff\xfe\x00\x00
					}
				}
				break;
			}
			if (!s) {
				if (section) {
					s = section;
				} else if (bf->bo) {
					s = r_bin_get_section_at (bf->bo, str_start + bf->bo->boffset + bf->bo->loadaddr, false);
				}
				if (s) {
					vdelta = s->vaddr;
					pdelta = r_bin_file_get_buffer_offset (bf, s->paddr);
				}
			}
			ut64 baddr = bf->loadaddr && bf->bo? bf->bo->baddr: bf->loadaddr;
			if (!s && bf->bo && RVecRBinSection_empty (&bf->bo->sections_vec) && !bf->loadaddr && bf->bo->baddr != UT64_MAX) {
				baddr = bf->bo->baddr;
			}
			ut64 maddr = bf->bo? 0: bf->loadaddr;
			string_set_addrs (&bs, str_start, pdelta, vdelta, baddr, maddr);
			if (bf->bo) {
				bs.paddr += bf->bo->boffset;
			}
			if (options->strings) {
				RBinString *dst = RVecRBinString_emplace_back (options->strings);
				if (dst) {
					*dst = bs;
				} else {
					r_bin_string_fini (&bs);
					break;
				}
			} else {
				print_string (options, &bs, pj);
				r_bin_string_fini (&bs);
			}
			if (!section) {
				// whole file scans look up the section of each string
				s = NULL;
			}
		}
		ascii_only = false;
	}
	free (raw_buf);
	free (buf);
	if (pj) {
		pj_end (pj);
		r_strbuf_append (options->output, pj_string (pj));
		pj_free (pj);
	}
	r_strbuf_fini (&sb);
}

static bool is_data_section(RBinFile *a, RBinSection *s) {
	if (s->has_strings || s->is_data) {
		return true;
	}
	// Rust
	return s->name && strstr (s->name, "_const");
}

static void get_strings_range(RBinStringScanOptions *options, ut64 from, ut64 to, RBinSection *section) {
	RBinFile *bf = options->bf;
	RBin *bin = bf->rbin;
	if (!bf->buf || from == to) {
		return;
	}
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	if (!options->raw && (!plugin || !plugin->info)) {
		return;
	}
	if (!options->min) {
		options->min = plugin && plugin->minstrlen? plugin->minstrlen: 4;
	}
	if (options->min < 0) {
		return;
	}
	RCoreBind *cb = &bin->iob.io->coreb;
	if (cb->cfgGetB && cb->cfgGetI) {
		if (!cb->cfgGetB (cb->core, "cfg.debug")) {
			if (to > r_buf_size (bf->buf)) {
				to = r_buf_size (bf->buf);
			}
			if (!to) {
				return;
			}
		}
		if (!bf->bo) {
			bf->loadaddr = cb->cfgGetI (cb->core, "bin.laddr");
		}
	}
	if (options->raw != 2) {
		ut64 size = to - from;
		ut64 maxstrbuf = bin->options.maxstrbuf;
		if (maxstrbuf && size > maxstrbuf) {
			if (bin->options.verbose) {
				R_LOG_WARN ("bin_strings buffer is too big (0x%08" PFMT64x "). Use -zzz or set bin.str.maxbuf (RABIN2_MAXSTRBUF) in r2 (rabin2)", size);
			}
			return;
		}
	}
	int type;
	const char *enc = bin->strenc;
	if (!enc) {
		type = R_STRING_TYPE_DETECT;
	} else if (!strcmp (enc, "latin1")) {
		type = R_STRING_TYPE_ASCII;
	} else if (!strcmp (enc, "utf8")) {
		type = R_STRING_TYPE_UTF8;
	} else if (!strcmp (enc, "utf16le")) {
		type = R_STRING_TYPE_WIDE;
	} else if (!strcmp (enc, "utf32le")) {
		type = R_STRING_TYPE_WIDE32;
	} else {
		R_LOG_ERROR ("encoding %s not supported", enc);
		return;
	}
	string_scan_range (options, from, to, type, section);
}

// Clang's 0x7d0 constant strings count UTF-16 code units. A pointer into
// __ustring can be too short or too diverse for the generic string scanner.
static char *cfstring_utf16(RBinFile *bf, RBinSection *section, ut64 va, ut64 units, ut64 *budget, int *length) {
	const int max = bf->rbin->options.maxstrlen;
	if (!section || !units || (va & 1) || va < section->vaddr || units > (ut64)(max > 0? max: R_STRING_SCAN_BUFFER_SIZE)
			|| units > (ST32_MAX - 6) / 3) {
		return NULL;
	}
	const ut64 delta = va - section->vaddr;
	const int len = units * 2;
	ut64 offset = r_bin_file_get_buffer_offset (bf, section->paddr);
	if (delta > section->size || (ut64)len + 2 > section->size - delta || (ut64)len + 2 > *budget
			|| !UT64_ADD (&offset, offset, delta) || offset > r_buf_size (bf->buf)
			|| (ut64)len + 2 > r_buf_size (bf->buf) - offset) {
		return NULL;
	}
	*budget -= len + 2;
	ut8 *raw = malloc (len + 2);
	if (!raw || r_buf_read_at (bf->buf, offset, raw, len + 2) != len + 2 || r_read_le16 (raw + len)) {
		free (raw);
		return NULL;
	}
	char *text = malloc (6 + units * 3);
	if (!text) {
		free (raw);
		return NULL;
	}
	memcpy (text, "cstr.", 5);
	int i, out = 5;
	*length = 0;
	for (i = 0; i < len;) {
		RRune r;
		const int used = r_utf16le_decode (raw + i, len - i, &r);
		if (!used || !r || (r >= 0xd800 && r <= 0xdfff)) {
			R_FREE (text);
			break;
		}
		i += R_MAX (used, 2);
		out += r_utf8_encode ((ut8 *)text + out, r);
		(*length)++;
	}
	if (text) {
		text[out] = 0;
	}
	free (raw);
	return text;
}

// TODO: searchStrings() instead
R_IPI RVecRBinString *r_bin_file_get_strings(RBinFile *bf, int min, int raw, RStrBuf *output) {
	R_RETURN_VAL_IF_FAIL (bf, NULL);
	RBinObject *bo = bf->bo;
	RBinSection *section;
	RVecRBinString *ret = output? NULL: RVecRBinString_new ();
	const bool has_sections = !raw && bo && !RVecRBinSection_empty (&bo->sections_vec);
	RIntervalTree pointer_ranges;
	string_pointer_ranges_init (bf, &pointer_ranges);
	RBinStringScanOptions options = {
		.bf = bf,
		.strings = ret,
		.pointer_ranges = &pointer_ranges,
		.output = output,
		.min = min,
		.raw = raw,
	};
	const int limit = bf->rbin->options.limit;
	if (ret && limit > 0) {
		RVecRBinString_reserve (ret, (size_t)limit);
	}

	bf->string_count = 0;
	const ut64 buffer_size = r_buf_size (bf->buf);
	// sections can alias the same bytes, never scan more than the file holds
	ut64 budget = buffer_size;
	RBinSection *ustring = NULL;
	if (has_sections) {
		R_VEC_FOREACH (&bo->sections_vec, section) {
			if (section->name && r_str_endswith (section->name, ".__ustring")) {
				ustring = section;
			}
			if (is_data_section (bf, section)) {
				ut64 offset = r_bin_file_get_buffer_offset (bf, section->paddr);
				if (offset >= buffer_size) {
					continue;
				}
				// truncated files can declare sections bigger than the remaining bytes
				const ut64 size = R_MIN (section->size, buffer_size - offset);
				if (!size) {
					continue;
				}
				if (size > budget) {
					R_LOG_WARN ("Data sections overlap, skipping strings from %s", r_str_get (section->name));
					break;
				}
				budget -= size;
				get_strings_range (&options, offset, offset + size, section);
			}
		}
	} else {
		get_strings_range (&options, 0, bf->size? bf->size: buffer_size, NULL);
		r_interval_tree_fini (&pointer_ranges);
		return ret;
	}
	HtUP *strings_index = NULL;
	ut64 utf16_budget = buffer_size;
	budget = buffer_size;
	R_VEC_FOREACH (&bo->sections_vec, section) {
		if (!section->name) {
			continue;
		}
		/* load objc/swift strings */
		const int bits = (bo->info) ? bo->info->bits : 32;
		const int cfstr_size = (bits == 64) ? 32 : 16;
		const int cfstr_offs = (bits == 64) ? 16 :  8;
		if (strstr (section->name, "__cfstring")) {
			ut64 i;
			// XXX do not walk if bin.strings == 0
			ut8 *p;
			ut64 offset = r_bin_file_get_buffer_offset (bf, section->paddr);
			if (offset > buffer_size || section->size > buffer_size - offset) {
				continue;
			}
			if (section->size < cfstr_size || section->size > budget) {
				continue;
			}
			budget -= section->size;
			if (ret) {
				if (!strings_index) {
					strings_index = r_bin_strings_build_index (ret);
				}
				ut64 cfstr_bound64 = (section->size / cfstr_size) + 1;
				if (cfstr_bound64 <= SZT_MAX) {
					size_t need;
					size_t cfstr_bound = (size_t)cfstr_bound64;
					if (!r_add_overflow (RVecRBinString_length (ret), cfstr_bound, &need)) {
						RVecRBinString_reserve (ret, need);
					}
				}
			}
			ut8 *sbuf = malloc (section->size);
			if (!sbuf) {
				continue;
			}
			if (r_buf_read_at (bf->buf, offset, sbuf, section->size) != section->size) {
				free (sbuf);
				continue;
			}
			for (i = 0; i <= section->size - cfstr_size; i += cfstr_size) {
				p = sbuf + i + cfstr_offs;
				ut64 cfstr_vaddr = section->vaddr + i;
				ut64 cstr_vaddr = (bits == 64) ? r_read_le64 (p) : r_read_le32 (p);
				if (ret && ustring && r_read_le32 (p - cfstr_offs / 2) == 0x7d0) {
					const ut64 units = bits == 64? r_read_le64 (p + 8): r_read_le32 (p + 4);
					int length;
					char *text = cfstring_utf16 (bf, ustring, cstr_vaddr, units, &utf16_budget, &length);
					if (text) {
						RBinString *bs = RVecRBinString_emplace_back (ret);
						if (!bs) {
							free (text);
							break;
						}
						memset (bs, 0, sizeof (RBinString));
						bs->type = R_STRING_TYPE_WIDE;
						bs->length = length;
						bs->size = units * 2 + 2;
						bs->ordinal = bf->string_count++;
						bs->vaddr = cfstr_vaddr;
						bs->paddr = offset + bo->boffset + i;
						bs->string = text;
					}
					continue;
				}
				RBinString *s = r_bin_strings_index_get (ret, strings_index, cstr_vaddr);
				if (s) {
					RBinString src = *s;
					RBinString *bs = RVecRBinString_emplace_back (ret);
					if (!bs) {
						break;
					}
					bs->type = src.type;
					bs->length = src.length;
					bs->size = src.size;
					bs->ordinal = src.ordinal;
					bs->vaddr = cfstr_vaddr;
					bs->paddr = offset + bo->boffset + i;
					// not indexed, a record pointing at another one would chain cstr. prefixes
					bs->string = r_str_newf ("cstr.%s", src.string);
				}
			}
			free (sbuf);
		}
	}
	r_interval_tree_fini (&pointer_ranges);
	ht_up_free (strings_index);
	return ret;
}
