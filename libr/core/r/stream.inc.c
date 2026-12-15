/* radare - LGPL - Copyright 2026 - pancake */

#if HAVE_LZ4FRAME
#include <lz4frame.h>
#endif
#if HAVE_LZMA
#include <lzma.h>
#endif

// Decode one frame to its end marker, retaining only the requested prefix.
static void print_stream_json(RCore *core) {
	ut8 input[16384], output[16384];
	int n = r_io_nread_at (core->io, core->addr, input, sizeof (input));
	if (n < 4) {
		R_LOG_ERROR ("prgj: incomplete stream header");
		return;
	}
	const bool lz4 = r_read_le32 (input) == 0x184d2204;
#if HAVE_LZ4FRAME
	LZ4F_dctx *frame = NULL;
#endif
#if HAVE_LZMA
	lzma_stream stream = LZMA_STREAM_INIT;
#endif
	if (lz4) {
#if HAVE_LZ4FRAME
		if (LZ4F_isError (LZ4F_createDecompressionContext (&frame, LZ4F_VERSION))) {
			R_LOG_ERROR ("prgj: cannot initialize LZ4 frame decoder");
			return;
		}
#else
		R_LOG_ERROR ("prgj: rebuild radare2 with liblz4 for LZ4 frames");
		return;
#endif
	} else {
		if (n < 14 || input[0] >= 225 || input[13]) {
			R_LOG_ERROR ("prgj: expected an LZ4 frame or LZMA-Alone header");
			return;
		}
#if HAVE_LZMA
		const ut64 limit = core->blocksize_max? core->blocksize_max: UT64_MAX;
		if (lzma_alone_decoder (&stream, limit) != LZMA_OK) {
			R_LOG_ERROR ("prgj: cannot initialize LZMA decoder");
			return;
		}
#else
		R_LOG_ERROR ("prgj: rebuild radare2 with liblzma for LZMA-Alone");
		return;
#endif
	}
	RStrBuf preview;
	r_strbuf_init (&preview);
	ut64 consumed = 0, size = 0;
	size_t pos = 0;
	bool done = false;
	r_cons_break_push (core->cons, NULL, NULL);
	while (!done && !r_cons_is_breaked (core->cons)) {
		if (pos == n) {
			if (consumed > UT64_MAX - core->addr) {
				break;
			}
			n = r_io_nread_at (core->io, core->addr + consumed, input, sizeof (input));
			if (n < 0) {
				n = 0;
			}
			pos = 0;
		}
		size_t used = n - pos;
		size_t written = sizeof (output);
		if (lz4) {
#if HAVE_LZ4FRAME
			const size_t ret = LZ4F_decompress (frame, output, &written, input + pos, &used, NULL);
			if (LZ4F_isError (ret)) {
				break;
			}
			done = !ret;
#endif
		} else {
#if HAVE_LZMA
			stream.next_in = input + pos;
			stream.avail_in = used;
			stream.next_out = output;
			stream.avail_out = written;
			const lzma_ret ret = lzma_code (&stream, LZMA_RUN);
			if (ret == LZMA_MEMLIMIT_ERROR) {
				R_LOG_ERROR ("prgj: LZMA decoder needs %" PFMT64u " bytes, raise bm above %" PFMT64u,
					(ut64)lzma_memusage (&stream), (ut64)core->blocksize_max);
				goto beach;
			}
			if (ret != LZMA_OK && ret != LZMA_STREAM_END) {
				break;
			}
			used -= stream.avail_in;
			written -= stream.avail_out;
			done = ret == LZMA_STREAM_END;
#endif
		}
		if (!used && !written && !done) {
			break;
		}
		const size_t keep = R_MIN (written, core->blocksize - r_strbuf_length (&preview));
		if (keep && !r_strbuf_append_n (&preview, (const char *)output, keep)) {
			R_LOG_ERROR ("prgj: cannot retain stream preview");
			goto beach;
		}
		pos += used;
		consumed += used;
		size += written;
	}
	if (!done) {
		R_LOG_ERROR ("prgj: incomplete or invalid stream after %" PFMT64u " input bytes", consumed);
		goto beach;
	}
	char *hex = r_hex_bin2strdup ((const ut8 *)r_strbuf_get (&preview), r_strbuf_length (&preview));
	if (hex) {
		PJ *pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ks (pj, "codec", lz4? "lz4": "lzma");
		pj_kn (pj, "offset", core->addr);
		pj_kn (pj, "consumed", consumed);
		pj_kn (pj, "size", size);
		pj_ks (pj, "preview_hex", hex);
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
		free (hex);
	}
beach:
	r_cons_break_pop (core->cons);
	r_strbuf_fini (&preview);
#if HAVE_LZ4FRAME
	if (frame) {
		LZ4F_freeDecompressionContext (frame);
	}
#endif
#if HAVE_LZMA
	lzma_end (&stream);
#endif
}
