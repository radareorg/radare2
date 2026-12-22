#ifndef R2_PRINT_H
#define R2_PRINT_H

#include <r_cons.h>
#include <r_bind.h>
#include <r_io.h>
#include <r_arch.h>
#include <r_reg.h>

#ifdef __cplusplus
extern "C" {
#endif

#define R_PRINT_MAX_COLS 1024

#define R_PRINT_FLAGS_COLOR    0x00000001
#define R_PRINT_FLAGS_ADDRMOD  0x00000002
#define R_PRINT_FLAGS_CURSOR   0x00000004
#define R_PRINT_FLAGS_HEADER   0x00000008
#define R_PRINT_FLAGS_SPARSE   0x00000010
#define R_PRINT_FLAGS_SEGOFF   0x00000020
#define R_PRINT_FLAGS_OFFSET   0x00000040
#define R_PRINT_FLAGS_REFS     0x00000080
#define R_PRINT_FLAGS_DIFFOUT  0x00000100 /* only show different rows in `cc` hexdiffing */
#define R_PRINT_FLAGS_ADDRDEC  0x00000200
#define R_PRINT_FLAGS_COMMENT  0x00000400
#define R_PRINT_FLAGS_COMPACT  0x00000800
#define R_PRINT_FLAGS_NONHEX   0x00001000
#define R_PRINT_FLAGS_SECSUB   0x00002000
#define R_PRINT_FLAGS_RAINBOW  0x00004000
#define R_PRINT_FLAGS_HDROFF   0x00008000
#define R_PRINT_FLAGS_STYLE    0x00010000
#define R_PRINT_FLAGS_NONASCII 0x00020000
#define R_PRINT_FLAGS_ALIGN    0x00040000
#define R_PRINT_FLAGS_UNALLOC  0x00080000
#define R_PRINT_FLAGS_BGFILL   0x00100000
#define R_PRINT_FLAGS_SECTION  0x00200000
#define R_PRINT_FLAGS_COLOROP  0x00400000
#define R_PRINT_FLAGS_TRIMLAST 0x00800000
#define R_PRINT_FLAGS_USEUTF8  0x01000000
#define R_PRINT_FLAGS_UNIQIMM  0x02000000

/*

 1 2   1  8   x  xx  xx  x   xx   x  xx  xx  xx
 3 4   2 16   x   x   x  xx  x   x    x  xx  xx
 5 6   4 32   x  x    x   x   x  xx  x   xx   x
 7 8  1< 2<   x  xx  xx   x  x   xx  x   xx  x

*/

#define _BR00 1
#define _BR01 8
#define _BR10 2
#define _BR11 16
#define _BR20 4
#define _BR21 32
#define _BR30 (1 << 8)
#define _BR31 (2 << 8)
#define _BRAILE_ONE (_BR00 + _BR01 + _BR11 + _BR21 + _BR31)
#define _BRAILE_TWO (_BR00 + _BR01 + _BR11 + _BR20 + _BR30 + _BR31)
#define _BRAILE_TRI (_BR00 + _BR01 + _BR11 + _BR21 + _BR30 + _BR31)
#define _BRAILE_FUR (_BR00 + _BR10 + _BR11 + _BR21 + _BR31)
#define _BRAILE_FIV (_BR00 + _BR01 + _BR10 + _BR21 + _BR30)
#define _BRAILE_SIX (_BR01 + _BR10 + _BR20 + _BR21 + _BR30 + _BR31)
#define _BRAILE_SEV (_BR00 + _BR01 + _BR11 + _BR20 + _BR30)
#define _BRAILE_EIG (_BR00 + _BR01 + _BR10 + _BR11 + _BR20 + _BR21 + _BR30 + _BR31)
#define _BRAILE_NIN (_BR00 + _BR01 + _BR10 + _BR11 + _BR21 + _BR30)

typedef struct {
	char str[4];
} RBraile;

R_API RBraile r_print_braile(int u);

typedef int (*RPrintZoomCallback)(void *user, int mode, ut64 addr, ut8 *bufz, ut64 size);
typedef const char *(*RPrintNameCallback)(void *user, ut64 addr);
typedef int (*RPrintSizeCallback)(void *user, ut64 addr);
typedef char *(*RPrintCommentCallback)(void *user, ut64 addr);
typedef const char *(*RPrintSectionGet)(void *user, ut64 addr);
typedef const char *(*RPrintColorForByte)(void *user, ut64 addr, ut8 ch, bool verbose);
typedef char *(*RPrintHasRefs)(void *user, ut64 addr, int mode);

typedef struct r_print_color_span_t {
	ut64 from;
	ut64 last; // inclusive
	char *color; // escape sequence
} RPrintColorSpan;

static inline void r_print_color_span_fini(RPrintColorSpan *span) {
	free (span->color);
}

R_VEC_TYPE_WITH_FINI (RVecPrintColorSpan, RPrintColorSpan, r_print_color_span_fini);

// color of the span containing addr, NULL if none
static inline const char *r_print_color_span_at(const RVecPrintColorSpan *spans, ut64 addr) {
	if (!spans) {
		return NULL;
	}
	size_t lo = 0;
	size_t hi = RVecPrintColorSpan_length (spans);
	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2;
		const RPrintColorSpan *span = RVecPrintColorSpan_at (spans, mid);
		if (addr < span->from) {
			hi = mid;
		} else if (addr > span->last) {
			lo = mid + 1;
		} else {
			return span->color;
		}
	}
	return NULL;
}

// ordered and disjoint spans with the explicit flag colors in [from, last]
typedef RVecPrintColorSpan *(*RPrintColorSpans)(void *user, ut64 from, ut64 last);

typedef struct r_print_zoom_t {
	ut8 *buf;
	ut64 from;
	ut64 to;
	int size;
	int mode;
} RPrintZoom;

typedef struct r_print_priv_t {
	char rgbstr[32];
	int zoom_mode;
	char colorbuffer[64];
} RPrintPriv;

typedef struct r_print_t {
	void *user;
	RIOBind iob;
	bool pava;
	RCoreBind coreb;
	const char *cfmt;
	char datefmt[32];
	int datezone;
	bool scr_prompt;
	int (*disasm)(void *p, ut64 addr);
	RArchConfig *config;
	int width;
	int limit;
	bool histblock;
	// true if the cursor is enabled, false otherwise
	bool cur_enabled;
	// offset of the selected byte from the first displayed one
	int cur;
	// offset of the selected byte from the first displayed one, when a
	// range of bytes is selected. -1 is used if no bytes are selected.
	int ocur;
	int cols;
	int flags;
	bool use_comments;
	int addrmod;
	int col;
	int stride;
	int bytespace;
	int pairs;
	bool resetbg;
	RPrintZoom *zoom;
	RPrintNameCallback offname;
	RPrintSizeCallback offsize;
	RPrintColorForByte colorfor;
	RPrintColorSpans colorspans;
	ut64 colormask; // applied to an address before it is looked up in the color spans
	RPrintHasRefs hasrefs;
	RPrintCommentCallback get_comments;
	RPrintSectionGet get_section_name;
	Sdb *formats;
	Sdb *sdb_types;
	RConsBind consb;
	RNum *num;
	RReg *reg;
	RRegItem* (*get_register)(RReg *reg, const char *name, int type);
	ut64 (*get_register_value)(RReg *reg, RRegItem *item);
	bool (*exists_var)(struct r_print_t *print, ut64 func_addr, char *str);
	ut64* lines_cache;
	int lines_cache_sz;
	int lines_abs;
	bool esc_bslash;
	bool wide_offsets;
	char *strconv_mode;
	bool base36;
	RList *vars;
	char io_unalloc_ch;
	bool show_offset;
	char *codevarname;

	// when true it uses row_offsets
	bool calc_row_offsets;
	// offset of the first byte of each printed row.
	// Last elements is marked with a UT32_MAX.
	ut32 *row_offsets;
	// size of row_offsets
	int row_offsets_sz;
	// when true it makes visual mode flush the buffer to screen
	bool vflush;
	// represents the first not-visible offset on the screen
	// (only when in visual disasm mode)
	ut64 screen_bounds;
	// HACK: Used to temporarily disable the progress bar when it doesn't make sense to have it,
	// eg. when setting the default flag tags on startup. Does not override scr.progressbar.
	bool enable_progressbar;
	// Charset transform callbacks provided by RCore to avoid r_util->r_muta dep
	void *charset_ctx;
	int (*charset_decode)(void *ctx, const ut8 *in, int len, ut8 **out, int *consumed);
	int (*charset_encode)(void *ctx, const ut8 *in, int len, ut8 **out);

	// segmented memory addressing
	int nbcolor;
	int spinpos;
	char *spinmsg;
	RPrintPriv priv;
} RPrint;

#ifdef R_API

R_API bool r_print_is_interrupted(RPrint *p);

/* ... */
R_API char *r_print_hexpair(RPrint *p, const char *str, int idx);
R_API void r_print_printf(const RPrint *p, const char *fmt, ...) R_PRINTF_CHECK(2, 3);
R_API void r_print_hex_from_bin(RPrint *p, char *bin_str);
R_API void r_print_bin_from_str(RPrint *p, char *str);
R_API RPrint *r_print_new(void);
R_API void r_print_init(RPrint *p);
R_API void r_print_free(RPrint * R_NULLABLE p);
R_API bool r_print_fini(RPrint * R_NONNULL p);
R_API void r_print_set_flags(RPrint *p, int _flags);
R_API void r_print_unset_flags(RPrint *p, int flags);
R_API bool r_print_addr_strbuf(RPrint *p, RStrBuf *sb, ut64 addr);
R_API bool r_print_offset_strbuf(RPrint *p, RStrBuf *sb, ut64 off, int invert, int delta, const char *label);
R_API bool r_print_section_strbuf(RPrint *p, RStrBuf *sb, ut64 at);
R_API char *r_print_columns(RPrint *p, const ut8 *buf, int len, int height);
R_API void r_print_hexii(RPrint *p, ut64 addr, const ut8 *buf, int len, int step);
R_API void r_print_hexdump(RPrint *p, ut64 addr, const ut8 *buf, int len, int base, int step, size_t zoomsz);
R_API void r_print_hexdump_strbuf(RPrint *p, RStrBuf *sb, ut64 addr, const ut8 *buf, int len, int base, int step, size_t zoomsz);
R_API void r_print_hexdump_simple(const ut8 *buf, int len);
R_API int r_print_jsondump(RPrint *p, const ut8 *buf, int len, int wordsize);
R_API void r_print_hexdiff(RPrint *p, ut64 aa, const ut8* a, ut64 ba, const ut8 *b, int len, int scndcol);
R_API R_OWNED char *r_print_bytes(RPrint *p, const ut8 *buf, int len, const char *fmt, const char sep);
R_API void r_print_fill(RPrint *p, const ut8 *arr, int size, ut64 addr, int step);
R_API const char *r_print_byte_color(RPrint *p, ut64 addr, int ch);
R_API RVecPrintColorSpan * R_NULLABLE r_print_color_spans(RPrint *p, ut64 addr, size_t len);
R_API const char * R_NULLABLE r_print_word_color(RPrint *p, const RVecPrintColorSpan * R_NULLABLE spans, ut64 at, ut64 fallback, ut64 value, bool unmapped);
R_API bool r_print_byte_strbuf(RPrint *p, RStrBuf *sb, ut64 addr, const char *fmt, int idx, ut8 ch);
R_API void r_print_c(RPrint *p, const ut8 *str, int len);
R_API void r_print_raw(RPrint *p, ut64 addr, const ut8* buf, int len, int offlines);
R_API bool r_print_have_cursor(RPrint *p, int cur, int len);
R_API bool r_print_cursor_pointer(RPrint *p, int cur, int len);
R_API bool r_print_cursor_strbuf(RPrint *p, RStrBuf *sb, int cur, int len, int set);
R_API void r_print_cursor(RPrint *p, int cur, int len, int set);
R_API void r_print_cursor_range(RPrint *p, int cur, int to, int set);
R_API int r_print_get_cursor(RPrint *p);
R_API void r_print_set_cursor(RPrint *p, int curset, int ocursor, int cursor);
R_API void r_print_code(RPrint *p, ut64 addr, const ut8 *buf, int len, char lang);
#define SEEFLAG -2
#define JSONOUTPUT -3

/* mode values for r_print_format_* API */
#define R_PRINT_MUSTSEE   (1)      // enable printing of data in specified fmt
#define R_PRINT_ISFIELD   (1 << 1)
#define R_PRINT_SEEFLAGS  (1 << 2)
#define R_PRINT_JSON      (1 << 3)
#define R_PRINT_MUSTSET   (1 << 4)
#define R_PRINT_UNIONMODE (1 << 5)
#define R_PRINT_VALUE     (1 << 6)
#define R_PRINT_DOT       (1 << 7)
#define R_PRINT_QUIET     (1 << 8)
#define R_PRINT_STRUCT    (1 << 9)
#define R_PRINT_SETCMD    (1 << 10)
typedef struct r_print_format_t {
	RPrint *p;
	PJ *pj;
	int depth;
	int endian;
	ut64 seeki;
	int mode;
	int slide;
	int oldslide;
	int ident;
	// RStrBuf *sb to hold a string for plaintext formats
} RPrintFormat;

R_API int r_print_format_sizeof(RPrint *p, const char *format, int mode, int n);
#define r_print_format_struct_size r_print_format_sizeof // deprecated alias
// With a NULL buffer, read len bytes at seek via p->iob and return 0 on a short or failed read.
R_API int r_print_format(RPrint *p, ut64 seek, const ut8 * R_NULLABLE buf, const int len, const char *fmt, int elem, const char *setval, char *field);
R_API int r_print_format2(RPrint *p, ut64 seek, const ut8 * R_NULLABLE buf, const int len, const char *fmt, int elem, const char *setval, const char *field);
R_API int r_print_format_internal(RPrint *p, RPrintFormat *pf, ut64 seek, const ut8 * R_NULLABLE b, const int len, const char *formatname, int mode, const char *setval, const char *ofield);
R_API const char *r_print_format_byname(RPrint *p, const char *name);
R_API void r_print_offset(RPrint *p, ut64 off, int invert, int delta, const char *label);
#define R_PRINT_STRING_WIDE 1
#define R_PRINT_STRING_ZEROEND 2
#define R_PRINT_STRING_URLENCODE 4
#define R_PRINT_STRING_WRAP 8
#define R_PRINT_STRING_WIDE32 16
#define R_PRINT_STRING_ESC_NL 32
#define R_PRINT_STRING_ONLY_PRINTABLE 64
R_API int r_print_string(RPrint *p, ut64 seek, const ut8 *str, int len, int options);

// time
#if R2_600
R_DEPRECATED R_API int r_print_date_dos(RPrint *p, const ut8 *buf, int len);
R_DEPRECATED R_API int r_print_date_hfs(RPrint *p, const ut8 *buf, int len);
R_DEPRECATED R_API int r_print_date_w32(RPrint *p, const ut8 *buf, int len);
R_DEPRECATED R_API int r_print_date_unix(RPrint *p, const ut8 *buf, int len);
#else
R_API int r_print_date_dos(RPrint *p, const ut8 *buf, int len);
R_API int r_print_date_hfs(RPrint *p, const ut8 *buf, int len);
R_API int r_print_date_w32(RPrint *p, const ut8 *buf, int len);
R_API int r_print_date_unix(RPrint *p, const ut8 *buf, int len);
#endif

R_API void r_print_zoom(RPrint *p, RPrintZoomCallback cb, void *cbarg, ut64 from, ut64 to, int len, int maxlen);
R_API void r_print_zoom_buf(RPrint *p, RPrintZoomCallback cb, void *cbarg, ut64 from, ut64 to, int len, int maxlen);
R_API void r_print_progressbar(RPrint *pr, int pc, int _cols, const char *title);
R_API void r_print_progressbar_with_count(RPrint *pr, unsigned int pc, unsigned int total, int _cols, bool reset_line);
R_API void r_print_spinbar(RPrint *p, const char *msg);
R_API void r_print_portionbar(RPrint *p, const ut64 *portions, int n_portions);
R_API void r_print_rangebar(RPrint *p, ut64 startA, ut64 endA, ut64 min, ut64 max, int cols);
R_API char *r_print_randomart(const ut8 *dgst_raw, ut32 dgst_raw_len, ut64 addr);
R_API void r_print_2bpp_row(RPrint *p, ut8 *buf, const char **colors);
R_API void r_print_2bpp_tiles(RPrint *p, ut8 *buf, size_t buflen, ut32 tiles, const char **colors);
R_API char *r_print_colorize_opcode(RPrint *print, char *p, const char *reg, const char *num, bool partial_reset, ut64 func_addr);
R_API const char *r_print_color_op_type(RPrint *p, ut32 anal_type);
R_API void r_print_set_interrupted(int i);
R_API void r_print_init_rowoffsets(RPrint *p);
R_API ut32 r_print_rowoff(RPrint *p, int i);
R_API void r_print_set_rowoff(RPrint *p, int i, ut32 offset, bool overwrite);
R_API int r_print_row_at_off(RPrint *p, ut32 offset);
R_API void r_print_pie(RPrint *p, int nvalues, int *values, const char **text, int size);
R_API char *r_print_treemap(int n, const ut32 *values, const char **labels, int width, int height);
R_API void r_print_graphline(RPrint *print, const ut8 *buf, size_t len);
R_API const char *r_print_ellipsis(RPrint *p, int *width, int *bytes);

// WIP
R_API char *r_print_stereogram_bytes(const ut8 *buf, int len);
R_API char *r_print_stereogram(const char *bump, int w, int h);
R_API char *r_print_stereogram_render(RPrint *p, const char *buf);
R_API void r_print_set_screenbounds(RPrint *p, ut64 addr);
R_API int r_util_lines_getline(ut64 *lines_cache, int lines_cache_sz, ut64 off);
R_API char* r_print_json_indent(const char* s, bool color, const char *tab, const char **colors);
R_API char* r_print_json_human(const char* s);
R_API char* r_print_json_path(const char* s, int pos);

// code

R_API char *r_print_code_tocolor(const char *s, RConsCodeColors *cc);
R_API char *r_print_code_indent(const char *s);
#endif

#ifdef __cplusplus
}
#endif

#endif
