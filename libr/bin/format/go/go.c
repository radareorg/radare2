/* radare2 - MIT - Copyright 2026 - AsherDLL, codebyangelo */
// Based on AsherDLL's original gopclntab parser.

#include "go.h"
#include <sdb/ht_uu.h>

#define GO_BUILDINFO_MAGIC "\xff Go buildinf:"
#define GO_BUILDINFO_MAGIC_LEN 14
#define GO_FIPSINFO_MAGIC "\xff Go fipsinfo \xff"
#define GO_FIPSINFO_MAGIC_LEN 16
#define GO_BUILDINFO_HEADER_LEN 32
#define GO_BUILDINFO_FLAG_BE 0x1
#define GO_BUILDINFO_FLAG_INLINE 0x2
#define GO_BUILDINFO_MAX_STR (1024 * 1024)
#define GO_BUILDINFO_MAX_BLOB (2 * GO_BUILDINFO_MAX_STR + 64)
#define GO_BUILDINFO_MAX_SCAN (64ULL * 1024ULL * 1024ULL)
#define GO_BUILDINFO_PE_BLIND_SCAN (256ULL * 1024ULL)
#define GO_BUILDINFO_SCAN_CHUNK (64ULL * 1024ULL)
#define GO_BUILDINFO_ALIGN 16

typedef struct r_bin_go_buildinfo_t {
	char *version;
	char *modinfo;
	char *path;
	char *main_mod;
	ut8 ptr_size;
	bool big_endian;
	bool inline_strs;
} RBinGoBuildInfo;

static ut64 resolve_v2p(RBinGoLoader *ld, ut64 va) {
	if (ld->v2p) {
		return ld->v2p (ld->user, va);
	}
	RBinSection *s;
	R_VEC_FOREACH (ld->sections, s) {
		if (!s->is_segment && s->size > 0 && va >= s->vaddr && va - s->vaddr < s->size) {
			return s->paddr + (va - s->vaddr);
		}
	}
	return UT64_MAX;
}

static char *dup_raw_str(const ut8 *src, size_t len) {
	char *s = malloc (len + 1);
	if (!s) {
		return NULL;
	}
	if (len > 0) {
		memcpy (s, src, len);
	}
	s[len] = '\0';
	return s;
}

static bool read_uvarint(const ut8 *buf, ut64 size, ut64 off, ut64 *val, ut64 *used) {
	ut64 res = 0;
	ut64 shift = 0;
	ut64 i = 0;
	while (off < size && i < 10 && i < size - off) {
		const ut8 b = buf[off + i];
		if (i == 9 && b > 1) {
			return false;
		}
		res |= ((ut64)(b & 0x7f)) << shift;
		i++;
		if (!(b & 0x80)) {
			*val = res;
			*used = i;
			return true;
		}
		shift += 7;
	}
	return false;
}

static bool read_inline_str(const ut8 *buf, ut64 size, ut64 *off, char **out, size_t *out_len) {
	ut64 slen = 0;
	ut64 used = 0;
	if (!read_uvarint (buf, size, *off, &slen, &used)) {
		return false;
	}
	*off += used;
	if (slen > GO_BUILDINFO_MAX_STR || slen > size - *off) {
		return false;
	}
	char *s = dup_raw_str (buf + *off, (size_t)slen);
	if (!s) {
		return false;
	}
	*out = s;
	if (out_len) {
		*out_len = (size_t)slen;
	}
	*off += slen;
	return true;
}

static bool valid_go_version(const char *ver) {
	return R_STR_ISNOTEMPTY (ver) && (r_str_startswith (ver, "go") || r_str_startswith (ver, "devel "));
}

// Go embeds a 16-byte sentinel header and 16-byte sentinel trailer around modinfo
// (the trailer may contain NUL bytes, so use the raw byte length, not strlen).
static char *strip_modinfo_sentinels(char *raw, size_t len) {
	if (!raw) {
		return NULL;
	}
	if (len >= 33 && raw[len - 17] == '\n') {
		char *trimmed = r_str_ndup (raw + 16, len - 32);
		free (raw);
		return trimmed;
	}
	return raw;
}

// Read a Go string struct { ptr, len } at VA for Go 1.13-1.17.
static char *read_ptr_go_string(RBinGoLoader *ld, ut64 va, ut8 ptr_size, bool be, size_t *out_len) {
	if (!va) {
		return NULL;
	}
	const ut64 pa = resolve_v2p (ld, va);
	const ut64 fsize = r_buf_size (ld->bf->buf);
	if (pa == UT64_MAX || fsize == UT64_MAX || pa >= fsize || ptr_size * 2 > fsize - pa) {
		return NULL;
	}
	ut8 hdr[16] = {0};
	if (r_buf_read_at (ld->bf->buf, pa, hdr, ptr_size * 2) != (int)(ptr_size * 2)) {
		return NULL;
	}
	const ut64 str_va = (ptr_size == 4)
		? r_read_ble32 (hdr, be)
		: r_read_ble64 (hdr, be);
	const ut64 str_len = (ptr_size == 4)
		? r_read_ble32 (hdr + 4, be)
		: r_read_ble64 (hdr + 8, be);
	if (!str_va || !str_len || str_len > GO_BUILDINFO_MAX_STR) {
		return NULL;
	}
	const ut64 str_pa = resolve_v2p (ld, str_va);
	if (str_pa == UT64_MAX || str_pa >= fsize || str_len > fsize - str_pa) {
		return NULL;
	}
	char *s = malloc (str_len + 1);
	if (!s) {
		return NULL;
	}
	if (r_buf_read_at (ld->bf->buf, str_pa, (ut8 *)s, (int)str_len) != (int)str_len) {
		free (s);
		return NULL;
	}
	s[str_len] = '\0';
	if (out_len) {
		*out_len = (size_t)str_len;
	}
	return s;
}

static void parse_modinfo_fields(RBinGoBuildInfo *bi) {
	if (R_STR_ISEMPTY (bi->modinfo)) {
		return;
	}
	const char *p = bi->modinfo;
	while (*p) {
		const char *nl = strchr (p, '\n');
		size_t linelen = nl ? (size_t)(nl - p) : strlen (p);
		if (linelen > 5 && !strncmp (p, "path\t", 5) && !bi->path) {
			bi->path = r_str_ndup (p + 5, linelen - 5);
		} else if (linelen > 4 && !strncmp (p, "mod\t", 4) && !bi->main_mod) {
			bi->main_mod = r_str_ndup (p + 4, linelen - 4);
		}
		if (!nl) {
			break;
		}
		p = nl + 1;
	}
}

static RBinGoBuildInfo *parse_buildinfo_at(RBinGoLoader *ld, const ut8 *buf, ut64 size, ut64 off) {
	if (off > size || GO_BUILDINFO_HEADER_LEN > size - off) {
		return NULL;
	}
	if (memcmp (buf + off, GO_BUILDINFO_MAGIC, GO_BUILDINFO_MAGIC_LEN)) {
		return NULL;
	}
	const ut8 ptr_size = buf[off + 14];
	const ut8 flags = buf[off + 15];
	if (ptr_size != 4 && ptr_size != 8) {
		return NULL;
	}
	const bool be = (flags & GO_BUILDINFO_FLAG_BE) != 0;
	const bool inline_strs = (flags & GO_BUILDINFO_FLAG_INLINE) != 0;

	char *ver = NULL;
	char *mod = NULL;
	size_t mod_len = 0;
	if (inline_strs) {
		ut64 cur = off + GO_BUILDINFO_HEADER_LEN;
		if (!read_inline_str (buf, size, &cur, &ver, NULL)) {
			return NULL;
		}
		if (!valid_go_version (ver)) {
			free (ver);
			return NULL;
		}
		if (cur < size && !read_inline_str (buf, size, &cur, &mod, &mod_len)) {
			free (ver);
			return NULL;
		}
	} else {
		const ut64 p0 = off + 16;
		const ut64 p1 = off + 16 + ptr_size;
		const ut64 ver_va = (ptr_size == 4)
			? r_read_ble32 (buf + p0, be)
			: r_read_ble64 (buf + p0, be);
		const ut64 mod_va = (ptr_size == 4)
			? r_read_ble32 (buf + p1, be)
			: r_read_ble64 (buf + p1, be);
		ver = read_ptr_go_string (ld, ver_va, ptr_size, be, NULL);
		if (!valid_go_version (ver)) {
			free (ver);
			return NULL;
		}
		if (mod_va) {
			mod = read_ptr_go_string (ld, mod_va, ptr_size, be, &mod_len);
		}
	}

	RBinGoBuildInfo *bi = R_NEW0 (RBinGoBuildInfo);
	if (!bi) {
		free (ver);
		free (mod);
		return NULL;
	}
	bi->version = ver;
	bi->modinfo = strip_modinfo_sentinels (mod, mod_len);
	bi->ptr_size = ptr_size;
	bi->big_endian = be;
	bi->inline_strs = inline_strs;
	parse_modinfo_fields (bi);
	return bi;
}

static bool is_dedicated_buildinfo_section(const char *name) {
	return name && (strstr (name, ".go.buildinfo") || strstr (name, "__go_buildinfo"));
}

static bool is_pe_data_section(const char *name) {
	return name && (!strcmp (name, ".rdata") || !strcmp (name, ".data"));
}

static bool is_pclntab_fallback_section(const char *name) {
	return name && (is_pe_data_section (name)
		|| !strcmp (name, ".data.rel.ro") || !strcmp (name, ".rodata")
		|| r_str_endswith (name, ".__rodata") || r_str_endswith (name, ".__data")
		|| r_str_endswith (name, ".__const"));
}

static RBinGoBuildInfo *parse_buildinfo_slice(RBinGoLoader *ld, ut64 paddr, ut64 avail) {
	const ut64 read_len = R_MIN (avail, (ut64)GO_BUILDINFO_MAX_BLOB);
	if (read_len < GO_BUILDINFO_HEADER_LEN) {
		return NULL;
	}
	ut8 *buf = malloc ((size_t)read_len);
	if (!buf) {
		return NULL;
	}
	RBinGoBuildInfo *bi = NULL;
	if (r_buf_read_at (ld->bf->buf, paddr, buf, (int)read_len) == (int)read_len) {
		bi = parse_buildinfo_at (ld, buf, read_len, 0);
	}
	free (buf);
	return bi;
}

typedef bool (*GoSectionFilterCb)(const char *name);
typedef bool (*GoChunkMatchCb)(RBinGoLoader *ld, const ut8 *chunk, ut64 want, ut64 off, ut64 paddr, ut64 avail, void *user);

static bool scan_sections_chunked(RBinGoLoader *ld, GoSectionFilterCb filter, ut64 min_hdr, ut64 stride, ut64 max_sec, ut64 scan_limit, GoChunkMatchCb cb, void *user) {
	const ut64 fsize = r_buf_size (ld->bf->buf);
	if (fsize == UT64_MAX || !stride) {
		return false;
	}
	ut8 *chunk = malloc (GO_BUILDINFO_SCAN_CHUNK);
	if (!chunk) {
		return false;
	}
	bool found = false;
	RBinSection *sec;
	R_VEC_FOREACH (ld->sections, sec) {
		if (!filter (sec->name) || sec->size < min_hdr || sec->size > max_sec
				|| sec->paddr >= fsize || sec->size > fsize - sec->paddr) {
			continue;
		}
		const ut64 scan_end = (scan_limit && scan_limit < sec->size) ? scan_limit : sec->size;
		ut64 base = 0;
		while (scan_end >= min_hdr && base <= scan_end - min_hdr && !found) {
			const ut64 want = R_MIN ((ut64)GO_BUILDINFO_SCAN_CHUNK, scan_end - base);
			if (want < min_hdr || r_buf_read_at (ld->bf->buf, sec->paddr + base, chunk, (int)want) != (int)want) {
				break;
			}
			ut64 off;
			for (off = 0; off <= want - min_hdr; off += stride) {
				const ut64 abs_off = base + off;
				if (cb (ld, chunk, want, off, sec->paddr + abs_off, sec->size - abs_off, user)) {
					found = true;
					break;
				}
			}
			if (found || want < GO_BUILDINFO_SCAN_CHUNK || off == 0) {
				break;
			}
			base += off;
		}
		if (found) {
			break;
		}
	}
	free (chunk);
	return found;
}

static bool buildinfo_match_cb(RBinGoLoader *ld, const ut8 *chunk, ut64 want, ut64 off, ut64 paddr, ut64 avail, void *user) {
	(void)want;
	if (chunk[off] != 0xff || memcmp (chunk + off, GO_BUILDINFO_MAGIC, GO_BUILDINFO_MAGIC_LEN)) {
		return false;
	}
	RBinGoBuildInfo **out = (RBinGoBuildInfo **)user;
	*out = parse_buildinfo_slice (ld, paddr, avail);
	return *out != NULL;
}

static RBinGoBuildInfo *parse_buildinfo(RBinGoLoader *ld) {
	if (!ld || !ld->bf || !ld->bf->buf || !ld->sections) {
		return NULL;
	}
	const ut64 fsize = r_buf_size (ld->bf->buf);
	if (fsize == UT64_MAX) {
		return NULL;
	}
	RBinSection *sec;
	R_VEC_FOREACH (ld->sections, sec) {
		if (is_dedicated_buildinfo_section (sec->name) && sec->size >= GO_BUILDINFO_HEADER_LEN
				&& sec->size <= GO_BUILDINFO_MAX_SCAN && sec->paddr < fsize && sec->size <= fsize - sec->paddr) {
			RBinGoBuildInfo *bi = parse_buildinfo_slice (ld, sec->paddr, sec->size);
			if (bi) {
				return bi;
			}
		}
	}
	if (!ld->scan_data_sections) {
		return NULL;
	}
	RBinGoBuildInfo *bi = NULL;
	scan_sections_chunked (ld, is_pe_data_section, GO_BUILDINFO_HEADER_LEN, GO_BUILDINFO_ALIGN, GO_BUILDINFO_MAX_SCAN, GO_BUILDINFO_PE_BLIND_SCAN, buildinfo_match_cb, &bi);
	return bi;
}

static void buildinfo_free(RBinGoBuildInfo *bi) {
	if (bi) {
		free (bi->version);
		free (bi->modinfo);
		free (bi->path);
		free (bi->main_mod);
		free (bi);
	}
}

static bool is_go_indicator_section(const char *name) {
	return name && (is_dedicated_buildinfo_section (name)
		|| strstr (name, "note.go.buildid") || strstr (name, ".go.fipsinfo")
		|| strstr (name, "__go_fipsinfo") || strstr (name, ".go.module")
		|| strstr (name, "__go_module") || strstr (name, ".go_export"));
}

static bool has_go_section(const RVecRBinSection *sections) {
	RBinSection *sec;
	R_VEC_FOREACH (sections, sec) {
		if (is_go_indicator_section (sec->name)) {
			return true;
		}
	}
	return false;
}

static bool has_pe_fipsinfo(RBinGoLoader *ld) {
	if (!ld || !ld->bf || !ld->bf->buf || !ld->sections || !ld->scan_data_sections) {
		return false;
	}
	const ut64 fsize = r_buf_size (ld->bf->buf);
	if (fsize == UT64_MAX) {
		return false;
	}
	RBinSection *sec;
	R_VEC_FOREACH (ld->sections, sec) {
		if (sec->name && !strcmp (sec->name, ".data")
				&& sec->size >= GO_FIPSINFO_MAGIC_LEN
				&& sec->paddr < fsize && sec->size <= fsize - sec->paddr) {
			ut8 hdr[GO_FIPSINFO_MAGIC_LEN];
			if (r_buf_read_at (ld->bf->buf, sec->paddr, hdr, GO_FIPSINFO_MAGIC_LEN) == GO_FIPSINFO_MAGIC_LEN
					&& !memcmp (hdr, GO_FIPSINFO_MAGIC, GO_FIPSINFO_MAGIC_LEN)) {
				return true;
			}
		}
	}
	return false;
}

R_IPI bool r_bin_go_load_buildinfo(RBinGoLoader *ld, RBinInfo *info) {
	RBinGoBuildInfo *bi = parse_buildinfo (ld);
	if (!bi) {
		if (ld && info && (has_go_section (ld->sections) || has_pe_fipsinfo (ld))) {
			info->lang = "go";
			return true;
		}
		return false;
	}
	info->lang = "go";
	if (R_STR_ISNOTEMPTY (bi->version)) {
		free (info->compiler);
		info->compiler = strdup (bi->version);
	}
	RBinFile *bf = ld->bf;
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	Sdb *root = (plugin && plugin->get_sdb) ? plugin->get_sdb (bf) : bf->sdb;
	if (root) {
		Sdb *db = sdb_ns (root, "go.buildinfo", true);
		if (db) {
			sdb_set (db, "version", bi->version, 0);
			sdb_num_set (db, "ptr_size", bi->ptr_size, 0);
			sdb_set (db, "endian", bi->big_endian ? "big" : "little", 0);
			if (R_STR_ISNOTEMPTY (bi->path)) {
				sdb_set (db, "path", bi->path, 0);
			}
			if (R_STR_ISNOTEMPTY (bi->main_mod)) {
				sdb_set (db, "main", bi->main_mod, 0);
			}
			if (R_STR_ISNOTEMPTY (bi->modinfo)) {
				sdb_set (db, "modinfo", bi->modinfo, 0);
			}
		}
	}
	buildinfo_free (bi);
	return true;
}

#define GO_PCLNTAB_MAGIC_120 0xfffffff1U
#define GO_PCLNTAB_MAGIC_118 0xfffffff0U
#define GO_PCLNTAB_MAGIC_116 0xfffffffaU
#define GO_PCLNTAB_MAGIC_12  0xfffffffbU
#define GO_PCLNTAB_MAX_SIZE  (64ULL * 1024ULL * 1024ULL)
#define GO_PCLNTAB_MAX_NAME  4096
#define GO_PCLNTAB_MIN_HDR   16
#define GO_PCLNTAB_MAX_HDR   72

typedef struct {
	ut32 magic;
	ut8 min_lc;
	ut8 ptr_size;
	ut64 nfunc;
	ut64 text_start;
	ut64 funcname_offset;
	ut64 cu_offset;
	ut64 filetab_offset;
	ut64 pctab_offset;
	ut64 pcln_offset;
	ut64 functab_offset;
} GoPcHdr;

static bool pcln_u32(const ut8 *buf, ut64 size, ut64 off, bool be, ut32 *out) {
	if (off > size || size - off < 4) {
		return false;
	}
	*out = r_read_ble32 (buf + off, be);
	return true;
}

static bool pcln_ptr(const ut8 *buf, ut64 size, ut64 off, ut8 psz, bool be, ut64 *out) {
	if (off > size || size - off < psz) {
		return false;
	}
	*out = (psz == 4) ? (ut64)r_read_ble32 (buf + off, be) : r_read_ble64 (buf + off, be);
	return true;
}

static char *pcln_cstr(const ut8 *buf, ut64 size, ut64 off) {
	if (off >= size) {
		return NULL;
	}
	ut64 avail = R_MIN (size - off, (ut64)GO_PCLNTAB_MAX_NAME);
	return r_str_ndup ((const char *)(buf + off), (int)avail);
}

static st64 pcln_zigzag(ut64 v) {
	return (v & 1) ? -(st64)((v + 1) >> 1) : (st64)(v >> 1);
}

static char *pcln_first_source_file(const ut8 *buf, ut64 size, const GoPcHdr *h, bool be, ut32 pcfile_off, ut32 cu_off) {
	if (!pcfile_off || !h->pctab_offset || !h->filetab_offset || !h->cu_offset
			|| h->pctab_offset >= size || h->filetab_offset >= size || h->cu_offset >= size) {
		return NULL;
	}
	ut64 pos = h->pctab_offset + pcfile_off;
	if (pos >= size) {
		return NULL;
	}
	ut64 uvdelta = 0, used = 0;
	if (!read_uvarint (buf, size, pos, &uvdelta, &used) || !uvdelta) {
		return NULL;
	}
	st64 fileidx = -1 + pcln_zigzag (uvdelta);
	if (fileidx < 0) {
		return NULL;
	}
	const ut64 cu_idx = (ut64)cu_off + (ut64)fileidx;
	if (cu_idx > (size - h->cu_offset) / 4) {
		return NULL;
	}
	ut32 file_off = 0;
	if (!pcln_u32 (buf, size, h->cu_offset + cu_idx * 4, be, &file_off) || file_off == UT32_MAX) {
		return NULL;
	}
	if (file_off >= size - h->filetab_offset) {
		return NULL;
	}
	return pcln_cstr (buf, size, h->filetab_offset + file_off);
}

static bool pcln_valid_header_bytes(const ut8 *buf, ut64 size, ut64 off, bool be, ut32 *magic_out) {
	ut32 magic = 0;
	if (!pcln_u32 (buf, size, off, be, &magic)) {
		return false;
	}
	if (magic != GO_PCLNTAB_MAGIC_120 && magic != GO_PCLNTAB_MAGIC_118
			&& magic != GO_PCLNTAB_MAGIC_116 && magic != GO_PCLNTAB_MAGIC_12) {
		return false;
	}
	if (off > size || size - off < 8) {
		return false;
	}
	const ut8 pad1 = buf[off + 4], pad2 = buf[off + 5];
	const ut8 min_lc = buf[off + 6], ptr_size = buf[off + 7];
	if (pad1 || pad2 || (ptr_size != 4 && ptr_size != 8)
			|| (min_lc != 1 && min_lc != 2 && min_lc != 4)) {
		return false;
	}
	if (magic_out) {
		*magic_out = magic;
	}
	return true;
}

static bool pcln_parse_header(const ut8 *buf, ut64 buf_size, ut64 total_size, bool be, GoPcHdr *h) {
	memset (h, 0, sizeof (*h));
	if (!pcln_valid_header_bytes (buf, buf_size, 0, be, &h->magic)) {
		return false;
	}
	h->min_lc = buf[6];
	h->ptr_size = buf[7];
	ut64 off = 8;
	if (!pcln_ptr (buf, buf_size, off, h->ptr_size, be, &h->nfunc) || !h->nfunc) {
		return false;
	}
	off += h->ptr_size;
	const bool is_118_plus = (h->magic == GO_PCLNTAB_MAGIC_118 || h->magic == GO_PCLNTAB_MAGIC_120);
	const ut64 entry_sz = is_118_plus ? 8 : (ut64)h->ptr_size * 2;
	if (h->magic == GO_PCLNTAB_MAGIC_12) {
		h->functab_offset = off;
		return h->functab_offset < total_size && h->nfunc <= (total_size - h->functab_offset) / entry_sz;
	}
	ut64 nfiles = 0;
	if (!pcln_ptr (buf, buf_size, off, h->ptr_size, be, &nfiles)) {
		return false;
	}
	(void)nfiles;
	off += h->ptr_size;
	if (h->magic != GO_PCLNTAB_MAGIC_116) {
		if (!pcln_ptr (buf, buf_size, off, h->ptr_size, be, &h->text_start)) {
			return false;
		}
		off += h->ptr_size;
	}
	if (!pcln_ptr (buf, buf_size, off, h->ptr_size, be, &h->funcname_offset)
			|| !pcln_ptr (buf, buf_size, off + h->ptr_size, h->ptr_size, be, &h->cu_offset)
			|| !pcln_ptr (buf, buf_size, off + h->ptr_size * 2, h->ptr_size, be, &h->filetab_offset)
			|| !pcln_ptr (buf, buf_size, off + h->ptr_size * 3, h->ptr_size, be, &h->pctab_offset)
			|| !pcln_ptr (buf, buf_size, off + h->ptr_size * 4, h->ptr_size, be, &h->pcln_offset)) {
		return false;
	}
	h->functab_offset = h->pcln_offset;
	if (h->functab_offset >= total_size || h->funcname_offset >= total_size
			|| h->cu_offset >= total_size || h->filetab_offset >= total_size
			|| h->pctab_offset >= total_size) {
		return false;
	}
	return h->nfunc <= (total_size - h->functab_offset) / entry_sz;
}

static ut64 pcln_text_vaddr(const RVecRBinSection *sections) {
	RBinSection *s;
	R_VEC_FOREACH (sections, s) {
		if (s->name && (!strcmp (s->name, ".text") || !strcmp (s->name, "__text")
				|| r_str_endswith (s->name, ".__text"))) {
			return s->vaddr;
		}
	}
	return 0;
}

static bool pcln_load_from_slice(RBinGoLoader *ld, ut64 paddr, ut64 size, RVecRBinSymbol *symbols) {
	if (size < GO_PCLNTAB_MIN_HDR || size > GO_PCLNTAB_MAX_SIZE) {
		return false;
	}
	ut8 *buf = malloc ((size_t)size);
	if (!buf) {
		return false;
	}
	if (r_buf_read_at (ld->bf->buf, paddr, buf, (int)size) != (int)size) {
		free (buf);
		return false;
	}
	const bool be = ld->big_endian;
	GoPcHdr h;
	if (!pcln_parse_header (buf, size, size, be, &h)) {
		free (buf);
		return false;
	}
	const bool is_118_plus = (h.magic == GO_PCLNTAB_MAGIC_118 || h.magic == GO_PCLNTAB_MAGIC_120);
	const ut64 entry_sz = is_118_plus ? 8 : (ut64)h.ptr_size * 2;
	const ut64 max_entries = (size - h.functab_offset) / entry_sz;
	ut64 nfunc = R_MIN (h.nfunc, max_entries);
	const int limit = ld->bf->rbin ? ld->bf->rbin->options.limit : 0;
	if (limit > 0 && nfunc > (ut64)limit) {
		nfunc = (ut64)limit;
	}
	const ut64 text_base = is_118_plus
		? (h.text_start ? h.text_start : pcln_text_vaddr (ld->sections))
		: 0;

	HtUU *seen = ht_uu_new0 ();
	ut64 existing_idx = 0;
	RBinSymbol *existing;
	R_VEC_FOREACH (symbols, existing) {
		if (existing->vaddr && existing->vaddr != UT64_MAX && seen) {
			ht_uu_insert (seen, existing->vaddr, existing_idx);
		}
		existing_idx++;
	}

	RBinAddrLineStore *als = &ld->bf->addrline;
	ut64 copied_bytes = 0;
	ut64 i;
	for (i = 0; i < nfunc; i++) {
		const ut64 eoff = h.functab_offset + i * entry_sz;
		ut64 addr = 0, funcoff = 0, next_addr = 0;
		if (is_118_plus) {
			ut32 e32 = 0, f32 = 0;
			if (!pcln_u32 (buf, size, eoff, be, &e32) || !pcln_u32 (buf, size, eoff + 4, be, &f32)) {
				break;
			}
			addr = text_base + e32;
			funcoff = h.pcln_offset + f32;
			ut32 n32 = 0;
			if (i + 1 < max_entries && pcln_u32 (buf, size, eoff + entry_sz, be, &n32)) {
				next_addr = text_base + n32;
			}
		} else {
			if (!pcln_ptr (buf, size, eoff, h.ptr_size, be, &addr)
					|| !pcln_ptr (buf, size, eoff + h.ptr_size, h.ptr_size, be, &funcoff)) {
				break;
			}
			if (h.magic == GO_PCLNTAB_MAGIC_116) {
				funcoff += h.pcln_offset;
			}
			if (i + 1 < max_entries) {
				(void)pcln_ptr (buf, size, eoff + entry_sz, h.ptr_size, be, &next_addr);
			}
		}
		if (!addr || funcoff >= size) {
			continue;
		}
		ut32 nameoff_u = 0;
		const ut64 name_field = is_118_plus ? (funcoff + 4) : (funcoff + h.ptr_size);
		if (!pcln_u32 (buf, size, name_field, be, &nameoff_u)) {
			continue;
		}
		const st32 nameoff = (st32)nameoff_u;
		if (nameoff < 0) {
			continue;
		}
		const ut64 name_abs = (h.magic == GO_PCLNTAB_MAGIC_12)
			? (ut64)nameoff
			: (h.funcname_offset + (ut64)nameoff);
		char *name = pcln_cstr (buf, size, name_abs);
		if (R_STR_ISEMPTY (name)) {
			free (name);
			continue;
		}
		// Shared nameoff entries must not amplify allocations beyond bounded table size.
		copied_bytes += strlen (name);
		if (copied_bytes > size * 2) {
			R_LOG_WARN ("gopclntab function names exceed table size");
			free (name);
			break;
		}
		const ut64 fsize = (next_addr > addr) ? (next_addr - addr) : 0;
		if (is_118_plus && als && als->al_add) {
			ut32 pcfile = 0, cu_off = 0, sline_u = 0;
			if (pcln_u32 (buf, size, funcoff + 20, be, &pcfile)
					&& pcln_u32 (buf, size, funcoff + 32, be, &cu_off)) {
				char *src = pcln_first_source_file (buf, size, &h, be, pcfile, cu_off);
				if (R_STR_ISNOTEMPTY (src)) {
					copied_bytes += strlen (src);
					if (copied_bytes > size * 2) {
						R_LOG_WARN ("gopclntab source names exceed table size");
						free (src);
						free (name);
						break;
					}
					st32 sline = 0;
					if (h.magic == GO_PCLNTAB_MAGIC_120 && pcln_u32 (buf, size, funcoff + 36, be, &sline_u)) {
						sline = (st32)sline_u;
					}
					als->al_add (als, addr, src, NULL, sline > 0 ? (ut32)sline : 0, 0);
				}
				free (src);
			}
		}
		bool found_dup = false;
		const ut64 dup_idx = seen ? ht_uu_find (seen, addr, &found_dup) : 0;
		if (found_dup) {
			RBinSymbol *dup = RVecRBinSymbol_at (symbols, (size_t)dup_idx);
			if (dup && !dup->attr.size && fsize) {
				dup->attr.size = fsize;
			}
			free (name);
			continue;
		}
		const ut64 new_idx = (ut64)RVecRBinSymbol_length (symbols);
		RBinSymbol *sym = RVecRBinSymbol_emplace_back (symbols);
		if (!sym) {
			free (name);
			break;
		}
		memset (sym, 0, sizeof (*sym));
		sym->name = r_bin_name_new (name);
		free (name);
		sym->vaddr = addr;
		sym->paddr = resolve_v2p (ld, addr);
		sym->attr.size = fsize;
		sym->attr.lang = R_BIN_LANG_GO;
		sym->type = R_BIN_TYPE_FUNC_STR;
		sym->bind = R_BIN_BIND_LOCAL_STR;
		if (seen) {
			ht_uu_insert (seen, addr, new_idx);
		}
	}
	ht_uu_free (seen);
	free (buf);
	return true;
}

static bool pcln_match_cb(RBinGoLoader *ld, const ut8 *chunk, ut64 want, ut64 off, ut64 paddr, ut64 avail, void *user) {
	if (!pcln_valid_header_bytes (chunk, want, off, ld->big_endian, NULL)) {
		return false;
	}
	const ut8 *hdr_buf = chunk + off;
	ut64 hdr_len = want - off;
	ut8 tmp[GO_PCLNTAB_MAX_HDR];
	if (hdr_len < GO_PCLNTAB_MAX_HDR && avail > hdr_len) {
		const ut64 need = R_MIN (avail, (ut64)GO_PCLNTAB_MAX_HDR);
		if (r_buf_read_at (ld->bf->buf, paddr, tmp, (int)need) != (int)need) {
			return false;
		}
		hdr_buf = tmp;
		hdr_len = need;
	}
	GoPcHdr h;
	if (!pcln_parse_header (hdr_buf, hdr_len, avail, ld->big_endian, &h)) {
		return false;
	}
	return pcln_load_from_slice (ld, paddr, avail, (RVecRBinSymbol *)user);
}

R_IPI bool r_bin_go_load_symbols(RBinGoLoader *ld, RVecRBinSymbol *symbols) {
	if (!ld || !ld->bf || !ld->bf->buf || !ld->sections || !symbols) {
		return false;
	}
	const ut64 fsize = r_buf_size (ld->bf->buf);
	if (fsize == UT64_MAX) {
		return false;
	}
	RBinSection *sec;
	R_VEC_FOREACH (ld->sections, sec) {
		if (sec->name && (strstr (sec->name, ".gopclntab") || strstr (sec->name, "__gopclntab"))) {
			if (sec->paddr < fsize && sec->size <= fsize - sec->paddr) {
				if (pcln_load_from_slice (ld, sec->paddr, sec->size, symbols)) {
					return true;
				}
			}
		}
	}
	RBinInfo *info = ld->bf->bo ? ld->bf->bo->info : NULL;
	const bool is_go = (info && info->lang && !strcmp (info->lang, "go"))
		|| has_go_section (ld->sections);
	if (!is_go) {
		return false;
	}
	return scan_sections_chunked (ld, is_pclntab_fallback_section, GO_PCLNTAB_MIN_HDR, 8, GO_PCLNTAB_MAX_SIZE, 0, pcln_match_cb, symbols);
}
