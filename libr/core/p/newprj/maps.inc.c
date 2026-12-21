/* radare - MIT - Copyright 2024-2026 - pancake */

#define R_LOG_ORIGIN "prj"

#include "newprj.h"
#include <r_util/r_json.h>

#define RPRJ_MOD_MATCH_MIN_SCORE 60
// modules and maps both come from the project file, bound the pairs scored on open
#define RPRJ_MOD_MATCH_MAX_PAIRS (1 << 22)
// longer names are not compared, scoring a pair must stay cheap
#define RPRJ_MOD_NAME_MAXLEN 4096

typedef struct {
	ut64 file;
	ut64 base;
	ut64 name;
} RPrjNameKey;

typedef struct {
	R2ProjectMod *mod;
	RPrjNameKey key;
	int id;
	bool matched;
} RPrjModSlot;

typedef struct {
	int mod_order;
	int map_order;
	int score;
	int distance;
} RPrjModMatch;

static ut64 rprj_range_size(ut64 min, ut64 max) {
	return max >= min? max - min + 1: 0;
}

static ut64 rprj_range_end(ut64 start, ut64 size) {
	if (!size) {
		return start;
	}
	if (UT64_MAX - start < size - 1) {
		return UT64_MAX;
	}
	return start + size - 1;
}

static ut32 rprj_checksum_update(ut32 csum, const ut8 *buf, int len) {
	int i;
	for (i = 0; i < len; i++) {
		csum = (csum << 1) ^ buf[i] ^ (csum & 1);
	}
	return csum;
}

static ut32 rprj_checksum(RCore *core, ut64 va, ut64 size) {
	if (!size) {
		return 0;
	}
	ut32 csum = 0;
	ut8 buf[1024];
	ut64 samples[3] = { va, va, va };
	const int sample_size = (int)R_MIN ((ut64)sizeof (buf), size);
	if (size > (ut64)sample_size) {
		const ut64 end = rprj_range_end (va, size);
		const ut64 last = end - (ut64)sample_size + 1;
		samples[1] = va + (size / 2);
		if (samples[1] > last) {
			samples[1] = last;
		}
		samples[2] = last;
	}
	int i;
	for (i = 0; i < 3; i++) {
		if (i && samples[i] == samples[i - 1]) {
			continue;
		}
		const int n = r_io_nread_at (core->io, samples[i], buf, sample_size);
		if (n > 0) {
			csum = rprj_checksum_update (csum ^ (ut32)(samples[i] - va), buf, n);
		}
	}
	return csum;
}

static void rprj_map_add(RPrjCursor *cur, RVecPrjMap *maps, const char *name, const char *file, ut64 pmin, ut64 pmax, ut64 vmin, ut64 vmax, int perm) {
	if (vmax < vmin) {
		return;
	}
	RPrjMap *map = RVecPrjMap_emplace_back (maps);
	if (!map) {
		return;
	}
	map->name = R_STR_ISNOTEMPTY (name)? strdup (name): NULL;
	map->file = R_STR_ISNOTEMPTY (file)? strdup (file): NULL;
	map->pmin = pmin;
	map->pmax = pmax;
	map->vmin = vmin;
	map->vmax = vmax;
	map->perm = perm;
	map->csum = rprj_checksum (cur->core, vmin, rprj_range_size (vmin, vmax));
}

static int rprj_map_cmp(const RPrjMap *ma, const RPrjMap *mb) {
	if (ma->vmin < mb->vmin) {
		return -1;
	}
	if (ma->vmin > mb->vmin) {
		return 1;
	}
	return ma->vmax < mb->vmax? -1: ma->vmax > mb->vmax;
}

static RVecPrjMap *rprj_maps_done(RVecPrjMap *maps) {
	if (RVecPrjMap_empty (maps)) {
		RVecPrjMap_free (maps);
		return NULL;
	}
	RVecPrjMap_sort (maps, rprj_map_cmp);
	return maps;
}

static void rprj_maps_from_debug_list(RPrjCursor *cur, RVecPrjMap *maps, RList *src) {
	RListIter *iter;
	RDebugMap *dm;
	r_list_foreach (src, iter, dm) {
		if (!dm || dm->addr_end <= dm->addr) {
			continue;
		}
		const ut64 size = dm->addr_end - dm->addr;
		const ut64 pmax = rprj_range_end (dm->offset, size);
		rprj_map_add (cur, maps, dm->name, dm->file, dm->offset, pmax,
			dm->addr, dm->addr_end - 1, dm->perm);
	}
}

static RVecPrjMap *rprj_maps_from_debug(RPrjCursor *cur) {
	RCore *core = cur->core;
	if (!core->dbg || !r_config_get_b (core->config, "cfg.debug")) {
		return NULL;
	}
	RVecPrjMap *maps = RVecPrjMap_new ();
	r_debug_map_sync (core->dbg);
	rprj_maps_from_debug_list (cur, maps, core->dbg->maps);
	rprj_maps_from_debug_list (cur, maps, core->dbg->maps_user);
	return rprj_maps_done (maps);
}

static bool rprj_json_get_ut64(const RJson *json, const char *key, ut64 *out) {
	const RJson *field = r_json_get (json, key);
	if (!field) {
		return false;
	}
	switch (field->type) {
	case R_JSON_STRING:
		*out = r_num_get (NULL, field->str_value);
		return true;
	case R_JSON_INTEGER:
	case R_JSON_BOOLEAN:
		*out = field->num.u_value;
		return true;
	case R_JSON_DOUBLE:
		*out = (ut64)field->num.dbl_value;
		return true;
	default:
		return false;
	}
}

static bool rprj_json_map_bounds(const RJson *item, ut64 *vmin, ut64 *vmax) {
	if (!rprj_json_get_ut64 (item, "addr", vmin)
			&& !rprj_json_get_ut64 (item, "base", vmin)
			&& !rprj_json_get_ut64 (item, "from", vmin)
			&& !rprj_json_get_ut64 (item, "start", vmin)) {
		return false;
	}
	ut64 size = 0;
	if (rprj_json_get_ut64 (item, "size", &size) && size > 0) {
		*vmax = rprj_range_end (*vmin, size);
		return true;
	}
	ut64 end = 0;
	if (!rprj_json_get_ut64 (item, "addr_end", &end)
			&& !rprj_json_get_ut64 (item, "end", &end)
			&& !rprj_json_get_ut64 (item, "to", &end)) {
		return false;
	}
	if (end <= *vmin) {
		return false;
	}
	*vmax = end - 1;
	return true;
}

static const char *rprj_json_map_file(const RJson *item) {
	const char *file = r_json_get_str (item, "file");
	if (R_STR_ISNOTEMPTY (file)) {
		return file;
	}
	const RJson *file_obj = r_json_get (item, "file");
	if (file_obj && file_obj->type == R_JSON_OBJECT) {
		file = r_json_get_str (file_obj, "path");
		if (R_STR_ISNOTEMPTY (file)) {
			return file;
		}
	}
	return r_json_get_str (item, "path");
}

static void rprj_json_map_offset(const RJson *item, ut64 *pmin) {
	if (rprj_json_get_ut64 (item, "offset", pmin)) {
		return;
	}
	const RJson *file_obj = r_json_get (item, "file");
	if (file_obj && file_obj->type == R_JSON_OBJECT) {
		rprj_json_get_ut64 (file_obj, "offset", pmin);
	}
}

static RVecPrjMap *rprj_maps_from_iosystem(RPrjCursor *cur) {
	RCore *core = cur->core;
	if (!core->io->desc) {
		return NULL;
	}
	char *json_text = r_io_system (core->io, "dmj");
	if (R_STR_ISEMPTY (json_text)) {
		free (json_text);
		return NULL;
	}
	RJson *json = r_json_parsedup (json_text);
	free (json_text);
	if (!json || json->type != R_JSON_ARRAY) {
		r_json_free (json);
		return NULL;
	}
	RVecPrjMap *maps = RVecPrjMap_new ();
	size_t i;
	for (i = 0; i < json->children.count; i++) {
		const RJson *item = r_json_item (json, i);
		if (!item || item->type != R_JSON_OBJECT) {
			continue;
		}
		ut64 vmin = 0;
		ut64 vmax = 0;
		if (!rprj_json_map_bounds (item, &vmin, &vmax)) {
			continue;
		}
		ut64 pmin = 0;
		rprj_json_map_offset (item, &pmin);
		ut64 pmax = rprj_range_end (pmin, rprj_range_size (vmin, vmax));
		const char *name = r_json_get_str (item, "name");
		const char *file = rprj_json_map_file (item);
		const char *perm = r_json_get_str (item, "perm");
		if (R_STR_ISEMPTY (perm)) {
			perm = r_json_get_str (item, "protection");
		}
		rprj_map_add (cur, maps, name, file, pmin, pmax, vmin, vmax,
			R_STR_ISNOTEMPTY (perm)? r_str_rwx (perm): -1);
	}
	r_json_free (json);
	return rprj_maps_done (maps);
}

static bool uri_isinmemory(const char *uri) {
	return R_STR_STARTSWITH_ANY (uri, "malloc://", "hex://", "null://", "sparse://");
}

static RVecPrjMap *rprj_maps_from_io(RPrjCursor *cur) {
	RCore *core = cur->core;
	RVecPrjMap *maps = RVecPrjMap_new ();
	RIDStorage *storage = &core->io->maps;
	ut32 mapid;
	if (!r_id_storage_get_lowest (storage, &mapid)) {
		return rprj_maps_done (maps);
	}
	do {
		RIOMap *m = r_id_storage_get (storage, mapid);
		if (!m) {
			continue;
		}
		const ut64 va = r_io_map_from (m);
		const ut64 va_end = r_io_map_to (m);
		const ut64 pa = m->delta;
		const ut64 pa_size = r_itv_size (m->itv);
		const ut64 pa_end = rprj_range_end (pa, pa_size);
		const RIODesc *desc = r_io_desc_get (core->io, m->fd);
		const char *file = desc? desc->uri: NULL;
		const bool in_memory = uri_isinmemory (file);
		// File plugins may strip the scheme from uri, while hex writes update only uri.
		if (!in_memory && desc && R_STR_ISNOTEMPTY (desc->name)) {
			file = desc->name;
		}
		int perm = m->perm;
		// Preserve the map's write bit even when the file was reopened read-only.
		if ((m->sperm & R_PERM_W) && !in_memory) {
			perm |= R_PERM_W;
		}
		rprj_map_add (cur, maps, r_str_get (m->name), file, pa, pa_end, va, va_end, perm);
	} while (r_id_storage_get_next (storage, &mapid));
	return rprj_maps_done (maps);
}

static RVecPrjMap *rprj_maps_current(RPrjCursor *cur) {
	RVecPrjMap *maps = rprj_maps_from_debug (cur);
	if (maps) {
		const char *plugin_name = R_UNWRAP4 (cur->core->dbg, current, plugin, meta.name);
		cur->remote_maps = !plugin_name || strcmp (plugin_name, "native");
		return maps;
	}
	maps = rprj_maps_from_iosystem (cur);
	cur->remote_maps = maps != NULL;
	return maps? maps: rprj_maps_from_io (cur);
}

static R2ProjectAddr rprj_mod_addr(RPrjCursor *cur, ut64 addr) {
	ut32 id = 0;
	R2ProjectMod *mod;
	R_VEC_FOREACH (&cur->mods, mod) {
		if (addr < mod->vmin) {
			break;
		}
		if (addr <= mod->vmax) {
			return (R2ProjectAddr) { .mod = id, .delta = addr - mod->vmin };
		}
		id++;
	}
	return (R2ProjectAddr) { .mod = UT32_MAX, .delta = addr };
}

static bool rprj_mod_va(RPrjCursor *cur, R2ProjectAddr *addr, ut64 *va) {
	if (addr->mod == UT32_MAX) {
		*va = addr->delta;
		return true;
	}
	R2ProjectMod *mod = RVecPrjMod_at (&cur->mods, addr->mod);
	if (!mod || mod->vmax < mod->vmin || addr->delta > mod->vmax - mod->vmin) {
		return false;
	}
	*va = mod->vmin + addr->delta;
	return true;
}

// MAPS and MODS share the same layout except for the final permission or checksum word.
static bool rprj_region_read(RBuffer *b, R2ProjectMod *mod, ut32 *value) {
	ut8 buf[RPRJ_REGION_SIZE];
	if (!rprj_read_exact (b, buf, sizeof (buf))) {
		return false;
	}
	mod->name = r_read_le32 (buf + r_offsetof (R2ProjectMod, name));
	mod->file = r_read_le32 (buf + r_offsetof (R2ProjectMod, file));
	mod->pmin = r_read_le64 (buf + r_offsetof (R2ProjectMod, pmin));
	mod->pmax = r_read_le64 (buf + r_offsetof (R2ProjectMod, pmax));
	mod->vmin = r_read_le64 (buf + r_offsetof (R2ProjectMod, vmin));
	mod->vmax = r_read_le64 (buf + r_offsetof (R2ProjectMod, vmax));
	*value = r_read_le32 (buf + r_offsetof (R2ProjectMod, csum));
	return true;
}

static void rprj_region_write(RBuffer *b, const R2ProjectMod *mod, ut32 value) {
	ut8 buf[RPRJ_REGION_SIZE] = {0};
	r_write_le32 (buf + r_offsetof (R2ProjectMod, name), mod->name);
	r_write_le32 (buf + r_offsetof (R2ProjectMod, file), mod->file);
	r_write_le64 (buf + r_offsetof (R2ProjectMod, pmin), mod->pmin);
	r_write_le64 (buf + r_offsetof (R2ProjectMod, pmax), mod->pmax);
	r_write_le64 (buf + r_offsetof (R2ProjectMod, vmin), mod->vmin);
	r_write_le64 (buf + r_offsetof (R2ProjectMod, vmax), mod->vmax);
	r_write_le32 (buf + r_offsetof (R2ProjectMod, csum), value);
	r_buf_write (b, buf, sizeof (buf));
}

static void rprj_maps_write(RPrjCursor *cur) {
	if (!cur->maps) {
		return;
	}
	const RIODesc *desc = cur->core->io->desc;
	const char *fallback_uri = desc? desc->uri: NULL;
	ut32 fallback_file = UT32_MAX;
	ut32 empty_name = UT32_MAX;
	RPrjMap *map;
	R_VEC_FOREACH (cur->maps, map) {
		R2ProjectMod *mod = RVecPrjMod_emplace_back (&cur->mods);
		mod->name = R_STR_ISNOTEMPTY (map->name)? rprj_st_append (cur->st, map->name): UT32_MAX;
		const ut32 file = map->file? rprj_st_append (cur->st, map->file): UT32_MAX;
		const bool use_fallback = cur->remote_maps || !map->file;
		if (use_fallback && fallback_file == UT32_MAX && R_STR_ISNOTEMPTY (fallback_uri)) {
			fallback_file = rprj_st_append (cur->st, fallback_uri);
		}
		mod->file = use_fallback? fallback_file: file;
		mod->pmin = map->pmin;
		mod->pmax = map->pmax;
		mod->vmin = map->vmin;
		mod->vmax = map->vmax;
		mod->csum = map->csum;
		if (mod->file != UT32_MAX) {
			rprj_region_write (cur->b, mod, map->perm);
		}
		// Modules use an empty name and never inherit the fallback map URI.
		if (R_STR_ISEMPTY (map->name)) {
			if (empty_name == UT32_MAX) {
				empty_name = rprj_st_append (cur->st, "");
			}
			mod->name = empty_name;
		}
		mod->file = file;
	}
}

static void rprj_mods_write(RPrjCursor *cur) {
	R2ProjectMod *mod;
	R_VEC_FOREACH (&cur->mods, mod) {
		rprj_region_write (cur->b, mod, mod->csum);
	}
}

// reading a pipe blocks until its writer closes it, which may be r2 itself
static bool uri_ispipe(const char *uri) {
#if R2__UNIX__
	struct stat st;
	return !strstr (uri, "://") && stat (uri, &st) == 0 && S_ISFIFO (st.st_mode);
#else
	return false;
#endif
}

// sandboxed projects only restore maps that do not touch the filesystem
static RIOPlugin *rprj_map_plugin(RIO *io, const char *uri, bool sandbox, bool in_memory) {
	const bool has_scheme = strstr (uri, "://") != NULL;
	if (!in_memory && (sandbox || (has_scheme && !R_STR_STARTSWITH_ANY (uri, "ihex://", "xalz://", "zip://")))) {
		return NULL;
	}
	RIOPlugin *plugin = r_io_plugin_resolve (io, uri, false);
	if (!has_scheme || !plugin) {
		return plugin;
	}
	const char *name = plugin->meta.name;
	if (name && ((r_str_startswith (uri, name) && r_str_startswith (uri + strlen (name), "://"))
			|| (!strcmp (name, "malloc") && r_str_startswith (uri, "hex://")))) {
		return plugin;
	}
	return NULL;
}

static void rprj_maps_restore(RPrjCursor *cur, ut64 next_entry) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	while (rprj_entry_has (b, next_entry, RPRJ_REGION_SIZE)) {
		R2ProjectMod map;
		ut32 permissions;
		if (!rprj_region_read (b, &map, &permissions) || map.vmax < map.vmin || map.pmax < map.pmin) {
			break;
		}
		const char *uri = rprj_st_get (cur->st, map.file);
		if (!uri) {
			continue;
		}
		const bool in_memory = uri_isinmemory (uri);
		RIOPlugin *plugin = rprj_map_plugin (core->io, uri, cur->sandbox, in_memory);
		if (!plugin) {
			R_LOG_WARN ("Skipping project map with disallowed URI handler");
			continue;
		}
		if (uri_ispipe (uri)) {
			R_LOG_WARN ("Skipping project map backed by a pipe");
			continue;
		}
		const int perm = permissions & R_PERM_RWX;
		RIODesc *d = r_io_desc_get_byuri (core->io, uri);
		if (!d) {
			// a saved map never grants write access to the file behind it, use oo+ for that
			const int open_perm = in_memory? perm: perm & ~R_PERM_W;
			d = r_io_desc_open_plugin (core->io, plugin, uri, open_perm? open_perm: R_PERM_R, 0644);
		}
		if (!d) {
			continue;
		}
		RIOMap *m = r_io_map_add (core->io, d->fd, perm, map.pmin, map.vmin, rprj_range_size (map.vmin, map.vmax));
		const char *name = rprj_st_get (cur->st, map.name);
		if (m && R_STR_ISNOTEMPTY (name)) {
			r_io_map_set_name (m, name);
		}
		r_io_use_fd (core->io, d->fd);
	}
}

static int rprj_mod_slot_cmp(const void *a, const void *b) {
	const RPrjModSlot *ma = (const RPrjModSlot *)a;
	const RPrjModSlot *mb = (const RPrjModSlot *)b;
	if (ma->mod->vmin < mb->mod->vmin) {
		return -1;
	}
	if (ma->mod->vmin > mb->mod->vmin) {
		return 1;
	}
	return ma->id - mb->id;
}

static int rprj_match_cmp(const void *a, const void *b) {
	const RPrjModMatch *ma = (const RPrjModMatch *)a;
	const RPrjModMatch *mb = (const RPrjModMatch *)b;
	if (ma->score != mb->score) {
		return mb->score - ma->score;
	}
	if (ma->distance != mb->distance) {
		return ma->distance - mb->distance;
	}
	if (ma->mod_order != mb->mod_order) {
		return ma->mod_order - mb->mod_order;
	}
	return ma->map_order - mb->map_order;
}

static int rprj_mod_size_score(ut64 saved_size, ut64 map_size) {
	if (!saved_size || !map_size) {
		return 0;
	}
	if (saved_size == map_size) {
		return 30;
	}
	const ut64 min = R_MIN (saved_size, map_size);
	const ut64 max = R_MAX (saved_size, map_size);
	return min >= max - (max / 10)? 10: 0;
}

static ut64 rprj_name_hash(const char *s) {
	if (R_STR_ISEMPTY (s) || r_str_nlen (s, RPRJ_MOD_NAME_MAXLEN + 1) > RPRJ_MOD_NAME_MAXLEN) {
		return 0;
	}
	return r_str_hash64 (s) | 1;
}

static RPrjNameKey rprj_name_key(const char *file, const char *name) {
	const ut64 fh = rprj_name_hash (file);
	return (RPrjNameKey) {
		.file = fh,
		.base = fh? rprj_name_hash (r_file_basename (file)): 0,
		.name = rprj_name_hash (name),
	};
}

// names are compared by hash, a collision only changes the score of a pair
static int rprj_mod_name_score(ut64 a, ut64 b, ut64 abase, ut64 bbase, int exact, int base) {
	if (!a || !b) {
		return 0;
	}
	if (a == b) {
		return exact;
	}
	return (abase && abase == bbase)? base: 0;
}

static int rprj_mod_neighbor_score(RPrjModSlot *mods, int nmods, RVecPrjMap *maps, const RPrjNameKey *mapkeys, int nmaps, int mi, int ci, int dir) {
	const int smi = mi + dir;
	const int cmi = ci + dir;
	if (smi < 0 || smi >= nmods || cmi < 0 || cmi >= nmaps) {
		return smi == cmi? 5: 0;
	}
	R2ProjectMod *mod = mods[smi].mod;
	RPrjMap *map = RVecPrjMap_at (maps, cmi);
	int score = 0;
	if (mod->csum && mod->csum == map->csum) {
		score += 35;
	}
	score += rprj_mod_size_score (rprj_range_size (mod->vmin, mod->vmax),
		rprj_range_size (map->vmin, map->vmax)) / 2;
	const RPrjNameKey *mk = &mods[smi].key;
	const RPrjNameKey *ck = mapkeys + cmi;
	score += rprj_mod_name_score (mk->file, ck->file, mk->base, ck->base, 15, 5);
	score += rprj_mod_name_score (mk->name, ck->name, 0, 0, 10, 0);
	return score;
}

static int rprj_mod_match_score(RPrjModSlot *mods, int nmods, RVecPrjMap *maps, const RPrjNameKey *mapkeys, int nmaps, int mi, int ci) {
	R2ProjectMod *mod = mods[mi].mod;
	RPrjMap *map = RVecPrjMap_at (maps, ci);
	int score = 0;
	if (mod->csum && mod->csum == map->csum) {
		score += 100;
	}
	const RPrjNameKey *mk = &mods[mi].key;
	const RPrjNameKey *ck = mapkeys + ci;
	score += rprj_mod_name_score (mk->file, ck->file, mk->base, ck->base, 40, 15);
	score += rprj_mod_name_score (mk->name, ck->name, 0, 0, 30, 0);
	score += rprj_mod_size_score (rprj_range_size (mod->vmin, mod->vmax),
		rprj_range_size (map->vmin, map->vmax));
	if (mod->pmin == map->pmin) {
		score += 20;
	}
	if (map->perm >= 0) {
		score += 5;
	}
	score += rprj_mod_neighbor_score (mods, nmods, maps, mapkeys, nmaps, mi, ci, -1);
	score += rprj_mod_neighbor_score (mods, nmods, maps, mapkeys, nmaps, mi, ci, 1);
	return score;
}

static RPrjModSlot *rprj_mod_slots(RPrjCursor *cur, int *count) {
	const int nmods = (int)RVecPrjMod_length (&cur->mods);
	*count = nmods;
	if (nmods < 1) {
		return NULL;
	}
	RPrjModSlot *mods = R_NEWS0 (RPrjModSlot, nmods);
	if (!mods) {
		return NULL;
	}
	R2ProjectMod *mod;
	int i = 0;
	R_VEC_FOREACH (&cur->mods, mod) {
		mods[i].mod = mod;
		mods[i].key = rprj_name_key (rprj_st_get (cur->st, mod->file), rprj_st_get (cur->st, mod->name));
		mods[i].id = i;
		i++;
	}
	qsort (mods, nmods, sizeof (*mods), rprj_mod_slot_cmp);
	return mods;
}

static RPrjModMatch *rprj_mod_matches(RPrjModSlot *mods, int nmods, RVecPrjMap *maps, int nmaps, int *count) {
	*count = 0;
	if (nmods < 1 || nmaps < 1) {
		return NULL;
	}
	size_t total = 0;
	if (r_mul_overflow ((size_t)nmods, (size_t)nmaps, &total) || total > RPRJ_MOD_MATCH_MAX_PAIRS) {
		R_LOG_WARN ("Too many modules and maps to rebase the project (%d x %d)", nmods, nmaps);
		return NULL;
	}
	RPrjNameKey *mapkeys = R_NEWS (RPrjNameKey, nmaps);
	RPrjModMatch *matches = R_NEWS0 (RPrjModMatch, total);
	if (!mapkeys || !matches) {
		free (mapkeys);
		free (matches);
		return NULL;
	}
	int i;
	for (i = 0; i < nmaps; i++) {
		RPrjMap *map = RVecPrjMap_at (maps, i);
		mapkeys[i] = rprj_name_key (map->file, map->name);
	}
	for (i = 0; i < nmods; i++) {
		int j;
		for (j = 0; j < nmaps; j++) {
			const int score = rprj_mod_match_score (mods, nmods, maps, mapkeys, nmaps, i, j);
			if (score < RPRJ_MOD_MATCH_MIN_SCORE) {
				continue;
			}
			RPrjModMatch *match = matches + *count;
			match->mod_order = i;
			match->map_order = j;
			match->score = score;
			match->distance = R_ABS (i - j);
			(*count)++;
		}
	}
	free (mapkeys);
	qsort (matches, *count, sizeof (*matches), rprj_match_cmp);
	return matches;
}

static void rprj_mod_apply_map(R2ProjectMod *mod, RPrjMap *map) {
	mod->pmin = map->pmin;
	mod->pmax = map->pmax;
	mod->vmin = map->vmin;
	mod->vmax = map->vmax;
}

static void rprj_mods_rebase(RPrjCursor *cur) {
	RVecPrjMap *maps = rprj_maps_current (cur);
	if (!maps) {
		return;
	}
	int nmods = 0;
	RPrjModSlot *mods = rprj_mod_slots (cur, &nmods);
	const int nmaps = (int)RVecPrjMap_length (maps);
	if (!mods || nmaps < 1) {
		free (mods);
		RVecPrjMap_free (maps);
		return;
	}
	int nmatches = 0;
	RPrjModMatch *matches = rprj_mod_matches (mods, nmods, maps, nmaps, &nmatches);
	int i;
	for (i = 0; i < nmatches; i++) {
		RPrjModMatch *match = matches + i;
		RPrjModSlot *mod = mods + match->mod_order;
		RPrjMap *map = RVecPrjMap_at (maps, match->map_order);
		if (mod->matched || map->used) {
			continue;
		}
		mod->matched = true;
		map->used = true;
		rprj_mod_apply_map (mod->mod, map);
	}
	free (matches);
	free (mods);
	RVecPrjMap_free (maps);
}
