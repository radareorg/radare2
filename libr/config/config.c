/* radare - LGPL - Copyright 2006-2026 - pancake */

#define R_LOG_ORIGIN "config"

#include "r_config.h"
#include "../util/str_priv.h"

// a value can read other variables with ${var}, this bounds how many of them a single read evaluates
#define MAX_NESTED_EVALS 32

R_API RConfigNode* r_config_node_new(const char *name, const char *value) {
	R_RETURN_VAL_IF_FAIL (name && *name && value, NULL);
	RConfigNode *node = R_NEW0 (RConfigNode);
	node->name = strdup (name); // use r_strpool instead
	node->value = strdup (r_str_get (value));
	node->flags = CN_RW | CN_STR;
	node->i_value = r_num_get (NULL, value);
	node->options = NULL;
	return node;
}

R_API char *r_config_node_tostring(RConfigNode *node) {
	return (node && node->name)? strdup (node->name): NULL;
}

R_API void r_config_node_purge_options(RConfigNode *node) {
	R_RETURN_IF_FAIL (node);
	if (node->options) {
		r_list_purge (node->options);
	} else {
		node->options = r_list_newf (free);
	}
}

R_API void r_config_node_add_option(RConfigNode *node, const char *option) {
	R_RETURN_IF_FAIL (node && option);
	if (!node->options) {
		node->options = r_list_newf (free);
	}
	r_list_append (node->options, strdup (option));
}

R_API RConfigNode* r_config_node_clone(RConfigNode *n) {
	R_RETURN_VAL_IF_FAIL (n, NULL);
	RConfigNode *cn = R_NEW0 (RConfigNode);
	cn->name = strdup (n->name);
	cn->desc = n->desc ? strdup (n->desc) : NULL;
	cn->value = strdup (r_str_get (n->value));
	cn->i_value = n->i_value;
	cn->flags = n->flags;
	cn->setter = n->setter;
	// the clone must own its option strings, the original frees them on purge
	cn->options = n->options? r_list_clone (n->options, (RListClone)strdup): NULL;
	return cn;
}

R_API void r_config_node_free(void *n) {
	RConfigNode *node = (RConfigNode *)n;
	if (R_LIKELY (node)) {
		free (node->name);
		free (node->desc);
		free (node->value);
		r_list_free (node->options);
		free (node);
	}
}

static void config_print_value_json(RConfig *cfg, RStrBuf *sb, PJ *pj, RConfigNode *node) {
	R_RETURN_IF_FAIL (cfg && node);
	const char *val = node->value;
	if (!val) {
		val = "0";
	}
	char *sval = r_str_escape (val);
	if (r_config_node_is_bool (node) || r_config_node_is_int (node)) {
		if (r_str_startswith (val, "0x")) {
			ut64 n = r_num_get (NULL, val);
			if (pj) {
				pj_n (pj, n);
			} else {
				r_strbuf_appendf (sb, "%"PFMT64d, n);
			}
		} else if (r_str_isnumber (val) || (*val /* HACK */ && r_str_is_bool (val))) {
			if (pj) {
				if (r_str_is_bool (val)) {
					pj_b (pj, r_str_is_true (val));
				} else if (r_str_isnumber (val)) {
					ut64 n = r_num_get (NULL, val);
					pj_n (pj, n);
				} else {
					pj_s (pj, val);
				}
			} else {
				r_strbuf_append (sb, val);
			}
		} else {
			if (pj) {
				pj_s (pj, sval);
			} else {
				r_strbuf_appendf (sb, "\"%s\"", sval);
			}
		}
	} else {
		if (pj) {
			pj_s (pj, sval);
		} else {
			r_strbuf_appendf (sb, "\"%s\"", sval);
		}
	}
	free (sval);
}

static void config_print_node(RConfig *cfg, RConfigNode *node, RStrBuf *sb, PJ *pj, const char *pfx, const char *sfx, bool verbose) {
	R_RETURN_IF_FAIL (cfg && node && pfx && sfx);
	char *option;
	RListIter *iter;

	if (pj) {
		if (verbose) {
			pj_o (pj);
			pj_ks (pj, "name", node->name);
			pj_ks (pj, "value", node->name);
			pj_ks (pj, "type", r_config_node_type (node));
			pj_k (pj, "value");
			config_print_value_json (cfg, sb, pj, node);
			if (R_STR_ISNOTEMPTY (node->desc)) {
				pj_ks (pj, "desc", node->desc);
			}
			pj_kb (pj, "ro", r_config_node_is_ro (node));
			if (node->options && !r_list_empty (node->options)) {
				pj_ka (pj, "options");
				r_list_foreach (node->options, iter, option) {
					pj_s (pj, option);
				}
				pj_end (pj);
			}
			pj_end (pj);
		} else {
			pj_k (pj, node->name);
			config_print_value_json (cfg, sb, pj, node);
		}
	} else {
		if (verbose) {
			r_strbuf_appendf (sb, "%s%s = %s%s %s; %s", pfx,
				node->name, node->value, sfx,
				r_config_node_is_ro (node) ? "(ro)" : "",
				node->desc);
			if (node->options && !r_list_empty (node->options)) {
				bool isFirst = true;
				r_strbuf_append (sb, "[");
				r_list_foreach (node->options, iter, option) {
					if (isFirst) {
						isFirst = false;
					} else {
						r_strbuf_append (sb, ", ");
					}
					r_strbuf_appendf (sb, "%s", option);
				}
				r_strbuf_append (sb, "]");
			}
			r_strbuf_append (sb, "\n");
		} else {
			r_strbuf_appendf (sb, "%s%s = %s%s\n", pfx,
				node->name, node->value, sfx);
		}
	}
}

R_API char *r_config_list(RConfig *cfg, const char *str, int rad) {
	R_RETURN_VAL_IF_FAIL (cfg, NULL);
	RConfigNode *node;
	RListIter *iter;
	const char *sfx = "";
	const char *pfx = "";
	int len = 0;
	bool found, verbose = false;
	PJ *pj = NULL;
	RStrBuf *sb = r_strbuf_new ("");

	if (!IS_NULLSTR (str)) {
		str = r_str_trim_head_ro (str);
		len = strlen (str);
		if (len > 0 && (str[0] == 'j' || str[0] == 'J')) {
			str++;
			len--;
			rad = 'J';
		}
		if (len > 0 && str[0] == ' ') {
			str++;
			len--;
		}
		if (R_STR_ISEMPTY (str)) {
			str = NULL;
			len = 0;
		}
	}
	if (rad == 'j' || rad == 'J') {
		pj = pj_new ();
	}

	switch (rad) {
	case 1:
		pfx = "'e ";
		sfx = "";
	/* fallthrou */
	case 0:
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				config_print_node (cfg, node, sb, NULL, pfx, sfx, verbose);
			}
		}
		break;
	case 'r':
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				if (r_str_startswith (node->name, "bin.laddr")) {
					continue;
				}
				if (r_str_startswith (node->name, "dir.") || r_str_startswith (node->name, "cfg.sandbox")) {
					continue;
				}
				if (!strcmp (node->name, "scr.theme")) {
					continue;
				}
				config_print_node (cfg, node, sb, NULL, "'e ", "", verbose);
			}
		}
		break;
	case 2:
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				r_strbuf_appendf (sb, "%20s: %s\n", node->name, r_str_get (node->desc));
			}
		}
		break;
	case 3:
		found = false;
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strcmp (str, node->name)))) {
				found = true;
				r_strbuf_appendf (sb, "%s\n", r_str_get (node->desc));
				break;
			}
		}
		if (!found) {
			r_strbuf_appendf (sb, "Key not found. Try e??%s\n", str);
		}
		break;
	case 's':
		if (R_STR_ISNOTEMPTY (str)) {
			r_list_foreach (cfg->nodes, iter, node) {
				char *space = strdup (node->name);
				char *dot = strchr (space, '.');
				if (dot) {
					*dot = 0;
				}
				if (!strcmp (str, space)) {
					r_strbuf_appendf (sb, "%s\n", dot + 1);
				}
				free (space);
			}
		} else {
			char *oldSpace = NULL;
			r_list_foreach (cfg->nodes, iter, node) {
				char *space = strdup (node->name);
				char *dot = strchr (space, '.');
				if (dot) {
					*dot = 0;
				}
				if (oldSpace) {
					if (!strcmp (space, oldSpace)) {
						free (space);
						continue;
					}
					free (oldSpace);
					oldSpace = space;
				}
				oldSpace = space;
				r_strbuf_appendf (sb, "%s\n", space);
			}
			free (oldSpace);
		}
		break;
	case 'v':
		verbose = true;
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				config_print_node (cfg, node, sb, NULL, pfx, sfx, verbose);
			}
		}
		break;
	case 'q':
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				r_strbuf_appendf (sb, "%s\n", node->name);
			}
		}
		break;
	case 'J':
		verbose = true;
		/* fallthrou */
	case 'j':
		if (verbose) {
			pj_a (pj);
		} else {
			pj_o (pj);
		}
		r_list_foreach (cfg->nodes, iter, node) {
			if (!str || (str && (!strncmp (str, node->name, len)))) {
				if (!str || !strncmp (str, node->name, len)) {
					config_print_node (cfg, node, sb, pj, pfx, sfx, verbose);
				}
			}
		}
		pj_end (pj);
		break;
	}
	if (pj) {
		char *s = pj_drain (pj);
		r_strbuf_appendf (sb, "%s\n", s);
		free (s);
	}
	return r_strbuf_drain (sb);
}

R_API RConfigNode* r_config_node_get(RConfig *cfg, const char *name) {
	R_RETURN_VAL_IF_FAIL (cfg && name, NULL);
	return ht_pp_find (cfg->ht, name, NULL);
}

static const char *config_node_value(RConfig *cfg, RConfigNode *node) {
	if (node->getter) {
		node->getter (cfg->user, node);
	}
	return r_config_node_is_bool (node)? r_str_bool (r_str_is_true (node->value)): node->value;
}

R_API const char* r_config_get(RConfig *cfg, const char *name) {
	R_RETURN_VAL_IF_FAIL (cfg && name, NULL);
	RConfigNode *node = r_config_node_get (cfg, name);
	if (!node) {
		R_LOG_WARN ("Variable '%s' not found", name);
		return NULL;
	}
	return config_node_value (cfg, node);
}

R_API bool r_config_toggle(RConfig *cfg, const char *name) {
	RConfigNode *node = r_config_node_get (cfg, name);
	if (!node) {
		return false;
	}
	if (!r_config_node_is_bool (node)) {
		R_LOG_ERROR ("Not a boolean variable '%s'", name);
		return false;
	}
	if (r_config_node_is_ro (node)) {
		R_LOG_ERROR ("Key is readonly '%s'", name);
		return false;
	}
	return r_config_set_b (cfg, name, !node->i_value) != NULL;
}

R_API bool r_config_get_b(RConfig *cfg, const char *name) {
	return r_config_get_i (cfg, name) != 0;
}

R_API ut64 r_config_get_i(RConfig *cfg, const char *name) {
	R_RETURN_VAL_IF_FAIL (cfg, 0ULL);
	RConfigNode *node = r_config_node_get (cfg, name);
	if (node) {
		if (node->getter) {
			node->getter (cfg->user, node);
		}
		if (node->i_value) {
			return node->i_value;
		}
		if (!strcmp (node->value, "false")) {
			return 0;
		}
		if (!strcmp (node->value, "true")) {
			return 1;
		}
		// ${var} in the expression comes back here, even for this same variable
		static R_TH_LOCAL int depth = 0;
		static R_TH_LOCAL int nested = 0;
		if (depth == 0) {
			nested = 0;
		} else if (nested < MAX_NESTED_EVALS) {
			nested++;
		} else {
			R_LOG_ERROR ("Too many nested references to evaluate '%s'", name);
			return 0ULL;
		}
		depth++;
		const ut64 res = r_num_math (cfg->num, node->value);
		depth--;
		return res;
	}
	return 0ULL;
}

R_API const char* r_config_node_type(RConfigNode *node) {
	R_RETURN_VAL_IF_FAIL (node, "");

	if (r_config_node_is_bool (node)) {
		return "bool";
	}
	if (r_config_node_is_str (node)) {
		return "str";
	}
	if (r_config_node_is_int (node)) {
		if (r_str_startswith (node->value, "0x")) {
			return "addr";
		}
		return "int";
	}
	return "";
}

R_API RConfigNode* r_config_set_cb(RConfig *cfg, const char *name, const char *value, RConfigCallback cb) {
	RConfigNode *node = r_config_set (cfg, name, value);
	if (node && (node->setter = cb)) {
		(void)cb (cfg->user, node);
	}
	return node;
}

R_API RConfigNode* r_config_set_i_cb(RConfig *cfg, const char *name, int ivalue, RConfigCallback cb) {
	RConfigNode *node = r_config_set_i (cfg, name, ivalue);
	if (node && (node->setter = cb)) {
		if (!node->setter (cfg->user, node)) {
			return NULL;
		}
	}
	return node;
}

R_API RConfigNode* r_config_set_b_cb(RConfig *cfg, const char *name, bool ivalue, RConfigCallback cb) {
	RConfigNode *node = r_config_set_b (cfg, name, ivalue);
	if (node && (node->setter = cb)) {
		if (!node->setter (cfg->user, node)) {
			return NULL;
		}
	}
	return node;
}

static inline bool is_true_or_false(const char *s) {
	return s && (!r_str_casecmp (s, "true") || !r_str_casecmp (s, "false"));
}

static inline bool config_write_blocked(const RConfigNode *node) {
	return (node->flags & CN_SENSITIVE) && r_sandbox_enable (false);
}

/* TODO: reduce number of strdups here */
static RConfigNode *config_set(RConfig *cfg, const char *name, const char *value, bool *success) {
	if (success) {
		*success = false;
	}
	if (str_find_control (name, "\t") || str_find_control (value, "\t")) {
		R_LOG_ERROR ("Config names and values cannot contain control characters");
		return NULL;
	}
	char *ov = NULL;
	ut64 oi;
	RConfigNode *node = r_config_node_get (cfg, name);
	if (node) {
		if (R_UNLIKELY (node->flags & (CN_RO | CN_SENSITIVE))) {
			if (config_write_blocked (node)) {
				if (success && !r_config_node_is_ro (node) && value && r_str_eq (node->value, value)) {
					*success = true;
					return node;
				}
				R_LOG_ERROR ("Key '%s' is protected", name);
				return NULL;
			}
			if (r_config_node_is_ro (node)) {
				R_LOG_ERROR ("Key '%s' is readonly", name);
				return node;
			}
		}
		oi = node->i_value;
		if (node->value) {
			ov = strdup (node->value);
		} else {
			node->value = strdup ("");
		}
		R_DIRTY_SET (cfg);
		if (r_config_node_is_bool (node)) {
			bool b = r_str_is_true (value);
			node->i_value = b;
			char *value = strdup (r_str_bool (b));
			if (value) {
				free (node->value);
				node->value = value;
			}
		} else {
			if (value) {
				if (node->value == value) {
					free (ov);
					if (success) {
						*success = true;
					}
					return node;
				}
				free (node->value);
				node->value = strdup (value);
				if (isdigit (*value) || (value[0] == '-' && isdigit (value[1]))) {
					if (strchr (value, '/')) {
						node->i_value = r_num_get (cfg->num, value);
					} else {
						node->i_value = r_num_math (cfg->num, value);
					}
				} else {
					node->i_value = 0;
				}
				node->flags |= CN_INT;
			} else {
				free (node->value);
				node->value = strdup ("");
				node->i_value = 0;
			}
		}
	} else { // Create a new RConfigNode
		oi = UT64_MAX;
		if (R_LIKELY (cfg->lock)) {
			R_LOG_ERROR ("variable '%s' not found", name);
		} else {
			node = r_config_node_new (name, value);
			if (R_LIKELY (node)) {
				if (is_true_or_false (value)) {
					node->flags |= CN_BOOL;
					node->i_value = r_str_is_true (value)? 1: 0;
				}
				ht_pp_insert (cfg->ht, node->name, node);
				r_list_append (cfg->nodes, node);
				cfg->sorted = false;
			} else {
				R_LOG_ERROR ("unable to create a new RConfigNode");
			}
		}
	}
	if (node && node->setter) {
		if (!node->setter (cfg->user, node)) {
			if (oi != UT64_MAX) {
				node->i_value = oi;
			}
			free (node->value);
			node->value = ov;
			return node;
		}
	}
	free (ov);
	if (success) {
		*success = node != NULL;
	}
	return node;
}

R_API RConfigNode* r_config_set(RConfig *cfg, const char *name, const char *value) {
	R_RETURN_VAL_IF_FAIL (cfg && cfg->ht && !IS_NULLSTR (name), NULL);
	return config_set (cfg, name, value, NULL);
}

/* r_config_desc takes a RConfig and a name,
 * r_config_node_desc takes a RConfigNode
 * Both set and return node->desc */
R_API RConfigNode *r_config_desc(RConfig *cfg, const char *name, const char *desc) {
	RConfigNode *node = r_config_node_get (cfg, name);
	return r_config_node_desc (node, desc);
}

R_API RConfigNode* r_config_node_desc(RConfigNode *node, const char *desc) {
	R_RETURN_VAL_IF_FAIL (node, NULL);
	if (desc) {
		free (node->desc);
		node->desc = strdup (desc);
	}
	return node;
}

R_API bool r_config_rm(RConfig *cfg, const char *name) {
	RConfigNode *node = r_config_node_get (cfg, name);
	if (node) {
		if (config_write_blocked (node)) {
			R_LOG_ERROR ("Key '%s' is protected", name);
			return false;
		}
		R_DIRTY_SET (cfg);
		ht_pp_delete (cfg->ht, node->name);
		r_list_delete_data (cfg->nodes, node);
		return true;
	}
	return false;
}

R_API void r_config_node_value_format_i(char *buf, size_t buf_size, const ut64 i, RConfigNode * R_NULLABLE node) {
	if (node && r_config_node_is_bool (node)) {
		r_str_ncpy (buf, r_str_bool ((int) i), buf_size);
	} else {
		if (i < 1024) {
			snprintf (buf, buf_size, "%" PFMT64d, (st64)i);
		} else {
			snprintf (buf, buf_size, "0x%08" PFMT64x, i);
		}
	}
}

R_API RConfigNode* r_config_set_b(RConfig *cfg, const char *name, bool b) {
	RConfigNode *node = r_config_node_get (cfg, name);
	if (node) {
		if (!r_config_node_is_ro (node)) {
			if (r_config_node_is_bool (node)) {
				return r_config_set (cfg, name, r_str_bool (b));
			}
		}
		R_LOG_WARN ("This node is not boolean");
		R_RETURN_VAL_IF_FAIL (false, NULL);
	} else if (!cfg->lock) {
		node = r_config_node_new (name, r_str_bool (b));
		if (node) {
			node->flags = CN_RW | CN_BOOL;
			node->i_value = b;
			ht_pp_insert (cfg->ht, node->name, node);
			if (cfg->nodes) {
				r_list_append (cfg->nodes, node);
				cfg->sorted = false;
			}
		}
	}
	return node;
}

R_API RConfigNode* r_config_set_i(RConfig *cfg, const char *name, const ut64 i) {
	char buf[128], *ov = NULL;
	R_RETURN_VAL_IF_FAIL (cfg && name, NULL);
	RConfigNode *node = r_config_node_get (cfg, name);
	const ut64 oi = node? node->i_value: 0;
	if (node) {
		if (R_UNLIKELY (node->flags & (CN_RO | CN_SENSITIVE))) {
			if (config_write_blocked (node)) {
				R_LOG_ERROR ("Key '%s' is protected", name);
				return NULL;
			}
			if (r_config_node_is_ro (node)) {
				R_DIRTY_SET (cfg);
				return NULL;
			}
		}
		R_DIRTY_SET (cfg);
		ov = node->value;
		r_config_node_value_format_i (buf, sizeof (buf), i, node);
		node->value = strdup (buf);
		if (!node->value) {
			node = NULL;
			goto beach;
		}
		node->i_value = i;
	} else {
		R_DIRTY_SET (cfg);
		if (!cfg->lock) {
			r_config_node_value_format_i (buf, sizeof (buf), i, NULL);
			node = r_config_node_new (name, buf);
			if (!node) {
				node = NULL;
				goto beach;
			}
			node->flags = CN_RW | CN_INT;
			node->i_value = i;
			ht_pp_insert (cfg->ht, node->name, node);
			if (cfg->nodes) {
				r_list_append (cfg->nodes, node);
				cfg->sorted = false;
			}
		} else {
			R_LOG_ERROR ("Cannot create a new '%s' key because config is locked", name);
		}
	}

	if (node && node->setter) {
		int ret = node->setter (cfg->user, node);
		if (!ret) {
			node->i_value = oi;
			free (node->value);
			node->value = ov? ov: strdup ("");
			ov = NULL;
		}
	}
beach:
	free (ov);
	return node;
}

// Return false for unresolved keys so -e can retry them after loading plugins.
static bool eval_config_string(RConfig *cfg, char *name, RStrBuf *sb, bool *error) {
	if (!*name) {
		return true;
	}
	char *eq = strchr (name, '=');
	if (eq) {
		*eq++ = 0;
		r_str_trim (name);
		r_str_trim (eq);
		if (*name) {
			RConfigNode *node = r_config_node_get (cfg, name);
			if (!node && cfg->lock) {
				goto invalid;
			}
			if (node && *eq == '?' && !eq[1] && node->options && config_write_blocked (node)) {
				RListIter *iter;
				const char *option;
				r_list_foreach (node->options, iter, option) {
					r_strbuf_appendf (sb, "%s\n", option);
				}
				return true;
			}
			if (node && *eq == '?' && (
				r_config_node_is_bool (node) ||
				(!r_config_node_is_str (node) && r_config_node_is_int (node) &&
				(!node->setter || !node->options || r_list_empty (node->options))))) {
				char *res = NULL;
				if (!strcmp (eq, "?")) {
					res = r_config_list (cfg, name, 3);
				} else if (!strcmp (eq, "??")) {
					res = r_config_list (cfg, name, 2);
				}
				if (res) {
					r_strbuf_append (sb, res);
					free (res);
					return true;
				}
			}
			bool success;
			config_set (cfg, name, eq, &success);
			if (!success && error) {
				*error = true;
			}
		}
	} else {
		if (r_str_endswith (name, ".") && !r_str_endswith (name, "..")) {
			char *res = r_config_list (cfg, name, 0);
			if (R_STR_ISEMPTY (res)) {
				free (res);
				goto invalid;
			}
			r_strbuf_appendf (sb, "%s\n", res);
			free (res);
		} else {
			RConfigNode *node = r_config_node_get (cfg, name);
			const char *v = node? config_node_value (cfg, node): NULL;
			if (v) {
				r_strbuf_appendf (sb, "%s\n", v);
			} else {
				goto invalid;
			}
		}
	}
	return true;
invalid:
	if (!error) {
		R_LOG_ERROR ("Invalid config key %s", name);
	}
	return false;
}

R_API char *r_config_eval(RConfig *cfg, const char *str, char separator, bool *error) {
	R_RETURN_VAL_IF_FAIL (cfg && str, NULL);
	if (error) {
		*error = false;
	}
	RStrBuf sb = {0};
	char *s = strdup (str);
	if (!s) {
		goto fail;
	}
	char *name = s;
	do {
		char *next = separator? strchr (name, separator): NULL;
		if (next) {
			*next = 0;
			next++;
		}
		r_str_trim (name);
		if (!eval_config_string (cfg, name, &sb, error)) {
			if (!separator) {
				goto fail;
			}
			if (error) {
				*error = true;
			}
		}
		name = next;
	} while (name);
	if (r_strbuf_is_empty (&sb)) {
		r_strbuf_fini (&sb);
		*s = 0;
		return s;
	}
	free (s);
	return r_strbuf_drain_nofree (&sb);
fail:
	free (s);
	r_strbuf_fini (&sb);
	if (error) {
		*error = true;
	}
	return NULL;
}

static int cmp(RConfigNode *a, RConfigNode *b) {
	return strcmp (a->name, b->name);
}

R_API void r_config_lock(RConfig *cfg, bool lock) {
	R_RETURN_IF_FAIL (cfg);
	if (lock && !cfg->sorted) {
		r_list_sort (cfg->nodes, (RListComparator) cmp);
		cfg->sorted = true;
	}
	cfg->lock = lock;
}

R_API bool r_config_readonly(RConfig *cfg, const char *key) {
	RConfigNode *n = r_config_node_get (cfg, key);
	if (n) {
		n->flags |= CN_RO;
		return true;
	}
	return false;
}

R_API RConfig* r_config_new(void *user) {
	RConfig *cfg = R_NEW0 (RConfig);
	cfg->ht = ht_pp_new0 ();
	cfg->nodes = r_list_newf ((RListFree)r_config_node_free);
	if (!cfg->nodes) {
		R_FREE (cfg);
		return NULL;
	}
	cfg->user = user;
	cfg->num = NULL;
	cfg->lock = false;
	R_DIRTY_SET (cfg);
	return cfg;
}

R_API RConfig* r_config_clone(RConfig *cfg) {
	RListIter *iter;
	RConfigNode *node;
	RConfig *c = r_config_new (cfg->user);
	if (!c) {
		return NULL;
	}
	r_list_foreach (cfg->nodes, iter, node) {
		RConfigNode *nn = r_config_node_clone (node);
		ht_pp_insert (c->ht, node->name, nn);
		r_list_append (c->nodes, nn);
	}
	c->lock = cfg->lock;
	R_DIRTY_SET (c);
	return c;
}

R_API void r_config_free(RConfig *cfg) {
	if (R_LIKELY (cfg)) {
		cfg->nodes->free = r_config_node_free; // damn
		r_list_free (cfg->nodes);
		ht_pp_free (cfg->ht);
		free (cfg);
	}
}

R_API void r_config_visual_hit_i(RConfig *cfg, const char *name, int delta) {
	RConfigNode *node = r_config_node_get (cfg, name);
	if (node && r_config_node_is_int (node)) {
		(void)r_config_set_i (cfg, name, r_config_get_i (cfg, name) + delta);
	}
}

R_API void r_config_bump(RConfig *cfg, const char *key) {
	char *orig = strdup (r_config_get (cfg, key));
	if (R_LIKELY (orig)) {
		r_config_set (cfg, key, orig);
		free (orig);
	}
}

R_API void r_config_serialize(RConfig * R_NONNULL config, Sdb * R_NONNULL db) {
	RListIter *iter;
	RConfigNode *node;
	r_list_foreach (config->nodes, iter, node) {
		sdb_set (db, node->name, node->value, 0);
	}
}

static bool load_config_cb(void *user, const char *k, const char *v) {
	RConfig *config = user;
	RConfigNode *node = r_config_node_get (config, k);
	if (R_LIKELY (node)) {
		r_config_set (config, k, v);
	}
	return true;
}

R_API bool r_config_unserialize(RConfig * R_NONNULL config, Sdb * R_NONNULL db, char ** R_NULLABLE err) {
	R_RETURN_VAL_IF_FAIL (config && db, false);
	*err = NULL;
	sdb_foreach (db, load_config_cb, config);
	return *err == NULL;
}
