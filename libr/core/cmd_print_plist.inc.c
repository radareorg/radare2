/* radare2 - LGPL - Copyright 2026 - pancake */

#include <errno.h>
#include <math.h>

static RXmlNode *plist_skip_space(RXmlNode *node) {
	while (node && node->type == RXML_NODE_TYPE_TEXT && !*r_str_trim_head_ro (node->text)) {
		node = node->next;
	}
	return node;
}

static const char *plist_text(RXmlNode *node) {
	RXmlNode *child = node->children;
	if (!child) {
		return "";
	}
	return child->type == RXML_NODE_TYPE_TEXT && !child->next? child->text: NULL;
}

static bool plist_scalar(PJ *pj, const char *tag, const char *text) {
	if (!text) {
		return false;
	}
	if (!strcmp (tag, "string") || !strcmp (tag, "date")) {
		return pj_s (pj, text) != NULL;
	}
	if (!strcmp (tag, "true") || !strcmp (tag, "false")) {
		return !*r_str_trim_head_ro (text) && pj_b (pj, *tag == 't');
	}
	if (!strcmp (tag, "data")) {
		char *b64 = strdup (text);
		if (!b64) {
			return false;
		}
		char *src, *dst = b64;
		for (src = b64; *src; src++) {
			if (!IS_WHITECHAR (*src)) {
				*dst++ = *src;
			}
		}
		*dst = 0;
		int len = 0;
		ut8 *bytes = *b64? r_base64_decode_dyn (b64, -1, &len, true): (ut8 *)strdup ("");
		free (b64);
		if (!bytes) {
			return false;
		}
		bool ok = pj_r (pj, bytes, len) != NULL;
		free (bytes);
		return ok;
	}
	char *end;
	errno = 0;
	if (!strcmp (tag, "integer")) {
		st64 n = strtoll (text, &end, 10);
		return !errno && end != text && !*r_str_trim_head_ro (end) && pj_N (pj, n);
	}
	if (!strcmp (tag, "real")) {
		double n = strtod (text, &end);
		if (errno || !isfinite (n) || end == text || *r_str_trim_head_ro (end)) {
			return false;
		}
		char buf[64];
		snprintf (buf, sizeof (buf), "%.17g", n);
		return pj_j (pj, buf) != NULL;
	}
	return false;
}

static bool plist_value(PJ *pj, RXmlNode *node) {
	if (!node || !node->name || pj->level >= R_PRINT_JSON_DEPTH_LIMIT - 1) {
		return false;
	}
	bool dict = !strcmp (node->name, "dict");
	if (!dict && strcmp (node->name, "array")) {
		return plist_scalar (pj, node->name, plist_text (node));
	}
	if (!(dict? pj_o (pj): pj_a (pj))) {
		return false;
	}
	RXmlNode *item = plist_skip_space (node->children);
	while (item) {
		if (dict) {
			if (!item->name || strcmp (item->name, "key")) {
				return false;
			}
			const char *key = plist_text (item);
			if (!key || !pj_k (pj, key)) {
				return false;
			}
			item = plist_skip_space (item->next);
		}
		if (!plist_value (pj, item)) {
			return false;
		}
		item = plist_skip_space (item->next);
	}
	return pj_end (pj) != NULL;
}

static bool plist_xml(PJ *pj, const ut8 *data, int size) {
	if (memchr (data, 0, size)) {
		return false;
	}
	char *xml = r_str_ndup ((const char *)data, size);
	if (!xml) {
		return false;
	}
	RXmlNode *doc = rxml_dom_parse (xml);
	free (xml);
	if (!doc) {
		return false;
	}
	RXmlNode *root = plist_skip_space (doc->children);
	bool ok = false;
	if (root && root->name && !strcmp (root->name, "plist") && !plist_skip_space (root->next)) {
		RXmlNode *value = plist_skip_space (root->children);
		ok = value && !plist_skip_space (value->next) && plist_value (pj, value);
	}
	rxml_dom_free (doc);
	return ok;
}
