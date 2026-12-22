/* radare - LGPL - Copyright 2008-2020 - pancake, TheLemonMan */

#include "r_search.h"
#include "search.h"
#include <r_regex.h>

R_IPI int search_regex_read(RSearch *s, ut64 from, ut64 to, const RBreakBind *brk) {
	RSearchKeyword *kw;
	RListIter *iter;
	RRegexMatch match;
	RRegex rx = {0};
	const int old_nhits = s->nhits;
	int ret = 0;

	ut64 buflen = 0x1000;
	ut8 *buf = malloc (buflen);
	if (!buf) {
		return -1;
	}

	r_list_foreach (s->kws, iter, kw) {
		ut64 addr = from;
		int reflags = R_REGEX_EXTENDED;

		if (kw->icase) {
			reflags |= R_REGEX_ICASE;
		}

		if (r_regex_init (&rx, (char *)kw->bin_keyword, reflags)) {
			R_LOG_ERROR ("Cannot compile '%s' regexp", kw->bin_keyword);
			ret = -1;
			goto beach;
		}

		// TODO: allow user to configure according to the maximum expected
		// match length to prevent FN on matches that span boundaries.
		while (addr < to) { // get buffer
			if (r_break_check (brk)) {
				goto beach;
			}

			int len = R_MIN (to - addr, buflen);
			const int nread = s->iob.read_at (s->iob.io, addr, buf, len);
			if (nread < 1) {
				ret = -1; // failed to read
				goto beach;
			}
			len = nread;

			match.rm_so = 0;
			match.rm_eo = len;
			int m = r_regex_exec (&rx, (char *)buf, 1, &match, R_REGEX_STARTEND);
			if (!m) { // match
				ut32 mtch_len = match.rm_eo - match.rm_so;
				if (match.rm_eo < match.rm_so || !mtch_len) {
					// <= zero length match (ie /a*/ matches everything)
					ret = -1;
					goto beach;
				}

				// match extends to end of this buffer, but maybe even further?, so try again at match start
				if (match.rm_eo == len && !match.rm_so && mtch_len < len) {
					addr += match.rm_so;
					continue;
				}
				int t = r_search_hit_sz (s, kw, addr + match.rm_so, mtch_len);
				if (!t) {
					ret = -1;
					goto beach;
				}
				if (t > 1) { // max matches reached
					goto beach;
				}
				// adjust where buffer starts next loop
				if (s->overlap) {
					addr += match.rm_so + 1;
				} else {
					addr += match.rm_eo;
				}
			} else if (m == R_REGEX_NOMATCH) {
				// if a match exists accross buffer boundary, this will still
				// find it, unless start of match is withen first 7/8th of buffer
				addr += len - (len / 8);
			} else { // regex error
				ret = -1;
				goto beach;
			}
		}
	}

beach:
	r_regex_fini (&rx);
	free (buf);
	if (!ret) {
		ret = s->nhits - old_nhits;
	}
	return ret;
}

// bytes kept between updates, a hit may begin in one and end in the next
#define REGEXP_LEFTOVER 512

typedef struct {
	ut64 end;
	int len;
	int nkws;
	ut8 data[REGEXP_LEFTOVER];
	ut64 next[]; // per keyword, where the scan resumes
} RSearchRegexpLeftover;

static RSearchRegexpLeftover *regexp_leftover(RSearch *s, ut64 from) {
	const int nkws = r_list_length (s->kws);
	RSearchRegexpLeftover *left = s->data;
	if (left && left->nkws == nkws && left->end == from) {
		return left;
	}
	if (!left || left->nkws != nkws) {
		free (left);
		left = malloc (sizeof (RSearchRegexpLeftover) + (size_t)nkws * sizeof (ut64));
		s->data = left;
		if (!left) {
			return NULL;
		}
		left->nkws = nkws;
	}
	// not contiguous with the previous update, nothing to join
	left->end = from;
	left->len = 0;
	int i;
	for (i = 0; i < nkws; i++) {
		left->next[i] = from;
	}
	return left;
}

// find the next non-empty match starting at match->rm_so or later
static bool regexp_match(RRegex *rx, const ut8 *buf, st64 len, RRegexMatch *match) {
	while (match->rm_so < len) {
		match->rm_eo = len;
		if (r_regex_exec (rx, (char *)buf, 1, match, R_REGEX_STARTEND)) {
			break;
		}
		if (match->rm_eo > match->rm_so) {
			return true;
		}
		match->rm_so++;
	}
	return false;
}

R_IPI int search_regexp_update(RSearch *s, ut64 from, const ut8 *buf, int len) {
	RSearchKeyword *kw;
	RListIter *iter;
	RRegexMatch match;
	RRegex rx = {0};
	const int old_nhits = s->nhits;
	int ret = 0;

	if (!buf || len < 1) {
		return 0;
	}
	RSearchRegexpLeftover *left = regexp_leftover (s, from);
	if (!left) {
		return -1;
	}
	const ut64 base = from - left->len;
	const st64 blen = (st64)left->len + len;
	ut8 *joined = NULL;
	if (left->len > 0) {
		joined = malloc (blen);
		if (!joined) {
			return -1;
		}
		memcpy (joined, left->data, left->len);
		memcpy (joined + left->len, buf, len);
		buf = joined;
	}

	ut64 *next = left->next;
	r_list_foreach (s->kws, iter, kw) {
		bool seen[REGEXP_LEFTOVER] = {0};
		int reflags = R_REGEX_EXTENDED;

		if (kw->icase) {
			reflags |= R_REGEX_ICASE;
		}

		if (r_regex_init (&rx, (char *)kw->bin_keyword, reflags)) {
			R_LOG_ERROR ("Cannot compile '%s' regexp", kw->bin_keyword);
			ret = -1;
			goto beach;
		}

		// hits found in the leftover alone were reported by the previous update
		const st64 start = *next > base? *next - base: 0;
		match.rm_so = start;
		while (regexp_match (&rx, buf, left->len, &match)) {
			seen[match.rm_so] = true;
			match.rm_so = match.rm_eo;
		}

		match.rm_so = start;
		while (regexp_match (&rx, buf, blen, &match)) {
			if (match.rm_so >= left->len || !seen[match.rm_so]) {
				int t = r_search_hit_new (s, kw, base + match.rm_so);
				if (!t) {
					ret = -1;
					goto beach;
				}
				if (t > 1) {
					goto beach;
				}
			}
			// a hit close to the end may still grow with the next update
			if (match.rm_so + REGEXP_LEFTOVER <= blen && match.rm_eo < blen) {
				*next = base + match.rm_eo;
			}
			match.rm_so = match.rm_eo;
		}
		next++;
	}
	left->len = R_MIN (blen, REGEXP_LEFTOVER);
	memcpy (left->data, buf + blen - left->len, left->len);
	left->end = from + len;

beach:
	r_regex_fini (&rx);
	free (joined);
	if (!ret) {
		ret = s->nhits - old_nhits;
	}
	return ret;
}
