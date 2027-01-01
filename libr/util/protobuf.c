/* radare2 - LGPL - Copyright 2017-2019 - wargio */

#include <r_util.h>
#include <r_cons.h>
#include <r_util/pj.h>
#include <r_vec.h>

typedef float ft32;
typedef double ft64;

#define WIRE_VARINT    0 // int32, int64, uint32, uint64, sint32, sint64, bool, enum
#define WIRE_64_BIT    1 // fixed64, sfixed64, double
#define WIRE_LEN_DELIM 2 // string, bytes, embedded messages, packed repeated fields
#define WIRE_START_GRP 3 // groups (deprecated)
#define WIRE_END_GRP   4 // groups (deprecated)
#define WIRE_32_BIT    5 // fixed32, sfixed32, float

#define MAX_TAG_SIZE 5

R_VEC_TYPE (RVecGroup, ut32);

static const char* s_wire(const ut8 byte) {
	switch (byte) {
	case WIRE_VARINT:
		return "[VARINT]";
	case WIRE_64_BIT:
		return "[64_BIT]";
	case WIRE_LEN_DELIM:
		return "[LEN_DELIM]";
	case WIRE_START_GRP:
		return "[START_GROUP]";
	case WIRE_END_GRP:
		return "[END_GROUP]";
	case WIRE_32_BIT:
		return "[32_BIT]";
	default:
		return "[UNKN]";
	}
}

static void pad(RStrBuf *sb, int count) {
	int i;
	for (i = 0; i < count; i++) {
		r_strbuf_append (sb, "    ");
	}
}

static bool is_string(const ut8* start, const ut8* end) {
	if (end < start) {
		return false;
	}
	size_t len = end - start;
	return len <= ST32_MAX && r_str_pnlen ((const char *)start, (int)len) == len;
}

static bool container_open(RStrBuf *sb, PJ *pj, const char *type, int mode) {
	if (!pj) {
		r_strbuf_append (sb, " {\n");
		return true;
	}
	const int levels = (mode == 'J')? 3: 1;
	if (pj->level + levels > R_PRINT_JSON_DEPTH_LIMIT) {
		R_LOG_WARN ("too many nested messages");
		return false;
	}
	if (mode == 'J') {
		pj_o (pj);
		pj_ks (pj, "type", type);
		pj_ka (pj, "values");
	} else {
		pj_a (pj);
	}
	return true;
}

static void container_close(RStrBuf *sb, PJ *pj, int padcnt, int mode) {
	if (!pj) {
		pad (sb, padcnt);
		r_strbuf_append (sb, "}\n");
		return;
	}
	pj_end (pj);
	if (mode == 'J') {
		pj_end (pj);
	}
}

static void decode_buffer(RStrBuf *sb, PJ *pj, const ut8 *buffer, const ut8 *end, int padcnt, int mode) {
	RVecGroup groups;
	RVecGroup_init (&groups);
	while (buffer < end && *buffer) {
		ut64 tag = 0;
		size_t bytes_read = read_u64_leb128 (buffer, end, &tag);
		if (bytes_read < 1 || bytes_read > MAX_TAG_SIZE || tag > UT32_MAX || tag < 8) {
			R_LOG_WARN ("invalid tag");
			break;
		}
		buffer += bytes_read;
		const ut32 number = tag >> 3;
		const ut8 wire = tag & 7;
		const size_t left = end - buffer;
		ut64 var64 = 0;
		ut32 var32 = 0;
		bytes_read = 0;
		switch (wire) {
		case WIRE_VARINT:
		case WIRE_LEN_DELIM:
			bytes_read = read_u64_leb128 (buffer, end, &var64);
			if (bytes_read < 1) {
				R_LOG_WARN ("truncated varint");
				goto leave;
			}
			if (wire == WIRE_LEN_DELIM && var64 > left - bytes_read) {
				R_LOG_WARN ("invalid delimited length (%"PFMT64u")", var64);
				goto leave;
			}
			break;
		case WIRE_64_BIT:
			if (left < sizeof (var64)) {
				R_LOG_WARN ("truncated 64bit field");
				goto leave;
			}
			var64 = r_read_le64 (buffer);
			bytes_read = sizeof (var64);
			break;
		case WIRE_32_BIT:
			if (left < sizeof (var32)) {
				R_LOG_WARN ("truncated 32bit field");
				goto leave;
			}
			var32 = r_read_le32 (buffer);
			bytes_read = sizeof (var32);
			break;
		case WIRE_START_GRP:
			break;
		case WIRE_END_GRP:
			if (RVecGroup_empty (&groups) || *RVecGroup_last (&groups) != number) {
				R_LOG_WARN ("unexpected end of group (%u)", number);
				goto leave;
			}
			RVecGroup_pop_back (&groups);
			padcnt--;
			container_close (sb, pj, padcnt, mode);
			continue;
		default:
			R_LOG_WARN ("unknown wire id (%u)", wire);
			goto leave;
		}
		if (!pj) {
			pad (sb, padcnt);
			r_strbuf_appendf (sb, "%u", number);
			if (mode == 'v') {
				r_strbuf_appendf (sb, " %-13s", s_wire (wire));
			}
		}
		switch (wire) {
		case WIRE_VARINT:
			{
				st64* i = (st64*) &var64;
				if (mode == 'J') {
					pj_o (pj);
					pj_ks (pj, "type", "varint");
					pj_kn (pj, "value", *i);
					pj_end (pj);
				} else if (mode == 'j') {
					pj_n (pj, *i);
				} else {
					r_strbuf_appendf (sb, ": %"PFMT64u" | %"PFMT64d"\n", var64, *i);
				}
			}
			break;
		case WIRE_64_BIT:
			{
				ft64* f = (ft64*) &var64;
				st64* i = (st64*) &var64;
				if (mode == 'J') {
					pj_o (pj);
					pj_ks (pj, "type", "64bit");
					pj_kn (pj, "value", *i);
					double d = *f;
					pj_kd (pj, "fvalue", d);
					pj_end (pj);
				} else if (mode == 'j') {
					pj_n (pj, *i);
				} else {
					r_strbuf_appendf (sb, ": %"PFMT64u" | %"PFMT64d" | %f\n", var64, *i, *f);
				}
			}
			break;
		case WIRE_LEN_DELIM:
			{
				const ut8* ps = buffer + bytes_read;
				const ut8* pe = ps + var64;
				if (is_string (ps, pe)) {
					if (mode == 'J') {
						pj_o (pj);
						pj_ks (pj, "type", "len-delim");
						char *ss = r_str_ndup ((const char *)ps, var64);
						pj_ks (pj, "value", ss);
						free (ss);
						pj_end (pj);
					} else if (mode == 'j') {
						char *ss = r_str_ndup ((const char *)ps, var64);
						pj_s (pj, ss);
						free (ss);
					} else {
						r_strbuf_appendf (sb, ": \"%.*s\"\n", (int)var64, (const char*) ps);
					}
				} else {
					if (!container_open (sb, pj, "array", mode)) {
						goto leave;
					}
					decode_buffer (sb, pj, ps, pe, padcnt + 1, mode);
					container_close (sb, pj, padcnt, mode);
				}
				bytes_read += var64;
			}
			break;
		case WIRE_START_GRP:
			if (!container_open (sb, pj, "group", mode)) {
				goto leave;
			}
			RVecGroup_push_back (&groups, &number);
			padcnt++;
			break;
		case WIRE_32_BIT:
			{
				ft32* f = (ft32*) &var32;
				st32* i = (st32*) &var32;
				if (mode == 'J') {
					pj_o (pj);
					pj_ks (pj, "type", "32bit");
					pj_kn (pj, "value", var32);
					pj_kd (pj, "fvalue", *f);
					pj_end (pj);
				} else if (mode == 'j') {
					pj_n (pj, var32);
				} else {
					r_strbuf_appendf (sb, ": %u | %d | %f\n", var32, *i, *f);
				}
			}
			break;
		}
		buffer += bytes_read;
	}
leave:
	if (!RVecGroup_empty (&groups)) {
		R_LOG_WARN ("missing end of group (%u)", *RVecGroup_last (&groups));
	}
	while (!RVecGroup_empty (&groups)) {
		RVecGroup_pop_back (&groups);
		padcnt--;
		container_close (sb, pj, padcnt, mode);
	}
	RVecGroup_fini (&groups);
}

R_API char *r_protobuf_decode(const ut8* start, const ut64 size, int mode) {
	if (!start || !size) {
		R_LOG_ERROR ("Invalid buffer pointer or size");
		return NULL;
	}
	PJ *pj = NULL;
	if (mode == 'J') {
		pj = pj_new ();
		pj_o (pj);
		pj_ks (pj, "type", "array");
		pj_ka (pj, "values");
	} else if (mode == 'j') {
		pj = pj_new ();
		pj_o (pj);
		pj_ka (pj, "protobuf");
	}
	RStrBuf *sb = r_strbuf_new ("");
	decode_buffer (sb, pj, start, start + size, 0, mode);
	if (pj) {
		pj_end (pj);
		pj_end (pj);
		char *pjs = pj_drain (pj);
		r_strbuf_appendf (sb, "%s\n", pjs);
		free (pjs);
	}
	return r_strbuf_drain (sb);
}
