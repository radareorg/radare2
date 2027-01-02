/* radare - LGPL - Copyright 2009-2026 - pancake, h4ng3r */

#define R_LOG_ORIGIN "dex"

#include <r_util.h>
#include <sdb/ht_up.h>
#include "dex.h"

#define DEX_ENDIAN_CONSTANT 0x12345678
#define DEX_REVERSE_ENDIAN_CONSTANT 0x78563412

R_IPI char* r_bin_dex_get_version(RBinDexObj *bin) {
	R_RETURN_VAL_IF_FAIL (bin, NULL);
	char* version = calloc (1, 8);
	if (version) {
		r_buf_read_at (bin->b, 4, (ut8*)version, 3);
		return version;
	}
	return NULL;
}

// len counts UTF-16 units, each one takes from 1 to 3 bytes of MUTF-8
R_IPI char *r_bin_dex_read_string(RBinDexObj *dex, ut64 addr, ut64 len, bool strict, ut32 *size) {
	char *str = NULL;
	ut64 units = 0;
	ut64 n = 0;
	while (n <= len * 3) {
		const ut64 end = n + len - units + 1;
		if (addr + end > dex->size) {
			break;
		}
		char *tmp = realloc (str, end);
		if (!tmp) {
			break;
		}
		str = tmp;
		const st64 left = end - n;
		if (r_buf_read_at (dex->b, addr + n, (ut8 *)str + n, left) != left) {
			break;
		}
		for (; n < end && str[n]; n++) {
			if ((str[n] & 0xc0) != 0x80 && units++ == len) {
				break;
			}
		}
		if (n < end) {
			if (strict && units != len) {
				break;
			}
			str[n] = 0;
			if (size) {
				*size = n;
			}
			return str;
		}
	}
	free (str);
	return NULL;
}

static char *getstr(RBinDexObj *bin, ut64 idx) {
	if (idx >= bin->header.strings_size) {
		return NULL;
	}
	const ut32 sidx = bin->strings[idx];
	if (sidx >= bin->size) {
		return NULL;
	}
	ut8 buf[5];
	const st64 n = r_buf_read_at (bin->b, sidx, buf, sizeof (buf));
	if (n < 1) {
		return NULL;
	}
	ut64 len;
	const char *error = NULL;
	const int uleblen = r_uleb128 (buf, n, &len, &error) - buf;
	if (error || len >= bin->size) {
		return NULL;
	}
	return r_bin_dex_read_string (bin, (ut64)sidx + uleblen, len, true, NULL);
}

static char *className(RBinDexObj *dex, ut64 idx) {
	if (idx >= dex->header.types_size) {
		return NULL;
	}
	DexType dt = dex->types[idx];
	return getstr (dex, dt.descriptor_id);
}

static bool parseValue(RBuffer *buf) {
	ut8 argAndType;
	if (r_buf_read (buf, &argAndType, 1) != 1) {
		return false;
	}
	const int type = argAndType & 0x1f;
	const int arg = argAndType >> 5;
	const int size = arg + 1;
	ut8 data[8] = { 0 };
	if (type < R_DEX_ENCVAL_ARRAY && r_buf_read (buf, data, size) != size) {
		return false;
	}
	if ((type == R_DEX_ENCVAL_SHORT || type == R_DEX_ENCVAL_INT) && (data[arg] & 0x80)) {
		memset (data + size, 0xff, sizeof (data) - size);
	}
	eprintf ("  value type = %d, arg = %d\n      value ", type, arg);
	switch (type) {
	case R_DEX_ENCVAL_BYTE:
		eprintf ("BYTE 0x%02x\n", data[0]);
		break;
	case R_DEX_ENCVAL_SHORT:
		eprintf ("SHORT 0x%04x\n", r_read_le16 (data));
		break;
	case R_DEX_ENCVAL_CHAR:
		eprintf ("CHAR '%d'\n", r_read_le16 (data));
		break;
	case R_DEX_ENCVAL_INT:
		eprintf ("INT 0x%08x\n", r_read_le32 (data));
		break;
	case R_DEX_ENCVAL_LONG:
		eprintf ("LONG\n");
		break;
	case R_DEX_ENCVAL_FLOAT:
		eprintf ("FLOAT\n");
		break;
	case R_DEX_ENCVAL_DOUBLE:
		eprintf ("DOUBLE\n");
		break;
	case R_DEX_ENCVAL_STRING:
		eprintf ("STRING 0x%x\n", r_read_le32 (data));
		break;
	case R_DEX_ENCVAL_TYPE:
		eprintf ("TYPE\n");
		break;
	case R_DEX_ENCVAL_FIELD:
		eprintf ("FIELD\n");
		break;
	case R_DEX_ENCVAL_ENUM:
		eprintf ("ENUM\n");
		break;
	case R_DEX_ENCVAL_METHOD:
		eprintf ("METHOD\n");
		break;
	case R_DEX_ENCVAL_ARRAY:
		eprintf ("ARRAY\n");
		return false;
	case R_DEX_ENCVAL_ANNOTATION:
		eprintf ("ANNOTATION\n");
		return false;
	case R_DEX_ENCVAL_NULL:
		eprintf ("NULL\n");
		break;
	case R_DEX_ENCVAL_BOOLEAN:
		eprintf ("BOOLEAN\n");
		break;
	default:
		eprintf ("Unknown encoded value 0x%02x\n", type);
		return false;
	}
	return true;
}

static void readAnnotation(RBinDexObj *dex) {
	RBuffer *buf = dex->b;
	ut8 visibility;
	if (r_buf_read (buf, &visibility, 1) != 1) {
		return;
	}
	switch (visibility) {
	case R_DEX_VISIBILITY_BUILD:
		eprintf ("    Visibility: BUILD\n");
		break;
	case R_DEX_VISIBILITY_RUNTIME:
		eprintf ("    Visibility: RUNTIME\n");
		break;
	case R_DEX_VISIBILITY_SYSTEM:
		eprintf ("    Visibility: SYSTEM\n");
		break;
	default:
		eprintf ("    Visibility: UNKNOWN (0x%02x)\n", visibility);
		break;
	}
	ut64 typeIndex, typeSize;
	if (r_buf_uleb128 (buf, &typeIndex) < 1 || r_buf_uleb128 (buf, &typeSize) < 1 || typeSize > 10000) {
		return;
	}
	char *typeString = className (dex, typeIndex);
	if (!typeString) {
		eprintf ("      TypeSize: %"PFMT64u" %"PFMT64u" (?)\n", typeIndex, typeSize);
		return;
	}
	eprintf ("      TypeSize: %"PFMT64u" %"PFMT64u" (%s)\n", typeIndex, typeSize, typeString);
	free (typeString);
	ut64 i;
	for (i = 0; i < typeSize; i++) {
		ut64 stringIndex;
		if (r_buf_uleb128 (buf, &stringIndex) < 1) {
			break;
		}
		char *name = getstr (dex, stringIndex);
		if (!name) {
			break;
		}
		eprintf ("      Item %"PFMT64u" %s\n", stringIndex, name);
		free (name);
		if (!parseValue (buf)) {
			break;
		}
	}
}

static void readAnnotationSet(RBinDexObj *dex, ut64 addr, HtUP *seen) {
	if (!addr || addr + sizeof (ut32) > dex->size || !ht_up_insert (seen, addr, NULL)) {
		return;
	}
	RBuffer *buf = dex->b;
	if (r_buf_seek (buf, addr, R_BUF_SET) < 0) {
		return;
	}
	const ut32 size = r_buf_read_le32 (buf);
	addr += sizeof (ut32);
	if (size > (dex->size - addr) / sizeof (ut32)) {
		return;
	}
	eprintf ("            set-size: %u\n", size);
	ut32 i;
	for (i = 0; i < size; i++) {
		const ut32 at = r_buf_read_le32 (buf);
		if (!at || at >= dex->size || !ht_up_insert (seen, at, NULL)) {
			continue;
		}
		if (r_buf_seek (buf, at, R_BUF_SET) < 0) {
			break;
		}
		readAnnotation (dex);
		if (i + 1 < size && r_buf_seek (buf, addr + (i + 1) * sizeof (ut32), R_BUF_SET) < 0) {
			break;
		}
	}
}

R_IPI void r_bin_dex_free(RBinDexObj *dex) {
	if (!dex) {
		return;
	}
	if (dex->cal_strings) {
		const ut32 cal_strings_size = dex->cal_strings_size;
		ut32 i;
		for (i = 0; i < cal_strings_size; i++) {
			free (dex->cal_strings[i]);
		}
	}
	free (dex->cal_strings);
	if (dex->cal_protos) {
		const ut32 cal_protos_size = dex->cal_protos_size;
		ut32 i;
		for (i = 0; i < cal_protos_size; i++) {
			free (dex->cal_protos[i]);
		}
	}
	free (dex->cal_protos);
	if (dex->classes) {
		ut32 i;
		for (i = 0; i < dex->header.class_size; i++) {
			free (dex->classes[i].class_data);
		}
	}
	free (dex->strings);
	free (dex->classes);
	RVecDexMethod_fini (&dex->dex_methods);
	RVecRBinSymbol_fini (&dex->symbols_vec);
	RVecRBinImport_fini (&dex->imports_vec);
	RVecRBinClass_fini (&dex->classes_vec);
	RVecRBinTrycatch_fini (&dex->trycatch);
	free (dex->types);
	free (dex->fields);
	free (dex->protos);
	free (dex->version);
	r_list_free (dex->lines_list);
	r_strbuf_free (dex->sb);
	ht_uu_free (dex->method_addrs);
	r_str_constpool_fini (&dex->names);
	sdb_free (dex->kv);
	r_unref (dex->b);
	free (dex);
}

// not r_buf_new_with_buf, which also leaves a full copy in buf->whole_buf
static RBuffer *memory_buf(RBuffer *buf) {
	const ut64 size = r_buf_size (buf);
	if (buf->type == R_BUFFER_BYTES || size > UT32_MAX) {
		return r_ref (buf);
	}
	ut8 *bytes = malloc (size);
	RBuffer *copy = bytes && r_buf_read_at (buf, 0, bytes, size) == (st64)size
		? r_buf_new_with_pointers (bytes, size, true): NULL;
	if (!copy) {
		free (bytes);
		return r_ref (buf);
	}
	return copy;
}

R_IPI RBinDexObj *r_bin_dex_new_buf(RBuffer *buf, bool verbose) {
	R_RETURN_VAL_IF_FAIL (buf, NULL);
	ut32 i;
	RBinDexObj *dex = R_NEW0 (RBinDexObj);
	RVecRBinTrycatch_init (&dex->trycatch);
	dex->method_addrs = ht_uu_new0 ();
	r_str_constpool_init (&dex->names);
	dex->size = r_buf_size (buf);
	dex->b = r_ref (buf);
	dex->verbose = verbose;
	if (dex->size < sizeof (struct dex_header_t)) {
		goto fail;
	}
	struct dex_header_t *dexhdr = &dex->header;

	r_buf_seek (dex->b, 0, R_BUF_SET);
	r_buf_read (dex->b, dexhdr->magic, sizeof (dexhdr->magic));
	dexhdr->checksum = r_buf_read_le32 (dex->b);
	r_buf_read (dex->b, dexhdr->signature, sizeof (dexhdr->signature));
#define DEX_READ_WORD(member, name) dexhdr->member = r_buf_read_le32 (dex->b);
	DEX_HEADER_WORDS (DEX_READ_WORD)
#undef DEX_READ_WORD
	dex->raw_header = *dexhdr;
	if (dexhdr->header_size < sizeof (DexHeader) || dexhdr->size < dexhdr->header_size) {
		goto fail;
	}
	if (dexhdr->endian != DEX_ENDIAN_CONSTANT) {
		if (dexhdr->endian == DEX_REVERSE_ENDIAN_CONSTANT) {
			// rejected by ART and never emitted by any toolchain
			R_LOG_WARN ("Unsupported big-endian DEX");
		}
		goto fail;
	}
	RBuffer *mem = memory_buf (buf);
	r_unref (dex->b);
	dex->b = mem;

	/* strings */
	const ut64 strings_bytes = (ut64)dexhdr->strings_size * sizeof (ut32);
	if (dexhdr->strings_offset + strings_bytes > dex->size) {
		goto fail;
	}
	dex->strings = (ut32 *) calloc (R_MAX (dexhdr->strings_size, 1), sizeof (ut32));
	if (!dex->strings) {
		goto fail;
	}
	if (r_buf_read_at (dex->b, dexhdr->strings_offset, (ut8*)dex->strings, strings_bytes) != (st64)strings_bytes) {
		goto fail;
	}
	for (i = 0; i < dexhdr->strings_size; i++) {
		// swap on big endian hosts, no-op on little endian ones
		dex->strings[i] = r_read_le32 (&dex->strings[i]);
	}
	/* classes */
	// TODO: not sure about if that is needed
	size_t classes_size = dexhdr->class_size * DEX_CLASS_SIZE;
	if (dexhdr->class_offset + classes_size >= dex->size) {
		if (dexhdr->class_offset < dex->size) {
			classes_size = dex->size - dexhdr->class_offset;
		} else {
			classes_size = 0;
		}
	}
	dexhdr->class_size = classes_size / DEX_CLASS_SIZE;
	dex->classes = (struct dex_class_t *) calloc (dexhdr->class_size + 1,
		sizeof (struct dex_class_t));
	for (i = 0; i < dexhdr->class_size; i++) {
		ut64 offset = dexhdr->class_offset + i * DEX_CLASS_SIZE;
		if (offset + 32 > dex->size) {
			goto fail;
		}
		r_buf_seek (dex->b, offset, R_BUF_SET);
		struct dex_class_t *c = &dex->classes[i];
		c->class_id = r_buf_read_le32 (dex->b);
		c->access_flags = r_buf_read_le32 (dex->b);
		c->super_class = r_buf_read_le32 (dex->b);
		c->interfaces_offset = r_buf_read_le32 (dex->b);
		c->source_file = r_buf_read_le32 (dex->b);
		c->anotations_offset = r_buf_read_le32 (dex->b);
		c->class_data_offset = r_buf_read_le32 (dex->b);
		c->static_values_offset = r_buf_read_le32 (dex->b);
	}

	/* methods */
	size_t methods_size = dexhdr->method_size * sizeof (struct dex_method_t);
	if (dexhdr->method_offset + methods_size >= dex->size) {
		if (dexhdr->method_offset < dex->size) {
			methods_size = dex->size - dexhdr->method_offset;
		} else {
			methods_size = 0;
		}
	}
	dexhdr->method_size = methods_size / sizeof (struct dex_method_t);
	RVecDexMethod_init (&dex->dex_methods);
	for (i = 0; i < dexhdr->method_size; i++) {
		ut64 offset = dexhdr->method_offset + i * sizeof (struct dex_method_t);
		if (offset + 8 > dex->size) {
			goto fail;
		}
		r_buf_seek (dex->b, offset, R_BUF_SET);
		RBinDexMethod *method = RVecDexMethod_emplace_back (&dex->dex_methods);
		method->class_id = r_buf_read_le16 (dex->b);
		method->proto_id = r_buf_read_le16 (dex->b);
		method->name_id = r_buf_read_le32 (dex->b);
	}

	/* types */
	size_t types_size = (size_t)dexhdr->types_size * sizeof (struct dex_type_t);
	if (types_size / sizeof (struct dex_type_t) != dexhdr->types_size
		|| dexhdr->types_offset >= dex->size) {
		goto fail;
	}
	if (types_size > dex->size - dexhdr->types_offset) {
		types_size = dex->size - dexhdr->types_offset;
	}
	dexhdr->types_size = types_size / sizeof (struct dex_type_t);

	dex->types = (struct dex_type_t *) calloc (dexhdr->types_size + 1, sizeof (struct dex_type_t));
	for (i = 0; i < dexhdr->types_size; i++) {
		ut64 offset = dexhdr->types_offset + i * sizeof (struct dex_type_t);
		if (offset + 4 > dex->size) {
			goto fail;
		}
		dex->types[i].descriptor_id = r_buf_read_le32_at (dex->b, offset);
	}

	/* fields */
	size_t fields_size = dexhdr->fields_size * sizeof (struct dex_field_t);
	if (dexhdr->fields_offset + fields_size >= dex->size) {
		if (dex->size > dexhdr->fields_offset) {
			fields_size = dex->size - dexhdr->fields_offset;
		} else {
			fields_size = 0;
		}
	}
	dexhdr->fields_size = fields_size / sizeof (struct dex_field_t);
	dex->fields = (struct dex_field_t *) calloc (fields_size + 1, sizeof (struct dex_field_t));
	for (i = 0; i < dexhdr->fields_size; i++) {
		ut64 offset = dexhdr->fields_offset + i * sizeof (struct dex_field_t);
		if (offset + 8 > dex->size) {
			goto fail;
		}
		r_buf_seek (dex->b, offset, R_BUF_SET);
		struct dex_field_t *f = &dex->fields[i];
		f->class_id = r_buf_read_le16 (dex->b);
		f->type_id = r_buf_read_le16 (dex->b);
		f->name_id = r_buf_read_le32 (dex->b);
	}

	/* proto */
	size_t protos_size = dexhdr->prototypes_size * sizeof (struct dex_proto_t);
	if (dexhdr->prototypes_offset + protos_size >= dex->size) {
		if (dex->size > dexhdr->prototypes_offset) {
			protos_size = dex->size - dexhdr->prototypes_offset;
		} else {
			protos_size = 0;
		}
	}
	dexhdr->prototypes_size = protos_size / sizeof (struct dex_proto_t);
	dex->protos = (struct dex_proto_t *) calloc (protos_size + 1, sizeof (struct dex_proto_t));
	for (i = 0; i < dexhdr->prototypes_size; i++) {
		ut64 offset = dexhdr->prototypes_offset + i * sizeof (struct dex_proto_t);
		if (offset + 12 > dex->size) {
			goto fail;
		}
		r_buf_seek (dex->b, offset, R_BUF_SET);
		struct dex_proto_t *p = &dex->protos[i];
		p->shorty_id = r_buf_read_le32 (dex->b);
		p->return_type_id = r_buf_read_le32 (dex->b);
		p->parameters_off = r_buf_read_le32 (dex->b);
	}
	if (!dex->verbose) {
		// the annotation walk below only feeds the verbose dump
		return dex;
	}
	eprintf ("Parse annotations\n");
	HtUP *seen = ht_up_new0 ();
	if (!seen) {
		return dex;
	}
	for (i = 0; i < dexhdr->class_size; i++) {
		const struct dex_class_t *c = &dex->classes[i];
		const ut64 at = c->anotations_offset;
		ut8 directory[16];
		if (!at || at + sizeof (directory) > dex->size || !ht_up_insert (seen, at, NULL)) {
			continue;
		}
		if (r_buf_read_at (dex->b, at, directory, sizeof (directory)) != sizeof (directory)) {
			continue;
		}
		const ut32 classAnnotationsOffset = r_read_le32 (directory);
		const ut32 fieldsCount = r_read_le32 (directory + 4);
		const ut32 methodsCount = r_read_le32 (directory + 8);
		const ut32 parametersCount = r_read_le32 (directory + 12);
		const ut64 members = (ut64)fieldsCount + methodsCount;
		ut64 offset = at + sizeof (directory);
		if ((!members && !parametersCount && !classAnnotationsOffset) || members + parametersCount > (dex->size - offset) / 8) {
			continue;
		}
		char *cn = className (dex, c->class_id);
		eprintf ("0x%08"PFMT64x"  annotationOffset\n", at);
		eprintf ("0x%08x  classAnnotationOffset\n", classAnnotationsOffset);
		eprintf ("            className %s\n", r_str_get (cn));
		eprintf ("            fieldsCount %u\n", fieldsCount);
		eprintf ("            annotatedMethodCount  %u\n", methodsCount);
		eprintf ("            annotatedParametersCount  %u\n", parametersCount);
		free (cn);

		readAnnotationSet (dex, classAnnotationsOffset, seen);
		ut32 j;
		for (j = 0; j < members; j++, offset += 8) {
			ut8 entry[8];
			if (r_buf_read_at (dex->b, offset, entry, sizeof (entry)) != sizeof (entry)) {
				break;
			}
			const ut32 id = r_read_le32 (entry);
			eprintf ("        Annotations for %sId %u:\n", j < fieldsCount? "field": "method", id);
			readAnnotationSet (dex, r_read_le32 (entry + 4), seen);
		}
	}
	ht_up_free (seen);
	return dex;
fail:
	r_bin_dex_free (dex);
	return NULL;
}
