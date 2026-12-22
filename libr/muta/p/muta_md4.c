/* radare - GPL-2.0-or-later - Copyright 2024-2026 - pancake */
/* MD4 algorithm from SMB by Andrew Tridgell - GPL */

#include <r_lib.h>
#include <r_muta.h>
#include <r_hash.h>

static bool md4_update(RMutaSession *ms, const ut8 *buf, int len) {
	if (!buf || len < 0) {
		return false;
	}
	// r_hash_do_md4 digests a complete buffer, there is no state to carry between calls
	RHash *ctx = r_hash_new (false, R_HASH_MD4);
	r_hash_do_md4 (ctx, buf, len);
	r_muta_session_append (ms, ctx->digest, R_HASH_SIZE_MD4);
	r_hash_free (ctx);
	return true;
}

RMutaPlugin r_muta_plugin_md4 = {
	.meta = {
		.name = "md4",
		.desc = "MD4 hash",
		.author = "Andrew Tridgell",
		.license = "GPL-2.0-or-later",
	},
	.type = R_MUTA_TYPE_HASH,
	.implements = "md4",
	.update = md4_update,
	.end = md4_update
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CRYPTO,
	.data = &r_muta_plugin_md4,
	.version = R2_VERSION
};
#endif
