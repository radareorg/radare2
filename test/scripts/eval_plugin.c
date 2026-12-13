/* radare2 - LGPL - Copyright 2026 - 0verflowme */

#include <r_core.h>

// a plugin key that radare2 only knows once this library loads
static bool plugin_init(RCorePluginSession *cps) {
	RConfig *cfg = cps->core->config;
	r_config_lock (cfg, false);
	RConfigNode *node = r_config_set (cfg, "evalplugin.mode", "default");
	r_config_node_desc (node, "test key registered by a loaded core plugin");
	r_config_lock (cfg, true);
	return true;
}

static bool plugin_fini(RCorePluginSession *cps) {
	if (cps->core->config) {
		r_config_rm (cps->core->config, "evalplugin.mode");
	}
	return true;
}

RCorePlugin r_core_plugin_evalplugin = {
	.meta = {
		.name = "evalplugin",
		.desc = "registers evalplugin.mode for the -e tests",
		.license = "LGPL-3.0-only",
		.author = "0verflowme",
	},
	.init = plugin_init,
	.fini = plugin_fini,
};

RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_evalplugin,
	.version = R2_VERSION,
	.abiversion = R2_ABIVERSION
};
