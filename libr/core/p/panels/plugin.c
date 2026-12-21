/* radare2 - LGPL - Copyright 2014-2026 - pancake, vane11ope */

#include <r_core_priv.h>
#include "panels.h"
#include "../../visual_modes.h"

#include "data.inc.c"
#include "model.inc.c"
#include "layout.inc.c"
#include "render.inc.c"
#include "menus.inc.c"
#include "actions.inc.c"
#include "input.inc.c"
#include "mouse.inc.c"
#include "tabs.inc.c"
#include "views.inc.c"
#include "modal.inc.c"
#include "config.inc.c"
#include "session.inc.c"

static RCoreHelpMessage help_msg_v = {
	"Usage:", "v[?][.e=i] [arg]", "",
	"v", "", "open visual panels",
	"v", " name", "load a saved panel layout",
	"ve", " fg [bg]", "set foreground and background colors for the current panel",
	"v.", " file", "load a visual script (slides)",
	"v=", " name", "save the current panel layout",
	"vi", " file", "open a file in 'cfg.editor'",
	NULL
};

static int panels_command(RCore *core, const char *input) {
	if (core->vmode) {
		return false;
	}
	const char *arg = *input? input + 1: input;
	if (*input == 'i' && *arg == 'm') {
		arg++;
	}
	if ((*input == 'e' || *input == 'i') && *arg != ' ') {
		arg = "";
	}
	arg = r_str_trim_head_ro (arg);
	if (*input && strchr (".e=i", *input)) {
		if (!*arg || !strcmp (arg, "?")) {
			r_cons_cmd_help_match (core->cons, help_msg_v, "v", *input, true);
			return false;
		}
	} else if (*input && (*input != ' ' || !*arg)) {
		r_cons_cmd_help (core->cons, help_msg_v);
		return false;
	}
	if (*input == '.') {
		r_core_visual_slides (core, arg);
		return false;
	}
	if (!r_cons_is_interactive (core->cons)) {
		R_LOG_ERROR ("Panel mode requires scr.interactive=true");
		return false;
	}
	switch (*input) {
	case ' ':
		panels_load (core, arg);
		r_config_set (core->config, "scr.layout", arg);
		break;
	case 'e': {
		RPanel *pan = core->panels? r_panels_get_cur_panel (core->panels): NULL;
		if (!pan) {
			R_LOG_ERROR ("No current panel");
			return false;
		}
		char *r = r_cons_pal_parse (core->cons, arg, NULL);
		if (r) {
			free (pan->model->bgcolor);
			pan->model->bgcolor = r_str_newf (Color_RESET"%s", r);
			free (r);
		} else {
			R_LOG_ERROR ("Invalid color %s", arg);
		}
		break;
	}
	case '=':
		if (!core->panels) {
			R_LOG_ERROR ("No panel layout to save");
			return false;
		}
		panels_save (core, arg);
		r_config_set (core->config, "scr.layout", arg);
		break;
	case 'i': {
		char *r = r_core_editor (core, arg, NULL, NULL);
		if (!r) {
			R_LOG_ERROR ("Cannot open file (%s)", arg);
		}
		free (r);
		return false;
	}
	default:
		panels_open (core);
		break;
	}
	return true;
}

static RCmdResult panels_callback(RCmdContext *ctx) {
	return (RCmdResult) { .status = panels_command (ctx->user, ctx->subcmd.a) };
}

static bool panels_plugin_init(RCorePluginSession *session) {
	RCorePriv *priv = session->core->priv;
	if (priv->panels_open) {
		return false;
	}
	priv->panels_open = panels_open;
	return true;
}

static bool panels_plugin_fini(RCorePluginSession *session) {
	RCore *core = session->core;
	RCorePriv *priv = core->priv;
	priv->panels_open = NULL;
	panels_root_free (core->panels_root);
	core->panels_root = NULL;
	core->panels = NULL;
	return true;
}

RCorePlugin r_core_plugin_panels = {
	.meta = {
		.name = "panels",
		.desc = "Visual panels interface",
		.license = "LGPL-3.0-only",
		.author = "pancake, vane11ope",
	},
	.init = panels_plugin_init,
	.fini = panels_plugin_fini,
	.command = "v",
	.call_ctx = panels_callback,
};

#ifndef R2_PLUGIN_INCORE
RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_panels,
	.version = R2_VERSION
};
#endif
