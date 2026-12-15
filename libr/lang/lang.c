/* radare2 - LGPL - Copyright 2009-2025 - pancake */

#include <r_lang.h>
#include <r_util.h>

R_LIB_VERSION (r_lang);

#include "p/spp.c"
#if HAVE_SYSTEM
#include "p/pipe.c"
#include "p/c.c"
#include "p/s.c"
// #include "p/v.c"
#include "p/vala.c"
#include "p/rust.c"
#include "p/zig.c"
#if R2__UNIX__
#include "p/cpipe.c"
#endif
#endif
#include "p/asm.c"
#include "p/go.c"
#include "p/lib.c"
#include "p/qjs.c"
#include "p/poke.c"
#include "p/tsc.c"
#include "p/nim.c"
#include "p/dart.c"

static void r_lang_session_free(void *p) {
	RLangSession *s = (RLangSession*)p;
	if (s && s->plugin && s->plugin->fini) {
		s->plugin->fini (s);
	}
	free (s);
}

static bool lang_load_plugins(RLibStore *store) {
	RLang *lang = store->user;
	const bool load_plugins = !r_sys_getenv_asbool ("R2_DEBUG_NOLANG");
	if (load_plugins) {
#if HAVE_SYSTEM
#if R2__UNIX__
		r_lang_plugin_add (lang, &r_lang_plugin_s);
		r_lang_plugin_add (lang, &r_lang_plugin_c);
		r_lang_plugin_add (lang, &r_lang_plugin_cpipe);
#endif
	//	r_lang_plugin_add (lang, &r_lang_plugin_v);
		r_lang_plugin_add (lang, &r_lang_plugin_vala);
		r_lang_plugin_add (lang, &r_lang_plugin_rust);
		r_lang_plugin_add (lang, &r_lang_plugin_zig);
		r_lang_plugin_add (lang, &r_lang_plugin_pipe);
#endif
		r_lang_plugin_add (lang, &r_lang_plugin_go);
		r_lang_plugin_add (lang, &r_lang_plugin_poke);
		r_lang_plugin_add (lang, &r_lang_plugin_spp);
		r_lang_plugin_add (lang, &r_lang_plugin_lib);
		r_lang_plugin_add (lang, &r_lang_plugin_asm);
		r_lang_plugin_add (lang, &r_lang_plugin_tsc);
		r_lang_plugin_add (lang, &r_lang_plugin_nim);
		r_lang_plugin_add (lang, &r_lang_plugin_dart);
	}
#if WANT_QJS
	r_lang_plugin_add (lang, &r_lang_plugin_qjs);
#endif
	return true;
}

R_API RLang *r_lang_new(void) {
	RLang *lang = R_NEW0 (RLang);
	lang->user = NULL;
	lang->defs = r_list_new ();
	lang->sessions = r_list_newf (r_lang_session_free);
	lang->defs->free = (RListFree)r_lang_def_free;
	r_libstore_new (&lang->libstore, lang, NULL, NULL, lang_load_plugins, (RLibPluginAddCb)r_lang_plugin_add, NULL);
	return lang;
}

R_API void r_lang_free(RLang *lang) {
	if (lang) {
		r_lang_undef (lang, NULL);
		r_libstore_free (lang->libstore);
		r_list_free (lang->defs);
		r_list_free (lang->sessions);
		// TODO: remove langs plugins
		free (lang);
	}
}

// XXX: This is only used actually to pass 'core' structure
// TODO: when language bindings are done we will need an api to
// define symbols from C to the language namespace
// XXX: Depcreate!!
R_API void r_lang_set_user_ptr(RLang *lang, void *user) {
	lang->user = user;
}

static int lang_plugin_cmp_ext(const void *a, const void *b) {
	const RLangPlugin *h = a;
	const char *ext = b;
	return (h && h->ext && ext)? r_str_casecmp (h->ext, ext): 1;
}

static int lang_plugin_cmp_alias(const void *a, const void *b) {
	const RLangPlugin *h = a;
	const char *name = b;
	if (!h || !name) {
		return 1;
	}
	if (h->alias && !r_str_casecmp (h->alias, name)) {
		return 0;
	}
	return 1;
}

R_API bool r_lang_define(RLang *lang, const char *type, const char *name, void *value) {
	RLangDef *def;
	RListIter *iter;
	r_list_foreach (lang->defs, iter, def) {
		if (!r_str_casecmp (name, def->name)) {
			def->value = value;
			return  true;
		}
	}
	def = R_NEW0 (RLangDef);
	def->type = strdup (type);
	def->name = strdup (name);
	def->value = value;
	r_list_append (lang->defs, def);
	return true;
}

R_API void r_lang_def_free(RLangDef *def) {
	if (def) {
		free (def->name);
		free (def->type);
		free (def);
	}
}

R_API void r_lang_undef(RLang *lang, const char *name) {
	if (R_STR_ISNOTEMPTY (name)) {
		RLangDef *def;
		RListIter *iter;
		/* No _safe loop necessary because we return immediately after the delete. */
		r_list_foreach (lang->defs, iter, def) {
			if (!r_str_casecmp (name, def->name)) {
				r_list_delete (lang->defs, iter);
				break;
			}
		}
	} else {
		r_list_free (lang->defs);
		lang->defs = NULL;
	}
}

// \brief true when the sandbox forbids running scripts in the current context
static bool lang_sandboxed(void) {
	if (!r_sandbox_check (R_SANDBOX_GRAIN_SCRIPT)) {
		R_LOG_ERROR ("Scripting is disabled in sandbox mode");
		return true;
	}
	return false;
}

/**
 * \brief Sets up the lang plugin
 */
R_API bool r_lang_setup(RLang *lang) {
	if (lang_sandboxed ()) {
		return false;
	}
	RLangPlugin *p = R_UNWRAP3 (lang, session, plugin);
	if (p) {
		if (p->setup) {
			return p->setup (lang->session);
		}
		if (p->fini && !p->fini (lang->session)) {
			// the session is still in use, keep it as is
			return false;
		}
		if (p->init) {
			(void)p->init (lang->session);
		}
		return true;
	}
	return false;
}

R_API bool r_lang_plugin_add(RLang *lang, RLangPlugin *foo) {
	R_RETURN_VAL_IF_FAIL (lang && foo, false);
	if (foo->meta.name && !r_lang_get_by_name (lang, foo->meta.name)) {
		bool supported = true;
		if (foo->init) {
			// when init takes null, we just check if
			// the system is capable to use the plugin
			// otherwise we can use the session info
			// to initialize the internal plugin state
			supported = foo->init (NULL);
		}
		if (supported) {
			r_list_append (lang->libstore->plugins, foo);
			return true;
		}
	}
	return false;
}

R_API bool r_lang_plugin_remove(RLang *lang, RLangPlugin *plugin) {
	return true;
}

R_API RLangPlugin *r_lang_get_by_extension(RLang *lang, const char *ext) {
	R_RETURN_VAL_IF_FAIL (lang && ext, NULL);
	const char *p = r_str_lchr (ext, '.');
	if (p) {
		ext = p + 1;
	}
	return r_libstore_find (lang->libstore, ext, lang_plugin_cmp_ext);
}

R_API RLangPlugin *r_lang_get_by_name(RLang *lang, const char *name) {
	R_RETURN_VAL_IF_FAIL (lang && name, NULL);
	RLangPlugin *h = r_libstore_find_name (lang->libstore, name);
	if (h) {
		return h;
	}
	return r_libstore_find (lang->libstore, name, lang_plugin_cmp_alias);
}

R_API RLangSession *r_lang_session(RLang *lang, RLangPlugin *h) {
	R_RETURN_VAL_IF_FAIL (lang && h, NULL);
	RLangSession *session = R_NEW0 (RLangSession);
	session->lang = lang;
	session->plugin = h;
	if (h->init) {
		// session->plugin_data = h->init (session);
		if (!h->init (session)) {
			R_LOG_ERROR ("Cannot initialize plugin for this rlang session");
			R_FREE (session);
		}
	}
	return session;
}

R_API bool r_lang_unuse(RLang *lang) {
	RLangSession *s = lang->session;
	if (s) {
		// TODO: call fini and remove it from the sessions list
		r_list_delete_data (lang->sessions, s);
		RLangPlugin *plugin = s->plugin;
		if (plugin->fini) {
			plugin->fini (s);
		}
		free (s);
		lang->session = NULL;
		return true;
	}
	return false;
}

R_API bool r_lang_use_plugin(RLang *lang, RLangPlugin *h) {
	R_RETURN_VAL_IF_FAIL (lang && h, false);
	RListIter *iter;
	RLangSession *s = NULL;
	r_list_foreach (lang->sessions, iter, s) {
		if (h == s->plugin) {
			lang->session = s;
			return true;
		}
	}
	s = r_lang_session (lang, h);
	if (s) {
		lang->session = s;
		r_list_append (lang->sessions, s);
		return true;
	}
	return false;
}

R_API bool r_lang_use(RLang *lang, const char *name) {
	R_RETURN_VAL_IF_FAIL (lang && name, false);
	RLangPlugin *h = r_lang_get_by_name (lang, name);
	return h? r_lang_use_plugin (lang, h): false;
}

// TODO: store in r_lang and use it from the plugin?
R_API bool r_lang_set_argv(RLang *lang, int argc, char **argv) {
	R_RETURN_VAL_IF_FAIL (lang && argc >= 0, false);
	RLangPlugin *p = R_UNWRAP3 (lang, session, plugin);
	if (p && p->set_argv) {
		return p->set_argv (lang->session, argc, argv);
	}
	return false;
}

R_API bool r_lang_run(RLang *lang, const char *code, int len) {
	R_RETURN_VAL_IF_FAIL (lang && code, false);
	if (lang_sandboxed ()) {
		return false;
	}
	RLangPlugin *p = R_UNWRAP3 (lang, session, plugin);
	if (p && p->run) {
		return p->run (lang->session, code, len);
	}
	return false;
}

R_API bool r_lang_run_string(RLang *lang, const char *code) {
	R_RETURN_VAL_IF_FAIL (lang && code, false);
	return r_lang_run (lang, code, strlen (code));
}

R_API bool r_lang_run_file(RLang *lang, const char *file) {
	R_RETURN_VAL_IF_FAIL (lang && file, false);
	if (lang_sandboxed ()) {
		return false;
	}
	bool ret = false;
	RLangPlugin *p = R_UNWRAP3 (lang, session, plugin);
	if (p) {
		if (p->run_file) {
			ret = p->run_file (lang->session, file);
		} else {
			if (p->run) {
				size_t len;
				char *code = r_file_slurp (file, &len);
				if (code) {
					ret = lang->session->plugin->run (lang->session, code, (int)len);
					free (code);
				} else {
					R_LOG_ERROR ("Could not open '%s'", file);
				}
			}
		}
	}
	return ret;
}

/* TODO: deprecate or make it more modular .. reading from stdin in a lib?!? wtf */
R_API bool r_lang_prompt(RLang *lang) {
	R_RETURN_VAL_IF_FAIL (lang, false);
	if (!lang->session || lang_sandboxed ()) {
		return false;
	}

	RLangSession *s = lang->session;
	RLangPlugin *plugin = R_UNWRAP2 (s, plugin);
	if (plugin && plugin->prompt && plugin->prompt (s)) {
		return true;
	}
	/* init line */
	RLine *line = lang->cons->line;
	RLineHistory hist = line->history;
	RLineHistory histnull = {0};
	RLineCompletion oc = line->completion;
	RLineCompletion ocnull = {0};
	RLineState state = line->state;
	line->state.prompt = NULL;
	line->completion = ocnull;
	line->history = histnull;

	char *prompt = r_str_newf ("%s> ", plugin->meta.name);
	for (;;) {
		r_cons_flush (lang->cons);
		r_line_set_prompt (lang->cons->line, prompt);
		const char *p = r_line_readline (lang->cons);
		if (!p || !strcmp (p, "q")) {
			break;
		}
		r_line_hist_add (lang->cons->line, p);
		// running code may reenter readline and reuse its buffer
		char *buf = strdup (p);
		if (*buf == '!') {
			if (buf[1]) {
				r_sandbox_system (buf + 1, 1);
			} else {
				char *foo, *code = NULL;
				do {
					foo = r_cons_editor (lang->cons, NULL, code, 0, NULL);
					if (!foo) {
						break;
					}
					r_lang_run (lang, foo, 0);
					free (code);
					code = foo;
				} while (r_cons_yesno (lang->cons, 'y', "Edit again? (Y/n)"));
				free (code);
			}
		} else if (r_str_startswith (buf, ". ")) {
			char *file = r_file_abspath (buf + 2);
			if (file) {
				r_lang_run_file (lang, file);
				free (file);
			}
		} else if (!strcmp (buf, "?")) {
			RLangDef *def;
			RListIter *iter;
			eprintf ("  ?	- show this help message\n"
					"  !	- run $EDITOR\n"
					"  !command - run system command\n"
					"  . file   - interpret file\n"
					"  q	- quit prompt\n");
			eprintf ("%s example:\n", plugin->meta.name);
			if (plugin->help) {
				eprintf ("%s", *plugin->help);
			}
			if (!r_list_empty (lang->defs)) {
				eprintf ("variables:\n");
			}
			r_list_foreach (lang->defs, iter, def) {
				eprintf ("  %s %s\n", def->type, def->name);
			}
		} else {
			r_lang_run (lang, buf, strlen (buf));
		}
		free (buf);
	}
	free (prompt);
	// XXX: leaking history
	free (line->state.prompt);
	line->state = state;
	line->completion = oc;
	line->history = hist;
	clearerr (stdin);
	printf ("\n");
	return true;
}
