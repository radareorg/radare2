/* radare - LGPL - Copyright 2014-2023 - pancake */

#include <r_debug.h>

#define DB dbg->sgnls

// TODO: this must be done by the debugger plugin
// which is stored already in SDB.. but this is faster :P
static const struct {
	const char *k;
	const char *v;
} signals[] = {
	// hardcoded from linux
	{ "SIGHUP", "1" },
	{ "SIGINT", "2" },
	{ "SIGQUIT", "3" },
	{ "SIGILL", "4" },
	{ "SIGTRAP", "5" },
	{ "SIGABRT", "6" },
	// { "SIGIOT", "6" },
	{ "SIGBUS", "7" },
	{ "SIGFPE", "8" },
	{ "SIGKILL", "9" },
	{ "SIGUSR1", "10" },
	{ "SIGSEGV", "11" },
	{ "SIGUSR2", "12" },
	{ "SIGPIPE", "13" },
	{ "SIGALRM", "14" },
	{ "SIGTERM", "15" },
	{ "SIGSTKFLT", "16" },
	{ "SIGCHLD", "17" },
	{ "SIGCONT", "18" },
	{ "SIGSTOP", "19" },
	{ "SIGTSTP", "20" },
	{ "SIGTTIN", "21" },
	{ "SIGTTOU", "22" },
	{ "SIGURG", "23" },
	{ "SIGXCPU", "24" },
	{ "SIGXFSZ", "25" },
	{ "SIGVTALRM", "26" },
	{ "SIGPROF", "27" },
	{ "SIGWINCH", "28" },
	{ "SIGIO", "29" },
	{ "SIGPOLL", "SIGIO" },
	{ "SIGLOST", "29" },
	{ "SIGPWR", "30" },
	{ "SIGSYS", "31" },
	{ "SIGRTMIN", "32" },
	{ "SIGRTMAX", "NSIG" },
	{ NULL }
};

R_API void r_debug_signal_fini(RDebug *dbg) {
	sdb_free (DB);
}

R_API void r_debug_signal_init(RDebug *dbg) {
	int i;
	// XXX
	DB = sdb_new (NULL, "signals", 0);
	for (i = 0; signals[i].k; i++) {
		sdb_set (DB, signals[i].k, signals[i].v, 0);
		sdb_set (DB, signals[i].v, signals[i].k, 0);
	}
}

static bool signal_number_key(R_UNUSED void *user, const char *key, R_UNUSED const char *value) {
	return strtoll (key, NULL, 10) > 0;
}

static int signal_number_cmp(const void *a, const void *b) {
	const char *left_key = sdbkv_key ((const SdbKv *)a);
	const char *right_key = sdbkv_key ((const SdbKv *)b);
	const st64 left = strtoll (left_key, NULL, 10);
	const st64 right = strtoll (right_key, NULL, 10);
	if (left == right) {
		return strcmp (left_key, right_key);
	}
	return left < right? -1: 1;
}

static void signal_list_json(PJ *pj, const char *number, const char *name, int opt) {
	pj_o (pj);
	pj_ks (pj, "signum", number);
	pj_ks (pj, "name", name);
	pj_k (pj, "option");
	if (opt & R_DBG_SIGNAL_CONT) {
		pj_s (pj, "cont");
	} else if (opt & R_DBG_SIGNAL_SKIP) {
		pj_s (pj, "skip");
	} else {
		pj_null (pj);
	}
	pj_end (pj);
}

R_API char *r_debug_signal_list(RDebug *dbg, int mode) {
	PJ *pj = mode == 2? dbg->pj: NULL;
	if (mode < 0 || (mode > 1 && !pj)) {
		return strdup ("");
	}
	RStrBuf *sb = r_strbuf_new ("");
	SdbList *entries = sdb_foreach_list_filter (DB, signal_number_key, false);
	ls_sort (entries, signal_number_cmp);
	if (pj) {
		pj_a (pj);
	}
	SdbListIter *iter;
	SdbKv *kv;
	ls_foreach (entries, iter, kv) {
		const char *number = sdbkv_key (kv);
		const char *name = sdbkv_value (kv);
		const int opt = sdb_num_getf (DB, NULL, "cfg.%s", number);
		if (pj) {
			signal_list_json (pj, number, name, opt);
			continue;
		}
		if (mode == 1 && !opt) {
			continue;
		}
		r_strbuf_appendf (sb, "%s %s", number, name);
		if (opt & R_DBG_SIGNAL_CONT) {
			r_strbuf_append (sb, " cont");
		}
		if (opt & R_DBG_SIGNAL_SKIP) {
			r_strbuf_append (sb, " skip");
		}
		r_strbuf_append (sb, "\n");
	}
	ls_free (entries);
	if (pj) {
		pj_end (pj);
		r_strbuf_append (sb, pj_string (pj));
	}
	return r_strbuf_drain (sb);
}

R_API int r_debug_signal_send(RDebug *dbg, int num) {
	return r_sandbox_kill (dbg->pid, num);
}

R_API void r_debug_signal_setup(RDebug *dbg, int num, int opt) {
	sdb_queryf (DB, "cfg.%d=%d", num, opt);
}

R_API int r_debug_signal_what(RDebug *dbg, int num) {
	return sdb_num_getf (DB, 0, "cfg.%d", num);
}

R_API int r_debug_signal_set(RDebug *dbg, int num, ut64 addr) {
	// TODO
	// r_debug_syscall (dbg, "signal", "addr");
	return 0;
}

/* TODO rename to _kill_ -> _signal_ */
R_API RList *r_debug_kill_list(RDebug *dbg) {
	if (dbg->current->plugin->kill_list) {
		return dbg->current->plugin->kill_list (dbg);
	}
	return NULL;
}

R_API int r_debug_kill_setup(RDebug *dbg, int sig, int action) {
	R_LOG_TODO ("set signal handlers of child");
	// TODO: must inject code to call signal()
#if 0
	if (dbg->current->plugin.kill_setup)
		return dbg->current->plugin.kill_setup (dbg, sig, action);
#endif
	// TODO: implement r_debug_kill_setup
	return false;
}
