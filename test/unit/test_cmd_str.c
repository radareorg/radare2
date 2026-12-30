#include <r_core.h>
#include "minunit.h"
#if R2__UNIX__
#include <sys/stat.h>
static struct stat sandbox_stdout;
#endif
#if R2__WINDOWS__
#include <windows.h>
#endif

static int test_user_fgets(RCons *cons, char *buf, int len) {
	(void)cons;
	if (len > 0) {
		*buf = '\0';
	}
	return 0;
}

bool test_cmd_str_issue_18799(void) {
	RCore *core = r_core_new ();
	char *output = r_core_cmd_str (core, "pd 1 @e:asm.hints=false");
	mu_assert ("command output leaked to stdout", strlen (output) > 0);
	free (output);
	r_core_free (core);
	mu_end;
}

static int cmd_capture_failure(void *user, const char *input) {
	return -1;
}

#if WANT_THREADS
static RCmdResult channel_probe(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RCoreTask *task = *(RCoreTask **)ctx->handler_user;
#if HAVE_PTHREAD
	if (!core->chan || !r_th_tid_equal (r_th_self (), core->chan->consumer->tid)) {
		return (RCmdResult) { 0 };
	}
#endif
	if (r_core_task_self (&core->tasks) == task) {
		r_cons_println (ctx->cons, r_str_bool (r_sandbox_check (R_SANDBOX_GRAIN_EXEC)));
	}
	return (RCmdResult) { 0 };
}

static void *sandbox_channel_probe(void *user) {
	return r_core_cmd_str_r (user, "channelprobe");
}
#endif

bool test_cmd_str_channel(void) {
#if WANT_THREADS
	RCore *core = r_core_new ();
	RCoreTask *task = r_core_task_new (core, R_CORE_TASK_MODE_THREAD, true, "::channelprobe", NULL, NULL);
	mu_assert_notnull (task, "create channel caller");
	mu_assert_true (r_cmd_register (core->rcmd, "channelprobe", channel_probe, &task), "register channel command");
	r_core_task_run_threaded (&core->tasks, task);
	r_core_task_join (&core->tasks, core->tasks.main_task, task->id);
	mu_assert_streq (task->res, "true\n", "worker preserves the calling task and its output");
	RThreadChannel *chan = core->chan;
	mu_assert_notnull (chan, "command starts a channel");
	task = core->tasks.main_task;
	r_cmd_add (core->rcmd, "z", cmd_capture_failure);
	char *failed = r_core_cmd_str_r (core, "z");
	mu_assert_null (failed, "failed command returns NULL");
	char *empty = r_core_cmd_str_r (core, "?e drop~keep");
	mu_assert_streq_free (empty, "", "empty output is an owned string");
	mu_assert_ptreq (core->chan, chan, "successive commands reuse the channel");
	char *restricted = r_sandbox_run (R_SANDBOX_GRAIN_NONE, sandbox_channel_probe, core);
	mu_assert_streq_free (restricted, "false\n", "worker follows a narrower sandbox");
	char *output = r_core_cmd_str_r (core, "channelprobe");
	r_core_free (core);
	mu_assert_streq_free (output, "true\n", "reply survives scope restoration and channel teardown");
#endif
	mu_end;
}

bool test_cmd_str_capture_lifetime(void) {
	RCore *core = r_core_new ();
	r_config_set_i (core->config, "scr.color", 0);
	r_cons_print (core->cons, "parent\n");
	char *output = r_core_cmd_str (core, "?e keep;?e drop");
	char *filtered = r_core_cmd_str (core, "?e keep~keep");
	mu_assert_streq_free (filtered, "keep\n", "capture applies filters");
	char *empty = r_core_cmd_str (core, "?e drop~keep");
	mu_assert_streq_free (empty, "", "empty capture is an owned string");
	char *nested = r_core_cmd_str (core, "echo $(echo nested)");
	mu_assert_streq_free (nested, "nested\n", "nested capture restores its parent");
	char *redirected = r_core_cmd_str (core, "?e redirected > $capture");
	mu_assert_streq_free (redirected, "", "redirected capture is empty");
	redirected = r_core_cmd_str (core, "cat $capture");
	mu_assert_streq_free (redirected, "redirected\n", "redirection retains output");
	r_cmd_add (core->rcmd, "z", cmd_capture_failure);
	char *failed = r_core_cmd_str (core, "z");
	mu_assert_null (failed, "command failure remains distinct from empty output");
	mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "parent\n", "parent output survives captures");
	r_cons_reset (core->cons);
	r_core_free (core);
	mu_assert_streq_free (output, "keep\ndrop\n", "captured output outlives its console");
	mu_end;
}

bool test_multiple_cores_share_terminal(void) {
	RCore *first = r_core_new ();
	RCore *second = r_core_new ();
	mu_assert ("different console instances", first->cons != second->cons);
	mu_assert_notnull (first->cons->terminal, "first core console is attached");
	mu_assert_notnull (second->cons->terminal, "second core console is attached");

	char *first_output = r_core_cmd_str (first, "?e first");
	char *second_output = r_core_cmd_str (second, "?e second");
	mu_assert_streq_free (first_output, "first\n", "first core output");
	mu_assert_streq_free (second_output, "second\n", "second core output");

	r_core_free (first);
	mu_assert_ptreq (r_cons_singleton (), second->cons, "freeing first core preserves second");
	r_core_free (second);
	mu_assert_false (r_cons_is_initialized (), "freeing both cores clears current console");
	mu_end;
}

bool test_echo_context_binding_and_depth(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "create core");

	RCoreBind bind = { 0 };
	r_core_bind (core, &bind);
	char *output = bind.cmdStr (bind.core, "echo \"bound value\"");
	mu_assert_streq_free (output, "bound value\n", "binding reaches registered echo");
	output = r_core_cmd_str (core, "?e \"adapter value\"");
	mu_assert_streq_free (output, "adapter value\n", "?e uses context echo");

	r_config_set_i (core->config, "cmd.depth", 2);
	output = r_core_cmd_str (core, "e cmd.depth=1; echo $(echo nested)");
	mu_assert_streq_free (output, "nested\n", "active root keeps its own depth budget");
	output = r_core_cmd_str (core, "echo $(echo hidden)");
	mu_assert_streq_free (output, "", "next root observes the reduced limit");
	output = r_core_cmd_str (core, "echo after");
	mu_assert_streq_free (output, "after\n", "depth failure does not poison later roots");

	r_config_set_i (core->config, "cmd.depth", 2);
	output = r_core_cmd_str (core, "echo $(echo visible)");
	mu_assert_streq_free (output, "visible\n", "one nested context fits depth two");
	r_core_free (core);
	mu_end;
}

bool test_prompt_utf8_ellipsis_width(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");

	core->cons->force_columns = 16;
	core->cons->force_rows = 1;
	core->cons->user_fgets = test_user_fgets;

	r_config_set_b (core->config, "scr.prompt.code", false);
	r_config_set_b (core->config, "scr.prompt.file", false);
	r_config_set_b (core->config, "scr.prompt.prj", false);
	r_config_set_b (core->config, "scr.prompt.flag", false);
	r_config_set_b (core->config, "scr.prompt.sect", false);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_b (core->config, "scr.utf8", true);
	r_config_set (core->config, "cmd.prompt", "");
	r_config_set (core->config, "scr.prompt.format", "");

	mu_assert_true (r_core_prompt (core, false), "Prompt should render");
	char *prompt = r_line_get_prompt (core->cons->line);
	mu_assert_streq (prompt, "[0x0000…]> ", "Prompt should budget ellipsis by display width");

	free (prompt);
	r_core_free (core);
	mu_end;
}

bool test_prompt_format_preserves_trailing_escaped_space(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");

	char *prompt = r_core_prompt_format (core, "R2\\s");
	mu_assert_notnull (prompt, "Prompt format should render");
	mu_assert_streq (prompt, "R2 ", "Trailing escaped space should be preserved");

	free (prompt);
	r_core_free (core);
	mu_end;
}

bool test_prompt_format_preserves_trailing_escaped_newline(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");

	char *prompt = r_core_prompt_format (core, "R2\\n");
	mu_assert_notnull (prompt, "Prompt format should render");
	mu_assert_streq (prompt, "R2\n", "Trailing escaped newline should be preserved");

	free (prompt);
	r_core_free (core);
	mu_end;
}

bool test_autocomplete_find_prefers_exact_match(void) {
	RCoreAutocomplete *root = R_NEW0 (RCoreAutocomplete);
	RCoreAutocomplete *oe = r_core_autocomplete_add (root, "oe", R_CORE_AUTOCMPLT_FILE, true);
	RCoreAutocomplete *o = r_core_autocomplete_add (root, "o", R_CORE_AUTOCMPLT_FILE, true);
	RCoreAutocomplete *open = r_core_autocomplete_add (root, "open", R_CORE_AUTOCMPLT_FILE, true);
	mu_assert_notnull (oe, "Couldn't add oe autocomplete");
	mu_assert_notnull (o, "Couldn't add o autocomplete");
	mu_assert_notnull (open, "Couldn't add open autocomplete");

	mu_assert_ptreq (r_core_autocomplete_find (root, "o", false), o, "Prefix lookup should prefer exact command matches");
	mu_assert_ptreq (r_core_autocomplete_find (root, "op", false), open, "Prefix lookup should still find longer matches");

	r_core_autocomplete_free (root);
	mu_end;
}

bool test_o_autocomplete_uses_file_completion(void) {
	char *dir = r_file_temp ("r2-ac");
	mu_assert_notnull (dir, "Couldn't create temporary path");
	mu_assert_true (r_sys_mkdir (dir), "Couldn't create temporary directory");

	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");

	RLineCompletion completion = {0};
	r_line_completion_init (&completion, 16);

	RLineBuffer buf = {0};
	char *cmd = r_str_newf ("o %s", dir);
	mu_assert_notnull (cmd, "Couldn't create autocomplete command");
	r_str_ncpy (buf.data, cmd, sizeof (buf.data));
	buf.length = strlen (buf.data);
	buf.index = buf.length;

	r_core_autocomplete (core, &completion, &buf, R_LINE_PROMPT_DEFAULT);

	char *expected = r_str_newf ("%s%s", dir, R_SYS_DIR);
	mu_assert_notnull (expected, "Couldn't create expected completion");
	bool found = false;
	char **it;
	R_VEC_FOREACH (&completion.args, it) {
		if (!strcmp (*it, expected)) {
			found = true;
			break;
		}
	}

	free (expected);
	free (cmd);
	r_line_completion_clear (&completion);
	RVecCString_fini (&completion.args);
	r_core_free (core);
	r_file_rm (dir);
	free (dir);
	mu_assert_true (found, "o <path> should use file completion");
	mu_end;
}

static bool autocomplete_offers(RLineCompletion *completion, const char *name) {
	char **it;
	R_VEC_FOREACH (&completion->args, it) {
		if (!strcmp (*it, name)) {
			return true;
		}
	}
	return false;
}

static void autocomplete_line(RCore *core, RLineCompletion *completion, const char *line) {
	RLineBuffer buf = {0};
	r_str_ncpy (buf.data, line, sizeof (buf.data));
	buf.length = strlen (buf.data);
	buf.index = buf.length;
	r_line_completion_clear (completion);
	r_core_autocomplete (core, completion, &buf, R_LINE_PROMPT_DEFAULT);
}

bool test_autocomplete_skips_names_with_command_syntax(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");
	mu_assert_notnull (r_core_file_open (core, "malloc://512", R_PERM_RW, 0), "open test buffer");
	RAnalFunction *fcn = r_anal_create_function (core->anal, "dbg.check_plain", 0x100, 0, NULL);
	mu_assert_notnull (fcn, "create plain function");
	RAnalBlock *bb = r_anal_create_block (core->anal, 0x100, 12);
	r_anal_function_add_block (fcn, bb);
	r_unref (bb);
	// names taken from DWARF keep every byte, including command separators
	mu_assert_notnull (r_anal_create_function (core->anal, "dbg.check;!id", 0x200, 0, NULL), "create hostile function");
	mu_assert_notnull (r_anal_function_set_var (fcn, -8, R_ANAL_VAR_KIND_BPV, "int", 4, false, "count_plain"), "add plain var");
	mu_assert_notnull (r_anal_function_set_var (fcn, -16, R_ANAL_VAR_KIND_BPV, "int", 4, false, "count;!id"), "add hostile var");
	r_core_seek (core, 0x100, true);

	RLineCompletion completion = {0};
	r_line_completion_init (&completion, 16);

	autocomplete_line (core, &completion, "afi dbg.check");
	bool plain_fcn = autocomplete_offers (&completion, "dbg.check_plain");
	bool hostile_fcn = autocomplete_offers (&completion, "dbg.check;!id");

	autocomplete_line (core, &completion, "afvn new count");
	bool plain_var = autocomplete_offers (&completion, "count_plain");
	bool hostile_var = autocomplete_offers (&completion, "count;!id");

	r_line_completion_clear (&completion);
	RVecCString_fini (&completion.args);
	r_core_free (core);
	mu_assert_true (plain_fcn, "afi completes plain function names");
	mu_assert_false (hostile_fcn, "afi must not paste a function name holding r2 syntax into the command line");
	mu_assert_true (plain_var, "afvn completes plain variable names");
	mu_assert_false (hostile_var, "afvn must not paste a variable name holding r2 syntax into the command line");
	mu_end;
}

static RCmdResult autocomplete_context_handler(RCmdContext *ctx) {
	(void)ctx;
	return (RCmdResult) { 0 };
}

bool test_registered_command_autocomplete(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");
	mu_assert_true (r_cmd_register (core->rcmd, "ctxcomplete", autocomplete_context_handler, NULL),
		"register contextual command");
	RLineCompletion completion = { 0 };
	r_line_completion_init (&completion, 16);
	RLineBuffer buf = { 0 };
	r_str_ncpy (buf.data, "ctxcom", sizeof (buf.data));
	buf.length = strlen (buf.data);
	buf.index = buf.length;
	r_core_autocomplete (core, &completion, &buf, R_LINE_PROMPT_DEFAULT);
	bool found = false;
	char **it;
	R_VEC_FOREACH (&completion.args, it) {
		if (!strcmp (*it, "ctxcomplete")) {
			found = true;
			break;
		}
	}
	r_line_completion_clear (&completion);
	RVecCString_fini (&completion.args);
	r_core_free (core);
	mu_assert_true (found, "registered contextual command is autocompleted");
	mu_end;
}

bool test_foreach_instruction_bounds(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (r_core_file_open (core, "malloc://512", R_PERM_RW, 0), "open test buffer");
	RAnalFunction *fcn = r_anal_create_function (core->anal, "test", 0x100, 0, NULL);
	RAnalBlock *bb = r_anal_create_block (core->anal, 0x100, 12);
	r_anal_function_add_block (fcn, bb);
	bb->ninstr = 3;
	r_anal_bb_set_offset (bb, 1, 4);
	r_anal_bb_set_offset (bb, 2, 8);
	// Spare capacity is not a zero-terminated list of instruction offsets.
	bb->op_pos[2] = 12;
	r_core_seek (core, 0x100, true);

	char *output = r_core_cmd_str (core, "?v $$ @@i; ?v $$ @@Fi");
	ut64 addr = core->addr;
	bb->ninstr = 0;
	char *empty = r_core_cmd_str (core, "?v $$ @@i");
	r_unref (bb);
	r_core_free (core);
	mu_assert_streq_free (output, "0x100\n0x104\n0x108\n0x100\n0x104\n0x108\n",
		"both iterators visit only the recorded instructions");
	mu_assert_streq_free (empty, "", "empty blocks have no instructions to visit");
	mu_assert_eq (addr, 0x100, "iteration restores the seek");
	mu_end;
}

bool test_type_format_export_newlines(void) {
	RCore *core = r_core_new ();
	Sdb *types = core->anal->sdb_types;
	sdb_set (types, "evil", "type", 0);
	const char *formats[] = { "d value\nf injected", "d value\rf injected" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (formats); i++) {
		sdb_set (types, "type.evil", formats[i], 0);
		char *output = r_core_cmd_str (core, "t evil");
		mu_assert_streq_free (output, "", "reject multiline format export");
		output = r_core_cmd_str (core, "ts* evil");
		mu_assert_streq_free (output, "", "reject multiline named format export");
		output = r_core_cmd_str (core, ".t evil");
		mu_assert_streq_free (output, "", "reject multiline format execution");
		mu_assert_null (r_flag_get (core->flags, "injected"), "type format must not execute a second command");
	}
	sdb_set (types, "evil\nf injected\n#", "type", 0);
	sdb_set (types, "type.evil\nf injected\n#", "d value", 0);
	char *output = r_core_cmd_str (core, "'ts* evil\nf injected\n#");
	mu_assert_streq_free (output, "", "reject multiline format name");
	r_core_free (core);
	mu_end;
}

bool test_bin_info_export_special_chars(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (r_core_file_open (core, "malloc://64", R_PERM_RW, 0), "open test buffer");
	mu_assert_true (r_core_bin_load (core, NULL, UT64_MAX), "load test buffer");
	RBinFile *bf = r_bin_cur (core->bin);
	mu_assert_notnull (bf, "get current bin file");
	Sdb *info = sdb_ns (bf->sdb, "info", true);
	mu_assert_notnull (info, "get bin info database");

	sdb_set (info, "bad;\nf injected\r#.offset", "0x10", 0);
	sdb_set (info, "bad;\nf injected\r#.format", "d value", 0);
	sdb_set (info, "bad;\nf injected\r#.size", "4;f injected", 0);
	sdb_set (info, "bad_offset.offset", "0x20\nf injected\n#", 0);
	sdb_set (info, "bad_offset.format", "d value", 0);
	sdb_set (info, "bad_cparse.cparse", "int bad;\rf injected\r#", 0);
	sdb_set (info, "bad_format.format", "d value\nf injected\n#", 0);
	sdb_set (info, "bad_size.offset", "0x30", 0);
	sdb_set (info, "bad_size.size", "4\rf injected\r#", 0);
	sdb_set (info, "quoted_offset.offset", "0x40;f injected", 0);
	sdb_set (info, "quoted_offset.format", "d value", 0);
	sdb_set (info, "quoted_cparse.cparse", "int quoted;f injected", 0);
	sdb_set (info, "quoted_format.format", "d value;f injected", 0);
	r_config_set_b (core->config, "bin.types", true);

	char *output = r_core_cmd_str (core, "ik*");
	char *replay;
	mu_assert_notnull (strstr (output, "'@0x10'f bad_f_injected\n"), "sanitize offset key");
	mu_assert_notnull (strstr (output, "'pf.bad_f_injected d value\n"), "sanitize format key");
	mu_assert_notnull (strstr (output, "'fl bad_f_injected 4;f injected\n"), "quote size value");
	mu_assert_null (strstr (output, "'@0x20"), "reject multiline offset value");
	mu_assert_null (strstr (output, "bad_cparse"), "reject multiline cparse value");
	mu_assert_null (strstr (output, "bad_format"), "reject multiline format value");
	mu_assert_null (strstr (output, "'fl bad_size"), "reject multiline size value");
	mu_assert_notnull (strstr (output, "'@0x40;f injected'f quoted_offset\n"), "quote offset value");
	mu_assert_notnull (strstr (output, "'@0x40;f injected'Cf "), "quote format offset value");
	mu_assert_notnull (strstr (output, "'td int quoted;f injected\n"), "quote cparse value");
	mu_assert_notnull (strstr (output, "'pf.quoted_format d value;f injected\n"), "quote format value");
	mu_assert_streq (sdb_const_get (info, "bad;\nf injected\r#.size", 0), "4;f injected", "preserve raw key and value");
	mu_assert_streq (sdb_const_get (info, "bad_offset.offset", 0), "0x20\nf injected\n#", "preserve offset value");
	mu_assert_streq (sdb_const_get (info, "bad_cparse.cparse", 0), "int bad;\rf injected\r#", "preserve cparse value");
	mu_assert_streq (sdb_const_get (info, "bad_format.format", 0), "d value\nf injected\n#", "preserve format value");
	mu_assert_streq (sdb_const_get (info, "bad_size.size", 0), "4\rf injected\r#", "preserve size value");

	free (output);
	r_config_set_b (core->config, "log.quiet", true);
	r_core_bin_export_info (core, R_MODE_SET);
	output = r_core_cmd_str (core, "pf.");
	mu_assert_notnull (strstr (output, "'pf.bad_f_injected d value\n"), "sanitize stored format key");
	mu_assert_null (strstr (output, "bad_format"), "reject multiline stored format");
	mu_assert_notnull (strstr (output, "'pf.quoted_format d value;f injected\n"), "quote stored format value");
	replay = r_core_cmd_str (core, output);
	free (replay);
	free (output);
	mu_assert_null (r_flag_get (core->flags, "injected"), "pf. output must not inject commands");

	output = r_core_cmd_str (core, "ik*");
	replay = r_core_cmd_str (core, output);
	free (replay);
	free (output);
	mu_assert_null (r_flag_get (core->flags, "injected"), "ik* output must not inject commands");
	r_core_free (core);
	mu_end;
}

static const char *idd_bad_names[] = { "bad;\nf injected", "bad;\rf injected", "bad;\r\nf injected" };

bool test_dwarf_sdb_export_special_chars(void) {
	size_t i;
	int utf8;
	for (utf8 = 0; utf8 < 2; utf8++) {
		for (i = 0; i < R_ARRAY_SIZE (idd_bad_names); i++) {
			RCore *core = r_core_new ();
			r_config_set_b (core->config, "asm.flags.utf8", utf8);
			Sdb *dwarf = sdb_ns (core->anal->sdb, "dwarf", true);
			mu_assert_notnull (dwarf, "get dwarf database");
			sdb_set (dwarf, "fcn.bad", "fcn", 0);
			sdb_set (dwarf, "fcn.fcn.bad.name", idd_bad_names[i], 0);
			sdb_num_set (dwarf, "fcn.fcn.bad.addr", 0x10, 0);
			char *output = r_core_cmd_str (core, "iddlf");
			mu_assert_streq (output, "'@0x00000010'f sym.bad_f_injected 0\n", "sanitize dwarf function name");
			char *replay = r_core_cmd_str (core, output);
			free (replay);
			free (output);
			mu_assert_notnull (r_flag_get (core->flags, "sym.bad_f_injected"), "iddlf output creates the sanitized flag");
			mu_assert_null (r_flag_get (core->flags, "injected"), "iddlf output must not inject commands");
			r_core_free (core);
		}
	}
	mu_end;
}

bool test_global_symbol_export_special_chars(void) {
	size_t i;
	int utf8;
	for (utf8 = 0; utf8 < 2; utf8++) {
		for (i = 0; i < R_ARRAY_SIZE (idd_bad_names); i++) {
			RCore *core = r_core_new ();
			r_config_set_b (core->config, "asm.flags.utf8", utf8);
			mu_assert_notnull (r_core_file_open (core, "malloc://64", R_PERM_RW, 0), "open test buffer");
			mu_assert_true (r_core_bin_load (core, NULL, UT64_MAX), "load test buffer");
			RVecRBinSymbol *symbols = r_bin_get_symbols_vec (core->bin);
			mu_assert_notnull (symbols, "get symbols vector");
			RBinSymbol *sym = RVecRBinSymbol_emplace_back (symbols);
			memset (sym, 0, sizeof (RBinSymbol));
			sym->name = r_bin_name_new (idd_bad_names[i]);
			sym->type = R_BIN_TYPE_OBJECT_STR;
			sym->bind = R_BIN_BIND_GLOBAL_STR;
			sym->attr.size = 4;
			sym->vaddr = 0x20;
			char *output = r_core_cmd_str (core, "iddlg");
			mu_assert_streq (output, "'@0x00000020'f sym.bad_f_injected 4\n", "sanitize global symbol name");
			char *replay = r_core_cmd_str (core, output);
			free (replay);
			free (output);
			mu_assert_notnull (r_flag_get (core->flags, "sym.bad_f_injected"), "iddlg output creates the sanitized flag");
			mu_assert_null (r_flag_get (core->flags, "injected"), "iddlg output must not inject commands");
			r_core_free (core);
		}
	}
	mu_end;
}

static void *sandbox_capture_mutation(void *user) {
	return r_core_cmd_str_pipe (user, "!mutate");
}

static int sandbox_probe(void *user, const char *input) {
	RCore *core = user;
	if (!strcmp (input, "nested")) {
		char *output = r_sandbox_run (R_SANDBOX_GRAIN_ALL, sandbox_capture_mutation, core);
		r_cons_print (core->cons, output);
		free (output);
	} else if (!strcmp (input, "mutate")) {
		r_sandbox_disable (true);
		r_sandbox_enable (true);
		r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
		r_sandbox_disable (false);
	}
#if R2__UNIX__
	if (!strcmp (input, "descriptor")) {
		struct stat current;
		bool unchanged = !fstat (STDOUT_FILENO, &current)
			&& current.st_dev == sandbox_stdout.st_dev && current.st_ino == sandbox_stdout.st_ino;
		r_cons_printf (core->cons, "%s\n", r_str_bool (unchanged));
		return 0;
	}
#endif
	r_cons_printf (core->cons, "%s\n", r_str_bool (r_sandbox_check (R_SANDBOX_GRAIN_EXEC)));
	return 0;
}

typedef struct {
	RCore *core;
	char *output;
	char *nested;
	char *descriptor;
	bool enabled;
	ut32 grain;
} SandboxCaptureProbe;

static void *sandbox_capture_probe(void *user) {
	SandboxCaptureProbe *probe = user;
	probe->output = r_core_cmd_str_pipe (probe->core, "!probe");
	probe->nested = r_core_cmd_str_pipe (probe->core, "!nested");
#if R2__UNIX__
	probe->descriptor = r_core_cmd_str_pipe (probe->core, "!descriptor");
#endif
	probe->enabled = r_sandbox_enable (false);
	probe->grain = r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	return user;
}

bool test_cmd_str_pipe_sandbox(void) {
	RCore *core = r_core_new ();
#if R2__UNIX__
	char *shell_output = r_core_cmd_str_pipe (core, "!!echo CAPTURED");
	mu_assert_streq_free (shell_output, "CAPTURED\n", "unsandboxed capture includes shell output");
	mu_assert_eq (fstat (STDOUT_FILENO, &sandbox_stdout), 0, "snapshot output descriptor");
#endif
	r_cmd_add (core->rcmd, "!", sandbox_probe);
	char *output = r_core_cmd_str_pipe (core, "!probe");
	mu_assert_streq_free (output, "true\n", "unsandboxed capture permits execution");
	mu_assert_false (r_sandbox_enable (false), "capture preserves disabled sandbox");

	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_ENVIRON);
	SandboxCaptureProbe probe = { .core = core };
	void *result = r_sandbox_run (R_SANDBOX_GRAIN_NONE, sandbox_capture_probe, &probe);
	bool restored_enabled = r_sandbox_enable (false);
	ut32 restored_grain = r_sandbox_grain (old_grain);
	r_core_free (core);
	mu_assert_ptreq (result, &probe, "scope returns the callback result");
	mu_assert_streq_free (probe.output, "false\n", "capture preserves execution restriction");
	mu_assert_streq_free (probe.nested, "false\nfalse\n", "nested capture cannot disable or weaken the sandbox");
#if R2__UNIX__
	mu_assert_streq_free (probe.descriptor, "true\n", "restricted capture does not redirect stdout");
#endif
	mu_assert_true (probe.enabled, "capture preserves enabled sandbox");
	mu_assert_eq (probe.grain, R_SANDBOX_GRAIN_NONE, "scope refuses increased permissions");
	mu_assert_false (restored_enabled, "scope restores disabled sandbox");
	mu_assert_eq (restored_grain, R_SANDBOX_GRAIN_ENVIRON, "scope restores nondefault grain");
	mu_end;
}

bool test_cmd_str_pipe_sandbox_exec(const char *command, const char *expected) {
#if R2__UNIX__ && !LIBC_HAVE_PLEDGE && !HAVE_CAPSICUM && !LIBC_HAVE_PRIV_SET
	RCore *core = r_core_new ();
	r_config_set_b (core->config, "io.va", false);
	mu_assert_notnull (r_core_file_open (core, "malloc://4", R_PERM_RW, 0), "open pipeline input");
	const ut8 bytes[] = { 0, 'a', 0, 'b' };
	mu_assert_true (r_core_write_at (core, 0, bytes, sizeof (bytes)), "write binary pipeline input");
	char *input = r_core_cmd_str (core, "p8 4");
	mu_assert_streq_free (input, "00610062\n", "pipeline fixture contains leading and embedded NULs");
	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	r_sandbox_enable (true);
	char *output = r_core_cmd_str_pipe (core, command);
	bool enabled = r_sandbox_enable (false);
	r_sandbox_grain (old_grain);
	r_sandbox_disable (true);
	r_sandbox_disable (true);
	r_core_free (core);
	mu_assert_streq_free (output, expected, "capture includes permitted external command output");
	mu_assert_true (enabled, "capture preserves the enabled sandbox");
#endif
	mu_end;
}

#if !LIBC_HAVE_PLEDGE && !HAVE_CAPSICUM && !LIBC_HAVE_PRIV_SET
static int sandbox_capture_calls;

static int sandbox_enable_probe(void *user, const char *input) {
	sandbox_capture_calls++;
	r_sandbox_grain (R_SANDBOX_GRAIN_NONE);
	r_sandbox_enable (true);
	return 0;
}
#endif

bool test_cmd_str_pipe_capture_failure(void) {
#if !LIBC_HAVE_PLEDGE && !HAVE_CAPSICUM && !LIBC_HAVE_PRIV_SET
	RCore *core = r_core_new ();
	r_cmd_add (core->rcmd, "!", sandbox_enable_probe);
	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	sandbox_capture_calls = 0;
	char *output = r_core_cmd_str_pipe (core, "!enable");
	bool capture_failed = !output;
	free (output);
	bool enabled = r_sandbox_enable (false);
	ut32 resulting_grain = r_sandbox_grain (old_grain);
	r_sandbox_disable (true);
	r_sandbox_disable (true);
	r_core_free (core);
	mu_assert_true (capture_failed, "command enabling sandbox prevents reading capture file");
	mu_assert_eq (sandbox_capture_calls, 1, "capture failure never replays a command");
	mu_assert_true (enabled, "capture failure preserves the command's sandbox change");
	mu_assert_eq (resulting_grain, R_SANDBOX_GRAIN_NONE, "capture failure preserves the command's grain");
#endif
	mu_end;
}

static void *sandbox_mutation_probe(void *user) {
	ut32 *grain = user;
	r_sandbox_disable (true);
	r_sandbox_enable (true);
	r_sandbox_grain (R_SANDBOX_GRAIN_NONE);
	r_sandbox_disable (false);
	*grain = r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	return user;
}

typedef struct {
	ut32 before;
	ut32 narrower;
	ut32 broader;
	ut32 after;
	bool exec;
	bool environ_allowed;
} SandboxPolicyProbe;

static void *sandbox_policy_probe(void *user) {
	SandboxPolicyProbe *probe = user;
	probe->before = r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	r_sandbox_run (R_SANDBOX_GRAIN_ENVIRON | R_SANDBOX_GRAIN_DISK, sandbox_mutation_probe, &probe->narrower);
	r_sandbox_run (R_SANDBOX_GRAIN_ALL, sandbox_mutation_probe, &probe->broader);
	probe->after = r_sandbox_grain (R_SANDBOX_GRAIN_NONE);
	probe->exec = r_sandbox_check (R_SANDBOX_GRAIN_EXEC);
	probe->environ_allowed = r_sandbox_check (R_SANDBOX_GRAIN_ENVIRON);
	return user;
}

static void *sandbox_combined_check(void *user) {
	bool *denied = user;
	*denied = !r_sandbox_check (R_SANDBOX_GRAIN_FILES | R_SANDBOX_GRAIN_DISK);
	return user;
}

static void *sandbox_disjoint_probe(void *user) {
	return r_sandbox_run (R_SANDBOX_GRAIN_DISK, sandbox_combined_check, user);
}

bool test_sandbox_scope_policy(void) {
	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_FILES);
	ut32 requested = R_SANDBOX_GRAIN_EXEC | R_SANDBOX_GRAIN_ENVIRON;
	SandboxPolicyProbe probe = { 0 };
	void *result = r_sandbox_run (requested, sandbox_policy_probe, &probe);
	ut32 all = R_SANDBOX_GRAIN_NONE;
	r_sandbox_run (R_SANDBOX_GRAIN_ALL, sandbox_mutation_probe, &all);
	bool disjoint_denied = false;
	r_sandbox_run (R_SANDBOX_GRAIN_FILES, sandbox_disjoint_probe, &disjoint_denied);
	bool restored_enabled = r_sandbox_enable (false);
	ut32 restored_grain = r_sandbox_grain (old_grain);
	mu_assert_ptreq (result, &probe, "scope returns callback result");
	mu_assert_eq (probe.before, requested, "disabled base grain does not restrict scope");
	mu_assert_eq (probe.narrower, R_SANDBOX_GRAIN_ENVIRON, "nested partial scopes intersect permissions");
	mu_assert_eq (probe.broader, requested, "nested all cannot grant permissions");
	mu_assert_eq (probe.after, requested, "nested scope restores outer policy");
	mu_assert_true (probe.exec && probe.environ_allowed, "granted permissions remain usable");
	mu_assert_eq (all, R_SANDBOX_GRAIN_ALL, "all-permissions scope remains immutable");
	mu_assert_true (disjoint_denied, "disjoint scopes deny combined alternative permissions");
	mu_assert_false (restored_enabled, "scope mutations do not enable the base sandbox");
	mu_assert_eq (restored_grain, R_SANDBOX_GRAIN_FILES, "scope mutations preserve disabled base grain");
	mu_end;
}

bool test_sandbox_scope_restoration(void) {
#if !LIBC_HAVE_PLEDGE && !HAVE_CAPSICUM && !LIBC_HAVE_PRIV_SET
	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_ENVIRON);
	r_sandbox_enable (true);
	SandboxPolicyProbe probe = { 0 };
	r_sandbox_run (R_SANDBOX_GRAIN_EXEC | R_SANDBOX_GRAIN_ENVIRON, sandbox_policy_probe, &probe);
	bool enabled_restored = r_sandbox_enable (false);
	bool grain_restored = r_sandbox_check (R_SANDBOX_GRAIN_ENVIRON)
		&& !r_sandbox_check (R_SANDBOX_GRAIN_EXEC);
	r_sandbox_disable (true);
	ut32 disabled_grain = R_SANDBOX_GRAIN_NONE;
	r_sandbox_run (R_SANDBOX_GRAIN_EXEC, sandbox_mutation_probe, &disabled_grain);
	bool disabled_restored = !r_sandbox_enable (false);
	bool restore_slot_preserved = r_sandbox_disable (false);
	ut32 restored_grain = r_sandbox_grain (old_grain);
	r_sandbox_disable (true);
	r_sandbox_disable (true);
	mu_assert_eq (probe.before, R_SANDBOX_GRAIN_ENVIRON, "scope intersects enabled base permissions");
	mu_assert_eq (probe.broader, R_SANDBOX_GRAIN_ENVIRON, "nested all cannot bypass the base policy");
	mu_assert_false (probe.exec, "scope cannot grant execution denied by base");
	mu_assert_true (probe.environ_allowed, "scope retains permissions granted by base and request");
	mu_assert_true (enabled_restored, "scope restores an already enabled sandbox");
	mu_assert_true (grain_restored, "scope preserves an enabled sandbox's grain");
	mu_assert_true (disabled_restored, "scope preserves a temporarily disabled sandbox");
	mu_assert_true (restore_slot_preserved, "scope preserves the disable/restore slot");
	mu_assert_eq (restored_grain, R_SANDBOX_GRAIN_ENVIRON, "scope preserves the disabled grain");
	mu_assert_eq (disabled_grain, R_SANDBOX_GRAIN_EXEC, "temporarily disabled base does not restrict scope");
#endif
	mu_end;
}

#if WANT_THREADS
typedef struct {
	RThreadSemaphore *ready;
	RThreadSemaphore *resume;
	bool restricted;
	bool restored;
} SandboxThreadProbe;

static void *sandbox_thread_scope(void *user) {
	SandboxThreadProbe *probe = user;
	r_th_sem_post (probe->ready);
	r_th_sem_wait (probe->resume);
	probe->restricted = r_sandbox_enable (false) && r_sandbox_check (R_SANDBOX_GRAIN_EXEC)
		&& !r_sandbox_check (R_SANDBOX_GRAIN_ENVIRON)
		&& r_sandbox_grain (R_SANDBOX_GRAIN_ALL) == R_SANDBOX_GRAIN_EXEC;
	return user;
}

static RThreadFunctionRet sandbox_thread_probe(RThread *thread) {
	SandboxThreadProbe *probe = thread->user;
	r_sandbox_run (R_SANDBOX_GRAIN_EXEC, sandbox_thread_scope, probe);
	probe->restored = !r_sandbox_enable (false);
	return R_TH_STOP;
}
#endif

bool test_sandbox_scope_threads(void) {
#if WANT_THREADS
	SandboxThreadProbe probe = { r_th_sem_new (0), r_th_sem_new (0), false, false };
	mu_assert_notnull (probe.ready, "create ready semaphore");
	mu_assert_notnull (probe.resume, "create resume semaphore");
	RThread *thread = r_th_new (sandbox_thread_probe, &probe, 0);
	mu_assert_notnull (thread, "create sandbox thread");
	r_th_start (thread);
	r_th_sem_wait (probe.ready);
	bool unaffected = !r_sandbox_enable (false) && r_sandbox_check (R_SANDBOX_GRAIN_EXEC);
	ut32 main_grain = R_SANDBOX_GRAIN_ALL;
	r_sandbox_run (R_SANDBOX_GRAIN_NONE, sandbox_mutation_probe, &main_grain);
	r_th_sem_post (probe.resume);
	r_th_wait (thread);
	r_th_free (thread);
	r_th_sem_free (probe.ready);
	r_th_sem_free (probe.resume);
	mu_assert_true (unaffected, "one thread's sandbox does not restrict another");
	mu_assert_eq (main_grain, R_SANDBOX_GRAIN_NONE, "concurrent scopes keep different permissions");
	mu_assert_true (probe.restricted, "another thread's callback does not relax the scope");
	mu_assert_true (probe.restored, "worker restores its own sandbox state");
#endif
	mu_end;
}

#if R2__UNIX__ && !__wasi__
typedef struct {
	const char *path;
	bool readable;
	bool writes_denied;
} SandboxFileProbe;

static void *sandbox_file_probe(void *user) {
	SandboxFileProbe *probe = user;
	int fd = r_sandbox_open (probe->path, O_RDONLY, 0);
	if (fd >= 0) {
		ut8 bytes[4];
		probe->readable = r_sandbox_read (fd, bytes, sizeof (bytes)) == sizeof (bytes)
			&& !memcmp (bytes, "data", sizeof (bytes));
		r_sandbox_close (fd);
	}
	const int modes[] = { O_WRONLY, O_RDWR, O_RDONLY | O_TRUNC, O_WRONLY | O_TRUNC,
		O_RDONLY | O_APPEND, O_WRONLY | O_APPEND, O_CREAT | O_WRONLY };
	probe->writes_denied = true;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (modes); i++) {
		fd = r_sandbox_open (probe->path, modes[i], 0600);
		if (fd >= 0) {
			probe->writes_denied = false;
			r_sandbox_close (fd);
		}
	}
	return user;
}
#endif

bool test_sandbox_scope_readonly_file(void) {
#if R2__UNIX__ && !__wasi__
	char *cwd = r_sys_getdir ();
	char *path = NULL;
	int fd = r_file_mkstemp ("r2-sandbox", &path);
	mu_assert ("create sandbox file fixture", fd >= 0);
	close (fd);
	mu_assert_true (r_file_dump (path, (const ut8 *)"data", 4, false), "write sandbox file fixture");
	char *directory = r_file_dirname (path);
	SandboxFileProbe probe = { .path = r_file_basename (path) };
	bool changed_directory = r_sys_chdir (directory);
	if (changed_directory) {
		r_sandbox_run (R_SANDBOX_GRAIN_DISK, sandbox_file_probe, &probe);
	}
	bool restored_directory = r_sys_chdir (cwd);
	char *contents = r_file_slurp (path, NULL);
	r_file_rm (path);
	free (directory);
	free (path);
	free (cwd);
	mu_assert_true (changed_directory && restored_directory, "restore working directory after file scope");
	mu_assert_true (probe.readable, "disk permission permits relative file reads");
	mu_assert_true (probe.writes_denied, "sandbox rejects write, truncate and append access");
	mu_assert_streq_free (contents, "data", "denied opens leave file contents unchanged");
#endif
	mu_end;
}

typedef struct {
	const char *target;
	const char *other;
	bool read_allowed;
	bool default_write_denied;
	bool nested_write_allowed;
	bool nested_other_denied;
	bool restored_write_denied;
} SandboxWritePathProbe;

static void *sandbox_writepath_inner(void *user) {
	SandboxWritePathProbe *probe = user;
	probe->nested_write_allowed = r_sandbox_check_writepath (probe->target)
		&& r_file_dump (probe->target, (const ut8 *)"updated", 7, false);
	probe->nested_other_denied = !r_sandbox_check_writepath (probe->other)
		&& !r_file_dump (probe->other, (const ut8 *)"nope", 4, false);
	return user;
}

static void *sandbox_writepath_outer(void *user) {
	SandboxWritePathProbe *probe = user;
	char *data = r_file_slurp (probe->target, NULL);
	probe->read_allowed = data && !strcmp (data, "initial");
	free (data);
	probe->default_write_denied = !r_sandbox_check_writepath (probe->target)
		&& !r_file_dump (probe->target, (const ut8 *)"blocked", 7, false);
	r_sandbox_run_path (R_SANDBOX_GRAIN_ALL, probe->target, sandbox_writepath_inner, probe);
	probe->restored_write_denied = !r_sandbox_check_writepath (probe->target)
		&& !r_file_dump (probe->target, (const ut8 *)"blocked", 7, false);
	return user;
}

bool test_sandbox_scope_writepath_narrowed(void) {
#if R2__UNIX__ && !__wasi__
	char *dir = r_file_temp ("r2-sandbox-wp");
	mu_assert_true (r_sys_mkdir (dir), "create sandbox writepath dir");
	char *root = r_file_abspath (dir);
	char *target = r_file_new (root, "rc.r2", NULL);
	char *other = r_file_new (root, "other.r2", NULL);
	mu_assert_true (r_file_dump (target, (const ut8 *)"initial", 7, false), "seed target file");
	SandboxWritePathProbe probe = { .target = target, .other = other };
	r_sandbox_run_path (R_SANDBOX_GRAIN_NONE, root, sandbox_writepath_outer, &probe);
	char *final_data = r_file_slurp (target, NULL);
	bool other_exists = r_file_exists (other);
	r_file_rm_rf (dir);
	free (other);
	free (target);
	free (root);
	free (dir);
	mu_assert_true (probe.read_allowed, "scoped root allows reading files inside it");
	mu_assert_true (probe.default_write_denied, "scoped root denies writes by default");
	mu_assert_true (probe.nested_write_allowed, "nested target scope allows writing target");
	mu_assert_true (probe.nested_other_denied, "nested target scope denies writing sibling file");
	mu_assert_true (probe.restored_write_denied, "write grant ends after nested scope exits");
	mu_assert_streq_free (final_data, "updated", "only nested target write persisted");
	mu_assert_false (other_exists, "sibling file was not created");
#endif
	mu_end;
}

bool test_project_save_failure_preserves_state(void) {
	char *dir = r_file_temp ("r2-project-failure");
	mu_assert_true (r_sys_mkdir (dir), "create project failure fixture");
	char *blocker = r_file_new (dir, "blocked", NULL);
	mu_assert_true (r_file_dump (blocker, (const ut8 *)"file", 4, false), "create parent path blocker");
	char *projects = r_file_new (blocker, "projects", NULL);
	char *script = r_file_new (blocker, "rc.r2", NULL);
	RCore *core = r_core_new ();
	mu_assert_notnull (r_core_file_open (core, "malloc://64", R_PERM_RW, 0), "open project test binary");
	r_config_set (core->config, "dir.projects", projects);
	r_config_set (core->config, "prj.name", "existing");
	core->prj->path = strdup ("existing_path");
	r_core_project_undirty (core);
	core->flags->is_dirty = true;
	bool saved = r_core_project_save (core, "next");
	bool name_preserved = !strcmp (r_config_get (core->config, "prj.name"), "existing")
		&& core->prj->name && !strcmp (core->prj->name, "existing");
	bool path_preserved = core->prj->path && !strcmp (core->prj->path, "existing_path");
	bool dirty_preserved = core->flags->is_dirty;
	bool script_saved = r_core_project_save_script (core, script, R_CORE_PRJ_ALL);
	r_core_free (core);
	r_file_rm_rf (dir);
	free (dir);
	free (blocker);
	free (projects);
	free (script);
	mu_assert_false (saved, "project save reports a failed script write");
	mu_assert_false (script_saved, "public script save reports a failed write");
	mu_assert_true (name_preserved, "failed save preserves configured and loaded project names");
	mu_assert_true (path_preserved, "failed save preserves the loaded project path");
	mu_assert_true (dirty_preserved, "failed save leaves unsaved state dirty");
	mu_end;
}

bool test_project_name_script_format(void) {
#if R2__UNIX__ && !__wasi__
	const char *scripts[] = {
		"# r2 rdb project file\n'e prj.name = saved_name\n",
		"# r2 rdb project file\n'e prj.name = saved_name",
		"# r2 rdb project file\n\"e prj.name = ignored\"\n''e prj.name = ignored\n'e prj.name = saved_name\n"
	};
	char *dir = r_file_temp ("r2-project-name");
	mu_assert_true (r_sys_mkdir (dir), "create project name fixture");
	char *script = r_file_new (dir, "rc.r2", NULL);
	RCore *core = r_core_new ();
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (scripts); i++) {
		mu_assert_true (r_file_dump (script, (const ut8 *)scripts[i], -1, false), "write project name fixture");
		char *name = r_core_project_name (core, script);
		mu_assert_streq_free (name, "saved_name", "read only the generated project name format");
	}
	r_core_free (core);
	r_file_rm_rf (dir);
	free (script);
	free (dir);
#endif
	mu_end;
}

static char *project_map_list(RIO *io, RIODesc *desc, const char *cmd) {
	return !strcmp (cmd, "dmj")? strdup ("[{\"addr\":4096,\"size\":64,\"file\":\"malloc://128\"}]"): NULL;
}

static bool test_project_map_uri(void) {
	RCore *core = r_core_new ();
	r_config_set_b (core->config, "scr.interactive", false);
	mu_assert_notnull (r_core_file_open (core, "malloc://64", R_PERM_RW, 0), "open map provider");
	RIODesc *desc = core->io->desc;
	RIOPlugin *plugin = desc->plugin;
	RIOPlugin provider = *plugin;
	provider.system = project_map_list;
	desc->plugin = &provider;
	char *path = r_file_temp ("r2-project-map");
	int saved = r_core_cmdf (core, "prj save \"%s\"", path);
	desc->plugin = plugin;
	char *info = r_core_cmd_strf (core, "prj info \"%s\"", path);
	int opened = r_core_cmdf (core, "prj open \"%s\"", path);
	r_file_rm (path);
	free (path);
	mu_assert_eq (saved, 0, "save provider maps");
	mu_assert_notnull (info, "read project metadata");
	mu_assert_notnull (strstr (info, "malloc://128"), "retain the reported module path for rebasing");
	free (info);
	mu_assert_eq (opened, 0, "reopen project");
	RIOMap *map = r_io_map_get_at (core->io, 4096);
	mu_assert_notnull (map, "restore map at provider address");
	desc = r_io_desc_get (core->io, map->fd);
	mu_assert_notnull (desc, "restore map descriptor");
	mu_assert_streq (desc->uri, "malloc://64", "reopen the provider URI and ignore the reported module path");
	r_core_free (core);
	mu_end;
}

bool test_binary_project_eval_approval(void) {
	const char strings[] =
		"scr.prompt.format\0Project prompt\0"
		"scr.vprompt.format\0\0"
		"dbg.profile\0project.rr2\0"
		"http.upload\0true\0"
		"asm.cmt.token\0bad\x1btoken\0"
		"asm.bytes\0false";
	enum { EVAL_COUNT = 6 };
	ut8 project[8 + 8 + sizeof (strings) + 12 + EVAL_COUNT * 8] = "RPRJ\6";
	r_write_le32 (project + 8, 8 + sizeof (strings));
	r_write_le32 (project + 12, 7); // STRS
	memcpy (project + 16, strings, sizeof (strings));
	ut8 *eval = project + 16 + sizeof (strings);
	r_write_le32 (eval, 12 + EVAL_COUNT * 8);
	r_write_le32 (eval + 4, 10); // EVAL
	r_write_le32 (eval + 8, EVAL_COUNT);
	ut32 i, offset = 0;
	for (i = 0; i < 2 * EVAL_COUNT; i++) {
		r_write_le32 (eval + 12 + i * 4, offset);
		offset += strlen (strings + offset) + 1;
	}
	char *path = r_file_temp ("r2-project-eval");
	mu_assert_true (r_file_dump (path, project, sizeof (project), false), "write binary project fixture");
	char *load = r_str_newf ("prj load \"%s\"", path);
	RCore *core = r_core_new ();
	r_config_set (core->config, "scr.prompt.format", "Local prompt");
	r_config_set (core->config, "scr.vprompt.format", "Local visual prompt");
	r_config_set_b (core->config, "http.upload", false);
	r_config_set (core->config, "asm.cmt.token", "#");
	r_config_set_b (core->config, "asm.bytes", true);
	r_config_set_b (core->config, "scr.interactive", false);
	mu_assert_eq (r_core_cmd0 (core, load), 0, "load without approval");
	mu_assert_streq (r_config_get (core->config, "scr.prompt.format"), "Local prompt", "keep local prompt");
	mu_assert_streq (r_config_get (core->config, "scr.vprompt.format"), "Local visual prompt", "keep local visual prompt");
	mu_assert_streq (r_config_get (core->config, "dbg.profile"), "", "keep local debugger profile");
	mu_assert_false (r_config_get_b (core->config, "http.upload"), "keep local HTTP settings");
	mu_assert_streq (r_config_get (core->config, "asm.cmt.token"), "#", "reject ESC in project eval");
	mu_assert_false (r_config_get_b (core->config, "asm.bytes"), "restore disassembly setting");

	r_config_set_b (core->config, "scr.interactive", true);
	mu_assert_true (r_cons_readpush (core->cons, "y", 1), "queue approval");
	mu_assert_eq (r_core_cmd0 (core, load), 0, "load with approval");
	mu_assert_streq (r_config_get (core->config, "scr.prompt.format"), "Project prompt", "restore approved prompt");
	mu_assert_streq (r_config_get (core->config, "scr.vprompt.format"), "", "clear approved visual prompt");
	mu_assert_streq (r_config_get (core->config, "dbg.profile"), "project.rr2", "restore approved debugger profile");
	mu_assert_true (r_config_get_b (core->config, "http.upload"), "restore approved HTTP settings");
	mu_assert_streq (r_config_get (core->config, "asm.cmt.token"), "#", "approval still rejects ESC in project eval");
	r_core_free (core);
	r_file_rm (path);
	free (load);
	free (path);
	mu_end;
}

#if R2__WINDOWS__
#define W32_CMD_STR_TIMEOUT 20000
#define W32_CMD_STR_STDIN_SIZE (256 * 1024)

typedef struct {
	const char *cmd;
	const char *input;
	int ilen;
	char *output;
	int outlen;
	char *sterr;
	bool ret;
} W32CmdStrJob;

static DWORD WINAPI w32_cmd_str_job(LPVOID arg) {
	W32CmdStrJob *job = (W32CmdStrJob *)arg;
	job->ret = r_sys_cmd_str_full_w32 (job->cmd, job->input, job->ilen,
		&job->output, &job->outlen, &job->sterr);
	return 0;
}

// The call runs on a worker so a regression fails the test instead of hanging
// the suite; on timeout the job is intentionally not freed because the
// abandoned call may still be using the input buffer.
static bool w32_cmd_str_bounded(W32CmdStrJob *job) {
	HANDLE thread = CreateThread (NULL, 0, w32_cmd_str_job, job, 0, NULL);
	if (!thread) {
		mu_fail ("cannot create the cmd_str test thread");
	}
	if (WaitForSingleObject (thread, W32_CMD_STR_TIMEOUT) != WAIT_OBJECT_0) {
		CloseHandle (thread);
		mu_fail ("r_sys_cmd_str_full_w32 timed out");
	}
	CloseHandle (thread);
	return job->ret;
}

static char *w32_cmd_str_self(const char *mode) {
	TCHAR path[MAX_PATH];
	DWORD len = GetModuleFileName (NULL, path, MAX_PATH);
	if (!len || len >= MAX_PATH) {
		return NULL;
	}
	char *exe = r_sys_conv_win_to_utf8 (path);
	if (!exe) {
		return NULL;
	}
	char *cmd = r_str_newf ("\"%s\" %s", exe, mode);
	free (exe);
	return cmd;
}

static int w32_cmd_str_echo_stdin(void) {
	char buf[4096];
	HANDLE input = GetStdHandle (STD_INPUT_HANDLE);
	HANDLE output = GetStdHandle (STD_OUTPUT_HANDLE);
	DWORD nread;
	while (ReadFile (input, buf, sizeof (buf), &nread, NULL) && nread > 0) {
		DWORD done = 0;
		while (done < nread) {
			DWORD written = 0;
			if (!WriteFile (output, buf + done, nread - done, &written, NULL) || !written) {
				return 1;
			}
			done += written;
		}
	}
	return 0;
}
#endif

bool test_w32_cmd_str_stdin_binary_roundtrip(void) {
#if R2__WINDOWS__
	r_sandbox_disable (true);
	char *cmd = w32_cmd_str_self ("--echo-stdin");
	mu_assert_notnull (cmd, "resolve the echo child command");
	const int size = W32_CMD_STR_STDIN_SIZE;
	char *input = malloc (size);
	mu_assert_notnull (input, "allocate the binary input");
	int i;
	for (i = 0; i < size; i++) {
		input[i] = (char) (i * 31);
	}
	W32CmdStrJob job = { .cmd = cmd, .input = input, .ilen = size };
	mu_assert_true (w32_cmd_str_bounded (&job), "large binary stdin does not deadlock");
	mu_assert_eq (job.outlen, size, "echoed output has the input length");
	mu_assert_true (job.output && !memcmp (job.output, input, size), "echoed bytes match the input including NULs");
	free (job.output);
	free (job.sterr);
	free (input);
	free (cmd);
	r_sandbox_disable (false);
	mu_end;
#else
	mu_end;
#endif
}

bool test_w32_cmd_str_negative_input_length(void) {
#if R2__WINDOWS__
	r_sandbox_disable (true);
	char *cmd = w32_cmd_str_self ("--echo-stdin");
	mu_assert_notnull (cmd, "resolve the echo child command");
	const char *input = "hello";
	W32CmdStrJob job = { .cmd = cmd, .input = input, .ilen = -1 };
	mu_assert_true (w32_cmd_str_bounded (&job), "negative length feeds the NUL terminated input");
	mu_assert_eq (job.outlen, 6, "negative length feeds the trailing NUL too");
	mu_assert_true (job.output && !memcmp (job.output, input, 6), "echoed bytes include the string NUL");
	free (job.output);
	free (job.sterr);
	free (cmd);
	r_sandbox_disable (false);
	mu_end;
#else
	mu_end;
#endif
}

bool test_w32_cmd_str_stdin_early_exit(void) {
#if R2__WINDOWS__
	r_sandbox_disable (true);
	char *cmd = w32_cmd_str_self ("--exit-without-reading");
	mu_assert_notnull (cmd, "resolve the early exit child command");
	const int size = W32_CMD_STR_STDIN_SIZE;
	char *input = malloc (size);
	mu_assert_notnull (input, "allocate the unread input");
	memset (input, 'A', size);
	W32CmdStrJob job = { .cmd = cmd, .input = input, .ilen = size };
	mu_assert_true (w32_cmd_str_bounded (&job), "child exiting without reading returns promptly");
	mu_assert_eq (job.outlen, 0, "early exit produces no output");
	free (job.output);
	free (job.sterr);
	free (input);
	free (cmd);
	r_sandbox_disable (false);
	mu_end;
#else
	mu_end;
#endif
}

bool test_w32_cmd_str_missing_executable(void) {
#if R2__WINDOWS__
	r_sandbox_disable (true);
	const char *cmd = "C:\\radare2-no-such-directory\\r2-no-such-binary.exe";
	W32CmdStrJob job = { .cmd = cmd, .input = "input", .ilen = 5 };
	mu_assert_false (w32_cmd_str_bounded (&job), "missing executable reports failure");
	DWORD before = 0;
	GetProcessHandleCount (GetCurrentProcess (), &before);
	int i;
	for (i = 0; i < 64; i++) {
		char *output = NULL;
		char *sterr = NULL;
		mu_assert_false (r_sys_cmd_str_full_w32 (cmd, "input", 5, &output, NULL, &sterr),
			"repeated missing executable calls keep failing");
		free (output);
		free (sterr);
	}
	DWORD after = 0;
	GetProcessHandleCount (GetCurrentProcess (), &after);
	r_sandbox_disable (false);
	mu_assert_false (after > before + 16, "missing executable does not leak pipe handles");
	mu_end;
#else
	mu_end;
#endif
}

int all_tests(void) {
	mu_run_test (test_type_format_export_newlines);
	mu_run_test (test_bin_info_export_special_chars);
	mu_run_test (test_dwarf_sdb_export_special_chars);
	mu_run_test (test_global_symbol_export_special_chars);
	mu_run_test (test_foreach_instruction_bounds);
	mu_run_test (test_cmd_str_issue_18799);
	mu_run_test (test_cmd_str_channel);
	mu_run_test (test_cmd_str_capture_lifetime);
	mu_run_test (test_multiple_cores_share_terminal);
	mu_run_test (test_echo_context_binding_and_depth);
	mu_run_test (test_prompt_utf8_ellipsis_width);
	mu_run_test (test_prompt_format_preserves_trailing_escaped_space);
	mu_run_test (test_prompt_format_preserves_trailing_escaped_newline);
	mu_run_test (test_autocomplete_find_prefers_exact_match);
	mu_run_test (test_o_autocomplete_uses_file_completion);
	mu_run_test (test_autocomplete_skips_names_with_command_syntax);
	mu_run_test (test_registered_command_autocomplete);
	mu_run_test (test_cmd_str_pipe_sandbox);
	mu_run_test_named (test_cmd_str_pipe_sandbox_exec, "test_cmd_str_pipe_sandbox_exec_shell", "!!echo CAPTURED", "CAPTURED\n");
	mu_run_test_named (test_cmd_str_pipe_sandbox_exec, "test_cmd_str_pipe_sandbox_exec_pipe", "?e input | tr a-z A-Z", "INPUT\n");
	mu_run_test_named (test_cmd_str_pipe_sandbox_exec, "test_cmd_str_pipe_sandbox_exec_binary", "pr 4 | tr '\\000' X", "XaXb");
	mu_run_test (test_cmd_str_pipe_capture_failure);
	mu_run_test (test_sandbox_scope_policy);
	mu_run_test (test_sandbox_scope_restoration);
	mu_run_test (test_sandbox_scope_threads);
	mu_run_test (test_sandbox_scope_readonly_file);
	mu_run_test (test_sandbox_scope_writepath_narrowed);
	mu_run_test (test_project_save_failure_preserves_state);
	mu_run_test (test_project_name_script_format);
	mu_run_test (test_project_map_uri);
	mu_run_test (test_binary_project_eval_approval);
	mu_run_test (test_w32_cmd_str_stdin_binary_roundtrip);
	mu_run_test (test_w32_cmd_str_negative_input_length);
	mu_run_test (test_w32_cmd_str_stdin_early_exit);
	mu_run_test (test_w32_cmd_str_missing_executable);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
#if R2__WINDOWS__
	if (argc > 1 && !strcmp (argv[1], "--echo-stdin")) {
		return w32_cmd_str_echo_stdin ();
	}
	if (argc > 1 && !strcmp (argv[1], "--exit-without-reading")) {
		return 0;
	}
#endif
	return all_tests ();
}
