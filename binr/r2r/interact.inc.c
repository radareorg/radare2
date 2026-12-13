/* radare - LGPL - Copyright 2020-2026 - pancake, thestr4ng3r */

#include "r2r.h"

// After editing a test, fix the line numbers previously saved for all the other tests
static void fixup_tests(RVecR2RTestResultInfoPtr *results, const char *edited_file, ut64 start_line, st64 delta) {
	R2RTestResultInfo **it;
	R_VEC_FOREACH (results, it) {
		R2RTestResultInfo *result = *it;
		if (result->test->type != R2R_TEST_TYPE_CMD && result->test->type != R2R_TEST_TYPE_LEAK) {
			continue;
		}
		if (result->test->path != edited_file) { // this works because all the paths come from the string pool
			continue;
		}
		R2RCmdTest *test = result->test->cmd_test;
		test->run_line += delta;

#define DO_KEY_STR(key, field) \
	if (test->field.value) { \
		if (test->field.line_begin >= start_line) { \
			test->field.line_begin += delta; \
		} \
		if (test->field.line_end >= start_line) { \
			test->field.line_end += delta; \
		} \
	}

#define DO_KEY_BOOL(key, field) \
	if (test->field.set && test->field.line >= start_line) { \
		test->field.line += delta; \
	}

#define DO_KEY_NUM(key, field) \
	if (test->field.set && test->field.line >= start_line) { \
		test->field.line += delta; \
	}

		R2R_CMD_TEST_FOREACH_RECORD (DO_KEY_STR, DO_KEY_BOOL, DO_KEY_NUM)
#undef DO_KEY_STR
#undef DO_KEY_BOOL
#undef DO_KEY_NUM
	}
}


// The loader treats a matching prefix at the start of any line as the closing token.
static bool has_end_token(const char *val, const char *token, size_t token_len) {
	while (val) {
		if (!strncmp (val, token, token_len)) {
			return true;
		}
		const char *newline = strchr (val, '\n');
		val = newline? newline + 1: NULL;
	}
	return false;
}

static char *format_cmd_kv(const char *key, const char *val, const char *old_record) {
	if (!strchr (val, '\n')) {
		return r_str_newf ("%s=%s", key, val);
	}
	if (r_str_startswith (old_record, key)) {
		const char *old_value = old_record + strlen (key);
		if (r_str_startswith (old_value, "=<<")) {
			const char *token = old_value + 3;
			const char *end = strchr (token, '\n');
			if (end && end > token) {
				size_t token_len = end - token - (end[-1] == '\r');
				if (token_len && token_len <= ST32_MAX && !has_end_token (val, token, token_len)) {
					return r_str_newf ("%s=<<%.*s\n%s%.*s", key, (int)token_len, token, val, (int)token_len, token);
				}
			}
		}
	}
	char token[32] = "EOF";
	size_t token_len = strlen (token);
	size_t suffix = 1;
	while (has_end_token (val, token, token_len)) {
		suffix++;
		token_len = snprintf (token, sizeof (token), "EOF%zu", suffix);
	}
	return r_str_newf ("%s=<<%s\n%s%s", key, token, val, token);
}

static const char *skip_lines(const char *text, ut64 count) {
	while (count > 0) {
		const char *newline = strchr (text, '\n');
		if (!newline) {
			return NULL;
		}
		text = newline + 1;
		count--;
	}
	return text;
}

static char *replace_lines(const char *src, const char *begin, size_t count, const char *news) {
	const char *end = skip_lines (begin, count);
	char *data = r_str_ndup (src, begin - src);
	char *res = r_str_newf ("%s%s\n%s", data, news, end? end: "");
	free (data);
	return res;
}

static char *replace_cmd_kv(const char *path, const char *content, size_t line_begin, size_t line_end, const char *key, const char *value, RVecR2RTestResultInfoPtr *fixup_results) {
	const char *begin = skip_lines (content, line_begin - 1);
	if (!begin) {
		return NULL;
	}
	size_t lines_before = line_end - line_begin;
	char *kv = format_cmd_kv (key, value, lines_before? begin: NULL);
	if (!kv) {
		return NULL;
	}
	size_t kv_lines = r_str_char_count (kv, '\n') + 1;
	char *newc = replace_lines (content, begin, lines_before, kv);
	free (kv);
	if (!newc) {
		return NULL;
	}
	st64 delta = (st64)kv_lines - (st64)lines_before;
	if (line_end == line_begin) {
		delta++;
	}
	fixup_tests (fixup_results, path, line_end, delta);
	return newc;
}

static void replace_cmd_kv_file(const char *path, ut64 line_begin, ut64 line_end, const char *key, const char *value, RVecR2RTestResultInfoPtr *fixup_results) {
	char *content = r_file_slurp (path, NULL);
	if (!content) {
		R_LOG_ERROR ("Failed to read file \"%s\"", path);
		return;
	}
	char *newc = replace_cmd_kv (path, content, line_begin, line_end, key, value, fixup_results);
	free (content);
	if (!newc) {
		return;
	}
	if (r_file_dump (path, (const ut8 *)newc, -1, false)) {
#if R2__UNIX__ && !(__wasi__ || __EMSCRIPTEN__)
		sync ();
#endif
	} else {
		R_LOG_ERROR ("Failed to write file \"%s\"", path);
	}
	free (newc);
}

static bool interact_can_fix(R2RTestResultInfo *result) {
	if (result->run_failed || result->timeout) {
		return false;
	}
	if (result->test->type != R2R_TEST_TYPE_ASM) {
		return result->proc_out && !result->proc_out->ret;
	}
	R2RAsmTest *test = result->test->asm_test;
	R2RAsmTestOutput *out = result->asm_out;
	if (!out || (test->mode & R2R_ASM_TEST_MODE_REJECT)) {
		return false;
	}
	if ((test->mode & R2R_ASM_TEST_MODE_ASSEMBLE)
			&& (!test->bytes_size || !out->as || out->as->ret || out->as->timeout || !out->bytes || !out->bytes_size)) {
		return false;
	}
	if ((test->mode & R2R_ASM_TEST_MODE_DISASSEMBLE)
			&& (!out->disas || out->disas->ret || out->disas->timeout || R_STR_ISEMPTY (out->disasm)
				|| strpbrk (out->disasm, "\"\r\n"))) {
		return false;
	}
	return true;
}

static char *replace_asm_test(const char *content, R2RTestResultInfo *result, bool broken) {
	R2RAsmTest *test = result->test->asm_test;
	if (!broken && !interact_can_fix (result)) {
		return NULL;
	}
	const char *start = skip_lines (content, test->line - 1);
	if (!start) {
		return NULL;
	}
	const char *end = strchr (start, '\n');
	char *text = end? r_str_ndup (start, end - start): strdup (start);
	if (!text) {
		return NULL;
	}
	char *replacement = NULL;
	if (broken) {
		replacement = r_str_newf ("B%s", text);
	} else {
		char *quote = strchr (text, '"');
		char *close = quote? strchr (quote + 1, '"'): NULL;
		if (close) {
			const char *hex = r_str_trim_head_ro (close + 1);
			const char *suffix = hex;
			while (*suffix && *suffix != ' ') {
				suffix++;
			}
			R2RAsmTestOutput *out = result->asm_out;
			bool assemble = test->mode & R2R_ASM_TEST_MODE_ASSEMBLE;
			char *bytes = assemble? r_hex_bin2strdup (out->bytes, out->bytes_size): r_str_ndup (hex, suffix - hex);
			const char *disasm = (test->mode & R2R_ASM_TEST_MODE_DISASSEMBLE)? out->disasm: test->disasm;
			if (bytes) {
				replacement = r_str_newf ("%.*s\"%s\"%.*s%s%s", (int)(quote - text), text,
					disasm, (int)(hex - close - 1), close + 1, bytes, suffix);
				free (bytes);
			}
		}
	}
	free (text);
	char *newc = replacement? replace_lines (content, start, 1, replacement): NULL;
	free (replacement);
	return newc;
}

static void interact_asm(R2RTestResultInfo *result, bool broken) {
	const char *path = result->test->path;
	char *content = r_file_slurp (path, NULL);
	if (!content) {
		R_LOG_ERROR ("Failed to read file \"%s\"", path);
		return;
	}
	char *newc = replace_asm_test (content, result, broken);
	free (content);
	if (!newc || !r_file_dump (path, (const ut8 *)newc, -1, false)) {
		R_LOG_ERROR ("Failed to update assembly test in \"%s\"", path);
	}
	free (newc);
}

static void interact_break(R2RTestResultInfo *result, RVecR2RTestResultInfoPtr *fixup_results) {
	if (result->test->type == R2R_TEST_TYPE_ASM) {
		interact_asm (result, true);
		return;
	}
	R_RETURN_IF_FAIL (result->test->type == R2R_TEST_TYPE_CMD || result->test->type == R2R_TEST_TYPE_LEAK);
	R2RCmdTest *test = result->test->cmd_test;
	ut64 line_begin, line_end;
	if (test->broken.set) {
		line_begin = test->broken.set;
		line_end = line_begin + 1;
	} else {
		line_begin = line_end = test->run_line;
	}
	replace_cmd_kv_file (result->test->path, line_begin, line_end, "BROKEN", "1", fixup_results);
}

static void interact_commands(R2RTestResultInfo *result, RVecR2RTestResultInfoPtr *fixup_results) {
	R_RETURN_IF_FAIL (result->test->type == R2R_TEST_TYPE_CMD || result->test->type == R2R_TEST_TYPE_LEAK);
	R2RCmdTest *test = result->test->cmd_test;
	if (!test->cmds.value) {
		return;
	}
	char *name = NULL;
	int fd = r_file_mkstemp ("r2r-cmds", &name);
	if (fd == -1) {
		free (name);
		R_LOG_ERROR ("Failed to open tmp file");
		return;
	}
	size_t cmds_sz = strlen (test->cmds.value);
	if (write (fd, test->cmds.value, cmds_sz) != cmds_sz) {
		R_LOG_ERROR ("Failed to write to tmp file");
		free (name);
		close (fd);
		return;
	}
	close (fd);

	char *editor = r_sys_getenv ("EDITOR");
	if (!editor || !*editor) {
		free (editor);
		editor = strdup ("vim");
		if (!editor) {
			free (name);
			return;
		}
	}
	r_sys_cmdf ("%s '%s'", editor, name);
	free (editor);

	char *newcmds = r_file_slurp (name, NULL);
	if (!newcmds) {
		R_LOG_ERROR ("Failed to read edited command file");
		free (name);
		return;
	}
	r_str_trim (newcmds);

	// if it's multiline we want exactly one trailing newline
	if (strchr (newcmds, '\n')) {
		char *tmp = newcmds;
		newcmds = r_str_newf ("%s\n", newcmds);
		free (tmp);
		if (!newcmds) {
			free (name);
			return;
		}
	}

	replace_cmd_kv_file (result->test->path, test->cmds.line_begin, test->cmds.line_end, "CMDS", newcmds, fixup_results);
	free (name);
	free (newcmds);
}

static void interact_fix(R2RTestResultInfo *result, RVecR2RTestResultInfoPtr *fixup_results) {
	if (result->test->type == R2R_TEST_TYPE_ASM) {
		interact_asm (result, false);
		return;
	}
	R_RETURN_IF_FAIL (result->test->type == R2R_TEST_TYPE_CMD || result->test->type == R2R_TEST_TYPE_LEAK);
	R2RCmdTest *test = result->test->cmd_test;
	R2RProcessOutput *out = result->proc_out;
	if (test->expect.value && out->out) {
		replace_cmd_kv_file (result->test->path,
			test->expect.line_begin, test->expect.line_end,
			"EXPECT", out->out, fixup_results);
	}
	if (test->expect_err.value && out->err) {
		replace_cmd_kv_file (result->test->path,
			test->expect_err.line_begin, test->expect_err.line_end,
			"EXPECT_ERR", out->err, fixup_results);
	}
}

static void interact_diffchar(R2RTestResultInfo *result) {
	if (result->test->type != R2R_TEST_TYPE_CMD && result->test->type != R2R_TEST_TYPE_LEAK) {
		return;
	}
	const char *actual = result->proc_out->out;
	const char *expected = result->test->cmd_test->expect.value;
	const char *regexp_out = result->test->cmd_test->regexp_out.value;
	printf ("-- stdout\n");
	print_diff (actual, expected, true, regexp_out);
}

static void interact(R2RState *state) {
	R2RTestResultInfo **it;
	RVecR2RTestResultInfoPtr failed_results;
	RVecR2RTestResultInfoPtr_init (&failed_results);
	R_VEC_FOREACH (&state->results, it) {
		R2RTestResultInfo *result = *it;
		if (result->result == R2R_TEST_RESULT_FAILED) {
			RVecR2RTestResultInfoPtr_push_back (&failed_results, &result);
		}
	}
	if (RVecR2RTestResultInfoPtr_empty (&failed_results)) {
		goto beach;
	}

	bool use_fancy_stuff = !r_cons_is_windows ();
#if R2__WINDOWS__
	// XXX move to rcons
	(void)SetConsoleOutputCP (65001); // UTF-8
#endif
	printf ("\n");
	printf ("#####################\n");
	const size_t failed = RVecR2RTestResultInfoPtr_length (&failed_results);
	if (use_fancy_stuff) {
		printf (" %zu failed test(s)" R_UTF8_POLICE_CARS_REVOLVING_LIGHT "\n", failed);
	} else {
		printf (" %zu failed test(s)\n", failed);
	}
	bool always_fix = false;

	R_VEC_FOREACH (&failed_results, it) {
		R2RTestResultInfo *result = *it;
		if (result->test->type != R2R_TEST_TYPE_CMD && result->test->type != R2R_TEST_TYPE_LEAK
				&& result->test->type != R2R_TEST_TYPE_ASM) {
			// TODO: other types of tests (json, fuzz)
			continue;
		}
		printf ("#####################\n\n");
		print_result_diff (&state->run_config, result);
	menu:
		if (result->test->type == R2R_TEST_TYPE_ASM) {
			printf ("Wat do?  (f)ix  (F)ixAll  (i)gnore  (b)roken  (q)uit\n");
		} else if (use_fancy_stuff) {
			printf ("Wat do?    "
			"(f)ix " R_UTF8_WHITE_HEAVY_CHECK_MARK R_UTF8_VS16 R_UTF8_VS16 R_UTF8_VS16 "  "
			"(F)ixAll " R_UTF8_WHITE_HEAVY_CHECK_MARK R_UTF8_VS16 R_UTF8_VS16 R_UTF8_VS16 "  "
			"(i)gnore " R_UTF8_SEE_NO_EVIL_MONKEY "  "
			"(b)roken " R_UTF8_SKULL_AND_CROSSBONES R_UTF8_VS16 R_UTF8_VS16 R_UTF8_VS16 "  "
			"(c)ommands " R_UTF8_KEYBOARD R_UTF8_VS16 "  "
			"(d)iffchar " R_UTF8_LEFT_POINTING_MAGNIFYING_GLASS "  "
			"(q)uit " R_UTF8_DOOR "\n");
		} else {
			printf ("Wat do?  (f)ix  (F)ixAll  (i)gnore  (b)roken  (c)ommands  (d)iffchar  (q)uit\n");
		}
		char buf[32] = { 0 };
		if (always_fix) {
			printf ("> f\n");
			fflush (stdout);
			r_str_ncpy (buf, "f", sizeof (buf));
		} else {
			printf ("> ");
			fflush (stdout);
			if (!fgets (buf, sizeof (buf) - 1, stdin)) {
				break;
			}
			r_str_trim (buf);
			if (buf[1]) {
				// LOL
				goto menu;
			}
		}
		if (buf[0] == 'F') {
			always_fix = true;
			buf[0] = 'f';
		}
		switch (buf[0]) {
		case 'f':
			if (!interact_can_fix (result)) {
				always_fix = false;
				printf ("This test has failed too hard to be fixed.\n");
				goto menu;
			}
			interact_fix (result, &failed_results);
			break;
		case 'i':
			// do nothing on purpose
			break;
		case 'b':
			interact_break (result, &failed_results);
			break;
		case 'c':
			if (result->test->type == R2R_TEST_TYPE_ASM) {
				goto menu;
			}
			interact_commands (result, &failed_results);
			break;
		case 'd':
			interact_diffchar (result);
			goto menu;
		case 'q':
			goto beach;
		default:
			goto menu;
		}
	}

beach:
	RVecR2RTestResultInfoPtr_fini (&failed_results);
}
