#include <r_config.h>
#include "minunit.h"

static bool count_setter(void *user, void *data) {
	int *calls = user;
	(*calls)++;
	return true;
}

static bool reject_setter(void *user, void *data) {
	return false;
}

bool test_config_set_i_rollback(void) {
	const ut64 values[] = { 42, 0, UT64_MAX };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (values); i++) {
		RConfig *cfg = r_config_new (NULL);
		RConfigNode *node = r_config_set_i (cfg, "number", values[i]);
		mu_assert_notnull (node, "create integer node");
		char *old_value = strdup (node->value);
		mu_assert_notnull (old_value, "save original text");
		r_config_set_setter (cfg, "number", reject_setter);
		r_config_set_i (cfg, "number", 99);
		mu_assert_streq (r_config_get (cfg, "number"), old_value, "rejection restores text");
		mu_assert_eq (r_config_get_i (cfg, "number"), values[i], "rejection restores number");
		free (old_value);
		r_config_free (cfg);
	}
	mu_end;
}

bool test_config_eval_errors(void) {
	RConfig *cfg = r_config_new (NULL);
	r_config_set (cfg, "one", "1");
	r_config_set (cfg, "two", "2");
	r_config_set (cfg, "rejected", "old");
	r_config_set_setter (cfg, "rejected", reject_setter);
	r_config_set (cfg, "readonly", "old");
	r_config_readonly (cfg, "readonly");
	r_config_lock (cfg, true);
	bool error = true;
	char *res = r_config_eval (cfg, "one=3", 0, &error);
	mu_assert_false (error, "successful assignment");
	mu_assert_streq (res, "", "assignment returns an empty string");
	free (res);
	res = r_config_eval (cfg, "one=bad\x1bvalue", 0, &error);
	mu_assert_true (error, "control character reports an assignment error");
	mu_assert_streq (r_config_get (cfg, "one"), "3", "preserve value on invalid assignment");
	free (res);
	res = r_config_eval (cfg, "missing", 0, &error);
	mu_assert_true (error, "unknown key reports error");
	mu_assert_null (res, "unknown key returns no output");
	res = r_config_eval (cfg, "missing=1", 0, &error);
	mu_assert_true (error, "unknown assignment reports error");
	mu_assert_null (res, "unknown assignment returns no output");
	res = r_config_eval (cfg, "one=4:missing:two=5:two", ':', &error);
	mu_assert_true (error, "any failed expression reports error");
	mu_assert_streq (r_config_get (cfg, "two"), "5", "continue after failure");
	mu_assert_streq (res, "5\n", "preserve output after failure");
	free (res);
	res = r_config_eval (cfg, "one=6:two=7", ':', &error);
	mu_assert_false (error, "all successful expressions clear error");
	mu_assert_streq (res, "", "assignments return an empty string");
	free (res);
	res = r_config_eval (cfg, "readonly=old", 0, &error);
	mu_assert_true (error, "readonly assignment reports error even for same value");
	free (res);
	res = r_config_eval (cfg, "rejected=old", 0, &error);
	mu_assert_true (error, "setter rejection reports error even for same value");
	mu_assert_streq (r_config_get (cfg, "rejected"), "old", "rejected value preserved");
	free (res);
	r_config_free (cfg);
	mu_end;
}

bool test_config_eval_separator(void) {
	RConfig *cfg = r_config_new (NULL);
	r_config_set (cfg, "paths:system", "");
	r_config_set (cfg, "other", "old");
	r_config_lock (cfg, true);
	bool error;
	char *res = r_config_eval (cfg, "paths:system=/usr/include:/usr/local/include;other=new", 0, &error);
	mu_assert_false (error, "single assignment accepts literal separators");
	mu_assert_streq (res, "", "assignment returns an empty string");
	free (res);
	mu_assert_streq (r_config_get (cfg, "paths:system"), "/usr/include:/usr/local/include;other=new", "preserve the full value");
	mu_assert_streq (r_config_get (cfg, "other"), "old", "only one assignment");
	res = r_config_eval (cfg, "paths:system=/usr/include:/opt/include; other=new ; paths:system ; other ;", ';', &error);
	mu_assert_false (error, "semicolon separates expressions with literal colons");
	mu_assert_streq (res, "/usr/include:/opt/include\nnew\n", "preserve colons and trim each expression");
	free (res);
	r_config_free (cfg);
	mu_end;
}

bool test_config_reject_control_chars(void) {
	int calls = 0;
	RConfig *cfg = r_config_new (&calls);
	RConfigNode *node = r_config_set_cb (cfg, "existing", "42", count_setter);
	mu_assert_notnull (node, "create existing node");
	const char *values[] = {
		"\n", "\r", "a\nb", "a\rb", "a\r\nb", "end\n", "\rstart",
		"\x1b", "a\ab", "a\bb", "\v", "\f", "end\x1f", "a\x7f",
		"\x80", "\x9b", "\xc2\x80", "a\xc2\x9b", "\xc2\x9f"
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (values); i++) {
		R_DIRTY_UNSET (cfg);
		mu_assert_null (r_config_set (cfg, "existing", values[i]), "reject control character in update");
		mu_assert_streq (node->value, "42", "preserve previous value");
		mu_assert_eq (node->i_value, 42, "preserve previous integer value");
		mu_assert_null (r_config_set_cb (cfg, "new", values[i], count_setter), "reject control character in initial value");
		mu_assert_null (r_config_node_get (cfg, "new"), "do not insert rejected node");
		mu_assert_null (r_config_set (cfg, values[i], "value"), "reject control character in name");
		mu_assert_eq (calls, 1, "do not call setter for rejected value");
		mu_assert_false (R_DIRTY_CHECK (cfg), "rejection does not dirty config");
	}
	mu_assert_notnull (r_config_set (cfg, "existing", "café\t→"), "accept UTF-8 and tabs");
	mu_assert_streq (node->value, "café\t→", "preserve allowed bytes");
	mu_assert_notnull (r_config_set (cfg, "existing", ""), "accept empty value");
	mu_assert_notnull (r_config_set (cfg, "existing", NULL), "preserve NULL reset behavior");
	r_config_free (cfg);
	mu_end;
}

static void *test_scoped_config_writes(void *user) {
	RConfig *cfg = user;
	R_DIRTY_UNSET (cfg);
	mu_assert_null (r_config_set (cfg, "sensitive", "false"), "deny string assignment");
	mu_assert_null (r_config_set_i (cfg, "sensitive", 0), "deny integer assignment");
	mu_assert_null (r_config_set_b (cfg, "sensitive", false), "deny boolean assignment");
	mu_assert_false (r_config_toggle (cfg, "sensitive"), "deny toggle");
	mu_assert_false (r_config_rm (cfg, "sensitive"), "deny removal");
	bool error;
	free (r_config_eval (cfg, "sensitive=true", 0, &error));
	mu_assert_false (error, "allow an identical assignment in a project script");
	mu_assert_false (R_DIRTY_CHECK (cfg), "denied writes and no-op leave config clean");
	mu_assert_true (r_config_get_b (cfg, "sensitive"), "protected value stays readable");
	mu_assert_eq (*(int *)cfg->user, 1, "denied writes never call the setter");
	RConfig *clone = r_config_clone (cfg);
	mu_assert_notnull (clone, "clone config");
	mu_assert_null (r_config_set_b (clone, "sensitive", false), "clone preserves sensitivity");
	r_config_free (clone);
	mu_assert_notnull (r_config_set_i (cfg, "ordinary", 42), "allow ordinary settings");
	return cfg;
}

bool test_config_sensitive_writes(void) {
	int calls = 0;
	RConfig *cfg = r_config_new (&calls);
	RConfigNode *node = r_config_set_b_cb (cfg, "sensitive", true, count_setter);
	mu_assert_notnull (r_config_node_set_sensitive (node, true), "mark node sensitive");
	mu_assert_ptreq (r_sandbox_run (R_SANDBOX_GRAIN_NONE, test_scoped_config_writes, cfg), cfg,
		"verify scoped writes");
	mu_assert_notnull (r_config_set_b (cfg, "sensitive", false), "allow writes after scope ends");
	mu_assert_false (r_config_get_b (cfg, "sensitive"), "value updated");
	mu_assert_eq (calls, 2, "setter called outside sandbox");
	r_config_free (cfg);
	mu_end;
}

bool test_config_clone_options(void) {
	RConfig *cfg = r_config_new (NULL);
	RConfigNode *node = r_config_set (cfg, "key", "foo");
	mu_assert_notnull (node, "create node");
	r_config_node_add_option (node, "foo");
	r_config_node_add_option (node, "bar");
	RConfig *clone = r_config_clone (cfg);
	mu_assert_notnull (clone, "clone config");
	RConfigNode *cnode = r_config_node_get (clone, "key");
	mu_assert_notnull (cnode, "cloned node");
	mu_assert_eq (r_list_length (cnode->options), 2, "cloned options");
	mu_assert_true (r_list_first (cnode->options) != r_list_first (node->options), "clone owns its option strings");
	// refreshing the options of the original must not affect the clone
	r_config_node_purge_options (node);
	r_config_node_add_option (node, "cow");
	mu_assert_streq (r_list_first (cnode->options), "foo", "first cloned option");
	mu_assert_streq (r_list_last (cnode->options), "bar", "last cloned option");
	char *listed = r_config_list (clone, "key", 'v');
	mu_assert_notnull (listed, "list cloned config");
	mu_assert_true (strstr (listed, "[foo, bar]") != NULL, "print the cloned option strings");
	free (listed);
	// and the clone releases what it owns
	r_config_node_purge_options (cnode);
	mu_assert_eq (r_list_length (cnode->options), 0, "purge cloned options");
	r_config_node_add_option (cnode, "baz");
	mu_assert_streq (r_list_first (node->options), "cow", "original option");
	r_config_free (clone);
	r_config_free (cfg);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_config_reject_control_chars);
	mu_run_test (test_config_eval_errors);
	mu_run_test (test_config_eval_separator);
	mu_run_test (test_config_set_i_rollback);
	mu_run_test (test_config_sensitive_writes);
	mu_run_test (test_config_clone_options);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
