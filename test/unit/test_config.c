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
	char *res = r_config_eval (cfg, "one=3", false, &error);
	mu_assert_false (error, "successful assignment");
	free (res);
	res = r_config_eval (cfg, "missing", false, &error);
	mu_assert_true (error, "unknown key reports error");
	free (res);
	res = r_config_eval (cfg, "one=4:missing:two=5", true, &error);
	mu_assert_true (error, "any failed expression reports error");
	mu_assert_streq (r_config_get (cfg, "two"), "5", "continue after failure");
	free (res);
	res = r_config_eval (cfg, "one=6:two=7", true, &error);
	mu_assert_false (error, "all successful expressions clear error");
	free (res);
	res = r_config_eval (cfg, "readonly=old", false, &error);
	mu_assert_true (error, "readonly assignment reports error even for same value");
	free (res);
	res = r_config_eval (cfg, "rejected=old", false, &error);
	mu_assert_true (error, "setter rejection reports error even for same value");
	mu_assert_streq (r_config_get (cfg, "rejected"), "old", "rejected value preserved");
	free (res);
	r_config_free (cfg);
	mu_end;
}

bool test_config_reject_newlines(void) {
	int calls = 0;
	RConfig *cfg = r_config_new (&calls);
	RConfigNode *node = r_config_set_cb (cfg, "existing", "42", count_setter);
	mu_assert_notnull (node, "create existing node");
	const char *values[] = { "\n", "\r", "a\nb", "a\rb", "a\r\nb", "end\n", "\rstart" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (values); i++) {
		R_DIRTY_UNSET (cfg);
		mu_assert_null (r_config_set (cfg, "existing", values[i]), "reject update with newline");
		mu_assert_streq (node->value, "42", "preserve previous value");
		mu_assert_eq (node->i_value, 42, "preserve previous integer value");
		mu_assert_null (r_config_set_cb (cfg, "new", values[i], count_setter), "reject creation with newline");
		mu_assert_null (r_config_node_get (cfg, "new"), "do not insert rejected node");
		mu_assert_eq (calls, 1, "do not call setter for rejected value");
		mu_assert_false (R_DIRTY_CHECK (cfg), "rejection does not dirty config");
	}
	mu_assert_notnull (r_config_set (cfg, "existing", "café\tvalue"), "accept UTF-8 and tabs");
	mu_assert_streq (node->value, "café\tvalue", "preserve allowed bytes");
	mu_assert_notnull (r_config_set (cfg, "existing", ""), "accept empty value");
	mu_assert_notnull (r_config_set (cfg, "existing", NULL), "preserve NULL reset behavior");
	r_config_free (cfg);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_config_reject_newlines);
	mu_run_test (test_config_eval_errors);
	mu_run_test (test_config_set_i_rollback);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
