#include <r_util.h>
#include <r_vec.h>
#include <r_core.h>
#include <r_cons.h>

#include "minunit.h"

// Using r_codemeta_print_json defined in libr/anal/codemeta.c

static RCodeMetaItem make_code_annotation(int st, int en, RCodeMetaItemType typec,
	ut64 offset, RSyntaxHighlightType types) {
	RCodeMetaItem annotation = {0};
	annotation.start = st;
	annotation.end = en;
	annotation.type = typec;
	if (annotation.type == R_CODEMETA_TYPE_OFFSET) {
		annotation.offset.offset = offset;
	}
	if (annotation.type == R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT) {
		annotation.syntax_highlight.type = types;
	}
	return annotation;
}

static RCodeMetaItem make_variable_annotation(int st, int en, RCodeMetaItemType typec, const char *name) {
	RCodeMetaItem annotation = {0};
	annotation.start = st;
	annotation.end = en;
	annotation.type = typec;
	annotation.variable.name = strdup (name);
	return annotation;
}

static RCodeMetaItem make_reference_annotation(int st, int en, RCodeMetaItemType typec, ut64 offset, const char *name) {
	RCodeMetaItem annotation = {0};
	annotation.start = st;
	annotation.end = en;
	annotation.type = typec;
	annotation.reference.offset = offset;
	if (annotation.type == R_CODEMETA_TYPE_FUNCTION_NAME) {
		annotation.reference.name = strdup (name);
	} else {
		annotation.reference.name = NULL;
	}
	return annotation;
}

static RVecCodeMetaItem *get_some_code_annotation_for_add(void) {
	RVecCodeMetaItem *test_annotations = RVecCodeMetaItem_new ();
	RCodeMetaItem annotation;
	annotation = make_code_annotation (1, 2, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (1, 5, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	return test_annotations;
}

static RVecCodeMetaItem *get_some_annotations_for_in(void) {
	RVecCodeMetaItem *test_annotations = RVecCodeMetaItem_new ();
	RCodeMetaItem annotation;
	annotation = make_code_annotation (1, 2, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (1, 7, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (9, 11, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);

	// For offset = 11, indices expected = 3, 4, 5
	annotation = make_code_annotation (7, 13, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (11, 15, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (10, 16, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);
	annotation = make_code_annotation (17, 20, R_CODEMETA_TYPE_OFFSET, 32, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation);

	return test_annotations;
}

static RVecCodeMetaItem *get_annotations_for_hello_world(void) {
	RVecCodeMetaItem *test_annotations = RVecCodeMetaItem_new ();
	RCodeMetaItem annotation;
	//Code Annotations for a hello world program
	annotation = make_code_annotation (1, 5, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //1
	annotation = make_code_annotation (6, 10, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //2
	annotation = make_code_annotation (11, 15, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //3
	annotation = make_code_annotation (23, 35, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //4
	annotation = make_code_annotation (36, 51, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //5
	annotation = make_code_annotation (23, 52, R_CODEMETA_TYPE_OFFSET, 4440, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //6
	annotation = make_code_annotation (58, 64, R_CODEMETA_TYPE_OFFSET, 4447, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //7
	annotation = make_code_annotation (58, 64, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //8
	annotation = make_code_annotation (58, 64, R_CODEMETA_TYPE_OFFSET, 4447, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (test_annotations, &annotation); //9

	return test_annotations;
}

static RCodeMeta *get_hello_world(void) {
	const char *test_string = "\nvoid main(void)\n{\n    sym.imp.puts(\"Hello, World!\");\n    return;\n}\n";
	RCodeMeta *code = r_codemeta_new (test_string);

	RVecCodeMetaItem /*<RCodeMetaItem>*/ *test_annotations = get_annotations_for_hello_world ();
	RCodeMetaItem *annotation;
	R_VEC_FOREACH (test_annotations, annotation) {
		r_codemeta_add_item (code, annotation);
	}

	RVecCodeMetaItem_free (test_annotations);
	return code;
}

static RCodeMeta *get_all_context_annotated_code(void) {
	const char *test_string = "\nfunc-name\nconst-var\n   global-var(\"Hello, local-var\");\n    function-param\n}\n";
	RCodeMeta *code = r_codemeta_new (test_string);
	RCodeMetaItem function_name = make_reference_annotation (1, 10, R_CODEMETA_TYPE_FUNCTION_NAME, 1234, "func-name");
	RCodeMetaItem constant_variable = make_reference_annotation (10, 19, R_CODEMETA_TYPE_CONSTANT_VARIABLE, 12345, NULL);
	RCodeMetaItem global_variable = make_reference_annotation (23, 33, R_CODEMETA_TYPE_GLOBAL_VARIABLE, 123456, NULL);
	RCodeMetaItem local_variable = make_variable_annotation (42, 51, R_CODEMETA_TYPE_LOCAL_VARIABLE, "local-var");
	RCodeMetaItem function_parameter = make_variable_annotation (59, 73, R_CODEMETA_TYPE_FUNCTION_PARAMETER, "function-param");
	r_codemeta_add_item (code, &function_name);
	r_codemeta_item_fini (&function_name);
	r_codemeta_add_item (code, &constant_variable);
	r_codemeta_item_fini (&constant_variable);
	r_codemeta_add_item (code, &global_variable);
	r_codemeta_item_fini (&global_variable);
	r_codemeta_add_item (code, &local_variable);
	r_codemeta_item_fini (&local_variable);
	r_codemeta_add_item (code, &function_parameter);
	r_codemeta_item_fini (&function_parameter);
	return code;
}

static bool test_r_codemeta_new(void) {
	//Testing RAnnoatedCode->code
	const char *test_string = "How are you?";
	RCodeMeta *code = r_codemeta_new (test_string);
	mu_assert_streq (code->code, test_string, "Code in RCodeMeta is not set as expected");

	// Testing RAnnoatedCode->annotations
	mu_assert_eq (RVecCodeMetaItem_length (&code->annotations), 0U, "Code Annotations not initialized properly");

	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_free(void) {
	const char *test_string = "How are you?";
	RCodeMeta *code = r_codemeta_new (test_string);

	RCodeMetaItem test_annotation1, test_annotation2;
	test_annotation1 = make_code_annotation (1, 2, R_CODEMETA_TYPE_OFFSET, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (&code->annotations, &test_annotation1);
	test_annotation2 = make_code_annotation (1, 5, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RVecCodeMetaItem_push_back (&code->annotations, &test_annotation2);

	// This test is only for run errors

	r_codemeta_free (code);
	mu_end;
}

static bool test_equal(RCodeMetaItem *first, RCodeMetaItem *second) { // First - Got, Second - Expected
	mu_assert_eq (first->start, second->start, "start of annotations doesn't match");
	mu_assert_eq (first->end, second->end, "end of annotations doesn't match");
	mu_assert_eq (first->type, second->type, "type of annotation doesn't match");
	if (first->type == R_CODEMETA_TYPE_OFFSET) {
		mu_assert_eq (first->offset.offset, second->offset.offset, "offset of annotations doesn't match");
		return true;
	}
	if (first->type == R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT) {
		mu_assert_eq (first->syntax_highlight.type, second->syntax_highlight.type, "syntax highlight type of offset doesn't match");
		return true;
	}
	return false;
}

static bool test_r_codemeta_add_item(void) {
	const char *test_string = "abcdefghijklmnopqrtstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	RCodeMeta *code = r_codemeta_new (test_string);
	RVecCodeMetaItem /*<RCodeMetaItem>*/ *test_annotations;
	test_annotations = get_some_code_annotation_for_add ();
	RCodeMetaItem *annotation;
	R_VEC_FOREACH (test_annotations, annotation) {
		r_codemeta_add_item (code, annotation);
	}

	//Comparing
	if (!test_equal (RVecCodeMetaItem_at (&code->annotations, 0), RVecCodeMetaItem_at (test_annotations, 0))) {
		return false;
	}
	if (!test_equal (RVecCodeMetaItem_at (&code->annotations, 1), RVecCodeMetaItem_at (test_annotations, 1))) {
		return false;
	}

	RVecCodeMetaItem_free (test_annotations);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_at(void) {
	const char *test_string = "abcdefghijklmnopqrtstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	RCodeMeta *code = r_codemeta_new (test_string);
	RVecCodeMetaItem /*<RCodeMetaItem>*/ *test_annotations;
	test_annotations = get_some_annotations_for_in ();

	RCodeMetaItem *annotation;
	R_VEC_FOREACH (test_annotations, annotation) {
		r_codemeta_add_item (code, annotation);
	}

	RVecCodeMetaItemPtr *out = r_codemeta_at (code, 11);
	//Expecting indices = 3, 4, 5
	mu_assert_eq (RVecCodeMetaItemPtr_length (out), 3U, "Additional annotations found. Bad output.");
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 0), RVecCodeMetaItem_at (test_annotations, 3))) {
		return false;
	}
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 1), RVecCodeMetaItem_at (test_annotations, 4))) {
		return false;
	}
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 2), RVecCodeMetaItem_at (test_annotations, 5))) {
		return false;
	}

	RVecCodeMetaItem_free (test_annotations);
	RVecCodeMetaItemPtr_free (out);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_in(void) {
	const char *test_string = "abcdefghijklmnopqrtstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	RCodeMeta *code = r_codemeta_new (test_string);
	RVecCodeMetaItem /*<RCodeMetaItem>*/ *test_annotations;
	test_annotations = get_some_annotations_for_in ();
	RCodeMetaItem *annotation;
	R_VEC_FOREACH (test_annotations, annotation) {
		r_codemeta_add_item (code, annotation);
	}

	RVecCodeMetaItemPtr *out = r_codemeta_in (code, 7, 16);
	// Expecting indices = 2, 3, 4, 5
	mu_assert_eq (RVecCodeMetaItemPtr_length (out), 4U, "Additional annotations found. Bad output.");
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 0), RVecCodeMetaItem_at (test_annotations, 2))) {
		return false;
	}
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 1), RVecCodeMetaItem_at (test_annotations, 3))) {
		return false;
	}
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 2), RVecCodeMetaItem_at (test_annotations, 4))) {
		return false;
	}
	if (!test_equal (*RVecCodeMetaItemPtr_at (out, 3), RVecCodeMetaItem_at (test_annotations, 5))) {
		return false;
	}

	RVecCodeMetaItem_free (test_annotations);
	RVecCodeMetaItemPtr_free (out);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_line_offsets(void) {
	RCodeMeta *code = get_hello_world ();
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	const ut64 expected[] = { UT64_MAX, UT64_MAX, UT64_MAX, 4440, 4447, UT64_MAX };
	mu_assert_eq (RVecCodeMetaOffset_length (offsets), R_ARRAY_SIZE (expected), "Line count");
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (expected); i++) {
		mu_assert_eq_fmt (*RVecCodeMetaOffset_at (offsets, i), expected[i], "Line offset", "%"PFMT64u);
	}
	RVecCodeMetaOffset_free (offsets);

	RCodeMetaItem overlap = { .start = 36, .end = 62, .type = R_CODEMETA_TYPE_OFFSET, .offset.offset = 4500 };
	r_codemeta_add_item (code, &overlap);
	overlap.offset.offset = 4501;
	r_codemeta_add_item (code, &overlap);
	offsets = r_codemeta_line_offsets (code);
	mu_assert_eq_fmt (*RVecCodeMetaOffset_at (offsets, 3), (ut64)4440, "Earlier midpoint wins", "%"PFMT64u);
	mu_assert_eq_fmt (*RVecCodeMetaOffset_at (offsets, 4), (ut64)4500, "First equal range wins", "%"PFMT64u);
	RVecCodeMetaOffset_free (offsets);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_print_json(void) {
	RCodeMeta *code = get_hello_world ();
	char *expected = "{\"code\":\"\\nvoid main(void)\\n{\\n    sym.imp.puts(\\\"Hello, World!\\\");\\n    return;\\n}\\n\",\"annotations\":[{\"start\":1,\"end\":5,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"datatype\"},{\"start\":6,\"end\":10,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"function_name\"},{\"start\":11,\"end\":15,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"keyword\"},{\"start\":23,\"end\":35,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"function_name\"},{\"start\":36,\"end\":51,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"constant_variable\"},{\"start\":23,\"end\":52,\"type\":\"offset\",\"offset\":4440},{\"start\":58,\"end\":64,\"type\":\"offset\",\"offset\":4447},{\"start\":58,\"end\":64,\"type\":\"syntax_highlight\",\"syntax_highlight\":\"keyword\"},{\"start\":58,\"end\":64,\"type\":\"offset\",\"offset\":4447}]}";
	char *actual = r_codemeta_print_json (code);
	mu_assert_streq (actual, expected, "pdgj OUTPUT DOES NOT MATCH");

	free (actual);
	r_codemeta_free (code);
	mu_end;
}

/**
 * @brief Tests JSON output for all context related annotations
 */
static bool test_r_codemeta_print_json_context_annotations(void) {
	RCodeMeta *code = get_all_context_annotated_code ();
	char *expected = "{\"code\":\"\\nfunc-name\\nconst-var\\n   global-var(\\\"Hello, local-var\\\");\\n    function-param\\n}\\n\",\"annotations\":[{\"start\":1,\"end\":10,\"type\":\"function_name\",\"name\":\"func-name\",\"offset\":1234},{\"start\":10,\"end\":19,\"type\":\"constant_variable\",\"offset\":12345},{\"start\":23,\"end\":33,\"type\":\"global_variable\",\"offset\":123456},{\"start\":42,\"end\":51,\"type\":\"local_variable\",\"name\":\"local-var\"},{\"start\":59,\"end\":73,\"type\":\"function_parameter\",\"name\":\"function-param\"}]}";
	char *actual = r_codemeta_print_json (code);
	mu_assert_streq (actual, expected, "r_codemeta_print_json() output doesn't match with the expected output");
	free (actual);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_print(void) {
	RCodeMeta *code = get_hello_world ();
	char *actual;
	//Checking without line offset
	char *expected_first = "\n"
			       "void main(void)\n"
			       "{\n"
			       "    sym.imp.puts(\"Hello, World!\");\n"
			       "    return;\n"
			       "}\n";
	
	actual = r_codemeta_print (code, NULL);
	mu_assert_streq (actual, expected_first, "pdg OUTPUT DOES NOT MATCH");
	free (actual);

	//Checking with offset - pdgo
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	char *expected_second = "                  |\n"
				"                  |void main(void)\n"
				"                  |{\n"
				"    0x00001158    |    sym.imp.puts(\"Hello, World!\");\n"
				"    0x0000115f    |    return;\n"
				"                  |}\n";
	actual = r_codemeta_print (code, offsets);
	mu_assert_streq (actual, expected_second, "pdgo OUTPUT DOES NOT MATCH");
	free (actual);

	RVecCodeMetaOffset_free (offsets);
	r_codemeta_free (code);
	mu_end;
}

static bool test_r_codemeta_print_comment_cmds(void) {
	RCodeMeta *code = get_hello_world ();
	char *actual;
	char *expected = "'@0x1158'CCu base64:c3ltLmltcC5wdXRzKCJIZWxsbywgV29ybGQhIik=\n"
			 "'@0x115f'CCu base64:cmV0dXJu\n";
	
	actual = r_codemeta_print_comment_cmds (code);
	mu_assert_streq (actual, expected, "pdg* OUTPUT DOES NOT MATCH");

	free (actual);
	r_codemeta_free (code);
	mu_end;
}

/**
 * @brief Tests functions r_codemeta_item_is_variable(), r_codemeta_item_is_reference(), and r_codemeta_itemfree()
 */
static bool test_r_codemeta_itemfree_and_is_annotation_type_functions(void) {
	// Making all types of annotations
	RCodeMetaItem offset = make_code_annotation (58, 64, R_CODEMETA_TYPE_OFFSET, 4447, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
	RCodeMetaItem syntax_highlight = make_code_annotation (1, 5, R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT, 123, R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE);
	RCodeMetaItem local_variable = make_variable_annotation (1, 2, R_CODEMETA_TYPE_LOCAL_VARIABLE, "RADARE2");
	RCodeMetaItem function_parameter = make_variable_annotation (4, 10, R_CODEMETA_TYPE_LOCAL_VARIABLE, "Iaito");
	RCodeMetaItem function_name = make_reference_annotation (10, 12, R_CODEMETA_TYPE_FUNCTION_NAME, 123513, "test_function");
	RCodeMetaItem global_variable = make_reference_annotation (10, 12, R_CODEMETA_TYPE_GLOBAL_VARIABLE, 1234234, NULL);
	RCodeMetaItem constant_variable = make_reference_annotation (21, 200, R_CODEMETA_TYPE_CONSTANT_VARIABLE, 12342314, NULL);
	// Test r_codemeta_item_is_variable()
	char *error_message = "r_codemeta_item_is_variable() result doesn't match with the expected output";
	mu_assert_true (r_codemeta_item_is_variable (&local_variable), error_message);
	mu_assert_true (r_codemeta_item_is_variable (&function_parameter), error_message);
	mu_assert_false (r_codemeta_item_is_variable (&function_name), error_message);
	mu_assert_false (r_codemeta_item_is_variable (&global_variable), error_message);
	mu_assert_false (r_codemeta_item_is_variable (&constant_variable), error_message);
	mu_assert_false (r_codemeta_item_is_variable (&offset), error_message);
	mu_assert_false (r_codemeta_item_is_variable (&syntax_highlight), error_message);
	// Test r_codemeta_item_is_reference()
	error_message = "r_codemeta_item_is_reference() result doesn't match with the expected output";
	mu_assert_true (r_codemeta_item_is_reference (&function_name), error_message);
	mu_assert_true (r_codemeta_item_is_reference (&global_variable), error_message);
	mu_assert_true (r_codemeta_item_is_reference (&constant_variable), error_message);
	mu_assert_false (r_codemeta_item_is_reference (&local_variable), error_message);
	mu_assert_false (r_codemeta_item_is_reference (&function_parameter), error_message);
	mu_assert_false (r_codemeta_item_is_reference (&offset), error_message);
	mu_assert_false (r_codemeta_item_is_reference (&syntax_highlight), error_message);
	// Free dynamically allocated memory for annotations.
	// This is also supposed to be a test of r_codemeta_itemfree() for run errors.
	r_codemeta_item_fini (&local_variable);
	r_codemeta_item_fini (&function_parameter);
	r_codemeta_item_fini (&function_name);
	r_codemeta_item_fini (&global_variable);
	r_codemeta_item_fini (&constant_variable);
	mu_end;
}

static int all_tests(void) {
	mu_run_test (test_r_codemeta_new);
	mu_run_test (test_r_codemeta_free);
	mu_run_test (test_r_codemeta_add_item);
	mu_run_test (test_r_codemeta_at);
	mu_run_test (test_r_codemeta_in);
	mu_run_test (test_r_codemeta_line_offsets);
	mu_run_test (test_r_codemeta_print_json);
	mu_run_test (test_r_codemeta_print_json_context_annotations);
	mu_run_test (test_r_codemeta_print);
	mu_run_test (test_r_codemeta_print_comment_cmds);
	mu_run_test (test_r_codemeta_itemfree_and_is_annotation_type_functions);
	return tests_passed != tests_run;
}

int main (int argc, char **argv) {
	return all_tests ();
}
