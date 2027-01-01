#include <r_util.h>
#include "minunit.h"
#define BUF_LENGTH 100

//TODO test r_str_chop_path

bool test_r_table(void) {
	RTable *t = r_table_new ("test1", NULL);

	// r_table_fromcsv (t, csv);
	RTableColumnType *typeString = r_table_type ("string");
	RTableColumnType *typeNumber = r_table_type ("number");

	r_table_add_column (t, typeString, "name", 0);
	r_table_add_column (t, typeNumber, "address", 0);

	r_table_add_row (t, "hello", "100", NULL);
	r_table_add_row (t, "namings", "20000", NULL);

	// r_table_filter (t, 1, '>', "200");
	// r_table_filter (t, 1, '=', "100");
	// r_table_query (t, "[1]/q/100");
	r_table_sort (t, 1, true);
	{
		char *j = r_table_tojson (t);
		const char *jOK = "[{\"name\":\"namings\",\"address\":20000},{\"name\":\"hello\",\"address\":100}]";
		mu_assert_streq (j, jOK, "r_table_get_sections");
		free (j);
	}
	r_table_free (t);
	mu_end;
}

RTable *__table_test_data1(void) {
	RTable *t = r_table_new ("test2", NULL);

	r_table_add_column (t, r_table_type ("string"), "ascii", 0);
	r_table_add_column (t, r_table_type ("number"), "code", 0);

	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "c", "99", NULL);

	return t;
}

bool test_r_table_column_type(void) {
	RTable *t = __table_test_data1 ();
	RTableColumn *c = r_list_get_n (t->cols, 1);
	c->type = r_table_type ("NUMBER");
	r_table_sort (t, 1, true);
	char *s = r_table_tostring (t);
	mu_assert_streq (s,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n", "not sorted by second column due to undefined type");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_tostring(void) {
	RTable *t = __table_test_data1 ();
	char buf[BUF_LENGTH];

	int i;
	for (i = 0; i < 4; i++) {
		char *s = r_table_tostring (t);
		snprintf (buf, BUF_LENGTH, "%d-th call to r_table_tostring", i);
		mu_assert_streq (s,
			"ascii code\n"
			"----------\n"
			"a     97\n"
			"b     98\n"
			"c     99\n", buf);
		free (s);
	}
	r_table_free (t);
	mu_end;
}

bool test_r_table_sort1(void) {
	RTable *t = __table_test_data1 ();

	r_table_sort (t, 1, true);
	char *strd = r_table_tostring (t);
	mu_assert_streq (strd,
		"ascii code\n"
		"----------\n"
		"c     99\n"
		"b     98\n"
		"a     97\n", "sort decreasing second column using number type");
	free (strd);

	r_table_sort (t, 1, false);
	char *stri = r_table_tostring (t);
	mu_assert_streq (stri,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n", "sort increasing second column using number type");
	free (stri);
	r_table_free (t);
	mu_end;
}

bool test_r_table_sort_ut64(void) {
	RTable *t = r_table_new ("ut64", NULL);
	r_table_set_columnsf (t, "x", "addr");
	r_table_add_rowf (t, "x", (ut64)0x200000000);
	r_table_add_rowf (t, "x", (ut64)0x90000000);
	r_table_add_rowf (t, "x", (ut64)0x1000);
	r_table_add_rowf (t, "x", (ut64)0x100000000);
	r_table_sort (t, 0, false);
	char *s = r_table_tocsv (t);
	mu_assert_streq (s, "addr\n0x1000\n0x90000000\n0x100000000\n0x200000000\n", "sort 64-bit numbers");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_sort_negative(void) {
	RTable *t = r_table_new ("negative", NULL);
	r_table_set_columnsf (t, "d", "delta");
	r_table_add_rowf (t, "d", 5);
	r_table_add_rowf (t, "d", -1);
	r_table_add_rowf (t, "d", 0);
	r_table_add_rowf (t, "d", -20);
	r_table_sort (t, 0, false);
	char *s = r_table_tocsv (t);
	mu_assert_streq (s, "delta\n-20\n-1\n0\n5\n", "sort negative numbers");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_uniq_ut64(void) {
	RTable *t = r_table_new ("ut64", NULL);
	r_table_set_columnsf (t, "x", "addr");
	r_table_add_rowf (t, "x", (ut64)0x100000000);
	r_table_add_rowf (t, "x", (ut64)0x200000000);
	r_table_uniq (t);
	char *s = r_table_tocsv (t);
	mu_assert_streq (s, "addr\n0x100000000\n0x200000000\n", "uniq keeps different 64-bit numbers");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_uniq(void) {
	RTable *t = __table_test_data1 ();

	r_table_uniq (t);
	char *strd = r_table_tostring (t);
	mu_assert_streq (strd,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n",
		"uniq delete nothing");
	free (strd);

	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "d", "99", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "d", "99", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "c", "100", NULL);

	r_table_uniq (t);
	char *stri = r_table_tostring (t);
	mu_assert_streq (stri,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n"
		"d     99\n"
		"c     100\n",
		"uniq delete some rows");
	free (stri);
	r_table_free (t);
	mu_end;
}

static void simple_merge(RTableRow *acc, RTableRow *new_row, int nth) {
	RList *lhs = acc->items;
	RList *rhs = new_row->items;
	RListIter *iter_lhs;
	RListIter *iter_rhs;

	char *item_lhs;

	int i = 0;

	for (iter_lhs = lhs->head, iter_rhs = rhs->head;
		iter_lhs && iter_rhs;
		iter_lhs = iter_lhs->n, iter_rhs = iter_rhs->n) {

		item_lhs = iter_lhs->data;

		if (i != nth) {
			if (!strcmp (item_lhs, "a")) {
				free (iter_lhs->data);
				iter_lhs->data = r_str_new ("a | e");
			} else if (!strcmp (item_lhs, "b")) {
				free (iter_lhs->data);
				iter_lhs->data = r_str_new ("b | f");
			} else if (!strcmp (item_lhs, "c")) {
				free (iter_lhs->data);
				iter_lhs->data = r_str_new ("c | h");
			} else if (!strcmp (item_lhs, "d")) {
				free (iter_lhs->data);
				iter_lhs->data = r_str_new ("d | g");
			}
		}

		++i;
	}
}

bool test_r_table_group (void) {
	RTable *t = __table_test_data1 ();

	r_table_group (t, -1, NULL);
	char *str = r_table_tostring (t);
	mu_assert_streq (str,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n",
		"group delete nothing");
	free (str);

	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "a", "97", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "d", "1", NULL);
	r_table_add_row (t, "b", "98", NULL);
	r_table_add_row (t, "d", "99", NULL);
	r_table_add_row (t, "c", "99", NULL);
	r_table_add_row (t, "c", "100", NULL);

	r_table_group (t, 0, NULL);
	str = r_table_tostring (t);
	mu_assert_streq (str,
		"ascii code\n"
		"----------\n"
		"a     97\n"
		"b     98\n"
		"c     99\n"
		"d     1\n",
		"group delete some rows");
	free (str);

	r_table_add_row (t, "e", "97", NULL);
	r_table_add_row (t, "f", "98", NULL);
	r_table_add_row (t, "g", "99", NULL);
	r_table_add_row (t, "h", "1", NULL);

	r_table_group (t, 1, simple_merge);
	str = r_table_tostring (t);
	mu_assert_streq (str,
		"ascii code\n"
		"----------\n"
		"a | e 97\n"
		"b | f 98\n"
		"c | h 99\n"
		"d | g 1\n",
		"group delete some rows");
	free (str);

	r_table_free (t);
	mu_end;
}

bool test_r_table_columns (void) {
	RTable *t = NULL;
#define CREATE_TABLE                                                   \
	r_table_free (t);                                              \
	t = r_table_new ("test", NULL);                                \
	r_table_add_column (t, r_table_type ("number"), "name", 0);    \
	r_table_add_column (t, r_table_type ("number"), "address", 0); \
	r_table_add_row (t, "hello", "100", NULL);                     \
	r_table_add_row (t, "namings", "20000", NULL);

	CREATE_TABLE
	char *s = r_table_tocsv (t);
	mu_assert_streq (s,
		"name,address\n"
		"hello,100\n"
		"namings,20000\n", "original");
	free (s);

	RList *newcols = r_list_new ();
	r_table_columns (t, newcols);
	s = r_table_tocsv (t);
	mu_assert_streq (s,
		"\n"
		"\n"
		"\n", "no cols");
	free (s);

	CREATE_TABLE
	r_list_push (newcols, "address");
	r_table_columns (t, newcols);
	s = r_table_tocsv (t);
	mu_assert_streq (s,
		"address\n"
		"100\n"
		"20000\n", "select");
	free (s);

	CREATE_TABLE
	r_list_push (newcols, "name");
	r_table_columns (t, newcols);
	s = r_table_tocsv (t);
	mu_assert_streq (s,
		"address,name\n"
		"100,hello\n"
		"20000,namings\n", "reorder");
	free (s);

	CREATE_TABLE
	r_list_push (newcols, "name");
	r_list_push (newcols, "address");
	r_table_columns (t, newcols);
	s = r_table_tocsv (t);
	mu_assert_streq (s,
		"address,name,name,address\n"
		"100,hello,hello,100\n"
		"20000,namings,namings,20000\n", "replicate");
	free (s);

	CREATE_TABLE
	r_table_add_rowf (t, "sss", "extra", "300", "unused");
	r_table_columns (t, newcols);
	s = r_table_tocsv (t);
	mu_assert_streq (s,
		"address,name,name,address\n"
		"100,hello,hello,100\n"
		"20000,namings,namings,20000\n"
		"300,extra,extra,300\n", "ignore extra row cells");
	free (s);

	r_list_free (newcols);
	r_table_free (t);
	mu_end;
#undef CREATE_TABLE
}

bool test_r_table_tocsv_escape(void) {
	RTable *t = r_table_new ("csv_escape", NULL);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "name", 0);
	r_table_add_column (t, typeString, "value", 0);

	// field with embedded double quote
	r_table_add_row (t, "he said \"hello\"", "normal", NULL);
	char *s = r_table_tocsv (t);
	mu_assert_notnull (s, "csv with quotes not null");
	mu_assert_streq (s,
		"name,value\n"
		"he said \\\"hello\\\",normal\n",
		"csv escapes double quotes");
	free (s);
	r_table_free (t);

	// field with embedded newline
	t = r_table_new ("csv_newline", NULL);
	r_table_add_column (t, typeString, "col1", 0);
	r_table_add_column (t, typeString, "col2", 0);
	r_table_add_row (t, "line1\nline2", "ok", NULL);
	s = r_table_tocsv (t);
	mu_assert_notnull (s, "csv with newline not null");
	mu_assert_streq (s,
		"col1,col2\n"
		"line1\\nline2,ok\n",
		"csv escapes newlines");
	free (s);
	r_table_free (t);

	// field with embedded tab
	t = r_table_new ("csv_tab", NULL);
	r_table_add_column (t, typeString, "col1", 0);
	r_table_add_column (t, typeString, "col2", 0);
	r_table_add_row (t, "a\tb", "ok", NULL);
	s = r_table_tocsv (t);
	mu_assert_notnull (s, "csv with tab not null");
	mu_assert_streq (s,
		"col1,col2\n"
		"a\\tb,ok\n",
		"csv escapes tabs");
	free (s);
	r_table_free (t);

	// field with embedded comma (separator) gets quoted
	t = r_table_new ("csv_comma", NULL);
	r_table_add_column (t, typeString, "col1", 0);
	r_table_add_column (t, typeString, "col2", 0);
	r_table_add_row (t, "a,b", "ok", NULL);
	s = r_table_tocsv (t);
	mu_assert_notnull (s, "csv with comma not null");
	mu_assert_streq (s,
		"col1,col2\n"
		"\"a,b\",ok\n",
		"csv quotes fields containing separator");
	free (s);
	r_table_free (t);

	// field with backslash
	t = r_table_new ("csv_backslash", NULL);
	r_table_add_column (t, typeString, "col1", 0);
	r_table_add_column (t, typeString, "col2", 0);
	r_table_add_row (t, "c:\\path\\file", "ok", NULL);
	s = r_table_tocsv (t);
	mu_assert_notnull (s, "csv with backslash not null");
	mu_assert_streq (s,
		"col1,col2\n"
		"c:\\\\path\\\\file,ok\n",
		"csv escapes backslashes");
	free (s);
	r_table_free (t);

	mu_end;
}

bool test_r_table_fancy_emoji_width(void) {
	RTableOptions options = {
		.utf8 = true,
	};
	RTable *t = r_table_new ("emoji_width", &options);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "emoji", 0);
	r_table_add_column (t, typeString, "value", 0);
	r_table_add_row (t, "\xe2\x9c\x85", "check", NULL);
	r_table_add_row (t, "\xe2\x9a\xa0\xef\xb8\x8f", "warn", NULL);
	r_table_add_row (t, "\xe2\x9d\x8c", "cross", NULL);
	r_table_add_row (t, "\xf0\x9f\x93\x8a", "chart", NULL);

	char *s = r_table_tofancystring (t);
	mu_assert_notnull (s, "fancy emoji table not null");
	char *dup = strdup (s);
	char *p = dup;
	int expected_width = -1;
	while (p && *p) {
		char *nl = strchr (p, '\n');
		if (nl) {
			*nl = 0;
		}
		if (*p) {
			int width = r_str_display_width (p);
			if (expected_width < 0) {
				expected_width = width;
			}
			mu_assert_eq (width, expected_width, "all fancy emoji table lines have equal display width");
		}
		if (!nl) {
			break;
		}
		p = nl + 1;
	}
	free (dup);
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_fancy_wrap(void) {
	RTableOptions options = {
		.utf8 = true,
		.wrap = true,
	};
	RTable *t = r_table_new ("wrap", &options);
	r_table_set_width (t, 12, false);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "key", 0);
	r_table_add_column (t, typeString, "why", 0);
	r_table_add_row (t, "x", "abcdefghijklmnopqrstuvwxyz", NULL);

	char *s = r_table_tofancystring (t);
	mu_assert_notnull (s, "wrapped fancy table not null");
	char *dup = strdup (s);
	char *p = dup;
	int expected_width = -1;
	int lines = 0;
	while (p && *p) {
		char *nl = strchr (p, '\n');
		if (nl) {
			*nl = 0;
		}
		if (*p) {
			lines++;
			int width = r_str_display_width (p);
			if (expected_width < 0) {
				expected_width = width;
			}
			mu_assert_eq (width, expected_width, "all wrapped fancy table lines have equal display width");
		}
		if (!nl) {
			break;
		}
		p = nl + 1;
	}
	mu_assert ("wrapped table uses more than one row line", lines > 5);
	free (dup);
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_trim_ascii(void) {
	RTableOptions options = {
		.trim = true,
	};
	RTable *t = r_table_new ("trim_ascii", &options);
	r_table_set_width (t, 8, false);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "key", 0);
	r_table_add_column (t, typeString, "value", 0);
	r_table_add_row (t, "short", "abcdefghijklmnopqrstuvwxyz", NULL);
	r_table_add_row (t, "abcdefghijklmnopqrstuvwxyz", "ok", NULL);

	char *s = r_table_tostring (t);
	mu_assert_streq (s,
		"key     value\n"
		"-------------\n"
		"short   abcde...\n"
		"abcd... ok\n",
		"simple table trims long cells with ascii ellipsis");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_trim_utf8_fancy(void) {
	RTableOptions options = {
		.utf8 = true,
		.trim = true,
	};
	RTable *t = r_table_new ("trim_utf8", &options);
	r_table_set_width (t, 6, false);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "key", 0);
	r_table_add_column (t, typeString, "value", 0);
	r_table_add_row (t, "x", "abcdefghijklmnopqrstuvwxyz", NULL);

	char *s = r_table_tofancystring (t);
	mu_assert_notnull (s, "trimmed fancy table not null");
	mu_assert ("fancy table uses utf8 ellipsis", strstr (s, "abcde\xe2\x80\xa6"));
	char *dup = strdup (s);
	char *p = dup;
	int expected_width = -1;
	while (p && *p) {
		char *nl = strchr (p, '\n');
		if (nl) {
			*nl = 0;
		}
		if (*p) {
			int width = r_str_display_width (p);
			if (expected_width < 0) {
				expected_width = width;
			}
			mu_assert_eq (width, expected_width, "all trimmed fancy table lines have equal display width");
		}
		if (!nl) {
			break;
		}
		p = nl + 1;
	}
	free (dup);
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_per_column_maxwidth(void) {
	RTable *t = r_table_new ("percolmax", NULL);
	RTableColumnType *typeString = r_table_type ("string");
	// col "name" has maxWidth=5, col "value" has no limit (0)
	r_table_add_column (t, typeString, "name", 5);
	r_table_add_column (t, typeString, "value", 0);
	r_table_add_row (t, "hello", "short", NULL);
	r_table_add_row (t, "toolongname", "anotherlongvalue", NULL);
	char *s = r_table_tostring (t);
	mu_assert_notnull (s, "per-column maxwidth tostring");
	// "name" column width should be clamped to 5
	RTableColumn *c = r_list_get_n (t->cols, 0);
	mu_assert_eq (c->width, 5, "name column clamped to maxWidth=5");
	// "value" column should be unconstrained
	RTableColumn *c2 = r_list_get_n (t->cols, 1);
	mu_assert ("value column wider than 5", c2->width > 5);
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_tohtml_escape(void) {
	RTable *t = r_table_new ("html_escape", NULL);
	RTableColumnType *type = r_table_type ("string");
	r_table_add_column (t, type, "<heading> & name", 0);
	r_table_add_column (t, type, "Plain", 0);
	r_table_add_row (t, "<sample>café &lt;</sample>", "", NULL);

	char *html = r_table_tohtml (t);
	mu_assert_streq (html,
		"<table>\n"
		"  <thead><tr>\n"
		"    <th>&lt;heading&gt; &amp; name</th>\n"
		"    <th>Plain</th>\n"
		"  </tr></thead>\n"
		"  <tbody>\n"
		"  <tr>\n"
		"    <td>&lt;sample&gt;café &amp;lt;&lt;/sample&gt;</td>\n"
		"    <td></td>\n"
		"  </tr>\n"
		"  </tbody>\n"
		"</table>\n",
		"HTML table headers and cells preserve literal text");
	free (html);
	r_table_free (t);
	mu_end;
}

bool test_r_table_huge_cell_padding(void) {
	RTable *t = r_table_new ("hugecell", NULL);
	RTableColumnType *typeString = r_table_type ("string");
	r_table_add_column (t, typeString, "name", 0);
	r_table_add_column (t, typeString, "value", 0);
	// no column width limit, like cfg.table.maxcol=0
	r_table_set_width (t, 0, false);
	const int huge_len = 0x10000;
	const int nrows = 1024;
	char *huge = r_str_repeat ("A", huge_len);
	r_table_add_row (t, huge, "x", NULL);
	r_table_add_row (t, "a", "b", NULL);
	// a few rows are still aligned to the long cell
	char *s = r_table_tostring (t);
	mu_assert_notnull (s, "huge cell tostring");
	char *aligned_row = r_str_newf ("\na%*sb\n", huge_len, "");
	mu_assert ("small table is aligned to the huge cell", strstr (s, aligned_row));
	free (aligned_row);
	free (s);
	int i;
	for (i = 0; i < nrows; i++) {
		r_table_add_row (t, "a", "b", NULL);
	}
	// the long cell is printed in full, but many rows are not padded to its length
	s = r_table_tostring (t);
	mu_assert_notnull (s, "huge cell tostring");
	char *huge_row = r_str_newf ("\n%s x\n", huge);
	mu_assert ("huge cell is not cut and stays separated", strstr (s, huge_row));
	free (huge_row);
	mu_assert ("simple table padding is bounded", strlen (s) < ALLOC_SIZE_LIMIT + 2 * huge_len);
	free (s);
	s = r_table_tofancystring (t);
	mu_assert_notnull (s, "huge cell tofancystring");
	mu_assert ("huge cell is not cut in fancy", strstr (s, huge));
	mu_assert ("fancy table padding is bounded", strlen (s) < ALLOC_SIZE_LIMIT + 2 * huge_len);
	free (s);
	free (huge);
	r_table_free (t);
	mu_end;
}

static RTable *controls_table(const RTableOptions *options) {
	RTable *t = r_table_new ("controls", options);
	r_table_set_columnsf (t, "sSn", "color", "name", "size");
	r_table_add_rowf (t, "ssn", "\x1b[31mred\x1b[0m", "a\x1b[2K\xc2\x9b\n\x7f", (ut64)1);
	r_table_add_rowf (t, "ssn", "plain", "clean", (ut64)2);
	return t;
}

bool test_r_table_filter_controls(void) {
	RTable *t = controls_table (NULL);
	mu_assert_true (r_table_query (t, "name/minlen/1"), "query");
	const char *text =
		"color name      size\n"
		"--------------------\n"
		"\x1b[31mred\x1b[0m   a_[2K____ 1\n"
		"plain clean     2\n";
	const char *json = "[{\"color\":\"\\u001b[31mred\\u001b[0m\",\"name\":\"a\\u001b[2K\\u009b\\n\\u007f\",\"size\":1},"
		"{\"color\":\"plain\",\"name\":\"clean\",\"size\":2}]";
	int i;
	for (i = 0; i < 2; i++) {
		char *s = r_table_tostring (t);
		mu_assert_streq (s, text, "only the opted-in column is filtered and measured as printed");
		free (s);
		s = r_table_tojson (t);
		mu_assert_streq (s, json, "exports keep the original after printing");
		free (s);
	}
	mu_assert_true (r_table_query (t, "name/cols/size,size/eq/1"), "select columns");
	char *s = r_table_tostring (t);
	mu_assert_streq (s, "name      size\n--------------\na_[2K____ 1\n", "selected columns keep the opt-in");
	free (s);
	r_table_free (t);
	mu_end;
}

bool test_r_table_filter_controls_fancy(void) {
	RTableOptions wrap = { .wrap = true };
	RTable *t = controls_table (&wrap);
	char *s = r_table_tofancystring (t);
	mu_assert_streq (s,
		".-----------------------------.\n"
		"| color  | name       | size  |\n"
		")-----------------------------(\n"
		"| \x1b[31mred\x1b[0m    | a_[2K____  | 1     |\n"
		"| plain  | clean      | 2     |\n"
		"`-----------------------------'\n", "fancy wrap");
	free (s);
	r_table_free (t);

	RTableOptions trim = { .trim = true };
	t = controls_table (&trim);
	t->maxColumnWidth = 7;
	s = r_table_tostring (t);
	mu_assert_streq (s,
		"color name   size\n"
		"-----------------\n"
		"\x1b[31mred\x1b[0m   a_[... 1\n"
		"plain clean  2\n", "trimmed after the filter");
	free (s);
	r_table_free (t);
	t = r_table_new ("legacy", NULL);
	r_table_set_columnsf (t, "S", "name");
	r_table_set_width (t, 7, true);
	r_table_add_rowf (t, "s", "abcdefghij");
	s = r_table_tojson (t);
	mu_assert_streq (s, "[{\"name\":\"abcdefghij\"}]", "legacy wrap preserves opted-in values");
	free (s);
	r_table_free (t);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_r_table);
	mu_run_test(test_r_table_column_type);
	mu_run_test(test_r_table_tostring);
	mu_run_test(test_r_table_sort1);
	mu_run_test(test_r_table_sort_ut64);
	mu_run_test(test_r_table_sort_negative);
	mu_run_test(test_r_table_uniq_ut64);
	mu_run_test(test_r_table_uniq);
	mu_run_test(test_r_table_group);
	mu_run_test (test_r_table_columns);
	mu_run_test (test_r_table_tocsv_escape);
	mu_run_test (test_r_table_tohtml_escape);
	mu_run_test (test_r_table_fancy_emoji_width);
	mu_run_test (test_r_table_fancy_wrap);
	mu_run_test (test_r_table_trim_ascii);
	mu_run_test (test_r_table_trim_utf8_fancy);
	mu_run_test (test_r_table_per_column_maxwidth);
	mu_run_test (test_r_table_huge_cell_padding);
	mu_run_test (test_r_table_filter_controls);
	mu_run_test (test_r_table_filter_controls_fancy);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
