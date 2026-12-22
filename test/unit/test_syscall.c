#include <r_syscall.h>
#include "minunit.h"

static bool test_syscall_args(const char *entry, int args) {
	RSyscallItem *item = r_syscall_item_new_from_string ("test", entry);
	mu_assert_notnull (item, entry);
	mu_assert_eq (item->args, args, entry);
	mu_assert_streq (item->sargs, "ii first second", entry);
	r_syscall_item_free (item);
	mu_end;
}

int main(void) {
	mu_run_test (test_syscall_args, "0x80,9999,-1,ii first second", 0);
	mu_run_test (test_syscall_args, "0x80,9998,4294967295,ii first second", 0);
	mu_run_test (test_syscall_args, "0x80,9997,2,ii first second", 2);
	return tests_passed != tests_run;
}
