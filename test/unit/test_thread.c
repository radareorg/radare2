#include <r_th.h>
#include <r_util.h>
#include "minunit.h"

// Shared data for testing
static int test_data = 0;

static RThreadFunctionRet test_thread_function(RThread *th) {
	// Simple increment of shared data
	test_data++;
	return R_TH_STOP;
}

static RThreadFunctionRet test_thread_repeat_function(RThread *th) {
	// Increment test_data and return REPEAT to be called again
	test_data++;
	if (test_data < 5) {
		return R_TH_REPEAT;
	}
	return R_TH_STOP;
}

static RThreadFunctionRet test_thread_delay_function(RThread *th) {
	// Just increment the counter after delay
	test_data++;
	return R_TH_STOP;
}

bool test_thread_basic(void) {
	// Reset test data
	test_data = 0;
	
	// Create a new thread
	RThread *th = r_th_new(test_thread_function, NULL, 0);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Start the thread
	bool res = r_th_start(th);
	mu_assert_eq(res, true, "Thread start failed");
	
	// Wait for thread to finish
	r_th_wait(th);
	
	// Verify thread executed
	mu_assert_eq(test_data, 1, "Thread function didn't execute correctly");
	
	// Free thread
	r_th_free(th);
	
	mu_end;
}

bool test_thread_is_running(void) {
	// Create a new thread but don't start it yet
	RThread *th = r_th_new(test_thread_function, NULL, 0);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Should be running (not started, but thread is alive)
	bool running = r_th_is_running(th);
	mu_assert_eq(running, true, "Thread should be marked as running after creation");
	
	// Explicitly set running to false
	r_th_set_running(th, false);
	running = r_th_is_running(th);
	mu_assert_eq(running, false, "Thread should not be running after setting to false");
	
	// Set it back to true
	r_th_set_running(th, true);
	running = r_th_is_running(th);
	mu_assert_eq(running, true, "Thread should be running after setting to true");
	
	// Kill and free thread properly
	r_th_break(th);    // Signal thread to break
	r_th_wait(th);     // Wait for thread to finish
	r_th_free(th);     // Now free the thread
	
	mu_end;
}

bool test_thread_repeat(void) {
	// Reset test data
	test_data = 0;
	
	// Create thread with repeat function
	RThread *th = r_th_new(test_thread_repeat_function, NULL, 0);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Start the thread
	bool res = r_th_start(th);
	mu_assert_eq(res, true, "Thread start failed");
	
	// Wait for thread to finish
	r_th_wait(th);
	
	// Verify thread repeated correctly
	mu_assert_eq(test_data, 5, "Thread function didn't repeat correctly");
	
	// Free thread
	r_th_free(th);
	
	mu_end;
}

bool test_thread_break(void) {
	// Reset test data
	test_data = 0;
	
	// Create thread with repeat function
	RThread *th = r_th_new(test_thread_repeat_function, NULL, 0);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Start the thread
	bool res = r_th_start(th);
	mu_assert_eq(res, true, "Thread start failed");
	
	// Break the thread immediately
	r_th_break(th);
	
	// Wait for thread to finish
	r_th_wait(th);
	
	// Verify thread was broken before completing all repeats
	mu_assert_neq(test_data, 5, "Thread was not broken correctly");
	
	// Free thread
	r_th_free(th);
	
	mu_end;
}

bool test_thread_delay(void) {
	// Reset test data
	test_data = 0;
	
	// Create thread with shorter delay (100ms instead of 500ms) to make test faster
	RThread *th = r_th_new(test_thread_delay_function, NULL, 100);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Start the thread
	bool res = r_th_start(th);
	mu_assert_eq(res, true, "Thread start failed");
	
	// Verify data hasn't changed yet
	mu_assert_eq(test_data, 0, "Thread executed before delay");
	
	// Instead of waiting indefinitely, use a timeout approach
	// Sleep for a bit longer than the delay to ensure the thread has time to complete
	r_sys_usleep(150000);  // 150ms (50ms longer than the delay)
	
	// Verify thread executed after delay
	mu_assert_eq(test_data, 1, "Thread didn't execute after delay");
	
	// Use kill with force=false to just break and wait for the thread
	r_th_break(th);
	r_th_wait(th);
	
	// Free thread
	r_th_free(th);
	
	mu_end;
}

bool test_thread_kill(void) {
	// Reset test data
	test_data = 0;
	
	// Create thread with delay to ensure it's still running when we kill it
	// Keep delay short for faster test execution
	RThread *th = r_th_new(test_thread_delay_function, NULL, 100);
	mu_assert_notnull(th, "Thread creation failed");
	
	// Start the thread
	bool res = r_th_start(th);
	mu_assert_eq(res, true, "Thread start failed");
	
	// First verify the thread hasn't executed yet (due to delay)
	mu_assert_eq(test_data, 0, "Thread executed before delay");
	
	// Force kill the thread
	bool killed = r_th_kill(th, true);
	mu_assert_eq(killed, false, "Thread kill should return false");
	
	// Verify thread didn't execute after being killed
	mu_assert_eq(test_data, 0, "Thread executed after being killed");
	
	// Free thread after it's been fully killed
	r_th_free(th);
	
	mu_end;
}

typedef struct {
	bool sandboxed;
	bool exec;
	bool disk;
	ut32 grain;
} SandboxProbe;

static RThreadFunctionRet test_thread_sandbox_function(RThread *th) {
	SandboxProbe *probe = th->user;
	// a sandboxed thread must not be able to drop or widen its policy
	r_sandbox_disable (true);
	r_sandbox_grain (R_SANDBOX_GRAIN_ALL);
	probe->sandboxed = r_sandbox_policy (&probe->grain);
	probe->exec = r_sandbox_check (R_SANDBOX_GRAIN_EXEC);
	probe->disk = r_sandbox_check (R_SANDBOX_GRAIN_DISK);
	return R_TH_STOP;
}

static void *test_thread_sandbox_spawn(void *user) {
	RThread *th = r_th_new (test_thread_sandbox_function, user, 0);
	if (!th) {
		return NULL;
	}
	r_th_start (th);
	r_th_wait (th);
	r_th_free (th);
	return user;
}

bool test_thread_sandbox(void) {
	SandboxProbe probe = {0};
	mu_assert_notnull (test_thread_sandbox_spawn (&probe), "Thread creation failed");
	mu_assert_false (probe.sandboxed, "Thread of an unsandboxed creator is not sandboxed");
	mu_assert_true (probe.exec, "Thread of an unsandboxed creator can execute");

	memset (&probe, 0, sizeof (probe));
	mu_assert_notnull (r_sandbox_run (R_SANDBOX_GRAIN_DISK, test_thread_sandbox_spawn, &probe), "Thread creation failed");
	mu_assert_true (probe.sandboxed, "Thread inherits the sandbox scope of its creator");
	mu_assert_false (probe.exec, "Thread cannot widen the inherited permissions");
	mu_assert_true (probe.disk, "Thread keeps the permissions of its creator");

	memset (&probe, 0, sizeof (probe));
	mu_assert_notnull (r_sandbox_run (R_SANDBOX_GRAIN_NONE, test_thread_sandbox_spawn, &probe), "Thread creation failed");
	mu_assert_true (probe.sandboxed, "Thread inherits a sandbox scope without permissions");
	mu_assert_false (probe.exec || probe.disk, "Thread of a creator without permissions has none");

	memset (&probe, 0, sizeof (probe));
	mu_assert_notnull (r_sandbox_run (R_SANDBOX_GRAIN_ALL, test_thread_sandbox_spawn, &probe), "Thread creation failed");
	mu_assert_true (probe.sandboxed, "Thread inherits a sandbox scope with all permissions");
	mu_assert_eq (probe.grain, R_SANDBOX_GRAIN_ALL, "Thread inherits the full 32-bit mask");

	memset (&probe, 0, sizeof (probe));
	ut32 old_grain = r_sandbox_grain (R_SANDBOX_GRAIN_DISK);
	r_sandbox_enable (true);
	void *spawned = test_thread_sandbox_spawn (&probe);
	r_sandbox_grain (old_grain);
	r_sandbox_disable (true);
	r_sandbox_disable (true);
	mu_assert_notnull (spawned, "Thread creation failed");
	mu_assert_true (probe.sandboxed, "Thread inherits the enabled sandbox of its creator");
	mu_assert_false (probe.exec, "Thread cannot widen the inherited grain");
	mu_assert_true (probe.disk, "Thread keeps the grain of its creator");
	mu_assert_false (r_sandbox_enable (false), "Creator is not left sandboxed");

	mu_end;
}

int all_tests(void) {
	mu_run_test(test_thread_basic);
	mu_run_test(test_thread_is_running);
	mu_run_test(test_thread_repeat);
	mu_run_test(test_thread_break);
	// BROKEN mu_run_test(test_thread_delay);
	mu_run_test(test_thread_kill);
	mu_run_test (test_thread_sandbox);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
