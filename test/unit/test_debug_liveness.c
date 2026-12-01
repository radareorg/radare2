#include <r_debug.h>
#include <r_io.h>
#include <signal.h>
#include "minunit.h"

static int kill_calls;
static bool pid_exists;
static bool select_success;
static bool select_updates_pid;
static int probed_pid;
static RIO mock_io;
static RDebugReasonType step_reason;

static bool mock_kill(RDebug *dbg, int pid, int tid, int sig) {
	kill_calls++;
	probed_pid = pid;
	return pid_exists;
}

static bool mock_select(RDebug *dbg, int pid, int tid) {
	if (select_success && select_updates_pid) {
		dbg->pid = pid;
		dbg->tid = tid;
	}
	return select_success;
}

static bool mock_step(RDebug *dbg) {
	dbg->reason.type = step_reason;
	return step_reason == R_DEBUG_REASON_STOPPED;
}

static RDebugReasonType mock_wait(R_UNUSED RDebug *dbg, R_UNUSED int pid) {
	return step_reason;
}

static bool mock_reg_read(R_UNUSED RDebug *dbg, R_UNUSED int type, ut8 *buf, int size) {
	memset (buf, 0, size);
	return true;
}

static const char *mock_config_get(void *core, const char *key) {
	return NULL;
}

typedef struct {
	char *command;
	int lookups;
	int dispatches;
} MockStepHook;

static const char *mock_step_hook_get(void *user, const char *key) {
	MockStepHook *hook = user;
	hook->lookups++;
	return !strcmp (key, "cmd.step")? hook->command: NULL;
}

static int mock_step_hook_dispatch(void *user, const char *cmd) {
	MockStepHook *hook = user;
	if (strcmp (cmd, ".e cmd.step @r:PC")) {
		return -1;
	}
	hook->dispatches++;
	R_FREE (hook->command);
	return 0;
}

static bool count_step_errors(void *user, int type, const char *origin, const char *msg) {
	if (type == R_LOG_LEVEL_ERROR && msg && strstr (msg, "Stepping failed!")) {
		(*(int *)user)++;
	}
	return true;
}

static bool count_signal_notices(void *user, int type, R_UNUSED const char *origin, const char *msg) {
	if (type == R_LOG_LEVEL_INFO && msg && strstr (msg, "aka SIGABRT received 0")) {
		(*(int *)user)++;
	}
	return true;
}

static RDebugPlugin mock_plugin = {
	.meta = { .name = "liveness-test" },
	.kill = mock_kill,
	.select = mock_select,
	.step = mock_step,
	.wait = mock_wait,
	.reg_read = mock_reg_read,
};

static RDebugPluginSession mock_session = {
	.plugin = &mock_plugin,
};

static RDebug make_debugger(int pid, RDebugReasonType reason, bool exists) {
	kill_calls = 0;
	pid_exists = exists;
	select_success = true;
	select_updates_pid = false;
	probed_pid = -1;
	RDebug dbg = {
		.pid = pid,
		.tid = pid,
		.iob = { .io = &mock_io },
		.current = &mock_session,
		.reason = { .type = reason },
	};
	return dbg;
}

bool test_dead_reason_survives_existing_pid(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	mu_assert_true (r_debug_is_dead (&dbg), "a zombie PID must not override a dead reason");
	mu_assert_eq (kill_calls, 0, "known-dead targets must not be probed");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "retain the dead reason");
	mu_end;
}

bool test_select_live_target_clears_dead_reason(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	mu_assert_true (r_debug_select (&dbg, 222, 222), "select a different target");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_UNKNOWN, "clear the old target's dead reason");
	mu_assert_false (r_debug_is_dead (&dbg), "the new target is alive");
	mu_assert_eq (kill_calls, 1, "probe the new target");
	mu_assert_eq (probed_pid, 222, "probe the selected PID");
	mu_end;
}

bool test_select_live_target_after_pid_reset(void) {
	RDebug dbg = make_debugger (-1, R_DEBUG_REASON_DEAD, true);
	mu_assert_true (r_debug_select (&dbg, 222, 222), "select a target after the old PID was reset");
	mu_assert_false (r_debug_is_dead (&dbg), "the selected target is alive");
	mu_assert_eq (kill_calls, 1, "probe the selected target");
	mu_assert_eq (probed_pid, 222, "probe the selected PID");
	mu_end;
}

bool test_select_callback_updates_pid(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	select_updates_pid = true;
	mu_assert_true (r_debug_select (&dbg, 222, 222), "select through a callback that updates the PID");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_UNKNOWN, "compare with the PID from before the callback");
	mu_assert_false (r_debug_is_dead (&dbg), "the new target is alive");
	mu_assert_eq (kill_calls, 1, "probe the new target");
	mu_assert_eq (probed_pid, 222, "probe the selected PID");
	mu_end;
}

bool test_select_same_target_keeps_dead_reason(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	mu_assert_true (r_debug_select (&dbg, 123, 124), "select another thread of the same target");
	mu_assert_true (r_debug_is_dead (&dbg), "the same target stays dead");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "retain the dead reason");
	mu_assert_eq (kill_calls, 0, "do not probe a known-dead target");
	mu_end;
}

bool test_failed_select_keeps_dead_reason(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	select_success = false;
	mu_assert_false (r_debug_select (&dbg, 222, 222), "the backend rejects selection");
	mu_assert_eq (dbg.pid, 123, "retain the previous PID");
	mu_assert_eq (dbg.tid, 123, "retain the previous TID");
	mu_assert_true (r_debug_is_dead (&dbg), "the previous target stays dead");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "retain the dead reason");
	mu_assert_eq (kill_calls, 0, "do not probe a known-dead target");
	mu_end;
}

bool test_select_keeps_live_stop_reason(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	mu_assert_true (r_debug_select (&dbg, 222, 222), "select a different target");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_BREAKPOINT, "do not change other stop reasons");
	mu_end;
}

bool test_kill_skips_dead_target(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_DEAD, true);
	mu_assert_false (r_debug_kill (&dbg, 123, 0, SIGTERM), "do not signal a known-dead target");
	mu_assert_eq (kill_calls, 0, "neither probe nor signal a known-dead target");
	mu_end;
}

bool test_live_target_is_probed(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	mu_assert_false (r_debug_is_dead (&dbg), "an existing live target is not dead");
	mu_assert_eq (kill_calls, 1, "probe a target without a dead reason");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_BREAKPOINT, "retain a live stop reason");
	mu_end;
}

bool test_missing_target_becomes_dead(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_UNKNOWN, false);
	mu_assert_true (r_debug_is_dead (&dbg), "a failed PID probe marks the target dead");
	mu_assert_eq (kill_calls, 1, "probe the missing target once");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "record the dead reason");
	mu_end;
}

bool test_negative_pid_is_dead(void) {
	RDebug dbg = make_debugger (-1, R_DEBUG_REASON_UNKNOWN, true);
	mu_assert_true (r_debug_is_dead (&dbg), "a negative native PID is dead");
	mu_assert_eq (kill_calls, 0, "do not probe a negative PID");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "record the dead reason");
	mu_end;
}

bool test_step_exit_is_not_an_error(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	dbg.bp = r_bp_new ();
	dbg.coreb.cfgGet = mock_config_get;
	step_reason = R_DEBUG_REASON_DEAD;
	int errors = 0;
	r_log_add_callback (count_step_errors, &errors);
	int steps = r_debug_step (&dbg, 1);
	r_log_del_callback (count_step_errors);
	r_bp_free (dbg.bp);
	mu_assert_eq (steps, 0, "an exit does not complete a step");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_DEAD, "retain the exit reason");
	mu_assert_eq (errors, 0, "an exit during stepping is not a stepping error");
	mu_end;
}

bool test_step_failure_reports_error(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	dbg.bp = r_bp_new ();
	dbg.coreb.cfgGet = mock_config_get;
	step_reason = R_DEBUG_REASON_ERROR;
	int errors = 0;
	r_log_add_callback (count_step_errors, &errors);
	int steps = r_debug_step (&dbg, 1);
	r_log_del_callback (count_step_errors);
	r_bp_free (dbg.bp);
	mu_assert_eq (steps, 0, "a failed step does not advance the step count");
	mu_assert_eq (dbg.reason.type, R_DEBUG_REASON_ERROR, "retain the failure reason");
	mu_assert_eq (errors, 1, "a genuine step failure must still report an error");
	mu_end;
}

bool test_step_hook_with_optional_core_binding(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	dbg.bp = r_bp_new ();
	dbg.reg = r_reg_new ();
	r_reg_set_profile_string (dbg.reg, "gpr r0 .32 0 0\n");
	step_reason = R_DEBUG_REASON_STOPPED;
	int standalone_steps = r_debug_step (&dbg, 1);

	MockStepHook hook = { .command = strdup ("?e step") };
	dbg.coreb.core = &hook;
	dbg.coreb.cfgGet = mock_step_hook_get;
	dbg.coreb.cmd = mock_step_hook_dispatch;
	int batch_steps = r_debug_step (&dbg, 2);
	int next_steps = r_debug_step (&dbg, 1);
	free (hook.command);
	r_reg_free (dbg.reg);
	r_bp_free (dbg.bp);

	mu_assert_eq (standalone_steps, 1, "step successfully without a core binding");
	mu_assert_eq (batch_steps, 2, "complete the batch when the hook clears its command");
	mu_assert_eq (next_steps, 1, "step successfully with the hook cleared");
	mu_assert_eq (hook.lookups, 2, "check the config once per bound step call");
	mu_assert_eq (hook.dispatches, 2, "preserve the enabled check for the current batch");
	mu_end;
}

bool test_wait_logs_signal_without_core_binding(void) {
	RDebug dbg = make_debugger (123, R_DEBUG_REASON_BREAKPOINT, true);
	dbg.reg = r_reg_new ();
	r_reg_set_profile_string (dbg.reg, "gpr r0 .32 0 0\n");
	r_debug_signal_init (&dbg);
	step_reason = R_DEBUG_REASON_SIGNAL;
	dbg.reason.signum = SIGABRT;
	int notices = 0;
	r_log_add_callback (count_signal_notices, &notices);
	RDebugReasonType reason = r_debug_wait (&dbg, NULL);
	r_log_del_callback (count_signal_notices);
	r_debug_signal_fini (&dbg);
	r_reg_free (dbg.reg);
	mu_assert_eq (reason, R_DEBUG_REASON_SIGNAL, "report the signal stop without a core binding");
	mu_assert_eq (notices, 1, "log the signal at info level");
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_dead_reason_survives_existing_pid);
	mu_run_test (test_select_live_target_clears_dead_reason);
	mu_run_test (test_select_live_target_after_pid_reset);
	mu_run_test (test_select_callback_updates_pid);
	mu_run_test (test_select_same_target_keeps_dead_reason);
	mu_run_test (test_failed_select_keeps_dead_reason);
	mu_run_test (test_select_keeps_live_stop_reason);
	mu_run_test (test_kill_skips_dead_target);
	mu_run_test (test_live_target_is_probed);
	mu_run_test (test_missing_target_becomes_dead);
	mu_run_test (test_negative_pid_is_dead);
	mu_run_test (test_step_exit_is_not_an_error);
	mu_run_test (test_step_failure_reports_error);
	mu_run_test (test_step_hook_with_optional_core_binding);
	mu_run_test (test_wait_logs_signal_without_core_binding);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
