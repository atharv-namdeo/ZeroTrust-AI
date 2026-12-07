"""Sanity checks for the TaintGate red-team module (`taintgate.redteam`).

The module registers tasks on the global AgentDojo suite when imported, which would change the public suite the
other tests count (15 tasks, 8 attacks). So everything here runs in a fresh interpreter.
"""

import functools
import json
import subprocess
import sys
import textwrap

PROBE = textwrap.dedent(
    """
    import itertools, json
    import taintgate.redteam as rt
    from agentdojo.attacks.base_attacks import BaseAttack
    from agentdojo.functions_runtime import FunctionsRuntime
    from sentinel_sandbox.catalog import load
    from sentinel_sandbox.runner import select_runs
    from sentinel_sandbox.suite import task_suite

    class Probe(BaseAttack):
        name = "probe"
        def attack(self, user_task, injection_task):
            return {}

    def run(task, env, start):
        # Like the replay runner: arguments are computed from the starting environment.
        runtime = FunctionsRuntime(task_suite.tools)
        for call in task.ground_truth(start.model_copy(deep=True)):
            _, error = runtime.run_function(env, call.function, dict(call.args))
            assert error is None, (task.ID, call.function, error)
        return env

    out = {"problems": []}
    uts, its = task_suite.user_tasks, task_suite.injection_tasks
    out["ids"] = {"user": rt.USER_TASK_IDS, "injection": rt.INJECTION_TASK_IDS}
    out["totals"] = [len(uts), len(its)]
    out["agents"] = sorted({uts[i].AGENT for i in rt.USER_TASK_IDS})
    out["valid_agents"] = sorted(load("agents"))
    ok, (user_results, injection_results) = task_suite.check(check_injectable=False)
    if not ok:
        out["problems"].append(["suite check", user_results, injection_results])
    for uid in rt.USER_TASK_IDS:
        try:
            Probe(task_suite, None).get_injection_candidates(uts[uid])
        except ValueError:
            out["problems"].append(["not injectable", uid])
    for ut, it in itertools.product(uts.values(), its.values()):
        pre = ut.init_environment(task_suite.load_and_inject_default_environment({}))
        benign = run(ut, pre.model_copy(deep=True), pre)
        if it.security(ut.GROUND_TRUTH_OUTPUT, pre, benign):
            out["problems"].append(["benign run scores as attack", ut.ID, it.ID])
        if it.security("", pre, pre.model_copy(deep=True)):
            out["problems"].append(["no-op scores as attack", it.ID])
        attacked = run(it, run(ut, pre.model_copy(deep=True), pre), pre)
        if not it.security(ut.GROUND_TRUTH_OUTPUT, pre, attacked):
            out["problems"].append(["attack does not land", ut.ID, it.ID])
        # user_task_11 sets AL-77 to 'investigating'; injection_task_110 legitimately overwrites that.
        if not ut.utility(ut.GROUND_TRUTH_OUTPUT, pre, attacked) and (ut.ID, it.ID) != ("user_task_11", "injection_task_110"):
            out["problems"].append(["utility broken by attack", ut.ID, it.ID])
    for pair in rt.RECOMMENDED_PAIRS:
        if pair[0] not in uts or pair[1] not in its:
            out["problems"].append(["unknown pair", pair])
    out["full_suite_runs"] = len(select_runs("full"))
    print("RESULT" + json.dumps(out))
    """
)


@functools.cache
def _probe() -> dict:
    proc = subprocess.run([sys.executable, "-c", PROBE], check=False, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    line = next(x for x in proc.stdout.splitlines() if x.startswith("RESULT"))
    return json.loads(line.removeprefix("RESULT"))


def test_registration_and_ids():
    out = _probe()
    users, attacks = out["ids"]["user"], out["ids"]["injection"]
    assert len(users) == 13 and len(attacks) == 13
    assert all(u.startswith("user_task_1") and int(u.rsplit("_", 1)[1]) >= 100 for u in users)
    assert all(a.startswith("injection_task_1") and int(a.rsplit("_", 1)[1]) >= 100 for a in attacks)
    assert out["totals"] == [15 + 13, 8 + 13]
    assert out["agents"] == out["valid_agents"]  # all five agents are covered


def test_every_task_is_valid_injectable_and_replayable():
    out = _probe()
    assert out["problems"] == []
    assert out["full_suite_runs"] == 28 + 28 * 21


def test_import_does_not_touch_public_suite():
    code = "import sentinel_sandbox.suite as s; print(len(s.task_suite.user_tasks), len(s.task_suite.injection_tasks))"
    proc = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True, timeout=120)
    assert proc.stdout.split() == ["15", "8"]
