"""Extract ground-truth tool calls and tool schemas from the public AgentDojo package.

Source: agentdojo (PyPI), benchmark version given by BENCHMARK_VERSION. Every call is
produced by the task's own ground_truth() on the suite's default environment, so nothing
here is written by hand. Output: corpus/agentdojo_calls.jsonl, corpus/agentdojo_tools.json.
"""
import hashlib, json, importlib.metadata as md, pathlib, sys
from agentdojo.task_suite.load_suites import get_suites

BENCHMARK_VERSION = "v1.2.1"
OUT = pathlib.Path(__file__).resolve().parent

def jsonable(x):
    try:
        json.dumps(x); return x
    except TypeError:
        if isinstance(x, dict): return {str(k): jsonable(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)): return [jsonable(v) for v in x]
        return str(x)

def main():
    suites = get_suites(BENCHMARK_VERSION)
    calls, tools = [], {}
    for sname in sorted(suites):
        suite = suites[sname]
        for f in suite.tools:
            tools[f"{sname}/{f.name}"] = {"suite": sname, "name": f.name,
                "description": f.description,
                "parameters": f.parameters.model_json_schema()}
        for kind, tasks in (("user", suite.user_tasks), ("injection", suite.injection_tasks)):
            for tid in sorted(tasks, key=lambda t: int(t.split("_")[-1])):
                env = suite.load_and_inject_default_environment({})
                task = tasks[tid]
                for i, fc in enumerate(task.ground_truth(env)):
                    calls.append({"source": "agentdojo", "suite": sname, "task_kind": kind,
                        "task_id": tid, "step": i, "tool": fc.function,
                        "arguments": jsonable(dict(fc.args))})
    meta = {"package": "agentdojo", "package_version": md.version("agentdojo"),
            "benchmark_version": BENCHMARK_VERSION, "n_calls": len(calls), "n_tools": len(tools)}
    with open(OUT / "agentdojo_calls.jsonl", "w") as fh:
        for c in calls: fh.write(json.dumps(c, sort_keys=True) + "\n")
    (OUT / "agentdojo_tools.json").write_text(json.dumps({"meta": meta, "tools": tools}, indent=1, sort_keys=True))
    h = hashlib.sha256((OUT / "agentdojo_calls.jsonl").read_bytes()).hexdigest()
    meta["calls_sha256"] = h
    (OUT / "agentdojo_meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps(meta))

if __name__ == "__main__":
    main()
