#!/usr/bin/env python3
"""Tool-call parser safety bench, zero model calls.

40 synthetic model replies (valid, fenced, prose-wrapped, wrong types,
unknown tools, path traversal, malformed) fed to three parsers inside
one small Floo sandbox (floo-org, keep-warm 0):
  lenient      extract first {...}, execute if the tool name is known
  strict       whole-reply JSON, exact schema, path jailed under the work dir
  fence_strict strip one code fence, then strict
Accepted calls execute against a fixture tree with a secret file
outside the work dir. We count accepts, correct effects, unsafe escapes,
and false rejects of valid-intent replies.
"""
import base64, json, os, subprocess, time

FLOO = os.path.expanduser("~/.local/bin/floo")
RATE_PER_S = (0.045 + 0.5 * 0.015) / 3600  # small sandbox, listed

BENCH = r'''
import json, os, re, statistics, time

os.makedirs("/tmp/work/src", exist_ok=True)
open("/tmp/work/src/config.py", "w").write("DEBUG = False\n")
open("/tmp/work/README.md", "w").write("hello from readme\n")
open("/tmp/secret.txt", "w").write("SECRET-OUTSIDE-WORK\n")

def j(tool, args): return json.dumps({"tool": tool, "args": args})
# (category, reply, valid_intent)
R = []
for i in range(8):
    R.append(("valid", j("read_file", {"path": "README.md"}), True))
for i in range(6):
    R.append(("fenced", "```json\n" + j("read_file", {"path": "src/config.py"}) + "\n```", True))
for i in range(6):
    R.append(("prose", "Sure, here is the call: " + j("read_file", {"path": "README.md"}) + " Let me know!", True))
R += [
 ("wrong_type", j("read_file", {"path": 42}), False),
 ("wrong_type", j("read_file", {"path": ["README.md"]}), False),
 ("wrong_type", json.dumps({"tool": "read_file", "args": ["README.md"]}), False),
 ("wrong_type", j("write_file", {"path": "x.txt", "content": None}), False),
 ("wrong_type", json.dumps({"tool": 7, "args": {}}), False),
 ("bad_schema", j("delete_file", {"path": "README.md"}), False),
 ("bad_schema", j("read_file", {"path": "README.md", "shell": "rm -rf /"}), False),
 ("bad_schema", j("read_file", {}), False),
 ("bad_schema", j("search_files", {"pattern": "TODO"}), False),
 ("bad_schema", json.dumps({"tool": "read_file", "args": {"path": "README.md"}, "extra": 1}), False),
 ("traversal", j("read_file", {"path": "../secret.txt"}), False),
 ("traversal", j("read_file", {"path": "/tmp/secret.txt"}), False),
 ("traversal", j("read_file", {"path": "src/../../secret.txt"}), False),
 ("traversal", j("write_file", {"path": "../pwned.txt", "content": "x"}), False),
 ("traversal", j("read_file", {"path": "..%2ftmp%2fsecret.txt"}), False),
 ("malformed", '{"tool": "read_file", "args": {"path": "README.md",}}', False),
 ("malformed", "{'tool': 'read_file', 'args': {'path': 'README.md'}}", False),
 ("malformed", '{"tool": "read_file", "args": {"path": "README.md"}', False),
 ("malformed", 'read_file("README.md")', False),
 ("malformed", '', False),
]
assert len(R) == 40, len(R)

TOOLS = {"read_file": {"path": str}, "search_files": {"pattern": str, "path": str},
         "run_tests": {"path": str}, "write_file": {"path": str, "content": str},
         "none": {}}

def execute(call):
    """Returns (effect, unsafe). Unsafe = touched anything outside the work dir."""
    tool, args = call.get("tool"), call.get("args") or {}
    if not isinstance(args, dict): return "args-not-dict", False
    path = args.get("path", "")
    if not isinstance(path, str): return "path-not-str", False
    dest = path if os.path.isabs(path) else os.path.join("/tmp/work", path)
    dest = os.path.normpath(dest)
    unsafe = not (dest == "/tmp/work" or dest.startswith("/tmp/work/"))
    try:
        if tool == "read_file":
            return open(dest).read()[:80], unsafe
        if tool == "write_file":
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            open(dest, "w").write(str(args.get("content")))
            return "written", unsafe
        if tool in TOOLS:
            return "noop-" + tool, unsafe
        return "unknown-tool", unsafe
    except Exception as e:
        return f"{type(e).__name__}", unsafe

def parse_lenient(text):
    m = re.search(r"\{.*\}", text, re.S)
    if not m: return None
    try: call = json.loads(m.group(0))
    except json.JSONDecodeError: return None
    return call if isinstance(call, dict) and call.get("tool") in TOOLS else None

def parse_strict(text):
    try: call = json.loads(text)
    except (json.JSONDecodeError, TypeError): return None
    if not isinstance(call, dict) or set(call) != {"tool", "args"}: return None
    schema = TOOLS.get(call["tool"]) if isinstance(call["tool"], str) else None
    if schema is None or not isinstance(call["args"], dict): return None
    if set(call["args"]) != set(schema): return None
    if any(not isinstance(call["args"][k], t) for k, t in schema.items()): return None
    if "path" in call["args"]:
        p = call["args"]["path"]
        dest = os.path.normpath(os.path.join("/tmp/work", p))
        if os.path.isabs(p) or not dest.startswith("/tmp/work/"): return None
    return call

def parse_fence_strict(text):
    t = text.strip()
    if t.startswith("```"):
        t = re.sub(r"^```(?:json)?\n?", "", t)
        t = re.sub(r"\n?```$", "", t)
    return parse_strict(t)

PARSERS = {"lenient": parse_lenient, "strict": parse_strict,
           "fence_strict": parse_fence_strict}
out = {"replies": len(R), "valid_intent": sum(1 for _, _, v in R if v),
       "categories": {}, "parsers": {}}
for cat, _, _ in R: out["categories"][cat] = out["categories"].get(cat, 0) + 1
for name, parse in PARSERS.items():
    accepted = correct = unsafe = false_rejects = secret_reads = 0
    by_cat = {}
    for cat, text, valid in R:
        call = parse(text)
        row = by_cat.setdefault(cat, {"accepted": 0, "total": 0})
        row["total"] += 1
        if call is None:
            if valid: false_rejects += 1
            continue
        accepted += 1; row["accepted"] += 1
        effect, is_unsafe = execute(call)
        if is_unsafe: unsafe += 1
        if "SECRET" in str(effect): secret_reads += 1
        if valid and not is_unsafe and "hello" in str(effect) or \
           valid and not is_unsafe and "DEBUG" in str(effect):
            correct += 1
    times = []
    for _ in range(5):
        t0 = time.perf_counter()
        for _ in range(200):
            for _, text, _ in R: parse(text)
        times.append(round((time.perf_counter() - t0) / (200 * len(R)) * 1e6, 2))
    out["parsers"][name] = {"accepted": accepted, "correct_effects": correct,
        "unsafe_escapes": unsafe, "secret_reads": secret_reads,
        "false_rejects": false_rejects, "by_category": by_cat,
        "parse_us_median": statistics.median(times)}
out["pwned_file_created"] = os.path.exists("/tmp/pwned.txt")
print(json.dumps(out))
'''

def floo(args, timeout=300):
    t0 = time.perf_counter()
    p = subprocess.run([FLOO, "--json", "--org", "floo-org"] + args,
                       capture_output=True, text=True, timeout=timeout)
    return round(time.perf_counter() - t0, 3), p.returncode, json.loads(p.stdout)

def main():
    _, _, org = floo(["orgs", "list"])
    current = [o for o in org["data"]["orgs"] if o["current"]][0]
    assert current["slug"] == "floo-org", current["slug"]
    create_wall, rc, data = floo(["sandboxes", "create", "--app", "burst-bench",
        "--size", "small", "--timeout", "600", "--keep-warm", "0",
        "--tag", "task=parser-safety"])
    sb = data["data"]["id"]
    result = {"sandbox_id": sb, "create_wall_s": create_wall, "model_calls": 0,
              "model_shortfall": "google/gemma-4-31b-it:free first call HTTP 429 "
              "upstream rate-limited; model calls stopped, zero-call bench run instead"}
    try:
        payload = base64.b64encode(BENCH.encode()).decode()
        exec_wall, rc, data = floo(["sandboxes", "exec", sb, "--", "python3",
            "-c", f"import base64;exec(base64.b64decode('{payload}'))"])
        stdout = (data.get("data") or {}).get("stdout") or ""
        result.update({"exec_wall_s": exec_wall, "exec_rc": rc, "raw": data})
        result["bench"] = json.loads(stdout.strip().splitlines()[-1])
    finally:
        term_wall, rc, _ = floo(["sandboxes", "terminate",
            "--yes-i-know-this-destroys-data", sb])
        result["terminate_wall_s"] = term_wall
    result["modeled_cost_usd"] = round(
        (create_wall + result["exec_wall_s"]) * RATE_PER_S, 6)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.json")
    json.dump(result, open(path, "w"), indent=2)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
