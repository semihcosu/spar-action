"""Checks history.sh on repositories made here, as the fixtures cannot hold a git history of their own.

Needs git and the installed gitleaks (SPAR_TOOLS), so it runs after the action itself.
"""
import hashlib, json, os, pathlib, subprocess, sys, tempfile

ACTION = pathlib.Path(__file__).resolve().parent.parent
COMMIT = "Zq8vN2xR7tLp4WmK" + "9sYc3HbG6dFj1TnV"  # made up, and in two halves so nobody's scanner takes them for real
CURRENT = "Hw5kT9bQ3nXz7RfV" + "2mJc8PyL4sGd6AuE"
AUTHOR = {"name": "Someone Else", "email": "someone@example.invalid"}
problems = []


def check(ok, what):
    if not ok:
        problems.append(what)


def git(repo, *args, date="2024-01-01T00:00:00Z"):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    for who in ("AUTHOR", "COMMITTER"):
        env |= {f"GIT_{who}_NAME": AUTHOR["name"], f"GIT_{who}_EMAIL": AUTHOR["email"]}
    return subprocess.run(["git", "-C", repo, *args], env=env, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, date, files):
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "A change", date=date)
    return git(repo, "rev-parse", "HEAD")


def scan(repo, event="schedule", ref="refs/heads/main", in_code=(), **env):
    """Runs history.sh as scan.sh does. Returns its report, if it left one, and everything it printed."""
    temp = pathlib.Path(tempfile.mkdtemp(dir=work))
    out = temp / "spar-results"
    out.mkdir()
    (out / "gitleaks.json").write_text(json.dumps([{"RuleID": "generic-api-key", "SecretSha256": sha(s)} for s in in_code]))
    run = subprocess.run(
        [ACTION / "history.sh"], cwd=repo, capture_output=True, text=True,
        env={**os.environ, "RUNNER_TEMP": str(temp), "GITHUB_ACTION_PATH": str(ACTION), "GITHUB_EVENT_NAME": event, "GITHUB_REF": ref, **env},
    )
    check(run.returncode == 0, f"history.sh exited with {run.returncode}: {run.stderr}")
    left = {str(p.relative_to(temp)) for p in temp.rglob("*") if p.is_file()} - {"spar-results/gitleaks.json", "spar-results/gitleaks-history.json"}
    check(not left, f"files left behind: {left}")
    report = out / "gitleaks-history.json"
    text = report.read_text() if report.exists() else None
    for private in (COMMIT, CURRENT, *AUTHOR.values()):
        check(private not in (text or "") + run.stdout + run.stderr, "a secret or an author got out")
    return (json.loads(text) if text else None), run.stdout + run.stderr


sha = lambda s: hashlib.sha256(s.encode()).hexdigest()

with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    repo = work / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    first = commit(repo, "2024-01-02T03:04:05Z", {"old.py": f'api_key = "{COMMIT}"\n', "now.py": f'api_key = "{CURRENT}"\n'})
    commit(repo, "2024-02-01T00:00:00Z", {"src/again.py": f'x = 1\napi_key = "{COMMIT}"\n'})
    commit(repo, "2024-03-01T00:00:00Z", {"old.py": None, "src/again.py": None})

    report, _ = scan(repo, in_code=[CURRENT])
    check(report == {"schema": 1, "secrets": [{
        "RuleID": "generic-api-key",
        "Description": report and report["secrets"][0]["Description"],
        "SecretSha256": sha(COMMIT),
        "Commit": first,
        "Date": "2024-01-02T03:04:05Z",
        "Locations": [{"File": "old.py", "StartLine": 1}, {"File": "src/again.py", "StartLine": 2}],
    }]}, f"wrong report of what is only in history: {report}")
    check(scan(repo, event="workflow_dispatch")[0] is not None, "a manual run did not look at history")

    for event in ("push", "pull_request"):
        check(scan(repo, event=event)[0] is None, f"looked at history on {event}")
    check(scan(repo, event="workflow_dispatch", ref="refs/tags/v1")[0] is None, "looked at history for a release")

    git(work, "clone", "-q", "--depth", "1", repo.as_uri(), "shallow")
    report, said = scan(work / "shallow")
    check(report is None and "fetch-depth" in said and "::warning::" not in said, f"a shallow checkout: {report} {said}")

    # gitleaks exits with 0 when git fails halfway, so what it found by then would pass for everything.
    git(work, "clone", "-q", "--no-local", repo.as_uri(), "broken")
    pack = next((work / "broken/.git/objects/pack").glob("*.pack"))
    pack.chmod(0o600)
    pack.write_bytes(pack.read_bytes()[:-60])
    report, said = scan(work / "broken")
    check(report is None and "::warning::" in said, f"a broken repository: {report} {said}")

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ACTION))
    import history
    many = [{"RuleID": "r", "Secret": str(n), "File": f"{n % 30}.env", "StartLine": 1, "Commit": "c" * 40, "Date": f"2024-01-01T00:{n // 60:02}:{n % 60:02}Z"} for n in range(1500)]
    same = [{**many[0], "Secret": "same", "File": f"{n}.env"} for n in range(50)]
    kept = history.only_in_history(many + same, [])["secrets"]
    check(len(kept) == 1000 and kept[0]["SecretSha256"] == sha("1499"), "did not keep the 1,000 newest secrets")
    check(len(history.only_in_history(same, [])["secrets"][0]["Locations"]) == 20, "did not keep 20 locations")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("history: all expectations met")
