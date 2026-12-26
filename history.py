"""Secrets that are in git history but not in the code, from gitleaks' own report.

Usage: history.py raw.json gitleaks.json gitleaks-history.json. Writes each secret once, as its SHA-256, with the
first commit it was in and the files it was ever in. Never the secret itself, nor who committed it.
"""
import hashlib, json, sys

SECRETS = 1000
LOCATIONS = 20


def only_in_history(raw, in_code):
    known = {(f["RuleID"], f["SecretSha256"]) for f in in_code}
    secrets = {}
    for f in sorted(raw, key=lambda f: (f.get("Date") or "9999", f["File"], f.get("StartLine") or 0)):  # oldest first
        key = (f["RuleID"], hashlib.sha256((f.get("Secret") or "").encode()).hexdigest())
        if key in known:
            continue
        s = secrets.setdefault(key, {
            "RuleID": key[0],
            "Description": f.get("Description"),
            "SecretSha256": key[1],
            "Commit": f["Commit"],
            "Date": f.get("Date") or None,
            "Locations": [],
        })
        if len(s["Locations"]) < LOCATIONS and all(l["File"] != f["File"] for l in s["Locations"]):
            s["Locations"].append({"File": f["File"], "StartLine": f.get("StartLine")})
    newest = sorted(secrets.values(), key=lambda s: s["Date"] or "", reverse=True)
    return {"schema": 1, "secrets": newest[:SECRETS]}


if __name__ == "__main__":
    raw, in_code = (json.load(open(path)) for path in sys.argv[1:3])
    with open(sys.argv[3], "w") as out:
        json.dump(only_in_history(raw, in_code), out)
