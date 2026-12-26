#!/usr/bin/env bash
# Looks for secrets in git history, and leaves those that are not in the code as gitleaks-history.json. Run by scan.sh
# from the repository's root, after gitleaks.json is there. An extra: a failure is a warning, and leaves no report.
set -uo pipefail

OUT="$RUNNER_TEMP/spar-results"
raw="$RUNNER_TEMP/gitleaks-history-raw.json"
log="$RUNNER_TEMP/gitleaks-history.log"

# Not on pushes and pull requests, to keep those fast, nor for a release, where spar only wants its packages.
case "$GITHUB_EVENT_NAME" in schedule | workflow_dispatch) ;; *) exit 0 ;; esac
case "$GITHUB_REF" in refs/tags/*) exit 0 ;; esac
if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" != false ]; then
  echo "spar: git history was not scanned, as it was not checked out in full (fetch-depth: 0)"
  exit 0
fi

# The raw report holds the secrets, so it stays on the runner, and so does the log.
trap 'rm -f "$raw" "$log"' EXIT

# gitleaks exits with 0 even when git fails halfway, and only logs an error: then the report is not the whole story.
if timeout --kill-after=30s 20m "$SPAR_TOOLS/gitleaks" git . --report-format json --report-path "$raw" --exit-code 0 --no-banner --log-level error >"$log" 2>&1 \
  && [ ! -s "$log" ] \
  && python3 -I "$GITHUB_ACTION_PATH/history.py" "$raw" "$OUT/gitleaks.json" "$OUT/gitleaks-history.json"; then
  echo "spar: git history ok"
else
  rm -f "$OUT/gitleaks-history.json"
  echo "::warning::Looking for secrets in git history failed or took over 20 minutes. The other results are complete without it."
fi
