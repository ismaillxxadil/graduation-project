#!/usr/bin/env bash
# Runs every module's unit tests. No lab, no network needed.
# Neo4j store tests run too when NEO4J_URI, NEO4J_PASSWORD and NEO4J_TEST_WIPE_OK=1 are set;
# they WIPE that database, so point them at a throwaway one (see documents/01-existing-checks.md).
set -u
cd "$(dirname "$0")/.."

failed=()
for module in log-ingestion asset-discovery traffic-generator twin-graph vuln-enrichment attack-model monte-carlo risk-report control-panel; do
    python=python3
    [ -x "$module/.venv/bin/python" ] && python="$PWD/$module/.venv/bin/python"
    summary=$(cd "$module" && PYTHONPATH=. "$python" -m unittest discover -s tests 2>&1 | tail -3 | tr '\n' ' ')
    printf '%-18s %s\n' "$module" "$summary"
    [[ $summary == *OK* ]] || failed+=("$module")
done

# dataset scorers: -I because they sit next to downloaded data
for t in datasets/*/test_*.py; do
    summary=$(python3 -I "$t" 2>&1 | tail -3 | tr '\n' ' ')
    printf '%-18s %s\n' "$(basename "$(dirname "$t")")" "$summary"
    [[ $summary == *OK* ]] || failed+=("$t")
done

if [ ${#failed[@]} -eq 0 ]; then
    echo "ALL PASSED"
else
    echo "FAILED: ${failed[*]}"
    exit 1
fi
