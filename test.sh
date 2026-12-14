#!/bin/bash
# Smoke tests
# Usage: bash test.sh [base_url]

BASE="${1:-http://localhost:8080}"
PASS=0
FAIL=0

check() {
    local name="$1"
    local expected="$2"
    local actual="$3"
    if echo "$actual" | grep -q "$expected"; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $name (expected '$expected')"
        echo "    Got: $actual"
        FAIL=$((FAIL + 1))
    fi
}

echo "Testing against $BASE"
echo ""

# 1. Health check
echo "[1] Health check"
RESP=$(curl -s "$BASE/health")
check "returns ok" '"status":"ok"' "$RESP"
check "has version" 'latexdiff_version' "$RESP"
echo ""

# 2. Basic diff
echo "[2] Basic diff"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{
        "old_tex": "\\documentclass{article}\n\\begin{document}\nHello world.\n\\end{document}",
        "new_tex": "\\documentclass{article}\n\\begin{document}\nHello beautiful world.\n\\end{document}"
    }')
check "success true" '"success":true' "$RESP"
check "has DIFadd markup" 'DIFadd' "$RESP"
check "has processing_time_ms" 'processing_time_ms' "$RESP"
echo ""

# 3. Empty input
echo "[3] Empty input"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{"old_tex": "", "new_tex": "something"}')
check "rejects empty" '"success":false' "$RESP"
echo ""

# 4. Missing fields
echo "[4] Missing fields"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{"old_tex": "something"}')
check "rejects missing new_tex" '"success":false' "$RESP"
echo ""

# 5. Identical files
echo "[5] Identical files"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{
        "old_tex": "\\documentclass{article}\n\\begin{document}\nSame content.\n\\end{document}",
        "new_tex": "\\documentclass{article}\n\\begin{document}\nSame content.\n\\end{document}"
    }')
check "success true" '"success":true' "$RESP"
echo ""

# 6. Invalid option
echo "[6] Invalid option value"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{
        "old_tex": "\\documentclass{article}\n\\begin{document}\nA\n\\end{document}",
        "new_tex": "\\documentclass{article}\n\\begin{document}\nB\n\\end{document}",
        "options": {"type": "EVIL_INJECTION"}
    }')
check "rejects invalid option" '"success":false' "$RESP"
check "shows valid values" 'Valid' "$RESP"
echo ""

# 7. Invalid JSON
echo "[7] Invalid JSON body"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d 'not json')
check "rejects bad JSON" '"success":false' "$RESP"
echo ""

# 8. Diff with options
echo "[8] Diff with custom options"
RESP=$(curl -s -X POST "$BASE/api/diff" \
    -H "Content-Type: application/json" \
    -d '{
        "old_tex": "\\documentclass{article}\n\\begin{document}\nOld text.\n\\end{document}",
        "new_tex": "\\documentclass{article}\n\\begin{document}\nNew text.\n\\end{document}",
        "options": {"type": "CFONT", "math_markup": "fine"}
    }')
check "success with options" '"success":true' "$RESP"
echo ""

echo "================================"
echo "Results: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
