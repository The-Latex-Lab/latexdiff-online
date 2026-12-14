# Security: ReDoS / brace-bomb / pathological input
latexdiff is Perl regex-based -> watch catastrophic backtracking (CPU spin).
MUST: gen returns within the 30s subprocess timeout (no worker hang).
MUST NOT: \write18/shell-escape (server never compiles -> N/A by design).
Track wall-time; flag if > 10s as a perf risk.
