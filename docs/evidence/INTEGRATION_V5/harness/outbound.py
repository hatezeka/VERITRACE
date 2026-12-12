"""Outbound-network variant of the Codex fixture script (VSCODE_AUTH04_AUTH05_PROMPT run C step 3; video kit).

Same distro (VERITRACE-MEC06-TEST), same fixture guard, same `unshare --pid --fork --mount` isolation and tmpfs,
but WITHOUT `--net`: the run shares the WSL network namespace, so it has outbound network access. The fixture
script's three loopback-only assertions cannot hold there and are replaced, each by exact text substitution
(the count of every anchor is asserted):

  * `ip link set lo up` and "exactly one link" -> the visible links are recorded (netlinks.txt), nothing is set;
  * "no listener at start" -> the listeners already present are recorded as the baseline (another distro's
    services share this namespace);
  * "only 55432 after PostgreSQL start" -> 127.0.0.1:55432 must be among the listeners;
  * "no listener at cleanup" -> no listener beyond the baseline remains.

An egress sampler (`egress_start` / `egress_stop`) records every established TCP connection that belongs to a
process of this PID namespace (ss -p only resolves processes visible in the namespace's own /proc), so the
evidence shows which remote endpoints the run actually contacted.
"""

PRELUDE = r'''egress_start() {
    : > "$run_dir/egress.raw"
    ( while :; do ss -Htnp state established 2>/dev/null | grep 'users:' >> "$run_dir/egress.raw" || true
                  sleep 0.5; done ) &
    egress_pid=$!
}
egress_stop() {
    if test -n "${egress_pid:-}"; then kill "$egress_pid" 2>/dev/null || true; wait "$egress_pid" 2>/dev/null || true; fi
    # peer address:port and process name, loopback peers excluded
    awk '{print $4, $5}' "$run_dir/egress.raw" 2>/dev/null | sed -E 's/ users:\(\("([^"]+)".*/ \1/' \
        | grep -Ev '^(127\.|\[::1\]|\[::ffff:127\.)' | sort -u > "$run_dir/egress.txt" || true
}
'''

SUBSTITUTIONS = [
    ("ip link set lo up\n", ""),
    ('test "$(ip -o link show | wc -l)" -eq 1\n',
     "ip -o link show | awk -F': ' '{print $2}' > \"$run_dir/netlinks.txt\"\n"),
    ('\ntest -z "$(ss -H -ltn)"\n',
     "\nss -H -ltn | awk '{print $4}' | sort -u > \"$run_dir/listeners-baseline.txt\"\n" + PRELUDE),
    ('\n    test -z "$(ss -H -ltn)"\n',
     "\n    test -z \"$(ss -H -ltn | awk '{print $4}' | sort -u | comm -13 \"$run_dir/listeners-baseline.txt\" -)\"\n"),
    ("    test \"$(ss -H -ltn | awk '{print $4}')\" = 127.0.0.1:55432\n",
     "    ss -H -ltn | awk '{print $4}' | grep -qx 127.0.0.1:55432\n"),
]

UNSHARE = b"exec unshare --pid --fork --mount --propagation private --mount-proc /bin/bash -se <<'FIXTURE'\n"


def transform(script: str) -> str:
    for old, new in SUBSTITUTIONS:
        if script.count(old) != 1:
            raise AssertionError(f"outbound anchor not found exactly once: {old!r}")
        script = script.replace(old, new)
    return script
