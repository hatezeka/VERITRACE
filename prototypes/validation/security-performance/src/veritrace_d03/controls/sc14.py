"""SC-14 Container Hardening — static configuration assessment of synthetic and repository definitions."""
from __future__ import annotations

from ..container_static import assess_compose, assess_dockerfile, codes
from ..framework import Case, ControlHarness, check


class Harness(ControlHarness):
    control_id = "SC-14"
    target_module = "veritrace_d03.targets.deployconf"
    faulty_variants = {
        "privileged": "Privileged container", "runs_as_root": "Root execution",
        "public_backend_port": "Database published on all interfaces",
        "unpinned_image": "Mutable image tag", "no_resource_limits": "No memory/PID limits",
        "docker_socket": "Docker socket mounted", "secret_literal": "Literal secret in environment",
        "writable_fs_no_healthcheck": "Writable root filesystem and no health check",
        "network_not_internal": "Backend network not internal",
    }
    product_prerequisites = [
        "Approved product deployment definitions and image digests (P10/P34)",
        "Runtime verification on an isolated project-scoped engine that external clients cannot reach the private backend",
        "Docker storage recovery and maintenance prerequisites (BLOCKERS.md) are open; developer Docker must not be touched",
    ]
    future_adapter = {"interface": "IF-32 isolated operations and release preflight (unapproved)", "status": "NOT_DEFINED"}
    notes = ["Static assessment only; not proof of container runtime security. No container engine contacted."]

    def cases(self, ctx):
        return [Case("compose", "compose", {}, "positive")]

    def expected(self, case, ctx):
        return {"codes": []}

    def conforms(self, case, expected, observed):
        got = codes(assess_compose(observed["compose"]))
        return got == expected["codes"], ",".join(got)

    def oracle_selfcheck(self, ctx):
        bad = {"services": {"x": {"image": "nginx:latest", "privileged": True, "ports": ["80:80"],
                                  "network_mode": "host", "environment": {"API_KEY": "literal-value"}}}}
        got = set(codes(assess_compose(bad)))
        df = codes(assess_dockerfile("FROM python:3.12\nRUN curl https://x.test/i.sh | sh\nADD https://x.test/a /a\n"))
        df_ok = codes(assess_dockerfile("FROM python@sha256:" + "a" * 64 + "\nUSER 10001\nHEALTHCHECK CMD true\n"))
        file_secret = codes(assess_compose({"services": {"x": {"environment": {"DB_PASSWORD_FILE": "/run/secrets/p", "API_TOKEN": "literal-tok"}}}}))
        out = [check("file-secret-ref-not-literal-but-literal-flagged", "SECRET_LITERAL_IN_ENV" in file_secret, str(file_secret))]
        return out + [check("compose-known-unsafe", {"IMAGE_NOT_DIGEST_PINNED", "PRIVILEGED", "PUBLIC_PORT_BINDING",
                                                "HOST_NETWORK", "SECRET_LITERAL_IN_ENV", "RUNS_AS_ROOT_OR_UNSET_USER"} <= got, str(sorted(got))),
                check("dockerfile-known-unsafe", df == sorted(["DOCKERFILE_BASE_NOT_DIGEST_PINNED", "DOCKERFILE_NO_NONROOT_USER",
                                                        "DOCKERFILE_REMOTE_ADD", "DOCKERFILE_PIPE_TO_SHELL", "DOCKERFILE_NO_HEALTHCHECK"]), str(df)),
                check("dockerfile-hardened-clean", df_ok == [], str(df_ok))]
