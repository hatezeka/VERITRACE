"""SC-14 static container/deployment configuration assessment.

Static configuration findings only. They are NOT proof of container runtime
security; no container engine is contacted.
"""
from __future__ import annotations

import re

SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key)")
VAR_REF = re.compile(r"^\$\{[A-Z0-9_]+(:?[-?][^}]*)?\}$")

SEVERITY = {
    "PRIVILEGED": "HIGH", "DOCKER_SOCKET_MOUNT": "HIGH", "HOST_NETWORK": "HIGH", "PUBLIC_PORT_BINDING": "HIGH",
    "SECRET_LITERAL_IN_ENV": "HIGH", "IMAGE_NOT_DIGEST_PINNED": "HIGH", "RUNS_AS_ROOT_OR_UNSET_USER": "MEDIUM",
    "NO_CAP_DROP_ALL": "MEDIUM", "NO_NEW_PRIVILEGES_UNSET": "MEDIUM", "FILESYSTEM_NOT_READ_ONLY": "MEDIUM",
    "NO_RESOURCE_LIMITS": "MEDIUM", "NO_HEALTHCHECK": "LOW", "SECRET_VIA_ENV_VARIABLE": "LOW",
    "IMAGE_DIGEST_INDIRECT_UNVERIFIED": "LOW", "DEVELOPMENT_MODE": "LOW", "NETWORK_NOT_INTERNAL": "MEDIUM",
    "PROCESS_BIND_ALL_INTERFACES": "LOW",
    "DOCKERFILE_BASE_NOT_DIGEST_PINNED": "HIGH", "DOCKERFILE_NO_NONROOT_USER": "MEDIUM",
    "DOCKERFILE_REMOTE_ADD": "MEDIUM", "DOCKERFILE_PIPE_TO_SHELL": "HIGH", "DOCKERFILE_NO_HEALTHCHECK": "LOW",
}


def _f(scope, code):
    return {"scope": scope, "code": code, "severity": SEVERITY[code]}


def assess_compose(doc: dict) -> list[dict]:
    out = []
    services = doc.get("services", {})
    nets = doc.get("networks", {})
    for name, s in sorted(services.items()):
        img = str(s.get("image", ""))
        if VAR_REF.match(img):
            out.append(_f(name, "IMAGE_DIGEST_INDIRECT_UNVERIFIED"))
        elif "@sha256:" not in img:
            out.append(_f(name, "IMAGE_NOT_DIGEST_PINNED"))
        user = str(s.get("user", ""))
        if user in ("", "root", "0", "0:0"):
            out.append(_f(name, "RUNS_AS_ROOT_OR_UNSET_USER"))
        if s.get("privileged"):
            out.append(_f(name, "PRIVILEGED"))
        if "ALL" not in [str(c).upper() for c in s.get("cap_drop", [])]:
            out.append(_f(name, "NO_CAP_DROP_ALL"))
        if not any("no-new-privileges" in str(o) and "false" not in str(o) for o in s.get("security_opt", [])):
            out.append(_f(name, "NO_NEW_PRIVILEGES_UNSET"))
        if s.get("read_only") is not True:
            out.append(_f(name, "FILESYSTEM_NOT_READ_ONLY"))
        limits = s.get("deploy", {}).get("resources", {}).get("limits", {})
        if not (s.get("mem_limit") or limits.get("memory")) or not (s.get("pids_limit") or limits.get("pids")):
            out.append(_f(name, "NO_RESOURCE_LIMITS"))
        if "healthcheck" not in s or s["healthcheck"].get("disable"):
            out.append(_f(name, "NO_HEALTHCHECK"))
        if s.get("network_mode") == "host":
            out.append(_f(name, "HOST_NETWORK"))
        for v in s.get("volumes", []):
            src = v.get("source", "") if isinstance(v, dict) else str(v).split(":")[0]
            if "docker.sock" in src:
                out.append(_f(name, "DOCKER_SOCKET_MOUNT"))
        for p in s.get("ports", []):
            if isinstance(p, dict):
                hip = p.get("host_ip", "")
            else:
                parts = str(p).split(":")
                hip = parts[0] if len(parts) == 3 else ""
            if hip not in ("127.0.0.1", "::1"):
                out.append(_f(name, "PUBLIC_PORT_BINDING"))
        env = s.get("environment", {})
        items = env.items() if isinstance(env, dict) else (e.split("=", 1) + [""] for e in env)
        for k, v in items:
            k, v = str(k), str(v if v is not None else "")
            if SECRET_NAME.search(k) and k.upper().endswith("_FILE") and v.startswith("/run/secrets/"):
                pass  # file-mounted secret reference (approved pattern), value is a path not a secret
            elif SECRET_NAME.search(k):
                out.append(_f(name, "SECRET_VIA_ENV_VARIABLE" if VAR_REF.match(v) or v == "" else "SECRET_LITERAL_IN_ENV"))
            if v.lower() == "development" and "ENVIRONMENT" in k.upper():
                out.append(_f(name, "DEVELOPMENT_MODE"))
        cmd = s.get("command", [])
        if "0.0.0.0" in (cmd if isinstance(cmd, list) else str(cmd).split()):
            out.append(_f(name, "PROCESS_BIND_ALL_INTERFACES"))
        for n in s.get("networks", []):
            if not nets.get(n, {}).get("internal"):
                out.append(_f(name, "NETWORK_NOT_INTERNAL"))
    return sorted(out, key=lambda f: (f["scope"], f["code"]))


def assess_dockerfile(text: str, scope: str = "Dockerfile") -> list[dict]:
    out = []
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    froms = [l for l in lines if l.upper().startswith("FROM ")]
    if any("@sha256:" not in l for l in froms):
        out.append(_f(scope, "DOCKERFILE_BASE_NOT_DIGEST_PINNED"))
    users = [l.split(None, 1)[1].strip() for l in lines if l.upper().startswith("USER ")]
    if not users or users[-1] in ("root", "0", "0:0"):
        out.append(_f(scope, "DOCKERFILE_NO_NONROOT_USER"))
    if any(re.match(r"(?i)ADD\s+https?://", l) for l in lines):
        out.append(_f(scope, "DOCKERFILE_REMOTE_ADD"))
    if any(re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", l) for l in lines):
        out.append(_f(scope, "DOCKERFILE_PIPE_TO_SHELL"))
    if not any(l.upper().startswith("HEALTHCHECK ") for l in lines):
        out.append(_f(scope, "DOCKERFILE_NO_HEALTHCHECK"))
    return out


def codes(findings):
    return sorted({f["code"] for f in findings})
