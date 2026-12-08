"""Fail-closed startup checks for a VERITRACE API process.

Every check returns PASS, FAIL or WAIVED with a detail that never contains secret values. The launcher
refuses to start on any FAIL. The only waivable check is the PostgreSQL minimum version, and only through an
explicit, audited waiver string naming the CVE (used for the isolated cloud laboratory, whose packaged
server is 16.15 and cannot be upgraded there).

Checks
------
PF-ID-01    effective uid is not 0
PF-PRIV-01  NoNewPrivs = 1 and the effective and permitted capability sets are empty
PF-RL-01    RLIMIT_CORE = 0 and RLIMIT_NOFILE within the configured bound
PF-UMASK-01 process umask denies group and other (077)
PF-ENV-01   MALLOC_ARENA_MAX=2 was present at process start (F04 ENV-REQ-02)
PF-NET-01   API bind address is loopback (TLS terminates in front, or the TLS listener is used)
PF-FS-01    env file: regular, not a symlink, mode 0600/0400, owned by root or the service user
PF-FS-02    data directory: real directory owned by the service user, mode 0700; no unsafe ancestor
PF-FS-03    TLS private key (when TLS is configured): see tls_policy.check_private_key_file
PF-SEC-01   database secret present, >= 16 characters, not a known placeholder
PF-SEC-02   no VERITRACE_* secret is inherited through the process environment (env file only)
PF-DB-01    database host is loopback or a Unix socket (the product's PostgreSQL client has no TLS)
PF-DB-02    PostgreSQL server_version_num >= the minimum (default 160016: CVE-2026-120154)
"""
from __future__ import annotations

import ipaddress
import os
import resource
import stat
from dataclasses import dataclass, field
from pathlib import Path

PG_MIN_VERSION_NUM = 160016
PLACEHOLDERS = {"changeme", "change-me", "password", "postgres", "veritrace", "secret", "admin", "test"}
SECRET_ENV = ("VERITRACE_DB_APP_PASSWORD", "VERITRACE_DB_OWNER_PASSWORD")


@dataclass
class Check:
    id: str
    status: str  # PASS | FAIL | WAIVED
    detail: str


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, id_: str, ok: bool, detail: str) -> None:
        self.checks.append(Check(id_, "PASS" if ok else "FAIL", detail))

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.checks if c.status == "FAIL"]

    @property
    def ok(self) -> bool:
        return not self.failed

    def as_dict(self) -> dict:
        return {"ok": self.ok, "checks": [c.__dict__ for c in self.checks]}


def _proc_status() -> dict[str, str]:
    out = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            k, _, v = line.partition(":")
            out[k] = v.strip()
    except OSError:
        pass
    return out


def _is_loopback_host(host: str) -> bool:
    if host.startswith("/"):
        return True
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_secret_file(path: str, service_uid: int) -> tuple[bool, str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, "env file missing"
    if stat.S_ISLNK(st.st_mode):
        return False, "env file is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return False, "env file is not a regular file"
    if st.st_mode & 0o077:
        return False, f"env file mode {stat.S_IMODE(st.st_mode):04o} (need 0600 or 0400)"
    if st.st_uid not in (0, service_uid):
        return False, f"env file owner uid {st.st_uid} is neither root nor the service user"
    return True, f"mode {stat.S_IMODE(st.st_mode):04o}, owner uid {st.st_uid}"


def _check_private_dir(path: Path, service_uid: int) -> tuple[bool, str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, "data directory missing"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False, "data directory is not a real directory"
    if st.st_uid != service_uid:
        return False, f"data directory owner uid {st.st_uid} != service uid {service_uid}"
    if st.st_mode & 0o077:
        return False, f"data directory mode {stat.S_IMODE(st.st_mode):04o} (need 0700)"
    # Ancestors must not let another user replace the path: no group/other write unless sticky + root-owned.
    for anc in list(path.resolve().parents):
        a = os.stat(anc)
        writable = a.st_mode & 0o022
        sticky_root = (a.st_mode & stat.S_ISVTX) and a.st_uid == 0
        if writable and not sticky_root:
            return False, f"ancestor {anc} is group/other-writable without a root-owned sticky bit"
        if a.st_uid not in (0, service_uid):
            return False, f"ancestor {anc} owned by uid {a.st_uid}"
    return True, "0700, service-owned, safe ancestors"


def server_version_num(settings) -> int:
    from veritrace.db import pgwire
    conn = pgwire.connect(host=settings.db_host, port=settings.db_port, user=settings.db_app_user,
                          database=settings.db_name, password=settings.db_app_password.get_secret_value(),
                          timeout=5.0, application_name="veritrace-preflight")
    try:
        return int(conn.execute("SHOW server_version_num").one()["server_version_num"])
    finally:
        conn.close()


def run(settings, *, env_file: str | None, tls_keyfile: str | None = None, nofile_max: int = 4096,
        pg_min_version_num: int = PG_MIN_VERSION_NUM, pg_waiver: str | None = None,
        arena_env_at_start: str | None = None, inherited_env: dict | None = None,
        tls_prevalidated: str | None = None, version_probe=server_version_num) -> Report:
    r = Report()
    euid = os.geteuid()
    r.add("PF-ID-01", euid != 0, f"euid {euid}")

    ps = _proc_status()
    nnp = ps.get("NoNewPrivs") == "1"
    capeff, capprm = ps.get("CapEff", "?"), ps.get("CapPrm", "?")
    caps_empty = capeff.strip("0") == "" and capprm.strip("0") == ""
    r.add("PF-PRIV-01", nnp and caps_empty, f"NoNewPrivs={ps.get('NoNewPrivs')} CapEff={capeff} CapPrm={capprm}")

    core = resource.getrlimit(resource.RLIMIT_CORE)
    nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
    r.add("PF-RL-01", core == (0, 0) and 0 < nofile[1] <= nofile_max,
          f"RLIMIT_CORE={core} RLIMIT_NOFILE={nofile} (bound {nofile_max})")

    cur = os.umask(0o077)
    os.umask(cur)
    r.add("PF-UMASK-01", (cur & 0o077) == 0o077, f"umask {cur:04o}")

    r.add("PF-ENV-01", arena_env_at_start == "2", f"MALLOC_ARENA_MAX at start = {arena_env_at_start!r}")

    try:
        bind_ok = ipaddress.ip_address(settings.bind_host).is_loopback
    except ValueError:
        bind_ok = False
    r.add("PF-NET-01", bind_ok, f"bind {settings.bind_host}:{settings.bind_port}")

    if env_file:
        ok, detail = _check_secret_file(env_file, euid)
        r.add("PF-FS-01", ok, detail)
    else:
        r.add("PF-FS-01", False, "no env file configured (VERITRACE_ENV_FILE)")

    ok, detail = _check_private_dir(Path(settings.data_dir), euid)
    r.add("PF-FS-02", ok, detail)

    if tls_prevalidated:
        r.add("PF-FS-03", True, tls_prevalidated)
    elif tls_keyfile:
        from .tls_policy import TLSPolicyError, check_private_key_file
        try:
            check_private_key_file(tls_keyfile, expected_uid={0, euid})
            r.add("PF-FS-03", True, "key 0600/0400, root- or service-owned, regular file")
        except (TLSPolicyError, OSError) as e:
            r.add("PF-FS-03", False, str(e))

    pw = settings.db_app_password.get_secret_value()
    r.add("PF-SEC-01", len(pw) >= 16 and pw.lower() not in PLACEHOLDERS,
          f"database secret length class {'>=16' if len(pw) >= 16 else '<16'}")
    leaked = sorted(k for k in SECRET_ENV if k in (inherited_env if inherited_env is not None else os.environ))
    r.add("PF-SEC-02", not leaked, "secrets come from the env file only" if not leaked else
          f"secret variables inherited from the environment: {leaked}")

    r.add("PF-DB-01", _is_loopback_host(settings.db_host), f"db host {settings.db_host} (client has no TLS)")

    try:
        v = version_probe(settings)
    except Exception as e:  # noqa: BLE001 - fail closed, report class only
        r.add("PF-DB-02", False, f"server version unavailable ({type(e).__name__})")
    else:
        if v >= pg_min_version_num:
            r.add("PF-DB-02", True, f"server_version_num {v} >= {pg_min_version_num}")
        elif pg_waiver and pg_waiver.startswith("CVE-2026-120154:") and len(pg_waiver) > len("CVE-2026-120154:") + 8:
            r.checks.append(Check("PF-DB-02", "WAIVED",
                                  f"server_version_num {v} < {pg_min_version_num}; waiver: {pg_waiver[:200]}"))
        else:
            r.add("PF-DB-02", False, f"server_version_num {v} < {pg_min_version_num} (CVE-2026-120154)")
    return r
