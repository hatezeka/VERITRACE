"""Non-root execution and process resource limits (SC-14 non-container path, SC-10 process bounds).

``apply_limits`` lowers RLIMITs (it never raises a hard limit above its current value).
``drop_privileges`` (only when started as root): drops every capability from the bounding set, clears
supplementary groups, switches gid then uid to the service account, sets no_new_privs, and proves the drop
by attempting to regain uid 0. A non-root start skips the identity switch but still sets no_new_privs.

Memory: a whole-process memory ceiling belongs to the cgroup (systemd MemoryMax / container limit). RLIMIT_AS
is offered but off by default because glibc arenas and thread stacks make address-space limits misleading.
"""
from __future__ import annotations

import ctypes
import os
import pwd
import resource
from dataclasses import dataclass

PR_SET_NO_NEW_PRIVS = 38
PR_CAPBSET_DROP = 24


@dataclass(frozen=True)
class Limits:
    nofile: int = 4096
    nproc: int = 512
    fsize_bytes: int = 4 << 30
    core_bytes: int = 0
    address_space_bytes: int | None = None


def _lower(res: int, value: int) -> tuple[int, int]:
    soft, hard = resource.getrlimit(res)
    new_hard = value if hard == resource.RLIM_INFINITY else min(hard, value)
    resource.setrlimit(res, (new_hard, new_hard))
    return resource.getrlimit(res)


def apply_limits(lim: Limits) -> dict:
    out = {
        "RLIMIT_CORE": _lower(resource.RLIMIT_CORE, lim.core_bytes),
        "RLIMIT_NOFILE": _lower(resource.RLIMIT_NOFILE, lim.nofile),
        "RLIMIT_NPROC": _lower(resource.RLIMIT_NPROC, lim.nproc),
        "RLIMIT_FSIZE": _lower(resource.RLIMIT_FSIZE, lim.fsize_bytes),
    }
    if lim.address_space_bytes:
        out["RLIMIT_AS"] = _lower(resource.RLIMIT_AS, lim.address_space_bytes)
    return {k: list(v) for k, v in out.items()}


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def set_no_new_privs() -> None:
    if _libc().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")


def _drop_bounding_set() -> int:
    try:
        last = int(open("/proc/sys/kernel/cap_last_cap").read())
    except OSError:
        last = 40
    libc, dropped = _libc(), 0
    for cap in range(last + 1):
        if libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == 0:
            dropped += 1
    return dropped


def drop_privileges(user: str | None) -> dict:
    info: dict = {"start_euid": os.geteuid()}
    if os.geteuid() == 0:
        if not user:
            raise PermissionError("PRIVDROP_REQUIRED: started as root without a service user")
        pw = pwd.getpwnam(user)
        if pw.pw_uid == 0:
            raise PermissionError("PRIVDROP_TARGET_IS_ROOT")
        info["bounding_caps_dropped"] = _drop_bounding_set()
        os.setgroups([])
        os.setresgid(pw.pw_gid, pw.pw_gid, pw.pw_gid)
        os.setresuid(pw.pw_uid, pw.pw_uid, pw.pw_uid)
        os.environ["HOME"] = pw.pw_dir
        os.environ["USER"] = os.environ["LOGNAME"] = pw.pw_name
    set_no_new_privs()
    try:
        os.setuid(0)
        regained = True
    except PermissionError:
        regained = False
    if regained:
        raise PermissionError("PRIVDROP_FAILED: uid 0 could be regained")
    info.update({"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "groups": os.getgroups(),
                 "root_regain_refused": True})
    return info
