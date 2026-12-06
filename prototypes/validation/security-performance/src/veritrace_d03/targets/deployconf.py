"""SC-14 fixture: emits a synthetic deployment configuration (hardened reference or unsafe variant)."""
import copy

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
DIGEST = "sha256:" + "1" * 64

HARDENED = {
    "name": "d03-synthetic-stack",
    "services": {
        "api": {
            "image": "registry.example.invalid/veritrace/api@" + DIGEST, "user": "10001:10001",
            "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
            "mem_limit": "512m", "pids_limit": 128, "networks": ["private"],
            "ports": [{"host_ip": "127.0.0.1", "published": "18443", "target": 8443}],
            "environment": {"DB_PASSWORD_FILE": "/run/secrets/db_password"},
            "secrets": ["db_password"],
            "healthcheck": {"test": ["CMD", "/app/healthcheck"], "interval": "30s"},
        },
        "db": {
            "image": "registry.example.invalid/postgres@" + DIGEST, "user": "70:70",
            "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
            "mem_limit": "1g", "pids_limit": 256, "networks": ["private"],
            "healthcheck": {"test": ["CMD", "pg_isready"], "interval": "30s"},
        },
    },
    "networks": {"private": {"internal": True}},
    "secrets": {"db_password": {"file": "./secrets/db_password"}},
}

FAULTS = {
    "privileged": lambda d: d["services"]["api"].update(privileged=True),
    "runs_as_root": lambda d: d["services"]["api"].pop("user"),
    "public_backend_port": lambda d: d["services"]["db"].update(ports=["5432:5432"]),
    "unpinned_image": lambda d: d["services"]["db"].update(image="postgres:latest"),
    "no_resource_limits": lambda d: (d["services"]["api"].pop("mem_limit"), d["services"]["api"].pop("pids_limit")),
    "docker_socket": lambda d: d["services"]["api"].update(volumes=["/var/run/docker.sock:/var/run/docker.sock"]),
    "secret_literal": lambda d: d["services"]["api"]["environment"].update(DB_PASSWORD="hunter2-synthetic"),
    "writable_fs_no_healthcheck": lambda d: (d["services"]["db"].update(read_only=False), d["services"]["db"].pop("healthcheck")),
    "network_not_internal": lambda d: d["networks"]["private"].update(internal=False),
}


class Emitter:
    def __init__(self, variant):
        self.v = variant

    def handle(self, op, args):
        if op != "compose":
            raise ValueError(op)
        d = copy.deepcopy(HARDENED)
        if self.v != "reference":
            FAULTS[self.v](d)
        return {"compose": d}


def make(variant, fixture):
    return Emitter(variant)
