"""Host-side topology record for the vt-cloudlab-c01 project (AC-P03-15/16/29 support evidence).

Usage: python3 -I topology.py <output.json>
Records networks, container attachments, published ports, mounts, user and hardening options.
Container environment variables are deliberately NOT read (they hold the lab signer key).
"""
import json
import os
import subprocess
import sys

PROJECT = os.environ.get("VT_LAB_PROJECT", "vt-cloudlab-c01")


def docker(*args):
    return json.loads(subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout)


def main(out_path):
    ids = subprocess.run(["docker", "ps", "-a", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"],
                         check=True, capture_output=True, text=True).stdout.split()
    containers = []
    for c in docker("inspect", *ids) if ids else []:
        hc, cfg, ns = c["HostConfig"], c["Config"], c["NetworkSettings"]
        containers.append({
            "service": cfg["Labels"].get("com.docker.compose.service"), "state": c["State"]["Status"],
            "image": cfg["Image"], "imageId": c["Image"], "user": cfg.get("User") or "(image default)",
            "entrypoint": cfg.get("Entrypoint"), "cmd": cfg.get("Cmd"),
            "exposedPorts": sorted((cfg.get("ExposedPorts") or {}).keys()),
            "publishedPorts": {k: v for k, v in (ns.get("Ports") or {}).items() if v},
            "portBindingsRequested": hc.get("PortBindings") or {},
            "networks": {n: {"aliases": v.get("Aliases"), "ipAddress": v.get("IPAddress")} for n, v in ns["Networks"].items()},
            "mounts": [{"type": m["Type"], "name": m.get("Name"), "destination": m["Destination"], "rw": m["RW"]} for m in c["Mounts"]],
            "capDrop": hc.get("CapDrop"), "capAdd": hc.get("CapAdd"), "securityOpt": hc.get("SecurityOpt"),
            "memoryBytes": hc.get("Memory"), "nanoCpus": hc.get("NanoCpus"), "pidsLimit": hc.get("PidsLimit"),
            "restartPolicy": hc.get("RestartPolicy", {}).get("Name"), "privileged": hc.get("Privileged"),
            "environment": "not recorded (contains the per-instance lab signer key)"})
    nets = docker("network", "inspect", f"{PROJECT}_lab")
    vols = subprocess.run(["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"],
                          check=True, capture_output=True, text=True).stdout.split()
    out = {"project": PROJECT,
           "network": [{"name": n["Name"], "driver": n["Driver"], "internal": n["Internal"], "attachable": n["Attachable"],
                        "ipam": n["IPAM"]["Config"], "attached": sorted(v["Name"] for v in n["Containers"].values())} for n in nets],
           "volumes": [{"name": v["Name"], "driver": v["Driver"], "labels": {k: x for k, x in v["Labels"].items() if k.startswith("com.docker.compose")}}
                       for v in (docker("volume", "inspect", *vols) if vols else [])],
           "containers": sorted(containers, key=lambda x: x["service"] or ""),
           "hostPublishedPortCount": sum(len(c["publishedPorts"]) for c in containers)}
    json.dump(out, open(out_path, "w"), indent=2)
    print(json.dumps({"internal": [n["internal"] for n in out["network"]], "attached": out["network"][0]["attached"],
                      "hostPublishedPortCount": out["hostPublishedPortCount"], "volumes": [v["name"] for v in out["volumes"]]}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
