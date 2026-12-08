"""Runs INSIDE a fresh network namespace (unshare -n) as root. Brings lo up, adds 10.77.0.1 as a secondary
loopback address, optionally loads the nftables candidate, starts listeners on 127.0.0.1 and 10.77.0.1, then
connects to both as root and (through runuser) as the service account. Prints one JSON object."""
import fcntl, json, socket, struct, subprocess, sys, threading

SIOCGIFFLAGS, SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK, IFF_UP = 0x8913, 0x8914, 0x8916, 0x891C, 0x1


def ifreq_addr(name, ip):
    return struct.pack("16sH2s4s8s", name.encode(), socket.AF_INET, b"\0\0", socket.inet_aton(ip), b"\0" * 8)


def setup():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack("16sH", fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack("16sH", b"lo", 0))[:18])[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH", b"lo", flags | IFF_UP))
    fcntl.ioctl(s, SIOCSIFADDR, ifreq_addr("lo:1", "10.77.0.1"))
    fcntl.ioctl(s, SIOCSIFNETMASK, ifreq_addr("lo:1", "255.255.255.255"))


def listen(ip):
    srv = socket.socket()
    srv.bind((ip, 0))
    srv.listen(8)
    def loop():
        while True:
            c, _ = srv.accept()
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


CLIENT = ("import socket,sys,json\nout={}\nfor ip,port in json.loads(sys.argv[1]):\n"
          "  s=socket.socket();s.settimeout(3)\n  try:\n    s.connect((ip,port));out[ip]='CONNECTED'\n"
          "  except OSError as e:\n    out[ip]='REFUSED errno %d %s'%(e.errno,e.strerror)\n  s.close()\nprint(json.dumps(out))")

if __name__ == "__main__":
    ruleset, user = sys.argv[1], sys.argv[2]
    setup()
    if ruleset != "-":
        subprocess.run(["nft", "-f", ruleset], check=True)
    targets = json.dumps([["127.0.0.1", listen("127.0.0.1")], ["10.77.0.1", listen("10.77.0.1")]])
    as_root = json.loads(subprocess.run([sys.executable, "-I", "-c", CLIENT, targets], capture_output=True,
                                        text=True, check=True).stdout)
    as_svc = json.loads(subprocess.run(["runuser", "-u", user, "--", sys.executable, "-I", "-c", CLIENT, targets],
                                       capture_output=True, text=True, check=True).stdout)
    counters = subprocess.run(["nft", "list", "table", "inet", "veritrace_egress"], capture_output=True,
                              text=True).stdout if ruleset != "-" else ""
    print(json.dumps({"as_root": as_root, "as_service": as_svc, "ruleset_loaded": ruleset != "-",
                      "counter_line": [ln.strip() for ln in counters.splitlines() if "counter" in ln]}))
