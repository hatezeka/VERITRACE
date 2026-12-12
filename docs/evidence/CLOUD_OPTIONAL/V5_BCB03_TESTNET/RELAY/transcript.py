import sys, time
sys.path.insert(0, ".")
import test_receipt_relay as T, receipt_relay as RR
T.SCALE = 0.5                      # DeployAsync's 2 s sleeps -> 1 s; the chain mines 5 s after the send
for label, via_relay in (("before: Registry call sequence straight to the slow chain", False),
                         ("after:  the same sequence through the loopback receipt relay", True)):
    c = T.SlowChain(mine_after=5.0); url = c.serve()
    target, r = url, None
    if via_relay:
        r = RR.Relay(url, hold=60, interval=0.5); target = r.serve()
    t0 = time.monotonic()
    try:
        out = "contract " + T.deploy_like_registry(target)
    except AttributeError as e:
        out = "ERROR " + str(e)
    print(f"{label}\n  -> {out} after {time.monotonic()-t0:.1f} s; eth_sendRawTransaction sent {c.calls.count('eth_sendRawTransaction')} time(s)")
    if r: print("  relay log:", [{k: v for k, v in x.items() if k != 'at'} for x in r.records]); r.stop()
    c.httpd.shutdown()
