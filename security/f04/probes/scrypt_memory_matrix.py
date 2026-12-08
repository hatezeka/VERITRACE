import sys, threading
sys.path.insert(0, sys.argv[1] + "/src")
from veritrace import identity as i
n = int(sys.argv[2])
hwm = lambda: int([l for l in open('/proc/self/status') if l.startswith('VmHWM')][0].split()[1])
e = i.hash_password('probe-password-0123')
m1 = hwm()
f = getattr(i, '_bounded_verify', i.verify_password)
ts = [threading.Thread(target=f, args=('probe-password-0123', e)) for _ in range(n)]
[t.start() for t in ts]; [t.join() for t in ts]
print(f"threads={n} bound={getattr(getattr(i,'_HASH_SLOTS',None),'_value',None)} growth_MiB={(hwm()-m1)/1024:.0f}")
