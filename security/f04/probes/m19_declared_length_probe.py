"""M19 scope probe (observation only): does removing the early Content-Length check change behaviour?

Starts the product app (from argv[1]) on a loopback port and sends two raw HTTP requests to /api/v1/auth/login:
  A. honest oversize body: Content-Length 20000 and 20000 bytes sent;
  B. declared oversize, short body: Content-Length 2000000 but only 10 bytes sent, connection kept open.
Records status line and seconds to first response byte (3 s read timeout). No credentials are used.
"""
import json, socket, sys, threading, time
sys.path.insert(0, sys.argv[1] + "/src"); sys.path.insert(0, sys.argv[1] + "/lab")
import uvicorn
from veritrace.config import Settings
from veritrace.api import create_app
port = int(sys.argv[2])
s = Settings(db_port=55432, db_name="veritrace_test", db_app_password="unused-for-this-probe", data_dir=sys.argv[3],
             worker_enabled=False, bind_port=port)
srv = uvicorn.Server(uvicorn.Config(create_app(s), host="127.0.0.1", port=port, log_config=None))
threading.Thread(target=srv.run, daemon=True).start()
while not srv.started: time.sleep(0.05)

def send(declared, body):
    c = socket.create_connection(("127.0.0.1", port)); c.settimeout(3)
    c.sendall(b"POST /api/v1/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
              + f"Content-Length: {declared}\r\n\r\n".encode() + body)
    t0 = time.time()
    try:
        data = c.recv(200); return {"status_line": data.split(b"\r\n")[0].decode(), "seconds": round(time.time() - t0, 2)}
    except socket.timeout:
        return {"status_line": "NO_RESPONSE_WITHIN_3S", "seconds": 3.0}
    finally:
        c.close()
out = {"A_honest_oversize": send(20000, b"{" + b" " * 19998 + b"}"),
       "B_declared_oversize_short_body": send(2000000, b'{"a":1}   ')}
srv.should_exit = True
print(json.dumps(out))
