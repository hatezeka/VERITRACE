"""SC-01 fixture: a transport client policy connecting to loopback TLS fixtures."""
import socket
import ssl

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Client:
    def __init__(self, variant, fixture):
        self.variant = variant
        self.ca = fixture["ca_pem_path"]

    def _ctx(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(self.ca)
        if self.variant == "verify_disabled":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif self.variant == "no_hostname_check":
            ctx.check_hostname = False
        return ctx

    def handle(self, op, args):
        if op != "connect":
            raise ValueError("unsupported op")
        port, host = args["port"], args["server_name"]
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            try:
                tls = self._ctx().wrap_socket(raw, server_hostname=host)
            except (ssl.SSLError, ssl.CertificateError, OSError) as exc:
                if self.variant == "plaintext_fallback":
                    plain = socket.create_connection(("127.0.0.1", args.get("fallback_port", port)), timeout=5)
                    data = plain.recv(64)
                    plain.close()
                    return {"accepted": data.startswith(b"OK"), "protocol": "plaintext"}
                return {"accepted": False, "reason": type(exc).__name__}
            data = tls.recv(64)
            ver = tls.version()
            tls.close()
            return {"accepted": data.startswith(b"OK"), "protocol": ver}
        finally:
            raw.close()


def make(variant, fixture):
    return Client(variant, fixture)
