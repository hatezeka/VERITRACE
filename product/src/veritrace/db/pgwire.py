"""Minimal PostgreSQL frontend/backend protocol v3 client (laboratory driver).

MEC03 substitution: the approved stack names psycopg via SQLAlchemy, neither of which
can be installed in this workspace. This module implements only what VERITRACE needs:

* startup over TCP or a Unix socket; trust, cleartext-refused, and SCRAM-SHA-256 auth
  (MD5 is refused deliberately);
* the extended query protocol with server-side parameter binding (no client-side
  string interpolation, so SQL injection through parameters is structurally excluded);
* the simple query protocol only for trusted multi-statement migration files;
* typed decoding of the result types the schema uses;
* SQLSTATE-bearing errors and transaction status tracking.

It is intentionally small so it can be replaced by psycopg 3 behind ``veritrace.db.pool``
once locked dependencies can be installed. It is not a general-purpose driver.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import hashlib
import hmac
import json
import os
import socket
import struct
import uuid
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

PROTOCOL_V3 = 196608
_TEXT, _BINARY = 0, 1


class DatabaseError(Exception):
    """Server-reported error. ``sqlstate`` carries the five-character SQLSTATE."""

    def __init__(self, fields: dict[str, str]):
        self.fields = fields
        self.sqlstate = fields.get("C", "XX000")
        self.severity = fields.get("V", fields.get("S", "ERROR"))
        super().__init__(f"{self.sqlstate}: {fields.get('M', 'database error')}")


class InterfaceError(Exception):
    """Client-side protocol or connection failure."""


class UniqueViolation(DatabaseError):
    pass


class SerializationFailure(DatabaseError):
    pass


class InsufficientPrivilege(DatabaseError):
    pass


_SQLSTATE_CLASSES = {"23505": UniqueViolation, "40001": SerializationFailure, "40P01": SerializationFailure,
                     "42501": InsufficientPrivilege}


def _error_from(fields: dict[str, str]) -> DatabaseError:
    return _SQLSTATE_CLASSES.get(fields.get("C", ""), DatabaseError)(fields)


@dataclass
class Result:
    columns: list[str]
    rows: list[tuple]
    command: str

    @property
    def rowcount(self) -> int:
        parts = self.command.split()
        return int(parts[-1]) if parts and parts[-1].isdigit() else len(self.rows)

    def dicts(self) -> list[dict[str, Any]]:
        return [dict(zip(self.columns, r)) for r in self.rows]

    def one(self) -> dict[str, Any] | None:
        return dict(zip(self.columns, self.rows[0])) if self.rows else None


# ---------------------------------------------------------------- type codec
def _decode_bytea(text: str) -> bytes:
    if text.startswith("\\x"):
        return bytes.fromhex(text[2:])
    raise InterfaceError("only hex bytea output is supported (set bytea_output=hex)")


def _decode_timestamp(text: str) -> dt.datetime:
    if text in ("infinity", "-infinity"):
        raise InterfaceError("infinite timestamps are not used by VERITRACE")
    return dt.datetime.fromisoformat(text)


_DECODERS = {
    16: lambda t: t == "t",  # bool
    17: _decode_bytea,
    20: int, 21: int, 23: int, 26: int,  # int8, int2, int4, oid
    25: str, 1043: str, 1042: str, 19: str, 18: str,  # text, varchar, bpchar, name, char
    114: json.loads, 3802: json.loads,  # json, jsonb
    700: float, 701: float,
    1700: decimal.Decimal,
    2950: str,  # uuid kept as canonical text
    1114: _decode_timestamp, 1184: _decode_timestamp,
    1082: dt.date.fromisoformat,
    1009: None, 1015: None,  # text[] / varchar[] handled below
}


def _decode_text_array(text: str) -> list[str | None]:
    # PostgreSQL array literal for one-dimensional text arrays.
    if text == "{}":
        return []
    if not (text.startswith("{") and text.endswith("}")):
        raise InterfaceError("unsupported array literal")
    out: list[str | None] = []
    body, i, n = text[1:-1], 0, len(text) - 2
    while i < n:
        if body[i] == '"':
            i += 1
            buf = []
            while body[i] != '"':
                if body[i] == "\\":
                    i += 1
                buf.append(body[i])
                i += 1
            out.append("".join(buf))
            i += 1
        else:
            j = body.find(",", i)
            j = n if j == -1 else j
            token = body[i:j]
            out.append(None if token == "NULL" else token)
            i = j
        i += 1  # skip comma
    return out


def _decode(oid: int, raw: bytes | None) -> Any:
    if raw is None:
        return None
    text = raw.decode("utf-8")
    if oid in (1009, 1015):
        return _decode_text_array(text)
    dec = _DECODERS.get(oid)
    return dec(text) if dec else text


def _encode(value: Any) -> tuple[int, bytes | None]:
    """Return (format, bytes) for one bind parameter."""
    if value is None:
        return _TEXT, None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _BINARY, bytes(value)
    if value is True:
        return _TEXT, b"t"
    if value is False:
        return _TEXT, b"f"
    if isinstance(value, (int, float, decimal.Decimal)):
        return _TEXT, str(value).encode()
    if isinstance(value, str):
        if "\x00" in value:
            raise InterfaceError("NUL characters are not permitted in text parameters")
        return _TEXT, value.encode("utf-8")
    if isinstance(value, uuid.UUID):
        return _TEXT, str(value).encode()
    if isinstance(value, (dt.datetime, dt.date)):
        return _TEXT, value.isoformat().encode()
    if isinstance(value, (dict, list)):
        return _TEXT, json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if isinstance(value, (tuple, set, frozenset)):
        items = []
        for item in value:
            if item is None:
                items.append("NULL")
                continue
            s = str(item).replace("\\", "\\\\").replace('"', '\\"')
            items.append(f'"{s}"')
        return _TEXT, ("{" + ",".join(items) + "}").encode("utf-8")
    raise InterfaceError(f"unsupported parameter type {type(value).__name__}")


# ---------------------------------------------------------------- SCRAM
def _scram_client_final(password: str, client_nonce: str, client_first_bare: str, server_first: str):
    attrs = dict(part.split("=", 1) for part in server_first.split(","))
    nonce, salt, iterations = attrs["r"], base64.b64decode(attrs["s"]), int(attrs["i"])
    if not nonce.startswith(client_nonce) or iterations < 4096:
        raise InterfaceError("SCRAM server-first message rejected")
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    final_no_proof = f"c=biws,r={nonce}"
    auth_message = f"{client_first_bare},{server_first},{final_no_proof}".encode()
    signature = hmac.new(stored_key, auth_message, hashlib.sha256).digest()
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    expected_server_sig = hmac.new(server_key, auth_message, hashlib.sha256).digest()
    return f"{final_no_proof},p={base64.b64encode(proof).decode()}", expected_server_sig


# ---------------------------------------------------------------- connection
class Connection:
    def __init__(self, *, host: str, port: int, user: str, database: str, password: str | None = None,
                 timeout: float = 30.0, application_name: str = "veritrace"):
        self.user = user
        self._buf = b""
        self.tx_status = "I"
        self.closed = False
        self.parameters: dict[str, str] = {}
        if host.startswith("/"):
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.settimeout(timeout)
            self._sock.connect(os.path.join(host, f".s.PGSQL.{port}"))
        else:
            self._sock = socket.create_connection((host, port), timeout=timeout)
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        params = {"user": user, "database": database, "application_name": application_name,
                  "client_encoding": "UTF8", "TimeZone": "UTC", "DateStyle": "ISO", "bytea_output": "hex"}
        body = struct.pack("!i", PROTOCOL_V3) + b"".join(
            k.encode() + b"\x00" + v.encode() + b"\x00" for k, v in params.items()) + b"\x00"
        self._sock.sendall(struct.pack("!i", len(body) + 4) + body)
        self._authenticate(password)

    # -- low level
    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                self.closed = True
                raise InterfaceError("server closed the connection")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _read_message(self) -> tuple[bytes, bytes]:
        header = self._recv_exact(5)
        kind, length = header[:1], struct.unpack("!i", header[1:])[0]
        return kind, self._recv_exact(length - 4)

    def _send(self, kind: bytes, payload: bytes = b"") -> None:
        self._sock.sendall(kind + struct.pack("!i", len(payload) + 4) + payload)

    @staticmethod
    def _fields(payload: bytes) -> dict[str, str]:
        fields: dict[str, str] = {}
        for part in payload.split(b"\x00"):
            if part:
                fields[chr(part[0])] = part[1:].decode("utf-8", "replace")
        return fields

    def _authenticate(self, password: str | None) -> None:
        client_nonce = client_first_bare = expected_server_sig = None
        while True:
            kind, payload = self._read_message()
            if kind == b"R":
                code = struct.unpack("!i", payload[:4])[0]
                if code == 0:
                    continue
                if code == 10:  # SASL
                    mechs = [m.decode() for m in payload[4:].split(b"\x00") if m]
                    if "SCRAM-SHA-256" not in mechs or password is None:
                        raise InterfaceError("server requires an unsupported SASL mechanism or a password")
                    client_nonce = base64.b64encode(os.urandom(18)).decode()
                    client_first_bare = f"n=,r={client_nonce}"
                    first = ("n,," + client_first_bare).encode()
                    self._send(b"p", b"SCRAM-SHA-256\x00" + struct.pack("!i", len(first)) + first)
                elif code == 11:
                    final, expected_server_sig = _scram_client_final(
                        password or "", client_nonce or "", client_first_bare or "", payload[4:].decode())
                    self._send(b"p", final.encode())
                elif code == 12:
                    attrs = dict(p.split("=", 1) for p in payload[4:].decode().split(","))
                    if not hmac.compare_digest(base64.b64decode(attrs.get("v", "")), expected_server_sig or b""):
                        raise InterfaceError("SCRAM server signature mismatch")
                else:
                    raise InterfaceError(f"authentication method {code} is refused by the VERITRACE driver")
            elif kind == b"E":
                raise _error_from(self._fields(payload))
            elif kind == b"S":
                k, v, _ = payload.split(b"\x00", 2)
                self.parameters[k.decode()] = v.decode()
            elif kind == b"K":
                continue
            elif kind == b"Z":
                self.tx_status = chr(payload[0])
                return

    def _drain_until_ready(self, first_error: DatabaseError | None = None) -> None:
        error = first_error
        while True:
            kind, payload = self._read_message()
            if kind == b"E" and error is None:
                error = _error_from(self._fields(payload))
            elif kind == b"Z":
                self.tx_status = chr(payload[0])
                break
        if error is not None:
            raise error

    # -- public API
    def execute(self, sql: str, params: Sequence[Any] = ()) -> Result:
        """Execute one statement with bound parameters ($1, $2, ...)."""
        if self.closed:
            raise InterfaceError("connection is closed")
        encoded = [_encode(p) for p in params]
        parse = b"\x00" + sql.encode("utf-8") + b"\x00" + struct.pack("!h", 0)
        bind = b"\x00\x00" + struct.pack("!h", len(encoded)) + b"".join(struct.pack("!h", f) for f, _ in encoded)
        bind += struct.pack("!h", len(encoded))
        for _, data in encoded:
            bind += struct.pack("!i", -1) if data is None else struct.pack("!i", len(data)) + data
        bind += struct.pack("!hh", 1, _TEXT)
        msg = b""
        for kind, payload in ((b"P", parse), (b"B", bind), (b"D", b"P\x00"), (b"E", b"\x00" + struct.pack("!i", 0)),
                              (b"S", b"")):
            msg += kind + struct.pack("!i", len(payload) + 4) + payload
        try:
            self._sock.sendall(msg)
        except OSError as e:
            self.closed = True
            raise InterfaceError(f"send failed: {e}") from e
        columns: list[str] = []
        oids: list[int] = []
        rows: list[tuple] = []
        command = ""
        error: DatabaseError | None = None
        while True:
            kind, payload = self._read_message()
            if kind == b"T":
                count = struct.unpack("!h", payload[:2])[0]
                pos = 2
                for _ in range(count):
                    end = payload.index(b"\x00", pos)
                    columns.append(payload[pos:end].decode())
                    pos = end + 1
                    oids.append(struct.unpack("!i", payload[pos + 6:pos + 10])[0])
                    pos += 18
            elif kind == b"D":
                count = struct.unpack("!h", payload[:2])[0]
                pos, values = 2, []
                for i in range(count):
                    size = struct.unpack("!i", payload[pos:pos + 4])[0]
                    pos += 4
                    if size == -1:
                        values.append(None)
                    else:
                        values.append(_decode(oids[i], payload[pos:pos + size]))
                        pos += size
                rows.append(tuple(values))
            elif kind == b"C":
                command = payload.rstrip(b"\x00").decode()
            elif kind == b"E":
                error = error or _error_from(self._fields(payload))
            elif kind == b"Z":
                self.tx_status = chr(payload[0])
                break
        if error is not None:
            raise error
        return Result(columns, rows, command)

    def execute_script(self, sql: str) -> None:
        """Run trusted multi-statement SQL (migrations only) via the simple query protocol."""
        self._send(b"Q", sql.encode("utf-8") + b"\x00")
        error = None
        while True:
            kind, payload = self._read_message()
            if kind == b"E" and error is None:
                error = _error_from(self._fields(payload))
            elif kind == b"Z":
                self.tx_status = chr(payload[0])
                break
        if error is not None:
            raise error

    def close(self) -> None:
        if not self.closed:
            try:
                self._send(b"X")
            except OSError:
                pass
            self._sock.close()
            self.closed = True


def connect(**kwargs: Any) -> Connection:
    return Connection(**kwargs)


def iter_rows(result: Result) -> Iterable[dict[str, Any]]:
    return (dict(zip(result.columns, r)) for r in result.rows)
