import base64
import csv
import hashlib
import hmac
import html
import io
import json
import os
import sqlite3
import time
from contextlib import closing
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


DATABASE_PATH = os.environ.get("AUDIT_DATABASE_PATH", "/data/audit.sqlite3")
INGEST_TOKEN = os.environ.get("AUDIT_INGEST_TOKEN", "")
ADMIN_PASSWORD = os.environ.get("AUDIT_ADMIN_PASSWORD", "")
RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "180"))
MAX_BODY_BYTES = 64 * 1024
VALID_KINDS = {"conn", "file", "alarm"}
AUTH_LABELS = {
    1: "Consenso esplicito",
    2: "Password temporanea",
    3: "Password permanente",
    4: "Inversione sessione",
}
TYPE_LABELS = {
    0: "Desktop remoto",
    1: "Trasferimento file",
    2: "Port forwarding",
    3: "Visualizzazione telecamera",
    4: "Terminale",
}


def now_epoch():
    return int(time.time())


def parse_file_info(payload):
    info = payload.get("info", {})
    if isinstance(info, str):
        try:
            info = json.loads(info)
        except json.JSONDecodeError:
            info = {}
    return info if isinstance(info, dict) else {}


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalized_event(kind, payload):
    peer = payload.get("peer", ["", ""])
    if not isinstance(peer, list) or len(peer) < 2:
        peer = ["", ""]
    info = parse_file_info(payload) if kind == "file" else {}
    stored_payload = payload
    if kind == "file":
        stored_payload = {
            "nonce": payload.get("nonce", ""),
            "id": payload.get("id", ""),
            "uuid": payload.get("uuid", ""),
            "conn_id": payload.get("conn_id", ""),
            "peer_id": payload.get("peer_id", ""),
            "type": payload.get("type"),
            "info": {
                "ip": info.get("ip", ""),
                "name": info.get("name", ""),
                "num": max(0, safe_int(info.get("num"))),
                "total_bytes": max(0, safe_int(info.get("total_bytes"))),
            },
        }
    return {
        "received_at": now_epoch(),
        "kind": kind,
        "nonce": str(payload.get("nonce", "")),
        "controlled_id": str(payload.get("id", "")),
        "device_uuid": str(payload.get("uuid", "")),
        "conn_id": str(payload.get("conn_id", "")),
        "session_id": str(payload.get("session_id", "")),
        "action": str(payload.get("action", "")),
        "peer_id": str(payload.get("peer_id", peer[0])),
        "peer_name": str(peer[1]),
        "source_ip": str(payload.get("ip", info.get("ip", ""))),
        "event_type": safe_int(payload.get("type"), None),
        "primary_auth": safe_int(payload.get("primary_auth"), None),
        "file_count": max(0, safe_int(info.get("num"))),
        "total_bytes": max(0, safe_int(info.get("total_bytes"))),
        "payload_json": json.dumps(
            stored_payload, separators=(",", ":"), ensure_ascii=False
        ),
    }


class AuditDatabase:
    def __init__(self, path):
        self.path = path

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    def initialize(self):
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with closing(self.connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    controlled_id TEXT NOT NULL,
                    device_uuid TEXT NOT NULL,
                    conn_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    peer_id TEXT NOT NULL,
                    peer_name TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    event_type INTEGER,
                    primary_auth INTEGER,
                    file_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_time ON events(received_at DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_connection "
                "ON events(device_uuid, conn_id, received_at)"
            )
            connection.commit()

    def insert(self, event):
        columns = ",".join(event.keys())
        placeholders = ",".join("?" for _ in event)
        try:
            with closing(self.connect()) as connection:
                connection.execute(
                    f"INSERT INTO events ({columns}) VALUES ({placeholders})",
                    tuple(event.values()),
                )
                connection.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def cleanup(self):
        if RETENTION_DAYS <= 0:
            return
        cutoff = now_epoch() - RETENTION_DAYS * 86400
        with closing(self.connect()) as connection:
            connection.execute("DELETE FROM events WHERE received_at < ?", (cutoff,))
            connection.commit()

    def recent_events(self, limit=5000):
        with closing(self.connect()) as connection:
            return connection.execute(
                "SELECT * FROM events ORDER BY received_at DESC, event_id DESC LIMIT ?",
                (limit,),
            ).fetchall()


DB = AuditDatabase(DATABASE_PATH)
DB.initialize()
LAST_CLEANUP = 0


def build_sessions(rows):
    sessions = {}
    active = {}
    for row in reversed(rows):
        if row["kind"] != "conn":
            continue
        connection_key = (row["device_uuid"], row["conn_id"])
        if row["action"] == "new" or connection_key not in active:
            key = (row["device_uuid"], row["conn_id"], row["event_id"])
            active[connection_key] = key
        else:
            key = active[connection_key]
        session = sessions.setdefault(
            key,
            {
                "controlled_id": row["controlled_id"],
                "peer_id": "",
                "peer_name": "",
                "source_ip": "",
                "requested_at": None,
                "authorized_at": None,
                "closed_at": None,
                "event_type": None,
                "primary_auth": None,
            },
        )
        if row["action"] == "new":
            session["requested_at"] = row["received_at"]
            session["source_ip"] = row["source_ip"]
        if row["peer_id"] or row["event_type"] is not None:
            session["authorized_at"] = session["authorized_at"] or row["received_at"]
            session["peer_id"] = row["peer_id"] or session["peer_id"]
            session["peer_name"] = row["peer_name"] or session["peer_name"]
            session["event_type"] = row["event_type"]
            session["primary_auth"] = row["primary_auth"]
        if row["action"] == "close":
            session["closed_at"] = row["received_at"]
            active.pop(connection_key, None)
    return sorted(
        sessions.values(),
        key=lambda item: item["requested_at"] or item["authorized_at"] or 0,
        reverse=True,
    )


def format_time(value):
    if not value:
        return "—"
    return time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(value))


def format_duration(session):
    start = session["authorized_at"] or session["requested_at"]
    if not start:
        return "—"
    end = session["closed_at"] or now_epoch()
    seconds = max(0, end - start)
    return f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"


def dashboard_html(rows):
    sessions = build_sessions(rows)
    session_rows = []
    for session in sessions[:500]:
        status = "Rifiutata/non autenticata"
        if session["authorized_at"]:
            status = "Terminata" if session["closed_at"] else "Attiva"
        session_rows.append(
            "<tr>"
            f"<td>{html.escape(format_time(session['requested_at']))}</td>"
            f"<td>{html.escape(session['controlled_id'])}</td>"
            f"<td>{html.escape(session['peer_id'])}</td>"
            f"<td>{html.escape(session['peer_name'])}</td>"
            f"<td>{html.escape(session['source_ip'])}</td>"
            f"<td>{html.escape(TYPE_LABELS.get(session['event_type'], '—'))}</td>"
            f"<td>{html.escape(AUTH_LABELS.get(session['primary_auth'], '—'))}</td>"
            f"<td>{html.escape(status)}</td>"
            f"<td>{html.escape(format_duration(session))}</td>"
            "</tr>"
        )
    file_rows = []
    for row in rows:
        if row["kind"] != "file":
            continue
        file_rows.append(
            "<tr>"
            f"<td>{html.escape(format_time(row['received_at']))}</td>"
            f"<td>{html.escape(row['controlled_id'])}</td>"
            f"<td>{html.escape(row['peer_id'])}</td>"
            f"<td>{row['file_count']}</td>"
            f"<td>{row['total_bytes']}</td>"
            "</tr>"
        )
        if len(file_rows) >= 500:
            break
    return f"""<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Go2QuickSupport Audit</title>
<style>body{{font:14px 'Segoe UI',sans-serif;color:#403d3e;margin:32px;background:#fafafa}}h1{{color:#e51f27}}h2{{margin-top:32px}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{padding:9px;border:1px solid #ddd;text-align:left}}th{{background:#615d5e;color:#fff;position:sticky;top:0}}tr:nth-child(even){{background:#f7f6f5}}a{{color:#e51f27}}.meta{{color:#777}}</style></head>
<body><h1>Go2QuickSupport Audit</h1><p class="meta">Conservazione: {RETENTION_DAYS} giorni · <a href="/export.csv">Esporta CSV</a></p>
<h2>Sessioni</h2><table><thead><tr><th>Richiesta</th><th>Postazione</th><th>ID tecnico</th><th>Nome tecnico</th><th>IP</th><th>Tipo</th><th>Autenticazione</th><th>Stato</th><th>Durata</th></tr></thead><tbody>{''.join(session_rows)}</tbody></table>
<h2>Trasferimenti file</h2><table><thead><tr><th>Data</th><th>Postazione</th><th>ID tecnico</th><th>Numero file</th><th>Byte</th></tr></thead><tbody>{''.join(file_rows)}</tbody></table>
</body></html>"""


class AuditHandler(BaseHTTPRequestHandler):
    server_version = "Go2QuickSupportAudit/1.0"

    def log_message(self, message, *args):
        print(f"{self.address_string()} - {message % args}", flush=True)

    def send_bytes(self, status, body=b"", content_type="text/plain; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def bearer_authorized(self):
        expected = f"Bearer {INGEST_TOKEN}"
        return bool(INGEST_TOKEN) and hmac.compare_digest(
            self.headers.get("Authorization", ""), expected
        )

    def admin_authorized(self):
        value = self.headers.get("Authorization", "")
        if not value.startswith("Basic ") or not ADMIN_PASSWORD:
            return False
        try:
            decoded = base64.b64decode(value[6:], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(decoded, f"admin:{ADMIN_PASSWORD}")

    def require_admin(self):
        if self.admin_authorized():
            return True
        self.send_bytes(
            HTTPStatus.UNAUTHORIZED,
            b"Autenticazione richiesta",
            extra={"WWW-Authenticate": 'Basic realm="Go2QuickSupport Audit"'},
        )
        return False

    def do_POST(self):
        parsed = urlparse(self.path)
        parts = parsed.path.strip("/").split("/")
        if len(parts) != 3 or parts[:2] != ["api", "audit"] or parts[2] not in VALID_KINDS:
            self.send_bytes(HTTPStatus.NOT_FOUND)
            return
        if not self.bearer_authorized():
            self.send_bytes(HTTPStatus.UNAUTHORIZED)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_bytes(HTTPStatus.BAD_REQUEST)
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self.send_bytes(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_bytes(HTTPStatus.BAD_REQUEST)
            return
        if not isinstance(payload, dict) or not payload.get("nonce"):
            self.send_bytes(HTTPStatus.BAD_REQUEST)
            return
        DB.insert(normalized_event(parts[2], payload))
        global LAST_CLEANUP
        if now_epoch() - LAST_CLEANUP > 3600:
            DB.cleanup()
            LAST_CLEANUP = now_epoch()
        self.send_bytes(HTTPStatus.NO_CONTENT)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self.send_bytes(HTTPStatus.OK, b"ok")
            return
        if not self.require_admin():
            return
        rows = DB.recent_events()
        if parsed.path == "/":
            body = dashboard_html(rows).encode("utf-8")
            self.send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
            return
        if parsed.path == "/export.csv":
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(rows[0].keys() if rows else ["received_at", "kind"])
            for row in rows:
                writer.writerow(tuple(row))
            self.send_bytes(
                HTTPStatus.OK,
                output.getvalue().encode("utf-8-sig"),
                "text/csv; charset=utf-8",
                {"Content-Disposition": 'attachment; filename="go2quicksupport-audit.csv"'},
            )
            return
        self.send_bytes(HTTPStatus.NOT_FOUND)


def main():
    if not INGEST_TOKEN or not ADMIN_PASSWORD:
        raise SystemExit("AUDIT_INGEST_TOKEN and AUDIT_ADMIN_PASSWORD are required")
    server = ThreadingHTTPServer(("0.0.0.0", 8080), AuditHandler)
    print("Go2QuickSupport audit collector listening on :8080", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
