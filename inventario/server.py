import http.server
import sqlite3
import urllib.parse
import json
import hashlib
import secrets
import os
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "inventario.db"
SPA_PATH = Path(__file__).parent / "index.html"


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            token TEXT UNIQUE NOT NULL,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS productos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            nombre TEXT NOT NULL,
            descripcion TEXT DEFAULT '',
            categoria TEXT DEFAULT 'General',
            cantidad INTEGER DEFAULT 0,
            precio REAL DEFAULT 0.0,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS movimientos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            producto_id INTEGER NOT NULL,
            tipo TEXT NOT NULL,
            cantidad INTEGER NOT NULL,
            motivo TEXT DEFAULT '',
            fecha TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE,
            FOREIGN KEY (producto_id) REFERENCES productos(id) ON DELETE CASCADE
        );
    """)

    for table in ["productos", "movimientos"]:
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN usuario_id INTEGER NOT NULL DEFAULT 0 REFERENCES usuarios(id)")
        except sqlite3.OperationalError:
            pass

    conn.commit()
    conn.close()


def hash_password(password):
    salt = "inventario2024"
    return hashlib.sha256((salt + password).encode()).hexdigest()


def generate_token():
    return secrets.token_hex(32)


def json_response(data, status=200):
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return (status, "application/json", body)


def error_response(msg, status=400):
    return json_response({"error": msg}, status)


class InventoryHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {args[0]} {args[1]} {args[2]}")

    def _send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def _parse_query(self):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))

    def _send_file(self, path):
        try:
            with open(path, "rb") as f:
                data = f.read()
            ext = path.suffix.lower()
            types = {
                ".html": "text/html; charset=utf-8",
                ".js": "application/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".png": "image/png",
                ".svg": "image/svg+xml",
                ".ico": "image/x-icon",
            }
            self._send(200, types.get(ext, "application/octet-stream"), data)
        except FileNotFoundError:
            self._send(404, "text/plain", b"Not Found")

    def _get_auth_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:]
        conn = get_db()
        row = conn.execute(
            "SELECT usuario_id FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        conn.close()
        return row["usuario_id"] if row else None

    def _require_auth(self):
        uid = self._get_auth_user()
        if uid is None:
            self._send(*error_response("No autenticado", 401))
        return uid

    def _username_exists(self, username):
        conn = get_db()
        row = conn.execute("SELECT id FROM usuarios WHERE username = ?", (username,)).fetchone()
        conn.close()
        return row is not None

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = self._parse_query()

        if path == "/":
            return self._send_file(SPA_PATH)
        if path == "/api/me":
            return self._api_me()
        if path == "/api/dashboard":
            return self._api_dashboard()
        if path == "/api/productos":
            return self._api_listar_productos(qs)
        if path == "/api/categorias":
            return self._api_categorias()
        if path.startswith("/api/productos/") and path.endswith("/editar"):
            pid = path.split("/")[3]
            return self._api_get_producto(pid)
        if path == "/api/movimientos":
            return self._api_listar_movimientos(qs)
        if path == "/api/productos-dropdown":
            return self._api_productos_dropdown()
        if path == "/api/logout":
            return self._api_logout()
        self._send(404, "text/plain", b"Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        body = self._read_body()

        if path == "/api/register":
            return self._api_register(body)
        if path == "/api/login":
            return self._api_login(body)
        if path == "/api/productos":
            return self._api_crear_producto(body)
        if path == "/api/movimientos":
            return self._api_crear_movimiento(body)
        if path.startswith("/api/productos/") and path.endswith("/eliminar"):
            pid = path.split("/")[3]
            return self._api_eliminar_producto(pid)
        self._send(404, "text/plain", b"Not Found")

    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        body = self._read_body()
        if path.startswith("/api/productos/"):
            pid = path.split("/")[3]
            return self._api_actualizar_producto(pid, body)
        self._send(404, "text/plain", b"Not Found")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def _api_register(self, body):
        username = body.get("username", "").strip()
        password = body.get("password", "")
        if not username or len(username) < 3:
            self._send(*error_response("Usuario debe tener al menos 3 caracteres"))
            return
        if len(password) < 4:
            self._send(*error_response("Contraseña debe tener al menos 4 caracteres"))
            return
        if self._username_exists(username):
            self._send(*error_response("El usuario ya existe"))
            return

        conn = get_db()
        cur = conn.execute(
            "INSERT INTO usuarios (username, password_hash) VALUES (?, ?)",
            (username, hash_password(password)),
        )
        conn.commit()
        uid = cur.lastrowid
        token = generate_token()
        conn.execute("INSERT INTO sessions (usuario_id, token) VALUES (?, ?)", (uid, token))
        conn.commit()
        conn.close()
        self._send(201, "application/json", json.dumps({
            "token": token, "user": {"id": uid, "username": username}
        }, ensure_ascii=False).encode())

    def _api_login(self, body):
        username = body.get("username", "").strip()
        password = body.get("password", "")
        conn = get_db()
        row = conn.execute(
            "SELECT id, username FROM usuarios WHERE username = ? AND password_hash = ?",
            (username, hash_password(password)),
        ).fetchone()
        if not row:
            conn.close()
            self._send(*error_response("Usuario o contraseña incorrectos", 401))
            return
        token = generate_token()
        conn.execute("INSERT INTO sessions (usuario_id, token) VALUES (?, ?)", (row["id"], token))
        conn.commit()
        conn.close()
        self._send(200, "application/json", json.dumps({
            "token": token, "user": {"id": row["id"], "username": row["username"]}
        }, ensure_ascii=False).encode())

    def _api_me(self):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        row = conn.execute("SELECT id, username, created_at FROM usuarios WHERE id=?", (uid,)).fetchone()
        conn.close()
        if not row:
            self._send(*error_response("Usuario no encontrado", 404))
            return
        self._send(200, "application/json", json.dumps(dict(row), ensure_ascii=False).encode())

    def _api_logout(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
            conn = get_db()
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            conn.close()
        self._send(200, "application/json", b'{"ok":true}')

    def _api_dashboard(self):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        total_p = conn.execute("SELECT COUNT(*) as c FROM productos WHERE usuario_id=?", (uid,)).fetchone()["c"]
        stock = conn.execute("SELECT COALESCE(SUM(cantidad),0) as s FROM productos WHERE usuario_id=?", (uid,)).fetchone()["s"]
        valor = conn.execute("SELECT COALESCE(SUM(cantidad*precio),0) as v FROM productos WHERE usuario_id=?", (uid,)).fetchone()["v"]
        bajo = conn.execute("SELECT COUNT(*) as c FROM productos WHERE usuario_id=? AND cantidad < 10", (uid,)).fetchone()["c"]
        movs = conn.execute("""
            SELECT m.*, p.nombre as producto_nombre
            FROM movimientos m JOIN productos p ON m.producto_id = p.id
            WHERE m.usuario_id=? ORDER BY m.fecha DESC LIMIT 10
        """, (uid,)).fetchall()
        conn.close()
        self._send(*json_response({
            "total_productos": total_p,
            "total_stock": stock,
            "total_valor": round(valor, 2),
            "bajo_stock": bajo,
            "movimientos": [dict(r) for r in movs],
        }))

    def _api_listar_productos(self, qs):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        search = qs.get("search", "")
        categoria = qs.get("categoria", "")
        sql = "SELECT * FROM productos WHERE usuario_id=?"
        params = [uid]
        if search:
            sql += " AND nombre LIKE ?"
            params.append(f"%{search}%")
        if categoria:
            sql += " AND categoria = ?"
            params.append(categoria)
        sql += " ORDER BY nombre"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        conn.close()
        self._send(*json_response(rows))

    def _api_categorias(self):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        rows = [r["categoria"] for r in conn.execute(
            "SELECT DISTINCT categoria FROM productos WHERE usuario_id=? ORDER BY categoria", (uid,)
        ).fetchall()]
        conn.close()
        self._send(*json_response(rows))

    def _api_get_producto(self, pid):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        row = conn.execute("SELECT * FROM productos WHERE id=? AND usuario_id=?", (pid, uid)).fetchone()
        conn.close()
        if not row:
            self._send(*error_response("Producto no encontrado", 404))
        else:
            self._send(*json_response(dict(row)))

    def _api_crear_producto(self, body):
        uid = self._require_auth()
        if uid is None:
            return
        nombre = body.get("nombre", "").strip()
        if not nombre:
            self._send(*error_response("El nombre es obligatorio"))
            return
        conn = get_db()
        cur = conn.execute(
            "INSERT INTO productos (usuario_id, nombre, descripcion, categoria, cantidad, precio) VALUES (?,?,?,?,?,?)",
            (uid, nombre, body.get("descripcion", ""), body.get("categoria", "General"),
             int(body.get("cantidad", 0)), float(body.get("precio", 0.0))),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM productos WHERE id=?", (cur.lastrowid,)).fetchone()
        conn.close()
        self._send(201, "application/json", json.dumps(dict(row), ensure_ascii=False).encode())

    def _api_actualizar_producto(self, pid, body):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        row = conn.execute("SELECT * FROM productos WHERE id=? AND usuario_id=?", (pid, uid)).fetchone()
        if not row:
            conn.close()
            self._send(*error_response("Producto no encontrado", 404))
            return
        nombre = body.get("nombre", row["nombre"]).strip() or row["nombre"]
        conn.execute(
            "UPDATE productos SET nombre=?, descripcion=?, categoria=?, cantidad=?, precio=?, updated_at=datetime('now') WHERE id=? AND usuario_id=?",
            (nombre, body.get("descripcion", row["descripcion"]),
             body.get("categoria", row["categoria"]),
             int(body.get("cantidad", row["cantidad"])),
             float(body.get("precio", row["precio"])), pid, uid),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM productos WHERE id=?", (pid,)).fetchone()
        conn.close()
        self._send(*json_response(dict(row)))

    def _api_eliminar_producto(self, pid):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        conn.execute("DELETE FROM movimientos WHERE producto_id=? AND usuario_id=?", (pid, uid))
        conn.execute("DELETE FROM productos WHERE id=? AND usuario_id=?", (pid, uid))
        conn.commit()
        conn.close()
        self._send(200, "application/json", json.dumps({"ok": True}).encode())

    def _api_productos_dropdown(self):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        rows = [dict(r) for r in conn.execute(
            "SELECT id, nombre, cantidad FROM productos WHERE usuario_id=? ORDER BY nombre", (uid,)
        ).fetchall()]
        conn.close()
        self._send(200, "application/json", json.dumps(rows, ensure_ascii=False).encode())

    def _api_listar_movimientos(self, qs):
        uid = self._require_auth()
        if uid is None:
            return
        conn = get_db()
        pid = qs.get("producto_id", "")
        if pid:
            rows = conn.execute("""
                SELECT m.*, p.nombre as producto_nombre
                FROM movimientos m JOIN productos p ON m.producto_id = p.id
                WHERE m.usuario_id=? AND m.producto_id=? ORDER BY m.fecha DESC
            """, (uid, pid)).fetchall()
        else:
            rows = conn.execute("""
                SELECT m.*, p.nombre as producto_nombre
                FROM movimientos m JOIN productos p ON m.producto_id = p.id
                WHERE m.usuario_id=? ORDER BY m.fecha DESC
            """, (uid,)).fetchall()
        conn.close()
        self._send(200, "application/json", json.dumps([dict(r) for r in rows], ensure_ascii=False).encode())

    def _api_crear_movimiento(self, body):
        uid = self._require_auth()
        if uid is None:
            return
        pid = int(body.get("producto_id", 0))
        tipo = body.get("tipo", "entrada")
        cantidad = int(body.get("cantidad", 1))
        motivo = body.get("motivo", "")
        conn = get_db()
        producto = conn.execute("SELECT * FROM productos WHERE id=? AND usuario_id=?", (pid, uid)).fetchone()
        if not producto:
            conn.close()
            self._send(*error_response("Producto no encontrado", 404))
            return
        if cantidad <= 0:
            conn.close()
            self._send(*error_response("La cantidad debe ser mayor a 0"))
            return
        if tipo == "salida" and producto["cantidad"] < cantidad:
            conn.close()
            self._send(*error_response("Stock insuficiente"))
            return
        conn.execute(
            "INSERT INTO movimientos (usuario_id, producto_id, tipo, cantidad, motivo) VALUES (?,?,?,?,?)",
            (uid, pid, tipo, cantidad, motivo),
        )
        delta = cantidad if tipo == "entrada" else -cantidad
        conn.execute(
            "UPDATE productos SET cantidad = cantidad + ?, updated_at = datetime('now') WHERE id = ? AND usuario_id = ?",
            (delta, pid, uid),
        )
        conn.commit()
        conn.close()
        self._send(201, "application/json", json.dumps({"ok": True}).encode())


def main():
    init_db()
    port = int(os.environ.get("PORT", 8000))
    server = http.server.HTTPServer(("0.0.0.0", port), InventoryHandler)
    import socket
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    print(f"  SISTEMA DE INVENTARIO")
    print(f"  Local:  http://localhost:{port}")
    if not os.environ.get("PORT"):
        print(f"  Red:    http://{local_ip}:{port}")
    print(f"  Ctrl+C para detener")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDetenido.")
        server.server_close()


if __name__ == "__main__":
    main()
