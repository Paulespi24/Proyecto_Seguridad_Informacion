"""
db.py - Acceso a la base de datos (SQLite, relacional).

Regla de oro de este archivo: TODAS las consultas usan parámetros (?)
y nunca se arma SQL concatenando texto del usuario. Así se evita la
inyección SQL (OWASP A03 - Injection).
"""
import sqlite3
import os
from flask import g, current_app
from werkzeug.security import generate_password_hash

ESQUEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username          TEXT    NOT NULL UNIQUE,
    nombre            TEXT    NOT NULL,
    email             TEXT    NOT NULL UNIQUE,
    password_hash     TEXT    NOT NULL,
    rol               TEXT    NOT NULL CHECK (rol IN ('admin', 'auditor', 'usuario')),
    activo            INTEGER NOT NULL DEFAULT 1,
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta   TEXT,
    token_sesion      TEXT,
    ultimo_acceso     TEXT,
    creado_en         TEXT    NOT NULL DEFAULT (datetime('now', 'localtime'))
);

CREATE TABLE IF NOT EXISTS notas (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    titulo     TEXT    NOT NULL,
    contenido  TEXT    NOT NULL,
    creado_en  TEXT    NOT NULL DEFAULT (datetime('now', 'localtime'))
);

CREATE TABLE IF NOT EXISTS eventos (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    fecha     TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    usuario   TEXT,
    ip        TEXT,
    accion    TEXT NOT NULL,
    resultado TEXT NOT NULL,
    detalle   TEXT
);
"""

# Usuarios de demostración (uno por cada rol)
USUARIOS_DEMO = [
    ("admin",   "Administrador del Sistema", "admin@demo.local",   "Admin#2026",   "admin"),
    ("auditor", "Auditor de Seguridad",      "auditor@demo.local", "Auditor#2026", "auditor"),
    ("usuario", "Usuario Común",             "usuario@demo.local", "Usuario#2026", "usuario"),
]


def obtener_db():
    """Devuelve una conexión por petición (se guarda en g)."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row          # filas accesibles como diccionario
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def cerrar_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def inicializar_db(app):
    """Crea las tablas y los usuarios demo si la base está vacía."""
    ruta = app.config["DATABASE"]
    os.makedirs(os.path.dirname(ruta) or ".", exist_ok=True)
    con = sqlite3.connect(ruta)
    con.executescript(ESQUEMA)
    total = con.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
    if total == 0:
        for username, nombre, email, clave, rol in USUARIOS_DEMO:
            con.execute(
                "INSERT INTO usuarios (username, nombre, email, password_hash, rol) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, nombre, email, generate_password_hash(clave), rol),
            )
        con.execute(
            "INSERT INTO notas (usuario_id, titulo, contenido) VALUES (?, ?, ?)",
            (3, "Nota privada de ejemplo", "Solo el dueño de esta nota puede verla."),
        )
    con.commit()
    con.close()


# ---------------------------------------------------------------- consultas
def consultar(sql, parametros=(), uno=False):
    cur = obtener_db().execute(sql, parametros)
    filas = cur.fetchall()
    cur.close()
    return (filas[0] if filas else None) if uno else filas


def ejecutar(sql, parametros=()):
    db = obtener_db()
    cur = db.execute(sql, parametros)
    db.commit()
    return cur.lastrowid
