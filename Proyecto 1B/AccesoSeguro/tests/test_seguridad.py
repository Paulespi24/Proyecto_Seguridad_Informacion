"""
Pruebas de seguridad de la aplicación Acceso Seguro.

Ejecutar desde la carpeta del proyecto:
    python -m pytest -v tests/
"""
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import crear_app  # noqa: E402


# ---------------------------------------------------------------- utilidades
@pytest.fixture
def app(tmp_path):
    """Cada prueba usa una base de datos nueva y temporal."""
    return crear_app({"TESTING": True, "DATABASE": str(tmp_path / "prueba.db")})


@pytest.fixture
def cliente(app):
    return app.test_client()


def csrf(cliente, ruta="/login"):
    """Lee el token CSRF oculto del formulario (como lo haría el navegador)."""
    html = cliente.get(ruta).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([a-f0-9]+)"', html).group(1)


def iniciar_sesion(cliente, usuario, clave):
    return cliente.post("/login", data={"csrf_token": csrf(cliente), "username": usuario,
                                        "password": clave})


def ultimo_evento(app, accion):
    con = sqlite3.connect(app.config["DATABASE"])
    fila = con.execute("SELECT usuario, resultado, detalle FROM eventos WHERE accion = ? "
                       "ORDER BY id DESC LIMIT 1", (accion,)).fetchone()
    con.close()
    return fila


# ============================================================ CASO 1
def test_cp1_autenticacion_correcta(cliente, app):
    """CP1: un usuario registrado inicia sesión con credenciales válidas."""
    r = iniciar_sesion(cliente, "usuario", "Usuario#2026")
    assert r.status_code == 302 and r.headers["Location"].endswith("/panel")

    panel = cliente.get("/panel")
    assert panel.status_code == 200
    assert "Hola, Usuario Común" in panel.get_data(as_text=True)
    assert ultimo_evento(app, "LOGIN")[1] == "EXITOSO"


# ============================================================ CASO 2
def test_cp2_autenticacion_incorrecta(cliente, app):
    """CP2: el sistema rechaza contraseñas inválidas con un mensaje genérico."""
    r = iniciar_sesion(cliente, "usuario", "ClaveEquivocada1!")
    html = r.get_data(as_text=True)
    assert r.status_code == 401
    assert "Usuario o contraseña incorrectos." in html
    assert cliente.get("/panel").status_code == 302          # sigue sin acceso

    # Un usuario que no existe recibe exactamente el mismo mensaje (sin enumeración)
    r2 = iniciar_sesion(cliente, "noexiste", "Cualquier1!")
    assert r2.status_code == 401
    assert "Usuario o contraseña incorrectos." in r2.get_data(as_text=True)
    assert ultimo_evento(app, "LOGIN")[1] == "FALLIDO"


def test_cp2b_bloqueo_por_intentos(cliente, app):
    """CP2-b: tras 5 intentos fallidos la cuenta se bloquea, incluso con la clave correcta."""
    for _ in range(5):
        iniciar_sesion(cliente, "usuario", "Incorrecta1!")
    r = iniciar_sesion(cliente, "usuario", "Usuario#2026")
    assert r.status_code == 403
    assert "bloqueada temporalmente" in r.get_data(as_text=True)
    assert ultimo_evento(app, "BLOQUEO_CUENTA") is not None


# ============================================================ CASO 3
def test_cp3_acceso_no_autorizado(cliente, app):
    """CP3: un usuario común intenta entrar a funciones administrativas."""
    iniciar_sesion(cliente, "usuario", "Usuario#2026")

    assert cliente.get("/admin/usuarios").status_code == 403
    assert cliente.get("/admin/usuarios/nuevo").status_code == 403
    assert cliente.get("/bitacora").status_code == 403

    # Intento directo de borrar al administrador (petición fabricada a mano)
    token = csrf(cliente, "/panel")
    r = cliente.post("/admin/usuarios/1/eliminar", data={"csrf_token": token})
    assert r.status_code == 403

    con = sqlite3.connect(app.config["DATABASE"])
    assert con.execute("SELECT COUNT(*) FROM usuarios WHERE username='admin'").fetchone()[0] == 1
    con.close()
    assert ultimo_evento(app, "ACCESO_DENEGADO")[1] == "BLOQUEADO"


def test_cp3b_idor_nota_ajena(cliente):
    """CP3-b: el admin no puede leer la nota privada (#1) que pertenece a 'usuario'."""
    iniciar_sesion(cliente, "admin", "Admin#2026")
    assert cliente.get("/notas/1").status_code == 404


# ============================================================ CASO 4
def test_cp4_validacion_entradas(cliente, app):
    """CP4: datos incorrectos y cadenas especiales se tratan de forma segura."""
    # a) Inyección SQL en el login
    r = iniciar_sesion(cliente, "admin' OR '1'='1' --", "x' OR '1'='1")
    assert r.status_code == 401
    assert cliente.get("/panel").status_code == 302

    # b) Script en el nombre y correo inválido en el registro
    r = cliente.post("/registro", data={
        "csrf_token": csrf(cliente, "/registro"), "username": "hacker",
        "nombre": "<script>alert(1)</script>", "email": "no-es-correo",
        "password": "123", "confirmar": "123"})
    html = r.get_data(as_text=True)
    assert r.status_code == 400
    assert "Nombre: 3 a 60 caracteres" in html and "Correo electrónico no válido" in html

    # c) Intento de registrarse como admin enviando un campo 'rol' extra
    cliente.post("/registro", data={
        "csrf_token": csrf(cliente, "/registro"), "username": "intruso",
        "nombre": "Intruso Prueba", "email": "intruso@demo.local",
        "password": "Segura#123", "confirmar": "Segura#123", "rol": "admin"})
    con = sqlite3.connect(app.config["DATABASE"])
    assert con.execute("SELECT rol FROM usuarios WHERE username='intruso'").fetchone()[0] == "usuario"
    con.close()

    # d) XSS almacenado: el script se guarda como texto y se muestra escapado
    iniciar_sesion(cliente, "usuario", "Usuario#2026")
    cliente.post("/notas", data={"csrf_token": csrf(cliente, "/notas"),
                                 "titulo": "Prueba XSS", "contenido": "<script>alert('xss')</script>"})
    html = cliente.get("/notas").get_data(as_text=True)
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;" in html

    # e) Formulario sin token CSRF
    r = cliente.post("/notas", data={"titulo": "Sin token", "contenido": "x"})
    assert r.status_code == 400


# ============================================================ CASO 5
def test_cp5_gestion_sesiones(cliente, app):
    """CP5: tras cerrar sesión no se puede acceder a funciones protegidas."""
    iniciar_sesion(cliente, "admin", "Admin#2026")
    assert cliente.get("/admin/usuarios").status_code == 200
    cookie_robada = cliente.get_cookie("session").value      # copia de la cookie

    r = cliente.post("/logout", data={"csrf_token": csrf(cliente, "/panel")})
    assert r.status_code == 302

    # a) Acceso normal después del logout
    r = cliente.get("/admin/usuarios")
    assert r.status_code == 302 and "/login" in r.headers["Location"]

    # b) Reutilizar la cookie anterior: el token ya fue borrado en la BD
    cliente.set_cookie("session", cookie_robada)
    r = cliente.get("/admin/usuarios")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert ultimo_evento(app, "SESION_INVALIDA") is not None


# ============================================================ extra
def test_extra_contrasenas_con_hash(app):
    """Extra: ninguna contraseña se guarda en texto plano."""
    con = sqlite3.connect(app.config["DATABASE"])
    for usuario, hash_ in con.execute("SELECT username, password_hash FROM usuarios"):
        assert "2026" not in hash_
        assert hash_.startswith(("scrypt:", "pbkdf2:"))
    con.close()


def test_extra_cabeceras_seguridad(cliente):
    """Extra: la respuesta incluye cabeceras de seguridad HTTP."""
    r = cliente.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"
