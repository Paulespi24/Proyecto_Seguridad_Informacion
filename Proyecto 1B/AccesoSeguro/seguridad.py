"""
seguridad.py - Funciones de seguridad reutilizables.

Aquí están juntos los controles principales para que sean fáciles de revisar:
  * Validación de entradas (lista blanca con expresiones regulares)
  * Política de contraseñas
  * Decoradores de autenticación y autorización (RBAC)
  * Protección CSRF para formularios
  * Registro de eventos (bitácora)
"""
import re
import secrets
import hmac
from functools import wraps
from flask import session, request, abort, redirect, url_for, flash, g

from db import ejecutar

ROLES = ("admin", "auditor", "usuario")

# Qué puede hacer cada rol (RBAC). Se usa para el menú y para los permisos.
PERMISOS = {
    "admin":   {"ver_panel", "gestionar_notas", "gestionar_usuarios", "ver_bitacora"},
    "auditor": {"ver_panel", "gestionar_notas", "ver_bitacora"},
    "usuario": {"ver_panel", "gestionar_notas"},
}

MAX_INTENTOS = 5          # intentos fallidos antes de bloquear la cuenta
MINUTOS_BLOQUEO = 5       # duración del bloqueo
MINUTOS_INACTIVIDAD = 15  # la sesión expira si no se usa

# ------------------------------------------------------------ validaciones
PATRON_USERNAME = re.compile(r"^[a-zA-Z0-9_.]{4,20}$")
PATRON_NOMBRE = re.compile(r"^[A-Za-zÁÉÍÓÚáéíóúÑñÜü ]{3,60}$")
PATRON_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(\.[\w-]+)+$")


def validar_username(valor):
    return bool(PATRON_USERNAME.fullmatch(valor or ""))


def validar_nombre(valor):
    return bool(PATRON_NOMBRE.fullmatch((valor or "").strip()))


def validar_email(valor):
    valor = valor or ""
    return len(valor) <= 80 and bool(PATRON_EMAIL.fullmatch(valor))


def validar_texto(valor, minimo=1, maximo=500):
    valor = (valor or "").strip()
    return minimo <= len(valor) <= maximo


def errores_password(clave):
    """Devuelve la lista de reglas que la contraseña NO cumple."""
    clave = clave or ""
    errores = []
    if len(clave) < 8:
        errores.append("mínimo 8 caracteres")
    if len(clave) > 64:
        errores.append("máximo 64 caracteres")
    if not re.search(r"[A-Z]", clave):
        errores.append("una letra mayúscula")
    if not re.search(r"[a-z]", clave):
        errores.append("una letra minúscula")
    if not re.search(r"\d", clave):
        errores.append("un número")
    if not re.search(r"[^A-Za-z0-9]", clave):
        errores.append("un carácter especial")
    return errores


# ------------------------------------------------------------ CSRF
def token_csrf():
    """Genera (una vez por sesión) el token que va oculto en cada formulario."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


def verificar_csrf():
    """Rechaza cualquier POST que no traiga el token correcto."""
    enviado = request.form.get("csrf_token", "")
    esperado = session.get("csrf", "")
    if not esperado or not hmac.compare_digest(enviado, esperado):
        registrar_evento("CSRF", "BLOQUEADO", f"Token inválido en {request.path}")
        abort(400)


# ------------------------------------------------------------ bitácora
def registrar_evento(accion, resultado, detalle="", usuario=None):
    if usuario is None:
        usuario = g.usuario["username"] if getattr(g, "usuario", None) else "anónimo"
    ejecutar(
        "INSERT INTO eventos (usuario, ip, accion, resultado, detalle) VALUES (?, ?, ?, ?, ?)",
        (usuario, request.remote_addr, accion, resultado, detalle[:300]),
    )


# ------------------------------------------------------------ decoradores
def login_requerido(vista):
    """Solo deja pasar a usuarios con sesión válida."""
    @wraps(vista)
    def envoltura(*args, **kwargs):
        if g.usuario is None:
            flash("Debes iniciar sesión para continuar.", "aviso")
            return redirect(url_for("login"))
        return vista(*args, **kwargs)
    return envoltura


def permiso_requerido(permiso):
    """Control de acceso basado en roles: verifica el permiso en el SERVIDOR."""
    def decorador(vista):
        @wraps(vista)
        @login_requerido
        def envoltura(*args, **kwargs):
            if permiso not in PERMISOS.get(g.usuario["rol"], set()):
                registrar_evento("ACCESO_DENEGADO", "BLOQUEADO",
                                 f"Rol '{g.usuario['rol']}' intentó acceder a {request.path}")
                abort(403)
            return vista(*args, **kwargs)
        return envoltura
    return decorador


def tiene_permiso(permiso):
    """Usada en las plantillas para mostrar u ocultar opciones del menú."""
    return g.usuario is not None and permiso in PERMISOS.get(g.usuario["rol"], set())
