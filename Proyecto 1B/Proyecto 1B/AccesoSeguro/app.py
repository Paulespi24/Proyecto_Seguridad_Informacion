"""
app.py - Aplicación web "Acceso Seguro".

Gestión de usuarios y control de acceso basado en roles (RBAC).
Tecnologías: Python + Flask + SQLite.

Ejecutar:   python app.py      ->  http://127.0.0.1:5000
"""
import os
import secrets
import hmac
from datetime import datetime, timedelta

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, g, abort)
from werkzeug.security import generate_password_hash, check_password_hash

from db import obtener_db, cerrar_db, inicializar_db, consultar, ejecutar
from seguridad import (ROLES, MAX_INTENTOS, MINUTOS_BLOQUEO, MINUTOS_INACTIVIDAD,
                       validar_username, validar_nombre, validar_email, validar_texto,
                       errores_password, token_csrf, verificar_csrf, registrar_evento,
                       login_requerido, permiso_requerido, tiene_permiso)

FORMATO = "%Y-%m-%d %H:%M:%S"
# Hash falso: se usa cuando el usuario no existe, para que la respuesta tarde
# lo mismo y no se pueda adivinar qué usuarios existen (enumeración).
HASH_FALSO = generate_password_hash("contraseña-falsa-para-igualar-tiempos")


def ahora():
    return datetime.now().strftime(FORMATO)


def crear_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.root_path, "instance", "acceso_seguro.db"),
        SESSION_COOKIE_HTTPONLY=True,     # JavaScript no puede leer la cookie
        SESSION_COOKIE_SAMESITE="Lax",    # mitiga CSRF desde otros sitios
        SESSION_COOKIE_SECURE=False,      # poner True cuando se publique con HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=MINUTOS_INACTIVIDAD),
        MAX_CONTENT_LENGTH=16 * 1024,     # evita formularios gigantes
    )
    if config:
        app.config.update(config)

    inicializar_db(app)
    app.teardown_appcontext(cerrar_db)

    # ------------------------------------------------------------------
    # Antes de cada petición: cargar usuario, validar sesión y CSRF
    # ------------------------------------------------------------------
    @app.before_request
    def cargar_usuario():
        g.usuario = None
        uid = session.get("usuario_id")
        if uid:
            ultimo = session.get("ultimo_uso")
            expirada = ultimo and datetime.now() - datetime.strptime(ultimo, FORMATO) \
                > timedelta(minutes=MINUTOS_INACTIVIDAD)
            usuario = consultar("SELECT * FROM usuarios WHERE id = ?", (uid,), uno=True)
            token_ok = usuario is not None and usuario["token_sesion"] is not None and \
                hmac.compare_digest(usuario["token_sesion"], session.get("token", ""))

            if expirada or not token_ok or not usuario["activo"]:
                # La sesión ya no es válida: se elimina por completo
                motivo = "inactividad" if expirada else "token inválido o cuenta inactiva"
                registrar_evento("SESION_INVALIDA", "BLOQUEADO", motivo,
                                 usuario=usuario["username"] if usuario else "desconocido")
                session.clear()
                flash("Tu sesión terminó. Vuelve a iniciar sesión.", "aviso")
            else:
                g.usuario = usuario
                session["ultimo_uso"] = ahora()

        if request.method == "POST":
            verificar_csrf()

    # ------------------------------------------------------------------
    # Después de cada respuesta: cabeceras de seguridad
    # ------------------------------------------------------------------
    @app.after_request
    def cabeceras_seguridad(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
            "frame-ancestors 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        # Las páginas privadas no se guardan en caché (botón "atrás" tras logout)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def variables_plantillas():
        return {"csrf_token": token_csrf, "tiene_permiso": tiene_permiso,
                "usuario": g.get("usuario")}

    # ------------------------------------------------------------------
    # Autenticación
    # ------------------------------------------------------------------
    @app.route("/")
    def inicio():
        return redirect(url_for("panel" if g.usuario else "login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.usuario:
            return redirect(url_for("panel"))
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username", "").strip()
        clave = request.form.get("password", "")
        mensaje_generico = "Usuario o contraseña incorrectos."

        if not validar_username(username) or not clave:
            registrar_evento("LOGIN", "FALLIDO", "Formato de credenciales inválido",
                             usuario=username[:20] or "vacío")
            flash(mensaje_generico, "error")
            return render_template("login.html", username=username), 401

        usuario = consultar("SELECT * FROM usuarios WHERE username = ?", (username,), uno=True)

        # ¿Cuenta bloqueada por demasiados intentos?
        if usuario and usuario["bloqueado_hasta"] and \
                datetime.strptime(usuario["bloqueado_hasta"], FORMATO) > datetime.now():
            registrar_evento("LOGIN", "BLOQUEADO", "Intento sobre cuenta bloqueada", usuario=username)
            flash(f"Cuenta bloqueada temporalmente por seguridad. "
                  f"Intenta de nuevo en {MINUTOS_BLOQUEO} minutos.", "error")
            return render_template("login.html", username=username), 403

        hash_guardado = usuario["password_hash"] if usuario else HASH_FALSO
        clave_correcta = check_password_hash(hash_guardado, clave)

        if usuario and usuario["activo"] and clave_correcta:
            token = secrets.token_hex(32)
            ejecutar("UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL, "
                     "token_sesion = ?, ultimo_acceso = ? WHERE id = ?",
                     (token, ahora(), usuario["id"]))
            session.clear()                      # evita fijación de sesión
            session.permanent = True
            session["usuario_id"] = usuario["id"]
            session["token"] = token
            session["ultimo_uso"] = ahora()
            registrar_evento("LOGIN", "EXITOSO", f"Rol: {usuario['rol']}", usuario=username)
            flash(f"Bienvenido, {usuario['nombre']}.", "exito")
            return redirect(url_for("panel"))

        # Credenciales incorrectas: contar intento y bloquear si corresponde
        if usuario:
            intentos = usuario["intentos_fallidos"] + 1
            if intentos >= MAX_INTENTOS:
                hasta = (datetime.now() + timedelta(minutes=MINUTOS_BLOQUEO)).strftime(FORMATO)
                ejecutar("UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = ? "
                         "WHERE id = ?", (hasta, usuario["id"]))
                registrar_evento("BLOQUEO_CUENTA", "BLOQUEADO",
                                 f"{MAX_INTENTOS} intentos fallidos seguidos", usuario=username)
            else:
                ejecutar("UPDATE usuarios SET intentos_fallidos = ? WHERE id = ?",
                         (intentos, usuario["id"]))
        registrar_evento("LOGIN", "FALLIDO", "Credenciales incorrectas", usuario=username)
        flash(mensaje_generico, "error")
        return render_template("login.html", username=username), 401

    @app.route("/registro", methods=["GET", "POST"])
    def registro():
        if g.usuario:
            return redirect(url_for("panel"))
        if request.method == "GET":
            return render_template("registro.html", datos={})

        datos = {c: request.form.get(c, "").strip() for c in ("username", "nombre", "email")}
        clave = request.form.get("password", "")
        confirmar = request.form.get("confirmar", "")

        errores = validar_datos_usuario(datos)
        faltan = errores_password(clave)
        if faltan:
            errores.append("La contraseña debe tener: " + ", ".join(faltan) + ".")
        if clave != confirmar:
            errores.append("Las contraseñas no coinciden.")
        if not errores and existe_usuario(datos["username"], datos["email"]):
            errores.append("El usuario o el correo ya están registrados.")

        if errores:
            for e in errores:
                flash(e, "error")
            registrar_evento("REGISTRO", "RECHAZADO", "; ".join(errores), usuario="anónimo")
            return render_template("registro.html", datos=datos), 400

        # El rol SIEMPRE es 'usuario': nunca se toma del formulario
        ejecutar("INSERT INTO usuarios (username, nombre, email, password_hash, rol) "
                 "VALUES (?, ?, ?, ?, 'usuario')",
                 (datos["username"], datos["nombre"], datos["email"],
                  generate_password_hash(clave)))
        registrar_evento("REGISTRO", "EXITOSO", "Nueva cuenta con rol usuario",
                         usuario=datos["username"])
        flash("Cuenta creada correctamente. Ya puedes iniciar sesión.", "exito")
        return redirect(url_for("login"))

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.usuario:
            # Se borra el token en la BD: aunque alguien copie la cookie, ya no sirve
            ejecutar("UPDATE usuarios SET token_sesion = NULL WHERE id = ?", (g.usuario["id"],))
            registrar_evento("LOGOUT", "EXITOSO", "Sesión cerrada")
        session.clear()
        flash("Cerraste sesión correctamente.", "exito")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Panel y recursos de cada usuario
    # ------------------------------------------------------------------
    @app.route("/panel")
    @permiso_requerido("ver_panel")
    def panel():
        uid = g.usuario["id"]
        datos = {
            "mis_notas": consultar("SELECT COUNT(*) c FROM notas WHERE usuario_id = ?",
                                   (uid,), uno=True)["c"],
            "mis_eventos": consultar(
                "SELECT fecha, accion, resultado, detalle FROM eventos "
                "WHERE usuario = ? ORDER BY id DESC LIMIT 5", (g.usuario["username"],)),
        }
        if tiene_permiso("ver_bitacora"):
            hoy = datetime.now().strftime("%Y-%m-%d") + "%"
            datos["usuarios"] = consultar("SELECT COUNT(*) c FROM usuarios", uno=True)["c"]
            datos["bloqueados"] = consultar(
                "SELECT COUNT(*) c FROM usuarios WHERE bloqueado_hasta > ? OR activo = 0",
                (ahora(),), uno=True)["c"]
            datos["fallidos_hoy"] = consultar(
                "SELECT COUNT(*) c FROM eventos WHERE resultado IN ('FALLIDO','BLOQUEADO') "
                "AND fecha LIKE ?", (hoy,), uno=True)["c"]
        return render_template("panel.html", d=datos)

    @app.route("/notas", methods=["GET", "POST"])
    @permiso_requerido("gestionar_notas")
    def notas():
        if request.method == "POST":
            titulo = request.form.get("titulo", "").strip()
            contenido = request.form.get("contenido", "").strip()
            if not validar_texto(titulo, 3, 80) or not validar_texto(contenido, 1, 1000):
                flash("El título debe tener entre 3 y 80 caracteres y el contenido "
                      "entre 1 y 1000.", "error")
            else:
                ejecutar("INSERT INTO notas (usuario_id, titulo, contenido) VALUES (?, ?, ?)",
                         (g.usuario["id"], titulo, contenido))
                registrar_evento("NOTA_CREADA", "EXITOSO", titulo[:50])
                flash("Nota guardada.", "exito")
                return redirect(url_for("notas"))
        lista = consultar("SELECT * FROM notas WHERE usuario_id = ? ORDER BY id DESC",
                          (g.usuario["id"],))
        return render_template("notas.html", notas=lista)

    def obtener_nota_propia(nota_id):
        """Solo devuelve la nota si pertenece al usuario actual (evita IDOR)."""
        nota = consultar("SELECT * FROM notas WHERE id = ? AND usuario_id = ?",
                         (nota_id, g.usuario["id"]), uno=True)
        if nota is None:
            registrar_evento("ACCESO_NOTA", "BLOQUEADO",
                             f"Intento de acceder a la nota #{nota_id} que no le pertenece")
            abort(404)
        return nota

    @app.route("/notas/<int:nota_id>")
    @permiso_requerido("gestionar_notas")
    def ver_nota(nota_id):
        return render_template("nota.html", nota=obtener_nota_propia(nota_id))

    @app.route("/notas/<int:nota_id>/eliminar", methods=["POST"])
    @permiso_requerido("gestionar_notas")
    def eliminar_nota(nota_id):
        nota = obtener_nota_propia(nota_id)
        ejecutar("DELETE FROM notas WHERE id = ?", (nota["id"],))
        registrar_evento("NOTA_ELIMINADA", "EXITOSO", nota["titulo"][:50])
        flash("Nota eliminada.", "exito")
        return redirect(url_for("notas"))

    # ------------------------------------------------------------------
    # Perfil
    # ------------------------------------------------------------------
    @app.route("/perfil")
    @login_requerido
    def perfil():
        return render_template("perfil.html")

    @app.route("/perfil/password", methods=["POST"])
    @login_requerido
    def cambiar_password():
        actual = request.form.get("actual", "")
        nueva = request.form.get("nueva", "")
        confirmar = request.form.get("confirmar", "")

        if not check_password_hash(g.usuario["password_hash"], actual):
            registrar_evento("CAMBIO_CLAVE", "FALLIDO", "Contraseña actual incorrecta")
            flash("La contraseña actual no es correcta.", "error")
            return redirect(url_for("perfil"))
        faltan = errores_password(nueva)
        if faltan:
            flash("La nueva contraseña debe tener: " + ", ".join(faltan) + ".", "error")
            return redirect(url_for("perfil"))
        if nueva != confirmar:
            flash("Las contraseñas no coinciden.", "error")
            return redirect(url_for("perfil"))
        if nueva == actual:
            flash("La nueva contraseña debe ser diferente a la actual.", "error")
            return redirect(url_for("perfil"))

        # Nuevo token: cualquier otra sesión abierta con la clave vieja queda inválida
        token = secrets.token_hex(32)
        ejecutar("UPDATE usuarios SET password_hash = ?, token_sesion = ? WHERE id = ?",
                 (generate_password_hash(nueva), token, g.usuario["id"]))
        session["token"] = token
        registrar_evento("CAMBIO_CLAVE", "EXITOSO", "Contraseña actualizada")
        flash("Contraseña actualizada correctamente.", "exito")
        return redirect(url_for("perfil"))

    # ------------------------------------------------------------------
    # Administración de usuarios (solo rol admin)
    # ------------------------------------------------------------------
    @app.route("/admin/usuarios")
    @permiso_requerido("gestionar_usuarios")
    def admin_usuarios():
        lista = consultar(
            "SELECT id, username, nombre, email, rol, activo, bloqueado_hasta, "
            "ultimo_acceso, creado_en FROM usuarios ORDER BY id")   # nunca se trae el hash
        return render_template("admin_usuarios.html", usuarios=lista, ahora=ahora())

    @app.route("/admin/usuarios/nuevo", methods=["GET", "POST"])
    @permiso_requerido("gestionar_usuarios")
    def admin_nuevo():
        if request.method == "GET":
            return render_template("admin_form.html", datos={"rol": "usuario"}, nuevo=True)

        datos = {c: request.form.get(c, "").strip() for c in ("username", "nombre", "email", "rol")}
        clave = request.form.get("password", "")
        errores = validar_datos_usuario(datos)
        if datos["rol"] not in ROLES:
            errores.append("Rol no válido.")
        faltan = errores_password(clave)
        if faltan:
            errores.append("La contraseña debe tener: " + ", ".join(faltan) + ".")
        if not errores and existe_usuario(datos["username"], datos["email"]):
            errores.append("El usuario o el correo ya están registrados.")
        if errores:
            for e in errores:
                flash(e, "error")
            return render_template("admin_form.html", datos=datos, nuevo=True), 400

        ejecutar("INSERT INTO usuarios (username, nombre, email, password_hash, rol) "
                 "VALUES (?, ?, ?, ?, ?)",
                 (datos["username"], datos["nombre"], datos["email"],
                  generate_password_hash(clave), datos["rol"]))
        registrar_evento("USUARIO_CREADO", "EXITOSO", f"{datos['username']} ({datos['rol']})")
        flash(f"Usuario {datos['username']} creado.", "exito")
        return redirect(url_for("admin_usuarios"))

    @app.route("/admin/usuarios/<int:uid>/editar", methods=["GET", "POST"])
    @permiso_requerido("gestionar_usuarios")
    def admin_editar(uid):
        objetivo = consultar("SELECT * FROM usuarios WHERE id = ?", (uid,), uno=True)
        if objetivo is None:
            abort(404)
        if request.method == "GET":
            # No se envían a la plantilla el hash ni el token
            datos = {k: objetivo[k] for k in ("id", "username", "nombre", "email", "rol", "activo")}
            return render_template("admin_form.html", datos=datos, nuevo=False)

        datos = {c: request.form.get(c, "").strip() for c in ("nombre", "email", "rol")}
        datos["username"] = objetivo["username"]
        activo = 1 if request.form.get("activo") == "1" else 0
        clave = request.form.get("password", "")

        errores = validar_datos_usuario(datos)
        if datos["rol"] not in ROLES:
            errores.append("Rol no válido.")
        if uid == g.usuario["id"] and (datos["rol"] != "admin" or not activo):
            errores.append("No puedes quitarte el rol de administrador ni desactivar tu cuenta.")
        if clave and errores_password(clave):
            errores.append("La nueva contraseña debe tener: " +
                           ", ".join(errores_password(clave)) + ".")
        otro = consultar("SELECT id FROM usuarios WHERE email = ? AND id <> ?",
                         (datos["email"], uid), uno=True)
        if otro:
            errores.append("Ese correo ya pertenece a otro usuario.")
        if errores:
            for e in errores:
                flash(e, "error")
            datos.update(id=uid, activo=activo)
            return render_template("admin_form.html", datos=datos, nuevo=False), 400

        ejecutar("UPDATE usuarios SET nombre = ?, email = ?, rol = ?, activo = ? WHERE id = ?",
                 (datos["nombre"], datos["email"], datos["rol"], activo, uid))
        # Si cambia el rol, se desactiva o se cambia la clave: se cierra su sesión
        if clave or datos["rol"] != objetivo["rol"] or not activo:
            ejecutar("UPDATE usuarios SET token_sesion = NULL WHERE id = ?", (uid,))
        if clave:
            ejecutar("UPDATE usuarios SET password_hash = ? WHERE id = ?",
                     (generate_password_hash(clave), uid))
        registrar_evento("USUARIO_EDITADO", "EXITOSO",
                         f"{objetivo['username']}: rol={datos['rol']}, activo={activo}"
                         + (", clave restablecida" if clave else ""))
        flash(f"Usuario {objetivo['username']} actualizado.", "exito")
        return redirect(url_for("admin_usuarios"))

    @app.route("/admin/usuarios/<int:uid>/desbloquear", methods=["POST"])
    @permiso_requerido("gestionar_usuarios")
    def admin_desbloquear(uid):
        objetivo = consultar("SELECT username FROM usuarios WHERE id = ?", (uid,), uno=True)
        if objetivo is None:
            abort(404)
        ejecutar("UPDATE usuarios SET bloqueado_hasta = NULL, intentos_fallidos = 0 "
                 "WHERE id = ?", (uid,))
        registrar_evento("USUARIO_DESBLOQUEADO", "EXITOSO", objetivo["username"])
        flash(f"Cuenta {objetivo['username']} desbloqueada.", "exito")
        return redirect(url_for("admin_usuarios"))

    @app.route("/admin/usuarios/<int:uid>/eliminar", methods=["POST"])
    @permiso_requerido("gestionar_usuarios")
    def admin_eliminar(uid):
        if uid == g.usuario["id"]:
            flash("No puedes eliminar tu propia cuenta.", "error")
            return redirect(url_for("admin_usuarios"))
        objetivo = consultar("SELECT username FROM usuarios WHERE id = ?", (uid,), uno=True)
        if objetivo is None:
            abort(404)
        ejecutar("DELETE FROM usuarios WHERE id = ?", (uid,))
        registrar_evento("USUARIO_ELIMINADO", "EXITOSO", objetivo["username"])
        flash(f"Usuario {objetivo['username']} eliminado.", "exito")
        return redirect(url_for("admin_usuarios"))

    # ------------------------------------------------------------------
    # Bitácora de eventos (admin y auditor)
    # ------------------------------------------------------------------
    @app.route("/bitacora")
    @permiso_requerido("ver_bitacora")
    def bitacora():
        filtro = request.args.get("resultado", "")
        buscar = request.args.get("q", "").strip()[:50]
        sql = "SELECT * FROM eventos WHERE 1 = 1"
        params = []
        if filtro in ("EXITOSO", "FALLIDO", "BLOQUEADO", "RECHAZADO"):
            sql += " AND resultado = ?"
            params.append(filtro)
        if buscar:
            sql += " AND (usuario LIKE ? OR accion LIKE ? OR detalle LIKE ?)"
            params += [f"%{buscar}%"] * 3
        sql += " ORDER BY id DESC LIMIT 200"
        return render_template("bitacora.html", eventos=consultar(sql, params),
                               filtro=filtro, buscar=buscar)

    # ------------------------------------------------------------------
    # Errores: páginas amigables, sin mostrar detalles internos
    # ------------------------------------------------------------------
    MENSAJES = {
        400: ("Solicitud no válida", "El formulario expiró o los datos no son válidos. "
                                     "Recarga la página e inténtalo otra vez."),
        403: ("Acceso denegado", "Tu rol no tiene permiso para ver esta sección. "
                                 "El intento quedó registrado."),
        404: ("No encontrado", "El recurso no existe o no te pertenece."),
        413: ("Datos demasiado grandes", "El contenido enviado supera el límite permitido."),
        500: ("Error interno", "Ocurrió un problema. Inténtalo más tarde."),
    }

    def pagina_error(e):
        codigo = getattr(e, "code", 500) or 500
        titulo, texto = MENSAJES.get(codigo, MENSAJES[500])
        return render_template("error.html", codigo=codigo, titulo=titulo, texto=texto), codigo

    for codigo in MENSAJES:
        app.register_error_handler(codigo, pagina_error)

    return app


# ---------------------------------------------------------------------- utilidades
def validar_datos_usuario(datos):
    errores = []
    if not validar_username(datos.get("username")):
        errores.append("Usuario: 4 a 20 caracteres (letras, números, punto o guion bajo).")
    if not validar_nombre(datos.get("nombre")):
        errores.append("Nombre: 3 a 60 caracteres, solo letras y espacios.")
    if not validar_email(datos.get("email")):
        errores.append("Correo electrónico no válido.")
    return errores


def existe_usuario(username, email):
    return consultar("SELECT id FROM usuarios WHERE username = ? OR email = ?",
                     (username, email), uno=True) is not None


if __name__ == "__main__":
    # debug=False: nunca mostrar trazas de error al usuario
    crear_app().run(host="127.0.0.1", port=5000, debug=False)
