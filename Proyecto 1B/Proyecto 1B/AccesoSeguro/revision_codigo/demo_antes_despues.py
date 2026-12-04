"""
demo_antes_despues.py - Demostración de los ciclos de revisión y corrección.

Compara la VERSIÓN 1 (código inicial, vulnerable) con la VERSIÓN 2 (corregida)
de las funciones que se revisaron. Usa una base de datos temporal en memoria,
así que no modifica la aplicación real.

Ejecutar:   python revision_codigo/demo_antes_despues.py
"""
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash


def separador(titulo):
    print("\n" + "=" * 70 + f"\n{titulo}\n" + "=" * 70)


# Base de datos de prueba con un usuario admin
con = sqlite3.connect(":memory:")
con.execute("CREATE TABLE usuarios_v1 (username TEXT, password TEXT, rol TEXT)")
con.execute("CREATE TABLE usuarios_v2 (username TEXT, password_hash TEXT, rol TEXT)")
con.execute("INSERT INTO usuarios_v1 VALUES ('admin', 'Admin#2026', 'admin')")
con.execute("INSERT INTO usuarios_v2 VALUES (?, ?, 'admin')",
            ("admin", generate_password_hash("Admin#2026")))


# ---------------------------------------------------------------------------
# CICLO 1 - Inyección SQL en el inicio de sesión
# ---------------------------------------------------------------------------
def login_v1(username, password):
    # VULNERABLE: el texto del usuario se pega directamente dentro del SQL
    sql = f"SELECT * FROM usuarios_v1 WHERE username = '{username}' AND password = '{password}'"
    print("   SQL ejecutado:", sql)
    return con.execute(sql).fetchone()


def login_v2(username, password):
    # CORREGIDO: consulta parametrizada + verificación del hash
    fila = con.execute("SELECT * FROM usuarios_v2 WHERE username = ?", (username,)).fetchone()
    return fila if fila and check_password_hash(fila[1], password) else None


separador("CICLO 1: Inyección SQL (OWASP A03)")
ataque_usuario, ataque_clave = "admin' --", "lo-que-sea"
print(f"Ataque: usuario = {ataque_usuario!r}, contraseña = {ataque_clave!r}")
print(" v1 ->", "ACCESO CONCEDIDO (vulnerable)" if login_v1(ataque_usuario, ataque_clave) else "rechazado")
print(" v2 ->", "acceso concedido" if login_v2(ataque_usuario, ataque_clave) else "RECHAZADO (corregido)")


# ---------------------------------------------------------------------------
# CICLO 2 - Contraseñas guardadas en texto plano
# ---------------------------------------------------------------------------
separador("CICLO 2: Contraseñas en texto plano (OWASP A02)")
print(" v1 guarda en la BD:", con.execute("SELECT password FROM usuarios_v1").fetchone()[0])
print(" v2 guarda en la BD:", con.execute("SELECT password_hash FROM usuarios_v2").fetchone()[0][:70] + "...")
print(" Mismo texto, dos hashes distintos (sal aleatoria):")
print("   ", generate_password_hash("Admin#2026")[:60] + "...")
print("   ", generate_password_hash("Admin#2026")[:60] + "...")


# ---------------------------------------------------------------------------
# CICLO 3 - Control de acceso solo en la interfaz
# ---------------------------------------------------------------------------
def ver_admin_v1(usuario):
    # VULNERABLE: la ruta no revisa el rol; solo se ocultaba el botón del menú
    return "lista de usuarios"


PERMISOS = {"admin": {"gestionar_usuarios"}, "usuario": set()}


def ver_admin_v2(usuario):
    # CORREGIDO: el servidor verifica el permiso del rol en cada petición
    if "gestionar_usuarios" not in PERMISOS[usuario["rol"]]:
        return "403 ACCESO DENEGADO"
    return "lista de usuarios"


separador("CICLO 3: Control de acceso roto (OWASP A01)")
comun = {"username": "usuario", "rol": "usuario"}
print(" Usuario común escribe /admin/usuarios en la barra de direcciones")
print(" v1 ->", ver_admin_v1(comun), "(vulnerable)")
print(" v2 ->", ver_admin_v2(comun), "(corregido)")


# ---------------------------------------------------------------------------
# CICLO 4 - Mensajes de error que revelan usuarios y sin límite de intentos
# ---------------------------------------------------------------------------
def mensaje_v1(username, password):
    fila = con.execute("SELECT * FROM usuarios_v1 WHERE username = ?", (username,)).fetchone()
    if not fila:
        return "El usuario no existe"            # revela qué usuarios existen
    if fila[1] != password:
        return "Contraseña incorrecta"
    return "OK"


intentos = {}


def mensaje_v2(username, password):
    if intentos.get(username, 0) >= 5:
        return "Cuenta bloqueada temporalmente"
    if login_v2(username, password):
        intentos[username] = 0
        return "OK"
    intentos[username] = intentos.get(username, 0) + 1
    return "Usuario o contraseña incorrectos"    # mismo mensaje siempre


separador("CICLO 4: Enumeración de usuarios y fuerza bruta (OWASP A07)")
print(" v1 con usuario inexistente ->", mensaje_v1("pepito", "x"))
print(" v1 con clave incorrecta    ->", mensaje_v1("admin", "x"))
print(" v2 con usuario inexistente ->", mensaje_v2("pepito", "x"))
print(" v2 con clave incorrecta    ->", mensaje_v2("admin", "x"))
for _ in range(5):
    mensaje_v2("admin", "x")
print(" v2 tras 5 fallos, con la clave CORRECTA ->", mensaje_v2("admin", "Admin#2026"))
print()
