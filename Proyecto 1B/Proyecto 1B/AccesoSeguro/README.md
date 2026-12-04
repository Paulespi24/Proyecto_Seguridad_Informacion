# Acceso Seguro

Aplicación web para la gestión de usuarios y el control de acceso basado en roles (RBAC).

**Materia:** Seguridad de la Información · **Docente:** Danilo Jaramillo
**Integrantes:** Jhordy Agila, Paul Espinosa, Edisson Chamba

## Cómo ejecutarla

```bash
pip install -r requirements.txt
python app.py
```

Abrir http://127.0.0.1:5000

La base de datos (`instance/acceso_seguro.db`) se crea sola la primera vez.
Para empezar de cero, borrar la carpeta `instance`.

## Usuarios de prueba

| Usuario  | Contraseña    | Rol      | Puede…                                   |
|----------|---------------|----------|------------------------------------------|
| admin    | Admin#2026    | admin    | todo: usuarios, roles, bitácora, notas   |
| auditor  | Auditor#2026  | auditor  | ver la bitácora y sus notas              |
| usuario  | Usuario#2026  | usuario  | solo sus notas y su perfil               |

## Pruebas de seguridad

```bash
python -m pytest -v tests/
```

## Demostración de los ciclos revisión–corrección

```bash
python revision_codigo/demo_antes_despues.py
```

## Estructura

```
app.py              Rutas de la aplicación (login, usuarios, notas, bitácora)
seguridad.py        Validaciones, RBAC, CSRF y registro de eventos
db.py               Conexión SQLite y consultas parametrizadas
templates/          Vistas HTML (Jinja2, con escape automático)
static/             Estilos y pequeñas mejoras de interfaz
tests/              Casos de prueba de seguridad (pytest)
revision_codigo/    Comparación versión vulnerable vs. corregida
```
