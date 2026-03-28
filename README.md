<div align="center">

  <h1>Base Login</h1>
  <p>Sistema de autenticacion REST API construido con PHP puro — sin frameworks, sin Composer, sin dependencias externas.</p>
  <p>Lista para clonar y usar como punto de partida en cualquier proyecto que necesite login/registro seguro.</p>

  <br>

  <img src="https://skillicons.dev/icons?i=php,mysql,html,css,js" />
  <img src="https://cdn.jsdelivr.net/gh/devicons/devicon/icons/apache/apache-original.svg" width="48" height="48" alt="Apache" />

  <br><br>

  ![Tests](https://img.shields.io/badge/tests-104%20passing-4CAF50?style=flat-square)
  ![PHP](https://img.shields.io/badge/PHP-8.2-777BB4?style=flat-square&logo=php&logoColor=white)
  ![MySQL](https://img.shields.io/badge/MySQL-5.7+-4479A1?style=flat-square&logo=mysql&logoColor=white)
  ![Apache](https://img.shields.io/badge/Apache-mod__rewrite-D22128?style=flat-square&logo=apache&logoColor=white)
  ![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

</div>

---

## Caracteristicas

- **JWT con cookies HttpOnly** — el token nunca queda expuesto a JavaScript
- **Rate limiting** — 5 intentos por email / 20 por IP cada 15 minutos
- **JWT blacklist** — logout real, el token queda invalidado en base de datos en el momento del logout
- **Proteccion CSRF** — patron Double-Submit Cookie
- **bcrypt cost=12** para hashing de contrasenas
- **104 tests** que cubren logica de negocio y ataques reales (SQL injection, XSS, JWT manipulation)
- Arquitectura **MVC + Service Layer** pensada para escalar sin reescribir

---

## Requisitos

- PHP 8.0+
- MySQL 5.7+ / MariaDB 10.3+
- Apache con `mod_rewrite` habilitado (XAMPP lo incluye)

---

## Instalacion

**1. Clonar el repositorio**

```bash
git clone <url-del-repo> Login
```

**2. Crear la base de datos**

Ejecutar en MySQL o phpMyAdmin:

```sql
source api/database/schema.sql
```

Esto crea la base de datos `login_app` con tres tablas: `users`, `login_attempts` y `jwt_blacklist`.

**3. Configurar variables de entorno**

```bash
cp api/.env.example api/.env
```

Editar `api/.env` con tus credenciales:

```env
APP_ENV=development
JWT_SECRET=CAMBIA_ESTA_CLAVE_EN_PRODUCCION_32chars!
DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=login_app
DB_USER=root
DB_PASSWORD=
```

**4. Verificar Apache**

El archivo `api/public/.htaccess` ya esta incluido. Solo asegurate de que `mod_rewrite` este activo en tu `httpd.conf`.

**5. Ejecutar los tests**

```bash
php api/tests/run_tests.php
```

Deberias ver **104 tests pasando**.

---

## Endpoints de la API

| Metodo | Ruta | Descripcion | Auth |
|--------|------|-------------|:----:|
| `POST` | `/api/auth/login` | Iniciar sesion | — |
| `POST` | `/api/auth/logout` | Cerrar sesion | Si |
| `GET` | `/api/auth/me` | Datos del usuario autenticado | Si |
| `GET` | `/api/auth/csrf` | Obtener token CSRF | — |
| `POST` | `/api/auth/register` | Registrar nuevo usuario | — |

### Ejemplo — Login

```bash
curl -X POST http://localhost/proyectos/Base/Login/api/public/api/auth/login \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: <token>" \
  -d '{"email": "admin@test.com", "password": "12345678"}'
```

**Respuesta exitosa `200`**

```json
{
  "status": "success",
  "data": {
    "id": 1,
    "email": "admin@test.com"
  }
}
```

---

## Seguridad

| Amenaza | Proteccion | Archivo |
|---------|-----------|---------|
| Passwords expuestos | bcrypt cost=12 | `AuthService.php` |
| SQL Injection | PDO prepared statements | `User.php`, `LoginAttempt.php` |
| XSS | `htmlspecialchars` + CSP nonce | `layout.php`, `dashboard.php` |
| CSRF | Double-Submit Cookie | `CsrfService.php` |
| Fuerza bruta | Rate limiting (5/email, 20/IP por 15 min) | `RateLimiter.php` |
| Session hijacking | JWT blacklist en logout | `TokenBlacklist.php` |
| Cookie theft | HttpOnly + SameSite=Strict + Secure | `AuthService.php` |
| Clickjacking | `X-Frame-Options: DENY` | `AuthController.php` |
| MIME sniffing | `X-Content-Type-Options: nosniff` | `AuthController.php` |
| Cache leak | `Cache-Control: no-store` | `layout.php` |
| Content injection | Content-Security-Policy (nonce) | `layout.php` |
| Null byte injection | Validacion de input | `Validator.php` |
| User enumeration | Mismo mensaje de error siempre | `AuthService.php` |

---

## Arquitectura

```
Request HTTP
    │
    ▼
  Router ──► Controller ──► Service ──► Model ──► MySQL
                 │               │
                 ▼               ▼
            Validator        JwtService
```

| Capa | Responsabilidad |
|------|----------------|
| **Router** | Mapea URLs a metodos del Controller |
| **Controller** | Lee el request, delega al Service, responde JSON |
| **Service** | Logica de negocio (login, registro, rate limiting) |
| **Model** | Queries SQL con PDO prepared statements |
| **Validator** | Valida y sanitiza datos de entrada |

El diseno esta pensado para crecer sin reescribir: agregar un endpoint equivale a un nuevo metodo en Controller + Service. Agregar una entidad equivale a nuevos archivos Controller + Model + Service, sin tocar los existentes.

---

## Estructura del proyecto

```
Login/
├── api/                              # Backend — REST API
│   ├── config/
│   │   ├── app.php                   # Constantes (JWT_SECRET, limites, etc.)
│   │   ├── database.php              # Conexion PDO a MySQL
│   │   └── env.php                   # Cargador de .env
│   ├── database/
│   │   └── schema.sql                # Script de creacion de BD y tablas
│   ├── public/
│   │   ├── index.php                 # Entry point de la API + Router
│   │   └── .htaccess                 # Reescritura de URLs
│   ├── src/
│   │   ├── Controller/
│   │   │   ├── AuthController.php
│   │   │   └── RegisterController.php
│   │   ├── Model/
│   │   │   ├── User.php
│   │   │   ├── LoginAttempt.php
│   │   │   └── TokenBlacklist.php
│   │   ├── Service/
│   │   │   ├── AuthService.php
│   │   │   ├── JwtService.php
│   │   │   ├── RegisterService.php
│   │   │   ├── RateLimiter.php
│   │   │   └── CsrfService.php
│   │   ├── Validation/
│   │   │   └── Validator.php
│   │   └── Router.php
│   ├── tests/
│   │   ├── run_tests.php
│   │   ├── ValidatorTest.php         # 19 tests
│   │   ├── JwtServiceTest.php        # 14 tests
│   │   ├── AuthServiceTest.php       # 16 tests
│   │   ├── RateLimiterTest.php       # 7 tests
│   │   ├── CsrfServiceTest.php       # 5 tests
│   │   ├── RegisterServiceTest.php   # 6 tests
│   │   └── SecurityTest.php          # 37 tests
│   ├── .env.example
│   └── .env                          # No commitear
└── frontend/                         # Frontend — server-rendered (PHP)
    ├── public/
    │   ├── index.php
    │   └── css/
    │       └── style.css
    └── views/
        ├── layout.php
        ├── login.php
        ├── register.php
        └── dashboard.php
```

---

## Tests

<table>
  <thead>
    <tr>
      <th>Suite</th>
      <th align="center">Tests</th>
      <th>Que valida</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>ValidatorTest</code></td>
      <td align="center">19</td>
      <td>Formatos de email, largo de password, campos vacios</td>
    </tr>
    <tr>
      <td><code>JwtServiceTest</code></td>
      <td align="center">14</td>
      <td>Generacion, validacion, expiracion, integridad de firma</td>
    </tr>
    <tr>
      <td><code>AuthServiceTest</code></td>
      <td align="center">16</td>
      <td>Login, logout, sesion activa</td>
    </tr>
    <tr>
      <td><code>RateLimiterTest</code></td>
      <td align="center">7</td>
      <td>Bloqueo por intentos fallidos</td>
    </tr>
    <tr>
      <td><code>CsrfServiceTest</code></td>
      <td align="center">5</td>
      <td>Generacion y validacion de tokens CSRF</td>
    </tr>
    <tr>
      <td><code>RegisterServiceTest</code></td>
      <td align="center">6</td>
      <td>Registro de usuarios, duplicados, validaciones</td>
    </tr>
    <tr>
      <td><code>SecurityTest</code></td>
      <td align="center">37</td>
      <td>SQL injection, XSS, null byte, JWT manipulation, type confusion</td>
    </tr>
  </tbody>
</table>

```bash
php api/tests/run_tests.php
```

---

## Stack

<table>
  <tr>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=php" width="48" height="48" alt="PHP" />
      <br><sub>PHP 8.2</sub>
    </td>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=mysql" width="48" height="48" alt="MySQL" />
      <br><sub>MySQL / MariaDB</sub>
    </td>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=apache" width="48" height="48" alt="Apache" />
      <br><sub>Apache</sub>
    </td>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=html" width="48" height="48" alt="HTML5" />
      <br><sub>HTML5</sub>
    </td>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=css" width="48" height="48" alt="CSS3" />
      <br><sub>CSS3</sub>
    </td>
    <td align="center" width="96">
      <img src="https://skillicons.dev/icons?i=js" width="48" height="48" alt="JavaScript" />
      <br><sub>JavaScript</sub>
    </td>
  </tr>
</table>

| Componente | Detalle |
|-----------|---------|
| Backend | PHP 8.2 puro (sin frameworks) |
| Base de datos | MySQL / MariaDB con PDO |
| Autenticacion | JWT custom — HMAC SHA-256 |
| Frontend | HTML5 + CSS3 + JavaScript vanilla |
| Tests | Test runner PHP custom (sin PHPUnit) |
| Servidor | Apache + mod_rewrite (XAMPP) |

---

## Licencia

MIT — libre para usar, modificar y distribuir.
