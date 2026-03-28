<?php
/**
 * Archivo: login.php
 * Ubicacion: frontend/views/login.php
 *
 * Vista del formulario de login.
 * El formulario NO se envia como formulario tradicional (no usa action/method).
 * En su lugar, JavaScript envia los datos como JSON a la API via fetch().
 * Esto es lo minimo de JS necesario para consumir una API REST.
 *
 * Relacionado con:
 *   - views/layout.php          -> se renderiza dentro del layout
 *   - api/public/index.php      -> endpoint POST /api/auth/login
 *   - views/dashboard.php       -> redirige aqui si el login es exitoso
 */

$title = 'Iniciar Sesion';

ob_start();
?>

<div class="login-card">
    <h1>Iniciar Sesion</h1>

    <div id="message" class="message" hidden></div>

    <form id="loginForm">
        <div class="field">
            <label for="email">Email</label>
            <input
                type="email"
                id="email"
                name="email"
                required
                autocomplete="email"
                placeholder="tu@email.com"
            >
        </div>

        <div class="field">
            <label for="password">Password</label>
            <input
                type="password"
                id="password"
                name="password"
                required
                minlength="8"
                maxlength="72"
                autocomplete="current-password"
            >
        </div>

        <button type="submit">Entrar</button>
    </form>
        <p style="text-align: center; margin-top: 1rem;">
        <a href="/proyectos/Base/Login/frontend/views/register.php">Crear cuenta</a>
    </p>

</div>

<script nonce="<?= htmlspecialchars($cspNonce) ?>">
// Funcion para leer una cookie por nombre
// document.cookie retorna todas las cookies como un string: "csrf_token=abc123; jwt=xyz789"
// Esta funcion busca la cookie especifica y retorna su valor
function getCookie(name) {
    const cookies = document.cookie.split('; ');
    for (const cookie of cookies) {
        const [key, value] = cookie.split('=');
        if (key === name) return value;
    }
    return null;
}

// Al cargar la pagina, pedir un token CSRF al servidor
// Este token se guarda en una cookie que luego leemos y enviamos en el header
fetch('/proyectos/Base/Login/api/public/api/auth/csrf');

document.getElementById('loginForm').addEventListener('submit', async function(e) {
    e.preventDefault();

    const messageDiv = document.getElementById('message');
    const email = document.getElementById('email').value;
    const password = document.getElementById('password').value;

    const response = await fetch('/proyectos/Base/Login/api/public/api/auth/login', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': getCookie('csrf_token') || ''
        },
        body: JSON.stringify({ email, password })
    });

    const data = await response.json();

    if (response.ok) {
        window.location.href = '/proyectos/Base/Login/frontend/views/dashboard.php';
    } else {
        messageDiv.hidden = false;
        messageDiv.className = 'message error';
        if (data.errors) {
            messageDiv.textContent = Object.values(data.errors).join('. ');
        } else {
            messageDiv.textContent = data.message;
        }
    }
});
</script>


<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
?>
