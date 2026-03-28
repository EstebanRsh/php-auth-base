<?php
/**
 * Archivo: register.php
 * Ubicacion: frontend/views/register.php
 *
 * Vista del formulario de registro.
 * Similar a login.php pero con campo de confirmacion de password.
 *
 * Relacionado con:
 *   - views/layout.php          -> se renderiza dentro del layout
 *   - views/login.php           -> enlace para ir al login
 *   - api/public/index.php      -> endpoint POST /api/auth/register
 */

$title = 'Registrarse';

ob_start();
?>

<div class="login-card">
    <h1>Registrarse</h1>

    <div id="message" class="message" hidden></div>

    <form id="registerForm">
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
                autocomplete="new-password"
            >
        </div>

        <div class="field">
            <label for="password_confirmation">Confirmar Password</label>
            <input
                type="password"
                id="password_confirmation"
                name="password_confirmation"
                required
                minlength="8"
                maxlength="72"
                autocomplete="new-password"
            >
        </div>

        <button type="submit">Registrarse</button>
    </form>

    <p style="text-align: center; margin-top: 1rem;">
        <a href="/proyectos/Base/Login/frontend/views/login.php">Ya tengo cuenta</a>
    </p>
</div>

<script nonce="<?= htmlspecialchars($cspNonce) ?>">
function getCookie(name) {
    const cookies = document.cookie.split('; ');
    for (const cookie of cookies) {
        const [key, value] = cookie.split('=');
        if (key === name) return value;
    }
    return null;
}

fetch('/proyectos/Base/Login/api/public/api/auth/csrf');

document.getElementById('registerForm').addEventListener('submit', async function(e) {
    e.preventDefault();

    const messageDiv = document.getElementById('message');
    const email = document.getElementById('email').value;
    const password = document.getElementById('password').value;
    const passwordConfirmation = document.getElementById('password_confirmation').value;

    const response = await fetch('/proyectos/Base/Login/api/public/api/auth/register', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': getCookie('csrf_token') || ''
        },
        body: JSON.stringify({ email, password, password_confirmation: passwordConfirmation })
    });

    const data = await response.json();

    messageDiv.hidden = false;

    if (response.ok) {
        messageDiv.className = 'message success';
        messageDiv.textContent = 'Registro exitoso. Redirigiendo al login...';
        setTimeout(function() {
            window.location.href = '/proyectos/Base/Login/frontend/views/login.php';
        }, 2000);
    } else {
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
