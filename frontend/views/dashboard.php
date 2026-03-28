<?php
/**
 * Archivo: dashboard.php
 * Ubicacion: frontend/views/dashboard.php
 *
 * Pagina protegida que solo se ve si el usuario esta autenticado.
 * Al cargar, JavaScript consulta GET /api/auth/me para verificar
 * si hay un JWT valido. Si no lo hay, redirige al login.
 *
 * Relacionado con:
 *   - views/layout.php     -> se renderiza dentro del layout
 *   - views/login.php      -> redirige aqui si no hay sesion
 *   - api/public/index.php -> endpoint GET /api/auth/me y POST /api/auth/logout
 */

$title = 'Dashboard';

ob_start();
?>

<div class="dashboard-card">
    <h1>Dashboard</h1>

    <div id="userInfo" class="user-info">
        <p>Cargando...</p>
    </div>

    <button id="logoutBtn">Cerrar Sesion</button>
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

async function checkAuth() {
    const response = await fetch('/proyectos/Base/Login/api/public/api/auth/me');
    const data = await response.json();

    if (!response.ok) {
        window.location.href = '/proyectos/Base/Login/frontend/views/login.php';
        return;
    }

    const info = document.getElementById('userInfo');
    info.innerHTML =
        '<p><strong>Email:</strong> ' + htmlEncode(data.data.email) + '</p>' +
        '<p><strong>ID:</strong> ' + htmlEncode(String(data.data.id)) + '</p>';
}

document.getElementById('logoutBtn').addEventListener('click', async function() {
    await fetch('/proyectos/Base/Login/api/public/api/auth/logout', {
        method: 'POST',
        headers: {
            'X-CSRF-Token': getCookie('csrf_token') || ''
        }
    });
    window.location.href = '/proyectos/Base/Login/frontend/views/login.php';
});

function htmlEncode(str) {
    const div = document.createElement('div');
    div.appendChild(document.createTextNode(str));
    return div.innerHTML;
}

checkAuth();
</script>


<?php
$content = ob_get_clean();
require __DIR__ . '/layout.php';
?>
