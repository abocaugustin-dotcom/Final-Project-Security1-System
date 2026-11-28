<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

$user = require_login();

render_header('Dashboard', 'dashboard');
?>
<div class="main-panel dashboard-content">
  <header class="topbar">
    <div>
      <p class="eyebrow"><?= e(SYSTEM_NAME) ?></p>
      <h2>Welcome back, <?= e($user['first_name']) ?></h2>
    </div>
  </header>
  <section class="hero">
    <div class="hero-copy">
      <p class="eyebrow accent">Protected workspace</p>
      <h3>Elegant fits, precise craftsmanship.</h3>
      <p>Your session is protected with a one-time PIN, lockout, and a 15-minute idle timeout.</p>
    </div>
  </section>
  <section class="stats-grid">
    <article class="stat-card"><p>Specialization</p><h3><?= e($user['specialization'] ?: 'Atelier') ?></h3></article>
    <article class="stat-card"><p>Role</p><h3><?= e($user['role'] ?? 'user') ?></h3></article>
    <article class="stat-card"><p>Date joined</p><h3><?= e($user['date_joined'] ?: '—') ?></h3></article>
    <article class="stat-card"><p>Account</p><h3><?= (int) $user['is_active'] === 1 ? 'Active' : 'Pending' ?></h3></article>
  </section>
</div>
<?php
render_footer();
