<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

$user = require_login();
$displayName = trim($user['first_name'] . ' ' . ($user['family_name'] ?: ($user['last_name'] ?? '')));

render_header('Dashboard', 'dashboard');
?>
<div class="app-shell">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-mark">S</div>
      <div>
        <h1>Stitching</h1>
        <p>Tailoring Suite</p>
      </div>
    </div>
    <nav class="nav-menu" aria-label="Main navigation">
      <a class="nav-item active" href="dashboard.php"><span>Overview</span></a>
      <a class="nav-item" href="#orders"><span>Orders</span></a>
      <a class="nav-item" href="#inventory"><span>Inventory</span></a>
      <?php if (($user['role'] ?? '') === 'admin'): ?>
      <a class="nav-item" href="admin_dashboard.php"><span>Security</span></a>
      <?php endif; ?>
    </nav>
    <div class="sidebar-actions">
      <span class="btn btn-light"><?= e($displayName) ?></span>
      <a class="btn btn-accent" href="logout.php">Logout</a>
    </div>
  </aside>
  <main class="main-panel">
    <header class="topbar">
      <div>
        <p class="eyebrow">Welcome back, <?= e($user['first_name']) ?></p>
        <h2>Tailoring dashboard</h2>
      </div>
    </header>
    <section class="hero">
      <div class="hero-copy">
        <p class="eyebrow accent">Protected workspace</p>
        <h3>Elegant fits, precise craftsmanship.</h3>
        <p>Your session is protected with OTP, lockout, and a 15-minute idle timeout.</p>
      </div>
    </section>
    <section class="stats-grid">
      <article class="stat-card"><p>Specialization</p><h3><?= e($user['specialization'] ?: 'Atelier') ?></h3></article>
      <article class="stat-card"><p>Role</p><h3><?= e($user['role'] ?? 'user') ?></h3></article>
      <article class="stat-card"><p>Date joined</p><h3><?= e($user['date_joined'] ?: '—') ?></h3></article>
      <article class="stat-card"><p>Account</p><h3><?= (int) $user['is_active'] === 1 ? 'Active' : 'Pending' ?></h3></article>
    </section>
  </main>
</div>
<?php
render_footer();
