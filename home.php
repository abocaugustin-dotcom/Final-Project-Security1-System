<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

if (current_user()) {
    redirect('dashboard.php');
}

render_header('Home', 'home', true);
?>
<section class="hero-home">
  <p class="eyebrow accent">Secure tailoring workspace</p>
  <h1>The Art of Bespoke Fit</h1>
  <p>Register an atelier account, verify your email, and manage fittings with protected personal records.</p>
  <div class="hero-buttons">
    <a class="btn btn-primary" href="register.php">Create account</a>
    <a class="btn btn-ghost" href="login.php">Log-in</a>
  </div>
</section>
<?php
render_footer();
