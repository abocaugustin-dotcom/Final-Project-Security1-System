<?php
declare(strict_types=1);

function site_nav(string $page): string
{
    $user = current_user();
    $links = [];
    if ($user) {
        $links['dashboard.php'] = 'Home';
        if (($user['role'] ?? '') === 'admin') {
            $links['admin_dashboard.php'] = 'Security Monitor';
        }
        $links['logout.php'] = 'Log-out';
    } elseif ($page === 'login') {
        $links['home.php'] = 'Home';
        if (empty($GLOBALS['disable_register'])) {
            $links['register.php'] = 'Register';
        }
    } elseif ($page === 'register') {
        $links['home.php'] = 'Home';
        $links['login.php'] = 'Log-in';
    } else {
        $links['home.php'] = 'Home';
        $links['register.php'] = 'Register';
        $links['login.php'] = 'Log-in';
    }

    $html = '<nav class="site-nav">';
    foreach ($links as $href => $label) {
        $active = basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) === $href ? ' is-active' : '';
        $html .= '<a class="site-nav-link' . $active . '" href="' . e($href) . '">' . e($label) . '</a>';
    }
    $html .= '</nav>';
    return $html;
}

function render_header(string $title, string $page, bool $authBackdrop = false): void
{
    $idleLeft = 0;
    if (!empty($_SESSION['user_id'])) {
        $last = (int) ($_SESSION['last_activity'] ?? time());
        $idleLeft = max(0, IDLE_TIMEOUT - (time() - $last));
    }
    ?>
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title><?= e(SYSTEM_NAME) ?> | <?= e($title) ?></title>
    <link rel="stylesheet" href="assets/css/styles.css?v=10" />
  </head>
  <body class="<?= $authBackdrop ? 'auth-page site-shell' : 'site-shell dashboard-page' ?>" data-idle-left="<?= (int) $idleLeft ?>">
    <?php if ($authBackdrop): ?>
    <img class="auth-bg-photo" src="assets/images/atelier-bg.jpg" alt="" decoding="async" fetchpriority="high" />
    <?php endif; ?>
    <header class="site-header">
      <div class="site-brand"><?= e(SYSTEM_NAME) ?></div>
      <?= site_nav($page) ?>
    </header>
    <main class="site-main">
    <?php
}

function render_footer(): void
{
    ?>
    </main>
    <footer class="site-footer">
      <p>&copy; <?= date('Y') ?> <?= e(SYSTEM_NAME) ?>. All rights reserved. Personal data is processed under the Data Privacy Act of 2012 (RA 10173).</p>
    </footer>
    <script src="assets/js/script.js?v=4"></script>
    <script src="assets/js/auth.js?v=1"></script>
  </body>
</html>
    <?php
}

function field_error_html(array $errors, string $name): string
{
    if (empty($errors[$name])) {
        return '';
    }
    return '<small class="field-error">' . e($errors[$name]) . '</small>';
}

function required_label(string $text, bool $required = true): string
{
    $star = $required ? ' <span class="req">*</span>' : ' <span class="optional">(optional)</span>';
    return e($text) . $star;
}
