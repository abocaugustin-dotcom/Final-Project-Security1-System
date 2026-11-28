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
        if (empty($GLOBALS['disable_register'])) {
            $links['register.php'] = 'Register';
        }
        $links['login.php'] = 'Log-in';
    }

    $current = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $html = '<nav class="site-nav" aria-label="Site">';
    foreach ($links as $href => $label) {
        $active = $current === $href ? ' is-active' : '';
        $html .= '<a class="site-nav-link' . $active . '" href="' . e($href) . '">' . e($label) . '</a>';
    }
    $html .= '</nav>';
    return $html;
}

function input_error_class(array $errors, string $name): string
{
    return empty($errors[$name]) ? '' : ' input-error';
}

function countdown_html(int $seconds, string $before, string $after = ' seconds.', string $whenDone = ''): string
{
    $seconds = max(0, $seconds);
    $done = '';
    if ($whenDone === 'reload') {
        $done = ' data-refresh="1"';
    } elseif ($whenDone !== '') {
        $done = ' data-reload="' . e($whenDone) . '"';
    }
    return '<p class="countdown-note">' . e($before)
        . ' <strong class="js-countdown" data-seconds="' . $seconds . '"' . $done . '>' . $seconds . '</strong>'
        . e($after) . '</p>';
}

function render_header(string $title, string $page, bool $authBackdrop = false): void
{
    $user = current_user();
    $idleLeft = 0;
    if (!empty($_SESSION['user_id'])) {
        $last = (int) ($_SESSION['last_activity'] ?? time());
        $idleLeft = max(0, IDLE_TIMEOUT - (time() - $last));
    }
    $homeHref = $user ? 'dashboard.php' : 'home.php';
    ?>
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title><?= e(SYSTEM_NAME) ?> | <?= e($title) ?></title>
    <link rel="stylesheet" href="assets/css/styles.css?v=15" />
  </head>
  <body class="<?= $authBackdrop ? 'auth-page site-shell' : 'site-shell dashboard-page' ?>" data-idle-left="<?= (int) $idleLeft ?>">
    <?php if ($authBackdrop): ?>
    <img class="auth-bg-photo" src="assets/images/atelier-bg.jpg" alt="" decoding="async" fetchpriority="high" />
    <?php endif; ?>
    <header class="site-header">
      <a class="site-brand" href="<?= e($homeHref) ?>"><?= e(SYSTEM_NAME) ?></a>
      <div class="header-tools">
        <?php if ($idleLeft > 0): ?>
        <span class="session-timer">Session ends in <strong class="js-countdown" data-seconds="<?= (int) $idleLeft ?>" data-reload="login.php?timeout=1"><?= (int) $idleLeft ?></strong>s</span>
        <?php endif; ?>
        <?= site_nav($page) ?>
      </div>
    </header>
    <main class="site-main">
    <?php
}

function render_footer(): void
{
    ?>
    </main>
    <footer class="site-footer">
      <p>&copy; <?= date('Y') ?> <?= e(SYSTEM_NAME) ?>. All rights reserved. Personal data is processed under the Data Privacy Act of 2012 (RA 10173). <a href="privacy.php">Privacy Notice</a></p>
    </footer>
    <script src="assets/js/script.js?v=5"></script>
    <script src="assets/js/auth.js?v=2"></script>
    <script src="assets/js/validation.js?v=1"></script>
  </body>
</html>
    <?php
}

function field_error_html(array $errors, string $name): string
{
    if (empty($errors[$name])) {
        return '';
    }
    return '<small class="field-error" id="' . e($name) . '-error">' . e($errors[$name]) . '</small>';
}

function required_label(string $text, bool $required = true): string
{
    $star = $required ? ' <span class="req">*</span>' : ' <span class="optional">(optional)</span>';
    return e($text) . $star;
}
