<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

if (current_user()) {
    redirect('dashboard.php');
}

$error = '';
$success = '';
$username = '';
$lockedUntil = 0;
$showForgot = ((int) ($_SESSION['login_fails'] ?? 0)) >= FORGOT_AFTER_FAILS;

if (isset($_GET['registered'])) {
    $success = 'Account created. Enter the OTP sent to your email, or sign in after verification.';
}
if (isset($_GET['timeout'])) {
    $error = 'Your session expired after 15 minutes of inactivity.';
}
if (isset($_GET['password'])) {
    $success = 'Password updated. Sign in with your new password.';
}

$ipBlock = ip_is_blocked();
if ($ipBlock) {
    $lockedUntil = $ipBlock;
    $error = 'This IP address is temporarily blocked because of too many failed attempts.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$ipBlock) {
    $username = strtolower(trim((string) ($_POST['username'] ?? '')));
    $password = (string) ($_POST['password'] ?? '');

    if (!verify_csrf()) {
        $error = 'Your session expired. Please try again.';
    } elseif (honeypot_tripped()) {
        log_event('honeypot', null, $username, true, 'Login bot trap');
        $error = 'Invalid username or password.';
        register_failed_login(null, $username);
    } elseif (!captcha_ok()) {
        $error = 'CAPTCHA is incorrect.';
    } elseif ($username === '' || $password === '') {
        $error = 'Please enter your username and password.';
    } else {
        $user = find_user_by_username($username);
        $now = time();
        if ($user && (int) $user['lockout_until'] > $now) {
            $lockedUntil = (int) $user['lockout_until'];
            $error = 'Account locked. Please wait for the countdown to finish.';
        } elseif (!$user || !password_verify($password, (string) $user['password_hash'])) {
            register_failed_login($user, $username);
            if ($user && (int) $user['lockout_until'] <= $now) {
                $fails = (int) $user['failed_logins'] + 1;
                $secs = lockout_seconds_for($fails);
                if ($secs > 0) {
                    $lockedUntil = $now + $secs;
                }
            }
            $error = 'Invalid username or password.';
        } elseif ((int) $user['is_active'] !== 1) {
            $code = create_otp((int) $user['id'], 'register');
            send_otp_email($user, $code, 'register');
            $_SESSION['pending_user_id'] = (int) $user['id'];
            $_SESSION['pending_purpose'] = 'register';
            redirect('verify_otp.php');
        } else {
            $code = create_otp((int) $user['id'], 'login');
            send_otp_email($user, $code, 'login');
            $_SESSION['pending_user_id'] = (int) $user['id'];
            $_SESSION['pending_purpose'] = 'login';
            log_event('login_password_ok', (int) $user['id'], $username, true, 'Password accepted, OTP sent');
            redirect('verify_otp.php');
        }
    }
    $showForgot = ((int) ($_SESSION['login_fails'] ?? 0)) >= FORGOT_AFTER_FAILS;
}

$lockRemaining = max(0, $lockedUntil - time());
$GLOBALS['disable_register'] = $lockRemaining > 0;
render_header('Log-in', 'login', true);
?>
<section class="panel-page">
  <h1>Welcome Back</h1>
  <p class="form-lead">Sign in to continue to the atelier workspace.</p>
  <?php if ($error): ?><div class="form-message error"><?= e($error) ?></div><?php endif; ?>
  <?php if ($success): ?><div class="form-message success"><?= e($success) ?></div><?php endif; ?>
  <form method="post" class="lab-form" id="login-form" novalidate>
    <?= csrf_field() ?>
    <input class="hp" type="text" name="website" tabindex="-1" autocomplete="off" aria-hidden="true" />
    <div class="field-group">
      <label><?= required_label('Username') ?></label>
      <div class="input-wrapper"><input name="username" value="<?= e($username) ?>" required <?= $lockRemaining ? 'disabled' : '' ?> /></div>
    </div>
    <div class="field-group">
      <label><?= required_label('Password') ?></label>
      <div class="input-wrapper password-field">
        <input id="login-password" type="password" name="password" required <?= $lockRemaining ? 'disabled' : '' ?> />
        <button type="button" class="toggle-password" aria-label="Show password">Show</button>
      </div>
    </div>
    <div class="field-group">
      <label><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper"><input name="captcha" required <?= $lockRemaining ? 'disabled' : '' ?> /></div>
      </div>
    </div>
    <?php if ($lockRemaining > 0): ?>
      <p class="lockout-note">Locked for <strong id="lock-count"><?= (int) $lockRemaining ?></strong> seconds.</p>
    <?php endif; ?>
    <button class="btn btn-primary full-width" type="submit" <?= $lockRemaining ? 'disabled' : '' ?>>Sign in</button>
    <?php if ($showForgot): ?>
      <p class="auth-switch"><a href="forgot.php">Forgot Password</a></p>
    <?php endif; ?>
    <?php if ($lockRemaining): ?>
      <p class="auth-switch">Registration is disabled while this account or IP is locked.</p>
    <?php else: ?>
      <p class="auth-switch">No account yet? <a href="register.php">Create one</a></p>
    <?php endif; ?>
  </form>
</section>
<?php
render_footer();
