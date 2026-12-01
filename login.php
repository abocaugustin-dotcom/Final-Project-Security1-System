<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

if (current_user()) {
    redirect('dashboard.php');
}

$errors = [];
$success = '';
$username = '';
$lockedUntil = 0;
$showForgot = ((int) ($_SESSION['login_fails'] ?? 0)) >= FORGOT_AFTER_FAILS;

if (isset($_GET['registered'])) {
    $success = 'Account created. Enter the one-time PIN sent to your email, or sign in after verification.';
}
if (isset($_GET['timeout'])) {
    $errors['form'] = 'Your session expired after 15 minutes of inactivity.';
}
if (isset($_GET['password'])) {
    $success = 'Successfully Change Password';
}

$ipBlock = ip_is_blocked();
if ($ipBlock) {
    $lockedUntil = $ipBlock;
    $errors['form'] = 'This IP address is temporarily blocked because of too many failed attempts.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$ipBlock) {
    $username = strtolower(trim((string) ($_POST['username'] ?? '')));
    $password = (string) ($_POST['password'] ?? '');

    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
        log_event('CSRF_REJECTED', null, $username, false, 'login');
    } elseif (honeypot_tripped()) {
        log_event('honeypot', null, $username, true, 'Login bot trap');
        $errors['form'] = 'Invalid username or password.';
        register_failed_login(null, $username);
    } else {
        if ($username === '') {
            $errors['username'] = 'Username is required.';
        } elseif (strlen($username) < USERNAME_MIN || strlen($username) > USERNAME_MAX) {
            $errors['username'] = 'Username must be 6–20 characters.';
        }
        if ($password === '') {
            $errors['password'] = 'Password is required.';
        } elseif (strlen($password) < PASSWORD_MIN) {
            $errors['password'] = 'Password must be at least 8 characters.';
        }
        if (!captcha_ok()) {
            $errors['captcha'] = 'CAPTCHA is incorrect.';
            log_event('CAPTCHA_FAILED', null, $username, false, 'login');
        }
        if (!$errors) {
            $user = find_user_by_username($username);
            $now = time();
            if ($user && (int) $user['lockout_until'] > $now) {
                $lockedUntil = (int) $user['lockout_until'];
                $errors['form'] = 'Account locked. Please wait for the countdown to finish.';
            } elseif (!$user || !password_verify($password, (string) $user['password_hash'])) {
                register_failed_login($user, $username);
                if ($user) {
                    $fails = (int) $user['failed_logins'] + 1;
                    $secs = lockout_seconds_for($fails);
                    if ($secs > 0) {
                        $lockedUntil = $now + $secs;
                    }
                }
                $errors['form'] = 'Invalid username or password.';
            } elseif ((int) $user['is_active'] !== 1) {
                $code = create_otp((int) $user['id'], 'register');
                $sent = send_otp_email($user, $code, 'register');
                $_SESSION['otp_delivery_notice'] = otp_delivery_message($sent);
                $_SESSION['pending_user_id'] = (int) $user['id'];
                $_SESSION['pending_purpose'] = 'register';
                redirect('verify_otp.php');
            } else {
                $code = create_otp((int) $user['id'], 'login');
                $sent = send_otp_email($user, $code, 'login');
                $_SESSION['otp_delivery_notice'] = otp_delivery_message($sent);
                $_SESSION['pending_user_id'] = (int) $user['id'];
                $_SESSION['pending_purpose'] = 'login';
                redirect('verify_otp.php');
            }
        }
    }
    $showForgot = ((int) ($_SESSION['login_fails'] ?? 0)) >= FORGOT_AFTER_FAILS;
}

$lockRemaining = max(0, $lockedUntil - time());
$GLOBALS['disable_register'] = $lockRemaining > 0;
$locked = $lockRemaining > 0;
render_header('Log-in', 'login', true);
?>
<section class="panel-page">
  <h1>Log-in</h1>
  <p class="form-lead">Sign in to <?= e(SYSTEM_NAME) ?>. Required fields are marked with a red asterisk.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <?php if ($success): ?><div class="form-message success"><?= e($success) ?></div><?php endif; ?>
  <?php if ($locked): ?>
    <?= countdown_html($lockRemaining, 'Locked. Try again in', ' seconds.', 'reload') ?>
  <?php endif; ?>
  <form method="post" class="lab-form" id="login-form" novalidate>
    <?= csrf_field() ?>
    <input class="hp" type="text" name="website" tabindex="-1" autocomplete="off" aria-hidden="true" />
    <div class="field-group">
      <label for="login-username"><?= required_label('Username') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'username') ?>">
        <input id="login-username" name="username" minlength="6" maxlength="20" value="<?= e($username) ?>" autocomplete="username" required <?= $locked ? 'disabled' : '' ?> />
      </div>
      <?= field_error_html($errors, 'username') ?>
    </div>
    <div class="field-group">
      <label for="login-password"><?= required_label('Password') ?></label>
      <div class="input-wrapper password-field<?= input_error_class($errors, 'password') ?>">
        <input id="login-password" type="password" name="password" minlength="8" autocomplete="current-password" required <?= $locked ? 'disabled' : '' ?> />
        <button type="button" class="toggle-password" aria-label="Show password">Show</button>
      </div>
      <?= field_error_html($errors, 'password') ?>
    </div>
    <div class="field-group">
      <label for="login-captcha"><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper<?= input_error_class($errors, 'captcha') ?>">
          <input id="login-captcha" name="captcha" autocomplete="off" required <?= $locked ? 'disabled' : '' ?> />
        </div>
        <button type="button" class="btn btn-ghost captcha-refresh" <?= $locked ? 'disabled' : '' ?>>Refresh CAPTCHA</button>
      </div>
      <?= field_error_html($errors, 'captcha') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit" <?= $locked ? 'disabled' : '' ?>>Sign in</button>
    <?php if ($showForgot): ?>
      <p class="auth-switch"><a href="forgot.php">Forgot Password? Reset Here</a></p>
    <?php endif; ?>
    <?php if ($locked): ?>
      <p class="auth-switch">Registration is disabled while this account or IP is locked.</p>
    <?php else: ?>
      <p class="auth-switch">No account yet? <a href="register.php">Create one</a></p>
    <?php endif; ?>
  </form>
</section>
<?php
render_footer();
