<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

$userId = (int) ($_SESSION['pending_user_id'] ?? 0);
$purpose = (string) ($_SESSION['pending_purpose'] ?? 'login');
if ($userId < 1) {
    redirect('login.php');
}

$stmt = db()->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
$stmt->execute([$userId]);
$user = $stmt->fetch();
if (!$user) {
    redirect('login.php');
}

$error = '';
$info = 'A 6-digit code was sent to your email. It expires in 5 minutes.';
$otpStmt = db()->prepare('SELECT * FROM otps WHERE user_id = ? AND purpose = ? AND used = 0 ORDER BY id DESC LIMIT 1');
$otpStmt->execute([$userId, $purpose]);
$otp = $otpStmt->fetch();

if (isset($_POST['resend'])) {
    if (!verify_csrf()) {
        $error = 'Your session expired. Please try again.';
    } elseif ($otp && (time() - (int) $otp['created_at']) < OTP_RESEND_COOLDOWN) {
        $error = 'Please wait 60 seconds before requesting a new code.';
    } elseif (otp_resend_count($userId, $purpose) >= OTP_RESEND_MAX) {
        $error = 'Maximum of 3 OTP resends within 15 minutes reached.';
    } else {
        $code = create_otp($userId, $purpose);
        send_otp_email($user, $code, $purpose);
        $info = 'A new code was sent.';
    }
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = trim((string) ($_POST['otp'] ?? ''));
    if (!verify_csrf()) {
        $error = 'Your session expired. Please try again.';
    } elseif (!preg_match('/^\d{6}$/', $code)) {
        $error = 'Enter the 6-digit code.';
    } elseif (!$otp) {
        $error = 'No active code found. Request a new OTP.';
    } elseif ((int) $otp['expires_at'] < time()) {
        db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
        $error = 'This code has expired.';
        log_event('otp_fail', $userId, (string) $user['username'], false, 'expired');
    } elseif (!password_verify($code, (string) $otp['code_hash'])) {
        $tries = (int) $otp['tries'] + 1;
        db()->prepare('UPDATE otps SET tries = ? WHERE id = ?')->execute([$tries, $otp['id']]);
        log_event('otp_fail', $userId, (string) $user['username'], false, 'incorrect');
        maybe_block_ip();
        if ($tries >= OTP_MAX_TRIES) {
            db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
            $error = 'Too many incorrect codes. The OTP was cancelled.';
        } else {
            $error = 'Incorrect code.';
        }
    } else {
        db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
        if ($purpose === 'register') {
            db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$userId]);
        }
        if ($purpose === 'reset') {
            $_SESSION['reset_user_id'] = $userId;
            unset($_SESSION['pending_user_id'], $_SESSION['pending_purpose']);
            log_event('otp_ok', $userId, (string) $user['username'], true, 'reset');
            redirect('change_password.php');
        }
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['last_activity'] = time();
        unset($_SESSION['pending_user_id'], $_SESSION['pending_purpose']);
        clear_login_failures($userId);
        log_event('login_success', $userId, (string) $user['username'], true, $purpose);
        redirect('dashboard.php');
    }
}

render_header('Verify OTP', 'login', true);
?>
<section class="panel-page">
  <h1>Email verification</h1>
  <p class="form-lead"><?= e($info) ?></p>
  <?php if ($error): ?><div class="form-message error"><?= e($error) ?></div><?php endif; ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <div class="field-group">
      <label><?= required_label('One-Time Password') ?></label>
      <div class="input-wrapper"><input name="otp" inputmode="numeric" maxlength="6" required /></div>
    </div>
    <button class="btn btn-primary full-width" type="submit">Verify code</button>
    <button class="btn btn-ghost full-width" type="submit" name="resend" value="1">Resend OTP</button>
  </form>
  <p class="form-lead">For local demos without SMTP, open the latest file in the <code>data/mail</code> folder to read the code.</p>
</section>
<?php
render_footer();
