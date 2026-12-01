<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

no_store();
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

$errors = [];
$info = (string) ($_SESSION['otp_delivery_notice'] ?? 'Enter the one-time PIN sent to your email.');
unset($_SESSION['otp_delivery_notice']);
$otpStmt = db()->prepare('SELECT * FROM otps WHERE user_id = ? AND purpose = ? AND used = 0 ORDER BY id DESC LIMIT 1');
$otpStmt->execute([$userId, $purpose]);
$otp = $otpStmt->fetch();

if (isset($_POST['resend'])) {
    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
        log_event('CSRF_REJECTED', $userId, (string) $user['username'], false, 'OTP verification');
    } elseif ($otp && (time() - (int) $otp['created_at']) < OTP_RESEND_COOLDOWN) {
        $errors['form'] = 'Please wait for the countdown before requesting a new PIN.';
    } elseif (otp_resend_count($userId, $purpose) >= OTP_RESEND_MAX) {
        $errors['form'] = 'Maximum of 3 PIN resends within 15 minutes reached.';
    } else {
        $code = create_otp($userId, $purpose);
        $sent = send_otp_email($user, $code, $purpose);
        $info = otp_delivery_message($sent);
        $otpStmt->execute([$userId, $purpose]);
        $otp = $otpStmt->fetch();
    }
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = trim((string) ($_POST['otp'] ?? ''));
    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
    } elseif (!preg_match('/^\d{6}$/', $code)) {
        $errors['otp'] = 'Enter the 6-digit PIN.';
    } elseif (!$otp) {
        $errors['otp'] = 'No active PIN found. Request a new one-time PIN.';
    } elseif ((int) $otp['expires_at'] < time()) {
        db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
        $errors['otp'] = 'This PIN has expired.';
        log_event('OTP_FAILED', $userId, (string) $user['username'], false, 'expired');
    } elseif (!password_verify($code, (string) $otp['code_hash'])) {
        $tries = (int) $otp['tries'] + 1;
        db()->prepare('UPDATE otps SET tries = ? WHERE id = ?')->execute([$tries, $otp['id']]);
        log_event('OTP_FAILED', $userId, (string) $user['username'], false, 'incorrect');
        maybe_block_ip();
        if ($tries >= OTP_MAX_TRIES) {
            db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
            $errors['otp'] = 'Too many incorrect PINs. The one-time PIN was cancelled.';
        } else {
            $errors['otp'] = 'Incorrect PIN.';
        }
    } else {
        db()->prepare('UPDATE otps SET used = 1 WHERE id = ?')->execute([$otp['id']]);
        if ($purpose === 'register') {
            db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$userId]);
            unset($_SESSION['pending_user_id'], $_SESSION['pending_purpose']);
            log_event('ACCOUNT_VERIFIED', $userId, (string) $user['username'], true, 'Registration email verified');
            redirect('login.php?registered=1');
        }
        if ($purpose === 'reset') {
            $_SESSION['reset_user_id'] = $userId;
            unset($_SESSION['pending_user_id'], $_SESSION['pending_purpose'], $_SESSION['reset_candidate_id']);
            log_event('OTP_SENT', $userId, (string) $user['username'], true, 'Reset PIN accepted');
            redirect('change_password.php');
        }
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['last_activity'] = time();
        unset($_SESSION['pending_user_id'], $_SESSION['pending_purpose']);
        clear_login_failures($userId);
        log_event('LOGIN_SUCCESS', $userId, (string) $user['username'], true, $purpose);
        redirect('dashboard.php');
    }
}

$pinLeft = $otp ? max(0, (int) $otp['expires_at'] - time()) : 0;
$resendLeft = $otp ? max(0, OTP_RESEND_COOLDOWN - (time() - (int) $otp['created_at'])) : 0;

render_header('Verify One-Time PIN', 'login', true);
?>
<section class="panel-page">
  <h1>One-Time PIN</h1>
  <p class="form-lead"><?= e($info) ?> Required fields are marked with a red asterisk.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <?php if ($pinLeft > 0): ?>
    <?= countdown_html($pinLeft, 'This PIN expires in', ' seconds.', 'reload') ?>
  <?php endif; ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <div class="field-group">
      <label for="otp-code"><?= required_label('One-Time PIN') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'otp') ?>">
        <input id="otp-code" name="otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6-digit PIN" required />
      </div>
      <?= field_error_html($errors, 'otp') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Verify PIN</button>
    <?php if ($resendLeft > 0): ?>
      <?= countdown_html($resendLeft, 'You can resend a PIN in', ' seconds.') ?>
      <button class="btn btn-ghost full-width" type="submit" name="resend" value="1" disabled>Resend PIN</button>
    <?php else: ?>
      <button class="btn btn-ghost full-width" type="submit" name="resend" value="1">Resend PIN</button>
    <?php endif; ?>
  </form>
  <p class="form-lead">For local demos without SMTP, open the latest file in the <code>data/mail</code> folder to read the PIN.</p>
</section>
<?php
render_footer();
