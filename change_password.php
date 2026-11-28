<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

no_store();
$userId = (int) ($_SESSION['reset_user_id'] ?? 0);
if ($userId < 1) {
    redirect('login.php');
}

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');
    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
        log_event('CSRF_REJECTED', $userId, '', false, 'change password');
    } else {
        if (strlen($password) < PASSWORD_MIN || strlen($password) > PASSWORD_MAX) {
            $errors['password'] = 'Password must be 8 to 64 characters.';
        } elseif (password_strength($password) === 'Weak') {
            $errors['password'] = 'Weak passwords cannot be submitted.';
        }
        if ($confirm === '') {
            $errors['confirm_password'] = 'Re-enter your new password.';
        } elseif ($password !== $confirm) {
            $errors['confirm_password'] = 'Mismatch Password';
        }
        if (!$errors) {
            $hist = db()->prepare('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT 3');
            $hist->execute([$userId]);
            foreach ($hist->fetchAll() as $row) {
                if (password_verify($password, (string) $row['password_hash'])) {
                    $errors['password'] = 'You cannot reuse a recent password.';
                    break;
                }
            }
        }
        if (!$errors) {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            db()->prepare('UPDATE users SET password_hash = ?, failed_logins = 0, lockout_until = 0 WHERE id = ?')->execute([$hash, $userId]);
            db()->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
                ->execute([$userId, $hash, gmdate('c')]);
            $user = db()->prepare('SELECT * FROM users WHERE id = ?');
            $user->execute([$userId]);
            $account = $user->fetch();
            if ($account) {
                $sent = send_mail(
                    (string) $account['email'],
                    'Your Atelier password was changed',
                    '<p>Successfully Change Password.</p>'
                    . '<p>If you did not change this password, reset your password immediately: <a href="' . e(((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? 'localhost') . '/forgot.php') . '">Forgot Password? Reset Here</a>.</p>'
                    . '<p>Failed attempts: 0 (password changed successfully)</p>'
                    . '<p>Date and time: ' . e(ph_now()) . '</p>'
                    . '<p>IP address: ' . e(client_ip()) . '</p>'
                    . '<p>Browser: ' . e(user_agent()) . '</p>'
                );
                log_event('ALERT_EMAIL_SENT', $userId, (string) $account['username'], $sent, 'Password changed notification email');
                log_event('PASSWORD_CHANGED', $userId, (string) $account['username'], true, 'reset flow');
            }
            unset($_SESSION['reset_user_id'], $_SESSION['reset_username'], $_SESSION['reset_candidate_id'], $_SESSION['pending_user_id']);
            redirect('login.php?password=1');
        }
    }
}

render_header('Change Password', 'login', true);
?>
<section class="panel-page">
  <h1>Change Password</h1>
  <p class="form-lead">Set a new password for <?= e(SYSTEM_NAME) ?>. Required fields are marked with a red asterisk.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <div class="field-group">
      <label for="new-password"><?= required_label('New password') ?></label>
      <div class="input-wrapper password-field<?= input_error_class($errors, 'password') ?>">
        <input id="new-password" type="password" name="password" required />
        <button type="button" class="toggle-password" aria-label="Show password">Show</button>
      </div>
      <div class="strength-meter" data-strength-for="new-password">Strength: <span>Weak</span></div>
      <?= field_error_html($errors, 'password') ?>
    </div>
    <div class="field-group">
      <label for="confirm-password"><?= required_label('Re-enter new password') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'confirm_password') ?>">
        <input id="confirm-password" type="password" name="confirm_password" required />
      </div>
      <?= field_error_html($errors, 'confirm_password') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Save password</button>
  </form>
</section>
<?php
render_footer();
