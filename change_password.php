<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

$userId = (int) ($_SESSION['reset_user_id'] ?? 0);
if ($userId < 1) {
    redirect('login.php');
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');
    if (!verify_csrf()) {
        $error = 'Your session expired. Please try again.';
    } elseif (strlen($password) < PASSWORD_MIN || strlen($password) > PASSWORD_MAX) {
        $error = 'Password must be 8 to 64 characters.';
    } elseif (password_strength($password) === 'Weak') {
        $error = 'Weak passwords cannot be submitted.';
    } elseif ($password !== $confirm) {
        $error = 'Passwords do not match.';
    } else {
        $hist = db()->prepare('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT 3');
        $hist->execute([$userId]);
        foreach ($hist->fetchAll() as $row) {
            if (password_verify($password, (string) $row['password_hash'])) {
                $error = 'You cannot reuse your last three passwords.';
                break;
            }
        }
        if ($error === '') {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            db()->prepare('UPDATE users SET password_hash = ?, failed_logins = 0, lockout_until = 0 WHERE id = ?')->execute([$hash, $userId]);
            db()->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
                ->execute([$userId, $hash, gmdate('c')]);
            $user = db()->prepare('SELECT * FROM users WHERE id = ?');
            $user->execute([$userId]);
            $account = $user->fetch();
            if ($account) {
                send_mail(
                    (string) $account['email'],
                    'Your Atelier password was changed',
                    '<p>Your password was changed successfully. If you did not do this, contact the atelier administrator immediately.</p>'
                    . '<p>IP: ' . e(client_ip()) . '<br>Time: ' . e(date('Y-m-d H:i:s')) . '</p>'
                );
                log_event('password_changed', $userId, (string) $account['username'], true, 'reset flow');
            }
            unset($_SESSION['reset_user_id'], $_SESSION['reset_username'], $_SESSION['pending_user_id']);
            redirect('login.php?password=1');
        }
    }
}

render_header('Change Password', 'login', true);
?>
<section class="panel-page">
  <h1>Change Password</h1>
  <?php if ($error): ?><div class="form-message error"><?= e($error) ?></div><?php endif; ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <div class="field-group">
      <label><?= required_label('New password') ?></label>
      <div class="input-wrapper password-field">
        <input id="new-password" type="password" name="password" required />
        <button type="button" class="toggle-password" aria-label="Show password">Show</button>
      </div>
      <div class="strength-meter" data-strength-for="new-password">Strength: <span>Weak</span></div>
    </div>
    <div class="field-group">
      <label><?= required_label('Re-enter new password') ?></label>
      <div class="input-wrapper"><input type="password" name="confirm_password" required /></div>
    </div>
    <button class="btn btn-primary full-width" type="submit">Save password</button>
  </form>
</section>
<?php
render_footer();
