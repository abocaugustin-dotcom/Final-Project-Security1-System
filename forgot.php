<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

$error = '';
$step = 'user';
$username = trim((string) ($_POST['username'] ?? $_SESSION['reset_username'] ?? ''));
$questions = AUTH_QUESTIONS;

$ipBlock = ip_is_blocked();
if ($ipBlock) {
    $error = 'This IP address is temporarily blocked.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$ipBlock) {
    if (!verify_csrf()) {
        $error = 'Your session expired. Please try again.';
    } elseif (!captcha_ok() && ($_POST['stage'] ?? '') === 'user') {
        $error = 'CAPTCHA is incorrect.';
    } elseif (($_POST['stage'] ?? '') === 'user') {
        $_SESSION['reset_username'] = strtolower($username);
        $user = find_user_by_username(strtolower($username));
        $_SESSION['reset_user_id'] = $user['id'] ?? 0;
        $step = 'question';
    } elseif (($_POST['stage'] ?? '') === 'question') {
        $step = 'question';
        $qid = (int) ($_POST['question_id'] ?? 0);
        $answer = strtolower(trim((string) ($_POST['answer'] ?? '')));
        $confirm = strtolower(trim((string) ($_POST['answer_confirm'] ?? '')));
        $userId = (int) ($_SESSION['reset_user_id'] ?? 0);
        $user = $userId ? find_user_by_username((string) ($_SESSION['reset_username'] ?? '')) : null;
        if ($answer !== $confirm) {
            $error = 'Answers do not match.';
        } elseif (valid_auth_answer($answer)) {
            $error = (string) valid_auth_answer($answer);
        } elseif (!$user) {
            register_failed_login(null, $username);
            $error = 'The security answer is incorrect.';
        } else {
            $row = db()->prepare('SELECT answer_hash FROM security_answers WHERE user_id = ? AND question_id = ? LIMIT 1');
            $row->execute([(int) $user['id'], $qid]);
            $stored = $row->fetch();
            if (!$stored || !password_verify($answer, (string) $stored['answer_hash'])) {
                register_failed_login($user, (string) $user['username']);
                log_event('security_answer_fail', (int) $user['id'], (string) $user['username'], false, 'forgot password');
                $error = 'The security answer is incorrect.';
            } else {
                $code = create_otp((int) $user['id'], 'reset');
                send_otp_email($user, $code, 'reset');
                $_SESSION['pending_user_id'] = (int) $user['id'];
                $_SESSION['pending_purpose'] = 'reset';
                redirect('verify_otp.php');
            }
        }
    }
}

$userId = (int) ($_SESSION['reset_user_id'] ?? 0);
if ($userId && $step === 'question') {
    $rows = db()->prepare('SELECT question_id FROM security_answers WHERE user_id = ?');
    $rows->execute([$userId]);
    $ids = array_map('intval', array_column($rows->fetchAll(), 'question_id'));
    if ($ids) {
        $questions = array_intersect_key(AUTH_QUESTIONS, array_flip($ids));
    }
}

render_header('Forgot Password', 'login', true);
?>
<section class="panel-page">
  <h1>Forgot Password</h1>
  <?php if ($error): ?><div class="form-message error"><?= e($error) ?></div><?php endif; ?>
  <?php if ($step === 'user'): ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <input type="hidden" name="stage" value="user" />
    <div class="field-group">
      <label><?= required_label('Username') ?></label>
      <div class="input-wrapper"><input name="username" required /></div>
    </div>
    <div class="field-group">
      <label><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper"><input name="captcha" required /></div>
      </div>
    </div>
    <button class="btn btn-primary full-width" type="submit">Continue</button>
  </form>
  <?php else: ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <input type="hidden" name="stage" value="question" />
    <div class="field-group">
      <label><?= required_label('Choose one security question') ?></label>
      <div class="input-wrapper">
        <select name="question_id" required>
          <?php foreach ($questions as $id => $text): ?>
            <option value="<?= (int) $id ?>"><?= e($text) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
    </div>
    <div class="field-group">
      <label><?= required_label('Answer') ?></label>
      <div class="input-wrapper"><input name="answer" required /></div>
    </div>
    <div class="field-group">
      <label><?= required_label('Re-enter Answer') ?></label>
      <div class="input-wrapper"><input name="answer_confirm" required /></div>
    </div>
    <button class="btn btn-primary full-width" type="submit">Verify answer</button>
  </form>
  <?php endif; ?>
</section>
<?php
render_footer();
