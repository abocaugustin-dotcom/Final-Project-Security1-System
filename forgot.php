<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

no_store();
$errors = [];
$step = 'user';
$username = trim((string) ($_POST['username'] ?? $_SESSION['reset_username'] ?? ''));
$questions = AUTH_QUESTIONS;

$ipBlock = ip_is_blocked();
if ($ipBlock) {
    $errors['form'] = 'This IP address is temporarily blocked.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$ipBlock) {
    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
        log_event('CSRF_REJECTED', null, strtolower($username), false, 'forgot password');
    } elseif (($_POST['stage'] ?? '') === 'user') {
        if (trim($username) === '') {
            $errors['username'] = 'Username is required.';
        } elseif (strlen($username) < USERNAME_MIN || strlen($username) > USERNAME_MAX) {
            $errors['username'] = 'Username must be 6–20 characters.';
        }
        if (!captcha_ok()) {
            $errors['captcha'] = 'CAPTCHA is incorrect.';
            log_event('CAPTCHA_FAILED', null, strtolower($username), false, 'forgot password');
        }
        if (!$errors) {
            $_SESSION['reset_username'] = strtolower($username);
            $user = find_user_by_username(strtolower($username));
            $_SESSION['reset_candidate_id'] = $user ? (int) $user['id'] : 0;
            $step = 'question';
        }
    } elseif (($_POST['stage'] ?? '') === 'question') {
        $step = 'question';
        $qid = (int) ($_POST['question_id'] ?? 0);
        $answer = strtolower(trim((string) ($_POST['answer'] ?? '')));
        $confirm = strtolower(trim((string) ($_POST['answer_confirm'] ?? '')));
        $userId = (int) ($_SESSION['reset_candidate_id'] ?? 0);
        $user = $userId ? find_user_by_username((string) ($_SESSION['reset_username'] ?? '')) : null;
        if ($qid < 1) {
            $errors['question_id'] = 'Choose one security question.';
        }
        if ($answer === '') {
            $errors['answer'] = 'Answer is required.';
        }
        if ($confirm === '') {
            $errors['answer_confirm'] = 'Re-enter your answer.';
        } elseif ($answer !== $confirm) {
            $errors['answer_confirm'] = 'Answers do not match.';
        } elseif (valid_auth_answer($answer)) {
            $errors['answer'] = (string) valid_auth_answer($answer);
        } elseif (!$user) {
            register_failed_login(null, $username);
            $errors['answer'] = 'The security answer is incorrect.';
        } else {
            $row = db()->prepare('SELECT answer_hash FROM security_answers WHERE user_id = ? AND question_id = ? LIMIT 1');
            $row->execute([(int) $user['id'], $qid]);
            $stored = $row->fetch();
            if (!$stored || !password_verify($answer, (string) $stored['answer_hash'])) {
                register_failed_login($user, (string) $user['username']);
                log_event('security_answer_fail', (int) $user['id'], (string) $user['username'], false, 'forgot password');
                $errors['answer'] = 'The security answer is incorrect.';
            } else {
                $code = create_otp((int) $user['id'], 'reset');
                $sent = send_otp_email($user, $code, 'reset');
                $_SESSION['otp_delivery_notice'] = otp_delivery_message($sent);
                log_event('RESET_REQUESTED', (int) $user['id'], (string) $user['username'], true, 'Security answer verified');
                $_SESSION['pending_user_id'] = (int) $user['id'];
                $_SESSION['pending_purpose'] = 'reset';
                redirect('verify_otp.php');
            }
        }
    }
}

$userId = (int) ($_SESSION['reset_candidate_id'] ?? 0);
if ($userId && $step === 'question') {
    $rows = db()->prepare('SELECT question_id FROM security_answers WHERE user_id = ?');
    $rows->execute([$userId]);
    $ids = array_map('intval', array_column($rows->fetchAll(), 'question_id'));
    if ($ids) {
        $questions = array_intersect_key(AUTH_QUESTIONS, array_flip($ids));
    }
} elseif ($step === 'question') {
    $questions = array_intersect_key(AUTH_QUESTIONS, array_flip([1, 2, 3]));
}

render_header('Forgot Password', 'login', true);
?>
<section class="panel-page">
  <h1>Forgot Password</h1>
  <p class="form-lead">Recover your <?= e(SYSTEM_NAME) ?> account. Required fields are marked with a red asterisk.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <?php if ($step === 'user'): ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <input type="hidden" name="stage" value="user" />
    <div class="field-group">
      <label for="forgot-username"><?= required_label('Username') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'username') ?>">
        <input id="forgot-username" name="username" minlength="6" maxlength="20" value="<?= e($username) ?>" required />
      </div>
      <?= field_error_html($errors, 'username') ?>
    </div>
    <div class="field-group">
      <label for="forgot-captcha"><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper<?= input_error_class($errors, 'captcha') ?>">
          <input id="forgot-captcha" name="captcha" required />
        </div>
        <button type="button" class="btn btn-ghost captcha-refresh">Refresh CAPTCHA</button>
      </div>
      <?= field_error_html($errors, 'captcha') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Continue</button>
    <p class="auth-switch"><a href="login.php">Back to Log-in</a></p>
  </form>
  <?php else: ?>
  <form method="post" class="lab-form">
    <?= csrf_field() ?>
    <input type="hidden" name="stage" value="question" />
    <div class="field-group">
      <label for="forgot-question"><?= required_label('Choose one security question') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'question_id') ?>">
        <select id="forgot-question" name="question_id" required>
          <?php foreach ($questions as $id => $text): ?>
            <option value="<?= (int) $id ?>"><?= e($text) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <?= field_error_html($errors, 'question_id') ?>
    </div>
    <div class="field-group">
      <label for="forgot-answer"><?= required_label('Answer') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'answer') ?>">
        <input id="forgot-answer" name="answer" required />
      </div>
      <?= field_error_html($errors, 'answer') ?>
    </div>
    <div class="field-group">
      <label for="forgot-answer-confirm"><?= required_label('Re-enter Answer') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'answer_confirm') ?>">
        <input id="forgot-answer-confirm" name="answer_confirm" required />
      </div>
      <?= field_error_html($errors, 'answer_confirm') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Verify answer</button>
  </form>
  <?php endif; ?>
</section>
<?php
render_footer();
