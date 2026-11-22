<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

if (current_user()) {
    redirect('dashboard.php');
}

$errors = [];
$values = [
    'id_number' => '',
    'first_name' => '',
    'middle_name' => '',
    'family_name' => '',
    'name_extension' => '',
    'birthdate' => '',
    'address' => '',
    'email' => '',
    'username' => '',
    'contact_number' => '',
    'specialization' => '',
    'date_joined' => '',
    'fabric_notes' => '',
    'q1' => '',
    'q2' => '',
    'q3' => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    foreach ($values as $key => $unused) {
        $values[$key] = trim((string) ($_POST[$key] ?? ''));
    }
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');
    $a1 = trim((string) ($_POST['a1'] ?? ''));
    $a2 = trim((string) ($_POST['a2'] ?? ''));
    $a3 = trim((string) ($_POST['a3'] ?? ''));
    $consent = isset($_POST['consent']);

    if (!verify_csrf()) {
        $errors['form'] = 'Your session expired. Please try again.';
    }
    if (honeypot_tripped()) {
        log_event('honeypot', null, $values['username'], true, 'Registration bot trap');
        redirect('login.php?registered=1');
    }
    if (!captcha_ok()) {
        $errors['captcha'] = 'CAPTCHA is incorrect.';
    }
    if (!preg_match('/^\d{4}-\d{4}$/', $values['id_number'])) {
        $errors['id_number'] = 'ID Number must follow the format xxxx-xxxx.';
    }
    $fn = valid_name($values['first_name'], true);
    if ($fn) {
        $errors['first_name'] = $fn;
    }
    $mn = valid_name($values['middle_name'], false);
    if ($mn) {
        $errors['middle_name'] = $mn;
    }
    $ln = valid_name($values['family_name'], true);
    if ($ln) {
        $errors['family_name'] = $ln;
    }
    $ne = valid_name($values['name_extension'], false);
    if ($ne) {
        $errors['name_extension'] = $ne;
    }
    if ($values['birthdate'] === '') {
        $errors['birthdate'] = 'Birthdate is required.';
    } else {
        $birth = DateTime::createFromFormat('Y-m-d', $values['birthdate']);
        if (!$birth) {
            $errors['birthdate'] = 'Enter a valid birthdate.';
        } else {
            $age = (int) $birth->diff(new DateTime('today'))->y;
            if ($age < 18) {
                $errors['birthdate'] = 'You must be at least 18 years old.';
            }
        }
    }
    if (strlen($values['address']) < 8) {
        $errors['address'] = 'Enter your complete address.';
    }
    if (!filter_var($values['email'], FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Enter a valid email address.';
    }
    $userErr = valid_username($values['username']);
    if ($userErr) {
        $errors['username'] = $userErr;
    }
    if (!preg_match('/^09\d{9}$/', $values['contact_number'])) {
        $errors['contact_number'] = 'Contact number must be an 11-digit PH mobile number starting with 09.';
    }
    if (!in_array($values['specialization'], SPECIALIZATIONS, true)) {
        $errors['specialization'] = 'Select a specialization.';
    }
    if ($values['date_joined'] === '') {
        $errors['date_joined'] = 'Date joined is required.';
    }
    if (strlen($values['fabric_notes']) < 3) {
        $errors['fabric_notes'] = 'Please describe preferred fabrics or notes.';
    }
    if (strlen($password) < PASSWORD_MIN || strlen($password) > PASSWORD_MAX) {
        $errors['password'] = 'Password must be 8 to 64 characters.';
    } elseif (password_strength($password) === 'Weak') {
        $errors['password'] = 'Weak passwords cannot be submitted.';
    }
    if ($password !== $confirm) {
        $errors['confirm_password'] = 'Re-enter Password must match.';
    }
    $qids = [(int) $values['q1'], (int) $values['q2'], (int) $values['q3']];
    if (in_array(0, $qids, true) || count(array_unique($qids)) !== 3) {
        $errors['questions'] = 'Select three different authentication questions.';
    }
    foreach ([$a1, $a2, $a3] as $idx => $ans) {
        $ae = valid_auth_answer($ans);
        if ($ae) {
            $errors['a' . ($idx + 1)] = $ae;
        }
    }
    if (!$consent) {
        $errors['consent'] = 'You must agree to the Privacy Notice to continue.';
    }

    if (!$errors) {
        $pdo = db();
        $dup = $pdo->prepare('SELECT username, email FROM users WHERE username = ? OR email = ? LIMIT 1');
        $dup->execute([$values['username'], $values['email']]);
        $found = $dup->fetch();
        if ($found) {
            if (strcasecmp((string) $found['username'], $values['username']) === 0) {
                $errors['username'] = 'That username is already taken.';
            } else {
                $errors['email'] = 'That email is already registered.';
            }
        }
    }

    if (!$errors) {
        $age = (int) DateTime::createFromFormat('Y-m-d', $values['birthdate'])->diff(new DateTime('today'))->y;
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $now = gmdate('c');
        $pdo = db();
        $pdo->prepare(
            'INSERT INTO users (id_number, first_name, middle_name, family_name, last_name, name_extension, birthdate, age, address, email, username, password_hash, contact_number, specialization, date_joined, fabric_notes, role, is_active, consent_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)'
        )->execute([
            encrypt_field($values['id_number']),
            $values['first_name'],
            $values['middle_name'],
            $values['family_name'],
            $values['family_name'],
            $values['name_extension'],
            $values['birthdate'],
            $age,
            encrypt_field($values['address']),
            $values['email'],
            $values['username'],
            $hash,
            $values['contact_number'],
            $values['specialization'],
            $values['date_joined'],
            $values['fabric_notes'],
            'user',
            $now,
            $now,
        ]);
        $userId = (int) $pdo->lastInsertId();
        $pdo->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
            ->execute([$userId, $hash, $now]);
        $answers = [$a1, $a2, $a3];
        $ins = $pdo->prepare('INSERT INTO security_answers (user_id, question_id, answer_hash) VALUES (?, ?, ?)');
        foreach ($qids as $i => $qid) {
            $ins->execute([$userId, $qid, password_hash(strtolower($answers[$i]), PASSWORD_DEFAULT)]);
        }
        $user = find_user_by_username($values['username']);
        $code = create_otp($userId, 'register');
        if ($user) {
            send_otp_email($user, $code, 'register');
        }
        log_event('register', $userId, $values['username'], true, 'Account created, OTP sent');
        $_SESSION['pending_user_id'] = $userId;
        $_SESSION['pending_purpose'] = 'register';
        redirect('verify_otp.php');
    }
}

render_header('Register', 'register', true);
?>
<section class="panel-page wide">
  <h1>Create Atelier Account</h1>
  <p class="form-lead">Required fields are marked with a red asterisk.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <form method="post" class="lab-form" id="register-form" novalidate>
    <?= csrf_field() ?>
    <input class="hp" type="text" name="website" tabindex="-1" autocomplete="off" aria-hidden="true" />

    <h2>Core information</h2>
    <div class="field-group">
      <label><?= required_label('ID Number') ?></label>
      <div class="input-wrapper"><input name="id_number" value="<?= e($values['id_number']) ?>" placeholder="xxxx-xxxx" required /></div>
      <?= field_error_html($errors, 'id_number') ?>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label><?= required_label('First Name') ?></label>
        <div class="input-wrapper"><input name="first_name" value="<?= e($values['first_name']) ?>" required /></div>
        <?= field_error_html($errors, 'first_name') ?>
      </div>
      <div class="field-group">
        <label><?= required_label('Middle Name', false) ?></label>
        <div class="input-wrapper"><input name="middle_name" value="<?= e($values['middle_name']) ?>" /></div>
        <?= field_error_html($errors, 'middle_name') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label><?= required_label('Family Name') ?></label>
        <div class="input-wrapper"><input name="family_name" value="<?= e($values['family_name']) ?>" required /></div>
        <?= field_error_html($errors, 'family_name') ?>
      </div>
      <div class="field-group">
        <label><?= required_label('Name Extension', false) ?></label>
        <div class="input-wrapper"><input name="name_extension" value="<?= e($values['name_extension']) ?>" placeholder="Jr., III" /></div>
        <?= field_error_html($errors, 'name_extension') ?>
      </div>
    </div>
    <div class="field-group">
      <label><?= required_label('Birthdate') ?></label>
      <div class="input-wrapper"><input type="date" name="birthdate" value="<?= e($values['birthdate']) ?>" required /></div>
      <?= field_error_html($errors, 'birthdate') ?>
    </div>
    <div class="field-group">
      <label><?= required_label('Complete Address') ?></label>
      <div class="input-wrapper"><input name="address" value="<?= e($values['address']) ?>" required /></div>
      <?= field_error_html($errors, 'address') ?>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label><?= required_label('Email') ?></label>
        <div class="input-wrapper"><input type="email" name="email" value="<?= e($values['email']) ?>" required /></div>
        <?= field_error_html($errors, 'email') ?>
      </div>
      <div class="field-group">
        <label><?= required_label('Username') ?></label>
        <div class="input-wrapper"><input name="username" value="<?= e($values['username']) ?>" required /></div>
        <?= field_error_html($errors, 'username') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label><?= required_label('Password') ?></label>
        <div class="input-wrapper password-field">
          <input id="register-password" type="password" name="password" required />
          <button type="button" class="toggle-password" aria-label="Show password">Show</button>
        </div>
        <div class="strength-meter" data-strength-for="register-password">Strength: <span>Weak</span></div>
        <?= field_error_html($errors, 'password') ?>
      </div>
      <div class="field-group">
        <label><?= required_label('Re-enter Password') ?></label>
        <div class="input-wrapper"><input type="password" name="confirm_password" required /></div>
        <?= field_error_html($errors, 'confirm_password') ?>
      </div>
    </div>

    <h2>Atelier profile</h2>
    <div class="two-column">
      <div class="field-group">
        <label><?= required_label('Contact Number') ?></label>
        <div class="input-wrapper"><input name="contact_number" value="<?= e($values['contact_number']) ?>" placeholder="09XXXXXXXXX" required /></div>
        <?= field_error_html($errors, 'contact_number') ?>
      </div>
      <div class="field-group">
        <label><?= required_label('Specialization') ?></label>
        <div class="input-wrapper">
          <select name="specialization" required>
            <option value="">Select</option>
            <?php foreach (SPECIALIZATIONS as $spec): ?>
              <option value="<?= e($spec) ?>"<?= $values['specialization'] === $spec ? ' selected' : '' ?>><?= e($spec) ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <?= field_error_html($errors, 'specialization') ?>
      </div>
    </div>
    <div class="field-group">
      <label><?= required_label('Date Joined') ?></label>
      <div class="input-wrapper"><input type="date" name="date_joined" value="<?= e($values['date_joined']) ?>" required /></div>
      <?= field_error_html($errors, 'date_joined') ?>
    </div>
    <div class="field-group">
      <label><?= required_label('Preferred Fabric Notes') ?></label>
      <div class="input-wrapper"><input name="fabric_notes" value="<?= e($values['fabric_notes']) ?>" required /></div>
      <?= field_error_html($errors, 'fabric_notes') ?>
    </div>

    <h2>Authentication questions</h2>
    <?php if (!empty($errors['questions'])): ?><div class="form-message error"><?= e($errors['questions']) ?></div><?php endif; ?>
    <?php for ($i = 1; $i <= 3; $i++): ?>
      <div class="two-column">
        <div class="field-group">
          <label><?= required_label('Question ' . $i) ?></label>
          <div class="input-wrapper">
            <select name="q<?= $i ?>" required>
              <option value="">Select a question</option>
              <?php foreach (AUTH_QUESTIONS as $id => $text): ?>
                <option value="<?= (int) $id ?>"<?= (int) $values['q' . $i] === $id ? ' selected' : '' ?>><?= e($text) ?></option>
              <?php endforeach; ?>
            </select>
          </div>
        </div>
        <div class="field-group">
          <label><?= required_label('Answer ' . $i) ?></label>
          <div class="input-wrapper"><input name="a<?= $i ?>" required /></div>
          <?= field_error_html($errors, 'a' . $i) ?>
        </div>
      </div>
    <?php endfor; ?>

    <div class="field-group">
      <label><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper"><input name="captcha" required /></div>
      </div>
      <?= field_error_html($errors, 'captcha') ?>
    </div>
    <div class="field-group">
      <label class="consent-line">
        <input type="checkbox" name="consent" value="1" <?= isset($_POST['consent']) ? 'checked' : '' ?> />
        I have read and agree to the <a href="privacy.php" target="_blank" rel="noopener">Privacy Notice</a>. <span class="req">*</span>
      </label>
      <?= field_error_html($errors, 'consent') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Create account</button>
  </form>
</section>
<?php
render_footer();
