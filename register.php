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
    'purok' => '',
    'barangay' => '',
    'municipality' => '',
    'province' => '',
    'country' => '',
    'zip_code' => '',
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
        log_event('CSRF_REJECTED', null, $values['username'], false, 'registration');
    }
    if (honeypot_tripped()) {
        log_event('honeypot', null, $values['username'], true, 'Registration bot trap');
        redirect('register.php');
    }
    if (!captcha_ok()) {
        $errors['captcha'] = 'CAPTCHA is incorrect.';
        log_event('CAPTCHA_FAILED', null, $values['username'], false, 'registration');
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
    $age = 0;
    if ($values['birthdate'] === '') {
        $errors['birthdate'] = 'Birthdate is required.';
    } else {
        $birth = DateTime::createFromFormat('Y-m-d', $values['birthdate']);
        $today = new DateTime('today');
        if (!$birth || $birth->format('Y-m-d') !== $values['birthdate']) {
            $errors['birthdate'] = 'Enter a valid birthdate.';
        } elseif ($birth > $today) {
            $errors['birthdate'] = 'Birthdate must not be in the future.';
        } else {
            $age = (int) $birth->diff($today)->y;
            if ($age < 18) {
                $errors['birthdate'] = 'You must be at least 18 years old.';
            }
        }
    }
    $purokErr = valid_purok($values['purok']);
    if ($purokErr) {
        $errors['purok'] = $purokErr;
    }
    foreach (['barangay' => 'Barangay', 'municipality' => 'Municipality / City', 'province' => 'Province', 'country' => 'Country'] as $key => $label) {
        $placeErr = valid_place($values[$key], $label);
        if ($placeErr) {
            $errors[$key] = $placeErr;
        }
    }
    $zipErr = valid_zip($values['zip_code']);
    if ($zipErr) {
        $errors['zip_code'] = $zipErr;
    }
    $values['email'] = strtolower($values['email']);
    $emailErr = valid_email($values['email']);
    if ($emailErr) {
        $errors['email'] = $emailErr;
    }
    $values['username'] = strtolower($values['username']);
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
    } else {
        $joined = DateTime::createFromFormat('Y-m-d', $values['date_joined']);
        $today = new DateTime('today');
        if (!$joined || $joined->format('Y-m-d') !== $values['date_joined']) {
            $errors['date_joined'] = 'Enter a valid date joined.';
        } elseif ($joined > $today) {
            $errors['date_joined'] = 'Date joined must not be in the future.';
        }
    }
    if (strlen($values['fabric_notes']) < 3) {
        $errors['fabric_notes'] = 'Please describe preferred fabrics or notes.';
    }
    if (strlen($password) < PASSWORD_MIN) {
        $errors['password'] = 'Password must be at least 8 characters.';
    } elseif (password_strength($password) === 'Weak') {
        $errors['password'] = 'Weak passwords cannot be submitted.';
    }
    if ($password !== $confirm) {
        $errors['confirm_password'] = 'Re-enter Password must match.';
    }
    $qids = [(int) $values['q1'], (int) $values['q2'], (int) $values['q3']];
    if (in_array(0, $qids, true) || count(array_unique($qids)) !== 3) {
        $errors['questions'] = 'Select three different authentication questions.';
        foreach ([1, 2, 3] as $i) {
            if ((int) $values['q' . $i] === 0) {
                $errors['q' . $i] = 'Select a question.';
            }
        }
        if (!in_array(0, $qids, true) && count(array_unique($qids)) !== 3) {
            $errors['q3'] = 'Questions must all be different.';
        }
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
        $dup = $pdo->prepare('SELECT username, email, id_number FROM users WHERE username = ? OR email = ?');
        $dup->execute([$values['username'], $values['email']]);
        $found = null;
        foreach ($dup->fetchAll() as $row) {
            if (strcasecmp((string) $row['username'], $values['username']) === 0) {
                $found = 'username';
            } elseif (strcasecmp((string) $row['email'], $values['email']) === 0) {
                $found = 'email';
            }
        }
        if ($found === null) {
            $idStmt = db()->prepare('SELECT id_number FROM users');
            $idStmt->execute();
            foreach ($idStmt->fetchAll() as $row) {
                if ($row['id_number'] !== '' && decrypt_field((string) $row['id_number']) === $values['id_number']) {
                    $found = 'id_number';
                    break;
                }
            }
        }
        if ($found === 'username') {
            $errors['username'] = 'That username is already taken.';
        } elseif ($found === 'email') {
            $errors['email'] = 'That email is already registered.';
        } elseif ($found === 'id_number') {
            $errors['id_number'] = 'That ID Number is already registered.';
        }
    }

    if (!$errors) {
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $now = gmdate('c');
        $address = $values['purok'] . ', ' . $values['barangay'] . ', ' . $values['municipality'] . ', ' . $values['province'] . ', ' . $values['country'] . ' ' . $values['zip_code'];
        $pdo = db();
        $pdo->prepare(
            'INSERT INTO users (id_number, first_name, middle_name, family_name, last_name, name_extension, birthdate, age, address, purok, barangay, municipality, province, country, zip_code, email, username, password_hash, contact_number, specialization, date_joined, fabric_notes, role, is_active, consent_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)'
        )->execute([
            encrypt_field($values['id_number']),
            $values['first_name'],
            $values['middle_name'],
            $values['family_name'],
            $values['family_name'],
            $values['name_extension'],
            $values['birthdate'],
            $age,
            encrypt_field($address),
            $values['purok'],
            $values['barangay'],
            $values['municipality'],
            $values['province'],
            $values['country'],
            $values['zip_code'],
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
        $sent = false;
        if ($user) {
            $sent = send_otp_email($user, $code, 'register');
        }
        $_SESSION['otp_delivery_notice'] = otp_delivery_message($sent);
        log_event('REGISTERED', $userId, $values['username'], true, $sent ? 'Account created, verification PIN delivered' : 'Account created, verification PIN not delivered');
        $_SESSION['pending_user_id'] = $userId;
        $_SESSION['pending_purpose'] = 'register';
        redirect('verify_otp.php');
    }
}

render_header('Register', 'register', true);
?>
<section class="panel-page wide">
  <h1>Create <?= e(SYSTEM_NAME) ?> account</h1>
  <p class="form-lead">Required fields are marked with a red asterisk. Optional fields are labeled.</p>
  <?php if (!empty($errors['form'])): ?><div class="form-message error"><?= e($errors['form']) ?></div><?php endif; ?>
  <form method="post" class="lab-form" id="register-form" novalidate>
    <?= csrf_field() ?>
    <input class="hp" type="text" name="website" tabindex="-1" autocomplete="off" aria-hidden="true" />

    <h2>Core information</h2>
    <div class="field-group">
      <label for="id_number"><?= required_label('ID Number') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'id_number') ?>">
        <input id="id_number" name="id_number" value="<?= e($values['id_number']) ?>" placeholder="xxxx-xxxx" required />
      </div>
      <small class="field-hint">Use the format xxxx-xxxx.</small>
      <?= field_error_html($errors, 'id_number') ?>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="first_name"><?= required_label('First Name') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'first_name') ?>">
          <input id="first_name" name="first_name" maxlength="50" value="<?= e($values['first_name']) ?>" required />
        </div>
        <?= field_error_html($errors, 'first_name') ?>
      </div>
      <div class="field-group">
        <label for="middle_name"><?= required_label('Middle Name', false) ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'middle_name') ?>">
          <input id="middle_name" name="middle_name" maxlength="50" value="<?= e($values['middle_name']) ?>" />
        </div>
        <?= field_error_html($errors, 'middle_name') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="family_name"><?= required_label('Family Name') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'family_name') ?>">
          <input id="family_name" name="family_name" maxlength="50" value="<?= e($values['family_name']) ?>" required />
        </div>
        <?= field_error_html($errors, 'family_name') ?>
      </div>
      <div class="field-group">
        <label for="name_extension"><?= required_label('Name Extension', false) ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'name_extension') ?>">
          <input id="name_extension" name="name_extension" maxlength="50" value="<?= e($values['name_extension']) ?>" placeholder="Jr or III" />
        </div>
        <?= field_error_html($errors, 'name_extension') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="birthdate"><?= required_label('Birthdate') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'birthdate') ?>">
          <input id="birthdate" type="date" name="birthdate" value="<?= e($values['birthdate']) ?>" required />
        </div>
        <?= field_error_html($errors, 'birthdate') ?>
      </div>
      <div class="field-group">
        <label for="age">Age <span class="optional">(calculated)</span></label>
        <div class="input-wrapper"><input id="age" value="" readonly tabindex="-1" /></div>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="purok"><?= required_label('Purok / Street') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'purok') ?>">
          <input id="purok" name="purok" value="<?= e($values['purok']) ?>" required />
        </div>
        <?= field_error_html($errors, 'purok') ?>
      </div>
      <div class="field-group">
        <label for="barangay"><?= required_label('Barangay') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'barangay') ?>">
          <input id="barangay" name="barangay" value="<?= e($values['barangay']) ?>" required />
        </div>
        <?= field_error_html($errors, 'barangay') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="municipality"><?= required_label('Municipality / City') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'municipality') ?>">
          <input id="municipality" name="municipality" value="<?= e($values['municipality']) ?>" required />
        </div>
        <?= field_error_html($errors, 'municipality') ?>
      </div>
      <div class="field-group">
        <label for="province"><?= required_label('Province') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'province') ?>">
          <input id="province" name="province" value="<?= e($values['province']) ?>" required />
        </div>
        <?= field_error_html($errors, 'province') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="country"><?= required_label('Country') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'country') ?>">
          <input id="country" name="country" value="<?= e($values['country']) ?>" required />
        </div>
        <?= field_error_html($errors, 'country') ?>
      </div>
      <div class="field-group">
        <label for="zip_code"><?= required_label('ZIP Code') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'zip_code') ?>">
          <input id="zip_code" name="zip_code" value="<?= e($values['zip_code']) ?>" inputmode="numeric" maxlength="4" required />
        </div>
        <?= field_error_html($errors, 'zip_code') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="email"><?= required_label('Email') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'email') ?>">
          <input id="email" type="email" name="email" maxlength="100" value="<?= e($values['email']) ?>" required />
        </div>
        <?= field_error_html($errors, 'email') ?>
      </div>
      <div class="field-group">
        <label for="username"><?= required_label('Username') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'username') ?>">
          <input id="username" name="username" minlength="6" maxlength="20" value="<?= e($values['username']) ?>" required />
        </div>
        <small class="field-hint" id="username-status"></small>
        <?= field_error_html($errors, 'username') ?>
      </div>
    </div>
    <div class="two-column">
      <div class="field-group">
        <label for="register-password"><?= required_label('Password') ?></label>
        <div class="input-wrapper password-field<?= input_error_class($errors, 'password') ?>">
          <input id="register-password" type="password" name="password" minlength="8" required />
          <button type="button" class="toggle-password" aria-label="Show password">Show</button>
        </div>
        <div class="strength-meter" data-strength-for="register-password">Strength: <span>Weak</span></div>
        <?= field_error_html($errors, 'password') ?>
      </div>
      <div class="field-group">
        <label for="register-confirm-password"><?= required_label('Re-enter Password') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'confirm_password') ?>">
          <input id="register-confirm-password" type="password" name="confirm_password" required />
        </div>
        <?= field_error_html($errors, 'confirm_password') ?>
      </div>
    </div>

    <h2>Atelier profile</h2>
    <div class="two-column">
      <div class="field-group">
        <label for="contact_number"><?= required_label('Contact Number') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'contact_number') ?>">
          <input id="contact_number" name="contact_number" value="<?= e($values['contact_number']) ?>" placeholder="09XXXXXXXXX" required />
        </div>
        <?= field_error_html($errors, 'contact_number') ?>
      </div>
      <div class="field-group">
        <label for="specialization"><?= required_label('Specialization') ?></label>
        <div class="input-wrapper<?= input_error_class($errors, 'specialization') ?>">
          <select id="specialization" name="specialization" required>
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
      <label for="date_joined"><?= required_label('Date Joined') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'date_joined') ?>">
        <input id="date_joined" type="date" name="date_joined" value="<?= e($values['date_joined']) ?>" required />
      </div>
      <?= field_error_html($errors, 'date_joined') ?>
    </div>
    <div class="field-group">
      <label for="fabric_notes"><?= required_label('Preferred Fabric Notes') ?></label>
      <div class="input-wrapper<?= input_error_class($errors, 'fabric_notes') ?>">
        <input id="fabric_notes" name="fabric_notes" value="<?= e($values['fabric_notes']) ?>" required />
      </div>
      <?= field_error_html($errors, 'fabric_notes') ?>
    </div>

    <h2>Authentication questions</h2>
    <?php if (!empty($errors['questions'])): ?><div class="form-message error"><?= e($errors['questions']) ?></div><?php endif; ?>
    <?php for ($i = 1; $i <= 3; $i++): ?>
      <div class="two-column">
        <div class="field-group">
          <label for="q<?= $i ?>"><?= required_label('Question ' . $i) ?></label>
          <div class="input-wrapper<?= input_error_class($errors, 'q' . $i) ?>">
            <select id="q<?= $i ?>" name="q<?= $i ?>" required>
              <option value="">Select a question</option>
              <?php foreach (AUTH_QUESTIONS as $id => $text): ?>
                <option value="<?= (int) $id ?>"<?= (int) $values['q' . $i] === $id ? ' selected' : '' ?>><?= e($text) ?></option>
              <?php endforeach; ?>
            </select>
          </div>
          <?= field_error_html($errors, 'q' . $i) ?>
        </div>
        <div class="field-group">
          <label for="a<?= $i ?>"><?= required_label('Answer ' . $i) ?></label>
          <div class="input-wrapper<?= input_error_class($errors, 'a' . $i) ?>">
            <input id="a<?= $i ?>" name="a<?= $i ?>" required />
          </div>
          <?= field_error_html($errors, 'a' . $i) ?>
        </div>
      </div>
    <?php endfor; ?>

    <div class="field-group">
      <label for="captcha"><?= required_label('CAPTCHA') ?></label>
      <div class="captcha-row">
        <img src="captcha.php" alt="CAPTCHA" class="captcha-img" />
        <div class="input-wrapper<?= input_error_class($errors, 'captcha') ?>">
          <input id="captcha" name="captcha" required />
        </div>
        <button type="button" class="btn btn-ghost captcha-refresh">Refresh CAPTCHA</button>
      </div>
      <?= field_error_html($errors, 'captcha') ?>
    </div>
    <div class="field-group">
      <label class="consent-line" for="consent">
        <span>I have read and agree to the <a href="privacy.php" target="_blank" rel="noopener">Privacy Notice</a>. <span class="req">*</span></span>
        <input id="consent" type="checkbox" name="consent" value="1" <?= isset($_POST['consent']) ? 'checked' : '' ?> />
      </label>
      <?= field_error_html($errors, 'consent') ?>
    </div>
    <button class="btn btn-primary full-width" type="submit">Create account</button>
  </form>
</section>
<?php
render_footer();
