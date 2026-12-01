<?php
declare(strict_types=1);

ini_set('display_errors', '0');
ini_set('log_errors', '1');
$outsideLog = dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'logs' . DIRECTORY_SEPARATOR . 'stitching_atelier.log';
if (is_dir(dirname($outsideLog))) {
    ini_set('error_log', $outsideLog);
}

const SYSTEM_NAME = 'Stitching Atelier';
const USERNAME_MIN = 6;
const USERNAME_MAX = 20;
const PASSWORD_MIN = 8;
const NAME_MAX = 50;
const FORGOT_AFTER_FAILS = 2;
const LOCK_TIER1_FAILS = 3;
const LOCK_TIER1_SECONDS = 15;
const LOCK_TIER2_FAILS = 6;
const LOCK_TIER2_SECONDS = 30;
const LOCK_TIER3_FAILS = 9;
const LOCK_TIER3_SECONDS = 60;
const OTP_TTL_SECONDS = 300;
const OTP_MAX_TRIES = 3;
const OTP_RESEND_COOLDOWN = 60;
const OTP_RESEND_MAX = 3;
const OTP_RESEND_WINDOW = 900;
const IDLE_TIMEOUT = 900;
const IDLE_WARN = 60;
const IP_FAIL_THRESHOLD = 10;
const IP_FAIL_WINDOW = 600;
const IP_BLOCK_SECONDS = 600;

const AUTH_QUESTIONS = [
    1 => 'What was the name of your first pet?',
    2 => 'Who was your best friend in elementary school?',
    3 => 'Who was your favorite teacher in high school?',
    4 => "What is your mother's maiden first name?",
    5 => 'What street did you live on in Grade 1?',
    6 => 'What was the first song you learned by heart?',
    7 => 'What was the name of your elementary school?',
    8 => 'What dish did you cook for the first time?',
];

const SPECIALIZATIONS = [
    'Bespoke Suit',
    'Bridal Gown',
    'Alterations',
    'Haute Couture',
    'Barong and Formal Wear',
];

$outsideSecrets = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'atelier-secrets.php';
$secretsFile = is_file($outsideSecrets) ? $outsideSecrets : (__DIR__ . DIRECTORY_SEPARATOR . 'secrets.php');
if (!is_file($secretsFile)) {
    $generatedKey = bin2hex(random_bytes(32));
    $payload = "<?php\ndeclare(strict_types=1);\n\nreturn [\n"
        . "    'db_host' => '127.0.0.1',\n"
        . "    'db_name' => 'stitching_atelier',\n"
        . "    'db_user' => 'root',\n"
        . "    'db_pass' => '',\n"
        . "    'smtp_host' => '',\n"
        . "    'smtp_port' => 587,\n"
        . "    'smtp_user' => '',\n"
        . "    'smtp_pass' => '',\n"
        . "    'smtp_from' => 'noreply@atelier.local',\n"
        . "    'smtp_from_name' => 'Stitching Atelier',\n"
        . "    'encryption_key' => '" . $generatedKey . "',\n"
        . "];\n";
    file_put_contents($secretsFile, $payload);
}

$GLOBALS['SECRETS'] = require $secretsFile;

if (!headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('X-XSS-Protection: 0');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self';");
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => true,
        'samesite' => 'Lax',
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    ]);
session_start();
}

function secrets(): array
{
    return $GLOBALS['SECRETS'] ?? [];
}

function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function verify_csrf(): bool
{
    $sent = $_POST['csrf_token'] ?? '';
    return is_string($sent) && hash_equals(csrf_token(), $sent);
}

function client_ip(): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

function user_agent(): string
{
    return substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'), 0, 250);
}

function redirect(string $path): void
{
    header('Location: ' . $path);
    exit;
}

function encryption_key(): string
{
    $hex = (string) (secrets()['encryption_key'] ?? '');
    $raw = @hex2bin($hex);
    if (!is_string($raw) || strlen($raw) !== 32) {
        return hash('sha256', 'atelier-fallback-key', true);
    }
    return $raw;
}

function encrypt_field(string $plain): string
{
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', encryption_key(), OPENSSL_RAW_DATA, $iv, $tag);
    if ($cipher === false) {
        return '';
    }
    return base64_encode($iv . $tag . $cipher);
}

function decrypt_field(?string $payload): string
{
    if ($payload === null || $payload === '') {
        return '';
    }
    $raw = base64_decode($payload, true);
    if ($raw === false || strlen($raw) < 29) {
        return '';
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $cipher = substr($raw, 28);
    $plain = openssl_decrypt($cipher, 'aes-256-gcm', encryption_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return is_string($plain) ? $plain : '';
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dataDir = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'data';
    if (!is_dir($dataDir)) {
        mkdir($dataDir, 0755, true);
    }
    $mailDir = $dataDir . DIRECTORY_SEPARATOR . 'mail';
    if (!is_dir($mailDir)) {
        mkdir($mailDir, 0755, true);
    }

    $cfg = secrets();
    $host = (string) ($cfg['db_host'] ?? '127.0.0.1');
    $name = (string) ($cfg['db_name'] ?? 'stitching_atelier');
    $user = (string) ($cfg['db_user'] ?? 'root');
    $pass = (string) ($cfg['db_pass'] ?? '');

    foreach ([3306, 3307] as $port) {
        try {
            $root = new PDO(
                'mysql:host=' . $host . ';port=' . $port . ';charset=utf8mb4',
                $user,
                $pass,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
            );
            $root->exec('CREATE DATABASE IF NOT EXISTS `' . str_replace('`', '', $name) . '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
            $pdo = new PDO(
                'mysql:host=' . $host . ';port=' . $port . ';dbname=' . $name . ';charset=utf8mb4',
                $user,
                $pass,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
            );
            bootstrap_schema($pdo, true);
            return $pdo;
        } catch (PDOException $exception) {
            $pdo = null;
        }
    }

    $pdo = new PDO('sqlite:' . $dataDir . DIRECTORY_SEPARATOR . 'atelier.sqlite', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    bootstrap_schema($pdo, false);
    return $pdo;
}

function bootstrap_schema(PDO $pdo, bool $mysql): void
{
    $id = $mysql ? 'INT UNSIGNED AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $engine = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci' : '';

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS users (
            id $id,
            id_number TEXT NOT NULL DEFAULT '',
            first_name VARCHAR(50) NOT NULL,
            middle_name VARCHAR(50) NOT NULL DEFAULT '',
            family_name VARCHAR(50) NOT NULL DEFAULT '',
            name_extension VARCHAR(50) NOT NULL DEFAULT '',
            birthdate VARCHAR(20) NOT NULL DEFAULT '',
            age INT NOT NULL DEFAULT 0,
            address TEXT NOT NULL DEFAULT '',
            email VARCHAR(190) NOT NULL UNIQUE,
            username VARCHAR(20) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            contact_number VARCHAR(20) NOT NULL DEFAULT '',
            specialization VARCHAR(80) NOT NULL DEFAULT '',
            date_joined VARCHAR(20) NOT NULL DEFAULT '',
            fabric_notes TEXT NOT NULL DEFAULT '',
            role VARCHAR(20) NOT NULL DEFAULT 'user',
            is_active INT NOT NULL DEFAULT 0,
            failed_logins INT NOT NULL DEFAULT 0,
            lockout_until INT NOT NULL DEFAULT 0,
            consent_at VARCHAR(40) NOT NULL DEFAULT '',
            created_at VARCHAR(40) NOT NULL DEFAULT ''
        )$engine"
    );

    $columns = [
        'id_number' => "TEXT NOT NULL DEFAULT ''",
        'middle_name' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'family_name' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'name_extension' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'birthdate' => "VARCHAR(20) NOT NULL DEFAULT ''",
        'age' => 'INT NOT NULL DEFAULT 0',
        'address' => "TEXT NOT NULL DEFAULT ''",
        'contact_number' => "VARCHAR(20) NOT NULL DEFAULT ''",
        'specialization' => "VARCHAR(80) NOT NULL DEFAULT ''",
        'date_joined' => "VARCHAR(20) NOT NULL DEFAULT ''",
        'fabric_notes' => "TEXT NOT NULL DEFAULT ''",
        'role' => "VARCHAR(20) NOT NULL DEFAULT 'user'",
        'is_active' => 'INT NOT NULL DEFAULT 0',
        'failed_logins' => 'INT NOT NULL DEFAULT 0',
        'lockout_until' => 'INT NOT NULL DEFAULT 0',
        'consent_at' => "VARCHAR(40) NOT NULL DEFAULT ''",
        'last_name' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'purok' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'barangay' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'municipality' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'province' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'country' => "VARCHAR(50) NOT NULL DEFAULT ''",
        'zip_code' => "VARCHAR(4) NOT NULL DEFAULT ''",
    ];
    foreach ($columns as $name => $def) {
        try {
            $pdo->exec("ALTER TABLE users ADD COLUMN $name $def");
        } catch (PDOException $e) {
        }
    }

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS security_answers (
            id $id,
            user_id INT NOT NULL,
            question_id INT NOT NULL,
            answer_hash VARCHAR(255) NOT NULL
        )$engine"
    );
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS otps (
            id $id,
            user_id INT NOT NULL,
            purpose VARCHAR(40) NOT NULL,
            code_hash VARCHAR(255) NOT NULL,
            expires_at INT NOT NULL,
            tries INT NOT NULL DEFAULT 0,
            used INT NOT NULL DEFAULT 0,
            created_at INT NOT NULL
        )$engine"
    );
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS activity_logs (
            id $id,
            user_id INT NULL,
            username VARCHAR(40) NOT NULL DEFAULT '',
            event_type VARCHAR(60) NOT NULL,
            success INT NOT NULL DEFAULT 0,
            ip_address VARCHAR(60) NOT NULL DEFAULT '',
            user_agent VARCHAR(255) NOT NULL DEFAULT '',
            details VARCHAR(255) NOT NULL DEFAULT '',
            created_at VARCHAR(40) NOT NULL
        )$engine"
    );
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS ip_blocks (
            id $id,
            ip_address VARCHAR(60) NOT NULL,
            blocked_until INT NOT NULL,
            reason VARCHAR(120) NOT NULL DEFAULT ''
        )$engine"
    );
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS password_history (
            id $id,
            user_id INT NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at VARCHAR(40) NOT NULL
        )$engine"
    );
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS security_flags (
            id $id,
            pattern VARCHAR(80) NOT NULL,
            target VARCHAR(120) NOT NULL,
            details TEXT NOT NULL,
            flag_date VARCHAR(20) NOT NULL,
            created_at VARCHAR(40) NOT NULL
        )$engine"
    );

    seed_demo_accounts($pdo);
}

function seed_demo_accounts(PDO $pdo): void
{
    $pdo->prepare("UPDATE users SET email = ?, username = ? WHERE role = 'admin' OR username IN ('atelieradmin', 'aboaugustin', 'abocaugustin')")
        ->execute(['abocaugustin@gmail.com', 'abocaugustin']);

    $now = gmdate('c');
    $accounts = [
        [
            'username' => 'abocaugustin',
            'email' => 'abocaugustin@gmail.com',
            'first' => 'Augustin',
            'family' => 'Abo',
            'role' => 'admin',
            'password' => 'Atelier123!',
        ],
        [
            'username' => 'janesmith',
            'email' => 'jane.smith@atelier.com',
            'first' => 'Jane',
            'family' => 'Smith',
            'role' => 'user',
            'password' => 'Atelier123!',
        ],
        [
            'username' => 'carlosr',
            'email' => 'carlos.r@atelier.com',
            'first' => 'Carlos',
            'family' => 'Rivera',
            'role' => 'user',
            'password' => 'Atelier123!',
        ],
    ];

    foreach ($accounts as $account) {
        $exists = $pdo->prepare('SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1');
        $exists->execute([$account['username'], $account['email']]);
    if ($exists->fetch()) {
            continue;
    }
        $hash = password_hash($account['password'], PASSWORD_DEFAULT);
    $insert = $pdo->prepare(
            'INSERT INTO users (id_number, first_name, family_name, last_name, email, username, password_hash, role, is_active, consent_at, created_at, specialization, date_joined, contact_number)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)'
    );
    $insert->execute([
            encrypt_field('2026-0001'),
            $account['first'],
            $account['family'],
            $account['family'],
            $account['email'],
            $account['username'],
            $hash,
            $account['role'],
            $now,
            $now,
            'Bespoke Suit',
            '2024-01-15',
            '09171234567',
        ]);
        $userId = (int) $pdo->lastInsertId();
        $q = $pdo->prepare('INSERT INTO security_answers (user_id, question_id, answer_hash) VALUES (?, ?, ?)');
        $q->execute([$userId, 1, password_hash('luna', PASSWORD_DEFAULT)]);
        $q->execute([$userId, 4, password_hash('maria', PASSWORD_DEFAULT)]);
        $q->execute([$userId, 7, password_hash('rizal elementary', PASSWORD_DEFAULT)]);
        $pdo->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
            ->execute([$userId, $hash, $now]);
    }
}

function log_event(string $type, ?int $userId, string $username, bool $success, string $details = ''): void
{
    db()->prepare(
        'INSERT INTO activity_logs (user_id, username, event_type, success, ip_address, user_agent, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    )->execute([
        $userId,
        substr($username, 0, 40),
        $type,
        $success ? 1 : 0,
        client_ip(),
        user_agent(),
        substr($details, 0, 255),
        gmdate('c'),
    ]);
}

function current_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    enforce_idle_timeout();
    $stmt = db()->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([(int) $_SESSION['user_id']]);
    $user = $stmt->fetch();
    return $user ?: null;
}

function no_store(): void
{
    if (headers_sent()) {
        return;
    }
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
}

function require_login(): array
{
    no_store();
    $user = current_user();
    if (!$user) {
        redirect('login.php');
    }
    return $user;
}

function require_admin(): array
{
    no_store();
    if (empty($_SESSION['user_id'])) {
        log_event('ADMIN_ACCESS_DENIED', null, '', false, 'No session');
        redirect('login.php');
    }
    $user = require_login();
    if (($user['role'] ?? '') !== 'admin') {
        log_event('ADMIN_ACCESS_DENIED', (int) $user['id'], (string) $user['username'], false, 'Not an administrator');
        redirect('dashboard.php');
    }
    return $user;
}

function ph_now(): string
{
    $dt = new DateTime('now', new DateTimeZone('Asia/Manila'));
    return $dt->format('Y-m-d H:i:s') . ' PHT';
}

function enforce_idle_timeout(): void
{
    $last = (int) ($_SESSION['last_activity'] ?? 0);
    if ($last > 0 && (time() - $last) > IDLE_TIMEOUT) {
        session_unset();
        session_destroy();
        redirect('login.php?timeout=1');
    }
    $_SESSION['last_activity'] = time();
}

function password_strength(string $password): string
{
    $score = 0;
    if (strlen($password) >= PASSWORD_MIN) {
        $score++;
    }
    if (preg_match('/[A-Z]/', $password) && preg_match('/[a-z]/', $password)) {
        $score++;
    }
    if (preg_match('/\d/', $password)) {
        $score++;
    }
    if (preg_match('/[^A-Za-z0-9]/', $password) && strlen($password) >= 10) {
        $score++;
    }
    if ($score <= 1) {
        return 'Weak';
    }
    if ($score === 2) {
        return 'Medium';
    }
    return 'Strong';
}

function valid_name(string $value, bool $required): ?string
{
    $value = trim($value);
    if ($value === '') {
        return $required ? 'This field is required.' : null;
    }
    if (strlen($value) > NAME_MAX) {
        return 'Must be 50 characters or fewer.';
    }
    if (preg_match('/\s{2,}/', $value)) {
        return 'Do not use double spaces.';
    }
    if (!preg_match('/^[A-Za-zÑñ ]+$/u', $value)) {
        return 'Use letters and single spaces only.';
    }
    if ($value === strtoupper($value)) {
        return 'Do not use all capital letters.';
    }
    if (preg_match('/(.)\1\1/iu', $value)) {
        return 'Do not use three identical letters in a row.';
    }
    if (!preg_match('/^(?:[A-ZÑ][a-zñ]*)(?: [A-ZÑ][a-zñ]*)*$/u', $value)) {
        return 'Each word must use Title Case.';
    }
    return null;
}

function valid_email(string $email): ?string
{
    if ($email === '' || str_contains($email, ' ')) {
        return 'Enter a valid email address without spaces.';
    }
    if (strlen($email) > 100 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'Enter a valid email address without spaces.';
    }
    return null;
}

function valid_purok(string $value): ?string
{
    $value = trim($value);
    if (strlen($value) < 3 || strlen($value) > 50 || !preg_match('/^[A-Za-z0-9 ]+$/', $value) || preg_match('/\s{2,}/', $value)) {
        return 'Purok / Street must be 3 to 50 letters, digits, and single spaces.';
    }
    return null;
}

function valid_place(string $value, string $label): ?string
{
    $value = trim($value);
    if ($value === '') {
        return $label . ' is required.';
    }
    if (strlen($value) < 2 || strlen($value) > 50 || !preg_match('/^[A-Za-zÑñ ]+$/u', $value) || preg_match('/\s{2,}/', $value)) {
        return $label . ' must use letters and single spaces.';
    }
    if (!preg_match('/^(?:[A-ZÑ][a-zñ]+)(?: [A-ZÑ][a-zñ]+)*$/u', $value)) {
        return $label . ' must use Title Case.';
    }
    return null;
}

function valid_zip(string $value): ?string
{
    if (!preg_match('/^\d{4}$/', $value)) {
        return 'ZIP Code must be exactly 4 digits.';
    }
    return null;
}

function valid_username(string $username): ?string
{
    if (!preg_match('/^[A-Za-z][A-Za-z0-9]{5,19}$/', $username)) {
        return 'Username must be 6–20 characters, start with a letter, and use letters and numbers only.';
    }
    return null;
}

function valid_auth_answer(string $answer): ?string
{
    $answer = trim($answer);
    if (strlen($answer) < 2 || strlen($answer) > 50) {
        return 'Answer must be 2 to 50 characters.';
    }
    if (preg_match('/\s{2,}/', $answer) || !preg_match('/^[A-Za-zÑñ ]+$/', $answer)) {
        return 'Answers may contain letters and spaces only.';
    }
    return null;
}

function ip_is_blocked(): ?int
{
    $stmt = db()->prepare('SELECT blocked_until FROM ip_blocks WHERE ip_address = ? AND blocked_until > ? ORDER BY blocked_until DESC LIMIT 1');
    $stmt->execute([client_ip(), time()]);
    $row = $stmt->fetch();
    return $row ? (int) $row['blocked_until'] : null;
}

function count_recent_ip_failures(): int
{
    $since = gmdate('c', time() - IP_FAIL_WINDOW);
    $stmt = db()->prepare(
        "SELECT COUNT(*) FROM activity_logs
         WHERE ip_address = ? AND success = 0 AND event_type IN ('LOGIN_FAILED', 'OTP_FAILED', 'login_fail', 'otp_fail', 'security_answer_fail')
           AND created_at >= ?"
    );
    $stmt->execute([client_ip(), $since]);
    return (int) $stmt->fetchColumn();
}

function maybe_block_ip(): void
{
    if (count_recent_ip_failures() >= IP_FAIL_THRESHOLD) {
        db()->prepare('INSERT INTO ip_blocks (ip_address, blocked_until, reason) VALUES (?, ?, ?)')
            ->execute([client_ip(), time() + IP_BLOCK_SECONDS, '10 failed attempts within 10 minutes']);
        log_event('IP_BLOCKED', null, '', true, client_ip());
    }
}

function lockout_seconds_for(int $fails): int
{
    if ($fails === LOCK_TIER3_FAILS || $fails > LOCK_TIER3_FAILS) {
        return LOCK_TIER3_SECONDS;
    }
    if ($fails === LOCK_TIER2_FAILS) {
        return LOCK_TIER2_SECONDS;
    }
    if ($fails === LOCK_TIER1_FAILS) {
        return LOCK_TIER1_SECONDS;
    }
    return 0;
}

function register_failed_login(?array $user, string $username): void
{
    $fails = 0;
    if ($user) {
        $fails = (int) $user['failed_logins'] + 1;
        $seconds = lockout_seconds_for($fails);
        $until = $seconds > 0 ? time() + $seconds : 0;
        db()->prepare('UPDATE users SET failed_logins = ?, lockout_until = ? WHERE id = ?')
            ->execute([$fails, $until, $user['id']]);
        if ($fails === LOCK_TIER1_FAILS) {
            log_event('LOCKOUT_TIER_1', (int) $user['id'], (string) $user['username'], false, '15 second lockout');
            send_security_alert($user, $fails);
        } elseif ($fails === LOCK_TIER2_FAILS) {
            log_event('LOCKOUT_TIER_2', (int) $user['id'], (string) $user['username'], false, '30 second lockout');
            send_security_alert($user, $fails);
        } elseif ($fails === LOCK_TIER3_FAILS) {
            log_event('LOCKOUT_TIER_3', (int) $user['id'], (string) $user['username'], false, '60 second lockout');
            send_security_alert($user, $fails);
        }
    }
    $_SESSION['login_fails'] = (int) ($_SESSION['login_fails'] ?? 0) + 1;
    log_event('LOGIN_FAILED', isset($user['id']) ? (int) $user['id'] : null, $username, false, 'Invalid credentials');
    maybe_block_ip();
}

function clear_login_failures(int $userId): void
{
    db()->prepare('UPDATE users SET failed_logins = 0, lockout_until = 0 WHERE id = ?')->execute([$userId]);
    $_SESSION['login_fails'] = 0;
}

function smtp_is_configured(): bool
{
    $cfg = secrets();
    return trim((string) ($cfg['smtp_host'] ?? '')) !== ''
        && trim((string) ($cfg['smtp_user'] ?? '')) !== ''
        && (string) ($cfg['smtp_pass'] ?? '') !== '';
}

function send_mail(string $to, string $subject, string $body): bool
{
    if (!smtp_is_configured()) {
        $dir = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'data' . DIRECTORY_SEPARATOR . 'mail';
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            error_log('SMTP is not configured and the local demo mail directory could not be created.');
            return false;
        }
        $filename = $dir . DIRECTORY_SEPARATOR . date('Ymd_His') . '_' . preg_replace('/[^a-z0-9]+/i', '_', $to) . '.html';
        $html = '<h2>' . e($subject) . '</h2><p>To: ' . e($to) . '</p>' . $body;
        if (file_put_contents($filename, $html) === false) {
            error_log('SMTP is not configured and the local demo email could not be saved.');
        } else {
            error_log('SMTP is not configured; email was saved only to the local demo mail directory.');
        }
        return false;
    }

    return smtp_send($to, $subject, $body);
}

function smtp_send(string $to, string $subject, string $html): bool
{
    $cfg = secrets();
    $host = trim((string) $cfg['smtp_host']);
    $port = (int) ($cfg['smtp_port'] ?? 587);
    $user = (string) $cfg['smtp_user'];
    $pass = (string) $cfg['smtp_pass'];
    $from = trim((string) ($cfg['smtp_from'] ?? '')) ?: $user;
    $fromName = (string) ($cfg['smtp_from_name'] ?? 'Stitching Atelier');

    if (!filter_var($to, FILTER_VALIDATE_EMAIL) || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
        error_log('SMTP mail rejected because the sender or recipient address is invalid.');
        return false;
    }

    $errno = 0;
    $errstr = '';
    $transport = $port === 465 ? 'ssl://' : 'tcp://';
    $socket = @stream_socket_client($transport . $host . ':' . $port, $errno, $errstr, 20, STREAM_CLIENT_CONNECT);
    if (!$socket) {
        error_log('SMTP connect failed: ' . $errstr);
        return false;
    }
    stream_set_timeout($socket, 20);

    $read = static function () use ($socket): string {
        $data = '';
        while (($line = fgets($socket, 515)) !== false) {
            $data .= $line;
            if (isset($line[3]) && $line[3] === ' ') {
                break;
            }
        }
        return $data;
    };
    $expect = static function (string $response, array $codes, string $stage): bool {
        $code = (int) substr($response, 0, 3);
        if (!in_array($code, $codes, true)) {
            error_log('SMTP ' . $stage . ' failed with response code ' . ($code ?: 'unknown') . '.');
            return false;
        }
        return true;
    };
    $command = static function (string $line, array $codes, string $stage) use ($socket, $read, $expect): bool {
        if (fwrite($socket, $line . "\r\n") === false) {
            error_log('SMTP ' . $stage . ' command could not be written.');
            return false;
        }
        return $expect($read(), $codes, $stage);
    };

    try {
        if (!$expect($read(), [220], 'greeting')
            || !$command('EHLO localhost', [250], 'EHLO')) {
            return false;
        }

        if ($port !== 465) {
            if (!$command('STARTTLS', [220], 'STARTTLS')
                || !@stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                error_log('SMTP TLS negotiation failed.');
                return false;
            }
            if (!$command('EHLO localhost', [250], 'EHLO after TLS')) {
                return false;
            }
        }

        if (!$command('AUTH LOGIN', [334], 'AUTH LOGIN')
            || !$command(base64_encode($user), [334], 'SMTP username')
            || !$command(base64_encode($pass), [235], 'SMTP password')
            || !$command('MAIL FROM:<' . $from . '>', [250], 'MAIL FROM')
            || !$command('RCPT TO:<' . $to . '>', [250, 251], 'RCPT TO')
            || !$command('DATA', [354], 'DATA')) {
            return false;
        }

        $fromName = str_replace(["\r", "\n"], '', $fromName);
        $subject = str_replace(["\r", "\n"], '', $subject);
        $headers = 'From: ' . $fromName . ' <' . $from . ">\r\n";
        $headers .= 'To: <' . $to . ">\r\n";
        $headers .= 'Subject: ' . $subject . "\r\n";
        $headers .= "MIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n";
        $message = preg_replace('/(?m)^\./', '..', $headers . $html);
        if (fwrite($socket, $message . "\r\n.\r\n") === false
            || !$expect($read(), [250], 'message delivery')) {
            return false;
        }

        $command('QUIT', [221], 'QUIT');
        return true;
    } finally {
        fclose($socket);
    }
}

function send_security_alert(array $user, int $fails): void
{
    $email = (string) $user['email'];
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return;
    }
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $base = rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    $resetLink = $scheme . '://' . $host . $base . '/forgot.php';
    $body = '<p>We noticed failed sign-in attempts on your ' . e(SYSTEM_NAME) . ' account.</p>'
        . '<ul>'
        . '<li>Failed attempts: ' . (int) $fails . '</li>'
        . '<li>Date and time: ' . e(ph_now()) . '</li>'
        . '<li>IP address: ' . e(client_ip()) . '</li>'
        . '<li>Browser: ' . e(user_agent()) . '</li>'
        . '</ul>'
        . '<p>If this was not you, reset your password: <a href="' . e($resetLink) . '">Forgot Password? Reset Here</a>.</p>'
        . '<p>Never share your password or one-time PIN.</p>';
    $sent = send_mail($email, 'Security alert for your Atelier account', $body);
    log_event('ALERT_EMAIL_SENT', (int) $user['id'], (string) $user['username'], $sent, 'lockout tier ' . $fails);
}

function create_otp(int $userId, string $purpose): string
{
    $code = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    db()->prepare('UPDATE otps SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0')->execute([$userId, $purpose]);
    db()->prepare(
        'INSERT INTO otps (user_id, purpose, code_hash, expires_at, tries, used, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)'
    )->execute([$userId, $purpose, password_hash($code, PASSWORD_DEFAULT), time() + OTP_TTL_SECONDS, time()]);
    return $code;
}

function otp_resend_count(int $userId, string $purpose): int
{
    $since = time() - OTP_RESEND_WINDOW;
    $stmt = db()->prepare('SELECT COUNT(*) FROM otps WHERE user_id = ? AND purpose = ? AND created_at >= ?');
    $stmt->execute([$userId, $purpose, $since]);
    $total = (int) $stmt->fetchColumn();
    return max(0, $total - 1);
}

function send_otp_email(array $user, string $code, string $purpose): bool
{
    $labels = [
        'register' => 'account verification',
        'login' => 'login verification',
        'reset' => 'password reset',
    ];
    $label = $labels[$purpose] ?? $purpose;
    $expiresAt = (new DateTime('@' . (time() + OTP_TTL_SECONDS)))->setTimezone(new DateTimeZone('Asia/Manila'))->format('Y-m-d H:i:s') . ' PHT';
    $body = '<p>' . e(SYSTEM_NAME) . ' sent this one-time PIN for ' . e($label) . '.</p>'
        . '<p style="font-size:28px;letter-spacing:6px"><strong>' . e($code) . '</strong></p>'
        . '<p>This PIN expires at ' . e($expiresAt) . ' (5 minutes) and can be used only once.</p>'
        . '<p>If you did not request this code, ignore this email. We will never email your password.</p>';
    $sent = send_mail((string) $user['email'], SYSTEM_NAME . ' one-time PIN', $body);
    if (!$sent && smtp_is_configured()) {
        db()->prepare('UPDATE otps SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0')
            ->execute([(int) $user['id'], $purpose]);
    }
    log_event($sent ? 'OTP_SENT' : 'OTP_SEND_FAILED', (int) $user['id'], (string) $user['username'], $sent, $label);
    return $sent;
}

function otp_delivery_message(bool $sent): string
{
    if ($sent) {
        return 'A 6-digit one-time PIN was sent to your email. It expires in 5 minutes.';
    }
    if (smtp_is_configured()) {
        return 'The email server could not deliver your PIN. Check the Gmail SMTP settings and app password, then request a new PIN.';
    }
    return 'Gmail SMTP is not configured. A local demo copy may be available in data/mail; configure SMTP to receive PINs in your inbox.';
}

function captcha_ok(): bool
{
    $sent = strtoupper(trim((string) ($_POST['captcha'] ?? '')));
    $stored = (string) ($_SESSION['captcha_code'] ?? '');
    unset($_SESSION['captcha_code']);
    return $sent !== '' && $stored !== '' && hash_equals($stored, $sent);
}

function honeypot_tripped(): bool
{
    return trim((string) ($_POST['website'] ?? '')) !== '';
}

function find_user_by_username(string $username): ?array
{
    $username = strtolower(trim($username));
    if (filter_var($username, FILTER_VALIDATE_EMAIL)) {
        $stmt = db()->prepare('SELECT * FROM users WHERE email = ? LIMIT 1');
    } else {
        $stmt = db()->prepare('SELECT * FROM users WHERE username = ? LIMIT 1');
    }
    $stmt->execute([$username]);
    $user = $stmt->fetch();
    return $user ?: null;
}
