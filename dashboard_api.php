<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';

header('Content-Type: application/json; charset=utf-8');
no_store();

if (empty($_SESSION['user_id'])) {
    log_event('ADMIN_ACCESS_DENIED', null, '', false, 'JSON endpoint without session');
    echo json_encode(['ok' => false, 'data' => null]);
    exit;
}

$user = current_user();
if (!$user || ($user['role'] ?? '') !== 'admin') {
    log_event('ADMIN_ACCESS_DENIED', $user ? (int) $user['id'] : null, $user ? (string) $user['username'] : '', false, 'JSON endpoint denied');
    echo json_encode(['ok' => false, 'data' => null]);
    exit;
}

$count = static function (string $sql, array $params = []): int {
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    return (int) $stmt->fetchColumn();
};

$since = gmdate('c', time() - 86400);
$summary = [
    'successful_logins_today' => $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('LOGIN_SUCCESS','login_success') AND created_at >= ?", [$since]),
    'failed_logins_today' => $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('LOGIN_FAILED','login_fail','OTP_FAILED','otp_fail','security_answer_fail') AND created_at >= ?", [$since]),
    'locked_accounts' => $count('SELECT COUNT(*) FROM users WHERE lockout_until > ?', [time()]),
    'blocked_ips' => $count('SELECT COUNT(*) FROM ip_blocks WHERE blocked_until > ?', [time()]),
    'otp_sent' => $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('OTP_SENT','otp_sent') AND created_at >= ?", [$since]),
    'otp_failed' => $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('OTP_FAILED','otp_fail') AND created_at >= ?", [$since]),
    'alert_emails_sent' => $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('ALERT_EMAIL_SENT','alert_email') AND created_at >= ?", [$since]),
];

$eventsStmt = db()->prepare('SELECT id, event_type, username, ip_address, details, created_at FROM activity_logs ORDER BY id DESC LIMIT 50');
$eventsStmt->execute();
$events = $eventsStmt->fetchAll();

$flagsStmt = db()->prepare('SELECT pattern, target, details, flag_date, created_at FROM security_flags ORDER BY id DESC LIMIT 20');
$flagsStmt->execute();
$flags = $flagsStmt->fetchAll();

echo json_encode(['ok' => true, 'data' => ['summary' => $summary, 'flags' => $flags, 'events' => $events]]);
