<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "This monitoring script can only be run from the command line.\n";
    exit(1);
}

require_once dirname(__DIR__) . '/includes/config.php';

$since = gmdate('c', time() - 86400);
$today = gmdate('Y-m-d');
$flags = 0;

function add_flag(string $pattern, string $target, string $details): void
{
    global $today, $flags;
    $exists = db()->prepare('SELECT id FROM security_flags WHERE pattern = ? AND target = ? AND flag_date = ? LIMIT 1');
    $exists->execute([$pattern, $target, $today]);
    if ($exists->fetch()) {
        return;
    }
    db()->prepare('INSERT INTO security_flags (pattern, target, details, flag_date, created_at) VALUES (?, ?, ?, ?, ?)')
        ->execute([$pattern, $target, $details, $today, gmdate('c')]);
    $flags++;
    echo "[FLAG] $pattern -> $target\n";
}

echo "Stitching Atelier monitor — last 24 hours\n";
echo "----------------------------------------\n";

$ipRows = db()->prepare(
    "SELECT ip_address, COUNT(*) AS total FROM activity_logs
     WHERE event_type IN ('LOGIN_FAILED','OTP_FAILED','login_fail','otp_fail','security_answer_fail')
       AND created_at >= ?
     GROUP BY ip_address HAVING COUNT(*) >= 10"
);
$ipRows->execute([gmdate('c', time() - 600)]);
foreach ($ipRows as $row) {
    add_flag('IP over threshold', (string) $row['ip_address'], $row['total'] . ' failures in 24h window sampled');
}

$targetRows = db()->prepare(
    "SELECT username, COUNT(DISTINCT ip_address) AS ips FROM activity_logs
     WHERE event_type IN ('LOGIN_FAILED','login_fail') AND created_at >= ? AND username <> ''
     GROUP BY username HAVING ips >= 3"
);
$targetRows->execute([$since]);
foreach ($targetRows as $row) {
    add_flag('Account targeted', (string) $row['username'], $row['ips'] . ' distinct IPs');
}

$otpRows = db()->prepare(
    "SELECT username, COUNT(*) AS total FROM activity_logs
     WHERE event_type IN ('OTP_FAILED','otp_fail') AND created_at >= ?
     GROUP BY username HAVING total >= 5"
);
$otpRows->execute([gmdate('c', time() - 600)]);
foreach ($otpRows as $row) {
    add_flag('OTP guessing', (string) $row['username'], $row['total'] . ' wrong one-time PINs in 10 minutes');
}

$offHours = db()->prepare(
    "SELECT username, created_at FROM activity_logs
     WHERE event_type IN ('LOGIN_SUCCESS','login_success') AND created_at >= ?"
);
$offHours->execute([$since]);
foreach ($offHours as $row) {
    $local = new DateTime((string) $row['created_at']);
    $local->setTimezone(new DateTimeZone('Asia/Manila'));
    $hour = (int) $local->format('G');
    if ($hour < 5) {
        add_flag('Off-hours login', (string) $row['username'], 'Successful login at ' . $local->format('Y-m-d H:i') . ' PHT');
    }
}

echo "New flags saved: $flags\n";
echo "Done.\n";
