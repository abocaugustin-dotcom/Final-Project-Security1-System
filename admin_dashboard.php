<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

require_admin();
log_event('ADMIN_VIEWED_DASHBOARD', (int) ($_SESSION['user_id'] ?? 0), (string) (current_user()['username'] ?? ''), true, 'Dashboard opened');

$ph = new DateTime('now', new DateTimeZone('Asia/Manila'));
$today = $ph->format('Y-m-d');
$todayStart = gmdate('c', $ph->setTime(0, 0, 0)->getTimestamp());
$todayEnd = gmdate('c', $ph->modify('+1 day')->getTimestamp());

$count = static function (string $sql, array $params = []) {
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    return (int) $stmt->fetchColumn();
};

$successToday = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('LOGIN_SUCCESS','login_success') AND created_at >= ? AND created_at < ?", [$todayStart, $todayEnd]);
$failedToday = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('LOGIN_FAILED','login_fail','OTP_FAILED','otp_fail','security_answer_fail') AND created_at >= ? AND created_at < ?", [$todayStart, $todayEnd]);
$locked = $count('SELECT COUNT(*) FROM users WHERE lockout_until > ?', [time()]);
$blocked = $count('SELECT COUNT(*) FROM ip_blocks WHERE blocked_until > ?', [time()]);
$otpSent = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('OTP_SENT','otp_sent') AND created_at >= ? AND created_at < ?", [$todayStart, $todayEnd]);
$otpFail = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('OTP_FAILED','otp_fail') AND created_at >= ? AND created_at < ?", [$todayStart, $todayEnd]);
$alerts = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('ALERT_EMAIL_SENT','alert_email') AND created_at >= ? AND created_at < ?", [$todayStart, $todayEnd]);

$hours = [];
for ($h = 23; $h >= 0; $h--) {
    $startDate = (new DateTime('now', new DateTimeZone('Asia/Manila')))->setTimestamp(time() - ($h * 3600));
    $endDate = (new DateTime('now', new DateTimeZone('Asia/Manila')))->setTimestamp(time() - (($h - 1) * 3600));
    $start = gmdate('c', $startDate->getTimestamp());
    $end = gmdate('c', $endDate->getTimestamp());
    $hours[] = [
        'label' => $startDate->format('H:00'),
        'count' => $count(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('LOGIN_FAILED','login_fail') AND created_at >= ? AND created_at < ?",
            [$start, $end]
        ),
    ];
}
$maxHour = max(1, ...array_column($hours, 'count'));

$topStmt = db()->prepare(
    "SELECT ip_address, COUNT(*) AS total FROM activity_logs
     WHERE event_type IN ('LOGIN_FAILED','login_fail') AND created_at >= ?
     GROUP BY ip_address ORDER BY total DESC LIMIT 5"
);
$topStmt->execute([gmdate('c', time() - 86400)]);
$topIps = $topStmt->fetchAll();
$flagsStmt = db()->prepare('SELECT * FROM security_flags ORDER BY id DESC LIMIT 20');
$flagsStmt->execute();
$flags = $flagsStmt->fetchAll();

$filter = (string) ($_GET['type'] ?? '');
$dateFrom = (string) ($_GET['date_from'] ?? '');
$dateTo = (string) ($_GET['date_to'] ?? '');
$usernameFilter = trim((string) ($_GET['username'] ?? ''));
$ipFilter = trim((string) ($_GET['ip'] ?? ''));
$eventsSql = 'SELECT * FROM activity_logs';
$where = [];
$params = [];
if ($filter !== '') {
    $where[] = 'event_type = ?';
    $params[] = $filter;
}
if ($dateFrom !== '') {
    $where[] = 'created_at >= ?';
    $params[] = $dateFrom . 'T00:00:00+00:00';
}
if ($dateTo !== '') {
    $where[] = 'created_at <= ?';
    $params[] = $dateTo . 'T23:59:59+00:00';
}
if ($usernameFilter !== '') {
    $where[] = 'username LIKE ?';
    $params[] = '%' . $usernameFilter . '%';
}
if ($ipFilter !== '') {
    $where[] = 'ip_address LIKE ?';
    $params[] = '%' . $ipFilter . '%';
}
if ($where) {
    $eventsSql .= ' WHERE ' . implode(' AND ', $where);
}
$eventsSql .= ' ORDER BY id DESC LIMIT 50';
$ev = db()->prepare($eventsSql);
$ev->execute($params);
$events = $ev->fetchAll();

render_header('Security Monitor', 'admin');
?>
<div class="main-panel dashboard-content">
  <header class="topbar">
    <div>
      <p class="eyebrow"><?= e(SYSTEM_NAME) ?></p>
      <h2>Security monitoring</h2>
    </div>
  </header>
  <p class="form-lead dark-lead">Read-only activity. Logs cannot be edited or deleted from this page.</p>
  <div class="stats-grid">
    <article class="stat-card"><p>Successful logins today</p><h3><?= $successToday ?></h3></article>
    <article class="stat-card"><p>Failed logins today</p><h3><?= $failedToday ?></h3></article>
    <article class="stat-card"><p>Locked accounts</p><h3><?= $locked ?></h3></article>
    <article class="stat-card"><p>Blocked IPs</p><h3><?= $blocked ?></h3></article>
    <article class="stat-card"><p>One-time PINs sent / failed</p><h3><?= $otpSent ?> / <?= $otpFail ?></h3></article>
    <article class="stat-card"><p>Alert emails</p><h3><?= $alerts ?></h3></article>
  </div>
  <h2>Failed logins per hour (24h)</h2>
  <div class="bar-chart">
    <?php foreach ($hours as $row): ?>
      <div class="bar-col" title="<?= e($row['label']) ?>: <?= (int) $row['count'] ?>">
        <i style="height: <?= (int) (8 + (80 * $row['count'] / $maxHour)) ?>px"></i>
        <span><?= e(substr($row['label'], 0, 2)) ?></span>
      </div>
    <?php endforeach; ?>
  </div>
  <h2>Top IP addresses</h2>
  <ul class="list">
    <?php foreach ($topIps as $ip): ?>
      <?php
        $blockStmt = db()->prepare('SELECT blocked_until FROM ip_blocks WHERE ip_address = ? AND blocked_until > ? LIMIT 1');
        $blockStmt->execute([(string) $ip['ip_address'], time()]);
        $isBlocked = (bool) $blockStmt->fetchColumn();
      ?>
      <li><strong><?= e($ip['ip_address']) ?></strong><span><?= (int) $ip['total'] ?> failures · <?= $isBlocked ? 'Blocked' : 'Not blocked' ?></span></li>
    <?php endforeach; ?>
    <?php if (!$topIps): ?><li>No failed attempts recorded yet.</li><?php endif; ?>
  </ul>
  <h2>Security flags</h2>
  <ul class="list">
    <?php foreach ($flags as $flag): ?>
      <li><div><strong><?= e($flag['pattern']) ?></strong><small><?= e($flag['target']) ?> — <?= e($flag['details']) ?></small></div><span><?= e($flag['flag_date']) ?></span></li>
    <?php endforeach; ?>
    <?php if (!$flags): ?><li>Run <code>php scripts/monitor.php</code> to generate flags.</li><?php endif; ?>
  </ul>
  <h2>Recent events</h2>
  <form method="get" class="filter-row lab-form">
    <div class="field-group">
      <label for="event-type"><?= required_label('Filter by event type', false) ?></label>
      <div class="input-wrapper">
        <select id="event-type" name="type">
          <option value="">All types</option>
          <?php foreach (['LOGIN_SUCCESS','LOGIN_FAILED','OTP_SENT','OTP_FAILED','ALERT_EMAIL_SENT','REGISTERED','RESET_REQUESTED','PASSWORD_CHANGED','ACCOUNT_VERIFIED','LOCKOUT_TIER_1','LOCKOUT_TIER_2','LOCKOUT_TIER_3','IP_BLOCKED','CAPTCHA_FAILED','CSRF_REJECTED','ADMIN_VIEWED_DASHBOARD','ADMIN_ACCESS_DENIED'] as $type): ?>
            <option value="<?= e($type) ?>"<?= $filter === $type ? ' selected' : '' ?>><?= e($type) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
    </div>
    <div class="field-group"><label for="date-from">Date from</label><input id="date-from" type="date" name="date_from" value="<?= e($dateFrom) ?>" /></div>
    <div class="field-group"><label for="date-to">Date to</label><input id="date-to" type="date" name="date_to" value="<?= e($dateTo) ?>" /></div>
    <div class="field-group"><label for="username-filter">Username</label><input id="username-filter" name="username" value="<?= e($usernameFilter) ?>" /></div>
    <div class="field-group"><label for="ip-filter">IP address</label><input id="ip-filter" name="ip" value="<?= e($ipFilter) ?>" /></div>
    <button class="btn btn-secondary" type="submit">Filter</button>
  </form>
  <ul class="list">
    <?php foreach ($events as $event): ?>
      <li>
        <div>
          <strong><?= e($event['event_type']) ?></strong>
          <small><?= e($event['username']) ?> · <?= e($event['ip_address']) ?> · <?= e($event['details']) ?></small>
        </div>
        <span><?= e($event['created_at']) ?></span>
      </li>
    <?php endforeach; ?>
  </ul>
</div>
<?php
render_footer();
