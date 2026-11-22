<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/layout.php';

require_admin();

$today = gmdate('Y-m-d');
$count = static function (string $sql, array $params = []) {
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    return (int) $stmt->fetchColumn();
};

$successToday = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type = 'login_success' AND created_at LIKE ?", [$today . '%']);
$failedToday = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type IN ('login_fail','otp_fail','security_answer_fail') AND created_at LIKE ?", [$today . '%']);
$locked = $count('SELECT COUNT(*) FROM users WHERE lockout_until > ?', [time()]);
$blocked = $count('SELECT COUNT(*) FROM ip_blocks WHERE blocked_until > ?', [time()]);
$otpSent = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type = 'otp_sent' AND created_at LIKE ?", [$today . '%']);
$otpFail = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type = 'otp_fail' AND created_at LIKE ?", [$today . '%']);
$alerts = $count("SELECT COUNT(*) FROM activity_logs WHERE event_type = 'alert_email' AND created_at LIKE ?", [$today . '%']);

$hours = [];
for ($h = 23; $h >= 0; $h--) {
    $start = gmdate('c', time() - ($h * 3600));
    $end = gmdate('c', time() - (($h - 1) * 3600));
    $hours[] = [
        'label' => gmdate('H:00', time() - ($h * 3600)),
        'count' => $count(
            "SELECT COUNT(*) FROM activity_logs WHERE event_type = 'login_fail' AND created_at >= ? AND created_at < ?",
            [$start, $end]
        ),
    ];
}
$maxHour = max(1, ...array_column($hours, 'count'));

$topIps = db()->query(
    "SELECT ip_address, COUNT(*) AS total FROM activity_logs WHERE event_type = 'login_fail' GROUP BY ip_address ORDER BY total DESC LIMIT 5"
)->fetchAll();
$flags = db()->query('SELECT * FROM security_flags ORDER BY id DESC LIMIT 20')->fetchAll();

$filter = (string) ($_GET['type'] ?? '');
$eventsSql = 'SELECT * FROM activity_logs';
$params = [];
if ($filter !== '') {
    $eventsSql .= ' WHERE event_type = ?';
    $params[] = $filter;
}
$eventsSql .= ' ORDER BY id DESC LIMIT 50';
$ev = db()->prepare($eventsSql);
$ev->execute($params);
$events = $ev->fetchAll();

render_header('Security Monitor', 'admin');
?>
<section class="panel-page wide">
  <h1>Security monitoring</h1>
  <p class="form-lead">Read-only activity. Logs cannot be edited or deleted from this page.</p>
  <div class="stats-grid">
    <article class="stat-card"><p>Successful logins today</p><h3><?= $successToday ?></h3></article>
    <article class="stat-card"><p>Failed logins today</p><h3><?= $failedToday ?></h3></article>
    <article class="stat-card"><p>Locked accounts</p><h3><?= $locked ?></h3></article>
    <article class="stat-card"><p>Blocked IPs</p><h3><?= $blocked ?></h3></article>
    <article class="stat-card"><p>OTPs sent / failed</p><h3><?= $otpSent ?> / <?= $otpFail ?></h3></article>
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
      <li><strong><?= e($ip['ip_address']) ?></strong><span><?= (int) $ip['total'] ?> fails</span></li>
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
  <form method="get" class="filter-row">
    <select name="type">
      <option value="">All types</option>
      <?php foreach (['login_success','login_fail','otp_sent','otp_fail','alert_email','register','password_changed'] as $type): ?>
        <option value="<?= e($type) ?>"<?= $filter === $type ? ' selected' : '' ?>><?= e($type) ?></option>
      <?php endforeach; ?>
    </select>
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
</section>
<?php
render_footer();
