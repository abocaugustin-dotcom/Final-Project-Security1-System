<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';

header('Content-Type: application/json; charset=utf-8');
$username = strtolower(trim((string) ($_GET['username'] ?? '')));
if (!preg_match('/^[A-Za-z][A-Za-z0-9]{5,19}$/', $username)) {
    echo json_encode(['available' => null]);
    exit;
}

$stmt = db()->prepare('SELECT id FROM users WHERE username = ? LIMIT 1');
$stmt->execute([$username]);
echo json_encode(['available' => !$stmt->fetch()]);
