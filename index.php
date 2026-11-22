<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';

if (current_user()) {
    redirect('dashboard.php');
}

redirect('home.php');
