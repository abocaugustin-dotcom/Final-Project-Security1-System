<?php
/**
 * Sample configuration for Stitching Atelier.
 * Copy values into includes/secrets.php. Never commit real passwords.
 * For Gmail, enable 2-Step Verification and use a Google App Password for smtp_pass.
 */
return [
    'db_host' => '127.0.0.1',
    'db_name' => 'stitching_atelier',
    'db_user' => 'root',
    'db_pass' => 'your-database-password',
    'smtp_host' => 'smtp.gmail.com',
    'smtp_port' => 587,
    'smtp_user' => 'your-email@gmail.com',
    'smtp_pass' => 'your-app-password',
    'smtp_from' => 'your-email@gmail.com',
    'smtp_from_name' => 'Stitching Atelier Security',
    'encryption_key' => '64-character-hex-key',
];
