<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';

$code = strtoupper(substr(bin2hex(random_bytes(5)), 0, 5));
$_SESSION['captcha_code'] = $code;

if (function_exists('imagecreatetruecolor') && function_exists('imagepng')) {
    $image = imagecreatetruecolor(220, 52);
    $background = imagecolorallocate($image, 42, 27, 18);
    $textColor = imagecolorallocate($image, 245, 212, 166);
    $noiseColor = imagecolorallocate($image, 122, 90, 58);
    imagefill($image, 0, 0, $background);

    for ($i = 0; $i < 12; $i++) {
        imageline(
            $image,
            random_int(0, 220),
            random_int(0, 52),
            random_int(0, 220),
            random_int(0, 52),
            $noiseColor
        );
    }

    $font = 5;
    foreach (str_split($code) as $i => $char) {
        imagestring($image, $font, 28 + ($i * 34) + random_int(-2, 2), 16 + random_int(-3, 3), $char, $textColor);
    }

    header('Content-Type: image/png');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    imagepng($image);
    imagedestroy($image);
    exit;
}

header('Content-Type: image/svg+xml; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');

$chars = str_split($code);
$svg = '<svg xmlns="http://www.w3.org/2000/svg" width="220" height="52" viewBox="0 0 220 52">';
$svg .= '<rect width="220" height="52" rx="8" fill="#2a1b12"/>';
for ($i = 0; $i < 6; $i++) {
    $x1 = random_int(0, 220);
    $y1 = random_int(0, 52);
    $x2 = random_int(0, 220);
    $y2 = random_int(0, 52);
    $svg .= '<line x1="' . $x1 . '" y1="' . $y1 . '" x2="' . $x2 . '" y2="' . $y2 . '" stroke="#7a5a3a" stroke-width="1"/>';
}
foreach ($chars as $i => $char) {
    $x = 28 + ($i * 34);
    $y = 34 + random_int(-3, 3);
    $rot = random_int(-12, 12);
    $svg .= '<text x="' . $x . '" y="' . $y . '" fill="#f5d4a6" font-size="22" font-family="Georgia, serif" font-weight="700" transform="rotate(' . $rot . ' ' . $x . ' ' . $y . ')">' . htmlspecialchars($char, ENT_QUOTES, 'UTF-8') . '</text>';
}
$svg .= '</svg>';
echo $svg;
