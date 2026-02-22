<?php
declare(strict_types=1);

$sessionPath = __DIR__ . '/tmp/sessions';
if (!is_dir($sessionPath)) {
    mkdir($sessionPath, 0775, true);
}
session_save_path($sessionPath);
session_start();

$host = trim((string) getenv('DB_HOST'));
$db = trim((string) getenv('DB_NAME'));
$user = trim((string) getenv('DB_USER'));
$pass = (string) getenv('DB_PASS');
$port = trim((string) getenv('DB_PORT'));
$socket = trim((string) getenv('DB_SOCKET'));
$charset = trim((string) getenv('DB_CHARSET'));

if ($host === '') {
    $host = '127.0.0.1';
}
if ($db === '') {
    $db = 'auth_demo';
}
if ($user === '') {
    $user = 'auth_user';
}
if ($pass === '') {
    $pass = 'CHANGE_ME_DB_PASSWORD';
}
if ($port === '') {
    $port = '3307';
}
if ($charset === '') {
    $charset = 'utf8mb4';
}

if ($socket !== '') {
    $dsn = "mysql:unix_socket={$socket};dbname={$db};charset={$charset}";
} else {
    $dsn = "mysql:host={$host};dbname={$db};charset={$charset}";
    if ($port !== '') {
        $dsn .= ";port={$port}";
    }
}

$options = [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
];

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (PDOException $e) {
    $pdo = null;
}

$hcaptchaSiteKey = trim((string) getenv('HCAPTCHA_SITE_KEY'));
$hcaptchaSecretKey = trim((string) getenv('HCAPTCHA_SECRET_KEY'));

if ($hcaptchaSiteKey === '') {
    $hcaptchaSiteKey = 'CHANGE_ME_HCAPTCHA_SITE_KEY';
}

if ($hcaptchaSecretKey === '') {
    $hcaptchaSecretKey = 'CHANGE_ME_HCAPTCHA_SECRET_KEY';
}
