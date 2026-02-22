<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

$error = '';
$success = '';
$email = '';
$hcaptchaSiteKey = trim((string) ($hcaptchaSiteKey ?? getenv('HCAPTCHA_SITE_KEY')));
$hcaptchaSecretKey = trim((string) ($hcaptchaSecretKey ?? getenv('HCAPTCHA_SECRET_KEY')));
$hcaptchaVerifyUrl = 'https://api.hcaptcha.com/siteverify';
$hcaptchaMaxTokenAgeSeconds = 300;

/**
 * Verify hCaptcha token on the server.
 */
function verifyHcaptchaToken(
    string $token,
    string $secretKey,
    string $verifyUrl,
    string $expectedHostname,
    int $maxTokenAgeSeconds,
    string $siteKey
): array
{
    if ($token === '' || $secretKey === '') {
        return [
            'ok' => false,
            'reason' => 'missing-token-or-secret',
        ];
    }

    $payload = http_build_query([
        'secret' => $secretKey,
        'response' => $token,
        'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
        'sitekey' => $siteKey,
    ]);

    $rawResponse = false;

    if (function_exists('curl_init')) {
        $ch = curl_init($verifyUrl);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/x-www-form-urlencoded',
            ],
        ]);
        $rawResponse = curl_exec($ch);
        curl_close($ch);
    } else {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/x-www-form-urlencoded\r\n",
                'content' => $payload,
                'timeout' => 10,
            ],
        ]);
        $rawResponse = @file_get_contents($verifyUrl, false, $context);
    }

    if (!is_string($rawResponse) || $rawResponse === '') {
        return [
            'ok' => false,
            'reason' => 'no-response-from-hcaptcha',
        ];
    }

    $decoded = json_decode($rawResponse, true);
    if (!is_array($decoded) || empty($decoded['success'])) {
        return [
            'ok' => false,
            'reason' => 'hcaptcha-rejected',
        ];
    }

    $actualHostname = strtolower((string) ($decoded['hostname'] ?? ''));
    if ($expectedHostname !== '' && $actualHostname !== strtolower($expectedHostname)) {
        return [
            'ok' => false,
            'reason' => 'hostname-mismatch',
        ];
    }

    $challengeTs = (string) ($decoded['challenge_ts'] ?? '');
    if ($challengeTs !== '') {
        $challengeUnixTs = strtotime($challengeTs);
        if ($challengeUnixTs === false || (time() - $challengeUnixTs) > $maxTokenAgeSeconds) {
            return [
                'ok' => false,
                'reason' => 'token-too-old',
            ];
        }
    }

    return [
        'ok' => true,
        'reason' => '',
    ];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $captchaToken = trim((string) ($_POST['h-captcha-response'] ?? ''));

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } elseif (strlen($password) < 8) {
        $error = 'Password must be at least 8 characters.';
    } elseif ($hcaptchaSiteKey === '' || $hcaptchaSecretKey === '') {
        $error = 'CAPTCHA is not configured on the server.';
    } else {
        $requestHost = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
        $requestHost = preg_replace('/:\d+$/', '', $requestHost) ?? '';
        $verification = verifyHcaptchaToken(
            $captchaToken,
            $hcaptchaSecretKey,
            $hcaptchaVerifyUrl,
            $requestHost,
            $hcaptchaMaxTokenAgeSeconds,
            $hcaptchaSiteKey
        );

        if (($verification['ok'] ?? false) !== true) {
            $error = 'CAPTCHA verification failed. Please try again.';
        }
    }

    if ($error === '' && !$pdo instanceof PDO) {
        $error = 'Database is unavailable. Please try again later.';
    } elseif ($error === '') {
        $checkStmt = $pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
        $checkStmt->execute(['email' => $email]);

        if ($checkStmt->fetch()) {
            $error = 'This email is already registered.';
        } else {
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);

            $insertStmt = $pdo->prepare('INSERT INTO users (email, password_hash) VALUES (:email, :password_hash)');
            $insertStmt->execute([
                'email' => $email,
                'password_hash' => $passwordHash,
            ]);

            header('Location: login.php?registered=1');
            exit;
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Register</title>
    <?php if ($hcaptchaSiteKey !== ''): ?>
        <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
    <?php endif; ?>
</head>
<body>
    <h1>Create Account</h1>

    <?php if ($error !== ''): ?>
        <p style="color: #b00020;"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
    <?php endif; ?>

    <form method="post" action="register.php" novalidate>
        <label for="email">Email</label><br>
        <input id="email" name="email" type="email" required value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>"><br><br>

        <label for="password">Password (min 8 chars)</label><br>
        <input id="password" name="password" type="password" required minlength="8"><br><br>

        <?php if ($hcaptchaSiteKey !== ''): ?>
            <div class="h-captcha"
                 data-sitekey="<?= htmlspecialchars($hcaptchaSiteKey, ENT_QUOTES, 'UTF-8') ?>"></div><br>
        <?php else: ?>
            <p style="color: #b00020;">CAPTCHA is not configured. Set <code>HCAPTCHA_SITE_KEY</code> and <code>HCAPTCHA_SECRET_KEY</code>.</p>
        <?php endif; ?>

        <button type="submit">Register</button>
    </form>

    <p>Already have an account? <a href="login.php">Log in</a></p>
</body>
</html>
