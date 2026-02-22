<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

if (!isset($_SESSION['user_id'], $_SESSION['user_email'])) {
    header('Location: login.php');
    exit;
}

$email = (string) $_SESSION['user_email'];
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Dashboard</title>
</head>
<body>
    <h1>Dashboard</h1>
    <p>Welcome, <?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?></p>
    <p><a href="logout.php">Logout</a></p>
</body>
</html>
