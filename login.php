<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

if (isset($_SESSION['user_id'], $_SESSION['user_email'])) {
    header('Location: dashboard.php');
    exit;
}

$error = '';
$email = '';
$registered = isset($_GET['registered']) && $_GET['registered'] === '1';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } else {
        $stmt = $pdo->prepare('SELECT id, email, password_hash FROM users WHERE email = :email LIMIT 1');
        $stmt->execute(['email' => $email]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, $user['password_hash'])) {
            $error = 'Invalid email or password.';
        } else {
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['user_email'] = $user['email'];

            header('Location: dashboard.php');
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
    <title>Login</title>
</head>
<body>
    <h1>Login</h1>

    <?php if ($registered): ?>
        <p style="color: #0b7a20;">Registration successful. Please log in.</p>
    <?php endif; ?>

    <?php if ($error !== ''): ?>
        <p style="color: #b00020;"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
    <?php endif; ?>

    <form method="post" action="login.php" novalidate>
        <label for="email">Email</label><br>
        <input id="email" name="email" type="email" required value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>"><br><br>

        <label for="password">Password</label><br>
        <input id="password" name="password" type="password" required><br><br>

        <button type="submit">Login</button>
    </form>

    <p>No account yet? <a href="register.php">Register</a></p>
</body>
</html>
