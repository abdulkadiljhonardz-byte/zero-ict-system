<?php
// Run only from the server terminal. This script refuses web requests.
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$db = new PDO('sqlite:' . __DIR__ . '/zero_ict.sqlite');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'client', created_at TEXT NOT NULL)");
$email = $argv[1] ?? ''; $password = $argv[2] ?? ''; $name = $argv[3] ?? 'ZERO Technician';
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 8) { fwrite(STDERR, "Usage: php create_technician.php email password 'Full Name'\n"); exit(1); }
$s = $db->prepare('INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)');
try { $s->execute([$name, strtolower($email), password_hash($password, PASSWORD_DEFAULT), 'technician', date('c')]); echo "Technician account created.\n"; } catch (PDOException $e) { fwrite(STDERR, "Could not create account; email may already exist.\n"); exit(1); }
