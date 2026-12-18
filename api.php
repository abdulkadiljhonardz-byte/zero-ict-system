<?php
declare(strict_types=1);

session_start(['cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'cookie_secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off']);
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');

$db = new PDO('sqlite:' . (__DIR__ . '/zero_ict.sqlite'));
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec("CREATE TABLE IF NOT EXISTS service_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT UNIQUE NOT NULL, service TEXT NOT NULL, full_name TEXT NOT NULL,
  contact TEXT NOT NULL, municipality TEXT NOT NULL, barangay TEXT NOT NULL,
  address TEXT NOT NULL, landmark TEXT, map_link TEXT, concern TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL
)");
$db->exec("CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
  phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'client', created_at TEXT NOT NULL
)");
try { $db->exec('ALTER TABLE service_requests ADD COLUMN client_id INTEGER'); } catch (Throwable $e) {}

function body(): array { return json_decode(file_get_contents('php://input'), true) ?: $_POST; }
function out(array $data, int $status = 200): never { http_response_code($status); echo json_encode($data, JSON_UNESCAPED_SLASHES); exit; }
function requireAuth(?string $role = null): array { $u = $_SESSION['user'] ?? null; if (!$u) out(['error' => 'Login required.'], 401); if ($role && $u['role'] !== $role) out(['error' => 'Access denied.'], 403); return $u; }
function clean(string $v, int $max = 500): string { return trim(mb_substr($v, 0, $max)); }
$action = $_GET['action'] ?? '';

if ($action === 'register' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $d = body(); $name=clean((string)($d['name']??''),100); $email=strtolower(clean((string)($d['email']??''),160)); $password=(string)($d['password']??'');
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 8) out(['error'=>'Name, valid email, and password of at least 8 characters are required.'],422);
    try { $s=$db->prepare('INSERT INTO users(name,email,phone,password_hash,role,created_at) VALUES(?,?,?,?,?,?)'); $s->execute([$name,$email,clean((string)($d['phone']??''),30),password_hash($password,PASSWORD_DEFAULT),'client',date('c')]); } catch (PDOException $e) { out(['error'=>'Email is already registered.'],409); }
    session_regenerate_id(true); $_SESSION['user']=['id'=>(int)$db->lastInsertId(),'name'=>$name,'email'=>$email,'role'=>'client']; out(['ok'=>true,'user'=>$_SESSION['user']]);
}
if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $d=body(); $email=strtolower(clean((string)($d['email']??''),160)); $s=$db->prepare('SELECT id,name,email,phone,password_hash,role FROM users WHERE email=?'); $s->execute([$email]); $u=$s->fetch(PDO::FETCH_ASSOC);
    if (!$u || !password_verify((string)($d['password']??''),$u['password_hash'])) out(['error'=>'Invalid email or password.'],401);
    unset($u['password_hash']); session_regenerate_id(true); $_SESSION['user']=$u; out(['ok'=>true,'user'=>$u]);
}
if ($action === 'logout') { $_SESSION=[]; if (ini_get('session.use_cookies')) { $p=session_get_cookie_params(); setcookie(session_name(),'',time()-42000,$p['path'],$p['domain'],$p['secure'],$p['httponly']); } session_destroy(); out(['ok'=>true]); }
if ($action === 'me') out(['user'=>$_SESSION['user'] ?? null]);

if ($action === 'book' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = requireAuth('client');
    $d = body();
    $required = ['service','full_name','contact','municipality','barangay','address','concern'];
    foreach ($required as $key) if (trim((string)($d[$key] ?? '')) === '') out(['error' => "Missing field: $key"], 422);
    if (!in_array($d['municipality'], ['Jolo', 'Patikul'], true)) out(['error' => 'Service is currently limited to Jolo and Patikul.'], 422);
    $ref = 'ZERO-' . date('ymd') . '-' . strtoupper(bin2hex(random_bytes(3)));
    $stmt = $db->prepare('INSERT INTO service_requests (reference,service,full_name,contact,municipality,barangay,address,landmark,map_link,concern,created_at,client_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');
    $stmt->execute([$ref,clean((string)$d['service'],80),clean((string)$d['full_name'],100),clean((string)$d['contact'],30),$d['municipality'],clean((string)$d['barangay'],100),clean((string)$d['address'],300),clean((string)($d['landmark']??''),150),clean((string)($d['map_link']??''),300),clean((string)$d['concern'],1000),date('c'),$user['id']]);
    out(['ok' => true, 'reference' => $ref, 'status' => 'Pending', 'message' => 'Your service request has been recorded.']);
}

if ($action === 'lookup') {
    $user = requireAuth();
    $ref = strtoupper(trim((string)($_GET['reference'] ?? body()['reference'] ?? '')));
    $stmt = $db->prepare('SELECT reference,service,municipality,status,created_at FROM service_requests WHERE reference = ? AND (client_id = ? OR ? = "technician")');
    $stmt->execute([$ref,$user['id'],$user['role']]); $row = $stmt->fetch(PDO::FETCH_ASSOC);
    $row ? out(['ok' => true, 'request' => $row]) : out(['error' => 'Reference not found. Please check the code and try again.'], 404);
}

if ($action === 'my_requests') { $user=requireAuth('client'); $s=$db->prepare('SELECT reference,service,municipality,status,created_at FROM service_requests WHERE client_id=? ORDER BY id DESC'); $s->execute([$user['id']]); out(['requests'=>$s->fetchAll(PDO::FETCH_ASSOC)]); }
if ($action === 'all_requests') { requireAuth('technician'); $s=$db->query('SELECT id,reference,service,full_name,contact,municipality,barangay,address,concern,status,created_at FROM service_requests ORDER BY id DESC'); out(['requests'=>$s->fetchAll(PDO::FETCH_ASSOC)]); }
if ($action === 'update_status' && $_SERVER['REQUEST_METHOD'] === 'POST') { requireAuth('technician'); $d=body(); $status=(string)($d['status']??''); if (!in_array($status,['Pending','Confirmed','In Progress','Completed','Cancelled'],true)) out(['error'=>'Invalid status.'],422); $s=$db->prepare('UPDATE service_requests SET status=? WHERE reference=?'); $s->execute([$status,strtoupper(clean((string)($d['reference']??''),40))]); out(['ok'=>true]); }

if ($action === 'chat' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $d = body(); $message = trim((string)($d['message'] ?? ''));
    if ($message === '') out(['error' => 'Message is required.'], 422);
    $key = getenv('OPENAI_API_KEY');
    if ($key) {
        $payload = json_encode(['model' => getenv('OPENAI_MODEL') ?: 'gpt-4o-mini', 'messages' => [
            ['role' => 'system', 'content' => 'You are ZERO ICT Solutions assistant in Jolo and Patikul, Sulu. Be concise, helpful, and answer in Filipino/English mix. Services: CCTV, Wi-Fi/networking, printer repair, computer support, software installation, ICT support. Never invent prices or schedules; advise the user to book a request.'],
            ['role' => 'user', 'content' => $message]
        ]]);
        $ch = curl_init('https://api.openai.com/v1/chat/completions');
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Authorization: Bearer ' . $key], CURLOPT_POSTFIELDS => $payload, CURLOPT_TIMEOUT => 20]);
        $result = json_decode((string)curl_exec($ch), true); curl_close($ch);
        $reply = $result['choices'][0]['message']['content'] ?? null;
        if ($reply) out(['ok' => true, 'reply' => $reply, 'source' => 'ai']);
    }
    $q = strtolower($message);
    $reply = str_contains($q, 'location') || str_contains($q, 'saan') ? 'Nagse-serve kami sa Jolo at Patikul, Sulu. Ilagay ang barangay at landmark sa booking form.' : (str_contains($q, 'track') || str_contains($q, 'status') ? 'Pwede mong i-check ang request gamit ang ZERO reference number sa Track a request.' : 'Matutulungan ka namin sa CCTV, Wi-Fi/networking, printer, computer, software, at general ICT support. Mag-book ng service request para makapagsimula.');
    out(['ok' => true, 'reply' => $reply, 'source' => 'local']);
}

out(['error' => 'Unknown action.'], 404);
