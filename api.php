<?php
declare(strict_types=1);

// ============================================================================
// CONFIGURATION (Keep 'data_dir' identical in both api.php and index.php)
// ============================================================================
$config = [
    // Private directory outside your public web root for SQLite DB & HMAC secret.
    // Leave empty ('') to auto-select a folder above DOCUMENT_ROOT (or system /tmp).
    'data_dir' => '/var/www/it-india.org/data/bdac',

    // Cloudflare IP handling: 'auto' (verifies REMOTE_ADDR against CF CIDRs), true, or false
    'trust_cloudflare' => 'auto',

    // Rate limits (uncached lookups)
    'rate_limit_per_min'    => 60,     // Per IP per minute
    'rate_limit_per_hour'   => 300,    // Per IP per hour
    'global_limit_per_hour' => 2500,   // Across all visitors per hour

    // Cache & retention durations (in seconds)
    'cache_ttl'          => 600,     // 10 minutes per domain result
    'log_retention_days' => 30,      // Auto-purge SQLite logs older than 30 days
    'token_ttl'          => 1800,    // 30 minutes validity for browser session token

    // Curated TLD groups
    'tlds' => [
        'Popular'  => ['com', 'net', 'org', 'co', 'io', 'ai', 'app', 'dev', 'xyz', 'me'],
        'Regional' => ['in', 'co.in', 'org.in', 'uk', 'co.uk', 'ca', 'de', 'eu'],
        'Tech'     => ['tech', 'cloud', 'software', 'digital', 'systems', 'code', 'site'],
    ],
];

// ============================================================================
// SECURITY HEADERS & REQUEST GUARDS
// ============================================================================
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('X-Robots-Tag: noindex, nofollow');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
header('Cache-Control: no-store, no-cache, must-revalidate');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    jsonError(405, 'Method not allowed.');
}

// Block cross-site browser requests when Sec-Fetch-Site is provided
$fetchSite = strtolower(trim((string) ($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')));
if ($fetchSite !== '' && $fetchSite !== 'same-origin') {
    jsonError(403, 'Cross-origin requests are not permitted.');
}

$dataDir = resolvePrivateDataDir((string) $config['data_dir']);
$secret = getOrCreateSecret($dataDir);
$clientIp = getClientIp($config['trust_cloudflare']);
$ipHash = hash_hmac('sha256', $clientIp, $secret);
$ipNetKey = ipNetworkKey($clientIp);
$userAgent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);

// 1. Basic scanner & empty User-Agent filter
if ($userAgent === '' || preg_match('/(sqlmap|nikto|masscan|nmap|zgrab|gobuster|dirbuster|wpscan|acunetix)/i', $userAgent)) {
    jsonError(403, 'Access denied.');
}

$action = (string) ($_GET['action'] ?? 'check');
if (!in_array($action, ['config', 'check', 'inspect'], true)) {
    jsonError(400, 'Invalid action.');
}

// 2. Public config endpoint
if ($action === 'config') {
    echo json_encode(['tlds' => $config['tlds']]);
    exit;
}

// 3. Verify Same-Origin IP-Bound HMAC Token
$token = (string) ($_SERVER['HTTP_X_BDAC_TOKEN'] ?? '');
if (!verifySessionToken($token, $ipNetKey, $userAgent, $secret, (int) $config['token_ttl'])) {
    jsonError(403, 'Invalid or expired session token. Please refresh the page.');
}

// 4. Initialize SQLite & Enforce Rate Limits
$db = initSqlite($dataDir);
enforceRateLimit(
    $db,
    $ipHash,
    (int) $config['rate_limit_per_min'],
    (int) $config['rate_limit_per_hour'],
    (int) $config['global_limit_per_hour']
);

// Probabilistic maintenance (1% of requests)
if (random_int(1, 100) === 1) {
    runMaintenance($db, (int) $config['log_retention_days']);
}

// 5. Validate Domain Input (Strict RFC & SSRF / Reserved TLD Guard)
$domain = strtolower(trim((string) ($_GET['domain'] ?? '')));
if (!isValidPublicDomain($domain)) {
    jsonError(400, 'Invalid or reserved domain name.');
}

$parts = explode('.', $domain);
$tld = end($parts);

// 6. Inspect full RDAP details for a "Taken" domain
if ($action === 'inspect') {
    $start = microtime(true);
    $info = inspectDomainRdap($domain, $db);
    $ms = (int) round((microtime(true) - $start) * 1000);
    logEvent($db, $ipHash, $domain, $tld, 'inspect', 'RDAP', $ms, 0, $userAgent);
    echo json_encode($info);
    exit;
}

// 7. Check Availability (SQLite cache -> RDAP with circuit breaker -> DNS fallback)
$cached = getCachedDomain($db, $domain);
if ($cached !== null) {
    $cached['domain'] = $domain;
    $cached['ms'] = 0;
    $cached['cached'] = true;
    logEvent($db, $ipHash, $domain, $tld, $cached['status'], $cached['method'], 0, 1, $userAgent);
    echo json_encode($cached);
    exit;
}

$start = microtime(true);
$result = checkViaRdapAndDns($domain, $db);
$result['domain'] = $domain;
$result['ms'] = (int) round((microtime(true) - $start) * 1000);
$result['cached'] = false;

if ($result['status'] !== 'error') {
    setCachedDomain($db, $domain, $result['status'], $result['method'], (int) $config['cache_ttl']);
}

logEvent($db, $ipHash, $domain, $tld, $result['status'], $result['method'], $result['ms'], 0, $userAgent);
echo json_encode($result);
exit;

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function jsonError(int $code, string $message): void
{
    http_response_code($code);
    echo json_encode(['status' => 'error', 'error' => $message]);
    exit;
}

function resolvePrivateDataDir(string $configured): string
{
    $candidates = [];
    if (trim($configured) !== '') {
        $candidates[] = rtrim($configured, '/\\');
    }

    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? @realpath((string) $_SERVER['DOCUMENT_ROOT']) : false;
    if ($docRoot) {
        $parent = dirname($docRoot);
        if ($parent !== $docRoot) {
            $candidates[] = $parent . '/.bdac_data_' . substr(hash('sha256', __DIR__), 0, 12);
        }
    }
    $candidates[] = rtrim(sys_get_temp_dir(), '/\\') . '/bdac_' . substr(hash('sha256', __DIR__), 0, 12);

    foreach ($candidates as $dir) {
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (is_dir($dir) && is_writable($dir)) {
            hardenDir($dir);
            return $dir;
        }
    }

    // Last resort
    $fallback = __DIR__ . '/.bdac_data';
    if (!is_dir($fallback)) {
        @mkdir($fallback, 0750, true);
    }
    hardenDir($fallback);
    return $fallback;
}

function hardenDir(string $dir): void
{
    $htaccess = $dir . '/.htaccess';
    if (!file_exists($htaccess)) {
        @file_put_contents($htaccess, "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n");
    }
    $indexHtml = $dir . '/index.html';
    if (!file_exists($indexHtml)) {
        @file_put_contents($indexHtml, '');
    }
}

function getOrCreateSecret(string $dataDir): string
{
    $secretFile = $dataDir . '/.secret';
    if (file_exists($secretFile)) {
        $val = trim((string) file_get_contents($secretFile));
        if (strlen($val) >= 32) {
            return $val;
        }
    }
    $newSecret = bin2hex(random_bytes(32));
    @file_put_contents($secretFile, $newSecret, LOCK_EX);
    @chmod($secretFile, 0600);
    return $newSecret;
}

function ipInCidr(string $ip, string $cidr): bool
{
    if (strpos($cidr, '/') === false) {
        return $ip === $cidr;
    }
    [$subnet, $bitsStr] = explode('/', $cidr, 2);
    $ipBin = @inet_pton($ip);
    $subBin = @inet_pton($subnet);
    if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
        return false;
    }
    $bits = (int) $bitsStr;
    $fullBytes = intdiv($bits, 8);
    $remBits = $bits % 8;

    if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subBin, 0, $fullBytes)) {
        return false;
    }
    if ($remBits > 0) {
        $mask = (0xFF << (8 - $remBits)) & 0xFF;
        if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subBin[$fullBytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

function isCloudflareIp(string $ip): bool
{
    static $cfCidrs = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];
    foreach ($cfCidrs as $cidr) {
        if (ipInCidr($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

function getClientIp(bool|string $trustCloudflare): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $cfHeader = trim((string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? ''));

    if ($cfHeader !== '' && filter_var($cfHeader, FILTER_VALIDATE_IP)) {
        if ($trustCloudflare === true || ($trustCloudflare === 'auto' && isCloudflareIp($remote))) {
            return $cfHeader;
        }
    }
    return $remote;
}

function ipNetworkKey(string $ip): string
{
    $bin = @inet_pton($ip);
    if ($bin === false) {
        return $ip;
    }
    // Bind IPv4 to full address; bind IPv6 to /64 prefix to tolerate privacy address rotation
    return strlen($bin) === 16 ? bin2hex(substr($bin, 0, 8)) : bin2hex($bin);
}

function verifySessionToken(string $token, string $ipNetKey, string $ua, string $secret, int $ttl): bool
{
    if ($token === '' || strpos($token, '.') === false) {
        return false;
    }
    [$tsStr, $sig] = explode('.', $token, 2);
    if (!ctype_digit($tsStr)) {
        return false;
    }
    $ts = (int) $tsStr;
    $now = time();
    if ($ts > ($now + 60) || ($now - $ts) > $ttl) {
        return false;
    }
    $expected = hash_hmac('sha256', $tsStr . '|' . $ipNetKey . '|' . hash('sha256', $ua), $secret);
    return hash_equals($expected, $sig);
}

function initSqlite(string $dataDir): PDO
{
    $existing = glob($dataDir . '/bdac_[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9].sqlite');
    if (!empty($existing)) {
        $dbPath = $existing[0];
    } else {
        $rand = random_int(10000000, 99999999);
        $dbPath = $dataDir . "/bdac_{$rand}.sqlite";
    }

    $pdo = new PDO('sqlite:' . $dbPath, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_TIMEOUT => 5,
    ]);
    @chmod($dbPath, 0640);

    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA synchronous = NORMAL;');

    $pdo->exec('
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_hash TEXT NOT NULL,
            domain TEXT NOT NULL,
            tld TEXT NOT NULL,
            status TEXT NOT NULL,
            method TEXT NOT NULL,
            ms INTEGER NOT NULL DEFAULT 0,
            cached INTEGER NOT NULL DEFAULT 0,
            user_agent TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_logs_ip_time ON logs(ip_hash, created_at);
        CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created_at);

        CREATE TABLE IF NOT EXISTS rdap_breakers (
            tld TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            open_until INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS domain_cache (
            domain TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            method TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cache_expires ON domain_cache(expires_at);

        CREATE TABLE IF NOT EXISTS kv_store (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
    ');

    return $pdo;
}

function enforceRateLimit(PDO $db, string $ipHash, int $perMin, int $perHour, int $globalPerHour): void
{
    $now = time();

    $stmtMin = $db->prepare('SELECT COUNT(*) FROM logs WHERE ip_hash = :ip AND cached = 0 AND created_at >= :since');
    $stmtMin->execute([':ip' => $ipHash, ':since' => $now - 60]);
    if ((int) $stmtMin->fetchColumn() >= $perMin) {
        header('Retry-After: 60');
        jsonError(429, 'Rate limit exceeded (per-minute cap). Please wait 60 seconds.');
    }

    $stmtHour = $db->prepare('SELECT COUNT(*) FROM logs WHERE ip_hash = :ip AND cached = 0 AND created_at >= :since');
    $stmtHour->execute([':ip' => $ipHash, ':since' => $now - 3600]);
    if ((int) $stmtHour->fetchColumn() >= $perHour) {
        header('Retry-After: 600');
        jsonError(429, 'Hourly lookup limit reached. Please try again later.');
    }

    $stmtGlobal = $db->prepare('SELECT COUNT(*) FROM logs WHERE cached = 0 AND created_at >= :since');
    $stmtGlobal->execute([':since' => $now - 3600]);
    if ((int) $stmtGlobal->fetchColumn() >= $globalPerHour) {
        header('Retry-After: 600');
        jsonError(429, 'Service is temporarily busy due to high traffic. Please try again shortly.');
    }
}

function getCachedDomain(PDO $db, string $domain): ?array
{
    $stmt = $db->prepare('SELECT status, method FROM domain_cache WHERE domain = :domain AND expires_at > :now');
    $stmt->execute([':domain' => $domain, ':now' => time()]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? ['status' => $row['status'], 'method' => $row['method']] : null;
}

function setCachedDomain(PDO $db, string $domain, string $status, string $method, int $ttl): void
{
    $stmt = $db->prepare('
        INSERT INTO domain_cache (domain, status, method, expires_at)
        VALUES (:domain, :status, :method, :expires)
        ON CONFLICT(domain) DO UPDATE SET
            status = excluded.status,
            method = excluded.method,
            expires_at = excluded.expires_at
    ');
    $stmt->execute([
        ':domain'  => $domain,
        ':status'  => $status,
        ':method'  => $method,
        ':expires' => time() + $ttl,
    ]);
}

function logEvent(PDO $db, string $ipHash, string $domain, string $tld, string $status, string $method, int $ms, int $cached, string $ua): void
{
    $stmt = $db->prepare('
        INSERT INTO logs (ip_hash, domain, tld, status, method, ms, cached, user_agent, created_at)
        VALUES (:ip, :domain, :tld, :status, :method, :ms, :cached, :ua, :now)
    ');
    $stmt->execute([
        ':ip'     => $ipHash,
        ':domain' => $domain,
        ':tld'    => $tld,
        ':status' => $status,
        ':method' => $method,
        ':ms'     => $ms,
        ':cached' => $cached,
        ':ua'     => $ua,
        ':now'    => time(),
    ]);
}

function runMaintenance(PDO $db, int $retentionDays): void
{
    $now = time();
    $cutoff = $now - ($retentionDays * 86400);

    $stmtLogs = $db->prepare('DELETE FROM logs WHERE created_at < :cutoff');
    $stmtLogs->execute([':cutoff' => $cutoff]);

    $stmtCache = $db->prepare('DELETE FROM domain_cache WHERE expires_at < :now');
    $stmtCache->execute([':now' => $now]);

    $stmtKv = $db->prepare('DELETE FROM kv_store WHERE expires_at < :now');
    $stmtKv->execute([':now' => $now]);
}

function isValidPublicDomain(string $domain): bool
{
    if (strlen($domain) < 4 || strlen($domain) > 253) {
        return false;
    }
    if (!preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/', $domain)) {
        return false;
    }
    $parts = explode('.', $domain);
    $tld = end($parts);
    $blockedTlds = ['local', 'localhost', 'internal', 'intranet', 'corp', 'home', 'lan', 'arpa', 'test', 'invalid', 'example', 'onion'];
    return !in_array($tld, $blockedTlds, true);
}

function isBreakerOpen(PDO $db, string $tld): bool
{
    $stmt = $db->prepare('SELECT open_until FROM rdap_breakers WHERE tld = :tld');
    $stmt->execute([':tld' => $tld]);
    $openUntil = (int) $stmt->fetchColumn();
    return $openUntil > time();
}

function recordRdapOutcome(PDO $db, string $tld, bool $success): void
{
    if ($success) {
        $stmt = $db->prepare('DELETE FROM rdap_breakers WHERE tld = :tld');
        $stmt->execute([':tld' => $tld]);
        return;
    }
    $stmt = $db->prepare('
        INSERT INTO rdap_breakers (tld, failures, open_until)
        VALUES (:tld, 1, 0)
        ON CONFLICT(tld) DO UPDATE SET
            failures = failures + 1,
            open_until = CASE WHEN failures + 1 >= 3 THEN :open_until ELSE 0 END
    ');
    $stmt->execute([':tld' => $tld, ':open_until' => time() + 900]);
}

function getRdapBootstrap(PDO $db): array
{
    $now = time();
    $stmt = $db->prepare("SELECT v FROM kv_store WHERE k = 'iana_rdap_dns' AND expires_at > :now");
    $stmt->execute([':now' => $now]);
    $cachedJson = $stmt->fetchColumn();
    if (is_string($cachedJson)) {
        $data = json_decode($cachedJson, true);
        if (is_array($data)) {
            return $data;
        }
    }

    $ch = curl_init('https://data.iana.org/rdap/dns.json');
    $opts = [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 3,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_USERAGENT => 'BDaC/0.2.1-beta.2',
    ];
    if (defined('CURLOPT_REDIR_PROTOCOLS')) {
        $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    curl_setopt_array($ch, $opts);
    $raw = curl_exec($ch);
    curl_close($ch);

    $parsed = json_decode((string) $raw, true);
    $map = [];
    if (!empty($parsed['services'])) {
        foreach ($parsed['services'] as $service) {
            [$tlds, $urls] = $service;
            $baseUrl = rtrim($urls[0] ?? '', '/') . '/';
            if (strpos($baseUrl, 'https://') === 0) {
                foreach ($tlds as $tld) {
                    $map[strtolower($tld)] = $baseUrl;
                }
            }
        }
        $upsert = $db->prepare("
            INSERT INTO kv_store (k, v, expires_at) VALUES ('iana_rdap_dns', :v, :exp)
            ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires_at = excluded.expires_at
        ");
        $upsert->execute([':v' => json_encode($map), ':exp' => $now + 86400]);
    }

    return $map;
}

function checkViaRdapAndDns(string $domain, PDO $db): array
{
    $parts = explode('.', $domain);
    $tld = end($parts);
    $rdapMap = getRdapBootstrap($db);

    if (isset($rdapMap[$tld]) && !isBreakerOpen($db, $tld)) {
        $url = $rdapMap[$tld] . 'domain/' . rawurlencode($domain);
        $ch = curl_init($url);
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 6,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => ['Accept: application/rdap+json, application/json'],
            CURLOPT_USERAGENT => 'BDaC/0.2.1-beta.2',
        ];
        if (defined('CURLOPT_REDIR_PROTOCOLS')) {
            $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($code === 404) {
            recordRdapOutcome($db, $tld, true);
            return ['status' => 'available', 'method' => 'RDAP'];
        }
        if ($code === 200 && !empty($body)) {
            recordRdapOutcome($db, $tld, true);
            return ['status' => 'taken', 'method' => 'RDAP'];
        }

        recordRdapOutcome($db, $tld, false);
    }

    $hasDns = checkdnsrr($domain, 'NS') || checkdnsrr($domain, 'SOA') || checkdnsrr($domain, 'A');
    return [
        'status' => $hasDns ? 'taken' : 'available',
        'method' => 'DNS',
    ];
}

function inspectDomainRdap(string $domain, PDO $db): array
{
    $parts = explode('.', $domain);
    $tld = end($parts);
    $rdapMap = getRdapBootstrap($db);

    if (!isset($rdapMap[$tld]) || isBreakerOpen($db, $tld)) {
        $ns = @dns_get_record($domain, DNS_NS) ?: [];
        return [
            'domain' => $domain,
            'source' => 'DNS Only (Registry RDAP unavailable or cooling down)',
            'nameservers' => array_column($ns, 'target'),
        ];
    }

    $url = $rdapMap[$tld] . 'domain/' . rawurlencode($domain);
    $ch = curl_init($url);
    $opts = [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 7,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 3,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_HTTPHEADER => ['Accept: application/rdap+json, application/json'],
        CURLOPT_USERAGENT => 'BDaC/0.2.1-beta.2',
    ];
    if (defined('CURLOPT_REDIR_PROTOCOLS')) {
        $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    curl_setopt_array($ch, $opts);
    $raw = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($code !== 200) {
        recordRdapOutcome($db, $tld, false);
        return ['domain' => $domain, 'error' => 'RDAP details unavailable (HTTP ' . $code . ')'];
    }

    recordRdapOutcome($db, $tld, true);
    $json = json_decode((string) $raw, true);
    $events = [];
    foreach ($json['events'] ?? [] as $ev) {
        if (!empty($ev['eventAction']) && !empty($ev['eventDate'])) {
            $events[$ev['eventAction']] = substr($ev['eventDate'], 0, 10);
        }
    }

    $registrar = 'Unknown';
    foreach ($json['entities'] ?? [] as $ent) {
        if (in_array('registrar', $ent['roles'] ?? [], true)) {
            $vcard = $ent['vcardArray'][1] ?? [];
            foreach ($vcard as $row) {
                if (($row[0] ?? '') === 'fn' && !empty($row[3])) {
                    $registrar = $row[3];
                    break 2;
                }
            }
        }
    }

    $nameservers = [];
    foreach ($json['nameservers'] ?? [] as $ns) {
        if (!empty($ns['ldhName'])) {
            $nameservers[] = strtolower($ns['ldhName']);
        }
    }

    return [
        'domain'      => $domain,
        'registrar'   => $registrar,
        'registered'  => $events['registration'] ?? 'N/A',
        'expires'     => $events['expiration'] ?? 'N/A',
        'updated'     => $events['last changed'] ?? 'N/A',
        'nameservers' => $nameservers,
    ];
}
