<?php
declare(strict_types=1);
require_once __DIR__ . '/Configuration.php';
require_once __DIR__ . '/ConnectDiscovery.php';

/** Static commissioning UI. No authentication proxy and no legacy secret API calls. */
final class SecretsFrontendHttp
{
    public static function response(array $settings, int $instance, array $server, string $path, string $portal, string $documentation, string $input = '', ?callable $gateway = null, array $ui = []): array
    {
        $nonce = base64_encode(random_bytes(24));
        $headers = [
            'Content-Type' => 'text/html; charset=utf-8', 'Cache-Control' => 'no-store',
            'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer',
            'X-Frame-Options' => 'DENY', 'Permissions-Policy' => 'camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self)',
            'Content-Security-Policy' => "default-src 'none'; script-src 'nonce-" . $nonce . "'; style-src 'nonce-" . $nonce . "'; img-src 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
        ];
        $reply = static fn(int $status, string $body, array $extra = []) => ['status' => $status, 'headers' => array_merge($headers, $extra), 'body' => $body];
        if (!$settings['Enabled']) return $reply(503, 'Secrets frontend is disabled.');
        $method = $server['REQUEST_METHOD'] ?? '';
        if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) return $reply(405, 'Unsupported method.', ['Allow' => 'GET, HEAD, POST']);
        foreach (['HTTP_X_HTTP_METHOD_OVERRIDE','HTTP_X_METHOD_OVERRIDE','HTTP_X_HTTP_METHOD'] as $override) if (isset($server[$override])) return $reply(405, 'Method override is not accepted.');
        // One fixed GET-only view selector; targets remain bounded local hook paths
        // in the fragment, never server-side operations or arbitrary redirects.
        $query = (string)($server['QUERY_STRING'] ?? '');
        $authorization = $query === 'authorize=1' && in_array($method, ['GET', 'HEAD'], true);
        if ($query !== '' && !$authorization) return $reply(400, 'Query parameters are not supported.');
        $requestPath = parse_url((string)($server['REQUEST_URI'] ?? ''), PHP_URL_PATH);
        if ($requestPath !== $path) return $reply(404, 'Not found.');
        $origin = SecretsFrontendConfiguration::origin($settings['AdminOrigin']);
        if ($origin === '') return $reply(503, 'Configure the administrator HTTPS origin in the instance.');
        $proxy = in_array($server['REMOTE_ADDR'] ?? '', $settings['TrustedHTTPSProxyIPs'], true);
        // Host/Origin and browser secure-context checks do not prove TLS.
        $headers['Content-Security-Policy'] = str_replace("connect-src 'self'", 'connect-src ' . $origin, $headers['Content-Security-Policy']);
        $host = $proxy && isset($server['HTTP_X_FORWARDED_HOST']) ? $server['HTTP_X_FORWARDED_HOST'] : ($server['HTTP_HOST'] ?? '');
        try { $requestOrigin = SecretsFrontendConfiguration::origin('https://' . $host); }
        catch (Throwable $exception) { return $reply(403, 'Invalid request host.'); }
        $primaryOrigin=$origin;$backup=$ui['backupOrigin']??null;
        if(is_array($backup)&&($backup['status']??'')==='revoked'&&($backup['origin']??'')===$requestOrigin)return $reply(403,'This administration address was removed.');
        if(is_array($backup)&&in_array($backup['status']??'', ['pending','active'],true)&&($backup['origin']??'')===$requestOrigin){
            // The built-in Connect relay can omit PHP TLS flags. Its narrowly
            // scoped local-loopback profile uses local core discovery as well
            // as the exact approved host; arbitrary forwarding headers do not qualify.
            $secure=SecretsFrontendConnectDiscovery::secureRoute($server,$requestOrigin,$settings['TrustedHTTPSProxyIPs'],$ui['connectDiscovery']??[]);
            if(!$secure){
                // Observations only: these fields never grant transport trust.
                $known=static fn($value,$allowed)=>in_array($value,$allowed,true)?$value:($value===null?'not supplied':'other');
                $remote=filter_var($server['REMOTE_ADDR']??'',FILTER_VALIDATE_IP)!==false?$server['REMOTE_ADDR']:'not supplied';
                $diagnostic=['HTTPS'=>$known($server['HTTPS']??null,['on','off','1','0','']),
                    'REQUEST_SCHEME'=>$known($server['REQUEST_SCHEME']??null,['http','https','']),
                    'REMOTE_ADDR'=>$remote,'trustedProxy'=>$proxy,
                    'forwardedProto'=>$known($server['HTTP_X_FORWARDED_PROTO']??null,['http','https','']),
                    'forwardedHostPresent'=>isset($server['HTTP_X_FORWARDED_HOST']),
                    'forwardedPresent'=>isset($server['HTTP_FORWARDED']),
                    'symconCaller'=>$ui['transportDiagnostic']??['instance'=>0,'module'=>'not supplied']];
                $detail=htmlspecialchars(json_encode($diagnostic,JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR),ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
                return $reply(403,'<!doctype html><html lang="en"><meta charset="utf-8"><title>Check backup connection</title><h1>Check backup connection</h1><p>Symcon did not supply the HTTPS transport evidence expected by this module. Backup registration is paused.</p><p>Copy the connection details below for the developer. They contain no cookies, passkeys or vault values.</p><pre>'.$detail.'</pre></html>');
            }
            $origin=$requestOrigin;
            $headers['Content-Security-Policy']=str_replace('connect-src '.$primaryOrigin,'connect-src '.$origin,$headers['Content-Security-Policy']);
        }
        if($method==='POST'&&$requestOrigin===$primaryOrigin&&!SecretsFrontendConnectDiscovery::secureRoute($server,$primaryOrigin,$settings['TrustedHTTPSProxyIPs'],$ui['connectDiscovery']??[])){
            $observation=SecretsFrontendTransport::diagnostic($GLOBALS['_IPS']??[],$server);
            return $reply(403,json_encode(['error'=>'The module could not identify the HTTPS listener for this request. Your certificate and infrastructure settings have not been changed. Use the approved Magic address while this transport observation is investigated. Listener details: '.json_encode($observation,JSON_THROW_ON_ERROR),'code'=>'HTTPS_TRANSPORT_UNVERIFIED','listener'=>$observation,'transport'=>['httpsFlag'=>in_array($server['HTTPS']??'', ['on','off','1','0',''],true)?($server['HTTPS']??'missing'):'other','trustedProxy'=>$proxy,'forwardedProto'=>in_array($server['HTTP_X_FORWARDED_PROTO']??'', ['http','https',''],true)?($server['HTTP_X_FORWARDED_PROTO']??'missing'):'other','remotePortSupplied'=>isset($server['REMOTE_PORT'])]],JSON_THROW_ON_ERROR),['Content-Type'=>'application/json; charset=utf-8']);
        }
        if ($requestOrigin !== $origin) {
            if ($method === 'POST') return $reply(403, 'Wrong administrator origin.');
            // Portal additional pages are local paths. Redirect only to the fixed configured origin,
            // dropping every query; never forward a request, cookie or state-changing operation.
            return $reply(303, '', ['Location' => $origin . $path]);
        }
        $headers['Strict-Transport-Security'] = 'max-age=31536000';
        if ($method === 'POST') {
            // WebHook Control can expose Content-Type under either PHP key. Reject
            // conflicting mirrored headers rather than choosing one interpretation.
            $types = [];
            foreach (['CONTENT_TYPE', 'HTTP_CONTENT_TYPE'] as $field) {
                $type = trim((string)($server[$field] ?? ''));
                if ($type !== '') $types[strtolower(trim(explode(';', $type, 2)[0]))] = true;
            }
            if (($server['HTTP_ORIGIN'] ?? '') !== $origin || count($types) !== 1 || !isset($types['application/json'])
                || !in_array($server['HTTP_SEC_FETCH_SITE'] ?? 'same-origin', ['same-origin', 'none'], true)) return $reply(403, 'Same-origin JSON requests are required.');
            try {
                $body = SecretsFrontendConfiguration::decode($input);
                $allowed = ['bootstrapPrepare','bootstrapSubmit','bootstrapProof','bootstrapResumeOptions','nativeCandidateOptions','nativeCandidateSubmit', 'guidedDiscover', 'guidedPreview', 'guidedApply', 'guidedCancel', 'status', 'setupPreview', 'setupCreate', 'authOptions', 'portalAuthOptions', 'authVerify', 'enrollmentOptions', 'enrollmentVerify', 'session', 'list', 'sessionReveal', 'sessionTimeout', 'configurationPreview', 'legacySources','legacyPreview','connectDiscovery','connectOptions','connectSubmit','connectProof','connectStatus','connectCandidateReview', 'nativeUploadBegin', 'nativeUploadChunk', 'nativeUploadFinish', 'nativeOperationStatus', 'nativeSetupPreview','nativeSetupRun','nativeSupportStatus','nativeSupportUpload','nativeSupportUploadStatus','nativeOverviewStatus','nativeGlobalStatus','nativeReferencePreview','nativePairingStatus','nativeRetryPeerDelivery', 'prepare', 'approve', 'logout'];
                if (count($body) !== 2 || !is_string($body['action'] ?? null) || !in_array($body['action'], $allowed, true) || !is_array($body['data'] ?? null) || $gateway === null) return $reply(400, 'Unsupported API request.');
                $result = $gateway(['action' => $body['action'], 'data' => $body['data'], 'origin' => $origin,
                    'remote' => (string)($server['REMOTE_ADDR'] ?? ''), 'cookie' => (string)($server['HTTP_COOKIE'] ?? ''), 'csrf' => (string)($server['HTTP_X_CSRF_TOKEN'] ?? '')]);
                if (!is_array($result) || !in_array($result['status'] ?? 0, [200, 400, 401, 403, 409, 429, 503], true) || !is_array($result['data'] ?? null)) throw new RuntimeException('Invalid backend response.');
                $apiHeaders = $headers; $apiHeaders['Content-Type'] = 'application/json; charset=utf-8';
                if (($result['cookie'] ?? '') !== '') {
                    if (!is_string($result['cookie']) || !preg_match('/^__Host-(?:SECB_[1-9][0-9]*|SECFB_[a-f0-9]{32}_[a-f0-9]{16})=(?:[A-Za-z0-9_-]{43})?; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=(?:0|900|3600)$/D', $result['cookie'])) throw new RuntimeException('Invalid backend cookie.');
                    $apiHeaders['Set-Cookie'] = $result['cookie'];
                }
                if (($result['portalCookie'] ?? '') !== '') {
                    $cookie = $result['portalCookie'];
                    if (!is_string($cookie) || !preg_match('/^__Host-SECBP_[1-9][0-9]*=([A-Za-z0-9_-]{43})?; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=(0|[1-9][0-9]{2,5})$/D', $cookie, $parts)
                        || ($parts[1] === '' ? $parts[2] !== '0' : ((int)$parts[2] < 300 || (int)$parts[2] > 259200 || (int)$parts[2] % 60 !== 0))) {
                        throw new RuntimeException('Invalid protected-page cookie.');
                    }
                    $apiHeaders['Set-Cookie'] = isset($apiHeaders['Set-Cookie']) ? [$apiHeaders['Set-Cookie'], $cookie] : $cookie;
                }
                return ['status' => $result['status'], 'headers' => $apiHeaders, 'body' => SecretsFrontendConfiguration::encode($result['data'])];
            } catch (Throwable $exception) { return $reply(503, 'Backend request could not be completed. Check the backend status.'); }
        }
        if ($method === 'HEAD') return ['status' => 200, 'headers' => $headers, 'body' => ''];
        if ($authorization) {
            $boot = json_encode(['origin'=>$origin, 'path'=>$path], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR);
            $html = str_replace(['%%NONCE%%', '%%BOOT%%'], [htmlspecialchars($nonce, ENT_QUOTES, 'UTF-8'), $boot], (string)file_get_contents(__DIR__ . '/authorize.html'));
            return ['status'=>200, 'headers'=>$headers, 'body'=>$html];
        }
        $boot = json_encode(['vaultInitialized'=>($ui['vaultInitialized']??false)===true,'setupMode'=>($ui['setupMode']??'')==='recovery'?'recovery':'initial','primaryOrigin'=>$primaryOrigin,'backupEnrollment'=>$origin!==$primaryOrigin&&($backup['status']??'')==='pending','originGeneration'=>$origin!==$primaryOrigin?($backup['generation']??''):'','origin' => $origin, 'path' => $path, 'theme' => $settings['Theme'], 'guidedV2Only' => ($ui['guidedV2Only'] ?? false) === true], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR);
        $escape = static fn(string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $links = '';
        foreach (['Portal' => $portal, 'Dokumentation' => $documentation] as $label => $target) {
            if (preg_match('~^/hook/[A-Za-z0-9_-]+$~D', $target)) $links .= '<a'.($label==='Portal'?' id="portalLink"':'').' href="' . $escape($target) . '">' . $label . '</a>';
            elseif ($label==='Portal') $links .= '<span id="portalLinkUnavailable" class="navUnavailable" title="Select an enabled Portal instance in the frontend configuration and check its registered webhook and Secrets source.">Portal unavailable</span>';
        }
        $html = str_replace(['%%NONCE%%', '%%BOOT%%', '%%NAVIGATION%%', '%%NATIVE_PANELS%%', '/* %%NATIVE_ADMIN%% */', '/* %%PAIRING_WIZARD%% */', '/* %%PAIRING_COORDINATOR%% */', '/* %%BOOTSTRAP%% */'], [$escape($nonce), $boot, $links, (string)file_get_contents(__DIR__ . '/native-panels.html'), (string)file_get_contents(__DIR__ . '/native-admin.js'), (string)file_get_contents(__DIR__ . '/pairing-wizard.js'), (string)file_get_contents(__DIR__ . '/pairing-coordinator.js'), (string)file_get_contents(__DIR__ . '/bootstrap.js')], (string)file_get_contents(__DIR__ . '/page.html'));
        return ['status' => 200, 'headers' => $headers, 'body' => $html];
    }
}
