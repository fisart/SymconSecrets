<?php
declare(strict_types=1);
require_once __DIR__.'/BootstrapFixture.php';
$GLOBALS['moduleIDs']=[5300=>SecretsBackend::FRONTEND,5301=>'{52165EDD-B2C0-40EC-8A59-42A97319B6E2}',700=>'{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}'];
$hooks=new IPSModule(700);$hooks->properties['Hooks']='[]';
$front=new SecretsFrontend(5300);$front->Create();$back=new SecretsBackend(5301);$back->Create();
$root=sys_get_temp_dir().'/sec-portal-auth-'.bin2hex(random_bytes(8));$key=secKey();
register_shutdown_function(static function()use($root):void{$remove=static function(string $p)use(&$remove):void{if(is_dir($p)&&!is_link($p)){foreach(scandir($p)as$n)if($n!=='.'&&$n!=='..')$remove($p.'/'.$n);rmdir($p);}elseif(file_exists($p))unlink($p);};if(is_dir($root))$remove($root);});
$request=['origin'=>'https://secrets.example.test','cookie'=>'','csrf'=>'','remote'=>'authorization-test'];
$choice=['backend'=>5301,'portal'=>0,'documentation'=>0,'theme'=>'system','vaultDirectory'=>$root.'/data','keyDirectory'=>$root.'/keys','addPortalLink'=>false,'debugEnabled'=>false,'privateACLConfirmed'=>true,'persistenceConfirmed'=>true];
$cookie=static fn(string $header): string => explode(';',$header)[0];
$cookieId=static fn(string $cookie): string => hash('sha256',explode('=',$cookie,2)[1]);
$login=secBootstrapInitialize($front,$request,$key,$choice);
$adminCookie=$cookie($login['cookie']);$portalCookie=$cookie($login['portalCookie']);
$request['cookie']=$adminCookie.'; '.$portalCookie;$request['csrf']=$login['data']['csrf'];
$gateway=new ReflectionMethod(SecretsFrontend::class,'gateway');
$invoke=static function(string $action,array $data=[])use($gateway,$front,&$request):array{$r=$gateway->invoke($front,['action'=>$action,'data'=>$data]+$request);if($r['status']!==200)throw new RuntimeException(json_encode($r));return $r;};
$store=(new ReflectionMethod(SecretsBackend::class,'nativeStore'))->invoke($back);
$sessionId=$cookieId($adminCookie);$portalId=$cookieId($portalCookie);
$before=$store->get($sessionId,'session');$portalBefore=$store->get($portalId,'portal-session');$head=$store->head();
secExpect(str_ends_with($login['portalCookie'],'Max-Age=3600')&&str_ends_with($login['cookie'],'Max-Age=3600'),'Default protected-page lifetime or editor limit changed.');
secExpect($invoke('portalAuthOptions')['data']===['authenticated'=>true],'Valid session did not skip passkey challenge.');
secExpect($store->get($sessionId,'session')===$before&&$store->get($portalId,'portal-session')===$portalBefore&&$store->head()===$head,'Session reuse extended expiry or mutated the vault.');
$explicit=['HTTP_HOST'=>'secrets.example.test','HTTP_COOKIE'=>$request['cookie'],'HTTPS'=>'on'];
$_SERVER=[];
secExpect($back->IsNativePortalAuthenticated()===false,'Absent HTTP context authenticated.');
$_SERVER=$explicit;
secExpect($back->IsNativePortalAuthenticated()===true,'The original public entry point lost its in-process session context.');
$_SERVER=[];
secExpect($back->IsNativePortalAuthenticatedWithContext(json_encode($explicit,JSON_THROW_ON_ERROR))===true,'Valid browser session was lost across a module call.');
secExpect(!$back->IsNativePortalAuthenticatedWithContext(json_encode(
    array_replace($explicit, ['HTTP_COOKIE'=>$portalCookie.'; '.$portalCookie]), JSON_THROW_ON_ERROR
)), 'Duplicate protected-page cookies authenticated.');
secExpect($back->IsNativePortalAuthenticatedWithContext(json_encode(array_replace($explicit,['HTTP_HOST'=>'wrong.example']),JSON_THROW_ON_ERROR))===false,'Wrong origin authenticated.');
secExpect($back->IsNativePortalAuthenticatedWithContext('{')===false,'Malformed request context authenticated.');
secExpect($store->get($sessionId,'session')===$before&&$store->get($portalId,'portal-session')===$portalBefore&&$store->head()===$head,'Explicit context changed the session or vault.');
secReject(static fn()=>$invoke('portalAuthOptions',['return'=>'https://evil.test']),'Authorization accepted arbitrary target data.');
$expired=$before;$expired['last']=time()-901;
$store->replace($sessionId,'session',$expired,$expired['created']+3600);
secReject(static fn()=>$invoke('session'),'Editor stayed unlocked after inactivity.');
secExpect($invoke('portalAuthOptions')['data']===['authenticated'=>true],'Editor inactivity ended protected-page access.');

$setDuration=static function(int $minutes)use($store):void{
    $current=$store->read();
    $store->change($current['head'],SecretsBackendCodec::uuid(),hash('sha256','duration:'.$minutes),
        static fn(array $state):array=>SecretsBackendPortalSessionPolicy::update($state,$minutes));
};
$setDuration(5);
$aged=$portalBefore;$aged['created']=time()-301;
$store->replace($portalId,'portal-session',$aged,time()+30);
secExpect(isset($invoke('portalAuthOptions')['data']['challengeId']),'Expired lifetime skipped passkey verification.');
$setDuration(4320);
$request['cookie']='';$request['csrf']='';
$options=$invoke('portalAuthOptions')['data'];
secExpect(isset($options['challengeId'],$options['options']['challenge'])&&!isset($options['native'],$options['global'],$options['local'],$options['credentials']),'Compact sign-in loaded vault/dashboard data.');
$verification=['challengeId'=>$options['challengeId'],'credential'=>secAssertion($key,$options['options']['challenge'],2)];
$login=$invoke('authVerify',$verification);
secExpect($login['data']['authenticated']===true&&$login['data']['portalAuthenticated']===true
    &&$login['cookie']===''&&!isset($login['data']['csrf'])&&str_ends_with($login['portalCookie'],'Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=259200'),
    'Protected-page verification did not issue only a secure 72-hour cookie.');
secReject(static fn()=>$invoke('authVerify',$verification),'Login challenge was replayable.');
$request['cookie']=$cookie($login['portalCookie']);$portalId=$cookieId($request['cookie']);
$portalContext = json_encode(array_replace($explicit, ['HTTP_COOKIE'=>$request['cookie']]), JSON_THROW_ON_ERROR);
secExpect($back->IsNativePortalAuthenticatedWithContext($portalContext),'Portal-only cookie failed the native module entry point.');
secExpect($invoke('portalAuthOptions')['data']===['authenticated'=>true],'Portal-only session was not accepted.');
secReject(static fn()=>$invoke('session'),'Portal-only session opened the editor.');
secReject(static fn()=>$invoke('logout'),'Logout accepted a missing CSRF token.');
$request['csrf']=$invoke('status')['data']['portalLogoutToken'];
secReject(static fn()=>$invoke('session'),'Portal logout token acquired an editor session.');
$logout=$invoke('logout');
secExpect(str_ends_with($logout['cookie'],'Max-Age=0')&&str_ends_with($logout['portalCookie'],'Max-Age=0'),'Sign-out did not clear both browser cookies.');
secReject(static fn()=>$store->get($portalId,'portal-session'),'Sign-out left the portal session active.');
secExpect(!$back->IsNativePortalAuthenticatedWithContext($portalContext),'A signed-out cookie remained authorized by the native module entry point.');
secExpect(isset($invoke('portalAuthOptions')['data']['challengeId']),'Signed-out portal session was reusable.');

$request['cookie']='';$request['csrf']='';
$options=$invoke('authOptions')['data'];
$login=$invoke('authVerify',['challengeId'=>$options['challengeId'],'credential'=>secAssertion($key,$options['options']['challenge'],3)]);
$adminCookie=$cookie($login['cookie']);$portalCookie=$cookie($login['portalCookie']);
$request['cookie']=$adminCookie.'; '.$portalCookie;$request['csrf']=$login['data']['csrf'];
secExpect($request['csrf']!==$invoke('status')['data']['portalLogoutToken'],'Portal status exposed an administrator CSRF token.');
$entry=$store->get($cookieId($portalCookie),'portal-session');
$entry['created']=time()-301;
$store->replace($cookieId($portalCookie),'portal-session',$entry,$entry['created']+259200);
$setDuration(5);$setDuration(4320);
secExpect(isset($invoke('portalAuthOptions')['data']['challengeId']),'Increasing duration revived an expired session.');
$current=$store->read();
$store->change($current['head'],SecretsBackendCodec::uuid(),hash('sha256','authorization-revocation'),static function(array $s):array{$s['identity']['revocation']++;return $s;});
secReject(static fn()=>$invoke('session'),'Revocation did not end editor access.');
secExpect(!$back->IsNativePortalAuthenticatedWithContext(json_encode(
    array_replace($explicit, ['HTTP_COOKIE'=>$request['cookie']]), JSON_THROW_ON_ERROR
)), 'The native module entry point accepted a revoked session.');
secExpect(isset($invoke('portalAuthOptions')['data']['challengeId']),'Revoked session skipped verification.');
$server=['HTTP_HOST'=>'secrets.example.test','HTTPS'=>'on'];
$url=$back->GetNativePortalLoginURL('/hook/library',json_encode($server));
secExpect($url==='https://secrets.example.test/hook/secrets_frontend_5300?authorize=1#legacy-return=%2Fhook%2Flibrary','Native caller did not select compact authorization.');
foreach(['https://evil.test','//evil.test','/hook/library?delete=1','/hook/secrets_frontend_5300','/hook/secrets_49800']as$bad)secReject(static fn()=>$back->GetNativePortalLoginURL($bad,json_encode($server)),'Invalid return path accepted.');
$settings=array_replace(SecretsFrontendConfiguration::DEFAULTS,['Enabled'=>true,'AdminOrigin'=>$request['origin']]);$path='/hook/secrets_frontend_5300';
$server=['REQUEST_METHOD'=>'GET','REQUEST_URI'=>$path.'?authorize=1','QUERY_STRING'=>'authorize=1','HTTP_HOST'=>'secrets.example.test','HTTPS'=>'on'];
$minimal=SecretsFrontendHttp::response($settings,5300,$server,$path,'','');
$normal=SecretsFrontendHttp::response($settings,5300,array_replace($server,['REQUEST_URI'=>$path,'QUERY_STRING'=>'']),$path,'','');
secExpect($minimal['status']===200&&strlen($minimal['body'])<9000&&strlen($minimal['body'])*10<strlen($normal['body']),'Authorization response is not substantially smaller than dashboard.');
secExpect(!str_contains($minimal['body'],'%%')&&!str_contains($minimal['body'],'Mesh health')&&!str_contains($minimal['body'],'native-panels')&&str_contains($minimal['headers']['Content-Security-Policy'],"frame-ancestors 'none'")&&$minimal['headers']['Cache-Control']==='no-store','Authorization loaded administration or lost browser protections.');
foreach(['authorize=0','authorize=1&authorize=1','authorize=1&return=https://evil.test','file=authorize.html']as$query){$bad=SecretsFrontendHttp::response($settings,5300,array_replace($server,['QUERY_STRING'=>$query]),$path,'','');secExpect($bad['status']===400,'Unknown authorization query accepted.');}
$post=SecretsFrontendHttp::response($settings,5300,array_replace($server,['REQUEST_METHOD'=>'POST']),$path,'','');secExpect($post['status']===400,'View selector accepted an operation.');
$apiServer=array_replace($server,['REQUEST_METHOD'=>'POST','REQUEST_URI'=>$path,'QUERY_STRING'=>'','HTTP_ORIGIN'=>$request['origin'],'CONTENT_TYPE'=>'application/json']);
$apiReply=SecretsFrontendHttp::response($settings,5300,$apiServer,$path,'','','{"action":"authVerify","data":{}}',static fn()=>['status'=>200]+$login);
secExpect($apiReply['status']===200&&$apiReply['headers']['Set-Cookie']===[$login['cookie'],$login['portalCookie']], 'The HTTP bridge did not preserve the two separate Set-Cookie headers.');
$headReply=SecretsFrontendHttp::response($settings,5300,array_replace($server,['REQUEST_METHOD'=>'HEAD']),$path,'','');secExpect($headReply['status']===200&&$headReply['body']==='','Authorization HEAD leaked a body.');
echo 'PASS compact authorization: '.strlen($minimal['body']).' versus '.strlen($normal['body'])." bytes; real WebAuthn, isolated session scopes, fixed expiry, shortening, sign-out, revocation, strict local return and cookie headers\n";
