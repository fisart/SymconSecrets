<?php
declare(strict_types=1);
require_once __DIR__.'/../../SecretsFrontend/tests/BootstrapFixture.php';
class IPSModuleStrict extends IPSModule
{
    public int $parentApplies=0;
    public array $subscriptions=[];
    protected function RegisterMessage($sender,$message): void {$this->subscriptions[]=[$sender,$message];}
    protected function LogMessage(string $message, int $severity): void {$GLOBALS['apiLogs'][]=['sender'=>$this->InstanceID,'message'=>$message,'severity'=>$severity];}
    public function ApplyChanges(): void {++$this->parentApplies;parent::ApplyChanges();}
    protected function RegisterVariableString($k,$n,$p='',$position=0): void {if(!array_key_exists($k,$this->values))parent::RegisterVariableString($k,$n,$p,$position);}
    protected function RegisterPropertyInteger($k,$v): void {if(!array_key_exists($k,$this->properties))parent::RegisterPropertyInteger($k,$v);}
    protected function RegisterPropertyString($k,$v): void {if(!array_key_exists($k,$this->properties))parent::RegisterPropertyString($k,$v);}
    protected function RegisterPropertyBoolean($k,$v): void {if(!array_key_exists($k,$this->properties))parent::RegisterPropertyBoolean($k,$v);}
}
$entry=__DIR__.'/../../SecretsManager/module.php';$template=__DIR__.'/../templates/SecretsManager.php.txt';
if(file_get_contents($entry)===file_get_contents($template)){require $entry;$actualEntry=true;}
else{eval(substr(file_get_contents($template),5));$actualEntry=false;}
function SECB_CallLegacyAPI(int $id,int $source,string $method,string $args): string {return $GLOBALS['instances'][$id]->CallLegacyAPI($source,$method,$args);}
$boundCalls=0;
function SECB_CallBoundLegacyAPI(int $id,string $vault,string $method,string $args): string {++$GLOBALS['boundCalls'];return $GLOBALS['instances'][$id]->CallBoundLegacyAPI($vault,$method,$args);}
function SECB_IsNativePortalAuthenticated(int $id): bool {return $GLOBALS['instances'][$id]->IsNativePortalAuthenticated();}
function SECB_GetNativePortalLoginURL(int $id,string $path,string $server): string {return $GLOBALS['instances'][$id]->GetNativePortalLoginURL($path,$server);}
function SECB_GetLegacyAPIStatus(int $id): string {return $GLOBALS['instances'][$id]->GetLegacyAPIStatus();}
function IPS_GetName(int $id): string { return 'Retained instance '.$id; }
function IPS_LogMessage(string $sender,string $message): void {$GLOBALS['apiLogs'][]=['sender'=>$sender,'message'=>$message];}
const KL_MESSAGE = 10202;
function IPS_ScriptExists(int $id): bool { return $id === 54321; }
function IPS_GetScriptThread(int $id): array { return ['ScriptID' => $id === 4 ? 54321 : 0, 'FilePath' => 'SENSITIVE-SCRIPT-CANARY']; }
function SEC_GetKeys(int $id): string {return $GLOBALS['instances'][$id]->GetKeys();}
function SEC_GetSecret(int $id,string $ident): string {return $GLOBALS['instances'][$id]->GetSecret($ident);}
function SEC_SetRecordFields(int $id,string $path,array $fields,string $scope): bool {return $GLOBALS['instances'][$id]->SetRecordFields($path,$fields,$scope);}
function SEC_IsPortalAuthenticated(int $id): bool {return $GLOBALS['instances'][$id]->IsPortalAuthenticated();}
function IPS_GetConfiguration(int $id): string {throw new RuntimeException('A retired manager configuration must never be consulted.');}
class ReplacementReadyBackend extends IPSModule {public function GetNativeInfo():string{return json_encode(['initialized'=>true,'ready'=>true,'vaultId'=>'other-vault']);}}
class ReplacementMeasuredBackend extends SecretsBackend {public int $infoCalls=0;public function GetNativeInfo():string{++$this->infoCalls;return parent::GetNativeInfo();}}
class ReplacementApplicationCaller extends IPSModule
{
    public function ReadAtStartup(): string { return SEC_GetSecret(49800, 'SENSITIVE-RECORD-CANARY'); }
}
$checks=0;$ok=static function(bool $value,string $message)use(&$checks):void{secExpect($value,$message);++$checks;};
$warnings=[];set_error_handler(static function(int $severity,string $message)use(&$warnings):bool{if($severity===E_USER_WARNING){$warnings[]=$message;return true;}return false;});
$root=sys_get_temp_dir().'/sec-native-replacement-'.bin2hex(random_bytes(8));
$GLOBALS['moduleIDs']=[5100=>SecretsBackend::FRONTEND,5101=>'{52165EDD-B2C0-40EC-8A59-42A97319B6E2}',49800=>SecretsBackendLegacyImport::MODULE,59597=>SecretsBackendLegacyImport::MODULE,700=>'{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}'];
$hooks=new IPSModule(700);$hooks->properties['Hooks']='[{"Hook":"/hook/secrets_49800","TargetID":49800}]';
$front=new SecretsFrontend(5100);$front->Create();$back=new ReplacementMeasuredBackend(5101);$back->Create();
$request=['origin'=>'https://secrets.example.test','cookie'=>'','csrf'=>'','remote'=>'test'];$gateway=new ReflectionMethod(SecretsFrontend::class,'gateway');
$invoke=static function(string $action,array $data=[])use($gateway,$front,&$request):array{$r=$gateway->invoke($front,['action'=>$action,'data'=>$data]+$request);if($r['status']!==200)throw new RuntimeException($action.': '.json_encode($r));return $r;};
try{
    $key=secKey();$choice=['backend'=>5101,'portal'=>0,'documentation'=>0,'theme'=>'system','vaultDirectory'=>$root.'/data','keyDirectory'=>$root.'/keys','addPortalLink'=>false,'debugEnabled'=>false,'privateACLConfirmed'=>true,'persistenceConfirmed'=>true];
    $login=secBootstrapInitialize($front,$request,$key,$choice);$request['cookie']=explode(';',$login['cookie'])[0].'; '.explode(';',$login['portalCookie'])[0];$request['csrf']=$login['data']['csrf'];$counter=1;
    $approve=static function(array $op)use($invoke,$key,&$counter):array{$p=json_decode(json_encode($invoke('prepare',['operation'=>$op])['data']),true);return $invoke('approve',['challengeId'=>$p['challengeId'],'credential'=>secAssertion($key,$p['options']['challenge'],++$counter)])['data'];};
    $approve(['kind'=>'save','scope'=>'global','path'=>['Hikvision'],'revision'=>$invoke('session')['data']['revision'],'mode'=>'create','json'=>'{"User":"native-user","PW":"NATIVE-ONLY-CANARY"}']);
    $approve(['kind'=>'save','scope'=>'local','path'=>['Private'],'revision'=>$invoke('session')['data']['revision'],'mode'=>'create','json'=>'{"token":"NATIVE-LOCAL-CANARY"}']);
    foreach([49800,59597]as$id){
        $m=new SecretsManager($id);$m->properties=['OperationMode'=>$id===49800?0:2,'KeyFolderPath'=>$root.'/retired-does-not-exist','PortalEnabled'=>false,'SlaveURLs'=>'[{"Url":"https://retired.invalid/hook/secrets_123"}]'];$m->values=['Vault'=>'RETIRED-CIPHERTEXT-MUST-NOT-BE-READ','PortalDebugMessage'=>'retained'];$before=$m->properties;$m->Create();$m->ApplyChanges();
        $ok($m->status===102,'Native replacement did not activate against the unique ready backend.');$ok($m->properties['NativeBackendInstanceID']===0&&json_decode($m->attributes['NativeBackendBinding'],true)['backend']===5101,'Automatic backend discovery must pin without changing properties recursively.');
        foreach($before as$property=>$value)$ok($m->properties[$property]===$value,'Retired configuration changed.');
        $ok($m->values['Vault']==='RETIRED-CIPHERTEXT-MUST-NOT-BE-READ','Saved old ciphertext was changed.');
        $ok(json_decode(SEC_GetKeys($id),true)===['Hikvision'],'Unchanged SEC call did not read the native vault.');
        $ok(str_contains(SEC_GetSecret($id,'Hikvision'),'NATIVE-ONLY-CANARY'),'SEC read depended on retired storage.');
        $ok(str_contains(SEC_GetSecret($id,'__LOCAL__'),'NATIVE-LOCAL-CANARY'),'SEC Local read did not use the native installation.');
        $info=json_decode($m->GetReplacementInfo(),true);$ok($info['engine']==='native-only'&&!$info['oldImplementationEnabled']&&!$info['oldStorageUsed']&&$info['ready'],'Replacement metadata suggested a legacy fallback.');
        $ok(!SEC_SetRecordFields($id,'blocked',['key'=>'value'],'global'),'Default replacement writes were not frozen.');
    }
    // Both preserved SEC IDs and direct SECB compatibility reads leave journal bytes unchanged.
    $journalFingerprint=static function()use($root):array{$out=[];foreach(glob($root.'/data/*')?:[]as$f)if(is_file($f))$out[basename($f)]=hash_file('sha256',$f);ksort($out);return $out;};
    $beforeReads=$journalFingerprint();
    foreach([$GLOBALS['instances'][49800],$GLOBALS['instances'][59597],$back]as$reader){
        $ok(json_decode($reader->GetKeys(),true)===['Hikvision'],'Read-only key enumeration failed.');
        $ok(str_contains($reader->GetSecret('Hikvision'),'NATIVE-ONLY-CANARY'),'Read-only record access failed.');
        $ok(count($reader->GetExplorerFields('Hikvision'))===2,'Read-only field access failed.');
        $ok(str_contains($reader->ExportLocalSecrets(),'NATIVE-LOCAL-CANARY'),'Read-only Local export failed.');
    }
    $ok($journalFingerprint()===$beforeReads,'Successful SEC/SECB application reads changed the encrypted journal.');
    $a=$GLOBALS['instances'][49800];$infoCalls=$back->infoCalls;$parentApplies=$a->parentApplies;
    for($i=0;$i<10;$i++)$ok(str_contains(SEC_GetSecret(49800,'Hikvision'),'NATIVE-ONLY-CANARY'),'Repeated bound read failed.');
    $ok($back->infoCalls===$infoCalls&&$a->parentApplies===$parentApplies,'Application reads performed full metadata scans or lifecycle updates.');
    $pin=$a->attributes['NativeBackendBinding'];$a->attributes['NativeBackendBinding']=json_encode(['backend'=>5101,'vault'=>'changed-vault']);
    $ok(SEC_GetSecret(49800,'Hikvision')===''&&json_decode($a->buffers['LegacyAPILastFailure'],true)['code']==='PINNED_VAULT_CHANGED','Bound dispatch failed to check the expected vault inside the read.');$a->attributes['NativeBackendBinding']=$pin;
    $GLOBALS['changed'][5101]=true;$ok(SEC_GetKeys(49800)==='[]','Optimized read ignored unapplied backend settings.');$GLOBALS['changed'][5101]=false;
    // Berlin cold start: the saved backend ID exists before its interface can be called.
    $GLOBALS['testRunlevel']=10102;$back->status=101;$infoCalls=$back->infoCalls;$calls=$boundCalls;
    $a->ApplyChanges();$parentApplies=$a->parentApplies;
    $ok($back->infoCalls===$infoCalls&&$a->timers['NativeBindingRetry']===1000&&$a->status!==102,'Cold start contacted a registered backend before kernel readiness.');
    $ok(in_array([0,IPS_KERNELMESSAGE],$a->subscriptions,true),'Kernel notification missing.');
    $a->MessageSink(0,0,IPS_KERNELMESSAGE,[KR_READY]);$a->RetryNativeBinding();
    $ok($a->timers['NativeBindingRetry']===1000&&$back->infoCalls===$infoCalls,'Early notification or timer bypassed kernel readiness.');
    $back->status=102;
    $ok(!json_decode($a->GetReplacementInfo(),true)['ready']&&SEC_GetKeys(49800)==='[]'&&$boundCalls===$calls&&$back->infoCalls===$infoCalls,'Diagnostics or reads bypassed the kernel gate.');
    $GLOBALS['testRunlevel']=KR_READY;$back->status=101;
    $a->MessageSink(0,1,IPS_KERNELMESSAGE,[KR_READY]);$a->MessageSink(0,0,KR_READY,[]);$a->MessageSink(0,0,IPS_KERNELMESSAGE,[10102]);
    $ok($a->timers['NativeBindingRetry']===1000,'Unrelated message accelerated binding.');
    $a->MessageSink(0,0,IPS_KERNELMESSAGE,[KR_READY]);
    $ok($a->timers['NativeBindingRetry']===250&&$back->infoCalls===$infoCalls,'Ready notification must only accelerate the pending timer.');
    $a->RetryNativeBinding();
    $ok($a->timers['NativeBindingRetry']===5000&&$back->infoCalls===$infoCalls,'Registered backend was called without its interface.');
    $back->status=201;$a->MessageSink(0,0,IPS_KERNELMESSAGE,[KR_READY]);
    $ok($a->timers['NativeBindingRetry']===5000,'Duplicate kernel event overrode backoff.');
    $a->RetryNativeBinding();
    $ok($a->timers['NativeBindingRetry']===10000&&SEC_GetSecret(49800,'Hikvision')===''&&$boundCalls===$calls&&$back->infoCalls===$infoCalls,'Recovering backend received metadata or application requests.');
    $caller = new ReplacementApplicationCaller(56000);
    $a->buffers['LegacyAPILogAt'] = (string)(time() - 61);
    $ok($caller->ReadAtStartup() === '', 'The diagnostic changed the safe fallback.');
    $entry = end($GLOBALS['apiLogs']);
    $ok($entry['severity'] === KL_MESSAGE && str_contains($entry['message'], 'Method SEC_GetSecret. Caller: module ReplacementApplicationCaller::ReadAtStartup.'), 'Startup log omitted the module or method.');
    $logged = count($GLOBALS['apiLogs']);
    SEC_GetKeys(49800);
    $ok(count($GLOBALS['apiLogs']) === $logged, 'Startup caller diagnostics bypassed the failure log throttle.');
    $a->buffers['LegacyAPILogAt'] = (string)(time() - 61);
    $GLOBALS['_IPS'] = ['THREAD' => 4];
    SEC_GetKeys(49800);
    unset($GLOBALS['_IPS']);
    $entry = end($GLOBALS['apiLogs']);
    $ok(str_contains($entry['message'], 'Method SEC_GetKeys. Caller: script #54321.'), 'Startup log did not identify the registered script.');
    $a->buffers['LegacyAPILogAt'] = (string)(time() - 61);
    SEC_GetKeys(49800);
    $entry = end($GLOBALS['apiLogs']);
    $ok(str_contains($entry['message'], 'Method SEC_GetKeys. Caller: unavailable.'), 'Startup log invented a caller without execution context.');
    $ok(!str_contains(json_encode($GLOBALS['apiLogs'], JSON_THROW_ON_ERROR), 'CANARY'), 'Startup log disclosed record names, values or script text.');
    $back->status=102;$a->RetryNativeBinding();$a->MessageSink(0,0,IPS_KERNELMESSAGE,[KR_READY]);
    $ok($a->status===102&&$a->timers['NativeBindingRetry']===0&&$a->parentApplies===$parentApplies&&$back->infoCalls===$infoCalls+1&&$a->attributes['NativeBackendBinding']===$pin,'Automatic recovery changed binding or restarted the lifecycle.');
    $GLOBALS['testRunlevel']=10102;$a->ApplyChanges();$GLOBALS['testRunlevel']=KR_READY;$a->RetryNativeBinding();
    $ok($a->status===102&&$a->timers['NativeBindingRetry']===0&&str_contains(SEC_GetSecret(49800,'Hikvision'),'NATIVE-ONLY-CANARY'),'Missing notification stranded the binding.');
    $back->status=201;$infoCalls=$back->infoCalls;
    $late=new SecretsManager(49999);$GLOBALS['moduleIDs'][49999]=SecretsBackendLegacyImport::MODULE;$late->Create();$late->ApplyChanges();
    $ok($late->timers['NativeBindingRetry']===5000&&$late->attributes['NativeBackendBinding']===''&&$back->infoCalls===$infoCalls,'Unpinned discovery probed a recovering backend.');
    $late->properties['NativeBackendInstanceID']=5101;$late->ApplyChanges();
    $ok(json_decode($late->GetReplacementInfo(),true)['code']==='BACKEND_NOT_READY'&&$late->attributes['NativeBackendBinding']===''&&$back->infoCalls===$infoCalls,'Explicit selection bypassed startup checks.');
    $late->properties['NativeBackendInstanceID']=0;$back->status=102;
    // Module updates may apply the SEC instance before the backend has recovered.
    $back->properties['Enabled']=false;$late->ApplyChanges();
    $ok($late->status===200&&$late->timers['NativeBindingRetry']===5000,'Unavailable backend must schedule bounded automatic binding retry.');
    $ok(json_decode($late->GetReplacementInfo(),true)['code']==='NO_READY_BACKEND','Startup diagnostics did not explain the missing ready backend.');
    $parentApplies=$late->parentApplies;
    foreach([10000,20000,40000,60000,60000]as$delay){$late->RetryNativeBinding();$ok($late->timers['NativeBindingRetry']===$delay,'Binding retry did not back off to its bounded interval.');}
    $ok($late->parentApplies===$parentApplies,'Binding retry re-entered the parent lifecycle.');
    $GLOBALS['changed'][49999]=true;$late->RetryNativeBinding();$ok($late->timers['NativeBindingRetry']===0,'Binding retry continued with unapplied settings.');$GLOBALS['changed'][49999]=false;
    $back->properties['Enabled']=true;
    $ok(str_contains(SEC_GetSecret(49999,'Hikvision'),'NATIVE-ONLY-CANARY'),'An instance applied before native recovery stayed permanently unbound.');
    $late->RetryNativeBinding();$ok($late->status===102&&$late->timers['NativeBindingRetry']===0&&$late->properties['NativeBackendInstanceID']===0,'Automatic retry did not finish without recursive property changes.');
    unset($GLOBALS['instances'][49999],$GLOBALS['moduleIDs'][49999]);
    $a=$GLOBALS['instances'][49800];$b=$GLOBALS['instances'][59597];$ok($warnings===[],'Successful replacement reads produced warnings.');
    $hookRows=json_decode($hooks->properties['Hooks'],true);$ok(count(array_filter($hookRows,static fn($h)=>$h['Hook']==='/hook/secrets_49800'&&$h['TargetID']===49800))===1,'Existing hook was duplicated or reassigned.');
    $ok(!file_exists($root.'/retired-does-not-exist'),'Retired key directory was created or accessed.');
    $grant=['kind'=>'nativeLegacyAccess','instance'=>5101,'mode'=>2,'enabled'=>true,'read'=>true,'write'=>true,'portal'=>false,'frozen'=>false,'bulk'=>false];$approve($grant);
    foreach([0,1,2]as$oldRole){$a->properties['OperationMode']=$oldRole;$ok(SEC_SetRecordFields(49800,'Hikvision',['User'=>'native-role-independent'],'global'),'An old Master/Slave role controlled the new peer vault.');}
    $ok(str_contains(SEC_GetSecret(59597,'Hikvision'),'native-role-independent'),'Preserved SEC instances did not reach the same native backend.');
    $_SERVER=['HTTP_HOST'=>'secrets.example.test','HTTP_COOKIE'=>$request['cookie'],'REMOTE_ADDR'=>'test','REQUEST_URI'=>'/hook/secrets_49800','REQUEST_METHOD'=>'GET'];
    $ok(SEC_IsPortalAuthenticated(49800),'The replacement used old PortalEnabled/passkey state instead of the native session.');
    $_SERVER['HTTP_COOKIE']='';$ok(!SEC_IsPortalAuthenticated(49800),'Anonymous native session authenticated.');$_SERVER['HTTP_COOKIE']=$request['cookie'];
    $callHook=static function(array $get,string $method='GET')use($a):array{$_GET=$get;$_SERVER['REQUEST_METHOD']=$method;ob_start();(new ReflectionMethod(SecretsManager::class,'ProcessHookData'))->invoke($a);return [http_response_code(),ob_get_clean()];};
    [$status,$body]=$callHook(['portal'=>'1','return'=>'/hook/library']);$ok($status===303&&$body==='','Existing login hook did not use native authentication.');
    [$status]=$callHook([]);$ok($status===303,'Old base URL did not open the new administration page.');
    [$status]=$callHook(['portal'=>'1','return'=>'//evil.invalid']);$ok($status===403,'Replacement accepted an external return address.');
    [$status]=$callHook([],'POST');$ok($status===403,'Replacement accepted old synchronization traffic.');
    foreach(['SyncSlaves','SaveAuthToken','InitializeSlaveSecretStore']as$method){secReject(static function()use($a,$method):void{if($method==='SyncSlaves')$a->$method();else $a->$method('retired-token');},'A retired synchronization operation ran.');++$checks;}
    $ok(count(SecretsBackendLegacyImport::sources())===2,'Retained instances were not discoverable for explicit administrator import.');
    secReject(static fn()=>SecretsBackendLegacyImport::read(49800,65536),'Retired vault files were read.');++$checks;
    $policy=SecretsBackendNativeLegacyHTTPS::proposal('https://new-peer.example.test/hook/secrets_peer_99');$ok($policy['policy']===['mode'=>'strict'],'Peer transport depended on retired manager configuration.');
    $grant['enabled']=false;$approve($grant);$ok(SEC_GetKeys(49800)==='[]','Replacement bypassed an explicit native read revocation.');
    $back->status=200;$calls=$boundCalls;$infoCalls=$back->infoCalls;
    $ok(SEC_GetKeys(49800)==='[]'&&$boundCalls===$calls+1&&$back->infoCalls===$infoCalls,'A locked pinned backend must retain its own emergency authorization and enforce revocation.');
    $back->status=102;
    // Real configuration callbacks require a pure JSON response, even with display_errors on.
    restore_error_handler();$oldDisplay=ini_set('display_errors','1');$oldLog=ini_set('log_errors','0');ob_start();
    $options=json_decode(SEC_GetKeys(49800),true);echo json_encode(['elements'=>[['type'=>'Select','name'=>'RemoteServer','options'=>$options]]]);
    $formBody=ob_get_clean();ini_set('display_errors',(string)$oldDisplay);ini_set('log_errors',(string)$oldLog);
    set_error_handler(static function(int $severity,string $message)use(&$warnings):bool{$warnings[]=$message;return true;});
    $ok(is_array(json_decode($formBody,true)),'A refused SEC read corrupted the consumer configuration form with PHP warning output.');
    $logs=count($GLOBALS['apiLogs']??[]);ob_start();for($i=0;$i<100;$i++)SEC_GetKeys(49800);$noise=ob_get_clean();
    $ok($noise===''&&count($GLOBALS['apiLogs']??[])===$logs,'Repeated refused reads flooded output/logs instead of using the per-instance throttle.');
    $a->buffers['LegacyAPILogAt']=(string)(time()-61);SEC_GetKeys(49800);$ok(count($GLOBALS['apiLogs']??[])===$logs+1,'Failure log throttle did not reopen after one minute.');
    ob_start();$ownForm=$a->GetConfigurationForm();$ownNoise=ob_get_clean();$ok($ownNoise===''&&str_contains($ownForm,'Show native connection status')&&is_array(json_decode($ownForm,true)),'Native instance diagnostics require another script or corrupt form JSON.');
    $failure=json_decode($a->GetReplacementInfo(),true);$ok(($failure['lastFailure']['code']??'')==='LEGACY_API_REFUSED'&&($failure['access']['code']??'')==='READ_GRANT_DISABLED','Read refusal diagnostics lost native access status.');
    ob_start();$back->GetKeys();$back->GetKeys();$nativeNoise=ob_get_clean();
    $ok($nativeNoise===''&&($back->GetLegacyAPIStatus()!==''),'Direct SECB failure corrupted callback output.');

$grant['enabled']=true;$approve($grant);
    SEC_GetKeys(49800);$ok(!isset(json_decode($a->GetReplacementInfo(),true)['lastFailure']),'A successful read retained a stale failure diagnostic.');
    ob_start();$missing=SEC_GetSecret(49800,'NONEXISTENT-KEY-CANARY');$missingNoise=ob_get_clean();
    $ok($missing===''&&$missingNoise===''&&json_decode($a->GetReplacementInfo(),true)['lastFailure']['code']==='APPLICATION_RECORD_MISSING','Missing records emitted PHP notices or lost the failure diagnostic.');
    $ok(!str_contains(json_encode($GLOBALS['apiLogs']??[]),'CANARY'),'Logs disclosed a secret value or record name.');
    $ok($warnings===[],'Failed SEC/SECB reads still emitted PHP warnings/notices.');
    $nativeStore=(new ReflectionMethod(SecretsBackend::class,'nativeStore'))->invoke($back);$nativeStore->invalidate();
    $ok(SEC_GetKeys(49800)==='[]','Optimized read returned data from a fenced runtime.');$ok($back->Recover(),'Recovery after runtime fencing failed.');
    $back->properties['Enabled']=false;$ok(SEC_GetKeys(49800)==='[]'&&!json_decode($a->GetReplacementInfo(),true)['ready'],'Unavailable native backend fell back to old storage.');$back->properties['Enabled']=true;
    $other=new ReplacementReadyBackend(5102);$other->status=102;$GLOBALS['moduleIDs'][5102]='{52165EDD-B2C0-40EC-8A59-42A97319B6E2}';
    $new=new SecretsManager(50000);$GLOBALS['moduleIDs'][50000]=SecretsBackendLegacyImport::MODULE;$new->Create();$new->ApplyChanges();$ok($new->status===200&&$new->properties['NativeBackendInstanceID']===0,'Ambiguous backend selection guessed a target.');
    $ok($new->timers['NativeBindingRetry']===0&&json_decode($new->GetReplacementInfo(),true)['code']==='AMBIGUOUS_BACKENDS','Ambiguous discovery must stop retries.');
    $a->properties['NativeBackendInstanceID']=5102;$a->ApplyChanges();
    $ok($a->timers['NativeBindingRetry']===0&&$a->attributes['NativeBackendBinding']===$pin&&json_decode($a->GetReplacementInfo(),true)['code']==='PINNED_VAULT_CHANGED','A different backend replaced the pin or triggered retries.');
    $ok(SEC_GetKeys(49800)==='[]','Pinned vault identity silently changed.');$a->properties['NativeBackendInstanceID']=5101;
    unset($GLOBALS['instances'][5102],$GLOBALS['moduleIDs'][5102]);$back->ApplyChanges();$back->Recover();$a->ApplyChanges();$ok(str_contains(SEC_GetSecret(49800,'Hikvision'),'native-role-independent'),'Preserved native binding failed after restart.');$ok(!SEC_IsPortalAuthenticated(49800),'Restart retained the browser session.');
    echo 'PASS '.$checks.' native-only SEC replacement checks ('.($actualEntry?'actual registered module':'exact replacement template')."): unchanged IDs/calls, automatic/pinned backend, no old configuration/files/auth/sync/fallback, frozen/approved writes, native session/redirects, revocation, ambiguity and restart\n";
}finally{restore_error_handler();$remove=static function($p)use(&$remove){if(is_dir($p)&&!is_link($p)){foreach(scandir($p)as$n)if($n!=='.'&&$n!=='..')$remove($p.'/'.$n);rmdir($p);}elseif(file_exists($p))unlink($p);};if(is_dir($root))$remove($root);}
