<?php
declare(strict_types=1);
require_once __DIR__.'/BootstrapFixture.php';

// A private fixture with the same instance numbers. No real origin, credentials or installation.
function IPS_GetName(int $id): string { return $id === 0 ? $GLOBALS['capacityRoot'] : ''; }
$GLOBALS['capacityRoot'] = 'Test System Hermitage';
$GLOBALS['moduleIDs'] = [50365=>SecretsBackend::FRONTEND,18262=>'{52165EDD-B2C0-40EC-8A59-42A97319B6E2}',700=>'{015A6EB8-D6E5-4B93-B496-0D3F77AE9FE1}'];
$hooks = new IPSModule(700);
$hooks->properties['Hooks'] = '[]';
$front = new SecretsFrontend(50365);
$front->Create();
$back = new SecretsBackend(18262);
$back->Create();
$root = rtrim($GLOBALS['testKernel'],'/');
$request = ['origin'=>'https://secrets.example.test','cookie'=>'','csrf'=>'','remote'=>'test'];
$invoke = static function(string $action, array $data=[]) use ($front,&$request): array {
    $reply = (new ReflectionMethod($front,'gateway'))->invoke($front,['action'=>$action,'data'=>$data]+$request);
    if ($reply['status']!==200) throw new RuntimeException($action.' refused ('.$reply['status'].')');
    return json_decode(json_encode($reply['data'],JSON_THROW_ON_ERROR),true,96,JSON_THROW_ON_ERROR);
};
$key = secKey();
$counter = 1;
$approve = static function(array $plan) use ($invoke,$key,&$counter): array {
    return $invoke('approve',['challengeId'=>$plan['challengeId'],'credential'=>secAssertion($key,$plan['options']['challenge'],++$counter)]);
};
$prepare = static fn(array $op): array => $invoke('prepare',['operation'=>$op]);
$upload = static function(string $bytes) use ($invoke): string {
    $begin = $invoke('nativeUploadBegin',['length'=>strlen($bytes),'digest'=>hash('sha256',$bytes)]);
    foreach (str_split($bytes,$begin['chunkBytes']) as $i=>$chunk) {
        $invoke('nativeUploadChunk',['uploadId'=>$begin['uploadId'],'index'=>$i,'chunk'=>SecretsBackendCodec::b64($chunk)]);
    }
    return $invoke('nativeUploadFinish',['uploadId'=>$begin['uploadId']])['uploadId'];
};
$info = static fn(): array => json_decode($back->GetNativeInfo(),true,32,JSON_THROW_ON_ERROR);
ini_set('memory_limit','32M');
$login = secBootstrapInitialize($front,$request,$key,['backend'=>18262,'portal'=>0,'documentation'=>0,'theme'=>'system',
    'vaultDirectory'=>$root.'/secrets-native-data/18262','keyDirectory'=>$root.'/secrets-native-keys/18262','addPortalLink'=>false,'debugEnabled'=>false,
    'privateACLConfirmed'=>true,'persistenceConfirmed'=>true]);
$request['cookie'] = explode(';',$login['cookie'])[0];
$request['csrf'] = $login['data']['csrf'];
// The 32M bootstrap budget varies with the allocator. Measure the saved ceiling at Test's existing 64M.
ini_set('memory_limit','64M');
$before = $info();
$target = 4194304;
secExpect($before['ready'] && $before['canExpandCapacity'] && $before['capacityBytes']<$target,'Expected a small initialized Test vault');
$backup = $approve($prepare(['kind'=>'nativeBackup']));
$op = ['kind'=>'nativeExpandCapacity','uploadId'=>$upload($backup['backup']),'recoveryKey'=>$backup['recoveryKey']];
secReject(static fn()=>$prepare($op),'64 MiB runtime accepted');
ini_set('memory_limit','128M');
secExpect($info()['capacityBytes']===$before['capacityBytes'],'PHP memory alone changed the vault');
$GLOBALS['capacityRoot'] = 'Hermitage Production';
secReject(static fn()=>$prepare($op),'Wrong installation accepted');
$GLOBALS['capacityRoot'] = 'Test System Hermitage';
secReject(static fn()=>$prepare($op+['capacityBytes'=>$target]),'Caller supplied a capacity');
secReject(static fn()=>$prepare(['kind'=>'nativeExpandCapacity']),'Missing backup accepted');
secReject(static fn()=>$prepare(array_replace($op,['recoveryKey'=>SecretsBackendCodec::b64(random_bytes(32))])),'Wrong key accepted');
$plan = $prepare($op);
$approve($prepare(['kind'=>'save','scope'=>'global','path'=>['Fixture'],'revision'=>'0','mode'=>'create','json'=>'{"Test":"keep"}']));
secReject(static fn()=>$approve($plan),'Stale approval accepted');
secReject(static fn()=>$prepare($op),'Stale backup accepted');
$backup = $approve($prepare(['kind'=>'nativeBackup']));
$op = ['kind'=>'nativeExpandCapacity','uploadId'=>$upload($backup['backup']),'recoveryKey'=>$backup['recoveryKey']];
$plan = $prepare($op);
secExpect($plan['reviewSummary']['fromBytes']===$before['capacityBytes'],'64 MiB baseline differs from the saved vault limit');
secExpect(($plan['reviewSummary']['toBytes']??0)===$target,'Missing reviewed capacity');
secExpect(!str_contains(json_encode($plan),$backup['recoveryKey']),'Recovery key entered review metadata');
secExpect($info()['capacityBytes']===$before['capacityBytes'],'Review alone migrated storage');
ini_set('memory_limit','64M');
secReject(static fn()=>$approve($plan),'Memory drop before approval was ignored');
ini_set('memory_limit','128M');
$plan = $prepare($op);
$done = $approve($plan);
secExpect(($done['capacityBytes']??0)===$target && $done['committed'],'Approval did not expand capacity');
secReject(static fn()=>$approve($plan),'Single-use approval replayed');
$after = $info();
secExpect($after['ready'] && !$after['canExpandCapacity'] && $after['capacityBytes']===$target && $after['vaultId']===$before['vaultId'],'Vault changed identity or lost capacity');
secExpect($invoke('session')['revision']==='1','Vault revision changed');
secReject(static fn()=>$prepare($op),'Already expanded deployment accepted');
$next = $approve($prepare(['kind'=>'nativeBackup']));
$material = SecretsBackendNativeBackup::decrypt($next['backup'],$next['recoveryKey'],$target);
secExpect($material['state']['native']['approvedCapacityBytes']===$target,'New backup omitted migration');
echo "PASS Test-only approval, backup, memory checks, replay, capacity and post-migration backup\n";
