<?php
declare(strict_types=1);
require_once __DIR__.'/Fixture.php';
require_once __DIR__.'/../NativeOperations.php';

function IPS_GetName(int $id): string { return $id === 0 ? 'Test System Hermitage' : ''; }
$root = sys_get_temp_dir().'/sec-capacity-'.bin2hex(random_bytes(8));
$stores = $peers = $ops = $routes = [];
$transport = static function(array $target,string $body) use (&$routes): string {
    return $routes[$target['endpoint']]->receive($body);
};
$operation = static function(int $i,array $raw) use (&$stores,&$ops): array {
    $store = $stores[$i];
    $current = $store->read();
    $op = $ops[$i]->normalize($raw,$current['state'],false);
    $store->change($current['head'],SecretsBackendCodec::uuid(),SecretsBackendNativePeer::digest($op),
        static fn($s)=>$ops[$i]->apply($op,$s),['action'=>$op['kind']]);
    return $op;
};
$pump = static function() use (&$peers,&$stores): void {
    for ($tick=0;$tick<40;$tick++) {
        foreach ($peers as $peer) $peer->dispatch(2,null,true);
        if (!array_filter($stores,static fn($s)=>$s->read()['state']['outbox']['jobs'])) return;
    }
    throw new RuntimeException('Peer deliveries did not settle');
};
try {
    ini_set('memory_limit','128M');
    foreach ([18262,31055,39686,18655] as $i=>$backend) {
        $dir = "$root/$i";
        $id = $i ? SecretsBackendCodec::uuid() : '4d7048f0-4ed0-4129-8300-af01d9d9d5f1';
        $binding = ['backend'=>$backend,'frontend'=>$i ? 600+$i : 50365,'origin'=>'https://mesh.example.test','privateACLConfirmed'=>true];
        $genesis = secGenesis($binding,$id);
        // Reproduce Test's saved ceiling with a real low-memory initialization.
        if (!$i) ini_set('memory_limit',(string)(memory_get_usage(true)+8388608+24*950272));
        SecretsBackendNativeStore::initialize("$dir/data","$dir/keys",$binding,[],$id,$genesis);
        ini_set('memory_limit','128M');
        $store = $stores[$i] = new SecretsBackendNativeStore("$dir/data","$dir/keys",'runtime');
        $store->recover();
        $endpoint = $binding['origin'].'/hook/secrets_peer_'.$backend;
        $routes[$endpoint] = $peers[$i] = new SecretsBackendNativePeer($store,$endpoint,$transport);
        $ops[$i] = new SecretsBackendNativeOperations($store,$peers[$i]);
        $ops[$i]->bindSession('fixture');
    }
    ini_set('memory_limit','256M');
    $s = $stores[0];
    $target = 8 * 1024 * 1024;
    secExpect($s->metadata()['capacityBytes']===950272,'Original 928 KiB bound changed before migration');
    foreach (array_slice($stores, 1) as $unapproved) {
        secRejectReason(static fn() => $unapproved->reviewCapacityExpansion(), 'not eligible for expansion');
    }
    foreach ([[0,1],[0,2],[0,3],[1,2],[1,3],[2,3]] as [$a,$b]) {
        $invite = $operation($a,['kind'=>'nativeInvite']);
        $operation($b,['kind'=>'nativePair','invitation'=>SecretsBackendNativePeer::invitationText($invite['invitation']),'name'=>'Peer '.$a]);
        $peers[$b]->dispatch(1);
        $operation($a,['kind'=>'nativeAcceptPair','peerId'=>$peers[$b]->descriptor()['vaultId']]);
        $pump();
    }
    $oldPeers = array_map(static fn($other)=>$other->metadata()['capacityBytes'],$stores);
    $fill = static function($s,int $bytes) {
        $s['operations']['audit'][] = ['action'=>'fixture','target'=>str_repeat('x',$bytes)];
        return $s;
    };
    $padding = 710000 - $s->metadata()['usedBytes'];
    $s->change($s->head(),SecretsBackendCodec::uuid(),hash('sha256','pad'),static fn($x)=>$fill($x,$padding));
    $edit = static function($x) {
        SecretsBackendTree::edit($x['vault']['global'],['CapacityFixture'],SecretsBackendTree::parse(json_encode(str_repeat('g',4096))),'create');
        $x['vault']['revision']=SecretsBackendCodec::increment($x['vault']['revision']);
        $x['stream']['globalRevision']=SecretsBackendCodec::increment($x['stream']['globalRevision']);
        return SecretsBackendNativePeer::queueGlobal($x);
    };
    $stores[1]->change($stores[1]->head(),SecretsBackendCodec::uuid(),hash('sha256','edit'),$edit);
    $delivery = $peers[1]->dispatch(1,$peers[0]->descriptor()['vaultId'],true);
    secExpect($delivery[0]['status']==='RETRY_PENDING','Fixture did not reproduce a refused peer write');
    $before = $s->read();
    $identity = $s->identity();
    $key = SecretsBackendCodec::b64(random_bytes(32));
    $bytes = SecretsBackendNativeBackup::encrypt($s,$key);
    $upload = $ops[0]->uploads();
    $ticket = $upload->begin(strlen($bytes),hash('sha256',$bytes));
    $id = $ticket['uploadId'];
    foreach (str_split($bytes,$ticket['chunkBytes']) as $index=>$part) $upload->chunk($id,$index,SecretsBackendCodec::b64($part));
    $upload->finish($id);
    $raw = ['kind'=>'nativeExpandCapacity','uploadId'=>$id,'recoveryKey'=>$key];
    $op = $ops[0]->normalize($raw,$before['state'],false);
    $commitId = SecretsBackendCodec::uuid();
    $commit = static fn()=>$s->change($before['head'],$commitId,SecretsBackendNativePeer::digest($op),
        static fn($x)=>$ops[0]->apply($op,$x),['action'=>'nativeExpandCapacity']);
    $fault = new ReflectionProperty($s,'fault');
    foreach (['before_marker','after_marker'] as $point) {
        $fault->setValue($s,static function($when) use ($point) { if ($when===$point) throw new RuntimeException('fixture interruption'); });
        secRejectReason($commit,'fixture interruption');
        $fault->setValue($s,null);
        $reopened = new SecretsBackendNativeStore("$root/0/data","$root/0/keys",'runtime');
        $published = $point==='after_marker';
        secExpect($reopened->metadata()['capacityBytes']===($published?$target:950272),'Partial capacity publication');
        secExpect($reopened->operationStatus($commitId)['result']===($published?'COMMITTED':'UNKNOWN'),'Wrong commit outcome');
    }
    $commit();
    $after = $s->read()['state'];
    secExpect($s->identity()===$identity,'Vault identity changed');
    foreach (['identity','vault','pairing','policy','stream','outbox'] as $field) secExpect($after[$field]===$before['state'][$field],'Unexpected change to '.$field);
    unset($after['native']['approvedCapacityBytes']);
    secExpect($after['native']===$before['state']['native'],'Other native state changed');
    $pump();
    foreach ($stores as $i=>$other) {
        secExpect($other->metadata()['capacityBytes']===($i?$oldPeers[$i]:$target),'Capacity escaped the local vault');
        $health = new SecretsBackendNativeHealth($other,$peers[$i]);
        for ($j=0;$j<3;$j++) $health->tick();
        $links = $health->statuses($other->read()['state']);
        secExpect(count($links)===3,'Missing mesh link');
        foreach ($links as $link) secExpect($link['synchronization']==='verified' && $link['connection']==='reachable','Peer mismatch after migration');
    }
    $s->change($s->head(),SecretsBackendCodec::uuid(),hash('sha256','grow'),static fn($x)=>$fill($x,400000));
    secExpect($reopened->metadata()['usedBytes']>950272,'A reopened vault could not exceed its old ceiling');
    secRejectReason(static fn()=>$s->change($s->head(),SecretsBackendCodec::uuid(),hash('sha256','reserve'),static function($x) use ($fill) {
        $x['vault']['revision']=SecretsBackendCodec::increment($x['vault']['revision']);
        return $fill($x,5400000);
    }),'capacity reserve');
    secRejectReason(static fn()=>$s->change($s->head(),SecretsBackendCodec::uuid(),hash('sha256','over'),static fn($x)=>$fill($x,7400000)),'capacity reached');
    echo "PASS 928 KiB to 8 MiB, allowlisted vault, atomic recovery, refused peer retry, 12 verified directions, reserve and hard cap\n";
} finally {
    $remove = static function($path) use (&$remove) {
        if (!is_dir($path) || is_link($path)) { if (file_exists($path) || is_link($path)) unlink($path); return; }
        foreach (scandir($path) as $name) if ($name!=='.' && $name!=='..') $remove($path.'/'.$name);
        rmdir($path);
    };
    if (is_dir($root)) $remove($root);
}
