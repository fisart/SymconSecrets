<?php
$entry = static fn(string $scope,array $path):array=>['scope'=>$scope,'path'=>$path];
$editReference = static function(int $i,string $action,array $source,array $destinations)use($stores,$operation):void{
    $operation($i,['kind'=>'nativeReferenceEdit','action'=>$action,'source'=>$source,'destinations'=>$destinations,'revision'=>$stores[$i]->read()['state']['vault']['revision']]);
};
$state = static fn(int $i=0):array=>$stores[$i]->read()['state'];
$read = static fn(string $scope,array $path,int $i=0)=>
    SecretsBackendTree::value((new SecretsBackendSecretReferences($state($i)))->read($scope,$path));
$edit(0,['Shared credentials'],'{"Login":{"Name":"test-user","Password":"REFERENCE-CANARY"},"Tags":["tag"]}','create');
$edit(0,['External format'],'{"login":{},"alternate":"copy","third":"copy"}','create');
$pump();
$source = $entry('global',['Shared credentials','Login']);
$alias = $entry('global',['External format','login'])+['mode'=>'replace'];
// Presence of an active pairing isn't proof of support. Discover on the authenticated routes.
$no(fn()=>$editReference(0,'link',$source,[$alias]),'Global references enabled before peer capability confirmation.');
$mesh = new SecretsBackendMeshStatus($stores[0],$peers[0]);
for ($i=0;$i<10;++$i) $mesh->tick();
$ok($mesh->referencesReady($state()),'Authenticated capable peer reports did not enable Global references.');
$editReference(0,'link',$source,[$alias]);
$pump();
foreach ([0,1,2] as $i) {
    $ok($read('global',['External format','login','Password'],$i)==='REFERENCE-CANARY','Branch reference failed after encrypted sync.');
}
$ok($state()['native']['sharedGlobal']['format']==='SECB.SharedGlobal.2','Old readers can mistake the reference-bearing model for the former format.');
$no(fn()=>SecretsBackendSharedGlobal::validate(array_replace($state()['native']['sharedGlobal'],['format'=>'SECB.SharedGlobal.1'])),'Typed references accepted in the old model.');
$editReference(0,'link',$entry('global',['Shared credentials','Login','Password']),[
    $entry('global',['External format','alternate'])+['mode'=>'replace'],
    $entry('global',['External format','third'])+['mode'=>'replace']
]);
$pump();
$scoped = $operation(0,['kind'=>'nativeMachineGrant','name'=>'Alias scope','scope'=>'global','path'=>['External format'],'write'=>true]);
$permitted = $operation(0,['kind'=>'nativeMachineGrant','name'=>'Both paths','scope'=>'global','path'=>[],'write'=>true]);
$machine = new SharedGlobalMachineProbe($stores[0]);
$no(fn()=>$machine->ReadNativeSecret($scoped['token'],'global','["External format","login","Password"]'),'Reference extended a scoped machine grant.');
$ok(str_contains($machine->ReadNativeSecret($permitted['token'],'global','["External format"]'),'REFERENCE-CANARY'),'Authorized machine could not read through reference.');
$revision = $state()['vault']['revision'];
$no(fn()=>$machine->WriteNativeSecret($scoped['token'],'global','["External format","alternate"]','"overwrite"',$revision,'1',SecretsBackendCodec::uuid()),'Application overwrote an alias.');
$ok($state()['vault']['revision']===$revision,'Rejected write changed the vault.');
$editReference(0,'move',$source,[$entry('global',['Moved login'])+['mode'=>'create']]);
$pump();
$ok($read('global',['External format','login','Password'],2)==='REFERENCE-CANARY','Branch move broke its identity.');
$edit(2,['Moved login','Password'],'"ROTATED-CANARY"');
$pump();
$ok($read('global',['External format','alternate'])==='ROTATED-CANARY','Remote rotation did not update duplicate references.');
$no(fn()=>$editReference(0,'link',$entry('global',['External format','login']),[$entry('global',['Moved login','Circular'])+['mode'=>'create']]),'Branch cycle accepted.');
$broken = $state();
SecretsBackendTree::edit($broken['vault']['global'],['Moved login'],null,'delete');
$no(fn()=>SecretsBackendSecretReferences::guardMutation($state(),$broken,false),'An in-use source could be deleted.');
$no(fn()=>(new SecretsBackendSecretReferences($broken))->read('global',['External format','login']),'Missing reference returned a value.');
$ok(count((new SecretsBackendSecretReferences($broken))->problems())===3,'Broken references were omitted from status.');
$conflictBranch=(new SecretsBackendSecretReferences($state()))->listings();
$ok(!str_contains(json_encode($conflictBranch),'ROTATED-CANARY'),'Metadata disclosed a secret value.');
$editReference(0,'link',$entry('global',['Moved login']),[$entry('local',['Local login'])+['mode'=>'create']]);
$ok($read('local',['Local login','Password'])==='ROTATED-CANARY','Local reference could not read Global.');
$no(fn()=>$editReference(0,'link',$entry('local',['Local login']),[$entry('global',['Forbidden'])+['mode'=>'create']]),'Global could reference Local.');
$ok(!isset($state(1)['vault']['local']['entries'][0]),'Local alias was replicated.');
$localRoot = SecretsBackendNativeBackup::localRecoveryNode(['state'=>$state()]);
$recovered = $state();
SecretsBackendTree::edit($recovered['vault']['local'],['Recovery'],$localRoot,'create');
$ok(SecretsBackendTree::value((new SecretsBackendSecretReferences($recovered))->read('local',['Recovery','local','Local login','Password']))==='ROTATED-CANARY','Recovery did not remap the reference and its target together.');
$editReference(0,'copy',$entry('global',['External format','alternate']),[$entry('global',['External format','alternate'])+['mode'=>'replace']]);
$edit(0,['Moved login','Password'],'"FINAL-CANARY"');
$pump();
$ok($read('global',['External format','alternate'])==='ROTATED-CANARY'&&$read('global',['External format','third'])==='FINAL-CANARY','Converting one reference to a copy changed other dependencies.');
$ok(SecretsBackendLegacyAPI::emergencyGlobalRead($state(),'GetExplorerFields',['External format/login'])[1]['Value']==='FINAL-CANARY','Emergency lookup did not resolve the Global reference.');
$editReference(0,'link',$entry('global',['External format','third']),[$entry('local',['Nested reference'])+['mode'=>'create']]);
$ok($read('local',['Nested reference'])==='FINAL-CANARY','An authorized nested reference did not resolve.');
$editReference(0,'duplicate',$entry('local',['Nested reference']),[$entry('local',['Copy of link'])+['mode'=>'create']]);
$ok($read('local',['Copy of link'])==='FINAL-CANARY'&&SecretsBackendTree::at($state()['vault']['local'],['Copy of link'])===SecretsBackendTree::at($state()['vault']['local'],['Nested reference']),'Copy reference did not preserve its target.');
$edit(0,['Shared credentials','Tags'],'["tag","other"]');
$pump();
$editReference(0,'link',$entry('global',['Shared credentials','Tags',1]),[$entry('global',['Array item'])+['mode'=>'create']]);
$pump();
$ok($read('global',['Array item'],1)==='other','Array index target did not survive shared-register replication.');
// Receive a source tombstone as if produced by a concurrently editing peer that had not
// observed the new alias. Delivery must converge and surface the broken dependency.
$remote = $state(2);
SecretsBackendTree::edit($remote['vault']['global'],['Moved login'],null,'delete');
$remote = SecretsBackendSharedGlobal::capture($remote);
$merged = SecretsBackendSharedGlobal::receive($state(),$remote['native']['sharedGlobal']);
$no(fn()=>(new SecretsBackendSecretReferences($merged))->read('global',['External format','third']),'A merged source tombstone returned the old value.');
$ok(count((new SecretsBackendSecretReferences($merged))->problems())>=3,'A merged source tombstone suppressed broken dependencies.');
echo "PASS secret references: peer capability, encrypted sync, branch and leaf resolution, stable move, authorization, cycle/delete/write refusal, Local isolation, emergency reads, backup remapping and independent copies\n";
