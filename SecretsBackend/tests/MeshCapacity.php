<?php
declare(strict_types=1);
require_once __DIR__.'/../NativeStore.php';
$instance=(new ReflectionClass(SecretsBackendNativeStore::class))->newInstanceWithoutConstructor();
$cases = [
    ['ad627eaa-7348-4063-976a-60b93df3a385',39686,50093,950272,8388608,false],
    ['3583919e-5e78-4f56-ac97-812b319dd909',18655,29568,4194304,null,true],
    ['4444cabf-c612-4cb1-bb64-2efdaa6183f4',31055,32186,4194304,null,true],
    ['4d7048f0-4ed0-4129-8300-af01d9d9d5f1',18262,50365,950272,4194304,true],
    ['4d7048f0-4ed0-4129-8300-af01d9d9d5f1',18262,50365,950272,8388608,false],
    ['3583919e-5e78-4f56-ac97-812b319dd909',18655,50365,4194304,null,false],
    ['unknown',31055,32186,4194304,null,false],
];
foreach ($cases as [$uuid,$backend,$frontend,$initial,$approved,$eligible]) {
    $identity=['deploymentId'=>$uuid,'binding'=>compact('backend','frontend'),'maxPlainBytes'=>$initial];
    $frame=['state'=>['native'=>['approvedCapacityBytes'=>$approved]]];
    $check = function () use ($identity,$frame,$eligible,$approved,$initial) {
        $this->identity=$identity;
        $this->frame=$frame;
        if ($this->canExpand() !== $eligible || $this->currentCapacity() !== ($approved ?? $initial)
            || ($eligible && $this->expansionTarget() !== 8388608)) throw new RuntimeException('Capacity eligibility failed.');
    };
    $check->call($instance);
}
echo "7 capacity checks passed.";