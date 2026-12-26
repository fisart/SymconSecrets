<?php
declare(strict_types=1);
require_once dirname(__DIR__, 2).'/SecretsFrontend/Configuration.php';
$cap = 8 * 1024 * 1024;
foreach ([4194304*2+65536, $cap*2+65536, $cap*2+32768, $cap*3+32768] as $bound) {
    if (SecretsFrontendConfiguration::decodeBounded('{"ok":true}', $bound) !== ['ok'=>true]) throw new RuntimeException('Valid server bound rejected.');
}
foreach ([
    fn()=>SecretsFrontendConfiguration::decodeBounded('{}', $cap*3+32769),
    fn()=>SecretsFrontendConfiguration::decodeBounded('{}', 1),
    fn()=>SecretsFrontendConfiguration::decode('{"s":"'.str_repeat('a',65536).'"}'),
    fn()=>SecretsFrontendConfiguration::decodeBounded('{"x":1,"x":2}', $cap*2+65536)
] as $invalid) {
    try { $invalid(); } catch (InvalidArgumentException $expected) { continue; }
    throw new RuntimeException('Invalid JSON or bound accepted.');
}
echo "Capacity bounds passed.\n";
