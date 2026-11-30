<?php
declare(strict_types=1);
require_once __DIR__.'/SecretReferences.php';

/** Administrator edits are applied to a candidate state before passkey approval. */
final class SecretsBackendReferenceEdits
{
    private static function select(array $state, array $entry, bool $write): array
    {
        SecretsBackendNativePeer::exact($entry,['scope','path']);
        $scope = $entry['scope'];
        $path = $entry['path'];
        if (!in_array($scope,['global','local'],true) || !is_array($path)) throw new RuntimeException('Choose a Global or Local entry.');
        SecretsBackendTree::path($path);
        if ($scope === 'global') {
            if ($write && !$state['native']['globalWritable']) throw new RuntimeException('Global is read-only.');
            SecretsBackendSharedGlobal::assertPath($state,$path,false);
        }
        return [$scope,$path];
    }

    public static function candidate(array $state, array $operation, bool $globalReady, int $limit): array
    {
        $before = $state;
        $action = $operation['action'];
        if (!in_array($action,['link','copy','duplicate','move'],true) || !is_array($operation['source'])
            || !is_array($operation['destinations']) || !array_is_list($operation['destinations'])
            || !$operation['destinations'] || count($operation['destinations'])>30) {
            throw new RuntimeException('Choose a source and up to 30 exact destinations.');
        }
        [$sourceScope,$sourcePath] = self::select($state,$operation['source'],$action==='move');
        $source = SecretsBackendTree::at($state['vault'][$sourceScope],$sourcePath);
        $destinations = $operation['destinations'];
        if ($action !== 'link' && count($destinations)!==1) throw new RuntimeException('Choose one destination.');
        if ($action === 'link') {
            $id = $sourcePath ? ($source['id'] ?? $operation['sourceId']) : 'root';
            if ($sourcePath && !isset($source['id'])) {
                if ($sourceScope==='global' && !$state['native']['globalWritable']) throw new RuntimeException('Global is read-only.');
                $source['id'] = $id;
                SecretsBackendTree::edit($state['vault'][$sourceScope],$sourcePath,$source,'replace');
            }
            $node = ['type'=>'reference','target'=>['scope'=>$sourceScope,'id'=>$id]];
        } elseif ($action==='copy') {
            if ($source['type']!=='reference') throw new RuntimeException('Choose a reference to convert into a copy.');
            $node = (new SecretsBackendSecretReferences($state))->read($sourceScope,$sourcePath);
        } elseif ($action==='duplicate') {
            if ($source['type']!=='reference') throw new RuntimeException('Choose a reference to copy.');
            $node = ['type'=>'reference','target'=>$source['target']];
        } else {
            if (!$sourcePath) throw new RuntimeException('Select a non-root entry to move.');
            $node = $source;
        }
        $seen = [];
        foreach ($destinations as $destination) {
            if (!is_array($destination)) throw new RuntimeException('Invalid reference destination.');
            SecretsBackendNativePeer::exact($destination,['scope','path','mode']);
            [$scope,$path] = self::select($state,['scope'=>$destination['scope'],'path'=>$destination['path']],true);
            $same = $scope === $sourceScope;
            if (!$path || !in_array($destination['mode'],['create','replace'],true)
                || ($action==='link' && $scope==='global' && $sourceScope==='local')) throw new RuntimeException('Invalid reference destination or scope.');
            if ($action==='copy' && (!$same || $path!==$sourcePath || $destination['mode']!=='replace')) throw new RuntimeException('Convert the selected reference in place.');
            if (in_array($action,['move','duplicate'],true) && (!$same || $destination['mode']!=='create')) throw new RuntimeException('Move to a new entry in the same scope.');
            if ($action==='move' && is_int(end($sourcePath))) {
                // A list removal shifts subsequent indexes. Keep the reviewed
                // destination exact by moving outside that list.
                $parent = array_slice($sourcePath,0,-1);
                if (SecretsBackendSecretReferences::prefix($parent,$path)) {
                    throw new RuntimeException('Choose a destination outside the source list.');
                }
            }
            if ($action!=='copy' && $same && (SecretsBackendSecretReferences::prefix($sourcePath,$path) || SecretsBackendSecretReferences::prefix($path,$sourcePath))) {
                // A Local reference to the Global root has different scopes.
                throw new RuntimeException('Source and destination must be separate branches.');
            }
            foreach ($seen as [$previousScope,$previousPath]) {
                if ($scope===$previousScope && (SecretsBackendSecretReferences::prefix($path,$previousPath)||SecretsBackendSecretReferences::prefix($previousPath,$path))) {
                    throw new RuntimeException('Destinations must be distinct and cannot overlap.');
                }
            }
            $seen[] = [$scope,$path];
            SecretsBackendTree::edit($state['vault'][$scope],$path,$node,$destination['mode']);
        }
        if ($action==='move') SecretsBackendTree::edit($state['vault'][$sourceScope],$sourcePath,null,'delete');
        SecretsBackendSecretReferences::guardMutation($before,$state,false);
        $resolver = new SecretsBackendSecretReferences($state);
        if (in_array($action,['link','duplicate'],true)) {
            foreach ($seen as [$scope,$path]) $resolver->read($scope,$path);
        }
        $existingProblems = [];
        foreach ((new SecretsBackendSecretReferences($before))->problems() as $problem) {
            if ($action==='move' && $problem['scope']===$sourceScope) {
                $oldPath = $problem['path'];
                if (SecretsBackendSecretReferences::prefix($sourcePath,$oldPath)) {
                    $problem['path'] = [...$seen[0][1], ...array_slice($oldPath,count($sourcePath))];
                } elseif (is_int(end($sourcePath))) {
                    $parent = array_slice($sourcePath,0,-1);
                    $index = count($parent);
                    if (SecretsBackendSecretReferences::prefix($parent,$oldPath) && is_int($oldPath[$index]??null)
                        && $oldPath[$index]>end($sourcePath)) --$problem['path'][$index];
                }
            }
            $existingProblems[SecretsBackendCodec::json($problem)] = true;
        }
        foreach ($resolver->problems() as $problem) {
            if (!isset($existingProblems[SecretsBackendCodec::json($problem)])) {
                throw new RuntimeException('This reference edit would break another reference.');
            }
        }
        foreach (['global','local'] as $scope) {
            if ($state['vault'][$scope] !== $before['vault'][$scope]) {
                SecretsBackendTree::validateTyped($state['vault'][$scope],$limit,$scope==='global');
            }
        }
        if (in_array($action,['link','duplicate'],true) && !$globalReady && $state['vault']['global'] !== $before['vault']['global']) {
            throw new RuntimeException('Wait until every Global peer reports support for secret references.');
        }
        return $state;
    }
}
