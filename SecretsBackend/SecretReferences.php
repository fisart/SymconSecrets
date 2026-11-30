<?php
declare(strict_types=1);
require_once __DIR__.'/SharedGlobal.php';

/** Resolves typed references against a single immutable vault snapshot. */
final class SecretsBackendSecretReferences
{
    private array $index = ['global'=>[], 'local'=>[]];
    private array $references = [];
    private array $conflicts;

    public function __construct(private array $state, private bool $globalOnly = false)
    {
        $this->conflicts = SecretsBackendSharedGlobal::metadata($state)['conflicts'] ?? [];
        foreach ($globalOnly ? ['global'] : ['global', 'local'] as $scope) {
            $this->scan($scope, $state['vault'][$scope], []);
        }
    }

    private static function children(array $node): iterable
    {
        foreach ($node['entries'] ?? [] as $entry) yield $entry['key'] => $entry['node'];
        foreach ($node['items'] ?? [] as $index => $item) yield $index => $item;
    }

    private function scan(string $scope, array $node, array $path): void
    {
        $id = $path ? ($node['id'] ?? null) : 'root';
        if ($id !== null) $this->index[$scope][$id][] = ['scope'=>$scope, 'path'=>$path, 'node'=>$node];
        if ($node['type'] === 'reference') {
            $this->references[] = ['scope'=>$scope, 'path'=>$path, 'target'=>$node['target']];
        }
        foreach (self::children($node) as $key => $child) $this->scan($scope, $child, [...$path, $key]);
    }

    public static function prefix(array $prefix, array $path): bool
    {
        return array_slice($path, 0, count($prefix)) === $prefix;
    }

    private function assertReadable(string $scope, array $path): void
    {
        if ($scope !== 'global') return;
        foreach ($this->conflicts as $conflict) {
            if (self::prefix($path, $conflict['path']) || self::prefix($conflict['path'], $path)) {
                throw new RuntimeException('A secret or reference source has unresolved Global versions.');
            }
        }
    }

    private function target(string $scope, array $reference, ?callable $permit): array
    {
        $destination = $reference['scope'];
        if (($scope === 'global' || $this->globalOnly) && $destination !== 'global') {
            throw new RuntimeException('A Global reference cannot read Local secrets.');
        }
        $rows = $this->index[$destination][$reference['id']] ?? [];
        if (count($rows) !== 1) throw new RuntimeException('Reference source is missing or ambiguous.');
        $target = $rows[0];
        if ($permit !== null) $permit($destination, $target['path']);
        return $target;
    }

    private function follow(string $scope, array $path, array $node, array &$trail, ?callable $permit): array
    {
        while ($node['type'] === 'reference') {
            $this->assertReadable($scope, $path);
            $key = $scope.':'.SecretsBackendCodec::json($path);
            if (isset($trail[$key]) || count($trail) >= 16) throw new RuntimeException('Circular or too deeply nested secret reference.');
            $trail[$key] = true;
            $target = $this->target($scope, $node['target'], $permit);
            [$scope, $path, $node] = [$target['scope'], $target['path'], $target['node']];
        }
        return [$scope, $path, $node];
    }

    private function expand(string $scope, array $path, array $node, array $trail, ?callable $permit, int &$remaining, int $depth, bool $strictConflicts): array
    {
        if (--$remaining < 0 || $depth > 12) throw new RuntimeException('Resolved secret exceeds the tree limit.');
        [$scope, $path, $node] = $this->follow($scope, $path, $node, $trail, $permit);
        $strictConflicts = $strictConflicts || (bool)$trail;
        if ($strictConflicts) $this->assertReadable($scope, $path);
        unset($node['id']);
        if ($node['type'] === 'object') {
            foreach ($node['entries'] as &$entry) {
                $entry['node'] = $this->expand($scope, [...$path, $entry['key']], $entry['node'], $trail, $permit, $remaining, $depth+1, $strictConflicts);
            }
        } elseif ($node['type'] === 'array') {
            foreach ($node['items'] as $index => &$child) {
                $child = $this->expand($scope, [...$path, $index], $child, $trail, $permit, $remaining, $depth+1, $strictConflicts);
            }
        } elseif (is_string($node['value'])) {
            $remaining -= (int)ceil(strlen($node['value']) / 128);
            if ($remaining < 0) throw new RuntimeException('Resolved secret exceeds the size limit.');
        }
        return $node;
    }

    public function read(string $scope, array $path, ?callable $permit = null, bool $legacyIndexes = false, bool $pruneGlobal = false): array
    {
        SecretsBackendTree::path($path);
        $node = $scope==='global' && $pruneGlobal ? SecretsBackendSharedGlobal::available($this->state) : $this->state['vault'][$scope];
        $current = [];
        $trail = [];
        foreach ($path as $part) {
            [$scope, $current, $node] = $this->follow($scope, $current, $node, $trail, $permit);
            if ($legacyIndexes && $node['type'] === 'array' && is_string($part) && (string)(int)$part === $part) $part = (int)$part;
            $node = SecretsBackendTree::at($node, [$part]);
            $current[] = $part;
        }
        if (!$trail && !SecretsBackendTree::hasReferenceMetadata($node)) {
            if (!$pruneGlobal) $this->assertReadable($scope,$current);
            return $node;
        }
        $remaining = 5000;
        return $this->expand($scope, $current, $node, $trail, $permit, $remaining, 0, !$pruneGlobal);
    }

    public function listings(): array
    {
        $result = ['global'=>SecretsBackendTree::listing(SecretsBackendSharedGlobal::available($this->state)), 'local'=>SecretsBackendTree::listing($this->state['vault']['local'])];
        $annotations = ['global'=>[], 'local'=>[]];
        foreach ($this->references as $ref) {
            $key = SecretsBackendCodec::json($ref['path']);
            $row = [];
            try {
                $target = $this->target($ref['scope'], $ref['target'], null);
                $row['source'] = ['scope'=>$target['scope'], 'path'=>$target['path'], 'type'=>$target['node']['type']];
                $targetKey = SecretsBackendCodec::json($target['path']);
                $dependencies = &$annotations[$target['scope']][$targetKey];
                $dependencies['usedByCount'] = ($dependencies['usedByCount'] ?? 0)+1;
                if (count($dependencies['usedBy'] ?? [])<30) $dependencies['usedBy'][] = ['scope'=>$ref['scope'],'path'=>$ref['path']];
                unset($dependencies);
                $this->read($ref['scope'], $ref['path']);
            } catch (RuntimeException | InvalidArgumentException $error) {
                $row['referenceProblem'] = $error->getMessage();
            }
            $annotations[$ref['scope']][$key] = ($annotations[$ref['scope']][$key] ?? [])+$row;
        }
        foreach ($result as $scope => &$rows) {
            foreach ($rows as &$row) $row += $annotations[$scope][SecretsBackendCodec::json($row['path'])] ?? [];
            unset($row);
        }
        return $result;
    }

    public function uses(string $scope, array $path, bool $subtree = true): array
    {
        $out = [];
        foreach ($this->references as $ref) {
            if ($ref['target']['scope'] !== $scope) continue;
            foreach ($this->index[$scope][$ref['target']['id']] ?? [] as $target) {
                if ($target['path'] === $path || ($subtree && self::prefix($path, $target['path']))) {
                    $out[] = ['scope'=>$ref['scope'], 'path'=>$ref['path']];
                    break;
                }
            }
        }
        return $out;
    }

    public static function guardMutation(array $before, array $after, bool $application): void
    {
        $old = new self($before);
        if (!$old->references) return;
        $new = new self($after);
        foreach ($old->references as $ref) {
            $target = $ref['target'];
            $oldRows = $old->index[$target['scope']][$target['id']] ?? [];
            $newRows = $new->index[$target['scope']][$target['id']] ?? [];
            if ($application) {
                try { $node = SecretsBackendTree::at($after['vault'][$ref['scope']], $ref['path']); }
                catch (InvalidArgumentException $error) { $node = []; }
                if (($node['type'] ?? '') !== 'reference' || $node['target'] !== $target) {
                    throw new RuntimeException('Application writes cannot overwrite a secret reference.');
                }
                if (count($oldRows) === 1 && count($newRows) === 1 && $oldRows[0]['node']['type'] !== $newRows[0]['node']['type']) {
                    throw new RuntimeException('A referenced secret type change requires administrator review.');
                }
            }
            if (count($oldRows) !== 1 || count($newRows) === 1) continue;
            foreach ($new->references as $remaining) {
                if ($remaining['target'] === $target) throw new RuntimeException('This source is used by a secret reference. Remove or redirect its references first.');
            }
        }
    }

    /** A recovered copy has independent identities and never attaches to live sources. */
    public static function recoveredTrees(array $trees): array
    {
        $ids = ['global'=>['root'=>SecretsBackendCodec::uuid()], 'local'=>['root'=>SecretsBackendCodec::uuid()]];
        $remap = static function (array $node,string $scope) use (&$remap,&$ids): array {
            if (isset($node['id'])) $node['id'] = $ids[$scope][$node['id']] ??= SecretsBackendCodec::uuid();
            if ($node['type']==='reference') {
                $target = $node['target'];
                $node['target'] = ['scope'=>'local','id'=>($ids[$target['scope']][$target['id']] ??= SecretsBackendCodec::uuid())];
            }
            foreach ($node['entries'] ?? [] as $index=>$entry) $node['entries'][$index]['node']=$remap($entry['node'],$scope);
            foreach ($node['items'] ?? [] as $index=>$item) $node['items'][$index]=$remap($item,$scope);
            return $node;
        };
        foreach (['global','local'] as $scope) $trees[$scope]=$remap($trees[$scope],$scope)+['id'=>$ids[$scope]['root']];
        return $trees;
    }

    public function problems(): array
    {
        $issues = [];
        foreach ($this->references as $ref) {
            try { $this->read($ref['scope'], $ref['path']); }
            catch (RuntimeException | InvalidArgumentException $error) {
                $issues[] = ['scope'=>$ref['scope'], 'path'=>$ref['path'], 'message'=>$error->getMessage()];
            }
        }
        return $issues;
    }
}
