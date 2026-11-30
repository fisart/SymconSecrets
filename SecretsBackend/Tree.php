<?php
declare(strict_types=1);
require_once __DIR__ . '/Codec.php';
require_once __DIR__ . '/../SecretsFrontend/Configuration.php';

/** Typed JSON tree: empty objects and arrays, numeric object keys and array indexes stay distinct. */
final class SecretsBackendTree
{
    public static function parse(string $json): array
    {
        return self::parseBounded($json,65536);
    }
    public static function parseBounded(string $json,int $limit): array
    {
        SecretsFrontendConfiguration::decodeBounded('{"value":' . $json . '}', $limit,12); // Server-selected aggregate bound; individual web edits stay at 64 KiB.
        return self::node(json_decode($json, false, 12, JSON_THROW_ON_ERROR));
    }
    private static function node($value): array
    {
        if (is_object($value)) {
            $entries = []; foreach (get_object_vars($value) as $key => $item) { self::name((string)$key); $entries[] = ['key' => (string)$key, 'node' => self::node($item)]; }
            if (count($entries) > 200) throw new InvalidArgumentException('At most 200 children per node.');
            return ['type' => 'object', 'entries' => $entries];
        }
        if (is_array($value)) { if (count($value) > 200) throw new InvalidArgumentException('At most 200 list items.'); return ['type' => 'array', 'items' => array_map([self::class, 'node'], $value)]; }
        return ['type' => $value === null ? 'null' : (is_string($value) ? 'string' : (is_bool($value) ? 'boolean' : (is_int($value) ? 'integer' : 'number'))), 'value' => $value];
    }
    public static function value(array $node)
    {
        if ($node['type'] === 'object') { $object = new stdClass(); foreach ($node['entries'] as $entry) $object->{$entry['key']} = self::value($entry['node']); return $object; }
        if ($node['type'] === 'array') return array_map([self::class, 'value'], $node['items']);
        if ($node['type'] === 'reference') throw new RuntimeException('Resolve the secret reference before reading its value.');
        return $node['value'];
    }
    public static function hasReferenceMetadata(array $node): bool
    {
        if (isset($node['id']) || $node['type']==='reference') return true;
        foreach ($node['entries'] ?? [] as $entry) if (self::hasReferenceMetadata($entry['node'])) return true;
        foreach ($node['items'] ?? [] as $item) if (self::hasReferenceMetadata($item)) return true;
        return false;
    }

    /** Validate the wire/storage representation without interpreting user JSON as references. */
    public static function validateTyped(array $node, int $limit, bool $global = false): void
    {
        if (strlen(SecretsBackendCodec::json($node)) > $limit) throw new RuntimeException('Typed secret tree exceeds its limit.');
        self::validateNode($node, $global, 0);
    }

    private static function validateNode(array $node, bool $global, int $depth): void
    {
        if ($depth > 12) throw new RuntimeException('Secret tree is too deep.');
        if (array_key_exists('id', $node)) {
            self::validateId($node['id']);
            unset($node['id']);
        }
        $type = $node['type'] ?? '';
        if ($type === 'reference') {
            $target = $node['target'] ?? null;
            if (count($node) !== 2 || !is_array($target) || count($target) !== 2
                || !in_array($target['scope'] ?? null, $global ? ['global'] : ['global','local'], true)) {
                throw new RuntimeException('Invalid typed secret reference scope.');
            }
            if (($target['id'] ?? null) !== 'root') self::validateId($target['id'] ?? null);
            return;
        }
        if (in_array($type, ['object','array'], true)) {
            $members = $node[$type === 'object' ? 'entries' : 'items'] ?? null;
            if (count($node) !== 2 || !is_array($members) || !array_is_list($members) || count($members)>200) {
                throw new RuntimeException('Invalid typed secret container.');
            }
            $seen = [];
            foreach ($members as $member) {
                if ($type === 'object') {
                    if (!is_array($member) || count($member) !== 2 || !is_string($member['key'] ?? null) || !isset($member['node'])) {
                        throw new RuntimeException('Invalid typed secret field.');
                    }
                    self::name($member['key']);
                    if (isset($seen[$member['key']])) throw new RuntimeException('Repeated typed secret field.');
                    $seen[$member['key']] = true;
                    $member = $member['node'];
                }
                self::validateNode($member, $global, $depth+1);
            }
            return;
        }
        if (count($node) !== 2 || !array_key_exists('value', $node) || is_array($node['value'])
            || self::node($node['value'])['type'] !== $type) throw new RuntimeException('Invalid typed secret value.');
    }

    private static function validateId($id): void
    {
        if (!is_string($id) || !preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $id)) {
            throw new RuntimeException('Invalid secret identity.');
        }
    }

    private static function name(string $name): void
    {
        if ($name === '' || strlen($name) > 160 || str_starts_with($name, '__') || preg_match('/[\x00-\x1f\x7f]/', $name)) throw new InvalidArgumentException('Use a nonempty name without reserved markers or control characters.');
    }
    public static function path(array $path): void
    {
        if (array_values($path) !== $path || count($path) > 12) throw new InvalidArgumentException('Invalid path.');
        foreach ($path as $part) { if (is_string($part)) self::name($part); elseif (!is_int($part) || $part < 0 || $part > 199) throw new InvalidArgumentException('Invalid array index.'); }
    }
    private static function index(array $node, $part): int
    {
        if ($node['type'] === 'object' && is_string($part)) { foreach ($node['entries'] as $i => $entry) if ($entry['key'] === $part) return $i; return -1; }
        if ($node['type'] === 'array' && is_int($part)) return isset($node['items'][$part]) ? $part : -1;
        throw new InvalidArgumentException('Path component has the wrong type.');
    }
    public static function at(array $root, array $path): array
    {
        self::path($path);
        foreach ($path as $part) { $i = self::index($root, $part); if ($i < 0) throw new InvalidArgumentException('Path does not exist.'); $root = $root['type'] === 'object' ? $root['entries'][$i]['node'] : $root['items'][$i]; }
        return $root;
    }
    public static function edit(array &$root, array $path, ?array $value, string $mode): void
    {
        self::path($path);
        if (!$path || !in_array($mode, ['create', 'replace', 'delete'], true)) throw new InvalidArgumentException('Choose an explicit non-root target and operation.');
        $part = array_shift($path); $i = self::index($root, $part);
        if ($path) {
            if ($i < 0) throw new InvalidArgumentException('Parent path does not exist.');
            if ($root['type'] === 'object') self::edit($root['entries'][$i]['node'], $path, $value, $mode);
            else self::edit($root['items'][$i], $path, $value, $mode);
            return;
        }
        if (($mode === 'create' && $i >= 0) || ($mode !== 'create' && $i < 0)) throw new InvalidArgumentException('Target changed; reload the tree.');
        if ($mode === 'replace' && !isset($value['id'])) {
            $old = $root['type'] === 'object' ? $root['entries'][$i]['node'] : $root['items'][$i];
            if (isset($old['id'])) $value['id'] = $old['id'];
        }
        if ($root['type'] === 'object') {
            if ($mode === 'create') $root['entries'][] = ['key' => $part, 'node' => $value];
            elseif ($mode === 'delete') array_splice($root['entries'], $i, 1);
            else $root['entries'][$i]['node'] = $value;
            if (count($root['entries']) > 200) throw new InvalidArgumentException('Too many children.');
        } else {
            if ($mode === 'create') { if ($part !== count($root['items']) || $part >= 200) throw new InvalidArgumentException('Append only at the next array index.'); $root['items'][] = $value; }
            elseif ($mode === 'delete') array_splice($root['items'], $i, 1);
            else $root['items'][$i] = $value;
        }
    }
    /** Rename an object entry in place; keep its entire typed subtree and sibling order. */
    public static function rename(array &$root,array $path,string $newName): void
    {
        self::path($path);self::name($newName);
        if(!$path||!is_string($path[count($path)-1]))throw new InvalidArgumentException('Choose a named folder; roots and list positions cannot be renamed.');
        $part=array_shift($path);$i=self::index($root,$part);
        if($i<0)throw new InvalidArgumentException('Folder changed; reload the tree.');
        if($path){
            if($root['type']==='object')self::rename($root['entries'][$i]['node'],$path,$newName);
            else self::rename($root['items'][$i],$path,$newName);
            return;
        }
        if($root['type']!=='object'||!in_array($root['entries'][$i]['node']['type'],['object','array'],true))throw new InvalidArgumentException('Choose a named folder to rename.');
        if(self::index($root,$newName)>=0)throw new InvalidArgumentException('That name already exists in this folder.');
        $root['entries'][$i]['key']=$newName;
    }
    public static function listing(array $root, array $path = []): array
    {
        $rows = [['path' => $path, 'type' => $root['type'], 'children' => $root['type'] === 'object' ? count($root['entries']) : ($root['type'] === 'array' ? count($root['items']) : 0)]];
        if ($root['type'] === 'object') foreach ($root['entries'] as $entry) $rows = array_merge($rows, self::listing($entry['node'], array_merge($path, [$entry['key']])));
        elseif ($root['type'] === 'array') foreach ($root['items'] as $i => $child) $rows = array_merge($rows, self::listing($child, array_merge($path, [$i])));
        if (count($rows) > 5000) throw new RuntimeException('Tree listing is too large.');
        return $rows;
    }
    public static function reveal(array $node): array
    {
        $out = [];
        if ($node['type'] === 'object') { foreach ($node['entries'] as $entry) if (!in_array($entry['node']['type'], ['object', 'array'], true)) $out[] = ['field' => $entry['key'], 'value' => $entry['node']['value']]; }
        elseif ($node['type'] === 'array') { foreach ($node['items'] as $i => $item) if (!in_array($item['type'], ['object', 'array'], true)) $out[] = ['field' => $i, 'value' => $item['value']]; }
        else $out[] = ['field' => 'value', 'value' => $node['value']];
        if (strlen(SecretsBackendCodec::json($out)) > 65536) throw new RuntimeException('Record reveal exceeds 64 KiB.');
        return $out;
    }
}
