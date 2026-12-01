<?php
declare(strict_types=1);

/** Protected-page policy, published by the signed mesh plan's coordinator. */
final class SecretsBackendPortalSessionPolicy
{
    public const MINUTES_MIN = 5;
    public const MINUTES_MAX = 4320;
    public const MINUTES_DEFAULT = 60;

    private static function plan(array $state): ?array
    {
        $plan = $state['native']['automaticSetup']['policy'] ?? null;
        return ($plan['format'] ?? null) === 'SECB.AutomaticSetup.2' ? $plan : null;
    }

    public static function coordinator(array $state): ?string
    {
        return self::plan($state)['coordinator'] ?? null;
    }

    private static function record(array $state): array
    {
        $id = self::plan($state)['id'] ?? null;
        $record = $state['native']['portalSessionPolicy'] ?? null;
        return $record !== null && $record['plan'] === $id
            ? $record : ['plan'=>$id, 'revision'=>0, 'minutes'=>self::MINUTES_DEFAULT];
    }

    public static function minutes(array $state): int { return self::record($state)['minutes']; }

    public static function metadata(array $state): array
    {
        $plan = self::plan($state);
        $coordinator = self::coordinator($state);
        $local = $state['native']['vaultId'];
        $editable = $coordinator === $local || ($coordinator === null && !isset($state['native']['sharedGlobal']));
        $address = null;
        foreach ($plan['members'] ?? [] as $member) {
            if ($member['descriptor']['vaultId'] === $coordinator) {
                $address = SecretsBackendPeerName::address($member['descriptor']['endpoint']);
                break;
            }
        }
        $record = self::record($state);
        return ['minutes'=>$record['minutes'], 'editable'=>$editable, 'coordinator'=>$address,
            'received'=>$coordinator === null || $coordinator === $local || isset($state['native']['portalSessionPolicy']) && $state['native']['portalSessionPolicy']['plan'] === $record['plan']];
    }

    public static function validateMinutes($minutes): void
    {
        if (!is_int($minutes) || $minutes < self::MINUTES_MIN || $minutes > self::MINUTES_MAX) {
            throw new InvalidArgumentException('Enter a whole number from 5 to 4320 minutes (3 days).');
        }
    }

    public static function update(array $state, int $minutes): array
    {
        self::validateMinutes($minutes);
        if (!self::metadata($state)['editable']) throw new RuntimeException('Change the global duration on the mesh coordinator.');
        $record = self::record($state);
        if ($record['minutes'] !== $minutes) {
            $record['minutes'] = $minutes;
            $record['revision']++;
        }
        $state['native']['portalSessionPolicy'] = $record;
        return $state;
    }

    public static function publication(array $state): ?array
    {
        return self::coordinator($state) === $state['native']['vaultId'] ? self::record($state) : null;
    }

    /** A caller must have verified the exact peer reply before applying a policy. */
    public static function receive(array $state, array $peer, array $record): array
    {
        $plan = self::plan($state);
        $live = $state['pairing']['peers'][$peer['id']] ?? null;
        if ($plan === null || $peer['id'] !== $plan['coordinator'] || ($live['state'] ?? null) !== 'ACTIVE'
            || $live['pairingId'] !== $peer['pairingId'] || $live['epoch'] !== $peer['epoch']
            || !SecretsBackendNativePeer::shared($live)) return $state;

        SecretsBackendNativePeer::exact($record, ['plan','revision','minutes']);
        self::validateMinutes($record['minutes']);
        if ($record['plan'] !== $plan['id'] || !is_int($record['revision']) || $record['revision'] < 0) return $state;
        $current = self::record($state);
        if ($record['revision'] < $current['revision']
            || $record['revision'] === $current['revision'] && $record['minutes'] !== $current['minutes']) return $state;
        $state['native']['portalSessionPolicy'] = $record;
        return $state;
    }
}
