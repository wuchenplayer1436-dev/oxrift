<?php

declare(strict_types=1);

namespace Plugin\OxriftRouting\Services;

use InvalidArgumentException;

class OxriftRouteComposition
{
    private const MAPS = ['', 'outbounds', 'routing', 'dns', 'dns.nameserver', 'dns.hosts', 'geodata'];
    private const LISTS = ['routing.rules', 'dns.rules'];

    /**
     * Compose multiple Oxrift policies in binding order.
     *
     * @param array<string|int, object> $policies Keyed by policy identifier/name in binding order.
     */
    public static function compose(array $policies): object
    {
        $merged = new \stdClass();
        $sources = [];

        foreach ($policies as $id => $policy) {
            self::merge($merged, self::deepClone($policy), '', (string) $id, $sources);
        }

        if (!property_exists($merged, 'schema_version')) {
            $merged->schema_version = 1;
        }
        if (!property_exists($merged, 'outbounds')) {
            $merged->outbounds = new \stdClass();
        }
        if (!property_exists($merged, 'routing')) {
            $merged->routing = new \stdClass();
        }
        if ($merged->routing instanceof \stdClass && !property_exists($merged->routing, 'default_outbound')) {
            $merged->routing->default_outbound = 'direct';
        }
        if (
            $merged->outbounds instanceof \stdClass
            && ($merged->routing->default_outbound ?? null) === 'direct'
            && !property_exists($merged->outbounds, 'direct')
        ) {
            $merged->outbounds->direct = (object) ['protocol' => 'direct'];
        }

        return $merged;
    }

    /**
     * @param array<string, string> $sources
     */
    private static function merge(object $target, object $incoming, string $path, string $id, array &$sources): void
    {
        foreach ($incoming as $key => $value) {
            $field = $path === '' ? (string) $key : $path . '.' . $key;
            $exists = property_exists($target, (string) $key);

            if (
                $value instanceof \stdClass
                && in_array($field, self::MAPS, true)
                && (!$exists || $target->{$key} instanceof \stdClass)
            ) {
                if (!$exists) {
                    $target->{$key} = new \stdClass();
                    $sources[$field] = $id;
                }
                self::merge($target->{$key}, $value, $field, $id, $sources);
            } elseif (!$exists) {
                $target->{$key} = $value;
                $sources[$field] = $id;
            } elseif (in_array($field, self::LISTS, true) && is_array($target->{$key}) && is_array($value)) {
                $target->{$key} = array_merge($target->{$key}, $value);
            } elseif (self::canonical($target->{$key}) !== self::canonical($value)) {
                $prev = $sources[$field] ?? '?';
                throw new InvalidArgumentException("Oxrift 策略 [{$prev}] 与 [{$id}] 的 {$field} 配置冲突。");
            }
        }
    }

    private static function canonical(mixed $value): mixed
    {
        if ($value instanceof \stdClass) {
            $fields = get_object_vars($value);
            ksort($fields, SORT_STRING);
            return ['mapping', array_map([self::class, 'canonical'], $fields)];
        }
        if (is_array($value)) {
            return ['sequence', array_map([self::class, 'canonical'], $value)];
        }
        return $value;
    }

    private static function deepClone(mixed $value): mixed
    {
        if ($value instanceof \stdClass) {
            $copy = new \stdClass();
            foreach (get_object_vars($value) as $k => $v) {
                $copy->{$k} = self::deepClone($v);
            }
            return $copy;
        }
        if (is_array($value)) {
            return array_map([self::class, 'deepClone'], $value);
        }
        return $value;
    }
}
