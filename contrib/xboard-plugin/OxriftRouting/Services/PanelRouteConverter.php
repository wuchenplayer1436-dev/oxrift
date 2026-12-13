<?php

declare(strict_types=1);

namespace Plugin\OxriftRouting\Services;

class PanelRouteConverter
{
    private const DEFAULT_GEOSITE_URL = 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat';
    private const DEFAULT_GEOIP_URL = 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat';

    /**
     * Convert Xboard native panel routes (from v2_server_route / ServerService::getRoutes)
     * into a strict Oxrift native policy object (schema_version: 1, routing.html compliant).
     *
     * @param array<int, array<string, mixed>> $routes
     * @param array<string, mixed> $options
     */
    public static function convert(array $routes, array $options = []): ?object
    {
        if ($routes === []) {
            return null;
        }

        $outbounds = [
            'direct' => (object) ['protocol' => 'direct'],
            'block' => (object) ['protocol' => 'reject'],
        ];
        $routingRules = [];
        $defaultOutbound = 'direct';
        $resolveDestination = false;
        $needsGeosite = false;
        $needsGeoip = false;

        $dnsNameservers = [];
        $dnsAddressMap = [];
        $dnsRules = [];

        foreach ($routes as $route) {
            if (!is_array($route)) {
                continue;
            }
            $action = strtolower(trim((string) ($route['action'] ?? '')));
            $actionValue = trim((string) ($route['action_value'] ?? ''));

            if ($action === 'default_out') {
                if ($actionValue !== '') {
                    $defaultOutbound = $actionValue;
                }
                continue;
            }

            $rawMatches = $route['match'] ?? [];
            if (is_string($rawMatches)) {
                $decoded = json_decode($rawMatches, true);
                if (is_array($decoded)) {
                    $rawMatches = $decoded;
                } else {
                    $rawMatches = preg_split('/\r\n|\r|\n|,/', $rawMatches) ?: [];
                }
            }
            if (!is_array($rawMatches) || $rawMatches === []) {
                continue;
            }

            $buckets = self::classifyMatches($rawMatches);
            if ($buckets['geosite'] !== []) {
                $needsGeosite = true;
            }
            if ($buckets['geoip'] !== []) {
                $needsGeoip = true;
                $resolveDestination = true;
            }
            if ($buckets['ip_cidrs'] !== []) {
                $resolveDestination = true;
            }

            if ($action === 'dns') {
                if ($actionValue === '') {
                    continue;
                }
                $dnsAddr = self::normalizeDnsAddress($actionValue);
                if ($dnsAddr === null) {
                    continue;
                }
                if (!isset($dnsAddressMap[$dnsAddr])) {
                    $nsName = 'xboard_dns_' . (count($dnsAddressMap) + 1);
                    $dnsAddressMap[$dnsAddr] = $nsName;
                    $dnsNameservers[$nsName] = $dnsAddr;
                }
                $nsName = $dnsAddressMap[$dnsAddr];

                foreach (['domains', 'domain_suffixes', 'domain_keywords', 'domain_wildcards', 'domain_regexes', 'geosite'] as $field) {
                    if ($buckets[$field] === []) {
                        continue;
                    }
                    $dnsRules[] = (object) [
                        $field => $buckets[$field],
                        'nameserver' => $nsName,
                    ];
                }
                continue;
            }

            $targetOutbound = match ($action) {
                'block' => 'block',
                'direct' => 'direct',
                'proxy', 'route', 'route_ip' => $actionValue !== '' ? $actionValue : 'direct',
                default => null,
            };
            if ($targetOutbound === null) {
                continue;
            }

            // Emit one rule per non-empty match bucket to preserve OR semantics across match entries.
            foreach ([
                'domains',
                'domain_suffixes',
                'domain_keywords',
                'domain_wildcards',
                'domain_regexes',
                'geosite',
                'ip_cidrs',
                'geoip',
            ] as $field) {
                if ($buckets[$field] === []) {
                    continue;
                }
                $routingRules[] = (object) [
                    'match' => (object) [$field => $buckets[$field]],
                    'outbound' => $targetOutbound,
                ];
            }
        }

        if ($routingRules === [] && $dnsRules === [] && $defaultOutbound === 'direct') {
            return null;
        }

        $policy = new \stdClass();
        $policy->schema_version = 1;
        $policy->outbounds = (object) $outbounds;

        $routing = new \stdClass();
        if ($resolveDestination) {
            $routing->resolve_destination = true;
        }
        $routing->rules = $routingRules;
        $routing->default_outbound = $defaultOutbound;
        $policy->routing = $routing;

        if ($dnsRules !== []) {
            $dnsNameservers = array_merge(['system' => 'system'], $dnsNameservers);
            $policy->dns = (object) [
                'default_nameserver' => 'system',
                'nameserver' => (object) $dnsNameservers,
                'rules' => $dnsRules,
            ];
        }

        if ($needsGeosite || $needsGeoip) {
            $geodata = new \stdClass();
            if ($needsGeosite) {
                $url = trim((string) ($options['geosite_url'] ?? ''));
                $geodata->geosite = (object) [
                    'url' => $url !== '' ? $url : self::DEFAULT_GEOSITE_URL,
                ];
            }
            if ($needsGeoip) {
                $url = trim((string) ($options['geoip_url'] ?? ''));
                $geodata->geoip = (object) [
                    'url' => $url !== '' ? $url : self::DEFAULT_GEOIP_URL,
                ];
            }
            $policy->geodata = $geodata;
        }

        return $policy;
    }

    /**
     * @param array<int, mixed> $entries
     * @return array<string, array<int, string>>
     */
    private static function classifyMatches(array $entries): array
    {
        $buckets = [
            'domains' => [],
            'domain_suffixes' => [],
            'domain_keywords' => [],
            'domain_wildcards' => [],
            'domain_regexes' => [],
            'geosite' => [],
            'ip_cidrs' => [],
            'geoip' => [],
        ];

        foreach ($entries as $raw) {
            if (!is_string($raw)) {
                continue;
            }
            $entry = trim($raw);
            if ($entry === '') {
                continue;
            }

            $lower = strtolower($entry);

            if (str_starts_with($lower, 'geosite:')) {
                $cat = trim(substr($entry, 8));
                if ($cat !== '') {
                    $buckets['geosite'][] = $cat;
                }
                continue;
            }
            if (str_starts_with($lower, 'geoip:')) {
                $cat = trim(substr($entry, 6));
                if ($cat !== '') {
                    $buckets['geoip'][] = $cat;
                }
                continue;
            }
            if (str_starts_with($lower, 'full:')) {
                $dom = rtrim(trim(substr($entry, 5)), '.');
                if ($dom !== '') {
                    $buckets['domains'][] = $dom;
                }
                continue;
            }
            if (str_starts_with($lower, 'domain:')) {
                $dom = ltrim(rtrim(trim(substr($entry, 7)), '.'), '.');
                if ($dom !== '') {
                    $buckets['domain_suffixes'][] = $dom;
                }
                continue;
            }
            if (str_starts_with($lower, 'keyword:')) {
                $kw = trim(substr($entry, 8));
                if ($kw !== '') {
                    $buckets['domain_keywords'][] = $kw;
                }
                continue;
            }
            if (str_starts_with($lower, 'regexp:')) {
                $re = trim(substr($entry, 7));
                if ($re !== '' && self::isRustRegexSafe($re)) {
                    $buckets['domain_regexes'][] = $re;
                }
                continue;
            }

            // IP or CIDR
            $cidr = self::normalizeCidr($entry);
            if ($cidr !== null) {
                $buckets['ip_cidrs'][] = $cidr;
                continue;
            }

            // Regex heuristic (e.g. Xboard audit rules like "(Subject|HELO|SMTP)" or "(.*\.|^)(mycard)\.(com|tw)")
            if (preg_match('/[()\[\]^$|+\\\\]/', $entry)) {
                if (self::isRustRegexSafe($entry)) {
                    $buckets['domain_regexes'][] = $entry;
                }
                continue;
            }

            // Wildcard domain (*.example.com or containing * / ?)
            if (str_contains($entry, '*') || str_contains($entry, '?')) {
                $buckets['domain_wildcards'][] = $entry;
                continue;
            }

            // Leading dot (.example.com) -> domain_suffixes
            if (str_starts_with($entry, '.')) {
                $dom = ltrim(rtrim($entry, '.'), '.');
                if ($dom !== '') {
                    $buckets['domain_suffixes'][] = $dom;
                }
                continue;
            }

            // Plain domain
            $dom = rtrim($entry, '.');
            if ($dom !== '') {
                $buckets['domains'][] = $dom;
            }
        }

        foreach ($buckets as $k => $list) {
            $buckets[$k] = array_values(array_unique($list));
        }

        return $buckets;
    }

    private static function isRustRegexSafe(string $pattern): bool
    {
        // Rust's regex crate does not support lookaround (?= / (?! / (?<= / (?<!) or backreferences (\1..\9).
        if (preg_match('/\(\?[=!]|(\(\?<[=!])|\\\\[1-9]/', $pattern)) {
            return false;
        }
        return true;
    }

    private static function normalizeCidr(string $value): ?string
    {
        if (str_contains($value, '/')) {
            [$ip, $prefix] = explode('/', $value, 2);
            if (!ctype_digit($prefix)) {
                return null;
            }
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && (int) $prefix <= 32) {
                return "{$ip}/{$prefix}";
            }
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && (int) $prefix <= 128) {
                return "{$ip}/{$prefix}";
            }
            return null;
        }
        if (filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return "{$value}/32";
        }
        if (filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return "{$value}/128";
        }
        return null;
    }

    private static function normalizeDnsAddress(string $value): ?string
    {
        $v = trim($value);
        if ($v === '' || $v === 'system') {
            return $v === 'system' ? 'system' : null;
        }
        if (preg_match('/^(udp|tcp|tls|https|h3|quic):\/\//i', $v)) {
            return $v;
        }
        // Bare IPv6 with optional port: [2001:4860:4860::8888]:53 or 2001:4860:4860::8888
        if (filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return "udp://[{$v}]:53";
        }
        if (filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return "udp://{$v}:53";
        }
        if (preg_match('/^(\[[0-9a-fA-F:.]+\]|[0-9.]+|[a-zA-Z0-9_.-]+):([0-9]+)$/', $v)) {
            return "udp://{$v}";
        }
        return "udp://{$v}:53";
    }
}
