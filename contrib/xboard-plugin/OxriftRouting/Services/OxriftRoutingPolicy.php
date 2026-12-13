<?php

declare(strict_types=1);

namespace Plugin\OxriftRouting\Services;

use InvalidArgumentException;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

class OxriftRoutingPolicy
{
    public const SECTIONS = ['routing', 'dns', 'outbounds', 'geodata'];

    private const SNIFF_PROTOCOLS = ['http', 'tls', 'quic'];
    private const DOMAIN_FIELDS = [
        'domains',
        'domain_suffixes',
        'domain_keywords',
        'domain_wildcards',
        'domain_regexes',
    ];
    private const SELECTOR_FIELDS = [
        ...self::DOMAIN_FIELDS,
        'domain_source',
        'sniffed_protocols',
        'ip_cidrs',
        'source_ip_cidrs',
        'geosite',
        'rule_set',
        'geoip',
        'source_geoip',
        'destination_ports',
        'source_ports',
        'network',
        'inbounds',
        'and',
        'or',
        'not',
    ];

    /** @var array<int, array{path: array<int, string|int>, message: string, severity: string}> */
    private array $issues = [];

    public static function parse(mixed $value): object
    {
        if (is_string($value)) {
            try {
                $value = Yaml::parse($value, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE | Yaml::PARSE_OBJECT_FOR_MAP);
            } catch (ParseException $error) {
                $line = $error->getParsedLine();
                $message = $line > 0
                    ? "Oxrift 路由 YAML 第 {$line} 行格式有误：{$error->getMessage()}"
                    : "Oxrift 路由 YAML 格式有误：{$error->getMessage()}";
                throw new InvalidArgumentException($message, 0, $error);
            }
        } else {
            if (is_array($value)) {
                $value = json_decode((string) json_encode($value));
            }
            if (($value->schema_version ?? null) === '1') {
                $value->schema_version = 1;
            }
            if (($value->outbounds ?? null) instanceof \stdClass) {
                foreach ($value->outbounds as $outbound) {
                    if (
                        $outbound instanceof \stdClass
                        && is_string($outbound->port ?? null)
                        && ctype_digit($outbound->port)
                        && (int) $outbound->port <= 65535
                    ) {
                        $outbound->port = (int) $outbound->port;
                    }
                }
            }
            if (is_array($value->routing->rules ?? null)) {
                foreach ($value->routing->rules as $rule) {
                    if ($rule instanceof \stdClass && ($rule->match ?? null) === []) {
                        $rule->match = new \stdClass();
                    }
                }
            }
        }

        if (!$value instanceof \stdClass || json_encode($value) === false) {
            throw new InvalidArgumentException('请填写可转换为节点配置的 YAML 映射。');
        }

        return $value;
    }

    /**
     * @return array<int, array{path: array<int, string|int>, message: string, severity: string}>
     */
    public static function diagnostics(object $config): array
    {
        $check = new self();
        $check->inspect($config);
        return $check->issues;
    }

    /**
     * @return array<int, array{path: array<int, string|int>, message: string, severity: string}>
     */
    public static function errors(object $config): array
    {
        return array_values(array_filter(
            self::diagnostics($config),
            static fn (array $issue): bool => $issue['severity'] === 'error'
        ));
    }

    public static function formatIssue(array $issue): string
    {
        $path = $issue['path'] !== [] ? implode('.', array_map('strval', $issue['path'])) : 'root';
        return "{$path}: {$issue['message']}";
    }

    public function report(array $path, string $message, string $severity = 'error'): void
    {
        $this->issues[] = compact('path', 'message', 'severity');
    }

    public function mapping(mixed $value, array $path, ?array $fields = null): ?object
    {
        if (!$value instanceof \stdClass) {
            $this->report($path, '应填写映射。');
            return null;
        }
        if ($fields !== null) {
            foreach (array_diff(array_keys(get_object_vars($value)), $fields) as $key) {
                $this->report([...$path, (string) $key], '面板无法识别此字段，请确认节点版本是否支持。', 'warning');
            }
        }
        return $value;
    }

    public function sequence(mixed $value, array $path): array
    {
        if (is_array($value)) {
            return $value;
        }
        $this->report($path, '应填写列表。');
        return [];
    }

    private function inspect(object $config): void
    {
        $this->mapping($config, [], ['schema_version', ...self::SECTIONS]);
        if (property_exists($config, 'schema_version') && $config->schema_version !== 1) {
            $this->report(['schema_version'], '托管路由的 schema_version 应为数字 1。');
        }

        $outbounds = property_exists($config, 'outbounds')
            ? $this->mapping($config->outbounds ?? null, ['outbounds'])
            : null;
        foreach ($outbounds ?? [] as $name => $outbound) {
            if (trim((string) $name) === '') {
                $this->report(['outbounds', (string) $name], '出站名称不能为空。');
            }
            $this->outbound($outbound, ['outbounds', (string) $name]);
        }

        $routing = property_exists($config, 'routing')
            ? $this->mapping($config->routing, ['routing'], ['rules', 'default_outbound', 'resolve_destination', 'sniff'])
            : null;

        $complete = isset($config->schema_version, $outbounds, $routing->default_outbound);
        if ($routing !== null) {
            if (isset($routing->sniff)) {
                $this->sniff($routing->sniff);
            }
            if (property_exists($routing, 'default_outbound')) {
                $this->outboundReference(
                    $routing->default_outbound,
                    ['routing', 'default_outbound'],
                    $complete ? $outbounds : null
                );
            }
            if (property_exists($routing, 'resolve_destination') && !is_bool($routing->resolve_destination)) {
                $this->report(['routing', 'resolve_destination'], '请输入 true 或 false。');
            }
            if (property_exists($routing, 'rules')) {
                foreach ($this->sequence($routing->rules, ['routing', 'rules']) as $index => $rule) {
                    $path = ['routing', 'rules', $index];
                    $rule = $this->mapping($rule, $path, ['match', 'outbound']);
                    if ($rule === null) {
                        continue;
                    }
                    $this->outboundReference(
                        $rule->outbound ?? null,
                        [...$path, 'outbound'],
                        $complete ? $outbounds : null
                    );
                    $this->selector($rule->match ?? null, [...$path, 'match']);
                }
            }
        }

        if (property_exists($config, 'dns')) {
            (new OxriftDnsPolicy($this, $complete ? $outbounds : null, $complete))->inspect($config->dns);
        }

        if (property_exists($config, 'geodata')) {
            $geo = $this->mapping($config->geodata, ['geodata'], ['geosite', 'geoip', 'refresh_interval']);
            foreach (['geosite', 'geoip'] as $field) {
                if (!isset($geo->{$field})) {
                    continue;
                }
                $source = $this->mapping($geo->{$field}, ['geodata', $field], ['url', 'sha256', 'file']);
                if ($source === null) {
                    continue;
                }
                if (isset($source->file)) {
                    $this->report(['geodata', $field, 'file'], '托管节点需要通过 URL 加载 Geo 数据，不支持本地 file 路径。');
                } elseif (!is_string($source->url ?? null) || trim($source->url) === '') {
                    $this->report(['geodata', $field, 'url'], '请填写 Geo 数据源 URL。');
                }
            }
        }
    }

    private function sniff(mixed $value): void
    {
        $path = ['routing', 'sniff'];
        $sniff = $this->mapping($value, $path, [
            'enabled',
            'only_missing_domain',
            'mode',
            'timeout',
            'inbounds',
            'skip_destination_cidrs',
            'protocols',
        ]);
        if ($sniff === null) {
            return;
        }
        if (property_exists($sniff, 'enabled')) {
            if (!is_bool($sniff->enabled)) {
                $this->report([...$path, 'enabled'], '请输入 true 或 false。');
            } elseif ($sniff->enabled === true) {
                $this->report([...$path, 'enabled'], 'Oxrift 托管节点不支持启用流量嗅探（仅本地透明入站支持）。');
            }
        }
    }

    private function selector(mixed $value, array $path): void
    {
        $selector = $this->mapping($value, $path, self::SELECTOR_FIELDS);
        if ($selector === null) {
            return;
        }
        if (isset($selector->network) && !in_array($selector->network, ['tcp', 'udp'], true)) {
            $this->report([...$path, 'network'], '网络类型应为 tcp 或 udp。');
        }
        if (property_exists($selector, 'inbounds')) {
            foreach ($this->sequence($selector->inbounds, [...$path, 'inbounds']) as $i => $name) {
                if (!is_string($name) || trim($name) === '') {
                    $this->report([...$path, 'inbounds', $i], '请填写入站名称，或省略 inbounds。');
                }
            }
        }
        if (property_exists($selector, 'sniffed_protocols')) {
            foreach ($this->sequence($selector->sniffed_protocols, [...$path, 'sniffed_protocols']) as $i => $proto) {
                if (!in_array($proto, self::SNIFF_PROTOCOLS, true)) {
                    $this->report([...$path, 'sniffed_protocols', $i], '嗅探协议应为 http、tls 或 quic。');
                }
            }
        }
        foreach (self::DOMAIN_FIELDS as $field) {
            if (!property_exists($selector, $field)) {
                continue;
            }
            foreach ($this->sequence($selector->{$field}, [...$path, $field]) as $i => $pattern) {
                if (!is_string($pattern) || trim($pattern) === '') {
                    $this->report([...$path, $field, $i], '请输入非空的域名匹配条件。');
                }
            }
        }
        foreach (['ip_cidrs', 'source_ip_cidrs'] as $field) {
            if (!property_exists($selector, $field)) {
                continue;
            }
            foreach ($this->sequence($selector->{$field}, [...$path, $field]) as $i => $cidr) {
                if (!self::validCidr($cidr)) {
                    $this->report([...$path, $field, $i], '请输入有效的 IPv4 或 IPv6 网段。');
                }
            }
        }
        foreach (['destination_ports', 'source_ports'] as $field) {
            if (!property_exists($selector, $field)) {
                continue;
            }
            foreach ($this->sequence($selector->{$field}, [...$path, $field]) as $i => $port) {
                if (
                    (!is_int($port) && !is_string($port))
                    || !preg_match('/^([0-9]+)(?:\s*-\s*([0-9]+))?$/D', trim((string) $port), $range)
                    || (int) $range[1] < 1
                    || (int) $range[1] > (int) ($range[2] ?? $range[1])
                    || (int) ($range[2] ?? $range[1]) > 65535
                ) {
                    $this->report([...$path, $field, $i], '请填写 1 到 65535 的端口或闭区间，例如 8000-8080。');
                }
            }
        }
        foreach (['and', 'or'] as $field) {
            if (!isset($selector->{$field})) {
                continue;
            }
            foreach ($this->sequence($selector->{$field}, [...$path, $field]) as $i => $nested) {
                $this->selector($nested, [...$path, $field, $i]);
            }
        }
        if (isset($selector->not)) {
            $this->selector($selector->not, [...$path, 'not']);
        }
    }

    private static function validCidr(mixed $value): bool
    {
        if (!is_string($value)) {
            return false;
        }
        if (!str_contains($value, '/')) {
            return filter_var($value, FILTER_VALIDATE_IP) !== false;
        }
        [$ip, $length] = explode('/', $value, 2);
        $bits = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? 32 : 128;
        return filter_var($ip, FILTER_VALIDATE_IP) !== false && ctype_digit($length) && (int) $length <= $bits;
    }

    private function outbound(mixed $value, array $path): void
    {
        $outbound = $this->mapping($value, $path, [
            'protocol',
            'name',
            'server',
            'port',
            'uuid',
            'encryption',
            'flow',
            'transport',
            'security',
            'hysteria2',
            'tuic',
            'mieru',
            'snell',
            'masque',
            'packet_encoding',
            'multiplex',
            'udp_over_tcp',
            'username',
            'cipher',
            'password',
            'mptcp',
            'sendThrough',
        ]);
        if ($outbound === null) {
            return;
        }

        $protocol = $outbound->protocol ?? null;
        if (!is_string($protocol) || $protocol === '') {
            $this->report([...$path, 'protocol'], '请输入出站协议。');
            return;
        }
        if (in_array($protocol, ['direct', 'reject'], true)) {
            return;
        }
        if (!in_array($protocol, [
            'http',
            'socks5',
            'vless',
            'vmess',
            'trojan',
            'shadowsocks',
            'hysteria2',
            'tuic',
            'anytls',
            'mieru',
            'snell',
            'masque',
            'naive',
        ], true)) {
            $this->report([...$path, 'protocol'], '面板无法识别此出站协议，请确认节点版本是否支持。', 'warning');
            return;
        }

        if (!is_string($outbound->server ?? null) || $outbound->server === '') {
            $this->report([...$path, 'server'], '请输入出站地址。');
        }
        if (!is_int($outbound->port ?? null) || $outbound->port < 1 || $outbound->port > 65535) {
            $this->report([...$path, 'port'], '端口应为 1 到 65535 之间的整数。');
        }

        foreach (['uuid', 'password', 'encryption'] as $secretField) {
            if (isset($outbound->{$secretField}) && !is_string($outbound->{$secretField})) {
                $this->report([...$path, $secretField], '托管出站凭据必须直接填写字面量字符串，不能引用环境变量或本地文件。');
            }
        }

        $required = match ($protocol) {
            'vless', 'vmess' => ['uuid'],
            'shadowsocks' => ['cipher', 'password'],
            'tuic' => ['uuid', 'password'],
            'hysteria2', 'trojan', 'anytls' => ['password'],
            default => [],
        };
        foreach ($required as $key) {
            if (!is_string($outbound->{$key} ?? null) || $outbound->{$key} === '') {
                $this->report([...$path, $key], '请输入有效的出站凭据。');
            }
        }

        if (isset($outbound->security)) {
            $security = $this->mapping($outbound->security, [...$path, 'security']);
            if ($security !== null) {
                $type = $security->type ?? null;
                $fields = match ($type) {
                    'tls' => ['type', 'server_name', 'certificate_file', 'ca_file', 'pinned_peer_cert_sha256', 'private_key', 'alpn', 'fingerprint'],
                    'reality' => ['type', 'target', 'server_names', 'private_key', 'short_ids', 'public_key', 'server_name', 'short_id', 'fingerprint'],
                    'none' => ['type'],
                    default => null,
                };
                if ($fields !== null) {
                    $this->mapping($security, [...$path, 'security'], $fields);
                }
                foreach (['certificate_file', 'ca_file', 'private_key'] as $field) {
                    if (isset($security->{$field})) {
                        $this->report([...$path, 'security', $field], 'Oxrift 托管出站不支持引用本地证书文件或私钥。');
                    }
                }
                if (isset($security->public_key) && !is_string($security->public_key)) {
                    $this->report([...$path, 'security', 'public_key'], '请直接填写公钥文本。');
                }
            }
        }

        if (in_array($protocol, ['hysteria2', 'tuic'], true) && ($outbound->security->type ?? null) !== 'tls') {
            $this->report([...$path, 'security', 'type'], '此协议的出站需要 TLS。');
        }
    }

    private function outboundReference(mixed $name, array $path, ?object $outbounds): void
    {
        if (!is_string($name) || $name === '' || ($outbounds !== null && !property_exists($outbounds, $name))) {
            $this->report($path, '请引用已定义的出站。');
        }
    }
}
