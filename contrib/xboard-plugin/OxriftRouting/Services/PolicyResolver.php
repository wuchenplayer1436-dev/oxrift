<?php

declare(strict_types=1);

namespace Plugin\OxriftRouting\Services;

use App\Models\Plugin as PluginModel;
use App\Models\Server;
use App\Services\ServerService;
use InvalidArgumentException;
use Symfony\Component\Yaml\Yaml;

class PolicyResolver
{
    public const PLUGIN_CODE = 'oxrift_routing';

    /**
     * Resolve and compose the final oxrift_routing policy object for a node.
     *
     * @param array<int, array<string, mixed>>|null $panelRoutes Raw routes from UniProxyController response (or null to query from DB).
     * @return array{
     *   policy: ?object,
     *   strip_legacy_fields: bool,
     *   matched_sources: array<int, string>
     * }
     *
     * @throws InvalidArgumentException When strict_mode rejects missing policies or composition/validation fails.
     */
    public function resolveForNode(
        ?Server $node,
        bool $includeDns,
        bool $includeGeodata,
        ?array $panelRoutes = null
    ): array {
        $cfg = $this->loadPluginConfig();
        $syncPanelRoutes = (bool) ($cfg['sync_panel_routes'] ?? true);
        $strictMode = (bool) ($cfg['strict_mode'] ?? false);
        $stripLegacy = (bool) ($cfg['strip_legacy_fields'] ?? true);

        $namedPolicies = $this->parseNamedPolicies((string) ($cfg['named_policies_yaml'] ?? ''));
        $bindings = $this->parseBindings((string) ($cfg['node_bindings_yaml'] ?? ''));

        $selected = [];
        $matchedSources = [];

        // 0. If default_policy_yaml defines extra outbounds (e.g. for action=proxy targets),
        //    keep it ready to merge when panel routes or named policies are used.
        $defaultYaml = trim((string) ($cfg['default_policy_yaml'] ?? ''));
        $defaultPolicy = $defaultYaml !== '' ? OxriftRoutingPolicy::parse($defaultYaml) : null;

        // 1. Resolve route_ids bound on the Xboard node in binding order.
        $routeIds = $this->extractRouteIds($node);
        $overriddenRouteIds = [];
        foreach ($routeIds as $routeId) {
            $policyNames = $bindings['routes'][(string) $routeId] ?? [];
            if ($policyNames === []) {
                continue;
            }
            $overriddenRouteIds[$routeId] = true;
            foreach ($policyNames as $name) {
                if (!isset($namedPolicies[$name])) {
                    throw new InvalidArgumentException("路由组 #{$routeId} 引用的 Oxrift 策略 [{$name}] 未在命名策略库中定义。");
                }
                $key = "route#{$routeId}:{$name}";
                $selected[$key] = $namedPolicies[$name];
                $matchedSources[] = $key;
            }
        }

        // 2. Automatically sync Xboard native "路由管理" rules for all routes not overridden above.
        if ($syncPanelRoutes) {
            $routesToConvert = $panelRoutes;
            if ($routesToConvert === null && $routeIds !== []) {
                $fetched = ServerService::getRoutes($routeIds);
                $routesToConvert = is_array($fetched) ? $fetched : $fetched->toArray();
            }
            if (is_array($routesToConvert) && $routesToConvert !== []) {
                $filteredRoutes = array_values(array_filter(
                    $routesToConvert,
                    static fn (mixed $r): bool => is_array($r) && !isset($overriddenRouteIds[(int) ($r['id'] ?? 0)])
                ));
                $converted = PanelRouteConverter::convert($filteredRoutes, [
                    'geosite_url' => $cfg['geosite_url'] ?? '',
                    'geoip_url' => $cfg['geoip_url'] ?? '',
                ]);
                if ($converted !== null) {
                    if ($defaultPolicy !== null && property_exists($defaultPolicy, 'outbounds')) {
                        $selected['base_outbounds'] = (object) [
                            'outbounds' => $defaultPolicy->outbounds,
                        ];
                        $matchedSources[] = 'base_outbounds';
                    }
                    $selected['xboard_routes'] = $converted;
                    $matchedSources[] = 'xboard_routes(' . count($filteredRoutes) . ')';
                }
            }
        }

        // 3. Append node-specific bindings by node ID.
        if ($node !== null) {
            $nodePolicyNames = $bindings['nodes'][(string) $node->id] ?? [];
            foreach ($nodePolicyNames as $name) {
                if (!isset($namedPolicies[$name])) {
                    throw new InvalidArgumentException("节点 #{$node->id} 引用的 Oxrift 策略 [{$name}] 未在命名策略库中定义。");
                }
                $key = "node#{$node->id}:{$name}";
                $selected[$key] = $namedPolicies[$name];
                $matchedSources[] = $key;
            }
        }

        // 4. Enforce strict mode if auto-sync is disabled and node has legacy route_ids without Oxrift policies.
        if ($selected === [] && $strictMode && $routeIds !== []) {
            $nid = $node?->id ?? 0;
            throw new InvalidArgumentException(
                "Node {$nid}: no oxrift-v1 routing policy is assigned for route_ids [" . implode(',', $routeIds) . '].'
            );
        }

        // 5. Fallback to default_policy_yaml when no specific policy matched.
        if ($selected === [] && $defaultPolicy !== null) {
            $selected['default'] = $defaultPolicy;
            $matchedSources[] = 'default';
        }

        if ($selected === []) {
            return [
                'policy' => null,
                'strip_legacy_fields' => $stripLegacy,
                'matched_sources' => [],
            ];
        }

        $composed = OxriftRouteComposition::compose($selected);
        $errors = OxriftRoutingPolicy::errors($composed);
        if ($errors !== []) {
            $details = implode('; ', array_map([OxriftRoutingPolicy::class, 'formatIssue'], $errors));
            throw new InvalidArgumentException("Oxrift 路由策略校验失败：{$details}");
        }

        if (!$includeDns && property_exists($composed, 'dns')) {
            unset($composed->dns);
        }
        if (!$includeGeodata && property_exists($composed, 'geodata')) {
            unset($composed->geodata);
        }

        return [
            'policy' => $composed,
            'strip_legacy_fields' => $stripLegacy,
            'matched_sources' => $matchedSources,
        ];
    }

    /**
     * Load live plugin config from database (Octane-safe: reads current persisted config).
     *
     * @return array<string, mixed>
     */
    private function loadPluginConfig(): array
    {
        $plugin = PluginModel::query()->where('code', self::PLUGIN_CODE)->first();
        if (!$plugin || empty($plugin->config)) {
            return [];
        }
        $decoded = json_decode((string) $plugin->config, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @return array<string, object>
     */
    private function parseNamedPolicies(string $yaml): array
    {
        $trimmed = trim($yaml);
        if ($trimmed === '') {
            return [];
        }
        $parsed = Yaml::parse($trimmed, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE | Yaml::PARSE_OBJECT_FOR_MAP);
        if ($parsed === null) {
            return [];
        }
        if (!$parsed instanceof \stdClass) {
            throw new InvalidArgumentException('named_policies_yaml 顶层必须是以策略名为键的 YAML 映射。');
        }
        $result = [];
        foreach (get_object_vars($parsed) as $name => $rawPolicy) {
            $result[(string) $name] = OxriftRoutingPolicy::parse($rawPolicy);
        }
        return $result;
    }

    /**
     * @return array{routes: array<string, array<int, string>>, nodes: array<string, array<int, string>>}
     */
    private function parseBindings(string $yaml): array
    {
        $empty = ['routes' => [], 'nodes' => []];
        $trimmed = trim($yaml);
        if ($trimmed === '') {
            return $empty;
        }
        $parsed = Yaml::parse($trimmed, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE);
        if ($parsed === null) {
            return $empty;
        }
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('node_bindings_yaml 顶层必须包含 routes / nodes 映射。');
        }

        $normalizeMap = static function (mixed $raw): array {
            if (!is_array($raw)) {
                return [];
            }
            $out = [];
            foreach ($raw as $key => $val) {
                $k = trim((string) $key);
                if ($k === '') {
                    continue;
                }
                if (is_string($val) && trim($val) !== '') {
                    $out[$k] = [trim($val)];
                } elseif (is_array($val)) {
                    $out[$k] = array_values(array_filter(
                        array_map(static fn (mixed $item): string => trim((string) $item), $val),
                        static fn (string $item): bool => $item !== ''
                    ));
                }
            }
            return $out;
        };

        return [
            'routes' => $normalizeMap($parsed['routes'] ?? []),
            'nodes' => $normalizeMap($parsed['nodes'] ?? []),
        ];
    }

    /**
     * @return array<int, int>
     */
    private function extractRouteIds(?Server $node): array
    {
        if ($node === null) {
            return [];
        }
        $raw = $node->route_ids ?? null;
        if (is_string($raw)) {
            $raw = json_decode($raw, true);
        }
        if (!is_array($raw)) {
            return [];
        }
        return array_values(array_unique(array_filter(
            array_map('intval', $raw),
            static fn (int $id): bool => $id > 0
        )));
    }
}
