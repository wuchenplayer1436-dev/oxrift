<?php

declare(strict_types=1);

namespace Plugin\OxriftRouting;

use App\Services\Plugin\AbstractPlugin;
use Illuminate\Routing\Router;
use Plugin\OxriftRouting\Middleware\OxriftRoutingMiddleware;

class Plugin extends AbstractPlugin
{
    public function boot(): void
    {
        $this->registerApiMiddleware();
    }

    /**
     * Register the Oxrift routing middleware into Laravel's "api" middleware group.
     * Idempotent so it is safe under long-running workers (Laravel Octane / Workerman).
     */
    private function registerApiMiddleware(): void
    {
        /** @var Router $router */
        $router = app(Router::class);
        $groups = $router->getMiddlewareGroups();
        $apiMiddleware = $groups['api'] ?? [];

        if (!in_array(OxriftRoutingMiddleware::class, $apiMiddleware, true)) {
            $router->pushMiddlewareToGroup('api', OxriftRoutingMiddleware::class);
        }
    }
}
