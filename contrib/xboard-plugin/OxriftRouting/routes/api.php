<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Plugin\OxriftRouting\Controllers\AdminController;

Route::prefix('api/v2/plugin/oxrift-routing')
    ->middleware(['admin'])
    ->group(function () {
        Route::post('validate', [AdminController::class, 'validatePolicy']);
        Route::get('preview/{nodeId}', [AdminController::class, 'previewNode'])
            ->whereNumber('nodeId');
    });
