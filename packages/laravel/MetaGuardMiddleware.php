<?php

/**
 * MetaGuard Laravel middleware.
 *
 * Usage (app/Http/Kernel.php):
 *   protected $routeMiddleware = [ 'metaguard' => \App\Http\Middleware\MetaGuardMiddleware::class ];
 *
 * .env:
 *   METAGUARD_API_KEY=mg_…
 *   METAGUARD_ENDPOINT=https://metaguard.vercel.app/verify
 *   METAGUARD_MODE=observe|block
 *
 * NOTE (publish): shipping in-repo until a Packagist account exists;
 * publish by creating packages/laravel as its own composer package
 * (psr-4 "MetaGuard\\": "src/") and registering it on packagist.org.
 */

namespace MetaGuard;

use Closure;
use Illuminate\Http\Request;

class MetaGuardMiddleware
{
    public function handle(Request $request, Closure $next)
    {
        $apiKey = config('services.metaguard.api_key') ?? env('METAGUARD_API_KEY');
        $endpoint = env('METAGUARD_ENDPOINT', 'https://metaguard.vercel.app/verify');
        $mode = env('METAGUARD_MODE', 'observe');

        if (!$apiKey) {
            return $next($request); // not configured: fail open
        }

        try {
            $response = \Illuminate\Support\Facades\Http::timeout(5)->withHeaders([
                'authorization' => 'Bearer ' . $apiKey,
                'content-type' => 'application/json',
                'user-agent' => $request->userAgent() ?? '',
            ])->post($endpoint, [
                'intervalMs' => null,
            ]);
            if ($response->failed()) {
                return $next($request); // fail open
            }
            $data = $response->json();
        } catch (\Throwable $e) {
            return $next($request); // fail open
        }

        $request->attributes->set('metaguard_verdict', $data['verdict'] ?? 'unknown');
        $request->attributes->set('metaguard_receipt', $data['receipt_id'] ?? null);

        $shouldBlock = $mode === 'block'
            && ($data['verdict'] ?? 'unknown') === 'bot'
            && ($data['confidence'] ?? 0) >= 0.8;

        if ($shouldBlock) {
            return response('Blocked by MetaGuard', 403)
                ->header('x-metaguard-receipt', $data['receipt_id'] ?? '');
        }

        return $next($request);
    }
}
