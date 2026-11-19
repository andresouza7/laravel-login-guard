<?php

namespace Ueap\LoginGuard;

use Illuminate\Support\ServiceProvider;
use Ueap\LoginGuard\Services\LoginGuard;
use Ueap\LoginGuard\Services\RecaptchaVerifier;

class LoginGuardServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/login-guard.php', 'login-guard');

        $this->app->singleton(RecaptchaVerifier::class, function ($app): RecaptchaVerifier {
            $config = $app['config']->get('login-guard.recaptcha', []);

            return new RecaptchaVerifier(
                secretKey: $config['secret_key'] ?? null,
                verifyUrl: (string) ($config['verify_url'] ?? 'https://www.google.com/recaptcha/api/siteverify'),
                timeout: (int) ($config['timeout'] ?? 5),
            );
        });

        $this->app->singleton(LoginGuard::class, function ($app): LoginGuard {
            return new LoginGuard(
                recaptcha: $app->make(RecaptchaVerifier::class),
            );
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/login-guard.php' => config_path('login-guard.php'),
            ], 'login-guard-config');
        }
    }
}
