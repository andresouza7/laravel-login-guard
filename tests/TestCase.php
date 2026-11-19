<?php

namespace Ueap\LoginGuard\Tests;

use Orchestra\Testbench\TestCase as Orchestra;
use Ueap\LoginGuard\LoginGuardServiceProvider;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [
            LoginGuardServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('login-guard.max_attempts', 5);
        $app['config']->set('login-guard.max_ip_attempts', 10);
        $app['config']->set('login-guard.lockout_seconds', 900);
        $app['config']->set('login-guard.captcha_after_attempts', 2);
        $app['config']->set('login-guard.recaptcha.enabled', true);
        $app['config']->set('login-guard.recaptcha.site_key', 'test-site-key');
        $app['config']->set('login-guard.recaptcha.secret_key', 'test-secret-key');
    }
}
