<?php

namespace Ueap\LoginGuard\Tests;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;
use Ueap\LoginGuard\Services\LoginGuard;

class LoginGuardTest extends TestCase
{
    private LoginGuard $guard;

    protected function setUp(): void
    {
        parent::setUp();

        $this->guard = $this->app->make(LoginGuard::class);
        RateLimiter::clear('login_attempt:andre.costa|127.0.0.1');
        RateLimiter::clear('login_ip:127.0.0.1');
    }

    public function test_does_not_require_captcha_before_third_attempt(): void
    {
        $this->assertFalse($this->guard->requiresCaptcha('andre.costa', '127.0.0.1'));
        $this->guard->ensureAllowed('andre.costa', '127.0.0.1');

        $firstFailure = $this->guard->recordFailure('andre.costa', '127.0.0.1');
        $this->assertStringContainsString('4 tentativas restantes', $firstFailure->errors()['login'][0]);
        $this->assertFalse($this->guard->requiresCaptcha('andre.costa', '127.0.0.1'));

        $secondFailure = $this->guard->recordFailure('andre.costa', '127.0.0.1');
        $this->assertStringContainsString('3 tentativas restantes', $secondFailure->errors()['login'][0]);
        $this->assertTrue($this->guard->requiresCaptcha('andre.costa', '127.0.0.1'));
    }

    public function test_blocks_when_captcha_is_required_and_token_is_missing(): void
    {
        $this->guard->recordFailure('andre.costa', '127.0.0.1');
        $this->guard->recordFailure('andre.costa', '127.0.0.1');

        $this->expectException(ValidationException::class);

        try {
            $this->guard->ensureAllowed('andre.costa', '127.0.0.1', null);
        } catch (ValidationException $e) {
            $this->assertSame(['Confirme o reCAPTCHA para continuar.'], $e->errors()['login']);
            throw $e;
        }
    }

    public function test_blocks_when_google_rejects_recaptcha_token(): void
    {
        Http::fake([
            'https://www.google.com/recaptcha/api/siteverify' => Http::response(['success' => false], 200),
        ]);

        $this->guard->recordFailure('andre.costa', '127.0.0.1');
        $this->guard->recordFailure('andre.costa', '127.0.0.1');

        $this->expectException(ValidationException::class);

        try {
            $this->guard->ensureAllowed('andre.costa', '127.0.0.1', 'invalid-token');
        } catch (ValidationException $e) {
            $this->assertSame(['Não foi possível validar o reCAPTCHA. Tente novamente.'], $e->errors()['login']);
            throw $e;
        }
    }

    public function test_allows_attempts_with_valid_captcha_and_locks_after_five_failures(): void
    {
        Http::fake([
            'https://www.google.com/recaptcha/api/siteverify' => Http::response(['success' => true], 200),
        ]);

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $token = $attempt >= 3 ? 'valid-token' : null;
            $this->guard->ensureAllowed('andre.costa', '127.0.0.1', $token);
            $exception = $this->guard->recordFailure('andre.costa', '127.0.0.1');

            if ($attempt === 5) {
                $this->assertStringContainsString('Você atingiu o limite máximo de tentativas.', $exception->errors()['login'][0]);
            }
        }

        $this->expectException(ValidationException::class);

        try {
            $this->guard->ensureAllowed('andre.costa', '127.0.0.1', 'valid-token');
        } catch (ValidationException $e) {
            $this->assertStringContainsString('Muitas tentativas de login.', $e->errors()['login'][0]);
            throw $e;
        }
    }

    public function test_clear_resets_attempts_and_captcha_requirement(): void
    {
        $this->guard->recordFailure('andre.costa', '127.0.0.1');
        $this->guard->recordFailure('andre.costa', '127.0.0.1');

        $this->assertTrue($this->guard->requiresCaptcha('andre.costa', '127.0.0.1'));

        $this->guard->clear('andre.costa', '127.0.0.1');

        $this->assertFalse($this->guard->requiresCaptcha('andre.costa', '127.0.0.1'));
        $this->assertSame(5, $this->guard->remainingAttempts('andre.costa', '127.0.0.1'));
    }

    public function test_supports_custom_error_field(): void
    {
        $this->guard->recordFailure('andre@ueap.edu.br', '127.0.0.1', 'email');
        $exception = $this->guard->recordFailure('andre@ueap.edu.br', '127.0.0.1', 'email');

        $this->assertArrayHasKey('email', $exception->errors());
    }
}
