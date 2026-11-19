<?php

namespace Ueap\LoginGuard\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Ueap\LoginGuard\Services\RecaptchaVerifier;

class RecaptchaRule implements ValidationRule
{
    public function __construct(
        private readonly ?string $remoteIp = null,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! (bool) config('login-guard.recaptcha.enabled', false)) {
            return;
        }

        $verifier = app(RecaptchaVerifier::class);

        if (! $verifier->verify(is_string($value) ? $value : null, $this->remoteIp)) {
            $fail('Não foi possível validar o reCAPTCHA. Tente novamente.');
        }
    }
}
