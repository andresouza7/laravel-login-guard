<?php

namespace Ueap\LoginGuard\Services;

use Illuminate\Support\Facades\Http;

class RecaptchaVerifier
{
    public function __construct(
        private readonly ?string $secretKey,
        private readonly string $verifyUrl = 'https://www.google.com/recaptcha/api/siteverify',
        private readonly int $timeout = 5,
    ) {}

    /**
     * Verifica o token do Google reCAPTCHA v2 junto à API do Google.
     */
    public function verify(?string $token, ?string $remoteIp = null): bool
    {
        if (blank($this->secretKey) || blank($token)) {
            return false;
        }

        $payload = [
            'secret' => $this->secretKey,
            'response' => $token,
        ];

        if (! blank($remoteIp)) {
            $payload['remoteip'] = $remoteIp;
        }

        try {
            $response = Http::asForm()
                ->timeout($this->timeout)
                ->post($this->verifyUrl, $payload);

            if (! $response->successful()) {
                return false;
            }

            return (bool) $response->json('success', false);
        } catch (\Throwable) {
            return false;
        }
    }
}
