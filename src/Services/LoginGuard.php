<?php

namespace Ueap\LoginGuard\Services;

use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

class LoginGuard
{
    public function __construct(
        private readonly RecaptchaVerifier $recaptcha,
    ) {}

    public function isRecaptchaEnabled(): bool
    {
        return (bool) config('login-guard.recaptcha.enabled', false)
            && filled(config('login-guard.recaptcha.site_key'))
            && filled(config('login-guard.recaptcha.secret_key'));
    }

    public function siteKey(): ?string
    {
        return config('login-guard.recaptcha.site_key');
    }

    /**
     * Indica se o reCAPTCHA deve ser exigido/exibido para o identificador ou IP informados.
     */
    public function requiresCaptcha(?string $identifier, string $ip): bool
    {
        if (! $this->isRecaptchaEnabled()) {
            return false;
        }

        $threshold = $this->captchaAfterAttempts();
        [$loginKey, $ipKey] = $this->throttleKeys((string) $identifier, $ip);

        if (filled($identifier) && RateLimiter::attempts($loginKey) >= $threshold) {
            return true;
        }

        return RateLimiter::attempts($ipKey) >= $threshold;
    }

    /**
     * Valida se a tentativa é permitida (não bloqueada por throttle e com reCAPTCHA válido quando exigido).
     *
     * @throws ValidationException
     */
    public function ensureAllowed(
        string $identifier,
        string $ip,
        ?string $recaptchaToken = null,
        ?string $errorField = null
    ): void {
        $field = $errorField ?? $this->defaultErrorField();
        [$loginKey, $ipKey] = $this->throttleKeys($identifier, $ip);

        $this->ensureIsNotRateLimited($loginKey, $ipKey, $field);

        if (! $this->requiresCaptcha($identifier, $ip)) {
            return;
        }

        if (blank($recaptchaToken)) {
            throw ValidationException::withMessages([
                $field => ['Confirme o reCAPTCHA para continuar.'],
            ]);
        }

        if (! $this->recaptcha->verify($recaptchaToken, $ip)) {
            throw ValidationException::withMessages([
                $field => ['Não foi possível validar o reCAPTCHA. Tente novamente.'],
            ]);
        }
    }

    /**
     * Registra uma tentativa de login falha e retorna a ValidationException com o saldo ou bloqueio.
     */
    public function recordFailure(string $identifier, string $ip, ?string $errorField = null): ValidationException
    {
        $field = $errorField ?? $this->defaultErrorField();
        [$loginKey, $ipKey] = $this->throttleKeys($identifier, $ip);

        $lockoutSeconds = $this->lockoutSeconds();
        RateLimiter::hit($loginKey, $lockoutSeconds);
        RateLimiter::hit($ipKey, $lockoutSeconds);

        $remaining = $this->remainingAttempts($identifier, $ip);

        if ($remaining > 0) {
            $tentativasLabel = $remaining === 1 ? 'tentativa restante' : 'tentativas restantes';
            $message = "As credenciais informadas não correspondem aos nossos registros. Você ainda possui {$remaining} {$tentativasLabel}.";
        } else {
            $waitTime = $this->formatWaitTime($this->getRemainingLockoutSeconds($loginKey, $ipKey));
            $message = "Você atingiu o limite máximo de tentativas. Tente novamente em {$waitTime}.";
        }

        return ValidationException::withMessages([
            $field => [$message],
        ]);
    }

    /**
     * Limpa os contadores de tentativa após autenticação bem-sucedida.
     */
    public function clear(string $identifier, string $ip): void
    {
        [$loginKey, $ipKey] = $this->throttleKeys($identifier, $ip);

        RateLimiter::clear($loginKey);
        RateLimiter::clear($ipKey);
    }

    public function remainingAttempts(string $identifier, string $ip): int
    {
        [$loginKey, $ipKey] = $this->throttleKeys($identifier, $ip);

        return min(
            RateLimiter::remaining($loginKey, $this->maxAttempts()),
            RateLimiter::remaining($ipKey, $this->maxIpAttempts())
        );
    }

    /**
     * @return array{0: string, 1: string}
     */
    public function throttleKeys(string $identifier, string $ip): array
    {
        $normalized = Str::transliterate(Str::lower(trim($identifier)));

        return [
            "login_attempt:{$normalized}|{$ip}",
            "login_ip:{$ip}",
        ];
    }

    private function ensureIsNotRateLimited(string $loginKey, string $ipKey, string $field): void
    {
        if (
            ! RateLimiter::tooManyAttempts($loginKey, $this->maxAttempts()) &&
            ! RateLimiter::tooManyAttempts($ipKey, $this->maxIpAttempts())
        ) {
            return;
        }

        $seconds = $this->getRemainingLockoutSeconds($loginKey, $ipKey);
        $waitTime = $this->formatWaitTime($seconds);

        throw ValidationException::withMessages([
            $field => ["Muitas tentativas de login. Aguarde {$waitTime} para tentar novamente."],
        ]);
    }

    private function getRemainingLockoutSeconds(string $loginKey, string $ipKey): int
    {
        $loginSeconds = RateLimiter::tooManyAttempts($loginKey, $this->maxAttempts())
            ? RateLimiter::availableIn($loginKey)
            : 0;

        $ipSeconds = RateLimiter::tooManyAttempts($ipKey, $this->maxIpAttempts())
            ? RateLimiter::availableIn($ipKey)
            : 0;

        return max($loginSeconds, $ipSeconds, 1);
    }

    private function formatWaitTime(int $seconds): string
    {
        $minutes = intdiv($seconds, 60);
        $remainingSeconds = $seconds % 60;

        if ($minutes > 0 && $remainingSeconds > 0) {
            $minLabel = $minutes === 1 ? 'minuto' : 'minutos';
            $secLabel = $remainingSeconds === 1 ? 'segundo' : 'segundos';

            return "{$minutes} {$minLabel} e {$remainingSeconds} {$secLabel}";
        }

        if ($minutes > 0) {
            $minLabel = $minutes === 1 ? 'minuto' : 'minutos';

            return "{$minutes} {$minLabel}";
        }

        $secLabel = $remainingSeconds === 1 ? 'segundo' : 'segundos';

        return "{$remainingSeconds} {$secLabel}";
    }

    private function maxAttempts(): int
    {
        return (int) config('login-guard.max_attempts', 5);
    }

    private function maxIpAttempts(): int
    {
        return (int) config('login-guard.max_ip_attempts', 10);
    }

    private function lockoutSeconds(): int
    {
        return (int) config('login-guard.lockout_seconds', 900);
    }

    private function captchaAfterAttempts(): int
    {
        return (int) config('login-guard.captcha_after_attempts', 2);
    }

    private function defaultErrorField(): string
    {
        return (string) config('login-guard.error_field', 'login');
    }
}
