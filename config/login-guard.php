<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Rate Limiting (Throttle)
    |--------------------------------------------------------------------------
    |
    | max_attempts: Máximo de tentativas falhas por combinação login + IP.
    | max_ip_attempts: Máximo de tentativas falhas por IP (independente do login).
    | lockout_seconds: Tempo de bloqueio em segundos (padrão: 900s = 15 min).
    | captcha_after_attempts: Quantidade de falhas após a qual o reCAPTCHA passa
    | a ser exigido (ex.: 2 = exige na 3ª tentativa em diante).
    |
    */
    'max_attempts' => (int) env('LOGIN_GUARD_MAX_ATTEMPTS', 5),

    'max_ip_attempts' => (int) env('LOGIN_GUARD_MAX_IP_ATTEMPTS', 10),

    'lockout_seconds' => (int) env('LOGIN_GUARD_LOCKOUT_SECONDS', 900),

    'captcha_after_attempts' => (int) env('LOGIN_GUARD_CAPTCHA_AFTER_ATTEMPTS', 2),

    /*
    |--------------------------------------------------------------------------
    | Campo padrão de erro
    |--------------------------------------------------------------------------
    |
    | Campo utilizado na ValidationException lançada pelo LoginGuard.
    | Pode ser sobrescrito por chamada (ex.: 'email', 'login', 'username').
    |
    */
    'error_field' => env('LOGIN_GUARD_ERROR_FIELD', 'login'),

    /*
    |--------------------------------------------------------------------------
    | Google reCAPTCHA v2
    |--------------------------------------------------------------------------
    */
    'recaptcha' => [
        'enabled' => (bool) env('RECAPTCHA_ENABLED', false),
        'site_key' => env('RECAPTCHA_SITE_KEY'),
        'secret_key' => env('RECAPTCHA_SECRET_KEY'),
        'verify_url' => env('RECAPTCHA_VERIFY_URL', 'https://www.google.com/recaptcha/api/siteverify'),
        'timeout' => (int) env('RECAPTCHA_TIMEOUT', 5),
    ],
];
