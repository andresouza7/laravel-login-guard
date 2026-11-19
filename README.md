# Laravel Login Guard (`ueap/laravel-login-guard`)

Pacote Laravel **100% backend** e **agnóstico de frontend e autenticação/cadastro**, responsável exclusivamente por:

1. **Rate limiting (Throttle)** progressivo por identificador (`login`/`email` + IP) e por IP.
2. **Google reCAPTCHA v2 progressivo** exigido apenas após um número configurável de tentativas falhas (padrão: **5 tentativas máximas**, exigindo reCAPTCHA **a partir da 3ª tentativa**).

O pacote **não cria rotas, views, tabelas, nem executa `Auth::attempt()` ou cadastro de usuários**. Cada projeto mantém seu próprio fluxo de autenticação (Eloquent, LDAP, multi-guard, Sanctum, etc.) e seu próprio frontend (Blade, Inertia/React, Livewire/Filament ou API).

---

## Como funciona o fluxo

1. **Tentativas 1 e 2:** sem reCAPTCHA. Se errar, `recordFailure()` contabiliza a falha e informa quantas tentativas restam.
2. **A partir da 3ª tentativa (`attempts >= 2`):** `requiresCaptcha()` passa a retornar `true`. O frontend exibe o widget do reCAPTCHA e `ensureAllowed()` exige e valida o token `g-recaptcha-response` junto à API do Google antes de deixar o projeto tentar autenticar.
3. **Após a 5ª falha:** `ensureAllowed()` bloqueia novas tentativas por **15 minutos** (`lockout_seconds = 900`), mesmo com reCAPTCHA válido.
4. **No sucesso:** o projeto chama `clear()`, zerando os contadores e removendo a exigência de reCAPTCHA.

---

## Instalação

### 1. Adicionar o repositório público do GitLab no `composer.json` do projeto
```json
{
    "repositories": [
        {
            "type": "vcs",
            "url": "https://gitlab.ueap.edu.br/dev/laravel-login-guard.git"
        }
    ]
}
```

### 2. Instalar via Composer
```bash
composer require ueap/laravel-login-guard:^1.0
```

> **Observação sobre SSL (GitLab UEAP):** Caso ocorra erro de certificado SSL ao baixar o pacote via HTTPS, você pode optar por uma das alternativas abaixo:
>
> - **Desativar a verificação SSL no Git para o domínio do GitLab:**
>   ```bash
>   sudo git config --system http."https://gitlab.ueap.edu.br/".sslVerify false
>   ```
> - **Configurar chave SSH (recomendado):** configure sua chave SSH seguindo o tutorial da DinfoWiki — [Configurar Chave SSH (Simplificado)](http://dinfowiki.ueap.edu.br/books/gitlab/page/configurar-chave-ssh-simplificado) — e utilize a URL SSH (`git@gitlab.ueap.edu.br:dev/laravel-login-guard.git`) no `composer.json`.

### 3. (Opcional) Publicar o arquivo de configuração
```bash
php artisan vendor:publish --tag=login-guard-config
```

### 4. Variáveis de ambiente (`.env`)
```env
RECAPTCHA_ENABLED=true
RECAPTCHA_SITE_KEY=sua_site_key_google_v2
RECAPTCHA_SECRET_KEY=sua_secret_key_google_v2

# Opcionais (valores padrão)
LOGIN_GUARD_MAX_ATTEMPTS=5
LOGIN_GUARD_MAX_IP_ATTEMPTS=10
LOGIN_GUARD_LOCKOUT_SECONDS=900
LOGIN_GUARD_CAPTCHA_AFTER_ATTEMPTS=2
LOGIN_GUARD_ERROR_FIELD=login
```

---

## Integração nos Projetos

### Exemplo 1: Controller Laravel + Blade
```php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Ueap\LoginGuard\Services\LoginGuard;

class AuthController extends Controller
{
    public function showLoginForm(Request $request, LoginGuard $guard)
    {
        return view('auth.login', [
            'requiresCaptcha' => $guard->requiresCaptcha((string) old('login', ''), (string) $request->ip()),
            'recaptchaSiteKey' => $guard->siteKey(),
        ]);
    }

    public function login(Request $request, LoginGuard $guard)
    {
        $credentials = $request->validate([
            'login' => ['required', 'string'],
            'password' => ['required', 'string'],
        ]);

        $ip = (string) $request->ip();

        $guard->ensureAllowed(
            identifier: $credentials['login'],
            ip: $ip,
            recaptchaToken: $request->input('g-recaptcha-response'),
        );

        if (Auth::attempt($credentials, $request->boolean('remember'))) {
            $guard->clear($credentials['login'], $ip);
            $request->session()->regenerate();

            return redirect()->intended('/app');
        }

        throw $guard->recordFailure($credentials['login'], $ip);
    }
}
```

No Blade, quando `$requiresCaptcha` for `true`:
```blade
@if ($requiresCaptcha)
    <div class="g-recaptcha" data-sitekey="{{ $recaptchaSiteKey }}"></div>
    <script src="https://www.google.com/recaptcha/api.js?hl=pt-BR" async defer></script>
@endif
```

### Exemplo 2: Inertia (React / Vue)
No controller:
```php
return Inertia::render('Auth/Login', [
    'requiresCaptcha' => $guard->requiresCaptcha((string) old('email', ''), (string) $request->ip()),
    'recaptchaSiteKey' => $guard->siteKey(),
]);
```
No `POST`, passe `errorField: 'email'` se o campo do formulário for `email`:
```php
$guard->ensureAllowed($email, $ip, $request->input('g-recaptcha-response'), errorField: 'email');
// ... sua autenticação ...
throw $guard->recordFailure($email, $ip, errorField: 'email');
```

### Exemplo 3: Usando apenas a Validation Rule (opcional)
```php
use Ueap\LoginGuard\Rules\RecaptchaRule;

$request->validate([
    'g-recaptcha-response' => ['required', new RecaptchaRule($request->ip())],
]);
```

---

## Testes do Pacote
```bash
composer install
./vendor/bin/phpunit
```
