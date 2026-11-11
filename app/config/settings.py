import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

#: Secrets that may arrive as files instead of environment values (POZ-04):
#: for each NAME here, a set `NAME_FILE` env var pointing at a readable file
#: loads the file's content (stripped) into NAME — unless NAME is already
#: set, because an explicit value must always win over an indirection.
#: This is the docker-secrets / vault-agent pattern: the secret lives in a
#: tmpfs-mounted file, never in `docker inspect` output or the process env
#: of a parent shell.
_FILE_LOADABLE_SECRETS = (
    "SECRET_KEY",
    "CONFIG_ENCRYPTION_KEY",
    "ADMIN_JWT_SECRET",
    "AUDIT_HMAC_KEY",
    "AUDIT_CHECKPOINT_KEY",
    "METRICS_TOKEN",
    "POSTURE_READER_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)


def load_file_secrets(environ: dict[str, str] | None = None) -> list[str]:
    """Resolve `NAME_FILE` indirections into NAME; returns the names loaded.

    Fails LOUDLY on a dangling pointer: a configured `NAME_FILE` whose file
    cannot be read is a deployment error, and silently continuing would mean
    running with a missing secret and blaming the wrong layer later.
    """
    env = environ if environ is not None else os.environ
    loaded: list[str] = []
    for name in _FILE_LOADABLE_SECRETS:
        pointer = env.get(f"{name}_FILE")
        if not pointer or env.get(name):
            continue
        path = Path(pointer)
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(
                f"{name}_FILE points at {pointer!r}, which cannot be read: {exc}"
            ) from exc
        env[name] = value
        loaded.append(name)
    return loaded


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Application
    environment: str = Field(default="development", pattern="^(development|staging|production)$")
    log_level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    app_version: str = Field(default="dev", alias="APP_VERSION")

    # Database
    database_url: str  # Required — postgresql+asyncpg://user:pass@host/db

    # Redis
    redis_url: str  # Required — redis://host:6379/0

    # Secrets
    secret_key: str  # Required — used for key salt operations

    # Provider keys
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None

    # Azure OpenAI (Entra service principal auth)
    azure_openai_endpoint: str | None = None
    azure_openai_tenant_id: str | None = None
    azure_openai_client_id: str | None = None
    azure_openai_client_secret: str | None = None

    # Ollama local provider
    ollama_base_url: str = "http://localhost:11434"

    # Admin UI (SSO via oauth2-proxy + Entra ID — no local credentials)
    admin_ui_key: str | None = None
    # Optional metrics endpoint bearer token — if set, /metrics requires Authorization: Bearer <token>
    metrics_token: str | None = None

    # ── Posture feedy pro agentspm (kontrakt v0.1, ADR-0002/0004) ──
    #: Namespace v URN assetu. Musi vyhovet `[a-z0-9][a-z0-9-]*`; URN je
    #: rekonciliacni klic, takze zmena namespace = jiny asset. Nemenit po nasazeni.
    posture_namespace: str = "gateway"
    #: Audience, kterou musi nest access token sberace. Bez ni (a bez JWKS)
    #: vraci feed 401 — token, jehoz podpis nikdo neoveril, neni opravneni.
    posture_audience: str | None = None
    # Which JWT claim carries OAuth scopes on the posture feed. Entra ID:
    # "scp" (default, space-delimited string). Keycloak/generic OIDC:
    # "scope". Dots walk nested objects; lists are accepted as-is.
    posture_scope_claim: str = "scp"
    #: ODCHYLKA OD KONTRAKTU, vedoma a dokumentovana: staticky token jako u
    #: `/metrics`. Attestovana cesta (OIDC client credentials) vyzaduje
    #: registraci aplikace v Entra; do te doby by feed nebyl odzkousitelny.
    #: Nenastaveno = tahle cesta je vypnuta.
    posture_reader_token: str | None = None
    #: Podepisovaci klic seznamu schvalenych agentu: EC P-256 v PEM, zakodovany
    #: base64, aby se vesel do jednoho radku `.env` (PEM ma radkove zlomy).
    #: Verejna cast se distribuuje mimo kanal (kontrakt: "key custody is out of band").
    posture_signing_key_b64: str | None = None
    posture_signing_kid: str | None = None
    # Fail-closed default: bez AUDIT_HMAC_KEY se zapis auditu odmitne.
    # Explicitni False = vedome degradovany rezim, ktery se VYKAZUJE (ne tichy).
    audit_chain_required: bool = True
    #: Externi kotva retezce. Kotvy segmentu lezi ve stejne DB jako zaznamy,
    #: takze kdo ma zapis do DB a soucasne HMAC klic, prepise oboji a verifikace
    #: projde. Checkpoint je referencni bod mimo databazi.
    audit_checkpoint_enabled: bool = True
    audit_checkpoint_path: str = "/var/lib/gateway/audit-checkpoints.jsonl"
    audit_checkpoint_interval_seconds: int = Field(default=3600, ge=60)
    #: Sink mimo hostitele. Soubor na tomtez stroji nechrani proti rootovi na nem;
    #: skutecnou nezavislost da teprve tohle.
    audit_checkpoint_webhook: str | None = None
    #: Vynutit, aby kazdy klient mel vlastni credentials providera. Vychozi stav
    #: je `false` = zaloha na spolecny klic, aby prechod nerozbil existujici
    #: klienty. Po naprovisionovani se zapne a spolecny klic prestane byt cestou.
    provider_credentials_require_per_client: bool = False
    #: Alertovaci webhook smi mirit do privatniho rozsahu jen pri vyslovnem
    #: povoleni. Bez nej by admin (nebo kdokoli se zapisem do SystemConfig) mohl
    #: webhook nasmerovat na cloud metadata nebo vnitrni sluzbu a gateway by tam
    #: payloady odeslala. Vychozi stav je fail-closed; interni SIEM kolektor na
    #: privatni adrese se povoluje vedome.
    alerting_allow_private_webhook: bool = False
    # Trusted proxy header — set to "x-forwarded-for" when behind a reverse proxy/LB
    trusted_proxy_header: str | None = None
    # Comma-separated list of IPs allowed to set SSO identity headers (X-Auth-Request-Email).
    # When set, requests from other IPs with SSO headers are rejected.
    # Leave empty to allow all (development only).
    trusted_proxy_ips: str | None = None

    # Sub-role email lists (env var fallback when Entra App Roles are not configured)
    # Comma-separated. Users in these lists get the corresponding role in addition to gateway_user.
    # gateway_admin (GATEWAY_ADMIN_EMAILS) grants full access and supersedes all sub-roles.
    gateway_dlp_admin_emails: str | None = None
    gateway_rate_limit_admin_emails: str | None = None
    gateway_viewer_emails: str | None = None
    gateway_approver_emails: str | None = None

    # SSO JWT verification — JWKS URL for Entra ID token signature verification
    # Example: https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys
    sso_jwks_url: str | None = None
    # Which JWT claim carries the user's roles. Entra ID: "roles" (default).
    # Keycloak: "realm_access.roles" (dots walk nested objects). Okta: often
    # "groups". A string value is split on whitespace and commas.
    sso_roles_claim: str = "roles"
    # Expected audience (client_id) for JWT validation
    sso_audience: str | None = None
    # Expected issuer for JWT validation (e.g. https://login.microsoftonline.com/{tenant}/v2.0)
    sso_issuer: str | None = None

    # Provider failover — retry equivalent model on another provider when primary fails
    failover_enabled: bool = True

    # CORS — comma-separated list of allowed origins. SECURE DEFAULT: empty =
    # no CORS middleware at all. The admin UI is same-origin behind the identity
    # proxy and API clients are server-to-server, so a fresh deployment needs no
    # cross-origin access; "*" used to be the default and shipped an open CORS
    # policy to anyone following the quickstart (GAP-ISO-06).
    cors_allowed_origins: str = ""

    # Rate limit tiers (requests per minute)
    rate_limit_restricted_rpm: int = 10
    rate_limit_standard_rpm: int = 60
    rate_limit_premium_rpm: int = 300

    # Rate limit tiers (tokens per day)
    rate_limit_restricted_tpd: int = 50_000
    rate_limit_standard_tpd: int = 500_000
    rate_limit_premium_tpd: int = 5_000_000

    # Rate limit warning threshold (fraction of daily quota that triggers a WARNING log)
    rate_limit_tpd_warn_threshold: float = Field(default=0.80, ge=0.0, le=1.0)

    # Audit log retention
    audit_log_retention_days: int = Field(default=90, ge=1)

    # Output validator mode — "block" rejects high/critical risk responses, "log" only logs warnings
    output_validator_mode: str = Field(default="block", pattern="^(block|log)$")

    # Rate limiter fail mode — "closed" blocks requests when Redis is unavailable, "open" allows them
    rate_limit_fail_mode: str = Field(default="closed", pattern="^(closed|open)$")

    # Admin config store cache TTL (seconds) — how long DB-backed config is cached per worker
    config_cache_ttl_seconds: int = 5

    # Provider timeouts
    provider_timeout_seconds: int = 120
    health_check_timeout_seconds: int = 2

    def get_rpm_for_tier(self, tier: str) -> int:
        return {
            "restricted": self.rate_limit_restricted_rpm,
            "standard": self.rate_limit_standard_rpm,
            "premium": self.rate_limit_premium_rpm,
        }.get(tier, self.rate_limit_standard_rpm)

    def get_tpd_for_tier(self, tier: str) -> int:
        return {
            "restricted": self.rate_limit_restricted_tpd,
            "standard": self.rate_limit_standard_tpd,
            "premium": self.rate_limit_premium_tpd,
        }.get(tier, self.rate_limit_standard_tpd)


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        load_file_secrets()
        _settings = Settings()  # type: ignore[call-arg]  # populated from .env
    return _settings
