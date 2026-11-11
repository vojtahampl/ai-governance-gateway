class GatewayError(Exception):
    """Base class for all gateway errors."""


class AuthenticationError(GatewayError):
    def __init__(self, message: str = "Invalid or missing API key") -> None:
        self.message = message
        super().__init__(message)


class AuthorizationError(GatewayError):
    def __init__(self, message: str = "Access denied") -> None:
        self.message = message
        super().__init__(message)


class RateLimitError(GatewayError):
    def __init__(self, retry_after_seconds: int, message: str = "Rate limit exceeded") -> None:
        self.message = message
        self.retry_after_seconds = retry_after_seconds
        super().__init__(message)


class ValidationError(GatewayError):
    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class ProviderError(GatewayError):
    def __init__(self, provider: str, message: str) -> None:
        self.provider = provider
        self.message = message
        super().__init__(f"Provider '{provider}' error: {message}")


class ProviderUnavailableError(GatewayError):
    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.message = f"Provider '{provider}' is unavailable"
        super().__init__(self.message)

class AuditWriteError(GatewayError):
    """Auditni zaznam nesel zapsat.

    Gateway slibuje auditni zaznam ke kazde akci, takze akce, kterou nelze
    zaznamenat, se nesmi vykazat jako uspesna. Tato vyjimka je zamerne tvrda:
    predchozi chovani (zalogovat critical a pokracovat) znamenalo, ze request
    prosel bez zaznamu a nikdo to nepoznal.
    """


class AuditIntegrityError(GatewayError):
    """Hash chain auditu nelze udrzet.

    Zaznam bez hashe je pro verifikaci neviditelny (filtruje na record_hash IS
    NOT NULL), takze jeho tiche ulozeni vyrabi mezeru, kterou nikdo nenajde.
    Fail-closed: radeji odmitnout zapis nez ulozit nedolozitelny zaznam.
    """


class ContainmentError(GatewayError):
    """Pozadavek odmitnut provoznim omezenim (containment).

    Je to zamerne JINY stav nez chyba autorizace: klient ma platne opravneni,
    jen provoz je omezeny rozhodnutim operatora. V auditu i ve vykaznictvi se to
    nesmi slevat s "nedostatecna opravneni".
    """

    def __init__(self, message: str, *, reason: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason


class CredentialsNotProvisionedError(GatewayError):
    """Klient nema vlastni credentials providera a spolecny klic je zakazany.

    Je to **provozni mezera, ne odmitnuti klienta**: klient ma platne opravneni,
    jen mu nikdo nenastavil credentials. V auditu se proto nesmi slevat
    s odmitnutymi pozadavky a nepocita se do detekce zneuzivani.
    """

    def __init__(self, provider: str) -> None:
        super().__init__(
            f"no per-client credentials are provisioned for provider '{provider}'"
        )
        self.provider = provider
