"""
Application-level encryption for sensitive config values stored in system_config.

Uses Fernet symmetric encryption with a dedicated key (CONFIG_ENCRYPTION_KEY env var).
Separate from SECRET_KEY and JWT signing keys (separation of concerns).
"""
import logging
import os

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)

_PREFIX = "enc:"


def _get_fernet() -> Fernet | None:
    """Return a Fernet instance using CONFIG_ENCRYPTION_KEY, or None if not configured."""
    key = os.environ.get("CONFIG_ENCRYPTION_KEY")
    if not key:
        return None
    try:
        return Fernet(key.encode())
    except Exception:
        logger.error(
            "CONFIG_ENCRYPTION_KEY is not a valid Fernet key. "
            "Generate one with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
        )
        return None


class EncryptionUnavailableError(RuntimeError):
    """Sifrovani neni nakonfigurovane, takze hodnotu nelze ulozit zasifrovane.

    Zamerne vyjimka, ne tichy plaintext: volajici uklada tajemstvi (auth hlavicka
    webhooku, API klic provideru) a "ulozilo se, jen necitelne jinak, nez myslis"
    je horsi nez "neulozilo se a vis proc".
    """


def encrypt_value(plaintext: str, *, allow_plaintext: bool = False) -> str:
    """Zasifruje hodnotu a vrati ji s prefixem `enc:`.

    Bez `CONFIG_ENCRYPTION_KEY` **vyhodi** `EncryptionUnavailableError` (T7).
    Drive se v tom pripade vratil PLAINTEXT a jen se zalogovalo varovani — takze
    chybejici klic znamenal tajemstvi v databazi v citelne podobe a jediny doklad
    o tom byl jeden radek v logu. `allow_plaintext=True` je vedomy opt-out pro
    hodnoty, u kterych je dostupnost prednejsi nez duvernost; zadny dnesni volajici
    ho nepouziva.
    """
    f = _get_fernet()
    if f is None:
        if allow_plaintext:
            logger.warning("CONFIG_ENCRYPTION_KEY not set — storing value in plaintext")
            return plaintext
        logger.error(
            "CONFIG_ENCRYPTION_KEY neni nastaveny — hodnotu NEUKLADAM. "
            "Vygeneruj klic: python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
        raise EncryptionUnavailableError(
            "CONFIG_ENCRYPTION_KEY is not configured — refusing to store the value in plaintext"
        )
    token = f.encrypt(plaintext.encode()).decode()
    return f"{_PREFIX}{token}"


def decrypt_value(stored: str) -> str:
    """Decrypt a stored value. Returns plaintext. Handles both encrypted and legacy plaintext."""
    if not stored.startswith(_PREFIX):
        return stored  # legacy plaintext — not yet encrypted
    f = _get_fernet()
    if f is None:
        logger.error("CONFIG_ENCRYPTION_KEY not set but encrypted value found — cannot decrypt")
        return "***ENCRYPTED***"
    try:
        return f.decrypt(stored[len(_PREFIX):].encode()).decode()
    except InvalidToken:
        logger.error("Failed to decrypt config value — key may have been rotated")
        return "***DECRYPT_FAILED***"


#: Hodnoty, ktere `decrypt_value` vraci MISTO vyjimky, kdyz desifrovani nevyslo.
#: Volajici, ktery je nerozpozna, posle "***DECRYPT_FAILED***" dal jako kdyby to
#: byla ta hodnota — u API klice provideru by tedy odesel pozadavek s timhle
#: retezcem misto klice.
DECRYPT_SENTINELS = frozenset({"***ENCRYPTED***", "***DECRYPT_FAILED***"})


def encryption_available() -> bool:
    """Je nakonfigurovane sifrovani?

    `encrypt_value` pri chybejicim klici ulozi PLAINTEXT a jen zaloguje varovani.
    Pro bezne konfiguracni hodnoty to byla vedoma volba (radeji funkcni nez
    sifrovane), ale pro **API klic provideru** je to neprijatelne: volajici si
    tim musi umet overit, ze se neuklada plaintext, a odmitnout zapis.
    """
    return _get_fernet() is not None


def is_decrypt_failure(value: str) -> bool:
    """Je to sentinel misto skutecne hodnoty?"""
    return value in DECRYPT_SENTINELS
