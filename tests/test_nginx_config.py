"""Perimetr nginx: zadny location mirící na gateway nesmi propustit podvrzenou
identitu.

Nalez G3: `location` blok, ktery proxuje na gateway a NEPROCHAZI `auth_request`,
predava klientovi poslanou hlavicku `X-Auth-Request-Email`/`X-Auth-Request-User`
dal. Gateway (app/auth/sso.py) veri temhle hlavickam od duveryhodne proxy IP,
takze kdokoli z te site muze podvrhnout `admin@...` a dostat admin role. Jediny
bezpecny verejny blok je ten, ktery obe hlavicky vynuluje na "".

Tenhle test cte vsechny `*.conf*` v nginx/ ciste textove (zadna nginx binarka),
rozparsuje `location` bloky a FAILne, kdyz nektery blok s `proxy_pass` na gateway
nema ani `auth_request`, ani vynulovane obe identitni hlavicky. Bloky mirící na
oauth2-proxy (port 4180) jsou spravne vyjmuty — ty identitu teprve vyrabi.
"""
import re
import unittest
from pathlib import Path

NGINX_DIR = Path(__file__).resolve().parent.parent / "nginx"

# oauth2-proxy neslouzi gatewayi, ale autentizaci; tam se identita vyrabi, ne
# propousti, takze tyhle bloky z kontroly vyjimame podle cilove proxy_pass.
OAUTH2_PROXY_PORT = ":4180"

IDENTITY_HEADERS = ("X-Auth-Request-Email", "X-Auth-Request-User")


def _strip_comments(text: str) -> str:
    """Odstrani `#` komentare (i radkove), aby se klicova slova (auth_request,
    proxy_pass, ...) nematchovala v komentarich."""
    out = []
    for line in text.splitlines():
        hash_idx = line.find("#")
        if hash_idx != -1:
            line = line[:hash_idx]
        out.append(line)
    return "\n".join(out)


def _iter_location_blocks(text: str):
    """Vrati (hlavicka, telo) pro kazdy `location ... { ... }` s vyvazenymi
    zavorkami. Vnorene bloky se preskakuji (tady zadne nejsou)."""
    i = 0
    n = len(text)
    while True:
        idx = text.find("location", i)
        if idx == -1:
            return
        # hranice slova zleva, at nechytame treba `xlocation`
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            i = idx + len("location")
            continue
        brace = text.find("{", idx)
        if brace == -1:
            return
        header = text[idx:brace].strip()
        depth = 1
        j = brace + 1
        while j < n and depth > 0:
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
            j += 1
        body = text[brace + 1 : j - 1]
        yield header, body
        i = j


def _proxy_pass_target(body: str) -> str | None:
    m = re.search(r"proxy_pass\s+([^;]+);", body)
    return m.group(1).strip() if m else None


def _is_gateway_facing(body: str) -> bool:
    target = _proxy_pass_target(body)
    if target is None:
        return False  # staticke root/return/acme bloky — nic neproxuji
    return OAUTH2_PROXY_PORT not in target


def _has_auth_request(body: str) -> bool:
    # `\bauth_request\b` schvalne NEchyta `auth_request_set` (za "request" je
    # "_", tedy zadna hranice slova) — samotny `_set` neautentizuje.
    return re.search(r"\bauth_request\b", body) is not None


def _zeros_identity_headers(body: str) -> bool:
    return all(
        re.search(
            r'proxy_set_header\s+%s\s+["\']{2}\s*;' % re.escape(h),
            body,
        )
        is not None
        for h in IDENTITY_HEADERS
    )


def _conf_files():
    return sorted(NGINX_DIR.glob("*.conf*"))


class TestNginxIdentityHeaderGuard(unittest.TestCase):
    def test_conf_files_are_discovered(self):
        """Pojistka: kdyby se slozka prejmenovala, test by jinak jen tise prosel."""
        names = {p.name for p in _conf_files()}
        self.assertIn("gateway-site.conf.example", names)
        self.assertIn("nginx.conf", names)

    def test_no_gateway_location_forwards_unguarded_identity(self):
        problems = []
        for path in _conf_files():
            text = _strip_comments(path.read_text(encoding="utf-8"))
            for header, body in _iter_location_blocks(text):
                if not _is_gateway_facing(body):
                    continue
                if _has_auth_request(body) or _zeros_identity_headers(body):
                    continue
                problems.append(f"{path.name}: {header}")
        self.assertEqual(
            problems,
            [],
            "nginx location bloky proxuji na gateway bez `auth_request` a bez "
            "vynulovani identitnich hlavicek (podvrhnutelny X-Auth-Request-*):\n  "
            + "\n  ".join(problems),
        )

    def test_posture_and_mcp_reachable_outside_auth_request(self):
        """G6: /posture/ a /v1/mcp/ musi mit vlastni token-auth blok MIMO
        auth_request a s pruchozi hlavickou Authorization, jinak je referencni
        perimetr pro agentspm/MCP neprostupny."""
        text = _strip_comments(
            (NGINX_DIR / "gateway-site.conf.example").read_text(encoding="utf-8")
        )
        blocks = {header: body for header, body in _iter_location_blocks(text)}
        for needed in ("location /posture/", "location /v1/mcp/"):
            self.assertIn(needed, blocks, f"chybi blok `{needed}`")
            body = blocks[needed]
            self.assertFalse(
                _has_auth_request(body),
                f"`{needed}` nema byt za auth_request (prepsal by Authorization)",
            )
            self.assertTrue(
                _zeros_identity_headers(body),
                f"`{needed}` musi vynulovat identitni hlavicky",
            )
            self.assertRegex(
                body,
                r"proxy_set_header\s+Authorization\s+\$http_authorization\s*;",
                f"`{needed}` musi predavat Authorization pruchozi",
            )
            self.assertRegex(
                body, r"\blimit_req\b", f"`{needed}` ma mit vlastni limit_req"
            )


if __name__ == "__main__":
    unittest.main()
