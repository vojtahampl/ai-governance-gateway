"""Lightweight Prometheus metrics middleware.

Replaces prometheus_fastapi_instrumentator which is broken with Starlette 0.46+.
Exposes: request_count, request_duration_seconds, requests_in_progress.
"""

import logging
import time

from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.routing import Match

from app.observability.metrics_auth import (
    hash_token,
    is_token_configured,
    metrics_auth_denial_any,
    metrics_response,
)

logger = logging.getLogger(__name__)

REGISTRY = CollectorRegistry()

REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total HTTP requests",
    ["method", "path_template", "status"],
    registry=REGISTRY,
)

REQUEST_DURATION = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "path_template"],
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 120.0],
    registry=REGISTRY,
)

REQUESTS_IN_PROGRESS = Gauge(
    "http_requests_in_progress",
    "Number of HTTP requests currently being processed",
    ["method"],
    registry=REGISTRY,
)


def _resolve_path_template(request: Request) -> str:
    """Resolve the matched route template to avoid unbounded cardinality from path params."""
    app = request.app
    for route in app.routes:
        match, _ = route.matches(request.scope)
        if match == Match.FULL:
            return getattr(route, "path", request.url.path)
    return request.url.path


class PrometheusMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path == "/metrics":
            return await call_next(request)

        method = request.method
        REQUESTS_IN_PROGRESS.labels(method=method).inc()
        start = time.monotonic()

        try:
            response = await call_next(request)
        except Exception:
            REQUEST_COUNT.labels(
                method=method, path_template="unhandled", status="500"
            ).inc()
            raise
        finally:
            duration = time.monotonic() - start
            REQUESTS_IN_PROGRESS.labels(method=method).dec()

        path_template = _resolve_path_template(request)
        REQUEST_COUNT.labels(
            method=method, path_template=path_template, status=str(response.status_code)
        ).inc()
        REQUEST_DURATION.labels(
            method=method, path_template=path_template
        ).observe(duration)

        return response


def setup_metrics(app: FastAPI, metrics_token: str | None = None) -> None:
    """Register Prometheus middleware and the fail-closed /metrics endpoint.

    The authentication decision lives in ``app.observability.metrics_auth`` so that it is
    importable -- and therefore testable -- without constructing the application. This
    function keeps its signature; the single caller (``app/main.py:310``) is unchanged.
    """
    app.add_middleware(PrometheusMiddleware)

    if not is_token_configured(metrics_token):
        # One-off warning at start-up only. Never per request (the path is publicly
        # reachable and the operational log has no rotation or retention), and never
        # with the token value.
        logger.warning(
            "metrics endpoint is fail-closed: no metrics token is configured, "
            "every /metrics request will be denied"
        )

    async def _valid_hashes() -> set[str]:
        """Hashe prave platnych tokenu: env token + tokeny z databaze.

        Env token zustava platny jako zaloha — kdyby se databaze stala necitelnou,
        telemetrie se neuzamkne natrvalo. Tokeny z DB umoznuji rotaci bez recreate
        kontejneru, coz byla jediná dosavadni cesta.
        """
        hashes: set[str] = set()
        if is_token_configured(metrics_token):
            hashes.add(hash_token(str(metrics_token)))

        try:
            from app.admin_config.config_store import get_config_store
            from app.database import get_session_factory
            from app.observability.metrics_token_store import active_hashes

            async def _loader():
                async with get_session_factory()() as db:
                    return sorted(await active_hashes(db))

            # ConfigStore cachuje, takze scrapovani nedela dotaz do DB pokazde.
            hashes.update(await get_config_store().get("metrics_tokens", _loader) or [])
        except Exception:
            # Necitelna databaze nesmi env token zneplatnit ani endpoint otevrit.
            # Zadne logovani per request: cesta je verejne dosazitelna.
            pass

        return hashes

    async def metrics_endpoint(request: Request) -> Response:
        # Thin adapter: it must stay an `async def` function, otherwise Starlette would
        # treat it as an ASGI application instead of wrapping it in request_response().
        status, body = metrics_response(
            request.headers.get("Authorization"),
            None,
            render=lambda: generate_latest(REGISTRY).decode("utf-8"),
            verdict=metrics_auth_denial_any(
                request.headers.get("Authorization"), await _valid_hashes()
            ),
        )
        if status != 200:
            # Identical body for every denial reason, byte-identical to the baseline
            # denial: no media_type, no WWW-Authenticate, no reason code on the wire.
            return PlainTextResponse(body, status_code=status)
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4")

    app.add_route("/metrics", metrics_endpoint, methods=["GET"], include_in_schema=False)
