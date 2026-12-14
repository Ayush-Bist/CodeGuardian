"""OpenTelemetry -> Application Insights. Degrades to no-ops when the SDK or connection string is absent."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any, Iterator

log = logging.getLogger(__name__)
_tracer: Any = None
_configured = False


def setup_telemetry(service_name: str, connection_string: str | None) -> None:
    global _tracer, _configured
    if _configured:
        return
    _configured = True
    if connection_string:
        try:
            import os

            from azure.monitor.opentelemetry import configure_azure_monitor

            os.environ.setdefault("OTEL_SERVICE_NAME", service_name)
            configure_azure_monitor(connection_string=connection_string)
            log.info("Azure Monitor OpenTelemetry configured for %s", service_name)
        except ImportError:
            log.warning("azure-monitor-opentelemetry not installed; telemetry export disabled")
    try:
        from opentelemetry import trace

        _tracer = trace.get_tracer("codeguardian")
    except ImportError:
        _tracer = None


@contextmanager
def span(name: str, **attributes: Any) -> Iterator[Any]:
    """Trace span; attributes become span attributes (and log context when tracing is off)."""
    if _tracer is None:
        yield None
        return
    with _tracer.start_as_current_span(name) as current:
        for key, value in attributes.items():
            if value is not None:
                current.set_attribute(f"codeguardian.{key}", value if isinstance(value, (str, int, float, bool)) else str(value))
        yield current


def record_event(name: str, **attributes: Any) -> None:
    """Structured log line that App Insights / Log Analytics can chart (findings, gate pass, tokens)."""
    log.info("event=%s %s", name, " ".join(f"{k}={v}" for k, v in attributes.items()))
