"""WSGI entry point for Pulse v0.4.0.

gunicorn / uWSGI import ``pulse.wsgi:app`` (or ``wsgi:app``) and this module is
where the two things v0.3.2 only did under ``if __name__ == '__main__'`` now
happen unconditionally:

* the app is built through the :func:`pulse.create_app` factory (D3), which
  runs migrations, creates tables and seeds default settings;
* the background engine is started explicitly, once, and only when
  ``PULSE_ENGINE_ENABLED`` allows it (D3/A1).

The factory itself never starts a thread, so importing this module in a test
process is the only way a scheduler can appear — tests import
:func:`pulse.create_app` instead.
"""
from __future__ import annotations

from pulse import create_app
from pulse.monitor_engine import start_engine

app = create_app()
start_engine(app)


if __name__ == "__main__":  # pragma: no cover - manual smoke run
    app.run(
        host=app.config.get("PULSE_HOST", "0.0.0.0"),
        port=app.config.get("PULSE_PORT", 8080),
        debug=False,
        use_reloader=False,
    )
