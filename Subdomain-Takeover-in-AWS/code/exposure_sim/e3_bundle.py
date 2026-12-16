"""Build the Elastic Beanstalk source bundle for the E3 marker application.

The bundle is a small zip containing the inert WSGI marker app, a ``Procfile``
that runs it under gunicorn on the port Elastic Beanstalk's AL2023 Python
platform proxies to, and a ``requirements.txt`` that pins only gunicorn. The
same bundle is deployed by both accounts; per-trial, per-actor behaviour comes
from environment properties (``E3_MARKER_PATH`` / ``E3_MARKER_VALUE``), never
from the bundle contents, so the owner and the second account deploy byte-for-byte
identical source and only the injected marker differs.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

_APP_DIR = Path(__file__).resolve().parent / "e3_marker_app"
_PROCFILE = b"web: gunicorn --bind 127.0.0.1:8000 --workers 1 application:application\n"
_REQUIREMENTS = b"gunicorn\n"


def build_bundle() -> bytes:
    """Return the deterministic zip bytes of the marker-app source bundle."""
    application_py = (_APP_DIR / "application.py").read_bytes()
    buffer = io.BytesIO()
    # Fixed timestamps and ordering keep the archive byte-stable across builds,
    # so the recorded bundle hash is reproducible.
    members = [
        ("application.py", application_py),
        ("Procfile", _PROCFILE),
        ("requirements.txt", _REQUIREMENTS),
    ]
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            info = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def bundle_sha256() -> str:
    """Hex SHA-256 of the current bundle, recorded in per-trial manifests."""
    return hashlib.sha256(build_bundle()).hexdigest()
