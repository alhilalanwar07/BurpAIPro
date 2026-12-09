"""Pytest configuration: enables direct testing of app.* and server.py with or without FastAPI installed."""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

_PYTHON_DIR = str(Path(__file__).resolve().parent)
if _PYTHON_DIR not in sys.path:
    sys.path.insert(0, _PYTHON_DIR)

# If fastapi is not yet installed in the local Python environment, install a minimal shim
# strictly so pure-Python route & contract tests can execute; real fastapi is always used when installed.
if importlib.util.find_spec("fastapi") is None:
    _fastapi = types.ModuleType("fastapi")

    class _ShimFastAPI:
        def __init__(self, **kwargs):
            self.state = types.SimpleNamespace()
            self.middlewares = []

        def add_middleware(self, cls, **kwargs):
            self.middlewares.append((cls, kwargs))

        def post(self, *args, **kwargs):
            return lambda fn: fn

        def get(self, *args, **kwargs):
            return lambda fn: fn

    _fastapi.FastAPI = _ShimFastAPI
    _fastapi.Header = lambda **kwargs: None
    _fastapi.Request = object

    _cors = types.ModuleType("fastapi.middleware.cors")
    _cors.CORSMiddleware = type("CORSMiddleware", (), {})

    _mw = types.ModuleType("fastapi.middleware")
    _mw.cors = _cors

    _resp = types.ModuleType("fastapi.responses")

    class _ShimJSONResponse:
        def __init__(self, status_code: int = 200, content=None, headers=None):
            self.status_code = status_code
            self.content = content
            self.headers = dict(headers or {})

    _resp.JSONResponse = _ShimJSONResponse

    sys.modules["fastapi"] = _fastapi
    sys.modules["fastapi.middleware"] = _mw
    sys.modules["fastapi.middleware.cors"] = _cors
    sys.modules["fastapi.responses"] = _resp
