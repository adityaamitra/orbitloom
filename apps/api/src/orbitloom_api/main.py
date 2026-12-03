"""FastAPI application factory.

Static-export serving, CSP headers, storage and the blueprint endpoints
(docs/blueprint.md, section 07) are added in later V0.1 steps.
"""

from fastapi import FastAPI

import lifeguard


def create_app() -> FastAPI:
    app = FastAPI(title="Orbitloom API", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "lifeguard": lifeguard.__version__}

    return app


app = create_app()
