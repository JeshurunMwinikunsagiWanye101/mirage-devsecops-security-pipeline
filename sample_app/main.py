"""Sample FastAPI application used as the pipeline's workload.

Deliberately small and boring: it exists so the security pipeline has a real
application to lint, test, scan, containerise, and deploy. It follows secure
defaults (strict input validation, security headers, no debug endpoints, no
secrets in code) so the pipeline's *positive* path is meaningful.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from . import __version__

APP_NAME = os.environ.get("APP_NAME", "mirage-sample-app")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach conservative security headers to every response."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response


class ItemIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    quantity: int = Field(ge=0, le=1_000_000)


class Item(ItemIn):
    id: int


app = FastAPI(title=APP_NAME, version=__version__)
app.add_middleware(SecurityHeadersMiddleware)

_items: dict[int, Item] = {}
_next_id = 1


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "app": APP_NAME, "version": __version__}


@app.get("/items", response_model=list[Item])
def list_items() -> list[Item]:
    return sorted(_items.values(), key=lambda item: item.id)


@app.post("/items", response_model=Item, status_code=201)
def create_item(payload: ItemIn) -> Item:
    global _next_id
    item = Item(id=_next_id, **payload.model_dump())
    _items[item.id] = item
    _next_id += 1
    return item


@app.get("/items/{item_id}", response_model=Item)
def get_item(item_id: int) -> Item:
    item = _items.get(item_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Item not found")
    return item


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Never leak stack traces or internals in API responses."""
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})
