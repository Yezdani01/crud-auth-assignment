import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from auth_routes import router
from provider import provider_available

logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(_app):
    if await provider_available():
        logger.info("Server running and connected to Supabase Auth.")
    else:
        logger.warning("Supabase Auth health check unavailable. See README for setup.")
    yield

app = FastAPI(
    title="Authentication API",
    version="1.0",
    lifespan=lifespan,
    description="Sign up and sign in with Supabase, then authorize protected endpoints with a bearer token.",
    responses={400: {"description": "Invalid request"}, "4XX": {"description": "Request rejected"}},
)
app.include_router(router)


@app.exception_handler(HTTPException)
def http_error(_request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code, content={"error": exc.detail}, headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
def invalid_request(_request: Request, exc: RequestValidationError):
    first = exc.errors()[0]
    field = ".".join(str(part) for part in first["loc"])
    return JSONResponse(status_code=400, content={"error": f"{field}: {first['msg']}"})


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8000")))
