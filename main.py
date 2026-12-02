import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from auth_routes import router

app = FastAPI(
    title="Authentication API",
    version="1.0",
    description="Sign up and sign in with Supabase, then authorize protected endpoints with a bearer token.",
    responses={400: {"description": "Invalid request"}},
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
