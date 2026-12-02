from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, HTTPException, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator
from supabase_auth.errors import AuthApiError, AuthError

from provider import auth_client

router = APIRouter()


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=1024)

    @field_validator("password")
    @classmethod
    def non_blank_password(cls, password: SecretStr) -> SecretStr:
        if not password.get_secret_value().strip():
            raise ValueError("must contain at least one non-whitespace character")
        return password

    def for_supabase(self):
        return {"email": self.email, "password": self.password.get_secret_value()}


class Profile(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str | None
    created_at: datetime


class SignupResult(BaseModel):
    user: Profile


class Tokens(BaseModel):
    access_token: str
    refresh_token: str


def unauthorized(message: str) -> HTTPException:
    return HTTPException(401, message, headers={"WWW-Authenticate": "Bearer"})


@contextmanager
def provider_call(on_rejection):
    try:
        yield
    except AuthApiError as exc:
        if exc.status == 429:
            raise HTTPException(429, "Too many authentication requests. Try again later.") from None
        if 400 <= exc.status < 500:
            raise on_rejection(exc) from None
        raise HTTPException(503, "Supabase Auth is temporarily unavailable.") from None
    except (AuthError, httpx.RequestError):
        raise HTTPException(503, "Supabase Auth is temporarily unavailable.") from None


def signup_rejected(exc):
    if exc.code in {"user_already_exists", "email_exists"}:
        return HTTPException(409, "An account already exists for this email.")
    return HTTPException(400, "Supabase rejected signup. Check the email and password requirements.")


@router.post("/auth/signup", status_code=201, response_model=SignupResult, tags=["Authentication"])
def signup(body: Credentials, response: Response):
    with provider_call(signup_rejected), auth_client() as client:
        result = client.sign_up(body.for_supabase())
    if result.user is None:
        raise HTTPException(502, "Supabase did not return a user.")
    response.headers["Cache-Control"] = "no-store"
    return SignupResult(user=Profile.model_validate(result.user))


@router.post("/auth/login", response_model=Tokens, tags=["Authentication"])
def login(body: Credentials, response: Response):
    with provider_call(lambda _: unauthorized("Invalid login credentials")), auth_client() as client:
        result = client.sign_in_with_password(body.for_supabase())
    if result.session is None:
        raise unauthorized("Invalid login credentials")
    response.headers["Cache-Control"] = "no-store"
    return Tokens(
        access_token=result.session.access_token,
        refresh_token=result.session.refresh_token,
    )


bearer_scheme = HTTPBearer(scheme_name="SupabaseBearer", bearerFormat="JWT", auto_error=False)


def bearer_token(credentials: HTTPAuthorizationCredentials | None):
    parts = credentials.credentials.split() if credentials else []
    if len(parts) != 1:
        raise unauthorized("Access token required")
    return parts[0]


@router.get("/public/info", tags=["Public"])
def public_info():
    return {"message": "Welcome stranger! This info is public."}


def verify_user(token: str) -> Profile:
    with provider_call(lambda _: unauthorized("Invalid or expired token")), auth_client() as client:
        result = client.get_user(token)
    if result is None or result.user is None:
        raise unauthorized("Invalid or expired token")
    return Profile.model_validate(result.user)


@dataclass(frozen=True)
class SessionUser:
    user: Profile
    access_token: str


def require_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)],
):
    token = bearer_token(credentials)
    return SessionUser(user=verify_user(token), access_token=token)


@router.get("/protected/profile", response_model=Profile, tags=["Protected"])
def profile(response: Response, session: SessionUser = Depends(require_user)):
    response.headers["Cache-Control"] = "no-store"
    return session.user


@router.get("/protected/dashboard", tags=["Protected"])
def dashboard(response: Response, session: SessionUser = Depends(require_user)):
    response.headers["Cache-Control"] = "no-store"
    return {"message": "Welcome to your dashboard.", "user_id": session.user.id}


@router.post("/auth/logout", status_code=204, tags=["Authentication"])
def logout(session: SessionUser = Depends(require_user)):
    with provider_call(lambda _: unauthorized("Invalid or expired token")), auth_client() as client:
        client.admin.sign_out(session.access_token, scope="local")
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
