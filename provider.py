import os
from base64 import urlsafe_b64decode
from contextlib import contextmanager
from json import loads
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from fastapi import HTTPException
from supabase import ClientOptions, create_client

load_dotenv(Path(__file__).resolve().with_name(".env"))


def privileged_key(key: str) -> bool:
    if key.startswith("sb_secret_"):
        return True
    parts = key.split(".")
    if len(parts) != 3:
        return False
    try:
        payload = loads(urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return isinstance(payload, dict) and payload.get("role") == "service_role"
    except ValueError:
        return False


def settings() -> tuple[str, str]:
    url = os.environ.get("SUPABASE_URL", "").strip()
    key = os.environ.get("SUPABASE_KEY", "").strip()
    try:
        parsed = urlsplit(url)
        valid_url = (
            parsed.hostname
            and (parsed.port is None or parsed.port > 0)
            and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
            and parsed.path in ("", "/")
            and (
                parsed.scheme == "https"
                or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"})
            )
        )
    except ValueError:
        valid_url = False
    if not valid_url or not key or privileged_key(key):
        raise HTTPException(503, "Configure a Supabase URL and publishable or anon key.")
    return url.rstrip("/"), key


async def provider_available() -> bool:
    try:
        url, key = settings()
        async with httpx.AsyncClient(timeout=3.0, trust_env=False) as transport:
            reply = await transport.get(f"{url}/auth/v1/health", headers={"apikey": key})
            return reply.status_code == 200
    except (HTTPException, httpx.RequestError, httpx.InvalidURL):
        return False


@contextmanager
def auth_client():
    url, key = settings()
    with httpx.Client(timeout=8.0, trust_env=False) as transport:
        client = create_client(url, key, options=ClientOptions(
            auto_refresh_token=False, persist_session=False, httpx_client=transport,
        ))
        yield client.auth
