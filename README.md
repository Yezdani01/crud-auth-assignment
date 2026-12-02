# Authentication API

A Python FastAPI service for signup, login, and logout using Supabase Auth. Public information is available without a session. A shared FastAPI dependency verifies access tokens with Supabase before returning private profile or dashboard data.

## Set up

Create a Supabase project with the Email provider enabled. Find the project URL and its publishable key or legacy anon key. [Supabase API keys](https://supabase.com/docs/guides/api/api-keys)

Use Python 3.11 or newer:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp -n .env.example .env
```

Fill in the local `.env`:

| Variable | Value |
| --- | --- |
| `SUPABASE_URL` | Your Supabase project URL |
| `SUPABASE_KEY` | Your publishable or legacy anon key |
| `PORT` | Local API port, default `8000` |

Use the public-facing project key. Admin and service-role keys are rejected by the application. With email confirmation enabled, confirm the signup email before logging in. The testing environment used a disposable local Supabase Auth service configured to auto-confirm test accounts. [Supabase password authentication](https://supabase.com/docs/guides/auth/passwords)

Start the server:

```sh
python main.py
```

Open [Swagger UI](http://127.0.0.1:8000/docs) or [the public info route](http://127.0.0.1:8000/public/info).

## Endpoints

| Method | Path | Bearer token | Success response |
| --- | --- | --- | --- |
| GET | `/health` | No | `200` with server status |
| GET | `/public/info` | No | `200` with a public message |
| POST | `/auth/signup` | No | `201` with the new user's ID, email, and creation time |
| POST | `/auth/login` | No | `200` with an access token and refresh token |
| GET | `/protected/profile` | Yes | `200` with the signed-in user's profile |
| GET | `/protected/dashboard` | Yes | `200` with the signed-in user's dashboard greeting |
| POST | `/auth/logout` | Yes | `204` with an empty response |

Signup and login accept `{"email":"you@example.com","password":"your-password"}`. Invalid request bodies return `400`. Incorrect login credentials and missing, malformed, expired, or invalid access tokens return `401`.

## Try it in Swagger

1. Use **Try it out** on `POST /auth/signup` with an email you control.
2. Confirm the email if your project requires it. Run `POST /auth/login` and copy the `access_token`.
3. Click **Authorize**, paste the raw access token, and execute `GET /protected/profile` and `GET /protected/dashboard`.
4. Execute `POST /auth/logout` and clear the token from Swagger's authorization dialog.

Logout ends the current Supabase session and revokes its refresh token. Discard both tokens after signing out because an issued access JWT can remain usable until its expiration. [Supabase sign-out behavior](https://supabase.com/docs/reference/python/auth-signout)

![Swagger UI showing the public and bearer-protected endpoints](docs/swagger-ui.png)

## Verification

The curl and Swagger flows were tested against a running local Supabase Auth service. Curl also checked invalid request bodies, missing headers, incorrect credentials, tampered and expired JWTs, two distinct user identities, and refresh-token revocation after logout. The screenshot was taken before entering credentials.
