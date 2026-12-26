import os
import re
import uuid
import socket
from urllib.parse import urlparse
import httpx

from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from device_binding import make_challenge, verify_challenge, claim_binding, verify_binding

APP_NAME = "ATEO BOT STORE CENTRAL API"
APP_VERSION = "1.1.1-device-candidate"

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "").strip()
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
# OFF by default. Activate only after compatible Android clients and staging tests.
DEVICE_BINDING_ENABLED = os.getenv("ATEO_DEVICE_BINDING_ENABLED", "false").lower() == "true"

app = FastAPI(title=APP_NAME, version=APP_VERSION, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    device_public_key: str | None = None
    device_challenge_id: str | None = None
    device_signature: str | None = None


class AdminCreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    initial_credits: int = Field(default=0, ge=0, le=1000000000)


class AdminAddCreditsRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    amount: int = Field(gt=0, le=1000000000)
    reason: str = Field(min_length=2, max_length=200)


class AdminUserPasswordRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=256)


class AdminDeleteUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)


class SquadReservationRequest(BaseModel):
    client_request_id: uuid.UUID


class SquadStatusRequest(BaseModel):
    reservation_id: uuid.UUID
    status: str = Field(pattern="^(creating|ready|failed|activated)$")
    bots_created: int = Field(ge=0, le=4)
    engine_error: str | None = Field(default=None, max_length=1000)


class PasswordRecoveryRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)


class PasswordUpdateRequest(BaseModel):
    access_token: str = Field(min_length=20, max_length=4096)
    password: str = Field(min_length=8, max_length=256)


def require_config():
    if not SUPABASE_URL or not SUPABASE_ANON_KEY or not SUPABASE_SERVICE_ROLE_KEY:
        raise HTTPException(
            status_code=503,
            detail="Central authentication is not configured"
        )


async def sb_request(method, path, *, admin=False, token=None, params=None, body=None):
    require_config()

    key = SUPABASE_SERVICE_ROLE_KEY if admin else SUPABASE_ANON_KEY

    headers = {
        "apikey": key,
        "Content-Type": "application/json",
    }

    if admin:
        headers["Authorization"] = f"Bearer {SUPABASE_SERVICE_ROLE_KEY}"
    elif token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.request(
                method,
                f"{SUPABASE_URL}{path}",
                headers=headers,
                params=params,
                json=body,
            )
    except httpx.RequestError as exc:
        print(
            f"SUPABASE_CONNECTION_ERROR: {type(exc).__name__}: {str(exc)[:300]}",
            flush=True
        )
        raise HTTPException(
            status_code=502,
            detail="Supabase connection failed"
        )

    if response.status_code >= 400:
        return None, response.status_code

    if response.status_code == 204 or not response.content:
        return {}, response.status_code

    try:
        return response.json(), response.status_code
    except ValueError:
        raise HTTPException(status_code=502, detail="Invalid Supabase response")


async def get_profile_by_username(username):
    data, status = await sb_request(
        "GET",
        "/rest/v1/profiles",
        admin=True,
        params={
            "username": f"eq.{username}",
            "select": "id,username,role,status",
            "limit": "1",
        },
    )

    if status >= 400:
        raise HTTPException(status_code=502, detail="Supabase profile lookup failed")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Invalid Supabase profile response")

    if not data:
        return None

    return data[0]


async def get_profile_by_id(user_id):
    data, status = await sb_request(
        "GET",
        "/rest/v1/profiles",
        admin=True,
        params={
            "id": f"eq.{user_id}",
            "select": "id,username,role,status",
            "limit": "1",
        },
    )

    if status >= 400:
        raise HTTPException(status_code=502, detail="Supabase profile lookup failed")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Invalid Supabase profile response")

    if not data:
        return None

    return data[0]


async def get_auth_email(user_id):
    data, status = await sb_request(
        "GET",
        f"/auth/v1/admin/users/{user_id}",
        admin=True,
    )

    if status >= 400:
        raise HTTPException(status_code=502, detail="Supabase Auth lookup failed")

    if not isinstance(data, dict) or not data.get("email"):
        raise HTTPException(status_code=502, detail="Supabase Auth user has no email")

    return data["email"]


async def get_balance(user_id):
    data, status = await sb_request(
        "GET",
        "/rest/v1/credit_wallets",
        admin=True,
        params={
            "user_id": f"eq.{user_id}",
            "select": "balance",
            "limit": "1",
        },
    )

    if status >= 400:
        raise HTTPException(status_code=502, detail="Supabase wallet lookup failed")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Invalid Supabase wallet response")

    if not data:
        raise HTTPException(status_code=500, detail="User wallet does not exist")

    try:
        return int(data[0]["balance"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=502, detail="Invalid wallet balance")


async def authenticate_bearer(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")

    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Invalid session")

    data, status = await sb_request(
        "GET",
        "/auth/v1/user",
        token=token,
    )

    if status >= 400 or not isinstance(data, dict) or not data.get("id"):
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    profile = await get_profile_by_id(data["id"])

    if not profile:
        raise HTTPException(status_code=403, detail="Account profile not found")

    if profile.get("status") != "active":
        raise HTTPException(status_code=403, detail="Account suspended")

    return token, data, profile


async def require_admin(authorization):
    token, auth_user, profile = await authenticate_bearer(authorization)

    if profile.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")

    return token, auth_user, profile


async def require_user(authorization):
    token, auth_user, profile = await authenticate_bearer(authorization)

    if profile.get("role") != "user":
        raise HTTPException(status_code=403, detail="User access required")

    return token, auth_user, profile


def normalize_username(value):
    username = value.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,64}", username):
        raise HTTPException(status_code=400, detail="Invalid username")

    return username


async def admin_add_credits_rpc(user_id, amount, reason, actor_id):
    data, status = await sb_request(
        "POST",
        "/rest/v1/rpc/admin_add_credits",
        admin=True,
        body={
            "p_user_id": user_id,
            "p_amount": amount,
            "p_reason": reason,
            "p_actor_id": actor_id,
        },
    )

    if status >= 400:
        raise HTTPException(
            status_code=409 if status < 500 else 502,
            detail="Credit operation failed"
        )

    try:
        return int(data)
    except (TypeError, ValueError):
        raise HTTPException(status_code=502, detail="Invalid credit operation response")


async def delete_auth_user_safely(user_id):
    try:
        data, status = await sb_request(
            "DELETE",
            f"/auth/v1/admin/users/{user_id}",
            admin=True,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Could not delete user from authentication service",
        ) from exc

    if status >= 400:
        raise HTTPException(
            status_code=502,
            detail="Authentication service rejected user deletion",
        )

    return True


@app.get("/")
async def root():
    return {
        "ok": True,
        "service": APP_NAME,
        "version": APP_VERSION,
    }




@app.get("/health/supabase-dns")
async def supabase_dns_check():
    host = urlparse(SUPABASE_URL).hostname if SUPABASE_URL else None

    if not host:
        return {"ok": False, "error": "SUPABASE_URL missing or invalid"}

    try:
        results = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in results})
        return {"ok": True, "host": host, "addresses": addresses}
    except OSError as exc:
        print(f"SUPABASE_DNS_DIAGNOSTIC_ERROR: {type(exc).__name__}: {str(exc)[:200]}", flush=True)
        return {"ok": False, "host": host, "error": type(exc).__name__}


@app.get("/health")
async def health():
    return {"ok": True, "service": APP_NAME}


@app.get("/api/device/status")
async def device_binding_status():
    return {"ok": True, "enabled": DEVICE_BINDING_ENABLED, "protocol": "ATEO-DEVICE-V1"}


@app.get("/api/device/challenge")
async def device_challenge():
    if not DEVICE_BINDING_ENABLED:
        raise HTTPException(status_code=503,detail="Device binding not enabled")
    return await make_challenge(sb_request)


@app.middleware("http")
async def device_proof_middleware(request: Request, call_next):
    if DEVICE_BINDING_ENABLED and (
        request.url.path.startswith("/api/user/") or
        request.url.path in ("/api/auth/me","/api/auth/logout")
    ):
        try:
            _, actor, profile = await authenticate_bearer(request.headers.get("authorization"))
            if profile.get("role") == "user":
                key=request.headers.get("x-ateo-device-key")
                challenge=request.headers.get("x-ateo-device-challenge")
                signature=request.headers.get("x-ateo-device-signature")
                if not all((key,challenge,signature)):
                    raise HTTPException(403,detail="Device proof required")
                await verify_binding(sb_request,actor["id"],key)
                await verify_challenge(sb_request,challenge,key,signature)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code,content={"ok":False,"detail":exc.detail})
        except Exception:
            return JSONResponse(status_code=503,content={"ok":False,"detail":"Device verification unavailable"})
    return await call_next(request)


@app.post("/api/auth/login")
async def login(payload: LoginRequest):
    username = payload.username.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,64}", username):
        raise HTTPException(status_code=400, detail="Invalid username")

    profile = await get_profile_by_username(username)

    if not profile:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if profile.get("status") != "active":
        raise HTTPException(status_code=403, detail="Account suspended")

    email = await get_auth_email(profile["id"])

    if not email:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    data, status = await sb_request(
        "POST",
        "/auth/v1/token?grant_type=password",
        body={
            "email": email,
            "password": payload.password,
        },
    )

    if status >= 400 or not isinstance(data, dict) or not data.get("access_token"):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if DEVICE_BINDING_ENABLED and profile.get("role") == "user":
        if not all((payload.device_public_key,payload.device_challenge_id,payload.device_signature)):
            raise HTTPException(status_code=403,detail="Device proof required")
        await verify_challenge(sb_request,payload.device_challenge_id,
                               payload.device_public_key,payload.device_signature)
        await claim_binding(sb_request,profile["id"],payload.device_public_key)

    balance = await get_balance(profile["id"])

    return {
        "ok": True,
        "access_token": data["access_token"],
        "refresh_token": data.get("refresh_token"),
        "token_type": data.get("token_type", "bearer"),
        "expires_in": data.get("expires_in"),
        "username": profile["username"],
        "role": profile["role"],
        "is_admin": profile["role"] == "admin",
        "credits": balance,
    }


@app.get("/api/auth/me")
async def me(authorization: str = Header(default=None)):
    token, auth_user, profile = await authenticate_bearer(authorization)
    balance = await get_balance(auth_user["id"])

    return {
        "ok": True,
        "username": profile["username"],
        "role": profile["role"],
        "is_admin": profile["role"] == "admin",
        "status": profile["status"],
        "credits": balance,
    }


@app.post("/api/auth/logout")
async def logout(authorization: str = Header(default=None)):
    token, auth_user, profile = await authenticate_bearer(authorization)

    await sb_request(
        "POST",
        "/auth/v1/logout",
        token=token,
    )

    return {"ok": True}


@app.get("/api/admin/users")
async def admin_list_users(authorization: str = Header(default=None)):
    token, auth_user, admin_profile = await require_admin(authorization)

    profiles, status = await sb_request(
        "GET",
        "/rest/v1/profiles",
        admin=True,
        params={
            "select": "id,username,role,status",
            "role": "eq.user",
            "order": "username.asc",
        },
    )

    if status >= 400 or not isinstance(profiles, list):
        raise HTTPException(status_code=502, detail="Could not load users")

    wallets, wallet_status = await sb_request(
        "GET",
        "/rest/v1/credit_wallets",
        admin=True,
        params={"select": "user_id,balance"},
    )

    if wallet_status >= 400 or not isinstance(wallets, list):
        raise HTTPException(status_code=502, detail="Could not load user balances")

    balances = {
        str(w.get("user_id")): int(w.get("balance") or 0)
        for w in wallets
    }

    users = [
        {
            "username": profile.get("username"),
            "credits": balances.get(str(profile.get("id")), 0),
            "status": profile.get("status"),
            "role": profile.get("role"),
            "guilds": [],
        }
        for profile in profiles
        if profile.get("username")
    ]

    return {"ok": True, "users": users}


@app.post("/api/admin/users/password")
async def admin_update_user_password(
    payload: AdminUserPasswordRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, admin_profile = await require_admin(authorization)

    username = normalize_username(payload.username)
    profile = await get_profile_by_username(username)

    if not profile or profile.get("role") != "user":
        raise HTTPException(status_code=404, detail="User not found")

    result, status = await sb_request(
        "PUT",
        f"/auth/v1/admin/users/{profile['id']}",
        admin=True,
        body={"password": payload.password},
    )

    if status >= 400:
        raise HTTPException(status_code=502, detail="Password update failed")

    return {"ok": True, "username": username}


@app.post("/api/admin/users/delete")
async def admin_delete_user(
    payload: AdminDeleteUserRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, admin_profile = await require_admin(authorization)

    username = normalize_username(payload.username)
    profile = await get_profile_by_username(username)

    if not profile or profile.get("role") != "user":
        raise HTTPException(status_code=404, detail="User not found")

    await delete_auth_user_safely(profile["id"])

    return {"ok": True, "username": username}


@app.post("/api/admin/users/create")
async def admin_create_user(
    payload: AdminCreateUserRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, admin_profile = await require_admin(authorization)

    username = normalize_username(payload.username)

    existing = await get_profile_by_username(username)
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")

    # Correo técnico aleatorio: no se entrega ni se muestra al cliente.
    internal_email = f"u{uuid.uuid4().hex}@users.ateobotstore.invalid"

    created, status = await sb_request(
        "POST",
        "/auth/v1/admin/users",
        admin=True,
        body={
            "email": internal_email,
            "password": payload.password,
            "email_confirm": True,
            "user_metadata": {"username": username},
        },
    )

    if status >= 400:
        raise HTTPException(
            status_code=409 if status < 500 else 502,
            detail="Could not create account; verify username and password requirements"
        )

    if not isinstance(created, dict):
        raise HTTPException(status_code=502, detail="Invalid account creation response")

    created_user = created.get("user") if isinstance(created.get("user"), dict) else created
    user_id = created_user.get("id") if isinstance(created_user, dict) else None

    if not user_id:
        raise HTTPException(status_code=502, detail="Created account has no user ID")

    profile = await get_profile_by_id(user_id)

    if not profile or profile.get("username") != username:
        await delete_auth_user_safely(user_id)
        raise HTTPException(
            status_code=502,
            detail="Account profile was not created correctly"
        )

    balance = 0

    if payload.initial_credits > 0:
        try:
            balance = await admin_add_credits_rpc(
                user_id,
                payload.initial_credits,
                "Asignación inicial",
                auth_user["id"],
            )
        except HTTPException:
            await delete_auth_user_safely(user_id)
            raise

    return {
        "ok": True,
        "user_id": user_id,
        "username": username,
        "role": "user",
        "status": "active",
        "credits": balance,
    }


@app.post("/api/admin/credits/add")
async def admin_add_user_credits(
    payload: AdminAddCreditsRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, admin_profile = await require_admin(authorization)

    username = normalize_username(payload.username)
    profile = await get_profile_by_username(username)

    if not profile:
        raise HTTPException(status_code=404, detail="User not found")

    balance = await admin_add_credits_rpc(
        profile["id"],
        payload.amount,
        payload.reason.strip(),
        auth_user["id"],
    )

    return {
        "ok": True,
        "username": profile["username"],
        "added": payload.amount,
        "credits": balance,
    }



async def rpc_call(name, body):
    data, status = await sb_request(
        "POST",
        f"/rest/v1/rpc/{name}",
        admin=True,
        body=body,
    )

    if status >= 400:
        raise HTTPException(
            status_code=409 if status < 500 else 502,
            detail=f"Central operation failed: {name}",
        )

    return data


@app.post("/api/user/squads/reserve")
async def user_reserve_squad(
    payload: SquadReservationRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, profile = await require_user(authorization)

    reservation_id = await rpc_call(
        "create_squad_reservation",
        {
            "p_user_id": auth_user["id"],
            "p_client_request_id": str(payload.client_request_id),
        },
    )

    if not reservation_id:
        raise HTTPException(status_code=502, detail="Reservation RPC returned no ID")

    rows, status = await sb_request(
        "GET",
        "/rest/v1/squad_reservations",
        admin=True,
        params={
            "id": f"eq.{reservation_id}",
            "user_id": f"eq.{auth_user['id']}",
            "select": "id,user_id,credits_charged,status,bots_created,engine_error,created_at,updated_at",
            "limit": "1",
        },
    )

    if status >= 400 or not isinstance(rows, list) or not rows:
        raise HTTPException(status_code=502, detail="Reservation could not be read back")

    return {
        "ok": True,
        "reservation": rows[0],
        "credits": await get_balance(auth_user["id"]),
    }


@app.post("/api/user/squads/status")
async def user_update_squad_status(
    payload: SquadStatusRequest,
    authorization: str = Header(default=None),
):
    token, auth_user, profile = await require_user(authorization)

    result = await rpc_call(
        "update_squad_reservation_status",
        {
            "p_user_id": auth_user["id"],
            "p_reservation_id": str(payload.reservation_id),
            "p_new_status": payload.status,
            "p_bots_created": payload.bots_created,
            "p_engine_error": payload.engine_error,
        },
    )

    if not isinstance(result, dict) or result.get("ok") is not True:
        raise HTTPException(status_code=502, detail="Invalid reservation status response")

    return {
        "ok": True,
        "reservation": result,
        "credits": await get_balance(auth_user["id"]),
    }


@app.get("/api/user/squads")
async def user_list_squads(authorization: str = Header(default=None)):
    token, auth_user, profile = await require_user(authorization)

    rows, status = await sb_request(
        "GET",
        "/rest/v1/squad_reservations",
        admin=True,
        params={
            "user_id": f"eq.{auth_user['id']}",
            "select": "id,credits_charged,status,bots_created,engine_error,created_at,updated_at",
            "order": "created_at.desc",
            "limit": "100",
        },
    )

    if status >= 400 or not isinstance(rows, list):
        raise HTTPException(status_code=502, detail="Could not load squad reservations")

    return {"ok": True, "squads": rows}


RESET_PASSWORD_URL = "https://ateo-central-backend.onrender.com/reset-password"

RESET_PASSWORD_HTML = """
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ATEO BOT STORE - Recuperar contraseña</title>
<style>
body{margin:0;background:#10131b;color:#f4f5f7;font-family:Arial,sans-serif;display:grid;place-items:center;min-height:100vh;padding:18px;box-sizing:border-box}
main{width:100%;max-width:390px;background:#1b202b;padding:26px;border-radius:16px;box-sizing:border-box}
h2{margin-top:0}p{color:#b9c0cc;line-height:1.5}
input,button{width:100%;box-sizing:border-box;padding:14px;margin-top:12px;border-radius:9px;font-size:15px}
input{background:#10131b;border:1px solid #424958;color:white}
button{background:#e4e8ef;color:#111722;border:0;font-weight:bold}
#msg{font-size:14px;overflow-wrap:anywhere}
</style>
</head>
<body>
<main>
<h2>ATEO BOT STORE</h2>
<p id="description">Solicita un enlace para recuperar tu contraseña.</p>

<form id="requestForm">
<input id="email" type="email" placeholder="Correo electrónico" required>
<button type="submit">Enviar recuperación</button>
</form>

<form id="updateForm" hidden>
<input id="password" type="password" minlength="8" maxlength="256" placeholder="Nueva contraseña" required>
<input id="confirm" type="password" minlength="8" maxlength="256" placeholder="Confirmar contraseña" required>
<button type="submit">Guardar contraseña</button>
</form>

<p id="msg" role="status"></p>
</main>
<script>
const requestForm=document.getElementById("requestForm");
const updateForm=document.getElementById("updateForm");
const description=document.getElementById("description");
const msg=document.getElementById("msg");
const params=new URLSearchParams(location.hash.substring(1));
const token=params.get("access_token");
const type=params.get("type");

if(token && type==="recovery"){
 requestForm.hidden=true;
 updateForm.hidden=false;
 description.textContent="Introduce tu nueva contraseña.";
}else if(location.hash){
 requestForm.hidden=true;
 description.textContent="El enlace no es válido o ha vencido. Solicita uno nuevo.";
}

requestForm.addEventListener("submit",async e=>{
 e.preventDefault();
 msg.textContent="Enviando solicitud...";
 try{
  const r=await fetch("/api/auth/password/recovery",{
   method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({email:document.getElementById("email").value})
  });
  const d=await r.json();
  if(!r.ok) throw new Error(d.detail||"No se pudo procesar la solicitud.");
  msg.textContent="Si el correo pertenece a una cuenta, recibirás un enlace de recuperación. Revisa también Spam.";
 }catch(err){msg.textContent=err.message;}
});

updateForm.addEventListener("submit",async e=>{
 e.preventDefault();
 const password=document.getElementById("password").value;
 const confirm=document.getElementById("confirm").value;
 if(password!==confirm){msg.textContent="Las contraseñas no coinciden.";return;}
 if(!token || type!=="recovery"){msg.textContent="Enlace de recuperación inválido.";return;}
 msg.textContent="Actualizando contraseña...";
 try{
  const r=await fetch("/api/auth/password/update",{
   method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({access_token:token,password})
  });
  const d=await r.json();
  if(!r.ok) throw new Error(d.detail||"No se pudo actualizar la contraseña.");
  history.replaceState(null,"",location.pathname);
  updateForm.hidden=true;
  description.textContent="Contraseña actualizada correctamente.";
  msg.textContent="Ya puedes iniciar sesión con tu nueva contraseña.";
 }catch(err){msg.textContent=err.message;}
});
</script>
</body>
</html>
"""


@app.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page():
    return HTMLResponse(RESET_PASSWORD_HTML)


@app.post("/api/auth/password/recovery")
async def request_password_recovery(payload: PasswordRecoveryRequest):
    email = payload.email.strip().lower()

    data, status = await sb_request(
        "POST",
        "/auth/v1/recover",
        params={"redirect_to": RESET_PASSWORD_URL},
        body={"email": email},
    )

    if status >= 400:
        raise HTTPException(
            status_code=429 if status == 429 else 502,
            detail="Could not send recovery request"
        )

    return {
        "ok": True,
        "message": "If the account exists, a recovery email will be sent."
    }


@app.post("/api/auth/password/update")
async def update_recovered_password(payload: PasswordUpdateRequest):
    if DEVICE_BINDING_ENABLED:
        # The public recovery page has no access to an Android Keystore proof.
        # Fail closed rather than permit password changes from an unbound phone.
        raise HTTPException(status_code=403, detail="Device-bound accounts require an authorized administrator for password recovery")
    data, status = await sb_request(
        "PUT",
        "/auth/v1/user",
        token=payload.access_token,
        body={"password": payload.password},
    )

    if status >= 400:
        raise HTTPException(
            status_code=400,
            detail="Recovery link is invalid or expired"
        )

    return {"ok": True}
