#!/usr/bin/python3
import os
import uuid
import json
import jwt
import httpx
from fastapi import FastAPI, Request, Form, Header
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from ldap3 import Server, Connection, SUBTREE
from ldap3.utils.conv import escape_filter_chars
from dotenv import load_dotenv
from typing import Dict, Any, List, Optional
import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import base64
import traceback

load_dotenv()

# --- Config ---
SERVER_NAME = os.getenv('SERVER_NAME', 'auth.awoawo.org')
DISCORD_CLIENT_ID = os.getenv("DISCORD_CLIENT_ID")
DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET")
REDIRECT_URI = os.getenv("REDIRECT_URI")
DISCORD_SCOPE = os.getenv("DISCORD_SCOPE", "identify email")

DEFAULT_HOST = os.getenv("DEFAULT_HOST")
LDAP_SERVER = os.getenv("LDAP_SERVER")
LDAP_BIND_DN = os.getenv("LDAP_BIND_DN")
LDAP_BIND_PASSWORD = os.getenv("LDAP_BIND_PASSWORD")
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN")

# Per‑client group mapping (JSON) – this is the ONLY source of group requirements
CLIENT_GROUP_MAPPING_RAW = os.getenv("CLIENT_GROUP_MAPPING", "{}")
try:
    CLIENT_GROUP_MAPPING: Dict[str, List[str]] = {
        client: [g.strip() for g in groups.split(';') if g.strip()]
        for client, groups in json.loads(CLIENT_GROUP_MAPPING_RAW).items()
    }
except json.JSONDecodeError:
    print("WARNING: CLIENT_GROUP_MAPPING is not valid JSON, using empty mapping.")
    CLIENT_GROUP_MAPPING = {}

CLIENT_OU_MAPPING_FILE = os.getenv("CLIENT_OU_MAPPING_FILE", "client_ou_mapping.json")
PROXY_HOST = os.getenv("PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.getenv("PROXY_PORT", "4180"))
JWT_SECRET = os.getenv("JWT_SECRET", "super-secret-key")

SESSIONS: Dict[str, Dict[str, Any]] = {}
ISSUED_TOKENS: Dict[str, Dict[str, Any]] = {}

app = FastAPI()

# --- Helper: group membership check (unchanged) ---
def is_user_in_allowed_groups(conn: Connection, user_dn: str, user_uid: str, groups_dn_list: List[str]) -> bool:
    """
    Returns True if the user (by DN or uid) is a member of at least one of the given groups.
    Supports groupOfNames (member=user_dn) and posixGroup (memberUid=user_uid).
    """
    if not groups_dn_list:
        print("No groups required, allowing access")
        return True
    
    print(f"Checking if user is in any required group")
    print(f"User DN: {user_dn}")
    print(f"User UID: {user_uid}")
    
    escaped_dn = escape_filter_chars(user_dn)
    escaped_uid = escape_filter_chars(user_uid)
    
    for group_dn in groups_dn_list:
        print(f"\nChecking group: {group_dn}")
        
        # Check groupOfNames (member attribute with full DN)
        try:
            print(f"  Searching: (member={escaped_dn})")
            conn.search(group_dn, f"(member={escaped_dn})", search_scope='BASE', attributes=['member'])
            if conn.entries:
                print(f"  ✅ FOUND! User is a member of {group_dn} (via member attribute)")
                return True
            print(f"  ❌ Not found via member attribute")
        except Exception as e:
            print(f"  Error checking member: {e}")
        
        # Check posixGroup (memberUid attribute with just the UID)
        try:
            print(f"  Searching: (memberUid={escaped_uid})")
            conn.search(group_dn, f"(memberUid={escaped_uid})", search_scope='BASE', attributes=['memberUid'])
            if conn.entries:
                print(f"  ✅ FOUND! User is a member of {group_dn} (via memberUid attribute)")
                return True
            print(f"  ❌ Not found via memberUid attribute")
        except Exception as e:
            print(f"  Error checking memberUid: {e}")
    
    print("\n❌ USER IS NOT IN ANY REQUIRED GROUP")
    return False

# --- Load client OU mapping (unchanged) ---
def load_client_ou_mapping():
    try:
        with open(CLIENT_OU_MAPPING_FILE, 'r') as f:
            return json.load(f)
    except Exception:
        return {}

CLIENT_OU_MAPPING = load_client_ou_mapping()

# --- RSA keys for OIDC (unchanged) ---
def generate_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

try:
    with open("private_key.pem", "rb") as f:
        PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
except FileNotFoundError:
    PRIVATE_KEY = generate_rsa_key()
    with open("private_key.pem", "wb") as f:
        f.write(PRIVATE_KEY.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

PUBLIC_KEY = PRIVATE_KEY.public_key()
PUBLIC_NUMBERS = PUBLIC_KEY.public_numbers()

# --- Internal login page (unchanged) ---
def login_page(session_id: str, ha_redirect_uri: str, ha_state: str):
    discord_url = (
        f"https://discord.com/api/oauth2/authorize"
        f"?client_id={DISCORD_CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&response_type=code"
        f"&scope={DISCORD_SCOPE}"
        f"&state={session_id}"
    )
    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=yes" />
    <title>Login Required</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background: #f5f7fb;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
            margin: 0;
        }}
        .login-card {{
            background: #ffffff;
            border-radius: 1.25rem;
            box-shadow: 0 12px 40px rgba(0, 0, 0, 0.08), 0 4px 12px rgba(0, 0, 0, 0.04);
            padding: 2rem 1.75rem;
            width: 100%;
            max-width: 400px;
        }}
        .login-card h2 {{
            font-size: 1.75rem;
            font-weight: 600;
            color: #1e293b;
            text-align: center;
            margin-bottom: 0.25rem;
        }}
        .login-card .subhead {{
            text-align: center;
            color: #64748b;
            font-size: 0.95rem;
            margin-bottom: 1.75rem;
        }}
        .login-card form {{
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }}
        .login-card input[type="text"],
        .login-card input[type="password"] {{
            width: 100%;
            padding: 0.9rem 1rem;
            font-size: 1.05rem;
            border: 1.5px solid #e2e8f0;
            border-radius: 0.75rem;
            background: #fafbfc;
            transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }}
        .login-card input[type="text"]:focus,
        .login-card input[type="password"]:focus {{
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 0 4px rgba(59, 130, 246, 0.15);
            background: #ffffff;
        }}
        .login-card .btn {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 100%;
            padding: 0.9rem 1.25rem;
            font-size: 1.05rem;
            font-weight: 600;
            border: none;
            border-radius: 0.75rem;
            cursor: pointer;
            transition: background 0.2s ease, transform 0.1s ease;
            text-decoration: none;
            text-align: center;
            min-height: 3.25rem;
        }}
        .login-card .btn:active {{ transform: scale(0.97); }}
        .btn-ldap {{ background: #0f172a; color: #ffffff; }}
        .btn-ldap:hover {{ background: #1e293b; }}
        .btn-discord {{ background: #5865f2; color: #ffffff; margin-top: 0.25rem; }}
        .btn-discord:hover {{ background: #4752c4; }}
        .divider {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin: 0.25rem 0;
            color: #94a3b8;
            font-size: 0.85rem;
            font-weight: 500;
        }}
        .divider::before, .divider::after {{ content: ""; flex: 1; height: 1px; background: #e2e8f0; }}
        @media (max-width: 480px) {{
            body {{ padding: 0.75rem; align-items: flex-start; padding-top: 2rem; }}
            .login-card {{ padding: 1.5rem 1.25rem; }}
            .login-card h2 {{ font-size: 1.5rem; }}
        }}
    </style>
</head>
<body>
    <div class="login-card" role="main">
        <h2 id="login-heading">Welcome back</h2>
        <p class="subhead">Sign in to continue</p>
        <form action="/ldap_login" method="post">
            <input type="hidden" name="session_id" value="{session_id}" />
            <input type="hidden" name="ha_redirect_uri" value="{ha_redirect_uri}" />
            <input type="hidden" name="ha_state" value="{ha_state}" />
            <input type="text" name="username" placeholder="LDAP Username" required autocomplete="username" />
            <input type="password" name="password" placeholder="LDAP Password" required autocomplete="current-password" />
            <button type="submit" class="btn btn-ldap">Login with LDAP</button>
        </form>
        <div class="divider" aria-hidden="true">or</div>
        <a href="{discord_url}" class="btn btn-discord" role="button">Login with Discord</a>
    </div>
</body>
</html>
    """
    return HTMLResponse(html)

# --- OIDC Authorize endpoint (unchanged) ---
@app.get("/openid/authorize")
@app.get("/auth/openid/authorize")
async def openid_authorize(request: Request):
    ha_redirect_uri = request.query_params.get("redirect_uri")
    ha_state = request.query_params.get("state")
    client_id = request.query_params.get("client_id")
    nonce = request.query_params.get("nonce")
    code_challenge = request.query_params.get("code_challenge")
    code_challenge_method = request.query_params.get("code_challenge_method")

    if not ha_redirect_uri or not ha_state or not client_id:
        return JSONResponse({"error": "missing redirect_uri, state, or client_id"}, status_code=400)

    session_id = str(uuid.uuid4())
    SESSIONS[session_id] = {
        "ha_state": ha_state,
        "ha_redirect_uri": ha_redirect_uri,
        "client_id": client_id,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method
    }
    return login_page(session_id, ha_redirect_uri, ha_state)

# --- OIDC metadata (unchanged) ---
@app.get("/.well-known/openid-configuration")
async def auth_well_known_openid_config():
    issuer_root = f"https://{SERVER_NAME}/"
    return {
        "issuer": issuer_root,
        "authorization_endpoint": f"https://{SERVER_NAME}/openid/authorize",
        "token_endpoint": f"https://{SERVER_NAME}/openid/token",
        "userinfo_endpoint": f"https://{SERVER_NAME}/openid/userinfo",
        "jwks_uri": f"https://{SERVER_NAME}/openid/jwks",
        "endpoints": {
            "auth_prefix_authorization": f"https://{SERVER_NAME}/auth/openid/authorize",
            "auth_prefix_token": f"https://{SERVER_NAME}/auth/openid/token",
            "auth_prefix_userinfo": f"https://{SERVER_NAME}/auth/openid/userinfo",
            "auth_prefix_jwks": f"https://{SERVER_NAME}/auth/openid/jwks"
        },
        "end_session_endpoint": f"{issuer_root}openid/end_session",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "claims_supported": ["sub", "preferred_username", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "grant_types_supported": ["authorization_code"]
    }

# --- LDAP Login (modified: NO global fallback) ---
@app.post("/ldap_login")
async def ldap_login(request: Request):
    form = await request.form()
    session_id = form.get("session_id")
    ha_redirect_uri = form.get("ha_redirect_uri")
    ha_state = form.get("ha_state")
    username = form.get("username")
    password = form.get("password")

    if not all([session_id, ha_redirect_uri, ha_state, username, password]):
        return HTMLResponse("<h3>Missing form data</h3>", status_code=400)
    if session_id not in SESSIONS:
        return HTMLResponse("<h3>Invalid session</h3>", status_code=400)

    client_id = SESSIONS[session_id].get("client_id")
    print(f"\n=== LDAP LOGIN for client: {client_id} ===")
    
    # ONLY use per-client mapping – no global fallback
    allowed_groups = CLIENT_GROUP_MAPPING.get(client_id, [])
    print(f"Allowed groups for this client: {allowed_groups}")

    try:
        server = Server(LDAP_SERVER)
        with Connection(server, LDAP_BIND_DN, LDAP_BIND_PASSWORD, auto_bind=True) as conn:
            conn.search(LDAP_BASE_DN, f"(uid={username})", SUBTREE, attributes=["uid", "mail", "cn"])
            if not conn.entries:
                print("❌ User not found in LDAP")
                return HTMLResponse("<h3>LDAP login failed - user not found</h3>", status_code=403)
            
            user_entry = conn.entries[0]
            user_uid = user_entry.uid.value
            wp_username = user_entry.cn.value
            user_email = user_entry.mail.value
            user_dn = user_entry.entry_dn
            
            print(f"✅ Found LDAP user: {user_uid}")
            print(f"   DN: {user_dn}")
            print(f"   Email: {user_email}")

            # --- ENFORCE GROUP MEMBERSHIP ONLY IF GROUPS ARE SPECIFIED FOR THIS CLIENT ---
            if allowed_groups:
                print(f"\n🔍 Checking group membership...")
                if not is_user_in_allowed_groups(conn, user_dn, user_uid, allowed_groups):
                    print("❌ ACCESS DENIED - User not in required groups")
                    # Show actual group names in error
                    return HTMLResponse(f"<h3>Access denied: User not in required LDAP groups: {', '.join(allowed_groups)}</h3>", status_code=403)
                else:
                    print("✅ ACCESS GRANTED - User in required groups")
            else:
                print("⚠️  No groups defined for this client, allowing all LDAP users")
                
    except Exception as e:
        print(f"❌ LDAP login error: {e}\n{traceback.format_exc()}")
        return HTMLResponse(f"<h3>LDAP error: {e}</h3>", status_code=500)

    SESSIONS[session_id]["user_uid"] = user_uid
    SESSIONS[session_id]["wp_username"] = wp_username
    SESSIONS[session_id]["user_email"] = user_email

    redirect_url = f"{ha_redirect_uri}?code={session_id}&state={ha_state}"
    return RedirectResponse(redirect_url, status_code=302)

# --- End session (unchanged) ---
@app.get("/openid/end_session")
async def end_session(request: Request, post_logout_redirect_uri: str = None, id_token_hint: str = None):
    if id_token_hint:
        try:
            decoded = jwt.decode(id_token_hint, PUBLIC_KEY, algorithms=["RS256"], audience=None, options={"verify_aud": False})
            session_id = decoded.get("sub")
            if session_id and session_id in SESSIONS:
                del SESSIONS[session_id]
        except Exception as e:
            print(f"Logout id_token_hint validation failed: {e}")
    redirect_url = post_logout_redirect_uri or f"https://{SERVER_NAME}/"
    return RedirectResponse(redirect_url)

# --- Discord OAuth Callback (modified: NO global fallback) ---
@app.get("/proxy/callback")
async def proxy_callback(code: str = None, state: str = None):
    try:
        if not state or state not in SESSIONS:
            return HTMLResponse("<h3>Invalid session</h3>", status_code=400)

        client_id = SESSIONS[state].get("client_id")
        print(f"\n=== DISCORD CALLBACK for client: {client_id} ===")
        
        # ONLY use per-client mapping – no global fallback
        allowed_groups = CLIENT_GROUP_MAPPING.get(client_id, [])
        print(f"Allowed groups for this client: {allowed_groups}")

        # Discord token exchange
        try:
            async with httpx.AsyncClient() as client:
                r = await client.post(
                    "https://discord.com/api/oauth2/token",
                    data={
                        "client_id": DISCORD_CLIENT_ID,
                        "client_secret": DISCORD_CLIENT_SECRET,
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": REDIRECT_URI
                    },
                    headers={"Content-Type": "application/x-www-form-urlencoded"}
                )
                r.raise_for_status()
                token_data = r.json()
                access_token = token_data.get("access_token")

                r = await client.get(
                    "https://discord.com/api/users/@me",
                    headers={"Authorization": f"Bearer {access_token}"}
                )
                r.raise_for_status()
                user = r.json()
                user_uid = user.get("email") or user.get("id")
                wp_username = user.get("username") or user_uid
                user_email = user.get("email") or ""
                
                print(f"✅ Discord user: {wp_username} ({user_email})")
        except Exception as e:
            print(f"❌ Discord API error: {e}\n{traceback.format_exc()}")
            return HTMLResponse(f"<h3>Discord login failed: {e}</h3>", status_code=500)

        # LDAP lookup by email
        ldap_cn = wp_username
        ldap_user_uid = None
        ldap_user_dn = None
        
        if user_email and LDAP_SERVER and LDAP_BIND_DN and LDAP_BIND_PASSWORD:
            try:
                server = Server(LDAP_SERVER)
                with Connection(server, LDAP_BIND_DN, LDAP_BIND_PASSWORD, auto_bind=True) as conn:
                    conn.search(LDAP_BASE_DN, f"(mail={user_email})", SUBTREE, attributes=["cn", "uid"])
                    if conn.entries:
                        ldap_cn = conn.entries[0].cn.value
                        ldap_user_uid = conn.entries[0].uid.value
                        ldap_user_dn = conn.entries[0].entry_dn
                        print(f"✅ Found LDAP user for {user_email}: {ldap_user_uid}")
                        print(f"   DN: {ldap_user_dn}")
                    else:
                        print(f"❌ No LDAP user found for email: {user_email}")
            except Exception as e:
                print(f"❌ LDAP lookup failed: {e}\n{traceback.format_exc()}")

        # --- ENFORCE GROUP MEMBERSHIP ONLY IF GROUPS ARE SPECIFIED FOR THIS CLIENT ---
        if allowed_groups:
            print(f"\n🔍 Checking group membership...")
            
            if not ldap_user_uid or not ldap_user_dn:
                print("❌ ACCESS DENIED - No LDAP user found for Discord account")
                return HTMLResponse("<h3>Access denied: Discord account not linked to an LDAP user</h3>", status_code=403)
            
            try:
                server = Server(LDAP_SERVER)
                with Connection(server, LDAP_BIND_DN, LDAP_BIND_PASSWORD, auto_bind=True) as conn:
                    if not is_user_in_allowed_groups(conn, ldap_user_dn, ldap_user_uid, allowed_groups):
                        print("❌ ACCESS DENIED - User not in required groups")
                        return HTMLResponse(f"<h3>Access denied: User not in required LDAP groups: {', '.join(allowed_groups)}</h3>", status_code=403)
                    else:
                        print("✅ ACCESS GRANTED - User in required groups")
            except Exception as e:
                print(f"❌ LDAP group check failed: {e}\n{traceback.format_exc()}")
                return HTMLResponse(f"<h3>LDAP group check failed: {e}</h3>", status_code=500)
        else:
            print("⚠️  No groups defined for this client, allowing all users")

        # Store user info in session
        SESSIONS[state]["user_uid"] = ldap_user_uid if ldap_user_uid else wp_username
        SESSIONS[state]["wp_username"] = ldap_cn
        SESSIONS[state]["user_email"] = user_email

        ha_redirect_uri = SESSIONS[state]["ha_redirect_uri"]
        ha_state = SESSIONS[state]["ha_state"]
        if not ha_redirect_uri:
            raise ValueError("ha_redirect_uri is missing from session")

        redirect_url = f"{ha_redirect_uri}?code={state}&state={ha_state}"
        return RedirectResponse(redirect_url)

    except Exception as e:
        print(f"❌ Unhandled error in /proxy/callback: {e}\n{traceback.format_exc()}")
        return HTMLResponse(f"<h3>Internal error: {e}</h3>", status_code=500)

# --- Token endpoint (unchanged) ---
@app.post("/openid/token")
@app.post("/auth/openid/token")
async def token_endpoint(request: Request):
    if request.method == "POST":
        form = await request.form()
        session_id = form.get("code")
    else:
        session_id = request.query_params.get("code")

    if not session_id or session_id not in SESSIONS:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)

    user_info = SESSIONS[session_id]
    user_uid = user_info.get("user_uid")
    wp_username = user_info.get("wp_username")
    user_email = user_info.get("user_email")

    ldap_cn = wp_username
    if user_email and LDAP_SERVER and LDAP_BIND_DN and LDAP_BIND_PASSWORD:
        try:
            server = Server(LDAP_SERVER)
            with Connection(server, LDAP_BIND_DN, LDAP_BIND_PASSWORD, auto_bind=True) as conn:
                conn.search(LDAP_BASE_DN, f"(mail={user_email})", SUBTREE, attributes=["cn"])
                if conn.entries:
                    ldap_cn = conn.entries[0].cn.value
        except Exception as e:
            print(f"LDAP CN lookup failed: {e}")

    access_token = jwt.encode({"sub": user_uid}, JWT_SECRET, algorithm="HS256")
    id_token_payload = {
        "sub": user_uid,
        "preferred_username": ldap_cn,
        "email": user_email,
        "iss": f"https://{SERVER_NAME}/",
        "aud": user_info.get("client_id"),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1),
        "iat": datetime.datetime.utcnow(),
        "nonce": user_info.get("nonce")
    }
    id_token = jwt.encode(id_token_payload, PRIVATE_KEY, algorithm="RS256", headers={"kid": "1"})
    ISSUED_TOKENS[access_token] = user_info

    return JSONResponse({
        "access_token": access_token,
        "id_token": id_token,
        "token_type": "bearer",
        "expires_in": 3600
    })

# --- Userinfo endpoint (unchanged) ---
@app.get("/openid/userinfo")
@app.get("/auth/openid/userinfo")
async def userinfo(request: Request):
    token = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    if not token:
        return JSONResponse({"error": "missing token"}, status_code=401)
    user_info = ISSUED_TOKENS.get(token)
    if not user_info:
        return JSONResponse({"error": "invalid_token"}, status_code=401)
    user_uid = user_info.get("user_uid")
    wp_username = user_info.get("wp_username")
    user_email = user_info.get("user_email")
    username = wp_username if wp_username else user_uid
    return {
        "sub": user_uid,
        "preferred_username": username,
        "email": user_email or user_uid
    }

# --- Logoff (unchanged) ---
@app.get("/logoff")
async def logoff(request: Request):
    redirect_base = f"https://{DEFAULT_HOST}"
    sessions_to_delete = [sid for sid, s in SESSIONS.items()]
    for sid in sessions_to_delete:
        SESSIONS.pop(sid, None)
    tokens_to_delete = [t for t, s in ISSUED_TOKENS.items()]
    for t in tokens_to_delete:
        ISSUED_TOKENS.pop(t, None)
    return RedirectResponse(f"{redirect_base}/")

# --- JWKS endpoint (unchanged) ---
@app.get("/openid/jwks")
@app.get("/auth/openid/jwks")
async def jwks():
    n = base64.urlsafe_b64encode(PUBLIC_NUMBERS.n.to_bytes(256, byteorder='big')).decode().rstrip("=")
    e = base64.urlsafe_b64encode(PUBLIC_NUMBERS.e.to_bytes(4, byteorder='big')).decode().rstrip("=")
    return {"keys": [{"kty": "RSA", "use": "sig", "kid": "1", "n": n, "e": e, "alg": "RS256"}]}

# --- Root (unchanged) ---
@app.get("/")
async def root():
    return {"message": "OIDC Proxy running"}

# --- Run (unchanged) ---
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("oauth_proxy:app", host=PROXY_HOST, port=PROXY_PORT, reload=False)
