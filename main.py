import asyncio
import base64
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import time
from collections import defaultdict, deque
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import APIRouter, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from PIL import Image

DATA = Path(os.environ.get("DATA_DIR", "data"))
SKINS = DATA / "skins"
for folder in (DATA, SKINS):
    folder.mkdir(parents=True, exist_ok=True)

MAX_PNG_BYTES = 256 * 1024
MAX_TOKENS_PER_ACCOUNT = 10
AUTH_ATTEMPTS = 10
AUTH_WINDOW_SECONDS = 600
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,16}")
TEXTURE_RE = re.compile(r"[0-9a-f]{64}\.png")
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}

app = FastAPI(title="ZetLauncher Skin Server")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def read_players() -> dict:
    file = DATA / "players.json"
    if not file.exists():
        return {}
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_players() -> None:
    tmp = DATA / "players.json.tmp"
    tmp.write_text(json.dumps(PLAYERS, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(DATA / "players.json")


def prune_textures() -> None:
    used = {p["skin"] for p in PLAYERS.values() if p.get("skin")}
    for file in SKINS.glob("*.png"):
        if file.stem not in used:
            file.unlink(missing_ok=True)


def purge_legacy() -> tuple[dict, bool]:
    stored = read_players()
    kept = {key: player for key, player in stored.items() if player.get("pw_hash") and player.get("salt")}
    (DATA / "catalog.json").unlink(missing_ok=True)
    shutil.rmtree(DATA / "previews", ignore_errors=True)
    return kept, len(kept) != len(stored)


PLAYERS, PURGED = purge_legacy()
if PURGED:
    save_players()
prune_textures()


def load_key() -> rsa.RSAPrivateKey:
    file = DATA / "key.pem"
    if file.exists():
        return serialization.load_pem_private_key(file.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return key


KEY = load_key()
PUBLIC_PEM = KEY.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sign(value: str) -> str:
    signature = KEY.sign(value.encode("utf-8"), padding.PKCS1v15(), hashes.SHA1())
    return base64.b64encode(signature).decode()


def offline_uuid(username: str) -> str:
    digest = bytearray(hashlib.md5(f"OfflinePlayer:{username}".encode("utf-8")).digest())
    digest[6] = (digest[6] & 0x0F) | 0x30
    digest[8] = (digest[8] & 0x3F) | 0x80
    return digest.hex()


def request_host(request: Request) -> str:
    return request.headers.get("x-forwarded-host", request.headers.get("host", "localhost"))


def public_base(request: Request) -> str:
    configured = os.environ.get("PUBLIC_URL", "").rstrip("/")
    if configured:
        return configured
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
    return f"{scheme}://{request_host(request)}"


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, **SCRYPT)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


ATTEMPTS: dict = defaultdict(deque)


def limit_attempts(request: Request) -> None:
    now = time.time()
    attempts = ATTEMPTS[request.client.host if request.client else "unknown"]
    while attempts and now - attempts[0] > AUTH_WINDOW_SECONDS:
        attempts.popleft()
    if len(attempts) >= AUTH_ATTEMPTS:
        raise HTTPException(429, "too_many_requests")
    attempts.append(now)


def check_credentials_format(username: str, password: str) -> None:
    if not USERNAME_RE.fullmatch(username or ""):
        raise HTTPException(400, "bad_username")
    if not 6 <= len(password or "") <= 64:
        raise HTTPException(400, "bad_password")


def issue_token(player: dict) -> str:
    token = secrets.token_hex(32)
    player["tokens"] = (player.get("tokens", []) + [hash_token(token)])[-MAX_TOKENS_PER_ACCOUNT:]
    return token


def authenticate(username: str, token: str) -> dict:
    player = PLAYERS.get((username or "").lower())
    if player is None or len(token or "") < 32:
        raise HTTPException(401, "bad_token")
    digest = hash_token(token)
    if not any(secrets.compare_digest(digest, stored) for stored in player.get("tokens", [])):
        raise HTTPException(401, "bad_token")
    return player


def validate_skin(data: bytes) -> None:
    if len(data) > MAX_PNG_BYTES:
        raise HTTPException(400, "file_too_big")
    try:
        image = Image.open(io.BytesIO(data))
        if image.format != "PNG":
            raise ValueError("not a png")
        width, height = image.size
    except Exception:
        raise HTTPException(400, "bad_png")
    if width not in (64, 128, 256) or height not in (width, width // 2):
        raise HTTPException(400, "bad_size")
    try:
        image.load()
    except Exception:
        raise HTTPException(400, "bad_png")


def store_skin(data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    file = SKINS / f"{digest}.png"
    if not file.exists():
        file.write_bytes(data)
    return digest


yggdrasil = APIRouter(prefix="/api/yggdrasil")


@yggdrasil.get("")
@yggdrasil.get("/")
async def yggdrasil_meta(request: Request):
    host = request_host(request).split(":")[0]
    return {
        "meta": {
            "serverName": "ZetLauncher Skins",
            "implementationName": "ZetYggdrasil",
            "implementationVersion": "3.0.0",
            "feature.no_mojang_namespace": True,
        },
        "skinDomains": [host, ".railway.app"],
        "signaturePublickey": PUBLIC_PEM,
    }


@yggdrasil.get("/sessionserver/session/minecraft/profile/{player_uuid}")
async def yggdrasil_profile(player_uuid: str, request: Request, unsigned: bool = True):
    clean = player_uuid.replace("-", "").lower()
    player = next((p for p in PLAYERS.values() if p["uuid"] == clean), None)
    if player is None:
        return Response(status_code=204)

    textures = {}
    if player.get("skin") and (SKINS / f"{player['skin']}.png").exists():
        skin = {"url": f"{public_base(request)}/textures/{player['skin']}.png"}
        if player.get("slim"):
            skin["metadata"] = {"model": "slim"}
        textures["SKIN"] = skin

    payload = {
        "timestamp": int(time.time() * 1000),
        "profileId": clean,
        "profileName": player["username"],
        "textures": textures,
    }
    value = base64.b64encode(json.dumps(payload).encode()).decode()
    prop = {"name": "textures", "value": value}
    if not unsigned:
        prop["signature"] = sign(value)
    return {"id": clean, "name": player["username"], "properties": [prop]}


@yggdrasil.post("/api/profiles/minecraft")
async def yggdrasil_lookup(names: list[str]):
    found = []
    for name in names:
        player = PLAYERS.get(name.lower())
        if player:
            found.append({"id": player["uuid"], "name": player["username"]})
    return found


app.include_router(yggdrasil)


@app.get("/")
@app.get("/health")
async def health():
    return {"status": "ok", "players": len(PLAYERS)}


@app.post("/api/register")
async def register(request: Request, username: str = Form(...), password: str = Form(...)):
    limit_attempts(request)
    check_credentials_format(username, password)
    key = username.lower()
    if key in PLAYERS:
        raise HTTPException(409, "nick_taken")

    salt = os.urandom(16)
    digest = await asyncio.to_thread(hash_password, password, salt)
    player = {
        "username": username,
        "uuid": offline_uuid(username),
        "salt": salt.hex(),
        "pw_hash": digest.hex(),
        "tokens": [],
        "slim": False,
        "skin": None,
    }
    PLAYERS[key] = player
    token = issue_token(player)
    save_players()
    return {"status": "ok", "username": player["username"], "uuid": player["uuid"], "token": token}


@app.post("/api/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    limit_attempts(request)
    player = PLAYERS.get((username or "").lower())
    salt = bytes.fromhex(player["salt"]) if player else b"\x00" * 16
    digest = await asyncio.to_thread(hash_password, password or "", salt)
    if player is None or not secrets.compare_digest(digest.hex(), player["pw_hash"]):
        raise HTTPException(401, "bad_credentials")

    token = issue_token(player)
    save_players()
    return {"status": "ok", "username": player["username"], "uuid": player["uuid"], "token": token}


@app.post("/api/logout")
async def logout(username: str = Form(...), token: str = Form(...)):
    player = authenticate(username, token)
    digest = hash_token(token)
    player["tokens"] = [stored for stored in player["tokens"] if not secrets.compare_digest(digest, stored)]
    save_players()
    return {"status": "ok"}


@app.post("/api/upload-skin")
async def upload_skin(
    username: str = Form(...),
    token: str = Form(...),
    slim: bool = Form(False),
    file: UploadFile = File(...),
):
    player = authenticate(username, token)
    data = await file.read(MAX_PNG_BYTES + 1)
    validate_skin(data)
    player["slim"] = slim
    player["skin"] = store_skin(data)
    save_players()
    prune_textures()
    return {"status": "ok", "uuid": player["uuid"], "username": player["username"]}


@app.post("/api/reset-skin")
async def reset_skin(username: str = Form(...), token: str = Form(...)):
    player = authenticate(username, token)
    player["skin"] = None
    player["slim"] = False
    save_players()
    prune_textures()
    return {"status": "ok"}


@app.get("/textures/{filename}")
async def get_texture(filename: str):
    if not TEXTURE_RE.fullmatch(filename):
        raise HTTPException(404, "not_found")
    file = SKINS / filename
    if not file.exists():
        raise HTTPException(404, "not_found")
    return FileResponse(file, media_type="image/png", headers={"Cache-Control": "public, max-age=31536000, immutable"})
