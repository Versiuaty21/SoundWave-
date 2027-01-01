import asyncio
import base64
import hashlib
import json
import os
import secrets
from contextlib import asynccontextmanager

import httpx
from aiogram import Bot, Dispatcher, F, types
from aiogram.filters import Command
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BOT_TOKEN = os.getenv("BOT_TOKEN", "8871604228:AAF9y4yxCmpOe-HM5hmdHnCMhEw0bynlquw")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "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")
GITHUB_REPO = os.getenv("GITHUB_REPO", "Versiuaty21/SoundWave-")
GITHUB_FILE = "db.json"

db_lock = asyncio.Lock()
db_cache = {"users": [], "tracks": [], "playlists": []}
db_sha = None

gh_headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github.v3+json",
}

def ensure_schema():
    db_cache.setdefault("users", [])
    db_cache.setdefault("tracks", [])
    db_cache.setdefault("playlists", [])

async def load_db():
    global db_cache, db_sha
    url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_FILE}"
    async with httpx.AsyncClient() as client:
        r = await client.get(url, headers=gh_headers)
        if r.status_code == 200:
            data = r.json()
            db_sha = data["sha"]
            content = base64.b64decode(data["content"]).decode("utf-8")
            db_cache = json.loads(content)
        else:
            db_cache = {"users": [], "tracks": [], "playlists": []}
    ensure_schema()

async def save_db():
    global db_sha
    ensure_schema()
    async with db_lock:
        url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_FILE}"
        raw = json.dumps(db_cache, ensure_ascii=False, indent=2).encode("utf-8")
        payload = {
            "message": "update db.json",
            "content": base64.b64encode(raw).decode("utf-8"),
        }
        if db_sha:
            payload["sha"] = db_sha
        async with httpx.AsyncClient() as client:
            r = await client.put(url, headers=gh_headers, json=payload)
            if r.status_code in (200, 201):
                db_sha = r.json()["content"]["sha"]

async def fetch_cover_url(artist: str, title: str) -> str:
    query = f"{artist} {title}".strip()
    if not query or artist == "Неизвестный исполнитель":
        query = title
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(
                "https://itunes.apple.com/search",
                params={"term": query, "media": "music", "limit": 1}
            )
            if r.status_code == 200:
                results = r.json().get("results", [])
                if results:
                    art = results[0].get("artworkUrl100", "")
                    if art:
                        return art.replace("100x100bb", "600x600bb")
    except Exception:
        pass
    return ""

def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

def get_user_by_token(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Не авторизован")
    token = authorization.split(" ", 1)[1]
    user = next((u for u in db_cache["users"] if u["token"] == token), None)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный токен")
    return user

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()

@dp.message(Command("start"))
async def cmd_start(msg: types.Message):
    args = msg.text.split(maxsplit=1)
    if len(args) == 2:
        code = args[1].strip()
        user = next((u for u in db_cache["users"] if u.get("tg_code") == code), None)
        if user:
            user["tg_id"] = msg.from_user.id
            await save_db()
            await msg.answer(
                f"✅ Аккаунт <b>{user['username']}</b> привязан! Кидай аудио до 20 МБ.",
                parse_mode="HTML"
            )
            return
    await msg.answer("Создай аккаунт в SoundWave и нажми «+» для привязки.")

@dp.message(F.audio | F.document)
async def handle_audio(msg: types.Message):
    user = next((u for u in db_cache["users"] if u.get("tg_id") == msg.from_user.id), None)
    if not user:
        await msg.answer("❌ Сначала привяжи аккаунт через сайт.")
        return

    media = msg.audio or msg.document
    mime = media.mime_type or "audio/mpeg"
    if not (mime.startswith("audio/") or (media.file_name and media.file_name.lower().endswith((".flac", ".wav", ".mp3", ".m4a", ".ogg")))):
        await msg.answer("Это не аудиофайл.")
        return

    if media.file_size and media.file_size > 20 * 1024 * 1024:
        await msg.answer("⚠️ Файл больше 20 МБ — Telegram Bot API не отдаст его по ссылке для стриминга.")
        return

    if media.file_name:
        ext = media.file_name.lower()
        if ext.endswith(".flac"):
            mime = "audio/flac"
        elif ext.endswith(".wav"):
            mime = "audio/wav"
        elif ext.endswith(".m4a"):
            mime = "audio/mp4"

    title = getattr(media, "title", None) or (media.file_name.rsplit(".", 1)[0] if media.file_name else "Без названия")
    artist = getattr(media, "performer", None) or "Неизвестный исполнитель"
    duration = getattr(media, "duration", 0) or 0

    if artist == "Неизвестный исполнитель" and " - " in title:
        artist, title = [p.strip() for p in title.split(" - ", 1)]

    cover_url = await fetch_cover_url(artist, title)

    new_id = max((t["id"] for t in db_cache["tracks"]), default=0) + 1
    db_cache["tracks"].append({
        "id": new_id,
        "user_id": user["id"],
        "title": title,
        "artist": artist,
        "file_id": media.file_id,
        "mime_type": mime,
        "duration": duration,
        "cover_url": cover_url,
        "liked": False,
    })
    await save_db()

    await msg.answer(
        f"🎵 <b>{artist} — {title}</b> ({'обложка найдена' if cover_url else 'без обложки'})",
        parse_mode="HTML"
    )

@asynccontextmanager
async def lifespan(app: FastAPI):
    await load_db()
    polling_task = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
    yield
    polling_task.cancel()
    await bot.session.close()

app = FastAPI(lifespan=lifespan)
os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

class AuthData(BaseModel):
    username: str
    password: str

class PlaylistCreate(BaseModel):
    name: str

class PlaylistTrack(BaseModel):
    track_id: int

@app.post("/api/register")
async def register(data: AuthData):
    uname = data.username.strip().lower()
    if len(uname) < 3 or len(data.password) < 4:
        raise HTTPException(400, "Логин от 3 символов, пароль от 4")
    if any(u["username"] == uname for u in db_cache["users"]):
        raise HTTPException(400, "Логин занят")
    new_id = max((u["id"] for u in db_cache["users"]), default=0) + 1
    token = secrets.token_hex(24)
    tg_code = secrets.token_hex(4)
    db_cache["users"].append({
        "id": new_id,
        "username": uname,
        "password_hash": hash_pw(data.password),
        "token": token,
        "tg_code": tg_code,
        "tg_id": None,
    })
    await save_db()
    return {"token": token, "username": uname, "tg_code": tg_code}

@app.post("/api/login")
async def login(data: AuthData):
    uname = data.username.strip().lower()
    p_hash = hash_pw(data.password)
    user = next((u for u in db_cache["users"] if u["username"] == uname and u["password_hash"] == p_hash), None)
    if not user:
        raise HTTPException(401, "Неверный логин или пароль")
    return {"token": user["token"], "username": user["username"], "tg_code": user["tg_code"]}

@app.get("/api/me")
def get_me(user=Depends(get_user_by_token)):
    return {"username": user["username"], "tg_code": user["tg_code"], "tg_linked": bool(user.get("tg_id"))}

@app.get("/api/tracks")
def get_tracks(user=Depends(get_user_by_token)):
    rows = [t for t in db_cache["tracks"] if t["user_id"] == user["id"]]
    return sorted(rows, key=lambda x: x["id"], reverse=True)

@app.post("/api/tracks/{track_id}/like")
async def toggle_like(track_id: int, user=Depends(get_user_by_token)):
    track = next((t for t in db_cache["tracks"] if t["id"] == track_id and t["user_id"] == user["id"]), None)
    if not track:
        raise HTTPException(404, "Track not found")
    track["liked"] = not bool(track.get("liked", False))
    await save_db()
    return {"liked": track["liked"]}

@app.delete("/api/tracks/{track_id}")
async def delete_track(track_id: int, user=Depends(get_user_by_token)):
    db_cache["tracks"] = [t for t in db_cache["tracks"] if not (t["id"] == track_id and t["user_id"] == user["id"])]
    for p in db_cache["playlists"]:
        if p["user_id"] == user["id"] and track_id in p.get("track_ids", []):
            p["track_ids"].remove(track_id)
    await save_db()
    return {"ok": True}

@app.get("/api/playlists")
def get_playlists(user=Depends(get_user_by_token)):
    return [p for p in db_cache["playlists"] if p["user_id"] == user["id"]]

@app.post("/api/playlists")
async def create_playlist(data: PlaylistCreate, user=Depends(get_user_by_token)):
    name = data.name.strip()
    if not name:
        raise HTTPException(400, "Введите название")
    new_id = max((p["id"] for p in db_cache["playlists"]), default=0) + 1
    pl = {"id": new_id, "user_id": user["id"], "name": name, "track_ids": []}
    db_cache["playlists"].append(pl)
    await save_db()
    return pl

@app.delete("/api/playlists/{pl_id}")
async def delete_playlist(pl_id: int, user=Depends(get_user_by_token)):
    db_cache["playlists"] = [p for p in db_cache["playlists"] if not (p["id"] == pl_id and p["user_id"] == user["id"])]
    await save_db()
    return {"ok": True}

@app.post("/api/playlists/{pl_id}/tracks")
async def add_track_to_playlist(pl_id: int, data: PlaylistTrack, user=Depends(get_user_by_token)):
    pl = next((p for p in db_cache["playlists"] if p["id"] == pl_id and p["user_id"] == user["id"]), None)
    if not pl:
        raise HTTPException(404, "Playlist not found")
    if data.track_id not in pl.setdefault("track_ids", []):
        pl["track_ids"].append(data.track_id)
        await save_db()
    return pl

@app.delete("/api/playlists/{pl_id}/tracks/{track_id}")
async def remove_track_from_playlist(pl_id: int, track_id: int, user=Depends(get_user_by_token)):
    pl = next((p for p in db_cache["playlists"] if p["id"] == pl_id and p["user_id"] == user["id"]), None)
    if not pl:
        raise HTTPException(404, "Playlist not found")
    if track_id in pl.get("track_ids", []):
        pl["track_ids"].remove(track_id)
        await save_db()
    return pl

@app.get("/api/stream/{track_id}")
async def stream_track(track_id: int, request: Request, token: str):
    user = next((u for u in db_cache["users"] if u["token"] == token), None)
    if not user:
        raise HTTPException(401, "Unauthorized")
    track = next((t for t in db_cache["tracks"] if t["id"] == track_id and t["user_id"] == user["id"]), None)
    if not track:
        raise HTTPException(404, "Track not found")

    tg_file = await bot.get_file(track["file_id"])
    file_url = f"https://api.telegram.org/file/bot{BOT_TOKEN}/{tg_file.file_path}"

    headers = {}
    if "range" in request.headers:
        headers["Range"] = request.headers["range"]

    client = httpx.AsyncClient(timeout=None)
    req = client.build_request("GET", file_url, headers=headers)
    r = await client.send(req, stream=True)

    resp_headers = {"Content-Type": track["mime_type"], "Accept-Ranges": "bytes"}
    for h in ("content-length", "content-range"):
        if h in r.headers:
            resp_headers[h.title()] = r.headers[h]

    async def iter_stream():
        try:
            async for chunk in r.aiter_bytes(chunk_size=65536):
                yield chunk
        finally:
            await r.aclose()
            await client.aclose()

    return StreamingResponse(iter_stream(), status_code=r.status_code, headers=resp_headers)

@app.get("/api/bot-info")
async def bot_info():
    me = await bot.get_me()
    return {"username": me.username}

@app.get("/")
def index():
    return FileResponse("static/index.html")
