import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import quote_plus, urlparse

import httpx
import yt_dlp
from aiogram import Bot, Dispatcher, F, types
from aiogram.filters import Command
from aiogram.types import (
    BotCommand,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
)
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("soundwave")

APP_NAME = os.getenv("APP_NAME", "FartSounds")
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPO = os.getenv("GITHUB_REPO", "Versiuaty21/SoundWave-").strip()
GITHUB_FILE = os.getenv("GITHUB_FILE", "db.json").strip()
JAMENDO_CLIENT_ID = os.getenv("JAMENDO_CLIENT_ID", "").strip()
LOCAL_DB_FILE = Path(GITHUB_FILE)
MAX_TG_FILE_BYTES = 20 * 1024 * 1024
SEARCH_CACHE_TTL = 900

db_lock = asyncio.Lock()
db_cache = {"users": [], "tracks": [], "playlists": [], "friendships": []}
db_sha = None

# search_token -> (expires_at, {"query": str, "candidates": list[dict], "chat_id": int, "user_id": int, "offset": int, "preset_cover": str})
search_cache: dict[str, tuple[float, dict]] = {}

URL_RE = re.compile(r"https?://[^\s<>]+", re.IGNORECASE)
BANDCAMP_TRACK_RE = re.compile(r'href="(https://[a-zA-Z0-9\-]+\.bandcamp\.com/track/[^"?#]+)', re.IGNORECASE)
WORD_RE = re.compile(r"[a-zа-яё0-9]+", re.IGNORECASE)


def gh_headers() -> dict:
    return {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github.v3+json",
    }


def ensure_schema():
    db_cache.setdefault("users", [])
    db_cache.setdefault("tracks", [])
    db_cache.setdefault("playlists", [])
    db_cache.setdefault("friendships", [])
    for u in db_cache["users"]:
        u.setdefault("bio", "")
        u.setdefault("settings", {
            "crossfade_sec": 0,
            "eq_preset": "flat",
            "auto_offline_wifi": False,
            "fun_mode": True,
        })


async def load_db():
    global db_cache, db_sha
    if GITHUB_TOKEN:
        url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_FILE}"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.get(url, headers=gh_headers())
                if r.status_code == 200:
                    data = r.json()
                    db_sha = data["sha"]
                    content = base64.b64decode(data["content"]).decode("utf-8")
                    db_cache = json.loads(content)
                    ensure_schema()
                    return
                log.warning("GitHub DB load returned %s, falling back to local file", r.status_code)
        except Exception as exc:
            log.warning("GitHub DB load failed (%s), falling back to local file", exc)

    if LOCAL_DB_FILE.exists():
        try:
            db_cache = json.loads(LOCAL_DB_FILE.read_text(encoding="utf-8"))
        except Exception as exc:
            log.warning("Local DB load failed (%s), starting empty", exc)
            db_cache = {"users": [], "tracks": [], "playlists": [], "friendships": []}
    else:
        db_cache = {"users": [], "tracks": [], "playlists": [], "friendships": []}
    ensure_schema()


async def save_db():
    global db_sha
    ensure_schema()
    async with db_lock:
        raw_text = json.dumps(db_cache, ensure_ascii=False, indent=2)
        if GITHUB_TOKEN:
            url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_FILE}"
            payload = {
                "message": "update db.json",
                "content": base64.b64encode(raw_text.encode("utf-8")).decode("utf-8"),
            }
            if db_sha:
                payload["sha"] = db_sha
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    r = await client.put(url, headers=gh_headers(), json=payload)
                    if r.status_code in (200, 201):
                        db_sha = r.json()["content"]["sha"]
                        return
                    log.warning("GitHub DB save returned %s, saving locally", r.status_code)
            except Exception as exc:
                log.warning("GitHub DB save failed (%s), saving locally", exc)

        LOCAL_DB_FILE.write_text(raw_text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Security & Auth
# ---------------------------------------------------------------------------

def hash_pw(pw: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2${salt}${dk.hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    if stored.startswith("pbkdf2$"):
        parts = stored.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt, expected_hex = parts
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    legacy = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored)


def get_user_by_token(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Не авторизован")
    token = authorization.split(" ", 1)[1]
    user = next((u for u in db_cache["users"] if u["token"] == token), None)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный токен")
    return user


def get_user_by_tg(tg_id: int) -> Optional[dict]:
    return next((u for u in db_cache["users"] if u.get("tg_id") == tg_id), None)


# ---------------------------------------------------------------------------
# Formatting & Metadata
# ---------------------------------------------------------------------------

def fmt_duration(sec: Optional[int | float]) -> str:
    if not sec or sec <= 0:
        return "--:--"
    total = int(sec)
    m, s = divmod(total, 60)
    h, m = divmod(m, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def clean_str(val: Optional[str], fallback: str = "") -> str:
    return (val or "").strip() or fallback


def esc(val: Optional[str]) -> str:
    return html.escape(str(val or ""))


def split_artist_title(raw_title: str, raw_artist: str = "") -> tuple[str, str]:
    title = clean_str(raw_title, "Без названия")
    artist = clean_str(raw_artist, "Неизвестный исполнитель")
    if artist == "Неизвестный исполнитель" and " - " in title:
        left, right = title.split(" - ", 1)
        if left.strip() and right.strip():
            artist, title = left.strip(), right.strip()
    return artist, title


def detect_source(url: str) -> str:
    host = (urlparse(url).netloc or "").lower()
    path = (urlparse(url).path or "").lower()
    if "soundcloud.com" in host:
        return "soundcloud"
    if "audius.co" in host:
        return "audius"
    if "bandcamp.com" in host:
        return "bandcamp"
    if "archive.org" in host:
        return "archive"
    if "jamendo.com" in host:
        return "jamendo"
    if "music.yandex." in host or "yandex.ru/music" in url.lower():
        return "yandex"
    if "deezer.com" in host:
        return "deezer"
    if "music.apple.com" in host:
        return "apple"
    if "spotify.com" in host:
        return "spotify"
    if any(d in host for d in ("youtube.com", "youtu.be", "music.youtube.com")):
        return "youtube"
    if path.endswith((".mp3", ".m4a", ".ogg", ".flac", ".wav")):
        return "direct"
    return "link"


DIRECT_HTTP_SOURCES = {"audius", "archive", "jamendo", "direct"}
METADATA_REDIRECT_SOURCES = {"spotify", "youtube", "deezer", "apple"}


def _extract_year(val: Optional[str | int]) -> str:
    if not val:
        return ""
    m = re.search(r"\b(19\d{2}|20\d{2})\b", str(val))
    return m.group(1) if m else ""


async def fetch_genius_metadata(query: str) -> dict:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; SoundWaveApp/3.1)"}
    try:
        async with httpx.AsyncClient(timeout=8.0, headers=headers) as client:
            r = await client.get("https://genius.com/api/search/multi", params={"q": query})
            if r.status_code != 200:
                return {}
            sections = (r.json().get("response") or {}).get("sections") or []
            for sec in sections:
                if sec.get("type") not in ("top_hit", "song"):
                    continue
                for hit in sec.get("hits") or []:
                    if hit.get("type") != "song":
                        continue
                    res = hit.get("result") or {}
                    title = clean_str(res.get("title"))
                    artist = clean_str((res.get("primary_artist") or {}).get("name"))
                    if not title:
                        continue
                    return {
                        "title": title,
                        "artist": artist,
                        "cover_url": clean_str(res.get("song_art_image_url") or res.get("header_image_url")),
                        "year": _extract_year(res.get("release_date_for_display") or (res.get("release_date_components") or {}).get("year")),
                        "genius_url": clean_str(res.get("url")),
                        "source": "Genius",
                    }
    except Exception as exc:
        log.warning("Genius lookup failed for '%s': %s", query, exc)
    return {}


async def fetch_deezer_metadata(query: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get("https://api.deezer.com/search", params={"q": query, "limit": 1})
            if r.status_code != 200:
                return {}
            items = r.json().get("data") or []
            if not items:
                return {}
            t = items[0]
            album = t.get("album") or {}
            artist = t.get("artist") or {}
            return {
                "title": clean_str(t.get("title")),
                "artist": clean_str(artist.get("name")),
                "album": clean_str(album.get("title")),
                "cover_url": clean_str(album.get("cover_xl") or album.get("cover_big") or album.get("cover_medium")),
                "duration": int(t.get("duration") or 0),
                "source": "Deezer",
            }
    except Exception as exc:
        log.warning("Deezer lookup failed for '%s': %s", query, exc)
    return {}


async def fetch_itunes_metadata(query: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://itunes.apple.com/search",
                params={"term": query, "media": "music", "limit": 1},
            )
            if r.status_code != 200:
                return {}
            results = r.json().get("results") or []
            if not results:
                return {}
            it = results[0]
            art = clean_str(it.get("artworkUrl100"))
            return {
                "title": clean_str(it.get("trackName")),
                "artist": clean_str(it.get("artistName")),
                "album": clean_str(it.get("collectionName")),
                "year": _extract_year(it.get("releaseDate")),
                "cover_url": art.replace("100x100bb", "600x600bb") if art else "",
                "source": "iTunes",
            }
    except Exception as exc:
        log.warning("iTunes lookup failed for '%s': %s", query, exc)
    return {}


async def enrich_track_record(track_id: int) -> Optional[dict]:
    track = next((t for t in db_cache["tracks"] if t["id"] == track_id), None)
    if not track:
        return None
    raw_artist = track.get("artist", "")
    raw_title = track.get("title", "")
    query = f"{raw_artist} {raw_title}".strip() if raw_artist and raw_artist != "Неизвестный исполнитель" else raw_title
    query = re.sub(r"\s*[\(\[](official|audio|video|lyric|lyrics|hd|hq|prod\..*?)[\)\]]", "", query, flags=re.I).strip()
    if not query:
        track["meta_enriched"] = True
        return track

    genius, deezer, itunes = await asyncio.gather(
        fetch_genius_metadata(query),
        fetch_deezer_metadata(query),
        fetch_itunes_metadata(query),
    )
    used = [src["source"] for src in (genius, deezer, itunes) if src]

    track["title"] = genius.get("title") or deezer.get("title") or itunes.get("title") or raw_title
    track["artist"] = genius.get("artist") or deezer.get("artist") or itunes.get("artist") or raw_artist
    track["album"] = deezer.get("album") or itunes.get("album") or track.get("album", "")
    track["year"] = genius.get("year") or itunes.get("year") or track.get("year", "")
    track["cover_url"] = deezer.get("cover_url") or itunes.get("cover_url") or genius.get("cover_url") or track.get("cover_url", "")
    track["genius_url"] = genius.get("genius_url") or track.get("genius_url", "")
    track["meta_source"] = ", ".join(used)
    track["meta_enriched"] = True
    await save_db()
    return track


# ---------------------------------------------------------------------------
# Link Resolvers & Search
# ---------------------------------------------------------------------------

async def resolve_spotify_query(url: str) -> tuple[str, str]:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        r = await client.get("https://open.spotify.com/oembed", params={"url": url})
        if r.status_code == 200:
            data = r.json()
            title = clean_str(data.get("title"))
            thumb = clean_str(data.get("thumbnail_url"))
            author = clean_str(data.get("author_name"))
            if title:
                return (f"{author} - {title}" if author else title), thumb
    raise ValueError("Не удалось получить данные трека из Spotify.")


async def resolve_deezer_query(url: str) -> tuple[str, str]:
    m = re.search(r"/track/(\d+)", url)
    if not m:
        raise ValueError("Нужна ссылка на трек Deezer.")
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(f"https://api.deezer.com/track/{m.group(1)}")
        if r.status_code == 200:
            data = r.json()
            if data.get("title"):
                artist = clean_str((data.get("artist") or {}).get("name"))
                title = clean_str(data.get("title"))
                cover = clean_str((data.get("album") or {}).get("cover_xl") or (data.get("album") or {}).get("cover_big"))
                return (f"{artist} - {title}" if artist else title), cover
    raise ValueError("Не удалось получить данные трека из Deezer.")


async def resolve_apple_query(url: str) -> tuple[str, str]:
    m = re.search(r"[?&]i=(\d+)", url) or re.search(r"/(\d{6,})(?:\?|$)", url)
    if not m:
        raise ValueError("Не удалось определить ID трека Apple Music.")
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get("https://itunes.apple.com/lookup", params={"id": m.group(1)})
        if r.status_code == 200:
            items = r.json().get("results") or []
            if items:
                it = items[0]
                artist = clean_str(it.get("artistName"))
                title = clean_str(it.get("trackName") or it.get("collectionName"))
                art = clean_str(it.get("artworkUrl100")).replace("100x100bb", "600x600bb")
                if title:
                    return (f"{artist} - {title}" if artist else title), art
    raise ValueError("Не удалось получить данные трека Apple Music.")


def _extract_link_title_sync(url: str) -> tuple[str, str]:
    opts = {"quiet": True, "no_warnings": True, "skip_download": True, "noplaylist": True}
    with yt_dlp.YoutubeDL(opts) as ydl:
        info = ydl.extract_info(url, download=False)
        if info and "entries" in info and info["entries"]:
            info = info["entries"][0]
        title = clean_str((info or {}).get("title"))
        artist = clean_str((info or {}).get("artist") or (info or {}).get("uploader"))
        thumb = clean_str((info or {}).get("thumbnail"))
        if artist and title and artist.lower() not in title.lower():
            return f"{artist} - {title}", thumb
        return title, thumb


def _search_soundcloud_sync(query: str, limit: int = 8) -> list[dict]:
    opts = {"quiet": True, "no_warnings": True, "skip_download": True, "extract_flat": True, "noplaylist": True}
    results: list[dict] = []
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(f"scsearch{limit}:{query}", download=False)
            for e in (info or {}).get("entries") or []:
                if not e:
                    continue
                url = e.get("url") or e.get("webpage_url")
                if not url:
                    continue
                artist, title = split_artist_title(e.get("title") or "", e.get("uploader") or "")
                results.append({
                    "title": title,
                    "artist": artist,
                    "duration": int(e.get("duration") or 0),
                    "url": url,
                    "thumbnail": clean_str(e.get("thumbnail")),
                    "source": "soundcloud",
                })
    except Exception as exc:
        log.warning("SoundCloud search failed: %s", exc)
    return results


async def _search_audius(query: str, limit: int = 6) -> list[dict]:
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get("https://api.audius.co/v1/tracks/search", params={"query": query, "app_name": "soundwave"})
            if r.status_code != 200:
                return []
            for item in (r.json().get("data") or [])[:limit]:
                tid = item.get("id")
                if not tid:
                    continue
                artwork = item.get("artwork") or {}
                user = item.get("user") or {}
                results.append({
                    "title": clean_str(item.get("title"), "Без названия"),
                    "artist": clean_str(user.get("name") or user.get("handle"), "Неизвестный исполнитель"),
                    "duration": int(item.get("duration") or 0),
                    "url": f"https://api.audius.co/v1/tracks/{tid}/stream?app_name=soundwave",
                    "thumbnail": clean_str(artwork.get("480x480") or artwork.get("150x150")),
                    "source": "audius",
                })
    except Exception as exc:
        log.warning("Audius search failed: %s", exc)
    return results


async def _search_bandcamp(query: str, limit: int = 4) -> list[dict]:
    results: list[dict] = []
    try:
        headers = {"User-Agent": "Mozilla/5.0 (compatible; SoundWaveApp/3.1)"}
        async with httpx.AsyncClient(timeout=6.0, headers=headers, follow_redirects=True) as client:
            r = await client.get(f"https://bandcamp.com/search?q={quote_plus(query)}&item_type=t")
            if r.status_code != 200:
                return []
            seen = set()
            for m in BANDCAMP_TRACK_RE.finditer(r.text):
                url = m.group(1)
                if url in seen:
                    continue
                seen.add(url)
                slug = url.rstrip("/").split("/")[-1].replace("-", " ").title()
                sub = urlparse(url).netloc.split(".")[0].replace("-", " ").title()
                results.append({"title": slug, "artist": sub, "duration": 0, "url": url, "thumbnail": "", "source": "bandcamp"})
                if len(results) >= limit:
                    break
    except Exception as exc:
        log.warning("Bandcamp search failed: %s", exc)
    return results


async def _search_archive(query: str, limit: int = 3) -> list[dict]:
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(
                "https://archive.org/advancedsearch.php",
                params={"q": f'({query}) AND mediatype:audio AND format:("VBR MP3" OR "MP3")', "fl[]": ["identifier", "title", "creator"], "rows": str(limit * 2), "output": "json"},
            )
            if r.status_code != 200:
                return []
            docs = ((r.json().get("response") or {}).get("docs")) or []
            for doc in docs:
                ident = doc.get("identifier")
                if not ident:
                    continue
                meta_r = await client.get(f"https://archive.org/metadata/{ident}/files", timeout=5.0)
                if meta_r.status_code != 200:
                    continue
                files = meta_r.json().get("result") or []
                mp3 = next((f for f in files if str(f.get("name", "")).lower().endswith(".mp3") and int(f.get("size") or 0) < MAX_TG_FILE_BYTES), None)
                if not mp3:
                    continue
                fname = mp3["name"]
                creator = doc.get("creator")
                if isinstance(creator, list):
                    creator = creator[0] if creator else ""
                results.append({
                    "title": clean_str(doc.get("title"), ident),
                    "artist": clean_str(creator, "Internet Archive"),
                    "duration": int(float(mp3.get("length") or 0)) if str(mp3.get("length") or "").replace(".", "").isdigit() else 0,
                    "url": f"https://archive.org/download/{ident}/{quote_plus(fname).replace('%2F', '/')}",
                    "thumbnail": f"https://archive.org/services/img/{ident}",
                    "source": "archive",
                })
                if len(results) >= limit:
                    break
    except Exception as exc:
        log.warning("Archive search failed: %s", exc)
    return results


async def _search_jamendo(query: str, limit: int = 4) -> list[dict]:
    if not JAMENDO_CLIENT_ID:
        return []
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get("https://api.jamendo.com/v3.0/tracks/", params={"client_id": JAMENDO_CLIENT_ID, "format": "json", "limit": limit, "search": query, "audioformat": "mp32"})
            if r.status_code != 200:
                return []
            for item in r.json().get("results") or []:
                dl = clean_str(item.get("audiodownload") or item.get("audio"))
                if not dl:
                    continue
                results.append({
                    "title": clean_str(item.get("name"), "Без названия"),
                    "artist": clean_str(item.get("artist_name"), "Jamendo"),
                    "duration": int(item.get("duration") or 0),
                    "url": dl,
                    "thumbnail": clean_str(item.get("album_image") or item.get("image")),
                    "source": "jamendo",
                })
    except Exception as exc:
        log.warning("Jamendo search failed: %s", exc)
    return results


def score_candidate(item: dict, query: str) -> float:
    q_tokens = set(WORD_RE.findall(query.lower()))
    text = f"{item.get('artist', '')} {item.get('title', '')}".lower()
    t_tokens = set(WORD_RE.findall(text))
    overlap = len(q_tokens & t_tokens) / max(1, len(q_tokens))
    score = overlap * 100.0
    dur = int(item.get("duration") or 0)
    if 60 <= dur <= 480:
        score += 18.0
    elif 480 < dur <= 720:
        score += 5.0
    elif 0 < dur < 45:
        score -= 40.0
    elif dur > 900:
        score -= 30.0
    bonus = {"soundcloud": 8.0, "audius": 10.0, "bandcamp": 9.0, "jamendo": 6.0, "archive": 3.0}
    score += bonus.get(item.get("source", ""), 0.0)
    q_low = query.lower()
    for bad in ("karaoke", "instrumental", "slowed", "reverb", "nightcore", "8d", "remix", "cover", "live", "snippet", "preview"):
        if bad in text and bad not in q_low:
            score -= 18.0
    return score


async def find_best_candidates(query: str) -> list[dict]:
    pools = await asyncio.gather(
        asyncio.to_thread(_search_soundcloud_sync, query, 8),
        _search_audius(query, 6),
        _search_bandcamp(query, 4),
        _search_archive(query, 3),
        _search_jamendo(query, 4),
    )
    seen = set()
    all_items: list[dict] = []
    for pool in pools:
        for item in pool:
            if item["url"] not in seen:
                seen.add(item["url"])
                all_items.append(item)
    all_items.sort(key=lambda it: score_candidate(it, query), reverse=True)
    return all_items


# ---------------------------------------------------------------------------
# Downloads
# ---------------------------------------------------------------------------

async def _download_direct_http(url: str, tmp_dir: str) -> dict:
    out_path = Path(tmp_dir) / "track.mp3"
    total = 0
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        async with client.stream("GET", url) as r:
            if r.status_code != 200:
                raise ValueError(f"HTTP {r.status_code}")
            ctype = (r.headers.get("content-type") or "audio/mpeg").split(";")[0].strip()
            with out_path.open("wb") as f:
                async for chunk in r.aiter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > MAX_TG_FILE_BYTES:
                        raise ValueError("Файл больше 20 МБ")
                    f.write(chunk)
    if total == 0:
        raise ValueError("Пустой файл")
    return {"path": out_path, "size": total, "mime_type": ctype if ctype.startswith("audio/") else "audio/mpeg", "title": "", "artist": "", "duration": 0, "thumbnail": ""}


def _download_ytdlp_sync(target_url: str, tmp_dir: str) -> dict:
    has_ffmpeg = bool(shutil.which("ffmpeg"))
    outtmpl = os.path.join(tmp_dir, "track.%(ext)s")
    opts = {
        "quiet": True,
        "no_warnings": True,
        "noplaylist": True,
        "outtmpl": outtmpl,
        "format": "bestaudio[ext=flac][filesize<19M]/bestaudio[ext=m4a][filesize<19M]/bestaudio[ext=mp3][filesize<19M]/bestaudio[filesize<19M]/bestaudio/best",
        "max_filesize": MAX_TG_FILE_BYTES,
    }
    if has_ffmpeg:
        opts["postprocessors"] = [{"key": "FFmpegExtractAudio", "preferredcodec": "mp3", "preferredquality": "320"}]

    with yt_dlp.YoutubeDL(opts) as ydl:
        info = ydl.extract_info(target_url, download=True)
        if not info:
            raise ValueError("Не удалось получить трек")
        if "entries" in info and info["entries"]:
            info = info["entries"][0]

    files = [f for f in Path(tmp_dir).iterdir() if f.is_file() and f.suffix.lower() not in (".part", ".ytdl")]
    if not files:
        raise ValueError("Аудиофайл не скачался (возможно, больше 20 МБ)")
    audio_path = max(files, key=lambda p: p.stat().st_size)
    raw_title = clean_str(info.get("track") or info.get("title"), "Без названия")
    raw_artist = clean_str(info.get("artist") or info.get("creator") or info.get("uploader"), "")
    artist, title = split_artist_title(raw_title, raw_artist)
    ext = audio_path.suffix.lower()
    mime_map = {".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".ogg": "audio/ogg", ".opus": "audio/ogg", ".flac": "audio/flac", ".wav": "audio/wav", ".webm": "audio/webm"}
    return {"path": audio_path, "size": audio_path.stat().st_size, "mime_type": mime_map.get(ext, "audio/mpeg"), "title": title, "artist": artist, "duration": int(info.get("duration") or 0), "thumbnail": clean_str(info.get("thumbnail"))}


# ---------------------------------------------------------------------------
# Telegram Bot (Selection List first -> Download & Save chosen track)
# ---------------------------------------------------------------------------

def track_kb(track: dict) -> InlineKeyboardMarkup:
    tid = track["id"]
    liked = bool(track.get("liked", False))
    return InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="💚" if liked else "🤍", callback_data=f"trk:like:{tid}"),
        InlineKeyboardButton(text="🗑", callback_data=f"trk:del:{tid}"),
    ]])


def search_list_kb(token: str, count: int, has_more: bool) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    num_row = [InlineKeyboardButton(text=str(i + 1), callback_data=f"sel:{token}:{i}") for i in range(count)]
    if num_row:
        rows.append(num_row)
    ctrl = [InlineKeyboardButton(text="✖ Отмена", callback_data=f"sel:{token}:cancel")]
    if has_more:
        ctrl.insert(0, InlineKeyboardButton(text="🔁 Ещё варианты", callback_data=f"sel:{token}:more"))
    rows.append(ctrl)
    return InlineKeyboardMarkup(inline_keyboard=rows)


bot: Optional[Bot] = Bot(token=BOT_TOKEN) if BOT_TOKEN else None
dp = Dispatcher()


async def save_track_entry(user: dict, *, title: str, artist: str, file_id: str, mime_type: str, duration: int, cover_url: str, source: str) -> dict:
    new_id = max((t["id"] for t in db_cache["tracks"]), default=0) + 1
    track = {
        "id": new_id,
        "user_id": user["id"],
        "title": title,
        "artist": artist,
        "album": "",
        "year": "",
        "file_id": file_id,
        "mime_type": mime_type,
        "duration": duration,
        "cover_url": cover_url,
        "genius_url": "",
        "meta_source": "",
        "meta_enriched": False,
        "source": source,
        "liked": False,
    }
    db_cache["tracks"].append(track)
    await save_db()
    return track


async def show_search_selection(msg: types.Message, user: dict, query: str, candidates: list[dict], preset_cover: str = ""):
    token = secrets.token_hex(6)
    search_cache[token] = (
        time.time() + SEARCH_CACHE_TTL,
        {"query": query, "candidates": candidates, "chat_id": msg.chat.id, "user_id": user["id"], "offset": 0, "preset_cover": preset_cover},
    )
    page = candidates[:5]
    lines = [f"🎶 Нашёл по запросу <b>{esc(query)}</b> — выбери номер:\n"]
    for i, c in enumerate(page, 1):
        dur = fmt_duration(c.get("duration"))
        src = c.get("source", "")
        lines.append(f"<b>{i}.</b> {esc(c.get('artist'))} — <b>{esc(c.get('title'))}</b> <i>({dur} • {esc(src)})</i>")
    has_more = len(candidates) > 5
    await msg.edit_text("\n".join(lines), parse_mode="HTML", reply_markup=search_list_kb(token, len(page), has_more))


async def deliver_single_candidate(msg_chat_id: int, user: dict, cand: dict, status_msg: Optional[types.Message] = None, preset_cover: str = ""):
    source = cand["source"]
    try:
        with tempfile.TemporaryDirectory(prefix="sw_dl_") as tmp_dir:
            if source in DIRECT_HTTP_SOURCES:
                data = await _download_direct_http(cand["url"], tmp_dir)
            else:
                data = await asyncio.to_thread(_download_ytdlp_sync, cand["url"], tmp_dir)

            if data["size"] > MAX_TG_FILE_BYTES:
                raise ValueError("Файл больше 20 МБ")

            title = cand.get("title") or data["title"] or "Без названия"
            artist = cand.get("artist") or data["artist"] or "Неизвестный исполнитель"
            duration = int(cand.get("duration") or data["duration"] or 0)
            cover = preset_cover or cand.get("thumbnail") or data["thumbnail"]

            sent = await bot.send_audio(
                chat_id=msg_chat_id,
                audio=FSInputFile(str(data["path"])),
                title=title,
                performer=artist,
                duration=duration or None,
                caption=f"Добавлено в <b>{esc(APP_NAME)}</b>",
                parse_mode="HTML",
            )
            media = sent.audio or sent.document
            track = await save_track_entry(
                user,
                title=title,
                artist=artist,
                file_id=media.file_id,
                mime_type=data["mime_type"],
                duration=duration or getattr(media, "duration", 0) or 0,
                cover_url=cover,
                source=source,
            )
            asyncio.create_task(enrich_track_record(track["id"]))
            await bot.edit_message_reply_markup(chat_id=msg_chat_id, message_id=sent.message_id, reply_markup=track_kb(track))
            if status_msg:
                try:
                    await status_msg.delete()
                except Exception:
                    pass
    except Exception as exc:
        err = f"😕 Не удалось скачать вариант: <code>{esc(str(exc)[:200])}</code>"
        if status_msg:
            await status_msg.edit_text(err, parse_mode="HTML")
        else:
            await bot.send_message(msg_chat_id, err, parse_mode="HTML")


async def ensure_linked(event: types.Message | types.CallbackQuery) -> Optional[dict]:
    user = get_user_by_tg(event.from_user.id)
    if not user:
        text = "Сначала привяжи аккаунт через веб-приложение (кнопка «Загрузить»)."
        if isinstance(event, types.CallbackQuery):
            await event.answer(text, show_alert=True)
        else:
            await event.answer(text)
        return None
    return user


@dp.message(Command("start"))
async def cmd_start(msg: types.Message):
    args = (msg.text or "").split(maxsplit=1)
    if len(args) == 2:
        code = args[1].strip()
        user = next((u for u in db_cache["users"] if u.get("tg_code") == code), None)
        if user:
            user["tg_id"] = msg.from_user.id
            await save_db()
            await msg.answer(f"✅ Аккаунт <b>@{esc(user['username'])}</b> привязан! Напиши название трека — покажу список вариантов.", parse_mode="HTML")
            return
    await msg.answer(f"Напиши название трека — покажу список вариантов для выбора, а затем отправлю файл в <b>{esc(APP_NAME)}</b>.", parse_mode="HTML")


@dp.message(Command("help"))
async def cmd_help(msg: types.Message):
    await msg.answer(f"<b>{esc(APP_NAME)}</b>\n\n• Текст или <code>/search</code> — список вариантов, выбираешь номер кнопкой\n• Ссылка (SoundCloud, Bandcamp, Яндекс, Spotify, Deezer, Apple Music, Audius, Archive)\n• Файл (до 20 МБ)", parse_mode="HTML")


@dp.message(Command("search"))
async def cmd_search(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    parts = (msg.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer("Пример: <code>/search Daft Punk Instant Crush</code>", parse_mode="HTML")
        return
    status = await msg.answer(f"🔎 Ищу <b>{esc(parts[1].strip())}</b>...", parse_mode="HTML")
    candidates = await find_best_candidates(parts[1].strip())
    if not candidates:
        await status.edit_text("😕 Ничего не нашёл.")
        return
    await show_search_selection(status, user, parts[1].strip(), candidates)


@dp.message(F.audio | F.document)
async def handle_audio(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    media = msg.audio or msg.document
    mime = media.mime_type or "audio/mpeg"
    fname = (media.file_name or "").lower()
    if not (mime.startswith("audio/") or fname.endswith((".flac", ".wav", ".mp3", ".m4a", ".ogg", ".opus"))):
        return
    if media.file_size and media.file_size > MAX_TG_FILE_BYTES:
        await msg.answer("⚠️ Файл больше 20 МБ.")
        return
    raw_title = getattr(media, "title", None) or (media.file_name.rsplit(".", 1)[0] if media.file_name else "Без названия")
    artist, title = split_artist_title(raw_title, getattr(media, "performer", None) or "")
    track = await save_track_entry(user, title=title, artist=artist, file_id=media.file_id, mime_type=mime, duration=getattr(media, "duration", 0) or 0, cover_url="", source="telegram")
    asyncio.create_task(enrich_track_record(track["id"]))
    await msg.answer(f"✅ <b>{esc(artist)} — {esc(title)}</b> добавлено", parse_mode="HTML", reply_markup=track_kb(track))


@dp.message(F.text & ~F.text.startswith("/"))
async def handle_text_or_link(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    text = (msg.text or "").strip()
    match = URL_RE.search(text)
    status = await msg.answer("🔎 Подбираю варианты...", parse_mode="HTML")
    if match:
        url = match.group(0).rstrip(").,;!?")
        src = detect_source(url)
        try:
            if src in METADATA_REDIRECT_SOURCES:
                if src == "spotify":
                    query, thumb = await resolve_spotify_query(url)
                elif src == "deezer":
                    query, thumb = await resolve_deezer_query(url)
                elif src == "apple":
                    query, thumb = await resolve_apple_query(url)
                else:
                    query, thumb = await asyncio.to_thread(_extract_link_title_sync, url)
                candidates = await find_best_candidates(query)
                if not candidates:
                    await status.edit_text(f"😕 Не нашёл «{esc(query)}».", parse_mode="HTML")
                    return
                await show_search_selection(status, user, query, candidates, preset_cover=thumb)
            else:
                await deliver_single_candidate(msg.chat.id, user, {"url": url, "source": src, "title": "", "artist": "", "duration": 0, "thumbnail": ""}, status_msg=status)
        except Exception as exc:
            await status.edit_text(f"❌ {esc(str(exc)[:200])}")
        return

    candidates = await find_best_candidates(text)
    if not candidates:
        await status.edit_text(f"😕 Ничего не нашёл по запросу <b>{esc(text)}</b>.", parse_mode="HTML")
        return
    await show_search_selection(status, user, text, candidates)


@dp.callback_query(F.data.startswith("sel:"))
async def cb_select_candidate(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    _, token, action = cb.data.split(":", 2)
    cached = search_cache.get(token)
    if not cached or time.time() > cached[0]:
        await cb.answer("Список устарел, напиши запрос заново", show_alert=True)
        return
    data = cached[1]
    if data["user_id"] != user["id"]:
        await cb.answer("Это не твой поиск", show_alert=True)
        return

    if action == "cancel":
        search_cache.pop(token, None)
        await cb.answer("Отменено")
        try:
            await cb.message.delete()
        except Exception:
            pass
        return

    candidates = data["candidates"]
    if action == "more":
        offset = (data["offset"] + 5) % max(1, len(candidates))
        data["offset"] = offset
        page = candidates[offset:offset + 5] or candidates[:5]
        lines = [f"🎶 Ещё варианты для <b>{esc(data['query'])}</b>:\n"]
        for i, c in enumerate(page, 1):
            lines.append(f"<b>{i}.</b> {esc(c.get('artist'))} — <b>{esc(c.get('title'))}</b> <i>({fmt_duration(c.get('duration'))} • {esc(c.get('source'))})</i>")
        await cb.message.edit_text("\n".join(lines), parse_mode="HTML", reply_markup=search_list_kb(token, len(page), len(candidates) > 5))
        await cb.answer()
        return

    try:
        idx = int(action)
    except ValueError:
        await cb.answer()
        return
    page = candidates[data["offset"]:data["offset"] + 5]
    if idx < 0 or idx >= len(page):
        await cb.answer("Вариант недоступен", show_alert=True)
        return
    chosen = page[idx]
    await cb.answer("Скачиваю...")
    await cb.message.edit_text(f"⏳ Скачиваю <b>{esc(chosen.get('artist'))} — {esc(chosen.get('title'))}</b>...", parse_mode="HTML")
    await deliver_single_candidate(cb.message.chat.id, user, chosen, status_msg=cb.message, preset_cover=data.get("preset_cover", ""))


@dp.callback_query(F.data.startswith("trk:"))
async def cb_track_action(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    _, action, tid_s = cb.data.split(":", 2)
    tid = int(tid_s)
    track = next((t for t in db_cache["tracks"] if t["id"] == tid and t["user_id"] == user["id"]), None)
    if not track:
        await cb.answer("Трек не найден", show_alert=True)
        return
    if action == "like":
        track["liked"] = not bool(track.get("liked", False))
        await save_db()
        await cb.answer("В любимых" if track["liked"] else "Убрано")
        await cb.message.edit_reply_markup(reply_markup=track_kb(track))
    elif action == "del":
        db_cache["tracks"] = [t for t in db_cache["tracks"] if not (t["id"] == tid and t["user_id"] == user["id"])]
        for p in db_cache["playlists"]:
            if p["user_id"] == user["id"] and tid in p.get("track_ids", []):
                p["track_ids"].remove(tid)
        await save_db()
        await cb.answer("Удалено")
        try:
            await cb.message.delete()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# FastAPI REST API
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    await load_db()
    polling_task = None
    if bot:
        try:
            await bot.set_my_commands([
                BotCommand(command="start", description="Начать"),
                BotCommand(command="search", description="Список треков по запросу"),
                BotCommand(command="help", description="Помощь"),
            ])
        except Exception as exc:
            log.warning("Could not set bot commands: %s", exc)
        polling_task = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
    yield
    if polling_task:
        polling_task.cancel()
    if bot:
        await bot.session.close()


app = FastAPI(title=APP_NAME, lifespan=lifespan)
os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")


class AuthData(BaseModel):
    username: str
    password: str


class ProfileUpdate(BaseModel):
    bio: str = ""


class SettingsUpdate(BaseModel):
    crossfade_sec: int = 0
    eq_preset: str = "flat"
    auto_offline_wifi: bool = False
    fun_mode: bool = True


class FriendAdd(BaseModel):
    code_or_username: str


class PlaylistCreate(BaseModel):
    name: str
    description: str = ""


class PlaylistUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None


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
        "bio": "",
        "settings": {"crossfade_sec": 0, "eq_preset": "flat", "auto_offline_wifi": False, "fun_mode": True},
    })
    await save_db()
    return {"token": token, "username": uname, "tg_code": tg_code}


@app.post("/api/login")
async def login(data: AuthData):
    uname = data.username.strip().lower()
    user = next((u for u in db_cache["users"] if u["username"] == uname and verify_pw(data.password, u["password_hash"])), None)
    if not user:
        raise HTTPException(401, "Неверный логин или пароль")
    return {"token": user["token"], "username": user["username"], "tg_code": user["tg_code"]}


@app.get("/api/me")
def get_me(user=Depends(get_user_by_token)):
    tracks_cnt = sum(1 for t in db_cache["tracks"] if t["user_id"] == user["id"])
    friends_cnt = sum(1 for f in db_cache["friendships"] if f["user_id"] == user["id"])
    return {
        "id": user["id"],
        "username": user["username"],
        "bio": user.get("bio", ""),
        "tg_code": user["tg_code"],
        "tg_linked": bool(user.get("tg_id")),
        "tracks_count": tracks_cnt,
        "friends_count": friends_cnt,
        "settings": user.get("settings", {"crossfade_sec": 0, "eq_preset": "flat", "auto_offline_wifi": False, "fun_mode": True}),
    }


@app.patch("/api/profile")
async def update_profile(data: ProfileUpdate, user=Depends(get_user_by_token)):
    user["bio"] = data.bio.strip()[:140]
    await save_db()
    return {"bio": user["bio"]}


@app.patch("/api/settings")
async def update_settings(data: SettingsUpdate, user=Depends(get_user_by_token)):
    user["settings"] = {
        "crossfade_sec": max(0, min(8, int(data.crossfade_sec))),
        "eq_preset": data.eq_preset if data.eq_preset in ("flat", "bass", "vocal", "night") else "flat",
        "auto_offline_wifi": bool(data.auto_offline_wifi),
        "fun_mode": bool(data.fun_mode),
    }
    await save_db()
    return user["settings"]


@app.get("/api/friends")
def list_friends(user=Depends(get_user_by_token)):
    friend_ids = [f["friend_id"] for f in db_cache["friendships"] if f["user_id"] == user["id"]]
    out = []
    for fid in friend_ids:
        fu = next((u for u in db_cache["users"] if u["id"] == fid), None)
        if not fu:
            continue
        f_tracks = [t for t in db_cache["tracks"] if t["user_id"] == fid]
        out.append({
            "id": fu["id"],
            "username": fu["username"],
            "bio": fu.get("bio", ""),
            "tracks_count": len(f_tracks),
        })
    return out


@app.post("/api/friends/add")
async def add_friend(data: FriendAdd, user=Depends(get_user_by_token)):
    key = data.code_or_username.strip().lower().lstrip("@")
    if not key:
        raise HTTPException(400, "Укажи логин или код друга")
    target = next((u for u in db_cache["users"] if u["username"] == key or u.get("tg_code", "").lower() == key), None)
    if not target:
        raise HTTPException(404, "Пользователь не найден")
    if target["id"] == user["id"]:
        raise HTTPException(400, "Нельзя добавить себя")
    exists = any(f["user_id"] == user["id"] and f["friend_id"] == target["id"] for f in db_cache["friendships"])
    if not exists:
        db_cache["friendships"].append({"user_id": user["id"], "friend_id": target["id"]})
        await save_db()
    return {"ok": True, "username": target["username"]}


@app.delete("/api/friends/{friend_id}")
async def remove_friend(friend_id: int, user=Depends(get_user_by_token)):
    db_cache["friendships"] = [f for f in db_cache["friendships"] if not (f["user_id"] == user["id"] and f["friend_id"] == friend_id)]
    await save_db()
    return {"ok": True}


@app.get("/api/friends/{friend_id}/tracks")
def friend_tracks(friend_id: int, user=Depends(get_user_by_token)):
    is_friend = any(f["user_id"] == user["id"] and f["friend_id"] == friend_id for f in db_cache["friendships"])
    if not is_friend:
        raise HTTPException(403, "Нет доступа")
    rows = [t for t in db_cache["tracks"] if t["user_id"] == friend_id]
    return sorted(rows, key=lambda x: x["id"], reverse=True)


@app.get("/api/tracks")
def get_tracks(user=Depends(get_user_by_token)):
    rows = [t for t in db_cache["tracks"] if t["user_id"] == user["id"]]
    return sorted(rows, key=lambda x: x["id"], reverse=True)


@app.post("/api/tracks/{track_id}/enrich")
async def api_enrich_track(track_id: int, user=Depends(get_user_by_token)):
    track = next((t for t in db_cache["tracks"] if t["id"] == track_id and t["user_id"] == user["id"]), None)
    if not track:
        raise HTTPException(404, "Track not found")
    return await enrich_track_record(track_id)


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
    pl = {"id": new_id, "user_id": user["id"], "name": name, "description": data.description.strip(), "track_ids": []}
    db_cache["playlists"].append(pl)
    await save_db()
    return pl


@app.patch("/api/playlists/{pl_id}")
async def update_playlist(pl_id: int, data: PlaylistUpdate, user=Depends(get_user_by_token)):
    pl = next((p for p in db_cache["playlists"] if p["id"] == pl_id and p["user_id"] == user["id"]), None)
    if not pl:
        raise HTTPException(404, "Playlist not found")
    if data.name is not None:
        name = data.name.strip()
        if not name:
            raise HTTPException(400, "Введите название")
        pl["name"] = name
    if data.description is not None:
        pl["description"] = data.description.strip()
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
    if not bot:
        raise HTTPException(503, "Bot token is not configured")
    user = next((u for u in db_cache["users"] if u["token"] == token), None)
    if not user:
        raise HTTPException(401, "Unauthorized")
    track = next((t for t in db_cache["tracks"] if t["id"] == track_id), None)
    if not track:
        raise HTTPException(404, "Track not found")
    allowed = track["user_id"] == user["id"] or any(
        f["user_id"] == user["id"] and f["friend_id"] == track["user_id"] for f in db_cache["friendships"]
    )
    if not allowed:
        raise HTTPException(403, "Forbidden")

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
    if not bot:
        return {"username": ""}
    me = await bot.get_me()
    return {"username": me.username}


@app.get("/")
def index():
    return FileResponse("static/index.html")
