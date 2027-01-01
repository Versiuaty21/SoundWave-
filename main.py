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
    InlineQueryResultArticle,
    InputTextMessageContent,
)
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("soundwave")

APP_NAME = os.getenv("APP_NAME", "Анальный инструмент")
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPO = os.getenv("GITHUB_REPO", "Versiuaty21/SoundWave-").strip()
GITHUB_FILE = os.getenv("GITHUB_FILE", "db.json").strip()
JAMENDO_CLIENT_ID = os.getenv("JAMENDO_CLIENT_ID", "").strip()
LOCAL_DB_FILE = Path(GITHUB_FILE)
MAX_TG_FILE_BYTES = 20 * 1024 * 1024  # Telegram Bot API limit for streaming/sending
SEARCH_CACHE_TTL = 900  # 15 minutes
TRACKS_PER_PAGE = 5

db_lock = asyncio.Lock()
db_cache = {"users": [], "tracks": [], "playlists": []}
db_sha = None
search_cache: dict[int, tuple[float, dict]] = {}  # tg_user_id -> (expires_at, {"query", "results", "filter"})
meta_pick_cache: dict[int, tuple[float, list[dict]]] = {}  # tg_user_id -> (expires_at, [{title, artist, album, year, cover_url}])

URL_RE = re.compile(r"https?://[^\s<>]+", re.IGNORECASE)
BANDCAMP_TRACK_RE = re.compile(r'href="(https://[a-zA-Z0-9\-]+\.bandcamp\.com/track/[^"?#]+)', re.IGNORECASE)


def gh_headers() -> dict:
    return {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github.v3+json",
    }


def ensure_schema():
    db_cache.setdefault("users", [])
    db_cache.setdefault("tracks", [])
    db_cache.setdefault("playlists", [])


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
            db_cache = {"users": [], "tracks": [], "playlists": []}
    else:
        db_cache = {"users": [], "tracks": [], "playlists": []}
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
# Security & Auth helpers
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
# Formatting & source detection
# ---------------------------------------------------------------------------

def fmt_duration(sec: Optional[int | float]) -> str:
    if not sec or sec <= 0:
        return "--:--"
    total = int(sec)
    m, s = divmod(total, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m}:{s:02d}"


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
    if "audiomack.com" in host:
        return "audiomack"
    if "mixcloud.com" in host:
        return "mixcloud"
    if "hearthis.at" in host:
        return "hearthis"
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


SOURCE_BADGES = {
    "soundcloud": "SoundCloud",
    "audius": "Audius",
    "bandcamp": "Bandcamp",
    "archive": "Internet Archive",
    "jamendo": "Jamendo",
    "audiomack": "Audiomack",
    "mixcloud": "Mixcloud",
    "hearthis": "Hearthis.at",
    "yandex": "Яндекс Музыка",
    "deezer": "Deezer → поиск",
    "apple": "Apple Music → поиск",
    "spotify": "Spotify → поиск",
    "youtube": "YouTube → поиск",
    "direct": "Прямой файл",
    "telegram": "Telegram",
    "link": "Ссылка",
}

SHORT_TAGS = {
    "soundcloud": "SC",
    "audius": "AU",
    "bandcamp": "BC",
    "archive": "IA",
    "jamendo": "JM",
}

DIRECT_HTTP_SOURCES = {"audius", "archive", "jamendo", "direct"}
METADATA_REDIRECT_SOURCES = {"spotify", "youtube", "deezer", "apple"}


# ---------------------------------------------------------------------------
# Authoritative metadata enrichment (Genius + Deezer + iTunes)
# ---------------------------------------------------------------------------

def _extract_year(val: Optional[str | int]) -> str:
    if not val:
        return ""
    m = re.search(r"\b(19\d{2}|20\d{2})\b", str(val))
    return m.group(1) if m else ""


async def fetch_genius_metadata(query: str) -> dict:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; SoundWaveBot/2.0)"}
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


async def enrich_metadata(artist: str, title: str, fallback_cover: str = "") -> dict:
    query = f"{artist} {title}".strip() if artist and artist != "Неизвестный исполнитель" else title
    query = re.sub(r"\s*[\(\[](official|audio|video|lyric|lyrics|hd|hq|prod\..*?)[\)\]]", "", query, flags=re.I).strip()
    if not query:
        return {"title": title, "artist": artist, "cover_url": fallback_cover, "album": "", "year": "", "genius_url": "", "meta_sources": []}

    genius, deezer, itunes = await asyncio.gather(
        fetch_genius_metadata(query),
        fetch_deezer_metadata(query),
        fetch_itunes_metadata(query),
    )

    used = [src["source"] for src in (genius, deezer, itunes) if src]
    return {
        "title": genius.get("title") or deezer.get("title") or itunes.get("title") or title,
        "artist": genius.get("artist") or deezer.get("artist") or itunes.get("artist") or artist,
        "album": deezer.get("album") or itunes.get("album") or "",
        "year": genius.get("year") or itunes.get("year") or "",
        "cover_url": deezer.get("cover_url") or itunes.get("cover_url") or genius.get("cover_url") or fallback_cover,
        "genius_url": genius.get("genius_url") or "",
        "meta_sources": used,
    }


# ---------------------------------------------------------------------------
# Link Metadata Resolvers (Spotify, Deezer, Apple Music, YouTube)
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
        raise ValueError("Поддерживаются прямые ссылки на треки Deezer (deezer.com/track/...).")
    tid = m.group(1)
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(f"https://api.deezer.com/track/{tid}")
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
        raise ValueError("Не удалось определить ID трека в ссылке Apple Music.")
    tid = m.group(1)
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get("https://itunes.apple.com/lookup", params={"id": tid})
        if r.status_code == 200:
            items = r.json().get("results") or []
            if items:
                it = items[0]
                artist = clean_str(it.get("artistName"))
                title = clean_str(it.get("trackName") or it.get("collectionName"))
                art = clean_str(it.get("artworkUrl100")).replace("100x100bb", "600x600bb")
                if title:
                    return (f"{artist} - {title}" if artist else title), art
    raise ValueError("Не удалось получить данные трека из Apple Music.")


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


# ---------------------------------------------------------------------------
# Multi-source NON-YouTube Search (SoundCloud + Audius + Bandcamp + Archive + Jamendo)
# ---------------------------------------------------------------------------

def _search_soundcloud_sync(query: str, limit: int = 5) -> list[dict]:
    opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "extract_flat": True,
        "noplaylist": True,
    }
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


async def _search_audius(query: str, limit: int = 4) -> list[dict]:
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://api.audius.co/v1/tracks/search",
                params={"query": query, "app_name": "soundwave"},
            )
            if r.status_code != 200:
                return []
            for item in (r.json().get("data") or [])[:limit]:
                tid = item.get("id")
                if not tid:
                    continue
                artwork = item.get("artwork") or {}
                thumb = clean_str(artwork.get("480x480") or artwork.get("150x150"))
                user = item.get("user") or {}
                results.append({
                    "title": clean_str(item.get("title"), "Без названия"),
                    "artist": clean_str(user.get("name") or user.get("handle"), "Неизвестный исполнитель"),
                    "duration": int(item.get("duration") or 0),
                    "url": f"https://api.audius.co/v1/tracks/{tid}/stream?app_name=soundwave",
                    "thumbnail": thumb,
                    "source": "audius",
                })
    except Exception as exc:
        log.warning("Audius search failed: %s", exc)
    return results


async def _search_bandcamp(query: str, limit: int = 3) -> list[dict]:
    """Find public Bandcamp track URLs and let yt-dlp fetch the audio stream."""
    results: list[dict] = []
    try:
        headers = {"User-Agent": "Mozilla/5.0 (compatible; SoundWaveBot/2.0)"}
        async with httpx.AsyncClient(timeout=8.0, headers=headers, follow_redirects=True) as client:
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
                results.append({
                    "title": slug,
                    "artist": sub,
                    "duration": 0,
                    "url": url,
                    "thumbnail": "",
                    "source": "bandcamp",
                })
                if len(results) >= limit:
                    break
    except Exception as exc:
        log.warning("Bandcamp search failed: %s", exc)
    return results


async def _search_archive(query: str, limit: int = 3) -> list[dict]:
    """Search Internet Archive free audio items with direct MP3 links."""
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://archive.org/advancedsearch.php",
                params={
                    "q": f'({query}) AND mediatype:audio AND format:("VBR MP3" OR "MP3")',
                    "fl[]": ["identifier", "title", "creator"],
                    "rows": str(limit * 2),
                    "output": "json",
                },
            )
            if r.status_code != 200:
                return []
            docs = ((r.json().get("response") or {}).get("docs")) or []
            for doc in docs:
                ident = doc.get("identifier")
                if not ident:
                    continue
                meta_r = await client.get(f"https://archive.org/metadata/{ident}/files", timeout=6.0)
                if meta_r.status_code != 200:
                    continue
                files = meta_r.json().get("result") or []
                mp3 = next(
                    (f for f in files if str(f.get("name", "")).lower().endswith(".mp3") and int(f.get("size") or 0) < MAX_TG_FILE_BYTES),
                    None,
                )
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
        log.warning("Internet Archive search failed: %s", exc)
    return results


async def _search_jamendo(query: str, limit: int = 3) -> list[dict]:
    """Optional Jamendo CC catalog search (requires JAMENDO_CLIENT_ID env var)."""
    if not JAMENDO_CLIENT_ID:
        return []
    results: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://api.jamendo.com/v3.0/tracks/",
                params={
                    "client_id": JAMENDO_CLIENT_ID,
                    "format": "json",
                    "limit": limit,
                    "search": query,
                    "audioformat": "mp32",
                },
            )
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


async def search_all_sources(query: str, limit: int = 10) -> list[dict]:
    """Parallel search across SoundCloud, Audius, Bandcamp, Internet Archive, and Jamendo — zero YouTube."""
    pools = await asyncio.gather(
        asyncio.to_thread(_search_soundcloud_sync, query, 5),
        _search_audius(query, 4),
        _search_bandcamp(query, 3),
        _search_archive(query, 2),
        _search_jamendo(query, 3),
    )
    merged: list[dict] = []
    seen = set()
    max_len = max((len(p) for p in pools), default=0)
    for i in range(max_len):
        for pool in pools:
            if i < len(pool):
                item = pool[i]
                if item["url"] not in seen:
                    seen.add(item["url"])
                    merged.append(item)
            if len(merged) >= limit:
                return merged
    return merged[:limit]


# ---------------------------------------------------------------------------
# Download helpers
# ---------------------------------------------------------------------------

async def _download_direct_http(url: str, tmp_dir: str) -> dict:
    out_path = Path(tmp_dir) / "track.mp3"
    total = 0
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        async with client.stream("GET", url) as r:
            if r.status_code != 200:
                raise ValueError(f"Источник вернул HTTP {r.status_code}")
            ctype = (r.headers.get("content-type") or "audio/mpeg").split(";")[0].strip()
            with out_path.open("wb") as f:
                async for chunk in r.aiter_bytes(chunk_size=65536):
                    total += len(chunk)
                    if total > MAX_TG_FILE_BYTES:
                        raise ValueError("Файл больше 20 МБ (лимит Telegram Bot API)")
                    f.write(chunk)
    if total == 0:
        raise ValueError("Пустой аудиопоток")
    return {
        "path": out_path,
        "size": total,
        "mime_type": ctype if ctype.startswith("audio/") else "audio/mpeg",
        "title": "",
        "artist": "",
        "duration": 0,
        "thumbnail": "",
    }


def _download_ytdlp_sync(target_url: str, tmp_dir: str) -> dict:
    has_ffmpeg = bool(shutil.which("ffmpeg"))
    outtmpl = os.path.join(tmp_dir, "track.%(ext)s")
    opts = {
        "quiet": True,
        "no_warnings": True,
        "noplaylist": True,
        "outtmpl": outtmpl,
        "format": "bestaudio[filesize<19M]/bestaudio[ext=mp3]/bestaudio[ext=m4a]/bestaudio/best",
        "max_filesize": MAX_TG_FILE_BYTES,
    }
    if has_ffmpeg:
        opts["postprocessors"] = [{
            "key": "FFmpegExtractAudio",
            "preferredcodec": "mp3",
            "preferredquality": "192",
        }]

    with yt_dlp.YoutubeDL(opts) as ydl:
        info = ydl.extract_info(target_url, download=True)
        if not info:
            raise ValueError("Не удалось получить трек")
        if "entries" in info and info["entries"]:
            info = info["entries"][0]

    files = [f for f in Path(tmp_dir).iterdir() if f.is_file() and f.suffix.lower() not in (".part", ".ytdl")]
    if not files:
        raise ValueError("Аудиофайл не скачался (возможно, больше 20 МБ или недоступен)")
    audio_path = max(files, key=lambda p: p.stat().st_size)

    raw_title = clean_str(info.get("track") or info.get("title"), "Без названия")
    raw_artist = clean_str(info.get("artist") or info.get("creator") or info.get("uploader"), "")
    artist, title = split_artist_title(raw_title, raw_artist)

    ext = audio_path.suffix.lower()
    mime_map = {
        ".mp3": "audio/mpeg",
        ".m4a": "audio/mp4",
        ".ogg": "audio/ogg",
        ".opus": "audio/ogg",
        ".flac": "audio/flac",
        ".wav": "audio/wav",
        ".webm": "audio/webm",
    }
    return {
        "path": audio_path,
        "size": audio_path.stat().st_size,
        "mime_type": mime_map.get(ext, "audio/mpeg"),
        "title": title,
        "artist": artist,
        "duration": int(info.get("duration") or 0),
        "thumbnail": clean_str(info.get("thumbnail")),
    }


# ---------------------------------------------------------------------------
# DeezerMusicBot-style Catalog Browse (Albums & Artists via Deezer public API)
# ---------------------------------------------------------------------------

async def deezer_search_albums(query: str, limit: int = 5) -> list[dict]:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get("https://api.deezer.com/search/album", params={"q": query, "limit": limit})
            if r.status_code != 200:
                return []
            return [
                {
                    "id": a["id"],
                    "title": clean_str(a.get("title")),
                    "artist": clean_str((a.get("artist") or {}).get("name")),
                    "nb_tracks": a.get("nb_tracks", 0),
                }
                for a in (r.json().get("data") or [])
                if a.get("id")
            ]
    except Exception:
        return []


async def deezer_album_tracks(album_id: int) -> tuple[str, list[dict]]:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(f"https://api.deezer.com/album/{album_id}")
            if r.status_code != 200:
                return "Альбом", []
            data = r.json()
            album_name = clean_str(data.get("title"), "Альбом")
            cover = clean_str(data.get("cover_xl") or data.get("cover_big"))
            year = _extract_year(data.get("release_date"))
            tracks = []
            for t in ((data.get("tracks") or {}).get("data") or [])[:15]:
                tracks.append({
                    "title": clean_str(t.get("title")),
                    "artist": clean_str((t.get("artist") or {}).get("name")),
                    "duration": int(t.get("duration") or 0),
                    "album": album_name,
                    "year": year,
                    "cover_url": cover,
                })
            return album_name, tracks
    except Exception:
        return "Альбом", []


async def deezer_search_artists(query: str, limit: int = 5) -> list[dict]:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get("https://api.deezer.com/search/artist", params={"q": query, "limit": limit})
            if r.status_code != 200:
                return []
            return [
                {
                    "id": a["id"],
                    "name": clean_str(a.get("name")),
                    "nb_fan": a.get("nb_fan", 0),
                }
                for a in (r.json().get("data") or [])
                if a.get("id")
            ]
    except Exception:
        return []


async def deezer_artist_top(artist_id: int) -> tuple[str, list[dict]]:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            info_r, top_r = await asyncio.gather(
                client.get(f"https://api.deezer.com/artist/{artist_id}"),
                client.get(f"https://api.deezer.com/artist/{artist_id}/top", params={"limit": 8}),
            )
            name = clean_str(info_r.json().get("name"), "Исполнитель") if info_r.status_code == 200 else "Исполнитель"
            tracks = []
            if top_r.status_code == 200:
                for t in top_r.json().get("data") or []:
                    album = t.get("album") or {}
                    tracks.append({
                        "title": clean_str(t.get("title")),
                        "artist": clean_str((t.get("artist") or {}).get("name") or name),
                        "duration": int(t.get("duration") or 0),
                        "album": clean_str(album.get("title")),
                        "year": "",
                        "cover_url": clean_str(album.get("cover_xl") or album.get("cover_big")),
                    })
            return name, tracks
    except Exception:
        return "Исполнитель", []


# ---------------------------------------------------------------------------
# Telegram Bot UI helpers
# ---------------------------------------------------------------------------

def main_menu_kb() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="🔍 Поиск трека", callback_data="menu:search"),
            InlineKeyboardButton(text="💿 Альбомы", callback_data="menu:album"),
        ],
        [
            InlineKeyboardButton(text="🎤 Артисты", callback_data="menu:artist"),
            InlineKeyboardButton(text="🎵 Мои треки", callback_data="tracks:0"),
        ],
        [
            InlineKeyboardButton(text="📂 Плейлисты", callback_data="pls:0"),
            InlineKeyboardButton(text="❤️ Любимые", callback_data="liked:0"),
        ],
        [
            InlineKeyboardButton(text="📖 Источники и помощь", callback_data="menu:help"),
        ],
    ])


def track_card_kb(track: dict) -> InlineKeyboardMarkup:
    liked = bool(track.get("liked", False))
    tid = track["id"]
    rows = [
        [
            InlineKeyboardButton(
                text="💚 В любимых" if liked else "🤍 В любимые",
                callback_data=f"trk:like:{tid}",
            ),
            InlineKeyboardButton(text="🗑 Удалить", callback_data=f"trk:del:{tid}"),
        ],
    ]
    if track.get("genius_url"):
        rows.append([InlineKeyboardButton(text="📝 Текст и инфо на Genius", url=track["genius_url"])])
    rows.append([
        InlineKeyboardButton(text="🎵 Все треки", callback_data="tracks:0"),
        InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home"),
    ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def search_results_kb(results: list[dict], active_filter: str = "all") -> InlineKeyboardMarkup:
    present = {r["source"] for r in results}
    filter_row = [InlineKeyboardButton(text="✓ Все" if active_filter == "all" else "Все", callback_data="flt:all")]
    for src, tag in (("soundcloud", "SC"), ("audius", "AU"), ("bandcamp", "BC"), ("archive", "IA"), ("jamendo", "JM")):
        if src in present:
            label = f"✓ {tag}" if active_filter == src else tag
            filter_row.append(InlineKeyboardButton(text=label, callback_data=f"flt:{src}"))

    rows = [filter_row] if len(filter_row) > 2 else []
    shown = 0
    for idx, item in enumerate(results):
        if active_filter != "all" and item["source"] != active_filter:
            continue
        dur = fmt_duration(item.get("duration"))
        tag = SHORT_TAGS.get(item.get("source"), "??")
        label = f"⬇️ [{tag}] {item['title'][:28]} · {dur}"
        rows.append([InlineKeyboardButton(text=label, callback_data=f"dl:{idx}")])
        shown += 1
        if shown >= 6:
            break
    rows.append([
        InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home"),
        InlineKeyboardButton(text="✖ Закрыть", callback_data="close"),
    ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def user_tracks_page_kb(user_tracks: list[dict], page: int, prefix: str = "tracks") -> InlineKeyboardMarkup:
    total = len(user_tracks)
    start = page * TRACKS_PER_PAGE
    chunk = user_tracks[start : start + TRACKS_PER_PAGE]
    rows = []
    for t in chunk:
        heart = "💚 " if t.get("liked") else ""
        dur = fmt_duration(t.get("duration"))
        rows.append([InlineKeyboardButton(
            text=f"{heart}{t['artist'][:18]} — {t['title'][:22]} ({dur})",
            callback_data=f"trk:show:{t['id']}",
        )])

    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton(text="◀️", callback_data=f"{prefix}:{page - 1}"))
    pages = max(1, (total + TRACKS_PER_PAGE - 1) // TRACKS_PER_PAGE)
    nav.append(InlineKeyboardButton(text=f"{page + 1}/{pages}", callback_data="noop"))
    if start + TRACKS_PER_PAGE < total:
        nav.append(InlineKeyboardButton(text="▶️", callback_data=f"{prefix}:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def welcome_text(user: Optional[dict]) -> str:
    if user:
        t_count = sum(1 for t in db_cache["tracks"] if t["user_id"] == user["id"])
        p_count = sum(1 for p in db_cache["playlists"] if p["user_id"] == user["id"])
        return (
            f"🎛 <b>{esc(APP_NAME)}</b>\n"
            f"Привет, <b>@{esc(user['username'])}</b>! Аккаунт подключён.\n\n"
            f"📊 В медиатеке: <b>{t_count}</b> треков · <b>{p_count}</b> плейлистов\n\n"
            f"<b>Как искать (без YouTube):</b>\n"
            f"• <b>Название песни</b> — SoundCloud, Audius, Bandcamp, Archive\n"
            f"• <code>/album &lt;название&gt;</code> — треклист альбома\n"
            f"• <code>/artist &lt;имя&gt;</code> — топ треков артиста\n"
            f"• <b>Ссылки</b> — SoundCloud, Bandcamp, Яндекс, Spotify, Deezer, Apple Music, Audiomack, Mixcloud, Hearthis, Archive\n"
            f"• <b>Inline-режим</b> — <code>@бот название</code> в любом чате\n\n"
            f"📚 Метаданные: <b>Genius</b>, <b>Deezer</b> и <b>iTunes</b>."
        )
    return (
        f"🎛 <b>{esc(APP_NAME)}</b>\n\n"
        f"Твоя личная медиатека прямо в Telegram.\n"
        f"Создай аккаунт в веб-приложении, нажми <b>«Загрузить»</b> и запусти бота по ссылке привязки."
    )


def help_text() -> str:
    jamendo_note = " (подключён)" if JAMENDO_CLIENT_ID else " (нужен JAMENDO_CLIENT_ID)"
    return (
        f"📖 <b>Источники и команды — «{esc(APP_NAME)}»</b>\n\n"
        f"<b>🔍 Поиск аудио (без YouTube)</b>\n"
        f"• <b>[SC] SoundCloud</b>\n"
        f"• <b>[AU] Audius</b> (прямой MP3)\n"
        f"• <b>[BC] Bandcamp</b>\n"
        f"• <b>[IA] Internet Archive</b>\n"
        f"• <b>[JM] Jamendo</b>{jamendo_note}\n\n"
        f"<b>🔗 Поддерживаемые ссылки</b>\n"
        f"• Прямая загрузка: SoundCloud, Bandcamp, Яндекс Музыка, Audius, Audiomack, Mixcloud, Hearthis.at, Internet Archive, прямые MP3/M4A/FLAC\n"
        f"• Умный поиск по метаданным: Spotify, Deezer, Apple Music, YouTube → качаем из открытых источников выше\n\n"
        f"<b>📚 Метаданные</b>\n"
        f"Genius (название, артист, год, текст), Deezer (альбом, обложка), iTunes.\n\n"
        f"<b>⚡️ Команды</b>\n"
        f"/start — меню\n"
        f"/search &lt;трек&gt; — поиск с фильтром по источникам\n"
        f"/album &lt;альбом&gt; — поиск альбома и загрузка треков\n"
        f"/artist &lt;артист&gt; — топ треков исполнителя\n"
        f"/tracks — моя медиатека\n"
        f"/playlists — плейлисты\n"
        f"/help — эта справка"
    )


def format_track_added(track: dict) -> str:
    badge = SOURCE_BADGES.get(track.get("source", "telegram"), "Трек")
    dur = fmt_duration(track.get("duration"))
    meta_parts = []
    if track.get("album"):
        meta_parts.append(f"💿 {esc(track['album'])}")
    if track.get("year"):
        meta_parts.append(f"📅 {esc(track['year'])}")
    meta_line = ("  ·  ".join(meta_parts) + "\n") if meta_parts else ""
    meta_src = f" · мета: {esc(track['meta_source'])}" if track.get("meta_source") else ""
    return (
        f"✅ <b>Добавлено в медиатеку</b>\n\n"
        f"🎵 <b>{esc(track['title'])}</b>\n"
        f"👤 {esc(track['artist'])}\n"
        f"{meta_line}"
        f"⏱ {dur}  ·  {esc(badge)}{meta_src}"
    )


# ---------------------------------------------------------------------------
# Bot instance & handlers
# ---------------------------------------------------------------------------

bot: Optional[Bot] = Bot(token=BOT_TOKEN) if BOT_TOKEN else None
dp = Dispatcher()


async def ensure_linked(event: types.Message | types.CallbackQuery) -> Optional[dict]:
    user = get_user_by_tg(event.from_user.id)
    if not user:
        msg = "❌ Сначала привяжи аккаунт через веб-приложение (кнопка «Загрузить»)."
        if isinstance(event, types.CallbackQuery):
            await event.answer("Сначала привяжи аккаунт на сайте", show_alert=True)
        else:
            await event.answer(msg)
        return None
    return user


async def save_track_entry(
    user: dict,
    *,
    title: str,
    artist: str,
    file_id: str,
    mime_type: str,
    duration: int,
    cover_url: str,
    source: str,
    album: str = "",
    year: str = "",
    genius_url: str = "",
    meta_source: str = "",
) -> dict:
    new_id = max((t["id"] for t in db_cache["tracks"]), default=0) + 1
    track = {
        "id": new_id,
        "user_id": user["id"],
        "title": title,
        "artist": artist,
        "album": album,
        "year": year,
        "file_id": file_id,
        "mime_type": mime_type,
        "duration": duration,
        "cover_url": cover_url,
        "genius_url": genius_url,
        "meta_source": meta_source,
        "source": source,
        "liked": False,
    }
    db_cache["tracks"].append(track)
    await save_db()
    return track


async def process_link_download(
    chat_id: int,
    status_msg: types.Message,
    user: dict,
    url: str,
    preset_title: str = "",
    preset_artist: str = "",
    preset_cover: str = "",
    preset_album: str = "",
    preset_year: str = "",
    preset_duration: int = 0,
    source_override: str = "",
):
    source = source_override or detect_source(url)
    target_url = url
    fallback_cover = preset_cover

    try:
        if source in METADATA_REDIRECT_SOURCES:
            label = SOURCE_BADGES.get(source, source).split(" →")[0]
            await status_msg.edit_text(
                f"🔎 <b>{esc(label)}</b> · получаю название, ищу аудио в открытых источниках...",
                parse_mode="HTML",
            )
            if source == "spotify":
                query, thumb = await resolve_spotify_query(url)
            elif source == "deezer":
                query, thumb = await resolve_deezer_query(url)
            elif source == "apple":
                query, thumb = await resolve_apple_query(url)
            else:
                query, thumb = await asyncio.to_thread(_extract_link_title_sync, url)

            if not query:
                raise ValueError("Не удалось распознать название трека.")
            if thumb and not fallback_cover:
                fallback_cover = thumb
            matches = await search_all_sources(query, limit=3)
            if not matches:
                raise ValueError(f"Не удалось найти «{query}» ни в одном открытом источнике.")
            picked = matches[0]
            target_url = picked["url"]
            source = picked["source"]
            if not preset_title:
                preset_title = picked["title"]
            if not preset_artist:
                preset_artist = picked["artist"]
            if not preset_duration:
                preset_duration = picked.get("duration", 0)
            if not fallback_cover:
                fallback_cover = picked.get("thumbnail", "")

        label = SOURCE_BADGES.get(source, "Ссылка")
        await status_msg.edit_text(f"⬇️ <b>{esc(label)}</b> · скачиваю аудио...", parse_mode="HTML")

        with tempfile.TemporaryDirectory(prefix="sw_dl_") as tmp_dir:
            if source in DIRECT_HTTP_SOURCES:
                data = await _download_direct_http(target_url, tmp_dir)
            else:
                data = await asyncio.to_thread(_download_ytdlp_sync, target_url, tmp_dir)

            if data["size"] > MAX_TG_FILE_BYTES:
                await status_msg.edit_text(
                    "⚠️ Файл больше <b>20 МБ</b> — Telegram Bot API не позволяет стримить такие файлы.",
                    parse_mode="HTML",
                )
                return

            raw_title = preset_title or data["title"] or "Без названия"
            raw_artist = preset_artist or data["artist"] or "Неизвестный исполнитель"
            raw_duration = preset_duration or data["duration"] or 0

            await status_msg.edit_text("📚 Обогащаю метаданные (<b>Genius</b> / <b>Deezer</b> / <b>iTunes</b>)...", parse_mode="HTML")
            meta = await enrich_metadata(raw_artist, raw_title, fallback_cover=fallback_cover or data["thumbnail"])

            await status_msg.edit_text("📤 <b>Загружаю в медиатеку...</b>", parse_mode="HTML")
            sent = await bot.send_audio(
                chat_id=chat_id,
                audio=FSInputFile(str(data["path"])),
                title=meta["title"],
                performer=meta["artist"],
                duration=raw_duration or None,
                disable_notification=True,
            )
            media = sent.audio or sent.document
            track = await save_track_entry(
                user,
                title=meta["title"],
                artist=meta["artist"],
                album=preset_album or meta["album"],
                year=preset_year or meta["year"],
                genius_url=meta["genius_url"],
                meta_source=", ".join(meta["meta_sources"]),
                file_id=media.file_id,
                mime_type=data["mime_type"],
                duration=raw_duration or getattr(media, "duration", 0) or 0,
                cover_url=meta["cover_url"],
                source=source,
            )
            await status_msg.edit_text(
                format_track_added(track),
                parse_mode="HTML",
                reply_markup=track_card_kb(track),
            )
    except Exception as exc:
        log.warning("Download failed for %s: %s", url, exc)
        await status_msg.edit_text(
            f"❌ <b>Не удалось загрузить трек</b>\n<code>{esc(str(exc)[:280])}</code>\n\n"
            f"Попробуй выбрать другой источник из результатов поиска.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]
            ]),
        )


def render_search_message(query: str, results: list[dict], meta: dict, active_filter: str = "all") -> str:
    lines = []
    if meta.get("meta_sources"):
        extra = f" ({esc(meta['album'])}" + (f", {esc(meta['year'])}" if meta.get("year") else "") + ")" if meta.get("album") else ""
        lines.append(
            f"📚 <b>{esc(meta['artist'])} — {esc(meta['title'])}</b>{extra}\n"
            f"<i>Мета: {esc(', '.join(meta['meta_sources']))}</i>\n"
        )
    filtered = [r for r in results if active_filter == "all" or r["source"] == active_filter]
    flt_label = f" · {SOURCE_BADGES.get(active_filter, active_filter)}" if active_filter != "all" else ""
    lines.append(f"🎧 <b>Источники (без YouTube){flt_label}:</b>\n")
    for i, r in enumerate(filtered[:6], 1):
        src_name = SOURCE_BADGES.get(r["source"], r["source"])
        lines.append(
            f"<b>{i}.</b> {esc(r['title'])}\n"
            f"    <i>{esc(r['artist'])} · {fmt_duration(r['duration'])} · {esc(src_name)}</i>"
        )
    lines.append("\nНажми на трек — скачаю и добавлю в приложение.")
    return "\n".join(lines)


async def run_search(msg: types.Message, user: dict, query: str):
    query = query.strip()
    if len(query) < 2:
        await msg.answer("✏️ Напиши хотя бы 2 символа для поиска.")
        return
    status = await msg.answer(
        f"🔍 Ищу <b>«{esc(query)}»</b> по SoundCloud, Audius, Bandcamp, Archive...",
        parse_mode="HTML",
    )
    results, meta = await asyncio.gather(
        search_all_sources(query, limit=12),
        enrich_metadata("", query),
    )
    if not results:
        await status.edit_text(
            f"😕 По запросу <b>«{esc(query)}»</b> ничего не нашлось в открытых источниках.",
            parse_mode="HTML",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]
            ]),
        )
        return

    search_cache[user["tg_id"]] = (
        time.time() + SEARCH_CACHE_TTL,
        {"query": query, "results": results, "meta": meta},
    )
    await status.edit_text(
        render_search_message(query, results, meta, "all"),
        parse_mode="HTML",
        reply_markup=search_results_kb(results, "all"),
    )


@dp.inline_query()
async def inline_search(iq: types.InlineQuery):
    q = (iq.query or "").strip()
    if len(q) < 2:
        await iq.answer([], cache_time=5)
        return
    results = await search_all_sources(q, limit=6)
    items = []
    for idx, r in enumerate(results):
        src_name = SOURCE_BADGES.get(r["source"], r["source"])
        items.append(InlineQueryResultArticle(
            id=f"sw_{idx}_{secrets.token_hex(3)}",
            title=r["title"],
            description=f"{r['artist']} · {fmt_duration(r['duration'])} · {src_name}",
            input_message_content=InputTextMessageContent(message_text=r["url"]),
            thumbnail_url=r["thumbnail"] or None,
        ))
    await iq.answer(items, cache_time=30, is_personal=False)


@dp.message(Command("start"))
async def cmd_start(msg: types.Message):
    args = (msg.text or "").split(maxsplit=1)
    if len(args) == 2:
        code = args[1].strip()
        user = next((u for u in db_cache["users"] if u.get("tg_code") == code), None)
        if user:
            user["tg_id"] = msg.from_user.id
            await save_db()
            await msg.answer(
                f"✅ Аккаунт <b>@{esc(user['username'])}</b> успешно привязан!\n\n" + welcome_text(user),
                parse_mode="HTML",
                reply_markup=main_menu_kb(),
            )
            return
    user = get_user_by_tg(msg.from_user.id)
    await msg.answer(welcome_text(user), parse_mode="HTML", reply_markup=main_menu_kb())


@dp.message(Command("help"))
async def cmd_help(msg: types.Message):
    await msg.answer(
        help_text(),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]
        ]),
    )


@dp.message(Command("search"))
async def cmd_search(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    parts = (msg.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer("🔍 Напиши запрос, например: <code>/search Daft Punk Instant Crush</code>", parse_mode="HTML")
        return
    await run_search(msg, user, parts[1])


@dp.message(Command("album"))
async def cmd_album(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    parts = (msg.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer("💿 Пример: <code>/album Random Access Memories</code>", parse_mode="HTML")
        return
    albums = await deezer_search_albums(parts[1].strip(), limit=6)
    if not albums:
        await msg.answer("😕 Альбомы не найдены.")
        return
    rows = [
        [InlineKeyboardButton(text=f"💿 {a['artist'][:18]} — {a['title'][:24]} ({a['nb_tracks']})", callback_data=f"alb:{a['id']}")]
        for a in albums
    ]
    rows.append([InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")])
    await msg.answer("💿 <b>Найденные альбомы:</b>", parse_mode="HTML", reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


@dp.message(Command("artist"))
async def cmd_artist(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    parts = (msg.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await msg.answer("🎤 Пример: <code>/artist Stromae</code>", parse_mode="HTML")
        return
    artists = await deezer_search_artists(parts[1].strip(), limit=6)
    if not artists:
        await msg.answer("😕 Исполнители не найдены.")
        return
    rows = [
        [InlineKeyboardButton(text=f"🎤 {a['name'][:36]}", callback_data=f"art:{a['id']}")]
        for a in artists
    ]
    rows.append([InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")])
    await msg.answer("🎤 <b>Найденные исполнители:</b>", parse_mode="HTML", reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


@dp.message(Command("tracks"))
async def cmd_tracks(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    rows = sorted((t for t in db_cache["tracks"] if t["user_id"] == user["id"]), key=lambda x: x["id"], reverse=True)
    if not rows:
        await msg.answer("🎵 Твоя медиатека пока пуста. Отправь название песни или ссылку!", reply_markup=main_menu_kb())
        return
    await msg.answer(
        f"🎵 <b>Мои треки ({len(rows)}):</b>",
        parse_mode="HTML",
        reply_markup=user_tracks_page_kb(rows, 0, "tracks"),
    )


@dp.message(Command("playlists"))
async def cmd_playlists(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    pls = [p for p in db_cache["playlists"] if p["user_id"] == user["id"]]
    if not pls:
        await msg.answer("📂 Плейлистов пока нет. Создай их в веб-приложении!", reply_markup=main_menu_kb())
        return
    lines = ["📂 <b>Твои плейлисты:</b>\n"]
    for p in pls:
        lines.append(f"• <b>{esc(p['name'])}</b> — {len(p.get('track_ids', []))} треков")
    await msg.answer("\n".join(lines), parse_mode="HTML", reply_markup=main_menu_kb())


@dp.message(F.audio | F.document)
async def handle_audio(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    media = msg.audio or msg.document
    mime = media.mime_type or "audio/mpeg"
    fname = (media.file_name or "").lower()
    if not (mime.startswith("audio/") or fname.endswith((".flac", ".wav", ".mp3", ".m4a", ".ogg", ".opus"))):
        await msg.answer("⚠️ Это не аудиофайл. Пришли MP3, M4A, FLAC, WAV или OGG.")
        return

    if media.file_size and media.file_size > MAX_TG_FILE_BYTES:
        await msg.answer("⚠️ Файл больше 20 МБ — Telegram Bot API не отдаст его по ссылке для стриминга.")
        return

    if fname.endswith(".flac"):
        mime = "audio/flac"
    elif fname.endswith(".wav"):
        mime = "audio/wav"
    elif fname.endswith(".m4a"):
        mime = "audio/mp4"
    elif fname.endswith(".ogg") or fname.endswith(".opus"):
        mime = "audio/ogg"

    raw_title = getattr(media, "title", None) or (media.file_name.rsplit(".", 1)[0] if media.file_name else "Без названия")
    raw_artist = getattr(media, "performer", None) or ""
    artist, title = split_artist_title(raw_title, raw_artist)
    duration = getattr(media, "duration", 0) or 0
    meta = await enrich_metadata(artist, title)

    track = await save_track_entry(
        user,
        title=meta["title"],
        artist=meta["artist"],
        album=meta["album"],
        year=meta["year"],
        genius_url=meta["genius_url"],
        meta_source=", ".join(meta["meta_sources"]),
        file_id=media.file_id,
        mime_type=mime,
        duration=duration,
        cover_url=meta["cover_url"],
        source="telegram",
    )
    await msg.answer(
        format_track_added(track),
        parse_mode="HTML",
        reply_markup=track_card_kb(track),
    )


@dp.message(F.text & ~F.text.startswith("/"))
async def handle_text_or_link(msg: types.Message):
    user = await ensure_linked(msg)
    if not user:
        return
    text = (msg.text or "").strip()
    match = URL_RE.search(text)
    if match:
        url = match.group(0).rstrip(").,;!?")
        src = detect_source(url)
        label = SOURCE_BADGES.get(src, "Ссылка")
        status = await msg.answer(f"⏳ <b>{esc(label)}</b> · разбираю ссылку...", parse_mode="HTML")
        await process_link_download(msg.chat.id, status, user, url, source_override=src)
        return
    await run_search(msg, user, text)


@dp.callback_query(F.data == "noop")
async def cb_noop(cb: types.CallbackQuery):
    await cb.answer()


@dp.callback_query(F.data == "close")
async def cb_close(cb: types.CallbackQuery):
    await cb.answer()
    try:
        await cb.message.delete()
    except Exception:
        pass


@dp.callback_query(F.data.startswith("menu:"))
async def cb_menu(cb: types.CallbackQuery):
    action = cb.data.split(":", 1)[1]
    user = get_user_by_tg(cb.from_user.id)
    await cb.answer()
    back = InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]])
    if action == "home":
        await cb.message.edit_text(welcome_text(user), parse_mode="HTML", reply_markup=main_menu_kb())
    elif action == "help":
        await cb.message.edit_text(help_text(), parse_mode="HTML", reply_markup=back)
    elif action == "search":
        await cb.message.edit_text(
            "🔍 <b>Поиск трека (без YouTube)</b>\n\nОтправь название песни — я найду её в "
            "<b>SoundCloud</b>, <b>Audius</b>, <b>Bandcamp</b> и <b>Internet Archive</b>, "
            "а метаданные подтяну из <b>Genius / Deezer / iTunes</b>.",
            parse_mode="HTML",
            reply_markup=back,
        )
    elif action == "album":
        await cb.message.edit_text(
            "💿 <b>Поиск альбома</b>\n\nНапиши: <code>/album название альбома</code> — покажу треклист из Deezer.",
            parse_mode="HTML",
            reply_markup=back,
        )
    elif action == "artist":
        await cb.message.edit_text(
            "🎤 <b>Поиск исполнителя</b>\n\nНапиши: <code>/artist имя артиста</code> — покажу топ треков из Deezer.",
            parse_mode="HTML",
            reply_markup=back,
        )


@dp.callback_query(F.data.startswith("flt:"))
async def cb_filter_search(cb: types.CallbackQuery):
    flt = cb.data.split(":", 1)[1]
    cached = search_cache.get(cb.from_user.id)
    if not cached or time.time() > cached[0]:
        await cb.answer("Результаты устарели — выполни поиск заново", show_alert=True)
        return
    data = cached[1]
    await cb.answer()
    await cb.message.edit_text(
        render_search_message(data["query"], data["results"], data["meta"], flt),
        parse_mode="HTML",
        reply_markup=search_results_kb(data["results"], flt),
    )


@dp.callback_query(F.data.startswith("alb:"))
async def cb_open_album(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    alb_id = int(cb.data.split(":", 1)[1])
    await cb.answer("Загружаю треклист...")
    alb_name, tracks = await deezer_album_tracks(alb_id)
    if not tracks:
        await cb.message.edit_text("😕 Не удалось получить треклист альбома.")
        return
    meta_pick_cache[cb.from_user.id] = (time.time() + SEARCH_CACHE_TTL, tracks)
    rows = [
        [InlineKeyboardButton(text=f"⬇️ {i + 1}. {t['title'][:30]} ({fmt_duration(t['duration'])})", callback_data=f"pk:{i}")]
        for i, t in enumerate(tracks[:12])
    ]
    rows.append([InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")])
    await cb.message.edit_text(
        f"💿 <b>{esc(alb_name)}</b>\nНажми на трек — найду аудио без YouTube и добавлю в приложение:",
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )


@dp.callback_query(F.data.startswith("art:"))
async def cb_open_artist(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    art_id = int(cb.data.split(":", 1)[1])
    await cb.answer("Загружаю топ треков...")
    art_name, tracks = await deezer_artist_top(art_id)
    if not tracks:
        await cb.message.edit_text("😕 Не удалось получить треки исполнителя.")
        return
    meta_pick_cache[cb.from_user.id] = (time.time() + SEARCH_CACHE_TTL, tracks)
    rows = [
        [InlineKeyboardButton(text=f"⬇️ {i + 1}. {t['title'][:30]} ({fmt_duration(t['duration'])})", callback_data=f"pk:{i}")]
        for i, t in enumerate(tracks)
    ]
    rows.append([InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")])
    await cb.message.edit_text(
        f"🎤 <b>{esc(art_name)} — топ треков</b>\nНажми на трек — найду аудио без YouTube и добавлю в приложение:",
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )


@dp.callback_query(F.data.startswith("pk:"))
async def cb_pick_catalog_track(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    idx = int(cb.data.split(":", 1)[1])
    cached = meta_pick_cache.get(cb.from_user.id)
    if not cached or time.time() > cached[0] or idx >= len(cached[1]):
        await cb.answer("Список устарел — повтори запрос", show_alert=True)
        return
    t = cached[1][idx]
    query = f"{t['artist']} - {t['title']}".strip(" -")
    await cb.answer("Ищу аудио...")
    status = await cb.message.answer(f"🔎 Ищу аудио для <b>{esc(query)}</b>...", parse_mode="HTML")
    matches = await search_all_sources(query, limit=3)
    if not matches:
        await status.edit_text(f"😕 Не нашёл аудио для «{esc(query)}» в открытых источниках.", parse_mode="HTML")
        return
    picked = matches[0]
    await process_link_download(
        cb.message.chat.id,
        status,
        user,
        picked["url"],
        preset_title=t["title"],
        preset_artist=t["artist"],
        preset_album=t.get("album", ""),
        preset_year=t.get("year", ""),
        preset_cover=t.get("cover_url") or picked.get("thumbnail", ""),
        preset_duration=int(t.get("duration") or picked.get("duration") or 0),
        source_override=picked["source"],
    )


@dp.callback_query(F.data.startswith("tracks:") | F.data.startswith("liked:"))
async def cb_tracks_page(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    prefix, page_s = cb.data.split(":", 1)
    page = max(0, int(page_s))
    rows = sorted((t for t in db_cache["tracks"] if t["user_id"] == user["id"]), key=lambda x: x["id"], reverse=True)
    if prefix == "liked":
        rows = [t for t in rows if t.get("liked")]
        title = f"❤️ <b>Любимые треки ({len(rows)}):</b>"
        empty = "❤️ Любимых треков пока нет."
    else:
        title = f"🎵 <b>Мои треки ({len(rows)}):</b>"
        empty = "🎵 Медиатека пока пуста. Отправь название песни или ссылку!"
    await cb.answer()
    if not rows:
        await cb.message.edit_text(empty, parse_mode="HTML", reply_markup=main_menu_kb())
        return
    await cb.message.edit_text(title, parse_mode="HTML", reply_markup=user_tracks_page_kb(rows, page, prefix))


@dp.callback_query(F.data.startswith("pls:"))
async def cb_pls(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    pls = [p for p in db_cache["playlists"] if p["user_id"] == user["id"]]
    await cb.answer()
    if not pls:
        await cb.message.edit_text(
            "📂 Плейлистов пока нет. Создай их в веб-приложении!",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]
            ]),
        )
        return
    lines = ["📂 <b>Твои плейлисты:</b>\n"]
    for p in pls:
        lines.append(f"• <b>{esc(p['name'])}</b> — {len(p.get('track_ids', []))} треков")
    await cb.message.edit_text(
        "\n".join(lines),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🏠 Меню", callback_data="menu:home")]
        ]),
    )


@dp.callback_query(F.data.startswith("dl:"))
async def cb_download_search_item(cb: types.CallbackQuery):
    user = await ensure_linked(cb)
    if not user:
        return
    idx = int(cb.data.split(":", 1)[1])
    cached = search_cache.get(cb.from_user.id)
    if not cached or time.time() > cached[0] or idx >= len(cached[1]["results"]):
        await cb.answer("Результаты устарели — выполни поиск заново", show_alert=True)
        return
    item = cached[1]["results"][idx]
    await cb.answer("Начинаю загрузку...")
    status = await cb.message.answer(
        f"⏳ Готовлю: <b>{esc(item['title'])}</b> ({esc(SOURCE_BADGES.get(item['source'], item['source']))})",
        parse_mode="HTML",
    )
    artist, title = split_artist_title(item["title"], item.get("artist", ""))
    await process_link_download(
        cb.message.chat.id,
        status,
        user,
        item["url"],
        preset_title=title,
        preset_artist=artist,
        preset_cover=item.get("thumbnail", ""),
        preset_duration=int(item.get("duration") or 0),
        source_override=item.get("source", "soundcloud"),
    )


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
        await cb.answer("Добавлено в любимые" if track["liked"] else "Убрано из любимых")
        await cb.message.edit_reply_markup(reply_markup=track_card_kb(track))
    elif action == "del":
        db_cache["tracks"] = [t for t in db_cache["tracks"] if not (t["id"] == tid and t["user_id"] == user["id"])]
        for p in db_cache["playlists"]:
            if p["user_id"] == user["id"] and tid in p.get("track_ids", []):
                p["track_ids"].remove(tid)
        await save_db()
        await cb.answer("Трек удалён")
        await cb.message.edit_text("🗑 Трек удалён из медиатеки.", reply_markup=main_menu_kb())
    elif action == "show":
        await cb.answer()
        badge = SOURCE_BADGES.get(track.get("source", "telegram"), "Трек")
        extra = ""
        if track.get("album"):
            extra += f"\n💿 {esc(track['album'])}" + (f" ({esc(track['year'])})" if track.get("year") else "")
        await cb.message.edit_text(
            f"🎵 <b>{esc(track['title'])}</b>\n"
            f"👤 {esc(track['artist'])}{extra}\n"
            f"⏱ {fmt_duration(track.get('duration'))}  ·  {esc(badge)}",
            parse_mode="HTML",
            reply_markup=track_card_kb(track),
        )


# ---------------------------------------------------------------------------
# FastAPI app & REST API
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    await load_db()
    polling_task = None
    if bot:
        try:
            await bot.set_my_commands([
                BotCommand(command="start", description="Главное меню"),
                BotCommand(command="search", description="Поиск трека (без YouTube)"),
                BotCommand(command="album", description="Поиск альбома (Deezer)"),
                BotCommand(command="artist", description="Топ треков артиста (Deezer)"),
                BotCommand(command="tracks", description="Мои треки"),
                BotCommand(command="playlists", description="Мои плейлисты"),
                BotCommand(command="help", description="Источники и помощь"),
            ])
        except Exception as exc:
            log.warning("Could not set bot commands: %s", exc)
        polling_task = asyncio.create_task(dp.start_polling(bot, handle_signals=False))
    else:
        log.warning("BOT_TOKEN is not set — Telegram bot polling is disabled.")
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
    user = next((u for u in db_cache["users"] if u["username"] == uname and verify_pw(data.password, u["password_hash"])), None)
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
    if not bot:
        raise HTTPException(503, "Bot token is not configured")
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
    if not bot:
        return {"username": ""}
    me = await bot.get_me()
    return {"username": me.username}


@app.get("/")
def index():
    return FileResponse("static/index.html")
