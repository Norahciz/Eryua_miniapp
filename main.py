"""
Eryua Telegram Bot & Mini App API — Appwrite Function (Python 3.11, Zero External Dependencies)
===============================================================================================
Handles BOTH:
  1) Telegram Bot Webhook (EPUB upload, /import, /sync_cards, /addadmin, /deladmin, /admins, /repos, /reports)
  2) Mini App Interactive API (CORS + Telegram initData HMAC-SHA256 verification):
     - check_role          : تشخیص خودکار مالک / ادمین / کاربر عادی
     - admin_save_catalog  : حذف کتاب، تغییر چینش، تگ‌گذاری و دسته‌بندی مستقیم از مینی‌اپ
     - admin_manage_admins : افزودن یا حذف ادمین (فقط مالک)
     - get_comments        : دریافت نظرات کاربران برای هر کتاب
     - post_comment        : ثبت نظر جدید با گزینه اسپویل
     - delete_comment      : حذف نظر (ادمین یا نویسنده نظر)
     - submit_report       : ثبت گزارش خرابی کتاب/فصل/فایل + ارسال فوری پیام به مالک و ادمین‌ها در تلگرام
     - list_reports        : مشاهده گزارش‌های خرابی در پنل ادمین مینی‌اپ
     - resolve_report      : علامت‌گذاری گزارش به‌عنوان حل‌شده

Environment Variables in Appwrite Console > Functions > Settings > Variables:
  BOT_TOKEN          : توکن ربات تلگرام از BotFather
  OWNER_ID           : آیدی عددی تلگرام خودت (مالک اصلی)
  GITHUB_TOKEN       : توکن گیت‌هاب (Personal Access Token با دسترسی repo)
  GITHUB_OWNER       : نام کاربری گیت‌هاب (مثلا norahciz)
  CATALOG_REPO       : ریپوی اصلی مینی‌اپ (مثلا Eryua_miniapp)
  DEFAULT_BOOK_REPO  : ریپوی اول ذخیره کتاب‌ها (مثلا eryua-books-1)
  DEFAULT_MEDIA_REPO : ریپوی اول ذخیره عکس‌های دانشنامه (مثلا eryua-media-1)
  MINIAPP_URL        : آدرس مینی‌اپ (مثلا https://norahciz.github.io/Eryua_miniapp/)
"""

import base64
import hashlib
import hmac
import html as html_mod
import io
import json
import os
import posixpath
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile


CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Requested-With",
}


def env(name, default=""):
    return (os.environ.get(name) or default).strip()


def json_resp(context, payload, status=200):
    try:
        return context.res.json(payload, status, CORS_HEADERS)
    except TypeError:
        return context.res.json(payload)


# ---------------------------------------------------------------------------
# Telegram Bot API helpers (stdlib urllib)
# ---------------------------------------------------------------------------
def tg_api(method, payload=None):
    token = env("BOT_TOKEN")
    if not token:
        return {"ok": False, "error": "BOT_TOKEN missing"}
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tg_send(chat_id, text, reply_markup=None):
    body = {"chat_id": chat_id, "text": text}
    if reply_markup:
        body["reply_markup"] = reply_markup
    res = tg_api("sendMessage", body)
    if not res.get("ok"):
        print("TG_SEND_ERR:", res)
    return res


def tg_download_file(file_id):
    info = tg_api("getFile", {"file_id": file_id})
    if not info.get("ok"):
        raise RuntimeError("فایل در تلگرام قابل دریافت نیست (شاید حجمش بالای ۲۰ مگابایت است؛ برای فایل‌های سنگین از دستور /import با لینک مستقیم یا گوگل‌درایو استفاده کنید).")
    file_path = info["result"]["file_path"]
    token = env("BOT_TOKEN")
    url = f"https://api.telegram.org/file/bot{token}/{file_path}"
    with urllib.request.urlopen(url, timeout=60) as resp:
        return resp.read()


def download_url_bytes(raw_url):
    url = raw_url.strip()
    m = re.search(r"drive\.google\.com/file/d/([^/]+)", url)
    if m:
        url = f"https://drive.google.com/uc?export=download&id={m.group(1)}"
    req = urllib.request.Request(url, headers={"User-Agent": "EryuaBot/1.0"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        return resp.read()


# ---------------------------------------------------------------------------
# Telegram WebApp initData HMAC-SHA256 Verification (Cryptographic Auth)
# ---------------------------------------------------------------------------
def verify_telegram_init_data(init_data):
    token = env("BOT_TOKEN")
    if not init_data or not token:
        return None
    try:
        pairs = urllib.parse.parse_qsl(init_data, keep_blank_values=True)
        data_map = dict(pairs)
        received_hash = data_map.pop("hash", "")
        if not received_hash:
            return None
        check_string = "\n".join(f"{k}={data_map[k]}" for k in sorted(data_map.keys()))
        secret_key = hmac.new(b"WebAppData", token.encode("utf-8"), hashlib.sha256).digest()
        calc_hash = hmac.new(secret_key, check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc_hash, received_hash):
            return None
        user_raw = data_map.get("user")
        if user_raw:
            return json.loads(user_raw)
        return None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# GitHub Contents API helpers (Multi-Repo Storage)
# ---------------------------------------------------------------------------
def gh_request(method, path, body=None):
    token = env("GITHUB_TOKEN")
    url = f"https://api.github.com{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "EryuaBot/1.0",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="ignore")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"message": raw}


def gh_get_json(repo, path, default_val):
    owner = env("GITHUB_OWNER", "norahciz")
    status, data = gh_request("GET", f"/repos/{owner}/{repo}/contents/{path}")
    if status == 200 and data.get("content"):
        raw = base64.b64decode(data["content"]).decode("utf-8")
        return json.loads(raw), data.get("sha")
    return default_val, None


_SEEN_UPDATES = set()
_SEEN_FILE = "/tmp/eryua_seen_updates.json"


def is_duplicate_update(update_id):
    if update_id is None:
        return False
    uid = str(update_id)
    if uid in _SEEN_UPDATES:
        return True
    seen = []
    try:
        if os.path.exists(_SEEN_FILE):
            with open(_SEEN_FILE, "r", encoding="utf-8") as sf:
                seen = json.load(sf) or []
    except Exception:
        seen = []
    if uid in seen:
        _SEEN_UPDATES.add(uid)
        return True
    seen.append(uid)
    seen = seen[-200:]
    _SEEN_UPDATES.add(uid)
    try:
        with open(_SEEN_FILE, "w", encoding="utf-8") as sf:
            json.dump(seen, sf)
    except Exception:
        pass
    return False


def gh_put_bytes(repo, path, raw_bytes, message="Upload by Eryua Bot"):
    owner = env("GITHUB_OWNER", "norahciz")
    b64_content = base64.b64encode(raw_bytes).decode("ascii")
    last_err = None
    for _attempt in range(2):
        status, existing = gh_request("GET", f"/repos/{owner}/{repo}/contents/{path}")
        payload = {
            "message": message,
            "content": b64_content,
        }
        if status == 200 and existing.get("sha"):
            payload["sha"] = existing["sha"]
        st, res = gh_request("PUT", f"/repos/{owner}/{repo}/contents/{path}", payload)
        if st in (200, 201):
            return f"https://{owner}.github.io/{repo}/{path}"
        last_err = res.get("message", st)
        if st != 409:
            break
    raise RuntimeError(f"خطای آپلود در گیت‌هاب ({repo}/{path}): {last_err}")


def gh_put_json(repo, path, obj, message="Update JSON by Eryua Bot"):
    raw = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
    return gh_put_bytes(repo, path, raw, message)


def gh_commit_many_texts(repo, path_to_text, message="Batch upload by Eryua Bot"):
    """Commit many UTF-8 text/JSON files in ONE atomic GitHub commit (4 HTTP requests total)."""
    if not path_to_text:
        return True
    owner = env("GITHUB_OWNER", "norahciz")
    st, ref_data = gh_request("GET", f"/repos/{owner}/{repo}/git/ref/heads/main")
    if st != 200 or not ref_data.get("object", {}).get("sha"):
        # Fallback if repo branch ref isn't ready
        for p, txt in path_to_text.items():
            gh_put_bytes(repo, p, txt.encode("utf-8"), message)
        return True
    head_sha = ref_data["object"]["sha"]
    st2, commit_data = gh_request("GET", f"/repos/{owner}/{repo}/git/commits/{head_sha}")
    if st2 != 200 or not commit_data.get("tree", {}).get("sha"):
        for p, txt in path_to_text.items():
            gh_put_bytes(repo, p, txt.encode("utf-8"), message)
        return True
    base_tree_sha = commit_data["tree"]["sha"]
    tree_entries = [
        {"path": p, "mode": "100644", "type": "blob", "content": txt}
        for p, txt in path_to_text.items()
    ]
    st3, tree_res = gh_request("POST", f"/repos/{owner}/{repo}/git/trees", {
        "base_tree": base_tree_sha,
        "tree": tree_entries,
    })
    if st3 not in (200, 201) or not tree_res.get("sha"):
        raise RuntimeError(f"خطای ساخت درخت گیت‌هاب ({repo}): {tree_res.get('message', st3)}")
    st4, new_commit = gh_request("POST", f"/repos/{owner}/{repo}/git/commits", {
        "message": message,
        "tree": tree_res["sha"],
        "parents": [head_sha],
    })
    if st4 not in (200, 201) or not new_commit.get("sha"):
        raise RuntimeError(f"خطای ساخت کامیت گیت‌هاب ({repo}): {new_commit.get('message', st4)}")
    st5, upd_res = gh_request("PATCH", f"/repos/{owner}/{repo}/git/refs/heads/main", {
        "sha": new_commit["sha"],
        "force": False,
    })
    if st5 not in (200, 201):
        raise RuntimeError(f"خطای به‌روزرسانی شاخه گیت‌هاب ({repo}): {upd_res.get('message', st5)}")
    return True



def gh_delete_paths(repo, prefixes=None, exact_paths=None, message="Delete book files by Eryua Bot"):
    """Atomically delete all blobs matching prefixes or exact_paths in ONE GitHub commit.
    Returns count of deleted files (0 if nothing matched or repo empty).
    """
    prefixes = [p.lstrip("/") for p in (prefixes or []) if p]
    exact_set = set(p.lstrip("/") for p in (exact_paths or []) if p)
    if not prefixes and not exact_set:
        return 0
    owner = env("GITHUB_OWNER", "norahciz")
    st, ref_data = gh_request("GET", f"/repos/{owner}/{repo}/git/ref/heads/main")
    if st != 200 or not ref_data.get("object", {}).get("sha"):
        return 0
    head_sha = ref_data["object"]["sha"]
    st2, commit_data = gh_request("GET", f"/repos/{owner}/{repo}/git/commits/{head_sha}")
    if st2 != 200 or not commit_data.get("tree", {}).get("sha"):
        return 0
    base_tree_sha = commit_data["tree"]["sha"]
    st_t, tree_data = gh_request("GET", f"/repos/{owner}/{repo}/git/trees/{base_tree_sha}?recursive=1")
    if st_t != 200 or not isinstance(tree_data.get("tree"), list):
        return 0
    matched = []
    for item in tree_data["tree"]:
        if item.get("type") != "blob":
            continue
        p = item.get("path", "")
        if p in exact_set or any(p.startswith(pref) for pref in prefixes):
            matched.append(p)
    if not matched:
        return 0
    delete_entries = [
        {"path": p, "mode": "100644", "type": "blob", "sha": None}
        for p in matched
    ]
    st3, tree_res = gh_request("POST", f"/repos/{owner}/{repo}/git/trees", {
        "base_tree": base_tree_sha,
        "tree": delete_entries,
    })
    if st3 not in (200, 201) or not tree_res.get("sha"):
        raise RuntimeError(f"خطای حذف فایل‌ها در گیت‌هاب ({repo}): {tree_res.get('message', st3)}")
    st4, new_commit = gh_request("POST", f"/repos/{owner}/{repo}/git/commits", {
        "message": message,
        "tree": tree_res["sha"],
        "parents": [head_sha],
    })
    if st4 not in (200, 201) or not new_commit.get("sha"):
        raise RuntimeError(f"خطای ساخت کامیت حذف ({repo}): {new_commit.get('message', st4)}")
    st5, upd_res = gh_request("PATCH", f"/repos/{owner}/{repo}/git/refs/heads/main", {
        "sha": new_commit["sha"],
        "force": False,
    })
    if st5 not in (200, 201):
        raise RuntimeError(f"خطای به‌روزرسانی شاخه پس از حذف ({repo}): {upd_res.get('message', st5)}")
    return len(matched)


def gh_list_dir_names(repo, dir_path="books"):
    """List immediate subfolder names inside a GitHub repo directory."""
    owner = env("GITHUB_OWNER", "norahciz")
    st, data = gh_request("GET", f"/repos/{owner}/{repo}/contents/{dir_path.strip('/')}")
    if st != 200 or not isinstance(data, list):
        return []
    return [item["name"] for item in data if item.get("type") == "dir" and item.get("name")]


def extract_book_slugs(book):
    """Collect every books/<slug> folder referenced by a catalog book entry (main + all merged volumes)."""
    slugs = set()
    if not isinstance(book, dict):
        return slugs
    bid = str(book.get("id") or "").strip()
    if bid:
        slugs.add(bid)

    def _pull_url(u):
        if not isinstance(u, str):
            return
        m = re.search(r"/books/([^/?#]+)", u)
        if m:
            slugs.add(m.group(1).strip())

    _pull_url(book.get("chaptersBaseUrl"))
    _pull_url(book.get("mediaBaseUrl"))
    _pull_url(book.get("cover"))
    for v in (book.get("volumes") or []):
        if isinstance(v, dict):
            if v.get("slug"):
                slugs.add(str(v["slug"]).strip())
            _pull_url(v.get("chaptersBaseUrl"))
    for ch in (book.get("chapters") or []):
        if isinstance(ch, dict):
            _pull_url(ch.get("chaptersBaseUrl"))
    return {s for s in slugs if s}


def hard_delete_book_assets(slugs, cfg):
    """Delete book chapters, media, and comments across activeBookRepo, activeMediaRepo, and legacy CATALOG_REPO."""
    slug_list = sorted({re.sub(r"[^a-zA-Z0-9._-]", "", str(s)) for s in slugs if s})
    if not slug_list:
        return {"bookFiles": 0, "mediaFiles": 0, "legacyComments": 0}
    book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
    media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")

    book_prefixes = []
    book_exact = []
    media_prefixes = []
    legacy_prefixes = []
    legacy_exact = []
    for s in slug_list:
        book_prefixes.append(f"books/{s}/")
        book_prefixes.append(f"comments/{s}_")
        book_exact.append(f"comments/{s}.json")
        media_prefixes.append(f"books/{s}/")
        legacy_prefixes.append(f"comments/{s}_")
        legacy_exact.append(f"comments/{s}.json")

    label = ", ".join(slug_list[:3]) + ("..." if len(slug_list) > 3 else "")
    res = {"bookFiles": 0, "mediaFiles": 0, "legacyComments": 0}
    try:
        res["bookFiles"] = gh_delete_paths(
            book_repo, prefixes=book_prefixes, exact_paths=book_exact,
            message=f"Hard-delete book files: {label}",
        )
    except Exception:
        pass
    try:
        res["mediaFiles"] = gh_delete_paths(
            media_repo, prefixes=media_prefixes,
            message=f"Hard-delete book media: {label}",
        )
    except Exception:
        pass
    try:
        res["legacyComments"] = gh_delete_paths(
            cat_repo, prefixes=legacy_prefixes, exact_paths=legacy_exact,
            message=f"Clean legacy comments: {label}",
        )
    except Exception:
        pass
    return res


# ---------------------------------------------------------------------------
# Admin & Config State stored in CATALOG_REPO
# ---------------------------------------------------------------------------
_CFG_CACHE = {"ts": 0.0, "data": None}
_CFG_CACHE_FILE = "/tmp/eryua_bot_config_cache.json"
_CFG_TTL_SEC = 300.0


def load_bot_config(force_refresh=False):
    now = time.time()
    if not force_refresh:
        if _CFG_CACHE["data"] is not None and (now - _CFG_CACHE["ts"]) < _CFG_TTL_SEC:
            return dict(_CFG_CACHE["data"])
        try:
            if os.path.exists(_CFG_CACHE_FILE) and (now - os.path.getmtime(_CFG_CACHE_FILE)) < _CFG_TTL_SEC:
                with open(_CFG_CACHE_FILE, "r", encoding="utf-8") as cf:
                    cached = json.load(cf)
                if isinstance(cached, dict):
                    _CFG_CACHE["ts"] = now
                    _CFG_CACHE["data"] = cached
                    return dict(cached)
        except Exception:
            pass
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
    cfg, _ = gh_get_json(cat_repo, "bot_config.json", {
        "admins": [],
        "activeBookRepo": env("DEFAULT_BOOK_REPO", "eryua-books-1"),
        "activeMediaRepo": env("DEFAULT_MEDIA_REPO", "eryua-media-1"),
    })
    _CFG_CACHE["ts"] = now
    _CFG_CACHE["data"] = cfg
    try:
        with open(_CFG_CACHE_FILE, "w", encoding="utf-8") as cf:
            json.dump(cfg, cf, ensure_ascii=False)
    except Exception:
        pass
    return dict(cfg)


def save_bot_config(cfg):
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
    gh_put_json(cat_repo, "bot_config.json", cfg, "Update Eryua bot config")
    _CFG_CACHE["ts"] = time.time()
    _CFG_CACHE["data"] = dict(cfg)
    try:
        with open(_CFG_CACHE_FILE, "w", encoding="utf-8") as cf:
            json.dump(cfg, cf, ensure_ascii=False)
    except Exception:
        pass


def is_owner(user_id):
    oid = env("OWNER_ID")
    return bool(oid) and str(user_id) == oid


def is_admin(user_id, cfg):
    return is_owner(user_id) or (str(user_id) in [str(x) for x in cfg.get("admins", [])])


def notify_all_admins(cfg, text):
    recipients = set()
    oid = env("OWNER_ID")
    if oid:
        recipients.add(str(oid))
    for a in cfg.get("admins", []):
        if str(a).strip():
            recipients.add(str(a).strip())
    for cid in recipients:
        tg_send(cid, text)


# ---------------------------------------------------------------------------
# Zero-Dependency EPUB Parser (Cover + Chapters + Encyclopedia Images)
# ---------------------------------------------------------------------------
FA_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
ORDINAL_MAP = {
    "اول": 1, "یکم": 1, "یک": 1,
    "دوم": 2, "دو": 2,
    "سوم": 3, "سه": 3,
    "چهارم": 4, "چهار": 4,
    "پنجم": 5, "پنج": 5,
    "ششم": 6, "شش": 6,
    "هفتم": 7, "هفت": 7,
    "هشتم": 8, "هشت": 8,
    "نهم": 9, "نه": 9,
    "دهم": 10, "ده": 10,
    "یازدهم": 11, "دوازدهم": 12, "سیزدهم": 13, "چهاردهم": 14, "پانزدهم": 15,
}
VOL_PATTERNS = [
    re.compile(r"(?:[-–—:|()\[\]]*\s*)(?:جلد|کتاب|بخش|دفتر)\s*(?:شماره\s*)?(\d+)\s*[)\]]*$", re.I),
    re.compile(r"(?:[-–—:|()\[\]]*\s*)(?:جلد|کتاب|بخش|دفتر)\s*(" + "|".join(ORDINAL_MAP.keys()) + r")\s*[)\]]*$", re.I),
    re.compile(r"(?:[-–—:|()\[\]]*\s*)(?:vol\.?|volume|book|part|v)\s*(\d+)\s*[)\]]*$", re.I),
]


def normalize_book_key(text):
    s = (text or "").translate(FA_DIGITS).replace("ي", "ی").replace("ك", "ک")
    return re.sub(r"[\u200c\s\-–—_:.,،!؟?()\[\]«»\"']+", "", s).lower()


def parse_volume_meta(title_or_filename):
    raw = (title_or_filename or "").strip()
    cleaned = re.sub(r"\.epub$", "", raw, flags=re.I)
    cleaned = re.sub(r"[_]+", " ", cleaned.translate(FA_DIGITS))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    vol_num = None
    base = cleaned
    for rx in VOL_PATTERNS:
        m = rx.search(base)
        if m:
            tok = m.group(1)
            vol_num = int(tok) if tok.isdigit() else ORDINAL_MAP.get(tok)
            base = re.sub(r"[-–—:|(\[\s]+$", "", base[: m.start()]).strip()
            break
    return {
        "base_title": base or raw,
        "volume_number": vol_num,
        "norm_key": normalize_book_key(base or raw),
    }


def slugify(text):
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "").lower()).strip("-")
    if not s:
        h = hashlib.sha1((text or "eryua").strip().encode("utf-8")).hexdigest()[:10]
        s = "book-" + h
    return s[:40]


def suggest_merge_target(catalog, title="", epub_filename=""):
    meta = parse_volume_meta(title or epub_filename)
    fmeta = parse_volume_meta(epub_filename) if epub_filename else {"norm_key": "", "volume_number": None}
    key = meta["norm_key"] or fmeta["norm_key"]
    if len(key) < 3:
        return None
    for b in catalog.get("books") or []:
        bm = parse_volume_meta(b.get("title") or "")
        if not bm["norm_key"]:
            continue
        if bm["norm_key"] == key or bm["norm_key"] in key or key in bm["norm_key"]:
            vols = b.get("volumes") or []
            existing_nums = [int(v.get("volumeNumber") or 1) for v in vols] or [1]
            suggested_num = meta["volume_number"] or fmeta["volume_number"] or (max(existing_nums) + 1)
            return {
                "book_id": b["id"],
                "book_title": b.get("title") or b["id"],
                "suggested_volume_number": suggested_num,
                "existing_volumes": len(existing_nums),
            }
    return None


def merge_volume_into_book(book, volume_number, volume_title, chapters_base_url, new_chapters):
    vols = list(book.get("volumes") or [])
    if not vols and book.get("chapters"):
        vols.append({
            "volumeNumber": 1,
            "title": "جلد 1",
            "chaptersBaseUrl": book.get("chaptersBaseUrl") or "",
            "chapters": list(book["chapters"]),
        })
    vols = [v for v in vols if int(v.get("volumeNumber") or 0) != int(volume_number)]
    v_label = volume_title or f"جلد {volume_number}"
    normalized_chs = []
    for idx, ch in enumerate(new_chapters, start=1):
        cnum = int(ch.get("num") or idx)
        normalized_chs.append({
            "num": cnum,
            "vol": ch.get("vol") or v_label,
            "title": ch.get("title") or f"فصل {cnum}",
            "file": ch.get("file") or f"ch_{cnum:04d}.json",
            "chaptersBaseUrl": ch.get("chaptersBaseUrl") or chapters_base_url,
        })
    vols.append({
        "volumeNumber": int(volume_number),
        "title": v_label,
        "chaptersBaseUrl": chapters_base_url,
        "chapters": normalized_chs,
    })
    vols.sort(key=lambda v: int(v.get("volumeNumber") or 1))

    flat = []
    seq = 0
    for v in vols:
        vbase = v.get("chaptersBaseUrl") or book.get("chaptersBaseUrl") or ""
        vtit = v.get("title") or f"جلد {v.get('volumeNumber', 1)}"
        for c in v.get("chapters") or []:
            seq += 1
            flat.append({
                "num": seq,
                "vol": c.get("vol") or vtit,
                "title": c.get("title") or f"فصل {seq}",
                "file": c.get("file") or f"ch_{seq:04d}.json",
                "chaptersBaseUrl": c.get("chaptersBaseUrl") or vbase,
            })
    book["volumes"] = vols
    book["chapters"] = flat
    book["totalChapters"] = len(flat)
    return book


def consolidate_existing_catalog(catalog):
    books = catalog.get("books") or []
    grouped = {}
    order = []
    passthru = []
    for b in books:
        vm = parse_volume_meta(b.get("title") or "")
        k = vm["norm_key"]
        if len(k) >= 3:
            if k not in grouped:
                grouped[k] = []
                order.append(k)
            grouped[k].append((vm["volume_number"] or 1, b))
        else:
            passthru.append(b)
    out_books = []
    merged_count = 0
    for k in order:
        parts = sorted(grouped[k], key=lambda item: item[0])
        if len(parts) == 1:
            out_books.append(parts[0][1])
            continue
        merged_count += len(parts) - 1
        master = dict(parts[0][1])
        master["title"] = parse_volume_meta(master.get("title") or "")["base_title"]
        master["volumes"] = []
        master["chapters"] = []
        for vnum, pb in parts:
            merge_volume_into_book(
                master,
                volume_number=vnum,
                volume_title=f"جلد {vnum}",
                chapters_base_url=pb.get("chaptersBaseUrl") or "",
                new_chapters=pb.get("chapters") or [],
            )
        out_books.append(master)
    out_books.extend(passthru)
    catalog["books"] = out_books
    return catalog, merged_count


def peek_epub_title(epub_bytes):
    try:
        with zipfile.ZipFile(io.BytesIO(epub_bytes), "r") as zf:
            names = set(zf.namelist())
            c_root = ET.fromstring(zf.read("META-INF/container.xml"))
            opf_path = ""
            for el in c_root.iter():
                if el.tag.endswith("rootfile") and el.attrib.get("full-path"):
                    opf_path = el.attrib["full-path"]
                    break
            if opf_path and opf_path in names:
                opf_root = ET.fromstring(zf.read(opf_path))
                for el in opf_root.iter():
                    if el.tag.split("}")[-1].lower() == "title" and el.text and el.text.strip():
                        return el.text.strip()
    except Exception:
        pass
    return ""


def strip_html_to_paragraphs(xhtml_text):
    imgs = re.findall(r'<img[^>]+src=["\']([^"\']+)["\']', xhtml_text, re.I)
    title_m = re.search(r"<h[1-3][^>]*>(.*?)</h[1-3]>", xhtml_text, re.I | re.S)
    ch_title = html_mod.unescape(re.sub(r"<[^>]+>", "", title_m.group(1))).strip() if title_m else ""

    body_m = re.search(r"<body[^>]*>(.*?)</body>", xhtml_text, re.I | re.S)
    body = body_m.group(1) if body_m else xhtml_text
    body = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", body, flags=re.I | re.S)

    raw_ps = re.findall(r"<(?:p|div|li|blockquote)[^>]*>(.*?)</(?:p|div|li|blockquote)>", body, re.I | re.S)
    paragraphs = []
    for p in raw_ps:
        clean = html_mod.unescape(re.sub(r"<[^>]+>", "", p)).strip()
        clean = re.sub(r"\s+", " ", clean)
        if clean:
            paragraphs.append(clean)
    if not paragraphs:
        fallback = html_mod.unescape(re.sub(r"<[^>]+>", "\n", body))
        paragraphs = [ln.strip() for ln in fallback.splitlines() if ln.strip()]
    return ch_title, paragraphs, imgs


def parse_and_publish_epub(epub_bytes, cfg, epub_filename="", merge_into_book_id="", volume_number=None, volume_title="", force_new=False):
    book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
    media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
    owner = env("GITHUB_OWNER", "norahciz")

    with zipfile.ZipFile(io.BytesIO(epub_bytes), "r") as zf:
        names = set(zf.namelist())
        container_xml = zf.read("META-INF/container.xml")
        c_root = ET.fromstring(container_xml)
        opf_path = ""
        for el in c_root.iter():
            if el.tag.endswith("rootfile") and el.attrib.get("full-path"):
                opf_path = el.attrib["full-path"]
                break
        if not opf_path or opf_path not in names:
            raise RuntimeError("فایل EPUB معتبر نیست (content.opf پیدا نشد).")

        opf_dir = posixpath.dirname(opf_path)
        opf_root = ET.fromstring(zf.read(opf_path))

        title, author, cover_id = "کتاب جدید", "نویسنده", ""
        manifest = {}
        spine_ids = []

        for el in opf_root.iter():
            tag = el.tag.split("}")[-1].lower()
            if tag == "title" and el.text and title == "کتاب جدید":
                title = el.text.strip()
            elif tag == "creator" and el.text and author == "نویسنده":
                author = el.text.strip()
            elif tag == "meta" and el.attrib.get("name") == "cover":
                cover_id = el.attrib.get("content", "")
            elif tag == "item":
                iid = el.attrib.get("id", "")
                href = urllib.parse.unquote(el.attrib.get("href", ""))
                props = el.attrib.get("properties", "")
                mtype = el.attrib.get("media-type", "")
                full = posixpath.normpath(posixpath.join(opf_dir, href)) if opf_dir else href
                manifest[iid] = {"href": full, "media_type": mtype, "props": props}
                if "cover-image" in props:
                    cover_id = iid
            elif tag == "itemref":
                idref = el.attrib.get("idref", "")
                if idref:
                    spine_ids.append(idref)

        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        vmeta = parse_volume_meta(title or epub_filename)
        fmeta = parse_volume_meta(epub_filename) if epub_filename else {"base_title": "", "volume_number": None, "norm_key": ""}

        target_book = None
        if merge_into_book_id:
            target_book = next((b for b in catalog.get("books", []) if str(b.get("id")) == str(merge_into_book_id)), None)
        elif not force_new:
            sugg = suggest_merge_target(catalog, title, epub_filename)
            if sugg:
                target_book = next((b for b in catalog.get("books", []) if str(b.get("id")) == str(sugg["book_id"])), None)
                if volume_number is None:
                    volume_number = sugg["suggested_volume_number"]

        base_title = vmeta["base_title"] or title
        if target_book:
            slug = str(target_book["id"])
            existing_vols = target_book.get("volumes") or []
            next_v = (max([int(v.get("volumeNumber") or 1) for v in existing_vols]) + 1) if existing_vols else 2
            v_num = int(volume_number or vmeta["volume_number"] or fmeta["volume_number"] or next_v)
        else:
            slug = slugify(base_title)
            v_num = int(volume_number or vmeta["volume_number"] or fmeta["volume_number"] or 1)

        v_title = (volume_title or "").strip() or f"جلد {v_num}"
        ch_rel_dir = f"books/{slug}/vol_{v_num:02d}/chapters" if (target_book or v_num > 1) else f"books/{slug}/chapters"
        ch_base_url = f"https://{owner}.github.io/{book_repo}/{ch_rel_dir}"

        cover_url = ""
        cover_item = manifest.get(cover_id)
        if not cover_item:
            for item in manifest.values():
                if item["media_type"].startswith("image/") and "cover" in item["href"].lower():
                    cover_item = item
                    break
        if cover_item and cover_item["href"] in names:
            ext = os.path.splitext(cover_item["href"])[1].lower() or ".jpg"
            cover_bytes = zf.read(cover_item["href"])
            cov_path = f"books/{slug}/cover_v{v_num}{ext}" if target_book else f"books/{slug}/cover{ext}"
            cover_url = gh_put_bytes(media_repo, cov_path, cover_bytes, f"Add cover for {slug} v{v_num}")

        image_url_map = {}
        uploaded_images = 0
        for item in manifest.values():
            if item["media_type"].startswith("image/") and item["href"] in names:
                if cover_item and item["href"] == cover_item["href"]:
                    continue
                fname = os.path.basename(item["href"])
                safe_fname = re.sub(r"[^a-zA-Z0-9._-]", "_", fname) or f"img_{uploaded_images + 1}.jpg"
                img_bytes = zf.read(item["href"])
                if len(img_bytes) > 25_000_000:
                    continue
                img_url = gh_put_bytes(media_repo, f"books/{slug}/images/{safe_fname}", img_bytes, f"Add image {safe_fname} for {slug}")
                image_url_map[fname] = img_url
                uploaded_images += 1

        chapter_meta = []
        chapter_batch = {}
        ch_num = 0
        for sid in spine_ids:
            item = manifest.get(sid)
            if not item or item["href"] not in names:
                continue
            if "html" not in item["media_type"] and not item["href"].lower().endswith((".xhtml", ".html", ".htm")):
                continue
            raw_html = zf.read(item["href"]).decode("utf-8", errors="ignore")
            ch_title, paragraphs, raw_imgs = strip_html_to_paragraphs(raw_html)
            if not paragraphs and not raw_imgs:
                continue
            ch_num += 1
            ch_file = f"ch_{ch_num:04d}.json"
            resolved_imgs = []
            for rsrc in raw_imgs:
                bn = os.path.basename(urllib.parse.unquote(rsrc))
                if bn in image_url_map:
                    resolved_imgs.append(image_url_map[bn])
            ch_obj = {
                "num": ch_num,
                "vol": v_title,
                "title": ch_title or f"فصل {ch_num}",
                "paragraphs": paragraphs,
                "images": resolved_imgs,
            }
            chapter_batch[f"{ch_rel_dir}/{ch_file}"] = json.dumps(ch_obj, ensure_ascii=False, indent=2)
            chapter_meta.append({"num": ch_num, "vol": v_title, "title": ch_obj["title"], "file": ch_file, "chaptersBaseUrl": ch_base_url})
        if chapter_batch:
            gh_commit_many_texts(book_repo, chapter_batch, f"Publish {slug} v{v_num} ({ch_num} chapters)")

        if target_book:
            if not target_book.get("coverUrl") and cover_url:
                target_book["coverUrl"] = cover_url
            if uploaded_images > 0:
                target_book["hasEncyclopedia"] = True
                target_book["hasIllustrations"] = True
            merge_volume_into_book(target_book, v_num, v_title, ch_base_url, chapter_meta)
            final_title = target_book.get("title") or base_title
        else:
            books = [b for b in catalog.get("books", []) if b.get("id") != slug]
            new_book = {
                "id": slug,
                "title": base_title,
                "author": author,
                "coverUrl": cover_url,
                "chaptersBaseUrl": ch_base_url,
                "mediaBaseUrl": f"https://{owner}.github.io/{media_repo}/books/{slug}/images",
                "totalChapters": ch_num,
                "hasEncyclopedia": uploaded_images > 0,
                "hasIllustrations": uploaded_images > 0,
                "volumes": [{
                    "volumeNumber": v_num,
                    "title": v_title,
                    "chaptersBaseUrl": ch_base_url,
                    "chapters": chapter_meta,
                }],
                "chapters": chapter_meta,
            }
            books.insert(0, new_book)
            catalog["books"] = books
            final_title = base_title

        if not catalog.get("botApiUrl"):
            catalog["botApiUrl"] = "https://eryua-bot.fra.appwrite.run"
        if slug in catalog.get("hiddenIds", []):
            catalog["hiddenIds"] = [x for x in catalog["hiddenIds"] if x != slug]
        gh_put_json(cat_repo, "catalog.json", catalog, f"Publish {final_title} {v_title} ({ch_num} chapters)")
        return f"{final_title} ({v_title})", slug, ch_num, uploaded_images, bool(cover_url), book_repo, media_repo


def publish_encyclopedia_zip(zip_bytes, slug, cfg):
    media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
    count = 0
    urls = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for name in zf.namelist():
            low = name.lower()
            if name.endswith("/") or not low.endswith((".jpg", ".jpeg", ".png", ".webp")):
                continue
            fname = os.path.basename(name)
            if not fname or fname.startswith("."):
                continue
            img_bytes = zf.read(name)
            url = gh_put_bytes(media_repo, f"cards/{slug}/{fname}", img_bytes, f"Add encyclopedia card {fname}")
            urls.append({"file": fname, "url": url})
            count += 1
    manifest, _ = gh_get_json(cat_repo, "encyclopedia_media.json", {})
    manifest[slug] = urls
    gh_put_json(cat_repo, "encyclopedia_media.json", manifest, f"Update encyclopedia cards for {slug}")
    return count, media_repo


# ---------------------------------------------------------------------------
# Mini App Interactive API Handler (Admin + Comments + Reports)
# ---------------------------------------------------------------------------
def handle_miniapp_api(context, payload):
    action = (payload.get("action") or "").strip()
    cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
    cfg = load_bot_config()

    init_data = payload.get("initData") or ""
    verified_user = verify_telegram_init_data(init_data)
    uid = str(verified_user["id"]) if verified_user and verified_user.get("id") else ""

    # 1) Check Role
    if action == "check_role":
        role = "owner" if (uid and is_owner(uid)) else ("admin" if (uid and is_admin(uid, cfg)) else "user")
        return json_resp(context, {
            "ok": True,
            "role": role,
            "verified": bool(verified_user),
            "userId": uid,
            "admins": cfg.get("admins", []) if role in ("owner", "admin") else [],
            "ownerId": env("OWNER_ID") if role in ("owner", "admin") else "",
        })

    # 2) Admin Save Catalog (Hard-Delete / Reorder / Tags / Categories)
    if action == "admin_save_catalog":
        if not uid or not is_admin(uid, cfg):
            return json_resp(context, {"ok": False, "error": "دسترسی مدیریت تایید نشد."}, 403)
        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        prev_books = catalog.get("books", [])
        slugs_to_purge = set()
        if isinstance(payload.get("order"), list):
            catalog["order"] = [str(x) for x in payload["order"]]
        if isinstance(payload.get("hiddenIds"), list):
            hidden_set = set(str(x) for x in payload["hiddenIds"])
            prev_hidden = set(str(x) for x in catalog.get("hiddenIds", []))
            newly_hidden = hidden_set - prev_hidden
            catalog["hiddenIds"] = sorted(hidden_set)
            kept_books = []
            for b in prev_books:
                if str(b.get("id")) in hidden_set:
                    slugs_to_purge.update(extract_book_slugs(b))
                else:
                    kept_books.append(b)
            # Also include any newly hidden IDs in case their entry was already removed earlier
            active_slugs = set()
            for kb in kept_books:
                active_slugs.update(extract_book_slugs(kb))
            slugs_to_purge.update(newly_hidden)
            slugs_to_purge -= active_slugs
            catalog["books"] = kept_books
        if isinstance(payload.get("overrides"), dict):
            catalog["overrides"] = payload["overrides"]
        if isinstance(payload.get("botApiUrl"), str) and payload["botApiUrl"].strip():
            catalog["botApiUrl"] = payload["botApiUrl"].strip()
        catalog["version"] = 2
        gh_put_json(cat_repo, "catalog.json", catalog, f"Admin catalog update by {uid}")
        purge_stats = hard_delete_book_assets(slugs_to_purge, cfg) if slugs_to_purge else {"bookFiles": 0, "mediaFiles": 0, "legacyComments": 0}
        total_purged = purge_stats["bookFiles"] + purge_stats["mediaFiles"] + purge_stats["legacyComments"]
        msg = "تغییرات کاتالوگ با موفقیت ذخیره و منتشر شد."
        if total_purged > 0:
            msg += f" ({total_purged} فایل کتاب/کاور/نظر از مخزن پاک شد.)"
        return json_resp(context, {"ok": True, "message": msg, "purged": purge_stats})


    # 2B) Admin Upload / Change Cover directly from Mini App (zero re-encode)
    if action == "admin_upload_cover":
        if not uid or not is_admin(uid, cfg):
            return json_resp(context, {"ok": False, "error": "دسترسی مدیریت تایید نشد."}, 403)
        book_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("bookId") or ""))
        if not book_id:
            return json_resp(context, {"ok": False, "error": "شناسه کتاب نامعتبر است."}, 400)
        media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")
        cover_url = (payload.get("coverUrl") or "").strip()
        cover_b64 = (payload.get("coverBase64") or "").strip()
        ext = re.sub(r"[^a-z0-9]", "", (payload.get("ext") or "webp").lower()) or "webp"
        if ext not in ("webp", "jpg", "jpeg", "png"):
            ext = "webp"
        if cover_b64:
            if "," in cover_b64:
                cover_b64 = cover_b64.split(",", 1)[1]
            raw_img = base64.b64decode(cover_b64)
            if len(raw_img) > 8_000_000:
                return json_resp(context, {"ok": False, "error": "حجم کاور نباید بیشتر از ۸ مگابایت باشد."}, 400)
            cover_url = gh_put_bytes(media_repo, f"books/{book_id}/cover.{ext}", raw_img, f"Update cover for {book_id}")
        if not cover_url:
            return json_resp(context, {"ok": False, "error": "فایل یا لینک کاور ارسال نشده است."}, 400)
        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        overrides = catalog.get("overrides") or {}
        ov = overrides.get(book_id) or {}
        ov["coverUrl"] = cover_url
        overrides[book_id] = ov
        catalog["overrides"] = overrides
        for b in catalog.get("books", []):
            if str(b.get("id")) == book_id:
                b["coverUrl"] = cover_url
        gh_put_json(cat_repo, "catalog.json", catalog, f"Set cover for {book_id} by {uid}")
        return json_resp(context, {"ok": True, "coverUrl": cover_url})

    # 2C) Admin Add New Book directly from Mini App (metadata + cover + optional EPUB)
    if action == "admin_add_book":
        if not uid or not is_admin(uid, cfg):
            return json_resp(context, {"ok": False, "error": "دسترسی مدیریت تایید نشد."}, 403)
        title = (payload.get("title") or "").strip()[:120]
        if not title:
            return json_resp(context, {"ok": False, "error": "عنوان کتاب الزامی است."}, 400)
        author = (payload.get("author") or "نویسنده").strip()[:80]
        category = (payload.get("category") or "فانتزی تاریک").strip()[:50]
        origin = (payload.get("origin") or "cn").strip()[:12]
        status_lbl = (payload.get("status") or "در حال انتشار").strip()[:40]
        synopsis = (payload.get("synopsis") or "").strip()[:1200]
        tags = payload.get("tags") if isinstance(payload.get("tags"), list) else []
        tags = [str(t).strip() for t in tags if str(t).strip()]
        if category and category not in tags:
            tags.insert(0, category)

        epub_url = (payload.get("epubUrl") or "").strip()
        epub_b64 = (payload.get("epubBase64") or "").strip()
        epub_filename = (payload.get("epubFilename") or "").strip()
        merge_mode = (payload.get("mergeMode") or "").strip().lower()
        merge_into_id = (payload.get("mergeIntoBookId") or "").strip()
        vol_num_in = payload.get("volumeNumber")
        vol_title_in = (payload.get("volumeTitle") or "").strip()
        slug = merge_into_id or slugify(payload.get("bookId") or parse_volume_meta(title)["base_title"])
        media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")

        # Optional EPUB import first (from Drive URL or uploaded base64)
        ch_count = 0
        if epub_url or epub_b64:
            if epub_b64:
                if "," in epub_b64:
                    epub_b64 = epub_b64.split(",", 1)[1]
                epub_bytes = base64.b64decode(epub_b64)
            else:
                epub_bytes = download_url_bytes(epub_url)
            _, slug, ch_count, _, _, _, _ = parse_and_publish_epub(
                epub_bytes,
                cfg,
                epub_filename=epub_filename,
                merge_into_book_id=merge_into_id if merge_mode == "merge" else "",
                volume_number=int(vol_num_in) if vol_num_in else None,
                volume_title=vol_title_in,
                force_new=(merge_mode == "new"),
            )

        # Optional custom cover upload (zero re-encode)
        cover_url = (payload.get("coverUrl") or "").strip()
        cover_b64 = (payload.get("coverBase64") or "").strip()
        ext = re.sub(r"[^a-z0-9]", "", (payload.get("coverExt") or "webp").lower()) or "webp"
        if ext not in ("webp", "jpg", "jpeg", "png"):
            ext = "webp"
        if cover_b64:
            if "," in cover_b64:
                cover_b64 = cover_b64.split(",", 1)[1]
            raw_img = base64.b64decode(cover_b64)
            if len(raw_img) <= 8_000_000:
                cover_url = gh_put_bytes(media_repo, f"books/{slug}/cover.{ext}", raw_img, f"Add cover for {slug}")

        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        books = catalog.get("books") or []
        existing = next((b for b in books if str(b.get("id")) == slug), None)
        if existing:
            existing["title"] = title
            existing["author"] = author
            existing["category"] = category
            existing["origin"] = origin
            existing["status"] = status_lbl
            if synopsis:
                existing["synopsis"] = synopsis
            existing["tags"] = tags
            if cover_url:
                existing["coverUrl"] = cover_url
            book_obj = existing
        else:
            book_obj = {
                "id": slug,
                "title": title,
                "author": author,
                "category": category,
                "origin": origin,
                "status": status_lbl,
                "synopsis": synopsis or "اضافه‌شده از پنل مدیریت اریوآ.",
                "tags": tags,
                "coverUrl": cover_url,
                "totalChapters": ch_count,
                "isCollector": True,
                "chapters": [],
            }
            books.insert(0, book_obj)
        catalog["books"] = books
        if slug in catalog.get("hiddenIds", []):
            catalog["hiddenIds"] = [x for x in catalog["hiddenIds"] if x != slug]
        gh_put_json(cat_repo, "catalog.json", catalog, f"Admin add book {slug} by {uid}")
        return json_resp(context, {"ok": True, "book": book_obj, "chaptersImported": ch_count})

    # 3) Owner Manage Admins
    if action == "admin_manage_admins":
        if not uid or not is_owner(uid):
            return json_resp(context, {"ok": False, "error": "فقط مالک اصلی می‌تواند لیست ادمین‌ها را تغییر دهد."}, 403)
        op = payload.get("op")
        target = str(payload.get("targetId") or "").strip()
        if not target.isdigit():
            return json_resp(context, {"ok": False, "error": "آیدی عددی تلگرام نامعتبر است."}, 400)
        admins = [str(x) for x in cfg.get("admins", [])]
        if op == "add" and target not in admins:
            admins.append(target)
        elif op == "remove":
            admins = [x for x in admins if x != target]
        cfg["admins"] = admins
        save_bot_config(cfg)
        return json_resp(context, {"ok": True, "admins": admins})

    # 4) Get Comments for a Book (stored in activeBookRepo with legacy fallback to CATALOG_REPO)
    if action == "get_comments":
        book_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("bookId") or ""))
        if not book_id:
            return json_resp(context, {"ok": False, "error": "شناسه کتاب نامعتبر است."}, 400)
        book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
        comments, sha = gh_get_json(book_repo, f"comments/{book_id}.json", [])
        if not sha and book_repo != cat_repo:
            legacy_c, _ = gh_get_json(cat_repo, f"comments/{book_id}.json", [])
            if legacy_c:
                comments = legacy_c
        return json_resp(context, {"ok": True, "comments": comments})

    # 5) Post Comment (saved directly into activeBookRepo so all book data stays together)
    if action == "post_comment":
        book_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("bookId") or ""))
        body_text = (payload.get("text") or "").strip()
        if not book_id or not body_text or len(body_text) > 1200:
            return json_resp(context, {"ok": False, "error": "متن نظر خالی یا بیش از حد طولانی است."}, 400)
        author_name = (payload.get("author") or "").strip()
        if verified_user:
            fn = (verified_user.get("first_name") or "").strip()
            ln = (verified_user.get("last_name") or "").strip()
            author_name = author_name or (f"{fn} {ln}".strip() or "کاربر تلگرام")
        author_name = author_name[:60] or "خواننده"
        book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
        comments, sha = gh_get_json(book_repo, f"comments/{book_id}.json", [])
        if not sha and book_repo != cat_repo:
            legacy_c, _ = gh_get_json(cat_repo, f"comments/{book_id}.json", [])
            if legacy_c:
                comments = legacy_c
        new_c = {
            "id": f"c_{int(time.time() * 1000)}",
            "userId": uid or str(payload.get("userId") or ""),
            "author": author_name,
            "text": body_text,
            "chapter": int(payload.get("chapter") or 0),
            "isSpoiler": bool(payload.get("isSpoiler")),
            "createdAt": time.strftime("%Y-%m-%d %H:%M", time.gmtime()),
        }
        comments.insert(0, new_c)
        comments = comments[:300]
        gh_put_json(book_repo, f"comments/{book_id}.json", comments, f"New comment on {book_id}")
        return json_resp(context, {"ok": True, "comment": new_c, "comments": comments})

    # 6) Delete Comment (Admin or Comment Author)
    if action == "delete_comment":
        book_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("bookId") or ""))
        cid = str(payload.get("commentId") or "").strip()
        if not book_id or not cid:
            return json_resp(context, {"ok": False, "error": "اطلاعات ناقص است."}, 400)
        book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
        comments, sha = gh_get_json(book_repo, f"comments/{book_id}.json", [])
        if not sha and book_repo != cat_repo:
            legacy_c, _ = gh_get_json(cat_repo, f"comments/{book_id}.json", [])
            if legacy_c:
                comments = legacy_c
        target = next((c for c in comments if str(c.get("id")) == cid), None)
        if not target:
            return json_resp(context, {"ok": False, "error": "نظر پیدا نشد."}, 404)
        can_del = bool(uid and (is_admin(uid, cfg) or str(target.get("userId")) == uid))
        if not can_del:
            return json_resp(context, {"ok": False, "error": "اجازه حذف این نظر را ندارید."}, 403)
        comments = [c for c in comments if str(c.get("id")) != cid]
        gh_put_json(book_repo, f"comments/{book_id}.json", comments, f"Delete comment {cid} on {book_id}")
        return json_resp(context, {"ok": True, "comments": comments})

    # 7) Submit Broken Book / File Issue Report + Instant Bot Notification
    if action == "submit_report":
        book_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(payload.get("bookId") or ""))
        book_title = (payload.get("bookTitle") or book_id or "نامشخص").strip()[:100]
        chapter_num = int(payload.get("chapterNum") or 0)
        issue_type = (payload.get("issueType") or "مشکل فایل یا فصل").strip()[:80]
        details = (payload.get("details") or "").strip()[:1000]
        sender_name = (payload.get("userName") or "").strip()
        sender_username = (payload.get("username") or "").strip()
        if verified_user:
            fn = (verified_user.get("first_name") or "").strip()
            ln = (verified_user.get("last_name") or "").strip()
            sender_name = sender_name or (f"{fn} {ln}".strip() or "کاربر تلگرام")
            sender_username = sender_username or (verified_user.get("username") or "")
        sender_name = sender_name[:60] or "خواننده"

        rep = {
            "id": f"r_{int(time.time() * 1000)}",
            "bookId": book_id,
            "bookTitle": book_title,
            "chapterNum": chapter_num,
            "issueType": issue_type,
            "details": details,
            "userId": uid or str(payload.get("userId") or ""),
            "userName": sender_name,
            "username": sender_username,
            "status": "open",
            "createdAt": time.strftime("%Y-%m-%d %H:%M", time.gmtime()),
        }
        reports, _ = gh_get_json(cat_repo, "reports.json", [])
        reports.insert(0, rep)
        reports = reports[:200]
        gh_put_json(cat_repo, "reports.json", reports, f"New issue report for {book_id}")

        # Instant Telegram Bot Notification to Owner & All Admins
        ch_line = f"📄 فصل: {chapter_num}\n" if chapter_num > 0 else ""
        uname_str = f" (@{sender_username.lstrip('@')})" if sender_username else ""
        uid_str = f" [ID: {rep['userId']}]" if rep["userId"] else ""
        alert_msg = (
            f"🚨 گزارش مشکل جدید از مینی‌اپ اریوآ\n\n"
            f"📚 کتاب: {book_title}\n"
            f"{ch_line}"
            f"⚠️ نوع مشکل: {issue_type}\n"
            f"📝 توضیحات: {details or 'بدون توضیح اضافی'}\n"
            f"👤 ارسال‌کننده: {sender_name}{uname_str}{uid_str}\n"
            f"🕒 زمان (UTC): {rep['createdAt']}"
        )
        notify_all_admins(cfg, alert_msg)
        return json_resp(context, {"ok": True, "report": rep})

    # 8) List Reports (Admin only)
    if action == "list_reports":
        if not uid or not is_admin(uid, cfg):
            return json_resp(context, {"ok": False, "error": "دسترسی مدیریت تایید نشد."}, 403)
        reports, _ = gh_get_json(cat_repo, "reports.json", [])
        return json_resp(context, {"ok": True, "reports": reports})

    # 9) Resolve / Delete Report (Admin only)
    if action == "resolve_report":
        if not uid or not is_admin(uid, cfg):
            return json_resp(context, {"ok": False, "error": "دسترسی مدیریت تایید نشد."}, 403)
        rid = str(payload.get("reportId") or "").strip()
        mode = payload.get("mode") or "resolve"
        reports, _ = gh_get_json(cat_repo, "reports.json", [])
        if mode == "delete":
            reports = [r for r in reports if str(r.get("id")) != rid]
        else:
            for r in reports:
                if str(r.get("id")) == rid:
                    r["status"] = "resolved"
        gh_put_json(cat_repo, "reports.json", reports, f"Update report {rid}")
        return json_resp(context, {"ok": True, "reports": reports})

    return json_resp(context, {"ok": False, "error": "عملیات ناشناخته است."}, 400)


# ---------------------------------------------------------------------------
# Appwrite Function Entrypoint
# ---------------------------------------------------------------------------
def main(context):
    method = (getattr(context.req, "method", "") or "POST").upper()
    if method == "OPTIONS":
        return json_resp(context, {"ok": True}, 200)

    def parse_req_json(req):
        # Support all Appwrite Open Runtimes Python 3.11 / 3.12 body attributes
        for attr in ("body_json", "body_text", "body_raw", "body"):
            try:
                val = getattr(req, attr, None)
            except Exception:
                continue
            if val is None or val == "" or val == b"":
                continue
            if isinstance(val, dict):
                return val
            if isinstance(val, (bytes, bytearray)):
                try:
                    return json.loads(val.decode("utf-8", errors="ignore"))
                except Exception:
                    continue
            if isinstance(val, str) and val.strip():
                try:
                    return json.loads(val)
                except Exception:
                    continue
        return {}

    update = parse_req_json(context.req)
    try:
        context.log(f"REQ method={method} keys={list(update.keys()) if isinstance(update, dict) else type(update).__name__} bot_token_set={bool(env('BOT_TOKEN'))} owner_set={bool(env('OWNER_ID'))}")
    except Exception:
        pass

    # Route 1: Mini App API Request
    if isinstance(update, dict) and update.get("action"):
        try:
            return handle_miniapp_api(context, update)
        except Exception as e:
            return json_resp(context, {"ok": False, "error": str(e)}, 500)

    # Route 2: Telegram Bot Webhook (deduplicate Telegram timeout retries)
    if isinstance(update, dict) and is_duplicate_update(update.get("update_id")):
        return json_resp(context, {"ok": True, "dedup": True})
    # Handle Telegram Inline Button callbacks (Smart Volume Merge confirmation)
    cbq = update.get("callback_query") or {}
    if cbq:
        cb_id = cbq.get("id")
        cb_uid = (cbq.get("from") or {}).get("id")
        cb_chat = ((cbq.get("message") or {}).get("chat") or {}).get("id")
        cb_data = (cbq.get("data") or "").strip()
        cfg = load_bot_config()
        tg_api("answerCallbackQuery", {"callback_query_id": cb_id})
        if cb_uid and is_admin(cb_uid, cfg) and cb_data.startswith("epub_"):
            parts = cb_data.split(":", 2)
            mode = parts[0]
            tok = parts[1] if len(parts) > 1 else ""
            pending_map = cfg.get("pendingUploads") or {}
            item = pending_map.pop(tok, None)
            cfg["pendingUploads"] = pending_map
            save_bot_config(cfg)
            if not item:
                tg_send(cb_chat, "⏳ این درخواست منقضی شده است؛ لطفاً فایل EPUB را دوباره بفرست.")
                return json_resp(context, {"ok": True})
            tg_send(cb_chat, "📚 در حال پردازش و انتشار EPUB روی گیت‌هاب...")
            try:
                raw = tg_download_file(item["file_id"])
                if mode == "epub_merge":
                    title, slug, ch_num, imgs, has_cov, brepo, mrepo = parse_and_publish_epub(
                        raw, cfg,
                        epub_filename=item.get("file_name", ""),
                        merge_into_book_id=item.get("target_book_id", ""),
                        volume_number=item.get("volume_number"),
                        force_new=False,
                    )
                else:
                    title, slug, ch_num, imgs, has_cov, brepo, mrepo = parse_and_publish_epub(
                        raw, cfg,
                        epub_filename=item.get("file_name", ""),
                        force_new=True,
                    )
                tg_send(
                    cb_chat,
                    f"✅ «{title}» با موفقیت منتشر شد!\n"
                    f"• تعداد فصل‌ها: {ch_num} (ریپو: {brepo})\n"
                    f"• کاور: {'ثبت شد' if has_cov else 'پیدا نشد'} | تصاویر داخلی: {imgs} (ریپو: {mrepo})",
                )
            except Exception as e:
                tg_send(cb_chat, f"❌ خطا در پردازش EPUB: {e}")
        elif cb_uid and is_owner(cb_uid) and cb_data.startswith(("confirm_cleanup:", "confirm_delbook:", "cancel_action:")):
            action_kind, tok = cb_data.split(":", 1)
            pending_act = cfg.get("pendingActions") or {}
            act_item = pending_act.pop(tok, None)
            cfg["pendingActions"] = pending_act
            save_bot_config(cfg)
            if action_kind == "cancel_action":
                tg_send(cb_chat, "❎ عملیات لغو شد و هیچ فایلی حذف نشد.")
                return json_resp(context, {"ok": True})
            if not act_item:
                tg_send(cb_chat, "⏳ این درخواست منقضی شده است؛ در صورت نیاز دستور را دوباره بفرست.")
                return json_resp(context, {"ok": True})
            if action_kind == "confirm_cleanup":
                orphans = act_item.get("orphans") or []
                book_repo = act_item.get("book_repo") or (cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1"))
                stats = hard_delete_book_assets(orphans, cfg)
                tg_send(
                    cb_chat,
                    f"🧹 پاکسازی کامل انجام شد!\n"
                    f"• پوشه‌های حذف‌شده ({len(orphans)}): {', '.join(orphans)}\n"
                    f"• فایل‌های پاک‌شده در {book_repo}: {stats['bookFiles']}\n"
                    f"• فایل‌های پاک‌شده در مدیا: {stats['mediaFiles']}\n"
                    f"• نظرات قدیمی پاک‌شده در مینی‌اپ: {stats['legacyComments']}",
                )
            elif action_kind == "confirm_delbook":
                target_slug = act_item.get("target_slug") or ""
                cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
                catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
                slugs_to_purge = {target_slug}
                new_books = []
                removed_from_cat = False
                for b in catalog.get("books", []):
                    b_slugs = extract_book_slugs(b)
                    if str(b.get("id")) == target_slug or target_slug in b_slugs:
                        slugs_to_purge.update(b_slugs)
                        removed_from_cat = True
                    else:
                        new_books.append(b)
                if removed_from_cat:
                    catalog["books"] = new_books
                    hidden = set(str(x) for x in catalog.get("hiddenIds", []))
                    hidden.add(target_slug)
                    catalog["hiddenIds"] = sorted(hidden)
                    gh_put_json(cat_repo, "catalog.json", catalog, f"Hard-delete book {target_slug} by {cb_uid}")
                stats = hard_delete_book_assets(slugs_to_purge, cfg)
                total_f = stats["bookFiles"] + stats["mediaFiles"] + stats["legacyComments"]
                tg_send(
                    cb_chat,
                    f"🗑️ کتاب/پوشه `{target_slug}` به طور کامل حذف شد!\n"
                    f"• از کاتالوگ: {'حذف شد' if removed_from_cat else 'از قبل نبود'}\n"
                    f"• فایل‌های پاک‌شده: {total_f} (کتاب: {stats['bookFiles']} | مدیا: {stats['mediaFiles']} | نظرات قدیمی: {stats['legacyComments']})",
                )
        return json_resp(context, {"ok": True})

    msg = update.get("message") or {}
    if not msg:
        return json_resp(context, {"ok": True})

    chat_id = msg["chat"]["id"]
    user_id = msg["from"]["id"]
    text = (msg.get("text") or "").strip()
    caption = (msg.get("caption") or "").strip()
    doc = msg.get("document")

    miniapp_url = env("MINIAPP_URL", "https://norahciz.github.io/Eryua_miniapp/")

    if text.startswith("/start"):
        kb = {"inline_keyboard": [[{"text": "📖 باز کردن کتابخانه اریوآ", "web_app": {"url": miniapp_url}}]]}
        owner_flag = is_owner(user_id)
        admin_flag = owner_flag or is_admin(user_id, load_bot_config())
        help_extra = ""
        if admin_flag:
            help_extra = (
                "\n\n🔧 دسترسی ادمین فعال است:\n"
                "• فایل .epub بفرست تا کاور، فصل‌ها و عکس‌های دانشنامه خودکار روی مینی‌اپ منتشر شود.\n"
                "• برای فایل‌های بالای ۲۰ مگابایت: /import لینک_مستقیم_یا_گوگل‌درایو\n"
                "• انتقال خودکار کارت‌های WebP از درایو: /sync_cards شناسه_کتاب جلد لینک_درایو\n"
                "• مشاهده گزارش‌های خرابی کاربران: /reports\n"
                "• ادغام جلدهای تکراری در کاتالوگ: /merge_books\n"
                "• پنل مدیریت داخل خود مینی‌اپ هم برای شما فعال است."
            )
        if owner_flag:
            help_extra += (
                "\n\n👑 دستورات اختصاصی مالک:\n"
                "• پاکسازی پوشه‌های اضافی کتاب‌ها: /cleanup_books\n"
                "• حذف کامل کتاب از مخزن: /delbook شناسه\n"
                "• مدیریت ریپوها: /repos · /setrepo اسم_ریپو · /setmediarepo اسم_ریپو\n"
                "• مدیریت ادمین‌ها: /addadmin آیدی · /deladmin آیدی · /admins"
            )
        r = tg_send(chat_id, "به کتابخانه اریوآ خوش آمدی!" + help_extra, kb)
        try:
            context.log(f"START_SENT uid={user_id} is_owner={owner_flag} is_admin={admin_flag} tg_ok={r.get('ok')} err={r.get('error','')}")
        except Exception:
            pass
        return json_resp(context, {"ok": True})

    cfg = load_bot_config()

    if text == "/cleanup_books" and is_owner(user_id):
        cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
        book_repo = cfg.get("activeBookRepo") or env("DEFAULT_BOOK_REPO", "eryua-books-1")
        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        active_slugs = set()
        for b in catalog.get("books", []):
            active_slugs.update(extract_book_slugs(b))
        repo_folders = gh_list_dir_names(book_repo, "books")
        orphans = [f for f in repo_folders if f not in active_slugs]
        if not orphans:
            tg_send(chat_id, f"✅ هیچ پوشه اضافی و حذف‌شده‌ای در {book_repo}/books وجود ندارد.")
        else:
            tok = hashlib.sha1(f"cleanup_{time.time()}".encode("utf-8")).hexdigest()[:10]
            pending_act = cfg.get("pendingActions") or {}
            pending_act[tok] = {"orphans": orphans, "book_repo": book_repo, "ts": int(time.time())}
            cfg["pendingActions"] = {k: v for k, v in pending_act.items() if time.time() - v.get("ts", 0) < 1800}
            save_bot_config(cfg)
            kb = {"inline_keyboard": [[
                {"text": f"🗑️ بله، پاکسازی {len(orphans)} پوشه", "callback_data": f"confirm_cleanup:{tok}"},
                {"text": "❌ انصراف", "callback_data": f"cancel_action:{tok}"},
            ]]}
            tg_send(
                chat_id,
                f"⚠️ تایید پاکسازی پوشه‌های اضافی در `{book_repo}/books`:\n\n"
                f"پوشه‌های زیر در catalog.json نیستند و با تایید شما کامل حذف می‌شوند:\n"
                + "\n".join(f"• `{o}`" for o in orphans)
                + "\n\nاین عملیات قابل برگشت نیست. ادامه بدهیم؟",
                kb,
            )
        return json_resp(context, {"ok": True})

    if text.startswith("/delbook ") and is_owner(user_id):
        target_slug = re.sub(r"[^a-zA-Z0-9._-]", "", text.split(maxsplit=1)[1].strip())
        if not target_slug:
            tg_send(chat_id, "فرمت صحیح: /delbook شناسه_پوشه_کتاب")
            return json_resp(context, {"ok": True})
        tok = hashlib.sha1(f"delbook_{target_slug}_{time.time()}".encode("utf-8")).hexdigest()[:10]
        pending_act = cfg.get("pendingActions") or {}
        pending_act[tok] = {"target_slug": target_slug, "ts": int(time.time())}
        cfg["pendingActions"] = {k: v for k, v in pending_act.items() if time.time() - v.get("ts", 0) < 1800}
        save_bot_config(cfg)
        kb = {"inline_keyboard": [[
            {"text": "🗑️ بله، کامل حذف شود", "callback_data": f"confirm_delbook:{tok}"},
            {"text": "❌ انصراف", "callback_data": f"cancel_action:{tok}"},
        ]]}
        tg_send(
            chat_id,
            f"⚠️ تایید حذف کامل کتاب/پوشه `{target_slug}`:\n"
            f"تمام فصل‌ها، کاور، تصاویر و نظرات این کتاب به صورت دائمی پاک می‌شوند.\n\nمطمئن هستی؟",
            kb,
        )
        return json_resp(context, {"ok": True})

    if text == "/merge_books" and is_admin(user_id, cfg):
        cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
        catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
        catalog, merged_cnt = consolidate_existing_catalog(catalog)
        if merged_cnt > 0:
            gh_put_json(cat_repo, "catalog.json", catalog, f"Consolidate {merged_cnt} duplicate volume entries")
            tg_send(chat_id, f"✅ {merged_cnt} جلد تکراری در catalog.json با موفقیت به صورت جلدهای یک کتاب واحد ادغام شدند!")
        else:
            tg_send(chat_id, "✅ هیچ کتاب تکراری برای ادغام در catalog.json پیدا نشد.")
        return json_resp(context, {"ok": True})

    if text == "/reports" and is_admin(user_id, cfg):
        cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
        reports, _ = gh_get_json(cat_repo, "reports.json", [])
        open_reps = [r for r in reports if r.get("status") != "resolved"][:10]
        if not open_reps:
            tg_send(chat_id, "✅ هیچ گزارش خرابی باز و بررسی‌نشده وجود ندارد.")
        else:
            lines = ["⚠️ آخرین گزارش‌های خرابی باز:"]
            for idx, r in enumerate(open_reps, 1):
                ch_s = f" (فصل {r.get('chapterNum')})" if r.get("chapterNum") else ""
                lines.append(f"{idx}. {r.get('bookTitle')}{ch_s} — {r.get('issueType')}\n   {r.get('details') or '-'} (از {r.get('userName')})")
            tg_send(chat_id, "\n".join(lines))
        return json_resp(context, {"ok": True})

    if text.startswith("/addadmin ") and is_owner(user_id):
        target = text.split(maxsplit=1)[1].strip()
        if target.isdigit() and target not in [str(x) for x in cfg["admins"]]:
            cfg["admins"].append(target)
            save_bot_config(cfg)
        tg_send(chat_id, f"ادمین {target} اضافه شد (هم در ربات و هم در پنل مدیریت مینی‌اپ).")
        return json_resp(context, {"ok": True})

    if text.startswith("/deladmin ") and is_owner(user_id):
        target = text.split(maxsplit=1)[1].strip()
        cfg["admins"] = [str(x) for x in cfg["admins"] if str(x) != target]
        save_bot_config(cfg)
        tg_send(chat_id, f"دسترسی ادمین {target} حذف شد.")
        return json_resp(context, {"ok": True})

    if text == "/admins" and is_admin(user_id, cfg):
        lst = ", ".join([str(x) for x in cfg.get("admins", [])]) or "هیچ ادمین اضافی ثبت نشده"
        tg_send(chat_id, f"مالک: {env('OWNER_ID')}\nادمین‌ها: {lst}")
        return json_resp(context, {"ok": True})

    if text == "/repos" and is_admin(user_id, cfg):
        tg_send(chat_id, f"ریپوی فعال کتاب‌ها: {cfg.get('activeBookRepo')}\nریپوی فعال عکس‌های دانشنامه: {cfg.get('activeMediaRepo')}")
        return json_resp(context, {"ok": True})

    if text.startswith("/setrepo ") and is_owner(user_id):
        cfg["activeBookRepo"] = text.split(maxsplit=1)[1].strip()
        save_bot_config(cfg)
        tg_send(chat_id, f"ریپوی فعال کتاب‌ها تغییر کرد به: {cfg['activeBookRepo']}")
        return json_resp(context, {"ok": True})

    if text.startswith("/setmediarepo ") and is_owner(user_id):
        cfg["activeMediaRepo"] = text.split(maxsplit=1)[1].strip()
        save_bot_config(cfg)
        tg_send(chat_id, f"ریپوی فعال عکس‌های دانشنامه تغییر کرد به: {cfg['activeMediaRepo']}")
        return json_resp(context, {"ok": True})

    if text.startswith("/sync_cards ") and is_admin(user_id, cfg):
        parts = text.split(maxsplit=3)
        if len(parts) < 4:
            tg_send(chat_id, "فرمت صحیح: /sync_cards شناسه_کتاب شماره_جلد لینک_گوگل‌درایو\nمثال: /sync_cards ri 3 https://drive.google.com/...")
            return json_resp(context, {"ok": True})
        _, b_id, vol_num, d_url = parts
        media_repo = cfg.get("activeMediaRepo") or env("DEFAULT_MEDIA_REPO", "eryua-media-1")
        owner = env("GITHUB_OWNER", "norahciz")
        st, res = gh_request(
            "POST",
            f"/repos/{owner}/{media_repo}/actions/workflows/sync-from-drive.yml/dispatches",
            {
                "ref": "main",
                "inputs": {
                    "book_id": b_id.strip(),
                    "volume": vol_num.strip(),
                    "drive_url": d_url.strip(),
                    "chat_id": str(chat_id),
                },
            },
        )
        if st in (200, 201, 204):
            tg_send(chat_id, f"🚀 انتقال خودکار کارت‌های {b_id} (جلد {vol_num}) روی {media_repo} شروع شد! به‌محض پایان همین‌جا خبر می‌دهم.")
        else:
            tg_send(chat_id, f"❌ خطا در شروع GitHub Actions ({st}): {res.get('message', '')}")
        return json_resp(context, {"ok": True})

    if text.startswith("/import ") and is_admin(user_id, cfg):
        url = text.split(maxsplit=1)[1].strip()
        tg_send(chat_id, "در حال دانلود و پردازش EPUB از لینک... کمی صبر کن.")
        try:
            raw = download_url_bytes(url)
            title, slug, ch_num, imgs, has_cov, brepo, mrepo = parse_and_publish_epub(raw, cfg)
            tg_send(
                chat_id,
                f"✅ کتاب «{title}» با موفقیت منتشر شد!\n"
                f"• فصل‌ها: {ch_num} (ریپو: {brepo})\n"
                f"• کاور: {'آپلود شد' if has_cov else 'نداشت'} | تصاویر دانشنامه: {imgs} (ریپو: {mrepo})\n"
                f"• تا ۱ دقیقه دیگر در مینی‌اپ نمایش داده می‌شود.",
            )
        except Exception as e:
            tg_send(chat_id, f"❌ خطا در پردازش لینک: {e}")
        return json_resp(context, {"ok": True})

    if doc and is_admin(user_id, cfg):
        fname = (doc.get("file_name") or "").lower()
        if fname.endswith(".epub"):
            orig_fname = doc.get("file_name") or ""
            try:
                cat_repo = env("CATALOG_REPO", "Eryua_miniapp")
                catalog, _ = gh_get_json(cat_repo, "catalog.json", {"version": 2, "hiddenIds": [], "order": [], "overrides": {}, "books": []})
                raw = tg_download_file(doc["file_id"])
                epub_title = peek_epub_title(raw) or orig_fname
                sugg = suggest_merge_target(catalog, epub_title, orig_fname)
                if sugg:
                    tok = hashlib.sha1(f"{doc['file_id']}_{time.time()}".encode("utf-8")).hexdigest()[:10]
                    pending = cfg.get("pendingUploads") or {}
                    pending[tok] = {
                        "file_id": doc["file_id"],
                        "file_name": orig_fname,
                        "target_book_id": sugg["book_id"],
                        "volume_number": sugg["suggested_volume_number"],
                        "ts": int(time.time()),
                    }
                    if len(pending) > 15:
                        for old_k in sorted(pending.keys(), key=lambda k: pending[k].get("ts", 0))[:-15]:
                            pending.pop(old_k, None)
                    cfg["pendingUploads"] = pending
                    save_bot_config(cfg)
                    kb = {
                        "inline_keyboard": [
                            [{"text": f"🔗 ادغام به عنوان جلد {sugg['suggested_volume_number']} در «{sugg['book_title'][:28]}»", "callback_data": f"epub_merge:{tok}"}],
                            [{"text": "✨ ثبت به عنوان کتاب کاملاً جدید", "callback_data": f"epub_new:{tok}"}],
                        ]
                    }
                    tg_send(
                        chat_id,
                        f"📚 کتاب مشابهی در کتابخانه پیدا شد!\n\n"
                        f"• فایل ارسالی: {epub_title}\n"
                        f"• کتاب موجود: «{sugg['book_title']}» ({sugg['existing_volumes']} جلد ثبت‌شده)\n"
                        f"• جلد پیشنهادی: جلد {sugg['suggested_volume_number']}\n\n"
                        f"می‌خواهی به عنوان جلد جدید با همین کتاب ادغام شود یا کتاب جدید بسازم؟",
                        kb,
                    )
                    return json_resp(context, {"ok": True})

                tg_send(chat_id, "📚 فایل EPUB دریافت شد. در حال استخراج کاور، فصل‌ها و تصاویر و آپلود روی گیت‌هاب...")
                title, slug, ch_num, imgs, has_cov, brepo, mrepo = parse_and_publish_epub(raw, cfg, epub_filename=orig_fname, force_new=True)
                tg_send(
                    chat_id,
                    f"✅ کتاب «{title}» روی مینی‌اپ منتشر شد!\n"
                    f"• تعداد فصل‌ها: {ch_num} (ذخیره در {brepo})\n"
                    f"• کاور: {'ثبت شد' if has_cov else 'پیدا نشد'} | تصاویر داخلی: {imgs} (ذخیره در {mrepo})",
                )
            except Exception as e:
                tg_send(chat_id, f"❌ خطا: {e}")
            return json_resp(context, {"ok": True})

        if fname.endswith(".zip") and caption.startswith("/cards"):
            parts = caption.split(maxsplit=1)
            slug = slugify(parts[1]) if len(parts) > 1 else "encyclopedia"
            tg_send(chat_id, f"🖼 در حال آپلود کارت‌های دانشنامه برای «{slug}»...")
            try:
                raw = tg_download_file(doc["file_id"])
                cnt, mrepo = publish_encyclopedia_zip(raw, slug, cfg)
                tg_send(chat_id, f"✅ {cnt} کارت دانشنامه با موفقیت در ریپوی {mrepo} آپلود شد.")
            except Exception as e:
                tg_send(chat_id, f"❌ خطا: {e}")
            return json_resp(context, {"ok": True})

    return json_resp(context, {"ok": True})
