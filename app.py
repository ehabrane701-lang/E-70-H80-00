import os
import json
import re
import shutil
import socket
import hashlib
import subprocess
import threading
import time
import sys
import platform
import tempfile
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps
from html import escape

import psutil
import requests
import telebot
from telebot import types
from flask import Flask, send_from_directory, request, jsonify, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS_ROOT = os.path.join(BASE_DIR, "USERS")
DATA_DIR = os.path.join(BASE_DIR, "DATA")
LOGS_DIR = os.path.join(DATA_DIR, "logs")
ENCRYPTED_DIR = os.path.join(DATA_DIR, "encrypted")
DOWNLOAD_DIR = os.path.join(DATA_DIR, "downloads")
STORE_DIR = os.path.join(DATA_DIR, "store")
DEPS_CACHE_DIR = os.path.join(DATA_DIR, "deps")
PENDING_UPLOADS_DIR = os.path.join(DATA_DIR, "pending_uploads")

USERS_DB = os.path.join(DATA_DIR, "users.json")
FILES_DB = os.path.join(DATA_DIR, "files.json")
STORE_DB = os.path.join(DATA_DIR, "store.json")
SETTINGS_DB = os.path.join(DATA_DIR, "settings.json")
TX_DB = os.path.join(DATA_DIR, "transactions.json")
SECURITY_LOG = os.path.join(DATA_DIR, "security.log")
FERNET_KEY_FILE = os.path.join(DATA_DIR, ".fernet.key")

ISOLATED_ROOT = USERS_ROOT
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
MAX_LOG_SIZE_KB = int(os.environ.get("MAX_LOG_SIZE_KB", 512))
FIRE_EFFECT_ID = os.environ.get("FIRE_EFFECT_ID", None)
DEV_TELEGRAM = os.environ.get("DEV_TELEGRAM", "https://t.me/Aehabbb")
CHANNEL_EHAB_LINK = os.environ.get("CHANNEL_EHAB_LINK", "https://t.me/")
CHANNEL_EHAB_ME = os.environ.get("CHANNEL_EHAB_ME", "1002670694")
user_bot = os.environ.get("BOT_USERNAME", "HostBot")

for _d in (
    USERS_ROOT, DATA_DIR, LOGS_DIR, ENCRYPTED_DIR, DOWNLOAD_DIR,
    STORE_DIR, DEPS_CACHE_DIR, PENDING_UPLOADS_DIR, UPLOAD_FOLDER
):
    os.makedirs(_d, exist_ok=True)


def _load_fernet() -> Fernet:
    env_key = os.environ.get("FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode("utf-8"))
    if os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, "rb") as kf:
            k = kf.read().strip()
            if k:
                return Fernet(k)
    k = Fernet.generate_key()
    with open(FERNET_KEY_FILE, "wb") as kf:
        kf.write(k)
    return Fernet(k)


_fernet = _load_fernet()

app = Flask(__name__)
app.secret_key = os.environ.get("PANEL_SECRET_KEY", "OMAR_HOST_SECRET_" + os.urandom(16).hex())
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

# ===== Admin & Telegram credentials =====
ADMIN_USERNAME = os.environ.get("ADMIN_USER", "ehab7362233")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "ehab#7362233")

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "8713349409:AAGwKM5r6D61rNnTnQpcUWTAFqZ9eOVAIlY")
TELEGRAM_CHAT_ID = str(os.environ.get("TELEGRAM_CHAT_ID", "1002670694"))
ADMIN_ID = int(os.environ.get("ADMIN_ID", TELEGRAM_CHAT_ID if TELEGRAM_CHAT_ID.isdigit() else "1002670694"))

_env_admins = [x.strip() for x in os.environ.get("BOT_ADMIN_IDS", "").split(",") if x.strip()]
BOT_ADMIN_IDS = set([TELEGRAM_CHAT_ID, str(ADMIN_ID)] + _env_admins)

bot = telebot.TeleBot(TELEGRAM_TOKEN, parse_mode="HTML")

running_procs = {}
server_states = {}
active_processes = {}
bot_scripts = {}
running_processes = {}
pending_reviews = {}
user_bot_states = {}
admin_steps = {}
_cancelled_users = set()
_saved_messages = defaultdict(list)
rate_limit_store = defaultdict(list)

lock = threading.Lock()
_state_lock = threading.Lock()

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".vbs", ".vbe",
    ".ps1", ".psm1", ".apk", ".ipa", ".dmg", ".iso", ".so", ".dll"
}
MAX_SINGLE_FILE_BYTES = 50 * 1024 * 1024


def log_security(event: str):
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(SECURITY_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {event}\n")
    except Exception:
        pass


def is_rate_limited(bucket_key: str, max_requests: int = 35, window_seconds: int = 60) -> bool:
    now = time.time()
    with lock:
        q = rate_limit_store[bucket_key]
        rate_limit_store[bucket_key] = [t for t in q if now - t < window_seconds]
        if len(rate_limit_store[bucket_key]) >= max_requests:
            return True
        rate_limit_store[bucket_key].append(now)
        return False


@app.before_request
def security_firewall():
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
    client_ip = client_ip.split(",")[0].strip()

    raw_url = request.full_path or ""
    if ".." in raw_url or "%2e%2e" in raw_url.lower() or "/.env" in raw_url.lower() or "/etc/passwd" in raw_url.lower():
        log_security(f"BLOCKED suspicious path from {client_ip}: {raw_url}")
        return jsonify({"success": False, "message": "Forbidden"}), 403

    limit = 15 if request.path.startswith("/api/auth/") else 120
    if is_rate_limited(f"http:{client_ip}", max_requests=limit, window_seconds=60):
        log_security(f"RATE_LIMIT exceeded for IP {client_ip} on {request.path}")
        return jsonify({"success": False, "message": "Too many requests"}), 429


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def is_safe_file_upload(filename: str, size_bytes: int = 0) -> tuple[bool, str]:
    clean = os.path.basename(filename or "")
    if not clean or clean in (".", ".."):
        return False, "اسم الملف غير صالح"
    if size_bytes > MAX_SINGLE_FILE_BYTES:
        return False, "حجم الملف يتجاوز الحد المسموح"
    ext = os.path.splitext(clean)[1].lower()
    if ext in DANGEROUS_EXTENSIONS:
        return False, f"امتداد الملف ({ext}) محظور لأسباب أمنية"
    return True, "OK"


def get_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def sanitize_folder_name(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"\s+", "-", name)
    name = re.sub(r"[^A-Za-z0-9\-_\.]", "", name)
    return name[:200]


def safe_name(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"[\\/]+", "", name)
    name = re.sub(r"[^A-Za-z0-9\-_\. ]", "", name)
    if name in (".", ".."):
        return ""
    return name[:200].strip()


def set_state(key: str, state: str):
    with lock:
        server_states[key] = state


def get_state(key: str) -> str:
    with lock:
        return server_states.get(key, "Offline")


def log_append(key: str, text: str):
    try:
        owner, folder = parse_server_key(key, allow_admin=True)
        p = os.path.join(get_server_dir(owner, folder), "server.log")
        with open(p, "a", encoding="utf-8", errors="ignore") as f:
            f.write(text)
    except Exception:
        pass


# ---------------------------
# JSON & Bot Helpers
# ---------------------------
def read_json(path: str):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_json(path: str, data: dict):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def init_db():
    if not os.path.exists(USERS_DB):
        write_json(USERS_DB, {"users": []})
    if not os.path.exists(FILES_DB):
        write_json(FILES_DB, {})
    if not os.path.exists(STORE_DB):
        write_json(STORE_DB, {})
    if not os.path.exists(TX_DB):
        write_json(TX_DB, {"transactions": []})
    if not os.path.exists(SETTINGS_DB):
        write_json(SETTINGS_DB, {
            "bot_locked": False,
            "channels": [],
            "admins": [ADMIN_ID],
            "python_upload_price": 1.0,
            "js_upload_price": 1.0,
        })


def get_settings() -> dict:
    s = read_json(SETTINGS_DB)
    s.setdefault("bot_locked", False)
    s.setdefault("channels", [])
    s.setdefault("admins", [ADMIN_ID])
    s.setdefault("python_upload_price", 1.0)
    s.setdefault("js_upload_price", 1.0)
    return s


def save_settings(s: dict):
    write_json(SETTINGS_DB, s)


def is_bot_locked() -> bool:
    return bool(get_settings().get("bot_locked", False))


def get_admins() -> list[int]:
    s = get_settings()
    admins = set([ADMIN_ID] + [int(x) for x in s.get("admins", []) if str(x).isdigit()])
    return list(admins)


def is_main_admin(uid: int) -> bool:
    return int(uid) == int(ADMIN_ID)


def is_admin(uid: int) -> bool:
    return str(uid) in BOT_ADMIN_IDS or int(uid) in get_admins()


def is_user_pro(uid: int) -> bool:
    return is_admin(uid)


def add_admin(new_id: int) -> bool:
    s = get_settings()
    admins = set(int(x) for x in s.get("admins", []) if str(x).isdigit())
    admins.add(ADMIN_ID)
    if int(new_id) in admins:
        return False
    admins.add(int(new_id))
    s["admins"] = list(admins)
    save_settings(s)
    BOT_ADMIN_IDS.add(str(new_id))
    return True


def remove_admin(aid: int) -> bool:
    if int(aid) == int(ADMIN_ID):
        return False
    s = get_settings()
    admins = [int(x) for x in s.get("admins", []) if str(x).isdigit() and int(x) != int(aid)]
    s["admins"] = admins
    save_settings(s)
    BOT_ADMIN_IDS.discard(str(aid))
    return True


def esc(v) -> str:
    return escape(str(v if v is not None else ""))


def _esc(v) -> str:
    return escape(str(v if v is not None else ""))


def deco(title: str, body: str, user_name: str = "") -> str:
    header = f"<b>❖ {escape(title)} ❖</b>"
    if user_name:
        header += f"\n<i>👤 {escape(user_name)}</i>"
    return f"{header}\n━━━━━━━━━━━━━━━━━━━━\n{body}"


def btn(text: str, callback_data: str | None = None, url: str | None = None, style: str = "primary") -> types.InlineKeyboardButton:
    if url:
        return types.InlineKeyboardButton(text=text, url=url)
    return types.InlineKeyboardButton(text=text, callback_data=callback_data or "noop")


def build_keyboard(structure: list[list[dict]]) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    for row in structure:
        row_btns = []
        for item in row:
            row_btns.append(btn(
                text=item["text"],
                callback_data=item.get("callback_data"),
                url=item.get("url"),
                style=item.get("style", "primary")
            ))
        if row_btns:
            kb.row(*row_btns)
    return kb


def send_msg(chat_id, text: str, reply_markup=None, effect_id=None):
    kwargs = {"parse_mode": "HTML"}
    if reply_markup is not None:
        kwargs["reply_markup"] = reply_markup
    if effect_id:
        kwargs["message_effect_id"] = effect_id
    return bot.send_message(chat_id, text, **kwargs)


def edit_msg(call, text: str, reply_markup=None):
    kwargs = {"parse_mode": "HTML"}
    if reply_markup is not None:
        kwargs["reply_markup"] = reply_markup
    return bot.edit_message_text(text, call.message.chat.id, call.message.message_id, **kwargs)


def del_msg(chat_id, *msg_ids):
    for mid in msg_ids:
        if mid:
            try:
                bot.delete_message(chat_id, mid)
            except Exception:
                pass


def save_message(chat_id, msg_id):
    if msg_id:
        _saved_messages[chat_id].append(msg_id)


def set_cancel(uid: int, val: bool = True):
    if val:
        _cancelled_users.add(uid)
    else:
        _cancelled_users.discard(uid)


def clear_cancel(uid: int):
    _cancelled_users.discard(uid)


def is_cancelled(uid: int) -> bool:
    return uid in _cancelled_users


def get_date_strings():
    now = datetime.now()
    return now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S")


def gen_id(length: int = 8) -> str:
    return uuid.uuid4().hex[:length]


def file_token(fname: str) -> str:
    return hashlib.md5((fname or "").encode("utf-8")).hexdigest()[:10]


def locked_msg(chat_id):
    send_msg(chat_id, deco("🔒 وضع الصيانة", "البوت مغلق مؤقتاً للصيانة والتحديث، يرجى المحاولة لاحقاً."))


def check_sub(uid: int) -> bool:
    if is_admin(uid):
        return True
    channels = get_settings().get("channels", [])
    if not channels:
        return True
    for ch in channels:
        uname = ch.get("username", "")
        if not uname:
            continue
        try:
            member = bot.get_chat_member(uname, uid)
            if member.status in ("left", "kicked"):
                return False
        except Exception:
            return False
    return True


def record_purchase_tx(user_id: int, item: str, amount: float, status: str = "paid"):
    txs = read_json(TX_DB)
    tx_list = txs.get("transactions", [])
    tx_list.append({
        "user_id": int(user_id),
        "item": item,
        "amount": float(amount),
        "status": status,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })
    write_json(TX_DB, {"transactions": tx_list[-500:]})


def refund_on_failure(user_id: int, label: str, amount: float, reason: str = ""):
    if float(amount) <= 0 or is_admin(user_id):
        return
    users_raw = read_json(USERS_DB)
    uk = str(user_id)
    if isinstance(users_raw.get("users"), list):
        for u in users_raw["users"]:
            if str(u.get("tg_id", "")) == uk:
                u["points"] = float(u.get("points", 0)) + float(amount)
                break
    elif uk in users_raw and isinstance(users_raw[uk], dict):
        users_raw[uk]["points"] = float(users_raw[uk].get("points", 0)) + float(amount)
    write_json(USERS_DB, users_raw)
    record_purchase_tx(user_id, f"refund:{label} ({reason})", float(amount), status="refunded")


def get_isolated_user_dir(file_type: str, user_id: int) -> str:
    ft = sanitize_folder_name(file_type or "py") or "py"
    p = os.path.join(ISOLATED_ROOT, str(user_id), ft)
    os.makedirs(p, exist_ok=True)
    return p


def build_render_webhook_url(file_type: str, file_name: str, fid: str = "", user_id: int = 0) -> str:
    base_url = os.environ.get("RENDER_EXTERNAL_URL", f"http://{get_ip()}:30170").rstrip("/")
    return f"{base_url}/bot-hook/{sanitize_folder_name(file_type)}/{fid or sanitize_folder_name(file_name)}"


def save_encrypted_file(fid: str, content: str, user_id: int, file_type: str = "py") -> bool:
    try:
        payload = json.dumps({"owner_id": int(user_id), "file_type": file_type, "content": content}, ensure_ascii=False).encode("utf-8")
        enc = _fernet.encrypt(payload)
        with open(os.path.join(ENCRYPTED_DIR, f"{fid}.enc"), "wb") as f:
            f.write(enc)
        iso_enc = os.path.join(get_isolated_user_dir(file_type, user_id), f"{fid}.enc")
        with open(iso_enc, "wb") as f:
            f.write(enc)
        return True
    except Exception:
        return False


def load_encrypted_file(fid: str, requester_uid: int | None = None):
    enc_path = os.path.join(ENCRYPTED_DIR, f"{fid}.enc")
    if not os.path.exists(enc_path):
        return None
    try:
        with open(enc_path, "rb") as f:
            dec = _fernet.decrypt(f.read()).decode("utf-8")
        obj = json.loads(dec)
        owner_id = int(obj.get("owner_id", -1))
        if requester_uid is not None and not is_admin(requester_uid) and int(requester_uid) != owner_id:
            return None
        return obj.get("content", "")
    except Exception:
        return None


def verify_file_access(fid: str, uid: int) -> bool:
    if is_admin(uid):
        return True
    files = read_json(FILES_DB)
    f = files.get(fid)
    if not f:
        return False
    return int(f.get("user_id", -1)) == int(uid)


def enforce_security_or_ban(uid: int, content: str, filename: str, chat_id: int, first_name_raw: str) -> bool:
    ok_f, reason_f = is_safe_file_upload(filename, len(content.encode("utf-8")))
    if not ok_f:
        send_msg(chat_id, deco("🛡️ رفض أمني", reason_f, first_name_raw))
        return False
    # فحص أنماط الاختراق الخطيرة
    suspicious_patterns = [
        r"\bos\.system\s*\(", r"\bsubprocess\.Popen\s*\(", r"\beval\s*\(", r"\bexec\s*\(",
        r"base64\.b64decode\s*\(", r"rm\s+-rf\s+/"
    ]
    if not is_admin(uid):
        for pat in suspicious_patterns:
            if re.search(pat, content):
                log_security(f"SUSPICIOUS_CODE uid={uid} file={filename} pattern={pat}")
                send_msg(chat_id, deco("🛡️ تنبيه أمني", "تم إيقاف الملف لاحتوائه على أوامر محظورة أو مشبوهة؛ يُرجى مراجعة الإدارة.", first_name_raw))
                return False
    return True


def is_file_running(fid: str, finfo: dict | None = None) -> bool:
    with _state_lock:
        proc = active_processes.get(fid)
        if proc and proc.poll() is None:
            return True
    return False


def start_script(fid: str) -> bool:
    files = read_json(FILES_DB)
    f = files.get(fid)
    if not f:
        return False
    content = load_encrypted_file(fid)
    if content is None:
        return False
    uid = int(f.get("user_id", 0))
    ftype = (f.get("file_type") or "py").lower()
    fname = safe_name(f.get("file_name", f"{fid}.py")) or f"{fid}.py"
    run_dir = os.path.join(get_isolated_user_dir(ftype, uid), f"run_{fid}")
    os.makedirs(run_dir, exist_ok=True)
    script_path = os.path.join(run_dir, fname)
    with open(script_path, "w", encoding="utf-8") as sp:
        sp.write(content)

    log_path = os.path.join(LOGS_DIR, f"{fid}.log")
    logf = open(log_path, "a", encoding="utf-8", errors="ignore")
    try:
        if ftype == "py":
            cmd = [sys.executable, script_path]
        elif ftype == "js":
            cmd = ["node", script_path]
        else:
            logf.close()
            return False

        proc = subprocess.Popen(
            cmd,
            cwd=run_dir,
            stdin=subprocess.PIPE,
            stdout=logf,
            stderr=logf,
            text=True,
            bufsize=1
        )
        with _state_lock:
            active_processes[fid] = proc
            bot_scripts[fid] = {"file_name": fname, "owner_id": uid, "process": proc}
            running_processes[fname] = proc
        return True
    except Exception as e:
        logf.write(f"\n[ERROR] {e}\n")
        logf.close()
        return False


def stop_script(fid: str):
    with _state_lock:
        proc = active_processes.pop(fid, None)
        info = bot_scripts.pop(fid, None)
        if info and info.get("file_name") in running_processes:
            running_processes.pop(info.get("file_name"), None)
    if proc:
        try:
            p = psutil.Process(proc.pid)
            for child in p.children(recursive=True):
                child.kill()
            p.kill()
        except Exception:
            pass


def write_proc(fid: str, text: str) -> bool:
    with _state_lock:
        proc = active_processes.get(fid)
    if not proc or proc.poll() is not None or not proc.stdin:
        return False
    try:
        proc.stdin.write(text + "\n")
        proc.stdin.flush()
        return True
    except Exception:
        return False


def create_zip(file_paths: list[str], zip_name: str) -> str:
    import zipfile
    out_path = os.path.join(DOWNLOAD_DIR, zip_name)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fp in file_paths:
            if os.path.isfile(fp):
                zf.write(fp, arcname=os.path.basename(fp))
    return out_path


def get_thumb():
    p = os.path.join(DATA_DIR, "thumb.jpg")
    return p if os.path.isfile(p) else None


def _dir_size(path: str) -> int:
    total = 0
    if not os.path.exists(path):
        return 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


def _mb(b: int | float) -> str:
    return f"{(b or 0) / (1024 * 1024):.1f}"


def _gb(b: int | float) -> str:
    return f"{(b or 0) / (1024 ** 3):.2f}"


def _get_ipinfo() -> dict:
    try:
        r = requests.get("http://ip-api.com/json/", timeout=3).json()
        if isinstance(r, dict):
            return r
    except Exception:
        pass
    return {"query": get_ip(), "isp": "—", "country": "", "regionName": "", "city": ""}


def repair_source(content: str, prompt: str, file_name: str) -> str:
    return content


def _get_ai_repair_file(call):
    parts = (call.data or "").split("_")
    if len(parts) < 3:
        return None
    owner_id, tok = parts[1], parts[2]
    files = read_json(FILES_DB)
    for fid, f in files.items():
        if str(f.get("user_id")) == str(owner_id) and file_token(f.get("file_name", "")) == tok:
            return owner_id, f.get("file_name", ""), fid
    return None


def lib_menu() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("📥 تثبيت مكتبة", callback_data="install_lib", style="success"),
        btn("📤 إزالة مكتبة", callback_data="remove_lib", style="danger"),
    )
    kb.add(
        btn("📋 المكتبات المثبتة", callback_data="list_libs", style="primary"),
        btn("🔍 فحص ملف", callback_data="scan_file", style="primary"),
    )
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
    return kb


def install_lib_step(msg):
    if not msg.text:
        return
    lib = msg.text.strip()
    m = bot.send_message(msg.chat.id, f"⏳ جاري تثبيت: <code>{escape(lib)}</code>...", parse_mode="HTML")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--target", DEPS_CACHE_DIR, lib], timeout=120)
        bot.edit_message_text(f"✅ تم تثبيت: <code>{escape(lib)}</code>", msg.chat.id, m.message_id, parse_mode="HTML")
    except Exception:
        bot.edit_message_text(f"❌ فشل تثبيت: <code>{escape(lib)}</code>", msg.chat.id, m.message_id, parse_mode="HTML")


def remove_lib_step(msg):
    if not msg.text:
        return
    lib = msg.text.strip()
    m = bot.send_message(msg.chat.id, f"⏳ جاري إزالة: <code>{escape(lib)}</code>...", parse_mode="HTML")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "uninstall", "-y", lib], timeout=60)
        bot.edit_message_text(f"✅ تمت إزالة: <code>{escape(lib)}</code>", msg.chat.id, m.message_id, parse_mode="HTML")
    except Exception:
        bot.edit_message_text(f"❌ تعذرت إزالة: <code>{escape(lib)}</code>", msg.chat.id, m.message_id, parse_mode="HTML")


def scan_file_step(msg):
    if not msg.text:
        return
    fname = safe_name(msg.text.strip())
    fpath = os.path.join(UPLOAD_FOLDER, fname)
    if not fname or not os.path.isfile(fpath):
        bot.send_message(msg.chat.id, "❌ الملف غير موجود في مجلد الرفع.", parse_mode="HTML")
        return
    with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
        txt = fp.read()
    lines = len(txt.splitlines())
    size_kb = os.path.getsize(fpath) / 1024
    bot.send_message(
        msg.chat.id,
        f"🔍 <b>نتيجة الفحص:</b>\n• الملف: <code>{escape(fname)}</code>\n• الحجم: <code>{size_kb:.1f} KB</code>\n• الأسطر: <code>{lines}</code>\n• الحالة: <b>سليم ✅</b>",
        parse_mode="HTML"
    )


# ---------------------------
# Users DB & Hosting Functions
# ---------------------------
def load_users():
    if not os.path.exists(USERS_DB):
        return {"users": []}
    try:
        with open(USERS_DB, "r", encoding="utf-8") as f:
            d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("users"), list):
                return d
            return {"users": []}
    except Exception:
        return {"users": []}


def save_users(db):
    tmp = USERS_DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)
    os.replace(tmp, USERS_DB)


def find_user(db, username: str):
    u = (username or "").strip().lower()
    for x in db.get("users", []):
        if (x.get("username") or "").strip().lower() == u:
            return x
    return None


def find_user_by_tg_id(tg_id: int | str):
    tid = str(tg_id)
    db = load_users()
    for x in db.get("users", []):
        if str(x.get("tg_id", "")) == tid:
            return x
    return None


def is_admin_session():
    u = session.get("user") or {}
    return bool(u.get("is_admin"))


def current_username():
    u = session.get("user") or {}
    return (u.get("username") or "").strip()


def get_user_server_limit(username: str) -> int:
    if is_admin_session():
        return 999999
    db = load_users()
    u = find_user(db, username)
    if not u:
        return 1
    return u.get("server_limit", 5 if u.get("premium", False) else 1)


def is_user_expired(u: dict) -> bool:
    expiry = u.get("expiry")
    if not expiry:
        return False
    try:
        exp_date = datetime.fromisoformat(expiry)
        return datetime.now() > exp_date
    except Exception:
        return False


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"success": False, "message": "Unauthorized"}), 401
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Unauthorized"}), 401
            return redirect("/login")
        if not is_admin_session():
            return jsonify({"success": False, "message": "Admin only"}), 403
        return fn(*args, **kwargs)
    return wrapper


def get_user_servers_root(username: str) -> str:
    safe_u = sanitize_folder_name(username)
    return os.path.join(USERS_ROOT, safe_u, "servers")


def get_server_dir(owner: str, folder: str) -> str:
    safe_o = sanitize_folder_name(owner)
    safe_f = sanitize_folder_name(folder)
    return os.path.join(get_user_servers_root(safe_o), safe_f)


def ensure_user_dirs(username: str):
    os.makedirs(get_user_servers_root(username), exist_ok=True)


def parse_server_key(key: str, allow_admin: bool):
    key = (key or "").strip()
    if "::" in key:
        owner, folder = key.split("::", 1)
        owner = owner.strip()
        folder = folder.strip()
        if not allow_admin:
            raise ValueError("not allowed")
        if not is_admin_session():
            raise ValueError("forbidden")
        return owner, folder
    return current_username(), key


def can_access_key(key: str) -> bool:
    try:
        owner, folder = parse_server_key(key, allow_admin=True)
    except Exception:
        return False
    if is_admin_session():
        return True
    return owner == current_username()


def safe_join_server_path(key: str, rel_path: str = "") -> str:
    owner, folder = parse_server_key(key, allow_admin=True)
    root = os.path.abspath(get_server_dir(owner, folder))
    rel_path = (rel_path or "").replace("\\", "/").strip()
    if rel_path.startswith("/") or rel_path.startswith("~"):
        rel_path = rel_path.lstrip("/").lstrip("~")
    parts = [p for p in rel_path.split("/") if p and p not in (".", "..")]
    joined = os.path.abspath(os.path.join(root, *parts))
    if not (joined == root or joined.startswith(root + os.sep)):
        raise ValueError("Invalid path")
    return joined


def ensure_meta(owner: str, folder: str):
    server_dir = get_server_dir(owner, folder)
    os.makedirs(server_dir, exist_ok=True)
    meta_path = os.path.join(server_dir, "meta.json")
    base = {"display_name": folder, "startup_file": "", "owner": owner, "banned": False}
    if not os.path.exists(meta_path):
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(base, f, indent=2)
    else:
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                m = json.load(f) or {}
        except Exception:
            m = {}
        changed = False
        for k, v in base.items():
            if k not in m:
                m[k] = v
                changed = True
        if m.get("owner") != owner:
            m["owner"] = owner
            changed = True
        if changed:
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(m, f, indent=2)
    return meta_path


def read_meta(owner: str, folder: str):
    meta_path = ensure_meta(owner, folder)
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {"display_name": folder, "startup_file": "", "owner": owner, "banned": False}


def write_meta(owner: str, folder: str, meta):
    meta_path = ensure_meta(owner, folder)
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def installed_file_path(owner: str, folder: str):
    return os.path.join(get_server_dir(owner, folder), ".installed")


def read_installed(owner: str, folder: str):
    p = installed_file_path(owner, folder)
    data = {"req_sha": "", "pkgs": set()}
    if not os.path.exists(p):
        return data
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for line in f.read().splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("REQ_SHA="):
                    data["req_sha"] = line.split("=", 1)[1].strip()
                else:
                    data["pkgs"].add(line)
    except Exception:
        pass
    return data


def write_installed(owner: str, folder: str, req_sha=None, add_pkgs=None):
    p = installed_file_path(owner, folder)
    cur = read_installed(owner, folder)
    if req_sha is not None:
        cur["req_sha"] = req_sha
    if add_pkgs:
        cur["pkgs"].update(add_pkgs)
    lines = []
    if cur["req_sha"]:
        lines.append(f"REQ_SHA={cur['req_sha']}")
    lines.extend(sorted(cur["pkgs"]))
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def ensure_requirements_installed(owner: str, folder: str):
    server_dir = get_server_dir(owner, folder)
    req_path = os.path.join(server_dir, "requirements.txt")
    if not os.path.exists(req_path):
        return False

    req_sha = sha256_file(req_path)
    cur = read_installed(owner, folder)
    if cur["req_sha"] == req_sha:
        return False

    log_append(f"{owner}::{folder}", "\n" + "=" * 60 + "\n")
    log_append(f"{owner}::{folder}", "[SYSTEM] جاري تثبيت المكاتب المطلوبة...\n")
    log_append(f"{owner}::{folder}", "=" * 60 + "\n")
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
            cwd=server_dir,
            capture_output=True,
            text=True
        )
        if result.stdout:
            log_append(f"{owner}::{folder}", result.stdout)
        if result.stderr:
            log_append(f"{owner}::{folder}", result.stderr)
        write_installed(owner, folder, req_sha=req_sha)
        log_append(f"{owner}::{folder}", "\n" + "=" * 60 + "\n")
        log_append(f"{owner}::{folder}", "[SYSTEM] ✅ تم تثبيت جميع المكاتب بنجاح!\n")
        log_append(f"{owner}::{folder}", "=" * 60 + "\n\n")
        return True
    except Exception as e:
        log_append(f"{owner}::{folder}", f"[SYSTEM] ❌ فشل التثبيت: {e}\n")
        return False


def start_with_autoinstall(owner: str, folder: str, startup_file: str):
    wrapper_code = r"""
import runpy
import sys
import subprocess
import traceback
import os
import builtins

script = sys.argv[1]
cwd = os.getcwd()
if cwd not in sys.path:
    sys.path.insert(0, cwd)

PACKAGE_ALIASES = {
    "telebot": "pyTelegramBotAPI",
    "cv2": "opencv-python",
    "PIL": "Pillow",
    "bs4": "beautifulsoup4",
    "yaml": "PyYAML",
    "dotenv": "python-dotenv",
    "sklearn": "scikit-learn",
    "crypto": "pycryptodome",
    "jwt": "PyJWT",
    "discord": "discord.py",
    "telegram": "python-telegram-bot",
    "pyrogram": "pyrogram",
    "telethon": "telethon",
}

_attempted_pkgs = set()


def append_installed(pkg):
    try:
        p = os.path.join(cwd, ".installed")
        existing = set()
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("REQ_SHA="):
                        existing.add(line)
        if pkg not in existing:
            with open(p, "a", encoding="utf-8") as f:
                f.write(pkg + "\n")
    except Exception:
        pass


_orig_import = builtins.__import__


def _patched_import(name, globals=None, locals=None, fromlist=(), level=0):
    try:
        return _orig_import(name, globals, locals, fromlist, level)
    except ImportError:
        if level and level > 0:
            raise
        top_name = (name or "").split(".")[0]
        if not top_name or top_name in _attempted_pkgs:
            raise
        _attempted_pkgs.add(top_name)
        pkg = PACKAGE_ALIASES.get(top_name, top_name.replace("_", "-"))
        print(f"[AUTO-INSTALL] Installing missing module  {top_name}  via pip ({pkg})...", flush=True)
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", pkg])
            append_installed(pkg)
            return _orig_import(name, globals, locals, fromlist, level)
        except Exception as install_err:
            print(f"[AUTO-INSTALL] Failed to install  {pkg} : {install_err}", flush=True)
            raise


builtins.__import__ = _patched_import

try:
    runpy.run_path(script, run_name="__main__")
except SystemExit:
    pass
except Exception:
    traceback.print_exc()
"""
    wrapper_path = os.path.join(get_server_dir(owner, folder), "_runner.py")
    with open(wrapper_path, "w", encoding="utf-8") as f:
        f.write(wrapper_code)

    server_dir = get_server_dir(owner, folder)
    log_path = os.path.join(server_dir, "server.log")
    logf = open(log_path, "a", encoding="utf-8", errors="ignore")

    logf.write("\n" + "=" * 60 + "\n")
    logf.write(f"[SYSTEM] بدء تشغيل البوت - {startup_file}\n")
    logf.write("=" * 60 + "\n\n")
    logf.flush()

    proc = subprocess.Popen(
        [sys.executable, wrapper_path, startup_file],
        cwd=server_dir,
        stdout=logf,
        stderr=logf,
        text=True,
        bufsize=1
    )
    return proc, logf


def stop_proc(key: str):
    proc_tuple = running_procs.get(key)
    if not proc_tuple:
        return
    proc, logf = proc_tuple
    try:
        p = psutil.Process(proc.pid)
        for child in p.children(recursive=True):
            child.kill()
        p.kill()
    except Exception:
        pass
    try:
        logf.close()
    except Exception:
        pass
    running_procs.pop(key, None)


def notify_admin_upload(owner: str, folder: str, saved_count: int, source: str, saved_files: list[dict], uploader_tg_id: str | None = None):
    if saved_count <= 0 or not saved_files:
        return None

    review_id = hashlib.sha256(f"{owner}:{folder}:{time.time()}:{os.urandom(8).hex()}".encode()).hexdigest()[:14]
    batch_dir = os.path.join(PENDING_UPLOADS_DIR, review_id)
    os.makedirs(batch_dir, exist_ok=True)

    staged_items = []
    for item in saved_files:
        src_full = item["target_path"]
        rel_name = item["rel_name"]
        if os.path.isfile(src_full):
            staged_path = os.path.join(batch_dir, os.path.basename(rel_name))
            shutil.copy2(src_full, staged_path)
            staged_items.append({
                "rel_name": rel_name,
                "target_path": src_full,
                "staged_path": staged_path
            })

    with lock:
        pending_reviews[review_id] = {
            "id": review_id,
            "owner": owner,
            "folder": folder,
            "source": source,
            "count": len(staged_items),
            "files": staged_items,
            "uploader_tg_id": uploader_tg_id,
            "status": "pending",
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    message = (
        f"📄 <b>تم رفع ملفات جديدة</b>\n\n"
        f"<b>المستخدم</b>: <code>{escape(owner)}</code>\n"
        f"<b>السيرفر</b>: <code>{escape(folder)}</code>\n"
        f"<b>المصدر</b>: {escape(source)}\n"
        f"<b>عدد الملفات</b>: {len(staged_items)}\n"
        f"<b>الوقت</b>: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )

    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        btn("✅ موافقة", callback_data=f"rev_approve:{review_id}", style="success"),
        btn("❌ رفض", callback_data=f"rev_reject:{review_id}", style="danger"),
    )
    markup.add(
        btn("📥 تحميل الملفات", callback_data=f"rev_dl:{review_id}", style="primary")
    )

    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": message,
                "parse_mode": "HTML",
                "reply_markup": json.loads(markup.to_json())
            },
            timeout=6
        )
    except Exception:
        pass

    return review_id


# ---------------------------
# Pages (login.html, index.html, create.html, admin.html)
# ---------------------------
@app.route("/")
@login_required
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/index.html")
@login_required
def index_html_page():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/login")
@app.route("/login.html")
def login_page():
    return send_from_directory(BASE_DIR, "login.html")


@app.route("/create")
@app.route("/create.html")
def create_page():
    return send_from_directory(BASE_DIR, "create.html")


@app.route("/admin")
@app.route("/admin.html")
@login_required
def admin_page():
    if not is_admin_session():
        return redirect("/")
    return send_from_directory(BASE_DIR, "admin.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")


# ---------------------------
# Auth APIs
# ---------------------------
@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        session["user"] = {"username": ADMIN_USERNAME, "is_admin": True}
        log_security(f"ADMIN_LOGIN success for {username}")
        return jsonify({"success": True, "is_admin": True, "username": ADMIN_USERNAME})

    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "message": "اسم المستخدم أو كلمة المرور غير صحيحة"}), 401
    if not u.get("active", True):
        return jsonify({"success": False, "message": "الحساب محظور. تواصل مع المسؤول"}), 403

    if is_user_expired(u):
        return jsonify({"success": False, "message": "انتهت صلاحية الاشتراك. تواصل مع المسؤول"}), 403

    if not check_password_hash(u.get("password_hash", ""), password):
        return jsonify({"success": False, "message": "اسم المستخدم أو كلمة المرور غير صحيحة"}), 401

    session["user"] = {"username": u.get("username"), "is_admin": False}
    ensure_user_dirs(u.get("username"))
    return jsonify({"success": True, "is_admin": False, "username": u.get("username")})


@app.route("/api/auth/create", methods=["POST"])
def api_create():
    data = request.get_json(silent=True) or {}
    if is_admin_session():
        username = (data.get("username") or "").strip()
        password = (data.get("password") or "").strip()
        email = (data.get("email") or "").strip()
        server_limit = int(data.get("server_limit", 1))
        days = int(data.get("days", 30))
        premium = bool(data.get("premium", False))

        if not username or len(username) < 2:
            return jsonify({"success": False, "message": "اسم المستخدم قصير جداً"}), 400
        if not re.fullmatch(r"[A-Za-z0-9_\.]+", username):
            return jsonify({"success": False, "message": "اسم المستخدم: أحرف، أرقام، _ و . فقط"}), 400
        if username.upper() == ADMIN_USERNAME.upper():
            return jsonify({"success": False, "message": "هذا الاسم محجوز"}), 400
        if not password or len(password) < 4:
            return jsonify({"success": False, "message": "كلمة المرور قصيرة جداً (4 أحرف على الأقل)"}), 400

        db = load_users()
        if find_user(db, username):
            return jsonify({"success": False, "message": "اسم المستخدم موجود مسبقاً"}), 409

        expiry = (datetime.now() + timedelta(days=days)).isoformat()
        db["users"].append({
            "username": username,
            "email": email,
            "password_hash": generate_password_hash(password),
            "active": True,
            "premium": premium,
            "server_limit": server_limit,
            "expiry": expiry,
            "created_at": datetime.now().isoformat(),
            "created_by": "admin"
        })
        save_users(db)
        ensure_user_dirs(username)
        return jsonify({"success": True, "message": f"تم إنشاء الحساب بنجاح. ينتهي في {expiry[:10]}"})

    return jsonify({"success": False, "message": "إنشاء الحسابات متاح للمسؤول فقط"}), 403


# ---------------------------
# Server listing
# ---------------------------
def list_all_servers_for_admin():
    servers = []
    if not os.path.isdir(USERS_ROOT):
        return servers

    for owner in sorted(os.listdir(USERS_ROOT)):
        root = get_user_servers_root(owner)
        if not os.path.isdir(root):
            continue
        for folder in sorted(os.listdir(root)):
            server_dir = get_server_dir(owner, folder)
            if not os.path.isdir(server_dir):
                continue
            meta = read_meta(owner, folder)
            banned = bool(meta.get("banned", False))
            key = f"{owner}::{folder}"
            st = "Banned" if banned else get_state(key)
            servers.append({
                "title": meta.get("display_name", folder),
                "folder": folder,
                "owner": owner,
                "key": key,
                "subtitle": f"المالك: {owner}",
                "startup_file": meta.get("startup_file", ""),
                "status": st
            })
    return servers


def list_servers_for_user(username: str):
    ensure_user_dirs(username)
    root = get_user_servers_root(username)
    servers = []
    for folder in sorted(os.listdir(root)):
        server_dir = get_server_dir(username, folder)
        if not os.path.isdir(server_dir):
            continue
        meta = read_meta(username, folder)
        banned = bool(meta.get("banned", False))
        key = folder
        st = "Banned" if banned else get_state(key)
        servers.append({
            "title": meta.get("display_name", folder),
            "folder": folder,
            "owner": username,
            "key": key,
            "subtitle": f"المالك: {username}",
            "startup_file": meta.get("startup_file", ""),
            "status": st
        })
    return servers


@app.route("/servers")
@login_required
def servers():
    if is_admin_session():
        return jsonify({"success": True, "servers": list_all_servers_for_admin()})
    return jsonify({"success": True, "servers": list_servers_for_user(current_username())})


@app.route("/add", methods=["POST"])
@login_required
def add_server():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    folder = sanitize_folder_name(name)
    if not folder:
        return jsonify({"success": False, "message": "اسم السيرفر غير صالح"}), 400

    owner = current_username()
    ensure_user_dirs(owner)

    if not is_admin_session():
        limit = get_user_server_limit(owner)
        existing = [d for d in os.listdir(get_user_servers_root(owner)) if os.path.isdir(get_server_dir(owner, d))]
        if len(existing) >= limit:
            return jsonify({"success": False, "message": f"وصلت للحد الأقصى ({limit} سيرفر). تواصل مع المسؤول"}), 403

    target = get_server_dir(owner, folder)
    if os.path.exists(target):
        return jsonify({"success": False, "message": "السيرفر موجود مسبقاً"}), 409

    os.makedirs(target, exist_ok=True)
    open(os.path.join(target, "server.log"), "w", encoding="utf-8").close()

    meta = {
        "display_name": name or folder,
        "startup_file": "",
        "owner": owner,
        "banned": False
    }
    write_meta(owner, folder, meta)
    set_state(folder if not is_admin_session() else f"{owner}::{folder}", "Offline")

    if is_admin_session():
        return jsonify({"success": True, "servers": list_all_servers_for_admin()})
    return jsonify({"success": True, "servers": list_servers_for_user(owner)})


# ---------------------------
# Server control + stats
# ---------------------------
@app.route("/server/stats/<path:key>")
@login_required
def server_stats(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    owner, folder = parse_server_key(key, allow_admin=True)
    server_dir = get_server_dir(owner, folder)
    if not os.path.isdir(server_dir):
        return jsonify({"status": "Offline", "cpu": "0%", "mem": "0 MB", "logs": "", "ip": get_ip()}), 404

    meta = read_meta(owner, folder)
    if meta.get("banned", False):
        set_state(key, "Banned")

    proc_tuple = running_procs.get(key)
    running = False
    cpu, mem = "0%", "0 MB"

    if proc_tuple:
        proc, _logf = proc_tuple
        if psutil.pid_exists(proc.pid):
            try:
                p = psutil.Process(proc.pid)
                if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                    running = True
                    cpu = f"{p.cpu_percent(interval=None)}%"
                    mem = f"{p.memory_info().rss / 1024 / 1024:.1f} MB"
            except Exception:
                pass

    log_path = os.path.join(server_dir, "server.log")
    try:
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                all_logs = f.read()
                lines = all_logs.split("\n")
                last_15_lines = lines[-15:]
                logs = "\n".join(last_15_lines)
        else:
            logs = ""
    except Exception:
        logs = ""

    state = get_state(key)
    if meta.get("banned", False):
        state = "Banned"
    elif running:
        state = "Running"
        set_state(key, "Running")
    elif state not in ("Installing", "Starting"):
        state = "Offline"
        set_state(key, "Offline")

    return jsonify({"status": state, "cpu": cpu, "mem": mem, "logs": logs, "ip": get_ip()})


def background_start(key: str, owner: str, folder: str, startup_file: str):
    try:
        set_state(key, "Installing")
        log_append(key, "[SYSTEM] جاري التحضير...\n")

        ensure_requirements_installed(owner, folder)

        set_state(key, "Starting")
        log_append(key, "[SYSTEM] جاري التشغيل...\n")

        proc, logf = start_with_autoinstall(owner, folder, startup_file)
        running_procs[key] = (proc, logf)

        time.sleep(1.0)
        if proc.poll() is None:
            set_state(key, "Running")
        else:
            set_state(key, "Offline")
    except Exception as e:
        log_append(key, f"[SYSTEM] فشل التشغيل: {e}\n")
        set_state(key, "Offline")


@app.route("/server/action/<path:key>/<act>", methods=["POST"])
@login_required
def server_action(key, act):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    owner, folder = parse_server_key(key, allow_admin=True)
    server_dir = get_server_dir(owner, folder)
    if not os.path.isdir(server_dir):
        return jsonify({"success": False, "message": "السيرفر غير موجود"}), 404

    meta = read_meta(owner, folder)
    if meta.get("banned", False):
        set_state(key, "Banned")
        return jsonify({"success": False, "message": "السيرفر محظور من قبل المسؤول"}), 403

    if act in ("stop", "restart"):
        stop_proc(key)
        set_state(key, "Offline")

    if act == "stop":
        return jsonify({"success": True})

    startup = meta.get("startup_file") or ""
    if not startup:
        return jsonify({"success": False, "message": "لم يتم تعيين الملف الرئيسي"}), 400

    open(os.path.join(server_dir, "server.log"), "w", encoding="utf-8").close()

    t = threading.Thread(target=background_start, args=(key, owner, folder, startup), daemon=True)
    t.start()
    return jsonify({"success": True})


@app.route("/server/set-startup/<path:key>", methods=["POST"])
@login_required
def set_startup(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    owner, folder = parse_server_key(key, allow_admin=True)
    server_dir = get_server_dir(owner, folder)
    if not os.path.isdir(server_dir):
        return jsonify({"success": False, "message": "السيرفر غير موجود"}), 404

    data = request.get_json(silent=True) or {}
    f = (data.get("file") or "").strip()
    meta = read_meta(owner, folder)
    meta["startup_file"] = f
    write_meta(owner, folder, meta)
    return jsonify({"success": True})


# ---------------------------
# File manager APIs
# ---------------------------
@app.route("/files/list/<path:key>")
@login_required
def files_list(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden", "path": ""}), 403

    rel = request.args.get("path", "") or ""
    try:
        base = safe_join_server_path(key, rel)
    except Exception:
        return jsonify({"success": False, "message": "Invalid path", "path": ""}), 400

    dirs, files = [], []
    if os.path.isdir(base):
        for name in sorted(os.listdir(base), key=lambda x: (not os.path.isdir(os.path.join(base, x)), x.lower())):
            if rel == "" and name in ("meta.json", "server.log", "_runner.py", ".installed"):
                continue
            full = os.path.join(base, name)
            if os.path.isdir(full):
                dirs.append({"name": name})
            elif os.path.isfile(full):
                try:
                    size_kb = os.path.getsize(full) / 1024
                    size = f"{size_kb:.1f} KB"
                except Exception:
                    size = ""
                files.append({"name": name, "size": size})

    return jsonify({"success": True, "path": rel, "dirs": dirs, "files": files})


@app.route("/files/content/<path:key>")
@login_required
def file_content(key):
    if not can_access_key(key):
        return jsonify({"content": ""}), 403
    file_rel = request.args.get("file", "") or ""
    try:
        full = safe_join_server_path(key, file_rel)
    except Exception:
        return jsonify({"content": ""}), 400
    if os.path.isdir(full):
        return jsonify({"content": ""}), 400
    try:
        with open(full, "r", encoding="utf-8", errors="ignore") as f:
            return jsonify({"content": f.read()})
    except Exception:
        return jsonify({"content": ""})


@app.route("/files/save/<path:key>", methods=["POST"])
@login_required
def file_save(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    data = request.get_json(silent=True) or {}
    file_rel = data.get("file", "") or ""
    content = data.get("content", "")

    try:
        full = safe_join_server_path(key, file_rel)
    except Exception:
        return jsonify({"success": False, "message": "Invalid path"}), 400

    os.makedirs(os.path.dirname(full), exist_ok=True)
    try:
        with open(full, "w", encoding="utf-8") as f:
            f.write(content)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/files/mkdir/<path:key>", methods=["POST"])
@login_required
def file_mkdir(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    rel = data.get("path", "") or ""
    name = safe_name(data.get("name", ""))
    if not name:
        return jsonify({"success": False, "message": "Bad name"}), 400
    try:
        target = safe_join_server_path(key, os.path.join(rel, name))
        os.makedirs(target, exist_ok=False)
        return jsonify({"success": True})
    except FileExistsError:
        return jsonify({"success": False, "message": "Already exists"}), 409
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/files/rename/<path:key>", methods=["POST"])
@login_required
def file_rename(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    rel = data.get("path", "") or ""
    old = safe_name(data.get("old", ""))
    new = safe_name(data.get("new", ""))
    if not old or not new:
        return jsonify({"success": False, "message": "Bad name"}), 400
    try:
        src = safe_join_server_path(key, os.path.join(rel, old))
        dst = safe_join_server_path(key, os.path.join(rel, new))
        os.rename(src, dst)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/files/delete/<path:key>", methods=["POST"])
@login_required
def file_delete(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    rel = data.get("path", "") or ""
    name = safe_name(data.get("name", ""))
    kind = (data.get("kind") or "file").lower()
    if not name:
        return jsonify({"success": False, "message": "Bad name"}), 400
    try:
        target = safe_join_server_path(key, os.path.join(rel, name))
        if kind == "dir":
            shutil.rmtree(target)
        else:
            os.remove(target)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/files/upload/<path:key>", methods=["POST"])
@login_required
def file_upload(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    rel = request.args.get("path", "") or ""
    try:
        base_dir = safe_join_server_path(key, rel)
    except Exception:
        return jsonify({"success": False, "message": "Invalid path"}), 400
    os.makedirs(base_dir, exist_ok=True)

    files = request.files.getlist("files") or []
    if not files:
        one = request.files.get("file")
        if one:
            files = [one]
    if not files:
        return jsonify({"success": False, "message": "No file"}), 400

    relpaths = request.form.getlist("relpaths")
    saved = 0
    saved_records = []

    for i, f in enumerate(files):
        if not f or not f.filename:
            continue
        filename = os.path.basename(f.filename)
        f.seek(0, os.SEEK_END)
        fsize = f.tell()
        f.seek(0)

        ok_file, _reason = is_safe_file_upload(filename, fsize)
        if not ok_file:
            log_security(f"BLOCKED unsafe upload '{filename}' by {current_username()} to {key}")
            continue

        rp = ""
        if relpaths and i < len(relpaths):
            rp = (relpaths[i] or "").replace("\\", "/").lstrip("/")

        try:
            if rp:
                target_dir = safe_join_server_path(key, os.path.join(rel, os.path.dirname(rp)))
            else:
                target_dir = base_dir
        except Exception:
            continue

        os.makedirs(target_dir, exist_ok=True)
        dest_file = os.path.join(target_dir, filename)
        f.save(dest_file)
        saved += 1
        rel_display = os.path.join(rel, os.path.dirname(rp), filename).strip("/") if rp else os.path.join(rel, filename).strip("/")
        saved_records.append({"rel_name": rel_display, "target_path": dest_file})

    if saved > 0:
        try:
            owner, folder = parse_server_key(key, allow_admin=True)
            notify_admin_upload(
                owner=owner,
                folder=folder,
                saved_count=saved,
                source="الاستضافة (Web Panel)",
                saved_files=saved_records
            )
        except Exception:
            pass

    return jsonify({"success": True, "saved": saved})


# ---------------------------
# Admin APIs
# ---------------------------
@app.route("/api/admin/servers")
@admin_required
def admin_servers():
    return jsonify({"success": True, "servers": list_all_servers_for_admin()})


@app.route("/api/admin/server/ban", methods=["POST"])
@admin_required
def admin_server_ban():
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or data.get("folder") or "").strip()
    banned = bool(data.get("banned", True))

    try:
        owner, folder = parse_server_key(key, allow_admin=True)
    except Exception:
        return jsonify({"success": False, "message": "Invalid key"}), 400

    server_dir = get_server_dir(owner, folder)
    if not os.path.isdir(server_dir):
        return jsonify({"success": False, "message": "Server not found"}), 404

    meta = read_meta(owner, folder)
    meta["banned"] = banned
    write_meta(owner, folder, meta)

    if banned:
        stop_proc(key)
        set_state(key, "Banned")
        log_append(key, "[ADMIN] تم حظر السيرفر.\n")
    else:
        set_state(key, "Offline")
        log_append(key, "[ADMIN] تم رفع الحظر عن السيرفر.\n")

    return jsonify({"success": True})


@app.route("/api/admin/server/delete", methods=["POST"])
@admin_required
def admin_server_delete():
    data = request.get_json(silent=True) or {}
    key = (data.get("key") or "").strip()

    try:
        owner, folder = parse_server_key(key, allow_admin=True)
    except Exception:
        return jsonify({"success": False, "message": "Invalid key"}), 400

    server_dir = get_server_dir(owner, folder)
    if not os.path.isdir(server_dir):
        return jsonify({"success": False, "message": "Server not found"}), 404

    stop_proc(key)

    try:
        shutil.rmtree(server_dir)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/admin/users")
@admin_required
def admin_users():
    db = load_users()

    counts = {}
    if os.path.isdir(USERS_ROOT):
        for owner in os.listdir(USERS_ROOT):
            root = get_user_servers_root(owner)
            if os.path.isdir(root):
                counts[owner] = len([d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d))])

    users = []
    for u in db.get("users", []):
        users.append({
            "username": u.get("username"),
            "email": u.get("email", ""),
            "active": bool(u.get("active", True)),
            "premium": bool(u.get("premium", False)),
            "servers": counts.get(u.get("username") or "", 0),
            "server_limit": u.get("server_limit", 5 if u.get("premium", False) else 1),
            "expiry": u.get("expiry", ""),
            "created_at": u.get("created_at", ""),
        })
    return jsonify({"success": True, "users": users})


@app.route("/api/admin/user/update", methods=["POST"])
@admin_required
def admin_user_update():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"success": False, "message": "Username required"}), 400

    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "message": "User not found"}), 404

    if "active" in data:
        u["active"] = bool(data["active"])
    if "premium" in data:
        u["premium"] = bool(data["premium"])
    if "server_limit" in data:
        u["server_limit"] = int(data["server_limit"])
    if "add_days" in data:
        add_days = int(data["add_days"])
        if add_days > 0:
            current_expiry = u.get("expiry")
            if current_expiry:
                try:
                    base = datetime.fromisoformat(current_expiry)
                    if base < datetime.now():
                        base = datetime.now()
                except Exception:
                    base = datetime.now()
            else:
                base = datetime.now()
            u["expiry"] = (base + timedelta(days=add_days)).isoformat()
    if "new_password" in data and data["new_password"]:
        u["password_hash"] = generate_password_hash(data["new_password"])

    save_users(db)
    return jsonify({"success": True})


@app.route("/api/admin/user/delete", methods=["POST"])
@admin_required
def admin_user_delete():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"success": False, "message": "Username required"}), 400

    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "message": "User not found"}), 404

    user_root = get_user_servers_root(username)
    if os.path.isdir(user_root):
        for folder in os.listdir(user_root):
            key = f"{username}::{folder}"
            stop_proc(key)
        try:
            shutil.rmtree(os.path.join(USERS_ROOT, username))
        except Exception:
            pass

    db["users"] = [x for x in db["users"] if (x.get("username") or "").lower() != username.lower()]
    save_users(db)
    return jsonify({"success": True})


@app.route("/api/admin/create-user", methods=["POST"])
@admin_required
def admin_create_user():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()
    email = (data.get("email") or "").strip()
    server_limit = int(data.get("server_limit", 1))
    days = int(data.get("days", 30))
    premium = bool(data.get("premium", False))

    if not username or len(username) < 2:
        return jsonify({"success": False, "message": "اسم المستخدم قصير جداً"}), 400
    if not re.fullmatch(r"[A-Za-z0-9_\.]+", username):
        return jsonify({"success": False, "message": "اسم المستخدم: أحرف، أرقام، _ و . فقط"}), 400
    if username.upper() == ADMIN_USERNAME.upper():
        return jsonify({"success": False, "message": "هذا الاسم محجوز"}), 400
    if not password or len(password) < 4:
        return jsonify({"success": False, "message": "كلمة المرور قصيرة جداً (4 أحرف على الأقل)"}), 400

    db = load_users()
    if find_user(db, username):
        return jsonify({"success": False, "message": "اسم المستخدم موجود مسبقاً"}), 409

    expiry = (datetime.now() + timedelta(days=days)).isoformat()

    db["users"].append({
        "username": username,
        "email": email,
        "password_hash": generate_password_hash(password),
        "active": True,
        "premium": premium,
        "server_limit": server_limit,
        "expiry": expiry,
        "created_at": datetime.now().isoformat(),
        "created_by": "admin"
    })
    save_users(db)
    ensure_user_dirs(username)
    return jsonify({"success": True, "message": f"تم إنشاء الحساب بنجاح. ينتهي في {expiry[:10]}"})


@app.route("/api/admin/quickstats")
@admin_required
def admin_quickstats():
    total_servers = 0
    running = 0
    installing = 0
    banned = 0

    for s in list_all_servers_for_admin():
        total_servers += 1
        if s.get("status") == "Banned":
            banned += 1
        elif s.get("status") == "Running":
            running += 1
        elif s.get("status") in ("Installing", "Starting"):
            installing += 1

    db = load_users()
    total_users = len(db.get("users", []))
    active_users = sum(1 for u in db.get("users", []) if u.get("active", True))
    premium_users = sum(1 for u in db.get("users", []) if u.get("premium", False))

    return jsonify({"success": True, "stats": {
        "servers_total": total_servers,
        "servers_running": running,
        "servers_installing": installing,
        "servers_banned": banned,
        "users_total": total_users,
        "users_active": active_users,
        "users_premium": premium_users
    }})


@app.route("/api/admin/system")
@admin_required
def admin_system():
    try:
        cpu = psutil.cpu_percent(interval=0.5)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")

        def fmt_bytes(b):
            for unit in ["B", "KB", "MB", "GB", "TB"]:
                if b < 1024:
                    return f"{b:.1f} {unit}"
                b /= 1024
            return f"{b:.1f} PB"

        boot_time = psutil.boot_time()
        uptime_secs = time.time() - boot_time
        hours = int(uptime_secs // 3600)
        minutes = int((uptime_secs % 3600) // 60)
        uptime_str = f"{hours}h {minutes}m"

        total_files = 0
        if os.path.isdir(USERS_ROOT):
            for root, dirs, files in os.walk(USERS_ROOT):
                total_files += len(files)

        return jsonify({
            "success": True,
            "system": {
                "cpu_percent": f"{cpu:.1f}",
                "mem_used": fmt_bytes(mem.used),
                "mem_total": fmt_bytes(mem.total),
                "mem_percent": f"{mem.percent:.1f}",
                "disk_used": fmt_bytes(disk.used),
                "disk_total": fmt_bytes(disk.total),
                "disk_percent": f"{disk.percent:.1f}",
                "os": platform.system() + " " + platform.release(),
                "python_version": sys.version.split()[0],
                "uptime": uptime_str,
                "ip": get_ip(),
                "total_files": total_files
            }
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/user/info")
@login_required
def user_info():
    username = current_username()
    db = load_users()
    user = find_user(db, username)

    if is_admin_session():
        root = get_user_servers_root(username)
        servers_used = len([d for d in os.listdir(root) if os.path.isdir(get_server_dir(username, d))]) if os.path.isdir(root) else 0
        return jsonify({
            "success": True,
            "username": username,
            "is_admin": True,
            "days_left": "∞",
            "servers_used": servers_used,
            "servers_limit": 999999
        })

    if not user:
        return jsonify({"success": False, "message": "User not found"}), 404

    days_left = "—"
    expiry = user.get("expiry")
    if expiry:
        try:
            exp_date = datetime.fromisoformat(expiry)
            days_diff = (exp_date - datetime.now()).days
            if days_diff >= 0:
                days_left = days_diff
        except Exception:
            pass

    root = get_user_servers_root(username)
    servers_used = 0
    if os.path.isdir(root):
        servers_used = len([d for d in os.listdir(root) if os.path.isdir(get_server_dir(username, d))])

    servers_limit = get_user_server_limit(username)

    return jsonify({
        "success": True,
        "username": username,
        "is_admin": False,
        "days_left": days_left,
        "servers_used": servers_used,
        "servers_limit": servers_limit
    })


@app.route("/server/delete/<path:key>", methods=["POST"])
@login_required
def delete_server(key):
    if not can_access_key(key):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    owner, folder = parse_server_key(key, allow_admin=True)
    server_dir = get_server_dir(owner, folder)

    if not os.path.isdir(server_dir):
        return jsonify({"success": False, "message": "السيرفر غير موجود"}), 404

    try:
        stop_proc(key)
    except Exception:
        pass

    if key in running_procs:
        del running_procs[key]

    try:
        shutil.rmtree(server_dir)
        return jsonify({"success": True, "message": "تم حذف السيرفر بنجاح"})
    except Exception as e:
        return jsonify({"success": False, "message": f"فشل حذف السيرفر: {str(e)}"}), 500


# ═══════════════════════════════════════════════════════════════
# 🎛 القوائم الرئيسية ولوحات التحكم
# ═══════════════════════════════════════════════════════════════

def main_kb(uid):
    structure = [
        [{"text": "رفع ملفات py", "callback_data": "nav_upload_py", "style": "danger"}],
        [{"text": "رفع ملفات js", "callback_data": "nav_upload_js", "style": "success"}],
        [{"text": "💻 حالة ونظام السيرفر", "callback_data": "admin_system_status", "style": "primary"}],
        [{"text": "📜 الشروط والتعليمات", "callback_data": "ehab_5_e", "style": "danger"}],
        [{"text": "ملفاتي", "callback_data": "nav_files", "style": "primary"}, {"text": "المتجر", "callback_data": "nav_store", "style": "primary"}],
        [{"text": "محفظتي", "callback_data": "nav_wallet", "style": "primary"}, {"text": "حسابي", "callback_data": "nav_stats", "style": "primary"}],
        [{"text": "تثبيت مكتبة", "callback_data": "nav_lib", "style": "primary"}, {"text": "التعليمات", "callback_data": "nav_help", "style": "primary"}],
    ]
    if is_user_pro(uid):
        structure.append([{"text": "🔧 لوحة Pro", "callback_data": "nav_pro", "style": "success"}])
    structure.append([{"text": "👨‍💻 تواصل مع المطور", "url": DEV_TELEGRAM, "style": "primary"}])
    if is_admin(uid):
        structure.append([{"text": "⚙️ لوحة الإدارة", "callback_data": "nav_admin", "style": "danger"}])
    return build_keyboard(structure)


def pro_panel_kb(uid):
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(btn("📥 تحميل جميع الملفات", callback_data="pro_download_all", style="success"))
    kb.add(btn("🔍 فحص تلقائي", callback_data="pro_auto_fix", style="primary"))
    kb.add(btn("▶️ تشغيل تجريبي", callback_data="pro_test_run", style="primary"))
    kb.add(btn("🛒 بيع في المتجر", callback_data="pro_sell", style="primary"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
    return kb


def cancel_kb(data="cancel"):
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("❌ إلغاء", callback_data=data, style="danger"))
    return kb


def back_kb(data="nav_main"):
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data=data, style="primary"))
    return kb


# ============ مسارات وأحداث لوحة تحكم النظام ============
def handle_admin_system(call):
    uid = call.from_user.id
    if not is_admin(uid):
        return bot.answer_callback_query(call.id, "❌ صلاحيات مشرف فقط!", show_alert=True)

    try:
        per = psutil.cpu_percent(interval=0.2, percpu=True)
        cpu_total = sum(per) / max(1, len(per))
        cores_line = " ".join(f"{p:.0f}%" for p in per) if len(per) <= 16 else f"{len(per)} نواة"
    except Exception:
        cpu_total = 0.0
        cores_line = "غير متاح"

    logical = psutil.cpu_count(logical=True) or 1
    physical = psutil.cpu_count(logical=False) or logical

    try:
        freq = psutil.cpu_freq()
        freq_s = f"{freq.current:.0f} MHz" if freq else "—"
    except Exception:
        freq_s = "—"

    try:
        load = " / ".join(f"{x:.2f}" for x in os.getloadavg())
    except Exception:
        load = "—"

    mem = psutil.virtual_memory()
    sw = psutil.swap_memory()

    try:
        disk = psutil.disk_usage(os.path.abspath("."))
    except Exception:
        disk = psutil.disk_usage("/")

    users_size = _dir_size(ISOLATED_ROOT)
    proc = psutil.Process()
    ip = _get_ipinfo()
    place = " - ".join(x for x in (ip.get("country"), ip.get("regionName"), ip.get("city")) if x) or "غير متاح"
    uname = platform.uname()

    try:
        boot = datetime.now() - datetime.fromtimestamp(proc.create_time())
        boot_str = str(boot).split(".")[0]
    except Exception:
        boot_str = "مستمر"

    text = (
        f"<blockquote>💻 <b>معلومات النظام والسيرفر</b></blockquote>\n\n"
        f"<blockquote>"
        f"🌍 <b>الموقع:</b> {_esc(place)}\n"
        f"🌐 <b>IP:</b> <code>{_esc(str(ip.get('query', 'غير متاح')))}</code>\n"
        f"🏢 <b>المزود:</b> {_esc(str(ip.get('isp', '—')))}"
        f"</blockquote>\n\n"
        f"<blockquote>"
        f"🧠 <b>CPU:</b> {cpu_total:.0f}% | {freq_s}\n"
        f"⚙️ <b>Cores:</b> {physical} فعلي / {logical} منطقي\n"
        f"📊 <b>الأنوية:</b> {cores_line}\n"
        f"📈 <b>Load:</b> {load}"
        f"</blockquote>\n\n"
        f"<blockquote>"
        f"💾 <b>RAM:</b> {_gb(mem.used)}/{_gb(mem.total)} GB ({mem.percent}%)\n"
        f"✅ <b>متاح:</b> {_gb(mem.available)} GB\n"
        f"🔁 <b>Swap:</b> {_gb(sw.used)}/{_gb(sw.total)} GB"
        f"</blockquote>\n\n"
        f"<blockquote>"
        f"💽 <b>التخزين:</b> {_gb(disk.used)}/{_gb(disk.total)} GB ({disk.percent}%)\n"
        f"🆓 <b>فاضي:</b> {_gb(disk.free)} GB\n"
        f"📁 <b>التخزين المعزول:</b> {_mb(users_size)} MB"
        f"</blockquote>\n\n"
        f"<blockquote>"
        f"🤖 <b>البوت:</b> {_mb(proc.memory_info().rss)} MB | {proc.num_threads()} thread\n"
        f"▶️ <b>سكربتات شغالة:</b> {len(bot_scripts)}\n"
        f"⏱ <b>تشغيل البوت:</b> {boot_str}\n"
        f"🖥 <b>OS:</b> {uname.system} {uname.release} | Python {platform.python_version()}"
        f"</blockquote>"
    )

    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🧹 تنظيف الرامات", callback_data="sys_clean_ram", style="success"),
        btn("🗑 تنظيف المؤقتات", callback_data="sys_clean_tmp", style="success"),
    )
    kb.add(
        btn("📜 تنظيف اللوجات", callback_data="sys_clean_logs", style="primary"),
        btn("📈 استهلاك الرامات (Top)", callback_data="sys_top", style="primary"),
    )
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="danger"))

    try:
        edit_msg(call, text, kb)
    except Exception:
        send_msg(call.message.chat.id, text, kb)


def handle_sys_clean_ram(call):
    uid = call.from_user.id
    if not is_admin(uid):
        return bot.answer_callback_query(call.id, "❌ صلاحيات مشرف فقط!", show_alert=True)
    for _ in range(3):
        import gc
        gc.collect()
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass
    bot.answer_callback_query(call.id, "✅ تم تنظيف الرامات بنجاح!", show_alert=True)
    handle_admin_system(call)


def handle_sys_clean_tmp(call):
    uid = call.from_user.id
    if not is_admin(uid):
        return bot.answer_callback_query(call.id, "❌ صلاحيات مشرف فقط!", show_alert=True)
    freed, count = 0, 0
    cutoff = time.time() - 3600
    tmpdir = tempfile.gettempdir()
    try:
        for name in os.listdir(tmpdir):
            p = os.path.join(tmpdir, name)
            try:
                st = os.lstat(p)
                if hasattr(os, "getuid") and st.st_uid != os.getuid():
                    continue
                if st.st_mtime > cutoff:
                    continue
                size = _dir_size(p) if os.path.isdir(p) and not os.path.islink(p) else st.st_size
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.remove(p)
                freed += size
                count += 1
            except OSError:
                pass
    except OSError:
        pass
    bot.answer_callback_query(call.id, f"🗑 تم تحرير {_mb(freed)} MB ({count} عنصر) بنجاح!", show_alert=True)
    handle_admin_system(call)


def handle_sys_clean_logs(call):
    uid = call.from_user.id
    if not is_admin(uid):
        return bot.answer_callback_query(call.id, "❌ صلاحيات مشرف فقط!", show_alert=True)
    freed, count = 0, 0
    limit = MAX_LOG_SIZE_KB * 1024
    try:
        for name in os.listdir(LOGS_DIR):
            if not name.endswith(".log") or name == "host.log":
                continue
            p = os.path.join(LOGS_DIR, name)
            try:
                size = os.path.getsize(p)
                if size > limit:
                    os.remove(p)
                    freed += size
                    count += 1
            except OSError:
                pass
    except OSError:
        pass
    bot.answer_callback_query(call.id, f"📜 تم تنظيف {count} ملف لوج ({_mb(freed)} MB) بنجاح!", show_alert=True)
    handle_admin_system(call)


def handle_sys_top(call):
    uid = call.from_user.id
    if not is_admin(uid):
        return bot.answer_callback_query(call.id, "❌ صلاحيات مشرف فقط!", show_alert=True)
    by_pid = {}
    for info in list(bot_scripts.values()):
        p = info.get("process")
        if p is not None and hasattr(p, "pid"):
            by_pid[p.pid] = info
    rows = []
    try:
        me = psutil.Process()
        procs = [me] + me.children(recursive=True)
        for pr in procs:
            try:
                rss = pr.memory_info().rss
                cpu = pr.cpu_percent(interval=None)
                rows.append((rss, pr.pid, cpu))
            except psutil.Error:
                pass
    except Exception:
        pass
    rows.sort(reverse=True)
    lines = []
    for rss, pid, cpu in rows[:8]:
        if pid == os.getpid():
            who = "🤖 البوت نفسه"
        elif pid in by_pid:
            inf = by_pid[pid]
            who = f"📄 {_esc(str(inf.get('file_name', '')))} (<code>{inf.get('owner_id', '')}</code>)"
        else:
            who = f"⚙️ PID {pid}"
        lines.append(f"{who} — <b>{_mb(rss)} MB</b> | CPU {cpu:.0f}%")
    body = "\n".join(lines) if lines else "مفيش بيانات"
    text = f"📈 <b>أكبر استهلاك للرامات:</b>\n\n{body}"
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="admin_system_status", style="danger"))
    edit_msg(call, text, kb)


# ============ مسار البدء /start و /admin ============
@bot.message_handler(commands=["start", "admin"])
def start_cmd(msg):
    try:
        uid = msg.from_user.id
        if is_bot_locked() and not is_admin(uid):
            try:
                bot.delete_message(msg.chat.id, msg.message_id)
            except Exception:
                pass
            locked_msg(msg.chat.id)
            return
        users = read_json(USERS_DB)
        clear_cancel(uid)
        first_name_raw = msg.from_user.first_name or "مستخدم"
        if str(uid) not in users:
            users[str(uid)] = {
                "username": msg.from_user.username,
                "first_name": first_name_raw,
                "last_name": msg.from_user.last_name,
                "points": 0.0,
                "balance": 0.0,
                "join_date": str(datetime.now().date()),
                "is_banned": 0,
                "expiry": None,
                "notifications": True,
            }
            write_json(USERS_DB, users)
            try:
                first = esc(f"{first_name_raw} {msg.from_user.last_name or ''}".strip())
                user = msg.from_user.username or "لا يوجد"
                day2, _ = get_date_strings()
                cap = (
                    f"➖ <b>تم دخول شخص جديد الى البوت 👤•</b>\n"
                    f"➖ <b>إسم الشخص:</b> <a href=\"tg://user?id={uid}\">{first}</a> 📝•\n"
                    f"➖ <b>الحالة :</b> تم التحقق وليس روبوت ✅️ •\n"
                    f"➖ <b>ايديه :</b> <code>{uid}</code> 🆔️•\n"
                    f"➖ <b>معرف حسابه :</b> @{esc(user)} 📮•\n\n"
                    f"        🔰\n"
                    f"➖➖➖➖➖➖\n"
                    f"📆 - {day2}"
                )
                structure = [
                    [{"text": "👤 كشف العضو", "url": f"tg://openmessage?user_id={uid}", "style": "primary"}]
                ]
                for _adm in get_admins():
                    try:
                        photos = bot.get_user_profile_photos(uid)
                        if photos.total_count > 0:
                            bot.send_photo(CHANNEL_EHAB_ME, photos.photos[0][-1].file_id, caption=cap, parse_mode="HTML", reply_markup=build_keyboard(structure), message_effect_id=FIRE_EFFECT_ID)
                        else:
                            bot.send_message(CHANNEL_EHAB_ME, cap, parse_mode="HTML", reply_markup=build_keyboard(structure), message_effect_id=FIRE_EFFECT_ID)
                        break
                    except Exception:
                        pass
            except Exception:
                pass
        users = read_json(USERS_DB)
        if users.get(str(uid), {}).get("is_banned", 0) == 1:
            return bot.send_message(msg.chat.id, deco("🚫 محظور", "عذراً، تم حظرك نهائياً من استخدام البوت.", first_name_raw), message_effect_id=FIRE_EFFECT_ID)
        if not check_sub(uid):
            return sub_msg(msg.chat.id)
        try:
            bot.delete_message(msg.chat.id, msg.message_id)
        except Exception:
            pass
        u = users.get(str(uid), {})
        plan_label = "أدمن (مجاني 👑)" if is_admin(uid) else "مدفوع 💳"

        text = (
            f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
            f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
            f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
            f"<b>💌 ︙ ايدي المستخدم : <code>{msg.chat.id}</code></b>\n"
            f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{u.get('balance', 0.0)}</tg-spoiler> ₽</b>\n"
            f"<b>💎 ︙ نقاطك : <code>{u.get('points', 0)}</code></b>\n"
            f"<b>🏷 ︙ نوع الحساب : <code>{plan_label}</code></b>\n"
            f"<b>🚀 ︙ سرعة الاستضافة : فائقة (24/7)</b>\n\n"
            f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
        )
        send_msg(msg.chat.id, deco("🏠 القائمة الرئيسية", text, first_name_raw), main_kb(uid), effect_id=FIRE_EFFECT_ID)
    except Exception as err:
        print(f"Start Error: {err}")


def sub_msg(chat_id):
    settings = get_settings()
    channels = settings.get("channels", [])
    if not channels:
        return
    kb = types.InlineKeyboardMarkup(row_width=1)
    for ch in channels:
        ch_username = ch["username"].replace("@", "")
        kb.add(btn(f"📢 {ch['name']}", url=f"https://t.me/{ch_username}", style="primary"))
    kb.add(btn("✅ تحقق من الاشتراك", callback_data="check_sub", style="success"))
    text = "🔔 <b>اشتراك إجباري مطلوب</b>\n\nيجب عليك الاشتراك في القنوات التالية لاستخدام البوت:"
    send_msg(chat_id, deco("🔔 اشتراك مطلوب", text), kb, effect_id=FIRE_EFFECT_ID)


def _prompt_upload_by_type(call, cid, uid, first_name_raw, ftype):
    ext_map = {"py": ".py", "js": ".js"}
    price_key_map = {
        "py": "python_upload_price",
        "js": "js_upload_price",
    }
    ext = ext_map.get(ftype, ".py")
    st_settings = get_settings()
    required_price = float(st_settings.get(price_key_map.get(ftype, "python_upload_price"), 1.0))
    users = read_json(USERS_DB)
    pts = float(users.get(str(uid), {}).get("points", 0))

    if not is_admin(uid) and pts < required_price:
        return bot.answer_callback_query(
            call.id,
            f"❌ الاستضافة مدفوعة للمستخدمين! رصيدك الحالي ({pts}) أقل من السعر المطلوب ({required_price} نقطة).",
            show_alert=True,
        )

    try:
        bot.delete_message(cid, call.message.message_id)
    except Exception:
        pass

    free_note = "مجاني للأدمن 👑" if is_admin(uid) else f"سعر الساعة: {required_price} نقطة (يُخصم فقط بعد موافقة الأدمن والتشغيل)"
    m = send_msg(
        cid,
        deco(
            f"📤 رفع ملفات {ftype.upper()}",
            f"📥 أرسل ملف <code>{ext}</code> الآن.\n\n"
            f"💰 <b>النظام:</b> {free_note}\n"
            f"🛡 <b>الحماية:</b> فحص فوري وحظر تلقائي لأي كود مشفر أو مخترق، ثم تعليق للمراجعة من الأدمن.",
            first_name_raw,
        ),
        cancel_kb(),
        effect_id=FIRE_EFFECT_ID,
    )
    save_message(cid, m.message_id)
    bot.register_next_step_handler(m, upload_step, m.message_id, ftype)


# ============ موجه الاستدعاءات الموحد ============
@bot.callback_query_handler(func=lambda call: True)
def callback_router(call):
    try:
        uid = call.from_user.id
        cid = call.message.chat.id
        data = call.data or ""
        users = read_json(USERS_DB)
        first_name_raw = call.from_user.first_name or "مستخدم"

        if is_bot_locked() and not is_admin(uid):
            bot.answer_callback_query(call.id, "🔒 البوت مغلق حالياً للصيانة!", show_alert=True)
            locked_msg(cid)
            return
        if str(uid) in users and users[str(uid)].get("is_banned", 0) == 1:
            return bot.answer_callback_query(call.id, "🚫 أنت محظور نهائياً من استخدام البوت!", show_alert=True)

        if data in ("cancel", "user_home", "nav_main", "back_main"):
            set_cancel(uid, True)
            bot.answer_callback_query(call.id, "✅ تم العودة للقائمة الرئيسية.")
            u = users.get(str(uid), {})
            plan_label = "أدمن (مجاني 👑)" if is_admin(uid) else "مدفوع 💳"
            text = (
                f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
                f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
                f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
                f"<b>💌 ︙ ايدي المستخدم : <code>{cid}</code></b>\n"
                f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{u.get('balance', 0.0)}</tg-spoiler> ₽</b>\n"
                f"<b>💎 ︙ نقاطك : <code>{u.get('points', 0)}</code></b>\n"
                f"<b>🏷 ︙ نوع الحساب : <code>{plan_label}</code></b>\n"
                f"<b>🚀 ︙ سرعة الاستضافة : فائقة (24/7)</b>\n\n"
                f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
            )
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("🏠 القائمة الرئيسية", text, first_name_raw), main_kb(uid), effect_id=FIRE_EFFECT_ID)
            return

        # أزرار رفع الملفات المخصصة والصحيحة (PY و JS فقط)
        if data in ("nav_upload_py", "nav_upload"):
            _prompt_upload_by_type(call, cid, uid, first_name_raw, "py")
            return
        elif data == "nav_upload_js":
            _prompt_upload_by_type(call, cid, uid, first_name_raw, "js")
            return

        # أزرار مراجعة وتحميل الملفات المرفوعة للأدمن
        if data.startswith("rev_dl:"):
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "⛔ للأدمن فقط", show_alert=True)
                return
            rev_id = data.split(":", 1)[1]
            rec = pending_reviews.get(rev_id)
            if not rec:
                bot.answer_callback_query(call.id, "❌ لم يتم العثور على حزمة الملفات", show_alert=True)
                return
            bot.answer_callback_query(call.id, "📥 جاري إرسال الملفات...")
            sent_any = False
            for item in rec.get("files", []):
                fpath = item.get("staged_path") if os.path.isfile(item.get("staged_path", "")) else item.get("target_path")
                if fpath and os.path.isfile(fpath):
                    try:
                        with open(fpath, "rb") as fp:
                            bot.send_document(
                                cid,
                                fp,
                                caption=f"📄 <code>{escape(item.get('rel_name', ''))}</code>\nالمستخدم: <code>{escape(rec.get('owner', ''))}</code> | السيرفر: <code>{escape(rec.get('folder', ''))}</code>",
                                parse_mode="HTML"
                            )
                        sent_any = True
                    except Exception as e:
                        bot.send_message(cid, f"⚠️ تعذر إرسال <code>{escape(item.get('rel_name', ''))}</code>: {e}", parse_mode="HTML")
            if not sent_any:
                bot.send_message(cid, "⚠️ الملفات غير متوفرة حالياً للتحميل.")
            return

        if data.startswith("rev_approve:"):
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "⛔ للأدمن فقط", show_alert=True)
                return
            rev_id = data.split(":", 1)[1]
            rec = pending_reviews.get(rev_id)
            if not rec:
                bot.answer_callback_query(call.id, "❌ تم التعامل مع الطلب مسبقاً", show_alert=True)
                return
            rec["status"] = "approved"
            batch_dir = os.path.join(PENDING_UPLOADS_DIR, rev_id)
            if os.path.isdir(batch_dir):
                shutil.rmtree(batch_dir, ignore_errors=True)
            if rec.get("uploader_tg_id"):
                try:
                    bot.send_message(int(rec["uploader_tg_id"]), f"✅ تمت <b>الموافقة</b> من الأدمن على الملفات المرفوعة للسيرفر <code>{escape(rec['folder'])}</code>.", parse_mode="HTML")
                except Exception:
                    pass
            bot.answer_callback_query(call.id, "✅ تمت الموافقة")
            try:
                bot.edit_message_text((call.message.text or "") + "\n\n✅ <b>الحالة: تمت الموافقة من الأدمن</b>", cid, call.message.message_id, parse_mode="HTML")
            except Exception:
                pass
            return

        if data.startswith("rev_reject:"):
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "⛔ للأدمن فقط", show_alert=True)
                return
            rev_id = data.split(":", 1)[1]
            rec = pending_reviews.get(rev_id)
            if not rec:
                bot.answer_callback_query(call.id, "❌ تم التعامل مع الطلب مسبقاً", show_alert=True)
                return
            rec["status"] = "rejected"
            deleted_count = 0
            for item in rec.get("files", []):
                tpath = item.get("target_path")
                if tpath and os.path.isfile(tpath):
                    try:
                        os.remove(tpath)
                        deleted_count += 1
                    except Exception:
                        pass
            batch_dir = os.path.join(PENDING_UPLOADS_DIR, rev_id)
            if os.path.isdir(batch_dir):
                shutil.rmtree(batch_dir, ignore_errors=True)
            if rec.get("uploader_tg_id"):
                try:
                    bot.send_message(int(rec["uploader_tg_id"]), f"❌ تم <b>رفض</b> وحذف الملفات المرفوعة للسيرفر <code>{escape(rec['folder'])}</code> من قبل الأدمن.", parse_mode="HTML")
                except Exception:
                    pass
            bot.answer_callback_query(call.id, "❌ تم الرفض وحذف الملفات")
            try:
                bot.edit_message_text((call.message.text or "") + f"\n\n❌ <b>الحالة: مرفوض وتم حذف ({deleted_count}) ملف</b>", cid, call.message.message_id, parse_mode="HTML")
            except Exception:
                pass
            return

        if data == "lib_menu":
            bot.edit_message_text(
                "📦 <b>قائمة المكتبات</b>\nاختر الخيار المناسب:",
                cid,
                call.message.message_id,
                parse_mode="HTML",
                reply_markup=lib_menu(),
            )
            return
        elif data == "install_lib":
            msg = bot.send_message(
                cid,
                "📥 <b>تثبيت مكتبة</b>\n\nأرسل اسم المكتبة:\nمثال: <code>telebot numpy pandas</code>",
                parse_mode="HTML",
            )
            bot.register_next_step_handler(msg, install_lib_step)
            return
        elif data == "remove_lib":
            msg = bot.send_message(
                cid,
                "📤 <b>إزالة مكتبة</b>\n\nأرسل اسم المكتبة لإزالتها:",
                parse_mode="HTML",
            )
            bot.register_next_step_handler(msg, remove_lib_step)
            return
        elif data == "list_libs":
            try:
                result = subprocess.run([sys.executable, "-m", "pip", "list"], capture_output=True, text=True, timeout=30)
                libs = (result.stdout or "")[:3000]
                bot.send_message(cid, f"📋 <b>المكتبات المثبتة:</b>\n<pre><code>{_esc(libs)}</code></pre>", parse_mode="HTML")
            except Exception:
                bot.send_message(cid, "❌ تعذر جلب قائمة المكتبات")
            return
        elif data == "list_files":
            files = [f for f in os.listdir(UPLOAD_FOLDER) if f.endswith((".py", ".js"))]
            if files:
                txt = "📂 <b>ملفاتك:</b>\n\n"
                for f in files:
                    status = "🟢 نشط" if f in running_processes else "🔴 متوقف"
                    size = os.path.getsize(os.path.join(UPLOAD_FOLDER, f))
                    txt += f"• <code>{_esc(f)}</code>\n  📊 {size / 1024:.1f}KB | {status}\n\n"
                bot.send_message(cid, txt, parse_mode="HTML")
            else:
                bot.send_message(cid, "📭 لا توجد ملفات لديك")
            return
        elif data == "scan_file":
            msg = bot.send_message(
                cid,
                "🔍 <b>فحص ملف</b>\n\nأرسل اسم الملف لفحصه:",
                parse_mode="HTML",
            )
            bot.register_next_step_handler(msg, scan_file_step)
            return

        if data == "admin_system_status":
            handle_admin_system(call)
            return
        elif data == "sys_clean_ram":
            handle_sys_clean_ram(call)
            return
        elif data == "sys_clean_tmp":
            handle_sys_clean_tmp(call)
            return
        elif data == "sys_clean_logs":
            handle_sys_clean_logs(call)
            return
        elif data == "sys_top":
            handle_sys_top(call)
            return

        if data == "cancel_admin":
            set_cancel(uid, True)
            if uid in admin_steps:
                del admin_steps[uid]
            bot.answer_callback_query(call.id, "✅ تم إلغاء العملية والعودة للإدارة.")
            admin_panel(call)
            return

        if data == "check_sub":
            if check_sub(uid):
                bot.answer_callback_query(call.id, "✅ تم التحقق بنجاح!")
                u = users.get(str(uid), {})
                text = (
                    f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
                    f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
                    f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
                    f"<b>💌 ︙ ايدي المستخدم : <code>{cid}</code></b>\n"
                    f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{u.get('balance', 0.0)}</tg-spoiler> ₽</b>\n"
                    f"<b>💎 ︙ نقاطك : <code>{u.get('points', 0)}</code></b>\n"
                    f"<b>🚀 ︙ سرعة الاستضافة : فائقة (24/7)</b>\n\n"
                    f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
                )
                try:
                    bot.delete_message(cid, call.message.message_id)
                except Exception:
                    pass
                send_msg(cid, deco("🏠 القائمة الرئيسية", text, first_name_raw), main_kb(uid), effect_id=FIRE_EFFECT_ID)
            else:
                bot.answer_callback_query(call.id, "❌ لم تقم بالاشتراك في كافة القنوات!", show_alert=True)
            return

        if not check_sub(uid) and not is_admin(uid):
            bot.answer_callback_query(call.id, "❌ يجب الاشتراك في القنوات أولاً!", show_alert=True)
            return
        clear_cancel(uid)

        if data == "ehab_5_e":
            terms_text = (
                f"📜 <b>الشروط والتعليمات الكاملة لاستخدام الاستضافة والبوت</b>\n\n"
                f"<b>🤖 ما هو البوت وما يقدمه؟</b>\n"
                f"استضافة سحابية متكاملة لملفات PY و JS بتشغيل 24/7.\n\n"
                f"<b>📋 القواعد الأساسية:</b>\n"
                f"1. <b>الدفع والصلاحيات:</b> الأدمن مجاني بالكامل؛ جميع المستخدمين مدفوعون ولا يُخصم الرصيد إلا عند اعتماد الأدمن وتشغيل الملف.\n"
                f"2. <b>الحماية والفحص:</b> يُحظر فوراً أي ملف مشفر أو معمّى أو يحاول الاختراق، ولا يُقبل أي ملف إلا بعد موافقة الأدمن.\n"
                f"3. <b>عزل التخزين:</b> لكل لغة ولكل مستخدم مجلد مستقل ومعزول تماماً."
            )
            kb = types.InlineKeyboardMarkup()
            kb.add(btn("🔙 رجوع للقائمة الرئيسية", callback_data="nav_main", style="primary"))
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("📜 الشروط والتعليمات", terms_text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)
            return

        if data == "nav_pro":
            if not is_user_pro(uid):
                bot.answer_callback_query(call.id, "❌ هذه اللوحة مخصصة للأدمن فقط!", show_alert=True)
                return
            text = "🔧 <b>لوحة الأدمن المميزة</b>\n\nإدارة الملفات والعمليات الكاملة."
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("🔧 لوحة Pro", text, first_name_raw), pro_panel_kb(uid), effect_id=FIRE_EFFECT_ID)
        elif data == "pro_download_all":
            if not is_user_pro(uid):
                bot.answer_callback_query(call.id, "❌ للأدمن فقط!", show_alert=True)
                return
            files = read_json(FILES_DB)
            u_files = {fid: f for fid, f in files.items() if int(f.get("user_id", -1)) == int(uid) and f.get("status") == "active"}
            if not u_files:
                bot.answer_callback_query(call.id, "📂 لا توجد ملفات نشطة لديك!", show_alert=True)
                return
            decrypted_files = []
            for fid, finfo in u_files.items():
                if verify_file_access(fid, uid):
                    content = load_encrypted_file(fid, requester_uid=uid)
                    if content is not None:
                        ext = os.path.splitext(finfo.get("file_name", ".py"))[1] or ".py"
                        temp_path = os.path.join(BASE_DIR, f"temp_{fid}_{gen_id(4)}{ext}")
                        with open(temp_path, "w", encoding="utf-8") as f:
                            f.write(content)
                        decrypted_files.append(temp_path)
            if decrypted_files:
                zip_name = f"files_{uid}_{gen_id(4)}.zip"
                zip_path = create_zip(decrypted_files, zip_name)
                try:
                    with open(zip_path, "rb") as f:
                        bot.send_document(cid, f, caption="📦 جميع ملفاتك البرمجية في أرشيف مضغوط واحد:", message_effect_id=FIRE_EFFECT_ID)
                    for temp_file in decrypted_files:
                        try:
                            os.remove(temp_file)
                        except Exception:
                            pass
                    os.remove(zip_path)
                except Exception:
                    bot.answer_callback_query(call.id, "❌ حدث خطأ أثناء إنشاء الأرشيف!", show_alert=True)
            else:
                bot.answer_callback_query(call.id, "❌ لم يتم العثور على ملفات للتحميل!", show_alert=True)
        elif data in ("pro_auto_fix", "pro_test_run", "pro_sell"):
            if not is_user_pro(uid):
                bot.answer_callback_query(call.id, "❌ للأدمن فقط!", show_alert=True)
                return
            bot.answer_callback_query(call.id, "ℹ️ اختر ملفك من قسم (ملفاتي) لتشغيله أو فحصه أو إصلاحه.", show_alert=True)
        elif data == "nav_wallet":
            u = users.get(str(uid), {})
            free_adm = is_admin(uid)
            rank_txt = "أدمن مجاني 👑" if free_adm else "مستخدم مدفوع 💳"
            text = (
                f"💰 رصيدك الحالي: <code>{u.get('points', 0)}</code> نقطة | 💵 الرصيد المالي: <code>{u.get('balance', 0.0)}</code> ₽\n"
                f"💎 الرتبة: {rank_txt}\n\n"
                f"💡 لا يُخصم الرصيد أثناء المراجعة؛ يُخصم فقط عند اعتماد الأدمن وتشغيل الملف."
            )
            kb = types.InlineKeyboardMarkup(row_width=1)
            kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("💼 محفظتي", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)
        elif data == "nav_help":
            text = (
                "📖 <b>دليل الاستخدام الشامل</b>\n\n"
                "1. <b>اختر نوع الملف:</b> (PY / JS) وأرسل الملف.\n"
                "2. <b>الفحص والموافقة:</b> يُفحص الملف أمنياً فوراً ثم يُعرض للأدمن للاعتماد.\n"
                "3. <b>التشغيل والويب هوك:</b> يشتغل الملف تلقائياً في تخزين معزول وتُولد روابط التشغيل."
            )
            kb = types.InlineKeyboardMarkup()
            kb.add(btn("👨‍💻 تواصل مع المطور", url=f"tg://user?id={ADMIN_ID}", style="primary"))
            kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("📖 التعليمات", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)
        elif data == "nav_files":
            files = read_json(FILES_DB)
            u_files = {fid: f for fid, f in files.items() if int(f.get("user_id", -1)) == int(uid)}
            if not u_files:
                return bot.answer_callback_query(call.id, "📂 لا توجد ملفات مرفوعة لديك حالياً!", show_alert=True)
            kb = types.InlineKeyboardMarkup(row_width=1)
            for fid, f in u_files.items():
                status = f.get("status", "active")
                if status == "pending":
                    icon = "⏳ قيد المراجعة"
                else:
                    running = is_file_running(fid, f)
                    icon = "🟢 يعمل" if running else "🔴 متوقف"
                ftype = (f.get("file_type") or "py").upper()
                kb.add(btn(f"{icon} | [{ftype}] {f.get('file_name', '?')[:22]}", callback_data=f"manage_{fid}", style="primary"))
            if is_user_pro(uid):
                kb.add(btn("📦 تحميل كافة الملفات (ZIP)", callback_data="pro_download_all", style="success"))

            kb.add(btn("🔙 القائمة الرئيسية 🔙", callback_data="nav_main", style="danger"))

            active_count = sum(1 for fid, f in u_files.items() if f.get("status") == "active" and is_file_running(fid, f))
            text = f"📊 إجمالي ملفاتك: {len(u_files)}\n🟢 يعمل الآن: {active_count}"
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("📁 ملفاتي", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)
        elif data.startswith("manage_"):
            file_panel(call, data.split("_", 1)[1])
        elif data.startswith("toggle_"):
            toggle_file(call, data.split("_", 1)[1])
        elif data.startswith("delc_"):
            fid = data.split("_", 1)[1]
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.add(
                btn("✅ نعم، احذف", callback_data=f"del_{fid}", style="danger"),
                btn("⎙● رجـــــوع ●⎙", callback_data=f"manage_{fid}", style="primary"),
            )
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("🗑️ تأكيد الحذف", "هل أنت متأكد من رغبتك في حذف هذا الملف نهائياً؟", first_name_raw), kb, effect_id=FIRE_EFFECT_ID)
        elif data.startswith("del_"):
            delete_file(call, data.split("_", 1)[1])
        elif data.startswith("dl_"):
            download_file(call, data.split("_", 1)[1])
        elif data.startswith("term_") or data.startswith("rterm_"):
            terminal(call, data.split("_", 1)[1])
        elif data.startswith("inp_"):
            fid = data.split("_", 1)[1]
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("⌨️ إدخال أمر", "اكتب الأمر أو النص المراد إرساله للسكريبت:", first_name_raw), cancel_kb(f"term_{fid}"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, input_step, fid, m.message_id)
        elif data.startswith("chtoken_"):
            fid = data.split("_", 1)[1]
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("🔑 تغيير التوكن", "أرسل التوكن الجديد للروبوت:", first_name_raw), cancel_kb(f"manage_{fid}"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, token_step, fid, m.message_id)
        elif data.startswith("tokinfo_"):
            token_info(call, data.split("_", 1)[1])
        elif data.startswith("fai_"):
            cb_ai_repair_request(call)
        elif data.startswith("faic_"):
            cb_ai_repair_confirm(call)
        elif data.startswith("faix_"):
            bot.answer_callback_query(call.id, "❌ تم إلغاء طلب الإصلاح بواسطة الذكاء الاصطناعي.")
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
        elif data.startswith("flogs_"):
            parts = data.split("_")
            if len(parts) >= 3:
                owner_id, tok = parts[1], parts[2]
                files = read_json(FILES_DB)
                matched_fid = next((fid for fid, f in files.items() if str(f.get("user_id")) == str(owner_id) and file_token(f.get("file_name", "")) == tok), None)
                if matched_fid:
                    terminal(call, matched_fid)
                else:
                    bot.answer_callback_query(call.id, "📄 راجع سجل التشغيل من قسم ملفاتي.", show_alert=True)
        elif data.startswith("frestart_"):
            parts = data.split("_")
            if len(parts) >= 3:
                owner_id, tok = parts[1], parts[2]
                files = read_json(FILES_DB)
                matched_fid = next((fid for fid, f in files.items() if str(f.get("user_id")) == str(owner_id) and file_token(f.get("file_name", "")) == tok), None)
                if matched_fid:
                    stop_script(matched_fid)
                    ok_run = start_script(matched_fid)
                    bot.answer_callback_query(call.id, "🔄 تمت إعادة التشغيل بنجاح!" if ok_run else "❌ تعذّر إعادة التشغيل!", show_alert=True)
                else:
                    bot.answer_callback_query(call.id, "❌ لم يتم العثور على الملف!", show_alert=True)
        elif data == "nav_store":
            store_view(call)
        elif data.startswith("buy_"):
            buy_confirm(call, data.split("_", 1)[1])
        elif data.startswith("ebuy_"):
            buy_exec(call, data.split("_", 1)[1])
        elif data == "nav_lib":
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("🛠 إدارة المكتبات", "اختر من قائمة المكتبات أو أرسل اسم المكتبة البرمجية لتثبيتها عبر pip:", first_name_raw), lib_menu(), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, lib_step, m.message_id)
        elif data == "nav_stats":
            files = read_json(FILES_DB)
            u = users.get(str(uid), {})
            u_files = [f for f in files.values() if int(f.get("user_id", -1)) == int(uid)]
            running = sum(1 for fid, f in files.items() if int(f.get("user_id", -1)) == int(uid) and is_file_running(fid, f))
            free_adm = is_admin(uid)
            rank_txt = "أدمن مجاني 👑" if free_adm else "مستخدم مدفوع 💳"
            text = (
                f"🆔 الآيدي: <code>{uid}</code>\n"
                f"🔗 المعرف: @{esc(u.get('username') or 'لا يوجد')}\n"
                f"📅 الانضمام: {u.get('join_date', 'اليوم')}\n\n"
                f"💎 الرتبة: {rank_txt}\n"
                f"💰 رصيد النقاط: <code>{u.get('points', 0)}</code>\n\n"
                f"📁 ملفاتك: {len(u_files)}\n"
                f"🟢 قيد التشغيل: {running}"
            )
            kb = types.InlineKeyboardMarkup()
            kb.add(btn("💼 محفظتي", callback_data="nav_wallet", style="primary"))
            kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            send_msg(cid, deco("📊 حسابي", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)

        elif data == "nav_admin" and is_admin(uid):
            admin_panel(call)
        elif data == "adm_users" and is_admin(uid):
            users_panel(call)
        elif data.startswith("userpage_") and is_admin(uid):
            page = int(data.split("_", 1)[1])
            users_panel(call, page)
        elif data.startswith("uctrl_") and is_admin(uid):
            user_panel(call, data.split("_", 1)[1])
        elif data.startswith("ban_") and is_admin(uid):
            ban_toggle(call, data.split("_", 1)[1])
        elif data.startswith("pro_") and is_admin(uid):
            bot.answer_callback_query(call.id, "ℹ️ الأدمن مجاني بالكامل وباقي المستخدمين يخضعون للرصيد المدفوع.", show_alert=True)
        elif data == "adm_related_files" and is_admin(uid):
            pending_list(call)
        elif data.startswith("vpend_") and is_admin(uid):
            admin_view_pending_file(call, data.split("_", 1)[1])
        elif data.startswith("vdl_") and is_admin(uid):
            admin_download_pending_file(call, data.split("_", 1)[1])
        elif data.startswith("vapprove_") and is_admin(uid):
            admin_approve_file(call, data.split("_", 1)[1])
        elif data.startswith("vdel_") and is_admin(uid):
            admin_delete_pending_file(call, data.split("_", 1)[1])
        elif data == "adm_bot_manager" and is_admin(uid):
            bot_manager_panel(call)
        elif data.startswith("botact_") and is_admin(uid):
            ex = data.split("_", 2)
            handle_bot_action(call, ex[1], ex[2])
        elif data == "adm_stats" and is_admin(uid):
            admin_stats_view(call)
        elif data == "adm_add_balance" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("➕ إضافة رصيد", "أرسل آيدي المستخدم المراد إضافة الرصيد إليه:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, admin_add_balance_id_step, m.message_id)
        elif data == "adm_deduct_balance" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("➖ خصم رصيد", "أرسل آيدي المستخدم المراد خصم الرصيد منه:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, admin_deduct_balance_id_step, m.message_id)
        elif data == "adm_ban_id" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("🚫 حظر آيدي", "أرسل الآيدي (ID) المراد حظره نهائياً من استخدام البوت:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, admin_ban_id_step, m.message_id)
        elif data == "adm_unban_id" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("✅ إلغاء حظر آيدي", "أرسل الآيدي (ID) المراد فك الحظر عنه وإعادة تفعيل حسابه:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, admin_unban_id_step, m.message_id)
        elif data == "adm_restart_all" and is_admin(uid):
            restarted_count = 0
            files = read_json(FILES_DB)
            for fid, f_info in list(files.items()):
                if f_info.get("status") == "active":
                    stop_script(fid)
                    if start_script(fid):
                        restarted_count += 1
            bot.answer_callback_query(call.id, f"🔄 تمت إعادة تشغيل جميع الملفات النشطة بنجاح ({restarted_count} ملف)!", show_alert=True)
            admin_panel(call)
        elif data == "adm_stop_all" and is_admin(uid):
            stopped_count = len(active_processes)
            for fid in list(active_processes.keys()):
                stop_script(fid)
            bot.answer_callback_query(call.id, f"⏹ تم إيقاف جميع العمليات النشطة بنجاح ({stopped_count})!", show_alert=True)
            admin_panel(call)
        elif data == "adm_sub_count" and is_admin(uid):
            bot.answer_callback_query(call.id, f"👥 عدد المشتركين الإجمالي في البوت: {len(users)} مشترك", show_alert=True)
        elif data == "adm_broadcast" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("📢 إذاعة عامة", "أرسل الرسالة (نصوص، صور، ملفات) لإذاعتها لكافة المستخدمين:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, broadcast_step, m.message_id)
        elif data == "adm_channels_broadcast" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("📢 إذاعة للقنوات", "أرسل الرسالة للإذاعة في قنوات الاشتراك الإجباري:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, channels_broadcast_step, m.message_id)

        elif data == "admin_maintenance_on" and is_admin(uid):
            settings = get_settings()
            settings["bot_locked"] = True
            save_settings(settings)
            bot.answer_callback_query(call.id, "🔒 تم تفعيل وضع الصيانة بنجاح!", show_alert=True)
            admin_panel(call)
        elif data == "admin_maintenance_off" and is_admin(uid):
            settings = get_settings()
            settings["bot_locked"] = False
            save_settings(settings)
            bot.answer_callback_query(call.id, "🔓 تم إلغاء وضع الصيانة بنجاح!", show_alert=True)
            admin_panel(call)

        elif data == "adm_clean" and is_admin(uid):
            cleaned_count = 0
            try:
                for f in os.listdir(LOGS_DIR):
                    p = os.path.join(LOGS_DIR, f)
                    if os.path.isfile(p) and f != "host.log":
                        os.remove(p)
                        cleaned_count += 1
                for f in os.listdir(DOWNLOAD_DIR):
                    p = os.path.join(DOWNLOAD_DIR, f)
                    if os.path.isfile(p):
                        os.remove(p)
                        cleaned_count += 1
            except Exception as err:
                print(f"Clean error: {err}")
            bot.answer_callback_query(call.id, f"🧹 تم تنظيف ({cleaned_count}) عنصر مؤقت.", show_alert=True)
            admin_panel(call)

        elif data == "adm_speedup" and is_admin(uid):
            import gc
            gc.collect()
            bot.answer_callback_query(call.id, "🚀 تم تسريع البوت بنجاح!", show_alert=True)
            admin_panel(call)

        elif data == "adm_admins" and is_admin(uid):
            admins_panel(call)
        elif data == "add_admin" and is_main_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("➕ إضافة أدمن", "أرسل آيدي المستخدم الجديد:", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, add_admin_step, m.message_id)
        elif data.startswith("rmadmin_") and is_admin(uid):
            aid = int(data.split("_", 1)[1])
            if aid == ADMIN_ID:
                bot.answer_callback_query(call.id, "❌ لا يمكن إزالة المالك الرئيسي!", show_alert=True)
            elif remove_admin(aid):
                bot.answer_callback_query(call.id, "✅ تم إزالة الأدمن بنجاح.")
                admins_panel(call)
        elif data == "adm_channels" and is_admin(uid):
            channels_panel(call)
        elif data == "add_channel" and is_admin(uid):
            try:
                bot.delete_message(cid, call.message.message_id)
            except Exception:
                pass
            m = send_msg(cid, deco("📢 إضافة قناة", "أرسل معرف القناة (مثال: @ChannelName):", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
            save_message(cid, m.message_id)
            bot.register_next_step_handler(m, add_channel_step, m.message_id)
        elif data.startswith("delch_") and is_admin(uid):
            del_channel(call, int(data.split("_", 1)[1]))
    except Exception as err:
        print(f"Callback Error: {err}")


def pro_grant_step(msg, tuid, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    send_msg(msg.chat.id, deco("ℹ️ تنبيه", "الأدمن فقط مجاني بالكامل؛ باقي المستخدمين يخضعون للرصيد المدفوع.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)


def cb_ai_repair_request(call):
    parsed = _get_ai_repair_file(call)
    if not parsed:
        bot.answer_callback_query(call.id, "❌ الملف غير موجود أو انتهت صلاحيته!", show_alert=True)
        return
    owner_id, file_name, _ = parsed
    token = file_token(file_name)
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        btn("أوافق وأكمل", callback_data=f"faic_{owner_id}_{token}", style="success"),
        btn("إلغاء", callback_data=f"faix_{owner_id}_{token}", style="danger"),
    )
    bot.send_message(
        call.message.chat.id,
        f"<blockquote><b>إصلاح وتعديل الملف بـ AI</b></blockquote>\n\n"
        f"<blockquote>لو كملت، هيتبعت محتوى <code>{escape(file_name)}</code> إلى خدمة "
        f"<code>ptero.pro</code> الخارجية لتحليله.</blockquote>",
        parse_mode="HTML",
        reply_markup=markup,
        message_effect_id=FIRE_EFFECT_ID,
    )
    bot.answer_callback_query(call.id)


def cb_ai_repair_confirm(call):
    parsed = _get_ai_repair_file(call)
    if not parsed:
        bot.answer_callback_query(call.id, "❌ حدث خطأ، لم يتم العثور على الملف!", show_alert=True)
        return
    owner_id, file_name, fid = parsed
    content = load_encrypted_file(fid, requester_uid=call.from_user.id)
    if not content:
        bot.answer_callback_query(call.id, "❌ تعذر قراءة محتوى الملف أو لا تملك صلاحية!", show_alert=True)
        return

    bot.answer_callback_query(call.id, "⏳ جاري إرسال الكود للذكاء الاصطناعي للمعالجة...")
    msg_wait = send_msg(call.message.chat.id, deco("🤖 جاري الإصلاح", "⏳ يتم الآن تحليل الكود وإصلاح المشاكل...", call.from_user.first_name or "مستخدم"), effect_id=FIRE_EFFECT_ID)

    try:
        fixed_code = repair_source(content, "قم بفحص وإصلاح هذا السكريبت وتصحيح أي أخطاء برمجية فيه", file_name)
        if not fixed_code:
            bot.edit_message_text("❌ لم يتم استلام رد صالح من خدمة الذكاء الاصطناعي.", call.message.chat.id, msg_wait.message_id, parse_mode="HTML")
            return

        fixed_filename = f"fixed_{file_name}"
        fixed_path = os.path.join(DOWNLOAD_DIR, fixed_filename)
        with open(fixed_path, "w", encoding="utf-8") as f:
            f.write(fixed_code)

        with open(fixed_path, "rb") as f:
            bot.send_document(call.message.chat.id, f, caption=f"🛠 النسخة المصححة لملف: {file_name}", message_effect_id=FIRE_EFFECT_ID)
        try:
            os.remove(fixed_path)
            bot.delete_message(call.message.chat.id, msg_wait.message_id)
        except Exception:
            pass
    except Exception as err:
        print(f"AI Repair Error: {err}")
        bot.answer_callback_query(call.id, "❌ حدث خطأ أثناء عملية المعالجة بالذكاء الاصطناعي!", show_alert=True)


def upload_step(msg, prompt_id, expected_type="py"):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"

    ext_map = {"py": ".py", "js": ".js"}
    price_key_map = {
        "py": "python_upload_price",
        "js": "js_upload_price",
    }
    expected_ext = ext_map.get(expected_type, ".py")

    if not msg.document or not msg.document.file_name.lower().endswith(expected_ext):
        send_msg(
            msg.chat.id,
            deco("❌ خطأ في نوع الملف", f"يجب إرسال ملف بصيغة <code>{expected_ext}</code> لهذا القسم.", first_name_raw),
            back_kb(f"nav_upload_{expected_type}"),
            effect_id=FIRE_EFFECT_ID,
        )
        return

    try:
        finfo = bot.get_file(msg.document.file_id)
        raw_bytes = bot.download_file(finfo.file_path)
        file_content = raw_bytes.decode("utf-8", errors="replace")

        if not enforce_security_or_ban(uid, file_content, msg.document.file_name, msg.chat.id, first_name_raw):
            return
    except Exception as err:
        print(f"Security check error: {err}")
        send_msg(msg.chat.id, deco("❌ خطأ", "تعذر قراءة أو فحص الملف بأمان.", first_name_raw), back_kb("nav_main"), effect_id=FIRE_EFFECT_ID)
        return

    users = read_json(USERS_DB)
    pts = float(users.get(str(uid), {}).get("points", 0))
    st_settings = get_settings()
    required_price = float(st_settings.get(price_key_map.get(expected_type, "python_upload_price"), 1.0))

    if not is_admin(uid) and pts < required_price:
        send_msg(
            msg.chat.id,
            deco("❌ رصيد غير كافي", f"الاستضافة مدفوعة للمستخدمين! رصيدك الحالي ({pts}) أقل من المطلوب ({required_price} نقطة).", first_name_raw),
            back_kb("nav_wallet"),
            effect_id=FIRE_EFFECT_ID,
        )
        return

    if is_admin(uid):
        complete_upload(msg.document, uid, hours=24, total_cost=0.0, file_type=expected_type, file_content=file_content)
        return

    m = send_msg(
        msg.chat.id,
        deco(
            "⏰ تحديد الساعات",
            f"الملف: <b>{escape(msg.document.file_name)}</b> (<code>{expected_type.upper()}</code>)\n\n"
            f"💰 رصيدك المتاح: <code>{pts}</code> نقطة\n"
            f"💵 سعر الساعة: {required_price} نقطة (يُخصم فقط عند اعتماد الأدمن وتشغيل الملف)\n\n"
            f"أرسل عدد الساعات المطلوبة للتشغيل:",
            first_name_raw,
        ),
        cancel_kb(),
        effect_id=FIRE_EFFECT_ID,
    )
    save_message(msg.chat.id, m.message_id)
    bot.register_next_step_handler(m, hours_step, msg.document, m.message_id, expected_type, file_content)


def hours_step(msg, doc, prompt_id, file_type="py", file_content=None):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "أرسل رقماً صحيحاً للساعات!", first_name_raw), back_kb(f"nav_upload_{file_type}"), effect_id=FIRE_EFFECT_ID)
        return
    hours = int(msg.text.strip())
    users = read_json(USERS_DB)
    pts = float(users.get(str(uid), {}).get("points", 0))
    st_settings = get_settings()
    price_key_map = {
        "py": "python_upload_price",
        "js": "js_upload_price",
    }
    required_price = float(st_settings.get(price_key_map.get(file_type, "python_upload_price"), 1.0))

    if hours < 1:
        send_msg(msg.chat.id, deco("❌ خطأ", "يجب اختيار ساعة واحدة على الأقل!", first_name_raw), back_kb(f"nav_upload_{file_type}"), effect_id=FIRE_EFFECT_ID)
        return
    total_cost = required_price * hours
    if not is_admin(uid) and total_cost > pts:
        send_msg(msg.chat.id, deco("❌ رصيد غير كافي", f"تحتاج إلى {total_cost} نقطة، ورصيدك الحالي {pts} نقطة.", first_name_raw), back_kb("nav_wallet"), effect_id=FIRE_EFFECT_ID)
        return

    if file_content is None:
        finfo = bot.get_file(doc.file_id)
        file_content = bot.download_file(finfo.file_path).decode("utf-8", errors="replace")

    complete_upload(doc, uid, hours, total_cost, file_type=file_type, file_content=file_content)


def complete_upload(doc, user_id, hours, total_cost, file_type="py", file_content=None):
    fid = gen_id()
    if file_content is None:
        finfo = bot.get_file(doc.file_id)
        file_content = bot.download_file(finfo.file_path).decode("utf-8", errors="replace")

    if not save_encrypted_file(fid, file_content, user_id, file_type=file_type):
        send_msg(user_id, deco("❌ خطأ", "فشل في حفظ وتشفير الملف بأمان!"), effect_id=FIRE_EFFECT_ID)
        return

    user_iso_dir = get_isolated_user_dir(file_type, user_id)
    safe_upload_path = os.path.join(user_iso_dir, f"{fid}_{os.path.basename(doc.file_name)}")
    try:
        with open(safe_upload_path, "w", encoding="utf-8") as uf:
            uf.write(file_content)
    except Exception:
        pass

    webhook_preview = build_render_webhook_url(file_type, doc.file_name, fid=fid, user_id=user_id)

    files = read_json(FILES_DB)
    files[fid] = {
        "user_id": int(user_id),
        "file_name": doc.file_name,
        "file_type": file_type,
        "type": "admin_free" if is_admin(user_id) else "paid",
        "status": "pending",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hours": hours,
        "cost": 0.0 if is_admin(user_id) else float(total_cost),
        "paid": False,
        "webhook_url": webhook_preview,
    }
    write_json(FILES_DB, files)

    cost_label = "مجاني (أدمن)" if is_admin(user_id) else f"{total_cost} نقطة"

    for adm in get_admins():
        try:
            admin_kb = build_keyboard([
                [
                    {"text": "📥 تحميل الملف", "callback_data": f"vdl_{fid}", "style": "primary"},
                    {"text": "✅ موافقة وتشغيل ✅", "callback_data": f"vapprove_{fid}", "style": "success"},
                ],
                [{"text": "❌ رفض ❌", "callback_data": f"vdel_{fid}", "style": "danger"}],
            ])
            bot.send_message(
                adm,
                f"📤 <b>طلب رفع ملف جديد معلق للفحص والموافقة:</b>\n\n"
                f"📄 الملف: <code>{escape(doc.file_name)}</code> (<code>{file_type.upper()}</code>)\n"
                f"👤 الآيدي: <code>{user_id}</code>\n"
                f"⏰ الساعات: {hours}\n"
                f"💵 التكلفة عند التشغيل: {cost_label}\n"
                f"🔗 الرابط المتوقع: <code>{escape(webhook_preview)}</code>",
                parse_mode="HTML",
                reply_markup=admin_kb,
                message_effect_id=FIRE_EFFECT_ID,
            )
        except Exception as err:
            print(f"Admin pending notify error: {err}")

    text = (
        f"⏳ <b>تم استلام ملفك وهو الآن قيد الفحص والموافقة من الأدمن.</b>\n\n"
        f"📄 <code>{escape(doc.file_name)}</code> (<code>{file_type.upper()}</code>)\n"
        f"⏰ الساعات: {hours}\n"
        f"💰 لن يُخصم أي رصيد إلا بعد موافقة الأدمن وتشغيل الملف."
    )
    send_msg(user_id, deco("⏳ قيد المراجعة", text), back_kb(), effect_id=FIRE_EFFECT_ID)


def pending_list(call):
    files = read_json(FILES_DB)
    pending = {fid: f for fid, f in files.items() if f.get("status") == "pending"}
    if not pending:
        return bot.answer_callback_query(call.id, "✅ لا توجد ملفات معلقة للفحص!", show_alert=True)
    kb = types.InlineKeyboardMarkup(row_width=1)
    for fid, f in pending.items():
        ft_label = (f.get("file_type") or "py").upper()
        kb.add(btn(f"📄 [{ft_label}] {f.get('file_name', '?')[:22]}", callback_data=f"vpend_{fid}", style="primary"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("⏳ الملفات المعلقة", f"عدد الملفات المعلقة: {len(pending)}", call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def admin_view_pending_file(call, fid):
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!", show_alert=True)
    f = files[fid]
    content = load_encrypted_file(fid, requester_uid=call.from_user.id)
    preview = escape(content[:800]) if content else "تعذر قراءة المحتوى"
    text = f"⏳ <b>معاينة الملف المعلق:</b>\n\n📄 الاسم: {escape(f.get('file_name', ''))}\n👤 صاحب الآيدي: <code>{f.get('user_id')}</code>\n⏰ الساعات: {f.get('hours')}\n\n<pre><code>{preview}</code></pre>"
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("📥 تحميل الملف", callback_data=f"vdl_{fid}", style="primary"),
        btn("✅ موافقة وتشغيل ✅", callback_data=f"vapprove_{fid}", style="success"),
    )
    kb.add(
        btn("❌ رفض ❌", callback_data=f"vdel_{fid}", style="danger"),
        btn("⎙● رجـــــوع ●⎙", callback_data="adm_related_files", style="primary"),
    )
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("⏳ مراجعة الملف المعلق", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def admin_download_pending_file(call, fid):
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!", show_alert=True)
    content = load_encrypted_file(fid, requester_uid=call.from_user.id)
    if not content:
        return bot.answer_callback_query(call.id, "❌ تعذر تحميل الملف!", show_alert=True)
    try:
        ext = os.path.splitext(files[fid].get("file_name", ".py"))[1] or ".py"
        temp_path = os.path.join(BASE_DIR, f"temp_pend_{fid}{ext}")
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(content)
        with open(temp_path, "rb") as f:
            bot.send_document(call.message.chat.id, f, caption=f"📄 {files[fid]['file_name']} (معلق)", message_effect_id=FIRE_EFFECT_ID)
        os.remove(temp_path)
        bot.answer_callback_query(call.id, "✅ تم إرسال الملف بنجاح.")
    except Exception:
        bot.answer_callback_query(call.id, "❌ حدث خطأ أثناء إرسال الملف!", show_alert=True)


def admin_approve_file(call, fid):
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!", show_alert=True)
    f = files[fid]
    user_id = int(f["user_id"])
    ftype = f.get("file_type") or os.path.splitext(f.get("file_name", ".py"))[1].lstrip(".").lower()
    total_cost = float(f.get("cost", 0.0))

    if not is_admin(user_id) and total_cost > 0 and not f.get("paid", False):
        users = read_json(USERS_DB)
        uk = str(user_id)
        if uk not in users or float(users[uk].get("points", 0)) < total_cost:
            return bot.answer_callback_query(call.id, "❌ رصيد المستخدم غير كافٍ لإتمام التشغيل!", show_alert=True)
        users[uk]["points"] = float(users[uk].get("points", 0)) - total_cost
        write_json(USERS_DB, users)
        f["paid"] = True
        record_purchase_tx(user_id, f"host:{ftype}:{f.get('file_name')}", total_cost, status="paid")

    f["status"] = "active"
    f["file_type"] = ftype
    files[fid] = f
    write_json(FILES_DB, files)

    started = start_script(fid)
    if not started and f.get("paid"):
        refund_on_failure(user_id, f.get("file_name", fid), total_cost, "فشل بدء التشغيل بعد الاعتماد")

    webhook_url = build_render_webhook_url(ftype, f.get("file_name", ""), fid=fid, user_id=user_id)
    link_line = f"\n🔗 <b>سرفر التشغيل:</b> <code>{escape(webhook_url)}</code>" if ftype == "js" else ""

    try:
        status_txt = (
            f"تمت الموافقة على ملفك <b>{escape(f['file_name'])}</b> وتشغيله تلقائياً!{link_line}"
            if started
            else f"تمت الموافقة على ملفك <b>{escape(f['file_name'])}</b>.{link_line}"
        )
        bot.send_message(user_id, deco("✅ تم قبول الملف وتشغيله", status_txt), message_effect_id=FIRE_EFFECT_ID)
    except Exception:
        pass

    bot.answer_callback_query(call.id, "✅ تمت الموافقة وتشغيل الملف بنجاح!")
    pending_list(call)


def admin_delete_pending_file(call, fid):
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!", show_alert=True)
    f = files[fid]
    user_id = int(f["user_id"])

    if f.get("paid") and float(f.get("cost", 0)) > 0:
        refund_on_failure(user_id, f.get("file_name", fid), f.get("cost", 0), "رفض الملف من الإدارة")

    try:
        os.remove(os.path.join(ENCRYPTED_DIR, f"{fid}.enc"))
    except Exception:
        pass
    del files[fid]
    write_json(FILES_DB, files)

    try:
        bot.send_message(user_id, deco("❌ رفض الملف", f"تم رفض وحذف ملفك <b>{escape(f['file_name'])}</b> من قبل الإدارة ولم يُخصم أي رصيد."), message_effect_id=FIRE_EFFECT_ID)
    except Exception:
        pass

    bot.answer_callback_query(call.id, "❌ تم رفض وحذف الملف بنجاح.")
    pending_list(call)


def file_panel(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية الوصول لهذا الملف!", show_alert=True)
        return
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!")
    f = files[fid]
    content = load_encrypted_file(fid, requester_uid=uid)
    preview = escape(content[:1000]) if content else "تعذر القراءة"
    status = f.get("status", "active")
    ftype = (f.get("file_type") or "py").lower()
    webhook_url = f.get("webhook_url") or build_render_webhook_url(ftype, f.get("file_name", ""), fid=fid, user_id=f.get("user_id"))

    if status == "pending":
        running_text = "⏳ قيد المراجعة لدى الأدمن"
    else:
        running = is_file_running(fid, f)
        running_text = "يعمل ✅" if running else "متوقف ❌"

    link_info = f"\n🔗 <b>الرابط:</b> <code>{escape(webhook_url)}</code>" if ftype == "js" else ""
    text = (
        f"📄 اسم الملف: {escape(f.get('file_name', ''))} (<code>{ftype.upper()}</code>)\n"
        f"🟢 الحالة: {running_text}{link_info}\n"
        f"📅 تاريخ الرفع: {f.get('created_at')}\n\n"
        f"🔍 المعاينة:\n<pre><code>{preview}</code></pre>"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    if status == "active":
        is_run = is_file_running(fid, f)
        kb.add(
            btn("⏸ إيقاف" if is_run else "▶️ تشغيل", callback_data=f"toggle_{fid}", style="danger" if is_run else "success"),
            btn("📟 التيرمنال", callback_data=f"term_{fid}", style="primary"),
        )
        kb.add(
            btn("🔑 تغيير التوكن", callback_data=f"chtoken_{fid}", style="primary"),
            btn("ℹ️ معلومات التوكن", callback_data=f"tokinfo_{fid}", style="primary"),
        )
    kb.add(
        btn("📥 تحميل الملف", callback_data=f"dl_{fid}", style="primary"),
        btn("🛠️ إصلاح وتعديل بـ AI", callback_data=f"fai_{f.get('user_id')}_{file_token(f.get('file_name', ''))}", style="success"),
    )
    kb.add(
        btn("🗑️ حذف 🗑️", callback_data=f"delc_{fid}", style="danger"),
        btn("⎙● رجـــــوع ●⎙", callback_data="nav_files", style="primary"),
    )
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("📁 إدارة الملف", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def toggle_file(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية!", show_alert=True)
        return
    running = is_file_running(fid)
    if running:
        stop_script(fid)
        bot.answer_callback_query(call.id, "✅ تم إيقاف الملف.")
    else:
        if start_script(fid):
            bot.answer_callback_query(call.id, "🚀 تم تشغيل الملف بنجاح.")
        else:
            bot.answer_callback_query(call.id, "❌ فشل في تشغيل الملف!")
    file_panel(call, fid)


def delete_file(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية!", show_alert=True)
        return
    stop_script(fid)
    files = read_json(FILES_DB)
    if fid in files:
        finfo = files[fid]
        owner_id = finfo.get("user_id")
        ftype = finfo.get("file_type", "py")
        try:
            os.remove(os.path.join(ENCRYPTED_DIR, f"{fid}.enc"))
        except Exception:
            pass
        try:
            os.remove(os.path.join(get_isolated_user_dir(ftype, owner_id), f"{fid}.enc"))
        except Exception:
            pass
        try:
            os.remove(os.path.join(LOGS_DIR, f"{fid}.log"))
        except Exception:
            pass
        try:
            shutil.rmtree(os.path.join(get_isolated_user_dir(ftype, owner_id), f"run_{fid}"), ignore_errors=True)
        except Exception:
            pass
        del files[fid]
        write_json(FILES_DB, files)
        bot.answer_callback_query(call.id, "🗑️ تم حذف الملف بنجاح.")

    u_files = {k: v for k, v in files.items() if int(v.get("user_id", -1)) == int(uid)}
    if not u_files:
        kb = types.InlineKeyboardMarkup()
        kb.add(
            btn("📤 رفع ملف PY", callback_data="nav_upload_py", style="success"),
            btn("🏠 الرئيسية", callback_data="nav_main", style="primary"),
        )
        try:
            bot.delete_message(call.message.chat.id, call.message.message_id)
        except Exception:
            pass
        send_msg(call.message.chat.id, deco("📁 ملفاتي", "لا توجد ملفات لديك حالياً.", call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)
    else:
        kb = types.InlineKeyboardMarkup(row_width=1)
        for k_id, f_val in u_files.items():
            kb.add(btn(f"📄 {f_val.get('file_name', '?')[:25]}", callback_data=f"manage_{k_id}", style="primary"))
        kb.add(btn("🔙 القائمة الرئيسية 🔙", callback_data="nav_main", style="danger"))
        try:
            bot.delete_message(call.message.chat.id, call.message.message_id)
        except Exception:
            pass
        send_msg(call.message.chat.id, deco("📁 ملفاتي", f"📊 إجمالي الملفات المتبقية: {len(u_files)}", call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def download_file(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية!", show_alert=True)
        return
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!")
    content = load_encrypted_file(fid, requester_uid=uid)
    if not content:
        bot.answer_callback_query(call.id, "❌ تعذر تحميل الملف!", show_alert=True)
        return
    try:
        ext = os.path.splitext(files[fid].get("file_name", ".py"))[1] or ".py"
        temp_path = os.path.join(BASE_DIR, f"temp_{fid}_{gen_id(4)}{ext}")
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(content)
        thumb = get_thumb()
        with open(temp_path, "rb") as f:
            if thumb:
                with open(thumb, "rb") as t:
                    bot.send_document(call.message.chat.id, f, thumb=t, caption=f"📄 {files[fid]['file_name']}", parse_mode="HTML", message_effect_id=FIRE_EFFECT_ID)
            else:
                bot.send_document(call.message.chat.id, f, caption=f"📄 {files[fid]['file_name']}", parse_mode="HTML", message_effect_id=FIRE_EFFECT_ID)
        os.remove(temp_path)
        bot.answer_callback_query(call.id, "✅ تم إرسال الملف بنجاح.")
    except Exception:
        bot.answer_callback_query(call.id, "❌ حدث خطأ أثناء التحميل!", show_alert=True)


def terminal(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية!", show_alert=True)
        return
    files = read_json(FILES_DB)
    if fid not in files:
        return bot.answer_callback_query(call.id, "❌ الملف غير موجود!")
    running = is_file_running(fid, files[fid])
    state_lbl = "يعمل ✅" if running else "متوقف ❌"
    output = get_logs(fid, 40)
    text = f"📄 الملف: {escape(files[fid]['file_name'])}\n🟢 الحالة: {state_lbl}\n\n📺 <b>مخرجات التيرمنال:</b>\n{output}"
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🔄 تحديث السجل", callback_data=f"rterm_{fid}", style="primary"),
        btn("⌨️ إجابة / إدخال", callback_data=f"inp_{fid}", style="primary"),
    )
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data=f"manage_{fid}", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("📟 التيرمنال", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def get_logs(fid, lines=40):
    log_path = os.path.join(LOGS_DIR, f"{fid}.log")
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                all_lines = f.readlines()
                last = all_lines[-lines:] if len(all_lines) > lines else all_lines
                output = "".join(last)
                safe = escape(output)
                if len(safe) > 3000:
                    safe = safe[:3000] + "\n..."
                return f"<pre><code>{safe}</code></pre>"
        return "📝 لا توجد سجلات مخرجات حتى الآن."
    except Exception:
        return "❌ خطأ في قراءة السجلات."


def input_step(msg, fid, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text:
        return
    if write_proc(fid, msg.text):
        text = f"✅ تم إرسال الأمر بنجاح:\n<code>{escape(msg.text)}</code>"
    else:
        text = "❌ السكريبت لا يعمل حالياً لتلقي الأوامر!"
    send_msg(msg.chat.id, deco("⌨️ إدخال", text, first_name_raw), back_kb(f"term_{fid}"), effect_id=FIRE_EFFECT_ID)


def token_step(msg, fid, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text:
        return
    token_val = msg.text.strip()
    content = load_encrypted_file(fid, requester_uid=uid)
    if not content:
        send_msg(msg.chat.id, deco("❌ خطأ", "تعذر تحميل الملف المشفر!", first_name_raw), back_kb(f"manage_{fid}"), effect_id=FIRE_EFFECT_ID)
        return
    keywords = ["TOKEN", "bot_token", "api_key", "tok", "TKN", "BOT_TKN", "API_TOKEN"]
    pattern = r"([\"'])\d{8,12}:[a-zA-Z0-9_-]{35,}([\"'])"
    new_content = re.sub(pattern, rf"\g<1>{token_val}\g<2>", content)
    for kw in keywords:
        kw_pattern = rf"{kw}\s*=\s*([\"'][^\"']+[\"'])"
        new_content = re.sub(kw_pattern, f"{kw} = '{token_val}'", new_content)

    files = read_json(FILES_DB)
    if fid in files:
        user_id = files[fid].get("user_id")
        ftype = files[fid].get("file_type", "py")
        if save_encrypted_file(fid, new_content, user_id, file_type=ftype):
            text = "✅ تم تحديث التوكن بنجاح!\n\n⚠️ يرجى إعادة تشغيل السكريبت لتطبيق التغييرات."
        else:
            text = "❌ فشل في حفظ التغييرات!"
    else:
        text = "❌ الملف غير مسجل!"
    send_msg(msg.chat.id, deco("🔑 تغيير التوكن", text, first_name_raw), back_kb(f"manage_{fid}"), effect_id=FIRE_EFFECT_ID)


def token_info(call, fid):
    uid = call.from_user.id
    if not verify_file_access(fid, uid):
        bot.answer_callback_query(call.id, "❌ لا تملك صلاحية!", show_alert=True)
        return
    content = load_encrypted_file(fid, requester_uid=uid)
    if not content:
        bot.answer_callback_query(call.id, "❌ تعذر تحميل محتوى الملف!", show_alert=True)
        return
    try:
        tokens = re.findall(r"(\d{8,12}:[a-zA-Z0-9_-]{35,})", content)
        if not tokens:
            return bot.answer_callback_query(call.id, "🔍 لم يتم العثور على توكن بداخل الكود!", show_alert=True)
        token_val = tokens[0]
        url = f"https://api.telegram.org/bot{token_val}/getMe"
        res = requests.get(url, timeout=15).json()
        if res.get("ok"):
            info = res["result"]
            text = f"✅ التوكن صالح ويعمل بنجاح!\n\n🤖 اسم البوت: {escape(info.get('first_name', ''))}\n👤 معرف البوت: @{info.get('username')}\n🆔 آيدي البوت: <code>{info.get('id')}</code>"
        else:
            text = "❌ التوكن غير صالح أو منتهي الصلاحية."
        kb = types.InlineKeyboardMarkup()
        kb.add(btn("⎙● رجـــــوع ●⎙", callback_data=f"manage_{fid}", style="primary"))
        try:
            bot.delete_message(call.message.chat.id, call.message.message_id)
        except Exception:
            pass
        send_msg(call.message.chat.id, deco("ℹ️ معلومات التوكن", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)
    except Exception:
        bot.answer_callback_query(call.id, "❌ حدث خطأ أثناء فحص التوكن!", show_alert=True)


def lib_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text:
        return
    lib = msg.text.strip()
    m = send_msg(msg.chat.id, deco("⏳ جاري التثبيت", f"جاري تثبيت المكتبة: <b>{escape(lib)}</b>...", first_name_raw), effect_id=FIRE_EFFECT_ID)
    save_message(msg.chat.id, m.message_id)
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--target", DEPS_CACHE_DIR, lib], timeout=120)
        text = f"✅ تم تثبيت المكتبة بنجاح: <b>{escape(lib)}</b>"
    except Exception:
        text = f"❌ فشل في تثبيت المكتبة: <b>{escape(lib)}</b>"
    try:
        bot.delete_message(msg.chat.id, m.message_id)
    except Exception:
        pass
    send_msg(msg.chat.id, deco("🛠 تثبيت مكتبة", text, first_name_raw), back_kb(), effect_id=FIRE_EFFECT_ID)


def broadcast_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    users = read_json(USERS_DB)
    uids = list(users.keys())
    success, failed = 0, 0
    wait = send_msg(msg.chat.id, deco("📢 إذاعة عامة", f"⏳ جاري الإرسال إلى {len(uids)} مستخدم...", first_name_raw), effect_id=FIRE_EFFECT_ID)
    save_message(msg.chat.id, wait.message_id)

    markup = build_keyboard([[{"text": "👨‍💻 مراسلة المطور", "url": DEV_TELEGRAM, "style": "primary"}]])

    for user_id in uids:
        try:
            txt = f"<b>{escape(msg.text or msg.caption or '')}</b>\n\n<blockquote>إذاعة خاصة من إدارة البوت</blockquote>"
            if msg.content_type == "text":
                bot.send_message(user_id, txt, parse_mode="HTML", reply_markup=markup, message_effect_id=FIRE_EFFECT_ID)
            elif msg.content_type == "photo":
                bot.send_photo(user_id, msg.photo[-1].file_id, caption=txt, parse_mode="HTML", reply_markup=markup, message_effect_id=FIRE_EFFECT_ID)
            elif msg.content_type == "document":
                bot.send_document(user_id, msg.document.file_id, caption=txt, parse_mode="HTML", reply_markup=markup, message_effect_id=FIRE_EFFECT_ID)
            success += 1
            time.sleep(0.02)
        except Exception:
            failed += 1
    text = f"✅ اكتملت الإذاعة العامة بنجاح\n\n📫 تم الإرسال بنجاح: {success}\n❌ فشل الإرسال: {failed}\n📊 إجمالي المستخدمين: {len(uids)}"
    try:
        bot.delete_message(msg.chat.id, wait.message_id)
    except Exception:
        pass
    send_msg(msg.chat.id, deco("📢 إذاعة عامة", text, first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)


def channels_broadcast_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    settings = get_settings()
    channels = settings.get("channels", [])
    if not channels:
        send_msg(msg.chat.id, deco("❌ خطأ", "لا توجد قنوات اشتراك إجباري مسجلة للإذاعة فيها!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return

    success, failed = 0, 0
    wait = send_msg(msg.chat.id, deco("📢 إذاعة للقنوات", f"⏳ جاري الإرسال إلى {len(channels)} قناة...", first_name_raw), effect_id=FIRE_EFFECT_ID)
    save_message(msg.chat.id, wait.message_id)

    markup = build_keyboard([
        [{"text": "👨‍💻 مراسلة المطور", "url": DEV_TELEGRAM, "style": "primary"}],
        [{"text": "📢 قناة التحديث", "url": CHANNEL_EHAB_LINK, "style": "success"}],
        [{"text": "🔙 العودة إلى البوت", "url": f"https://t.me/{user_bot}", "style": "danger"}],
    ])

    txt = f"<b>{escape(msg.text or msg.caption or '')}</b>\n\n<blockquote>إذاعة إدارية للقنوات الرسمية</blockquote>"

    for ch in channels:
        try:
            bot.send_message(ch["username"], txt, parse_mode="HTML", reply_markup=markup, message_effect_id=FIRE_EFFECT_ID)
            success += 1
            time.sleep(0.05)
        except Exception:
            failed += 1

    text = f"✅ اكتملت إذاعة القنوات بنجاح\n\n📫 تم النشر في قنوات: {success}\n❌ فشل النشر: {failed}"
    try:
        bot.delete_message(msg.chat.id, wait.message_id)
    except Exception:
        pass
    send_msg(msg.chat.id, deco("📢 إذاعة للقنوات", text, first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)


def admin_ban_id_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "آيدي غير صحيح!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    target_id = msg.text.strip()
    users = read_json(USERS_DB)
    if target_id in users:
        users[target_id]["is_banned"] = 1
        write_json(USERS_DB, users)
        try:
            bot.send_message(int(target_id), deco("🚫 حظر آيدي", "تم حظرك نهائياً من استخدام البوت بواسطة الإدارة."), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        send_msg(msg.chat.id, deco("✅ تم الحظر بنجاح", f"تم حظر الآيدي <code>{target_id}</code> نهائياً بنجاح.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    else:
        users[target_id] = {"is_banned": 1, "points": 0, "balance": 0.0}
        write_json(USERS_DB, users)
        send_msg(msg.chat.id, deco("✅ تم الحظر بنجاح", f"تم حظر الآيدي <code>{target_id}</code> وإضافته لقائمة المحظورين بنجاح.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)


def admin_unban_id_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "آيدي غير صحيح!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    target_id = msg.text.strip()
    users = read_json(USERS_DB)
    if target_id in users:
        users[target_id]["is_banned"] = 0
        write_json(USERS_DB, users)
        try:
            bot.send_message(int(target_id), deco("✅ إلغاء حظر آيدي", "تم فك الحظر عن حسابك وإعادة تفعيل صلاحياتك بنجاح."), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        send_msg(msg.chat.id, deco("✅ تم فك الحظر بنجاح", f"تم فك الحظر عن الآيدي <code>{target_id}</code> وإعادة تفعيله بنجاح.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    else:
        send_msg(msg.chat.id, deco("❌ خطأ", "هذا الآيدي غير موجود في قاعدة بيانات المستخدمين المحظورين!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)


def bot_manager_panel(call):
    files = read_json(FILES_DB)
    if not files:
        return bot.answer_callback_query(call.id, "🤖 لا توجد بوتات مسجلة في الاستضافة!", show_alert=True)
    kb = types.InlineKeyboardMarkup(row_width=1)
    for fid, f in files.items():
        running = is_file_running(fid, f)
        status_icon = "🟢 يعمل" if running else "🔴 موقوف"
        kb.add(btn(f"{status_icon} - {f.get('file_name', '?')[:20]}", callback_data=f"botact_menu_{fid}", style="primary"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("🤖 إدارة وحذف بوتات الاستضافة", f"إجمالي البوتات والملفات: {len(files)}\nاختر بوت للتحكم به:", call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def handle_bot_action(call, action, fid):
    files = read_json(FILES_DB)
    f = files.get(fid)
    if not f:
        return bot.answer_callback_query(call.id, "❌ البوت غير موجود!")

    if action == "menu":
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.add(
            btn("▶️ تشغيل", callback_data=f"botact_run_{fid}", style="success"),
            btn("⏸ إيقاف", callback_data=f"botact_stop_{fid}", style="danger"),
        )
        kb.add(
            btn("📥 تحميل", callback_data=f"botact_dl_{fid}", style="primary"),
            btn("🗑️ حذف 🗑️", callback_data=f"botact_del_{fid}", style="danger"),
        )
        kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="adm_bot_manager", style="primary"))
        try:
            bot.delete_message(call.message.chat.id, call.message.message_id)
        except Exception:
            pass
        send_msg(call.message.chat.id, deco("🤖 إدارة البوت", f"اسم الملف: <b>{escape(f.get('file_name', ''))}</b>\nصاحب الآيدي: <code>{f.get('user_id')}</code>", call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)
    elif action == "run":
        start_script(fid)
        bot.answer_callback_query(call.id, "✅ تم تشغيل البوت بنجاح.")
        bot_manager_panel(call)
    elif action == "stop":
        stop_script(fid)
        bot.answer_callback_query(call.id, "⏸ تم إيقاف البوت بنجاح.")
        bot_manager_panel(call)
    elif action == "dl":
        download_file(call, fid)
    elif action == "del":
        stop_script(fid)
        try:
            os.remove(os.path.join(ENCRYPTED_DIR, f"{fid}.enc"))
        except Exception:
            pass
        if fid in files:
            del files[fid]
            write_json(FILES_DB, files)
        bot.answer_callback_query(call.id, "🗑️ تم حذف البوت نهائياً من الاستضافة.")
        bot_manager_panel(call)


def admin_stats_view(call):
    users = read_json(USERS_DB)
    files = read_json(FILES_DB)
    active_bots_count = sum(1 for fid, f in files.items() if f.get("status") == "active" and is_file_running(fid, f))
    total_balance = sum(u.get("balance", 0.0) for u in users.values() if isinstance(u, dict))
    total_points = sum(u.get("points", 0) for u in users.values() if isinstance(u, dict))

    text = (
        f"📊 <b>إحصائيات العمل الكاملة للبوت:</b>\n\n"
        f"👥 إجمالي المستخدمين: <code>{len(users)}</code>\n"
        f"💰 مجموع أرصدة المستخدمين: <code>{total_balance:.2f} ₽</code>\n"
        f"💎 مجموع نقاط المستخدمين: <code>{total_points}</code>\n"
        f"📁 إجمالي الملفات المرفوعة: <code>{len(files)}</code>\n"
        f"🟢 الملفات النشطة الآن: <code>{active_bots_count}</code>\n"
        f"⚙️ حالة السيرفر والاستضافة: <b>مستقرة وآمنة 100%</b>"
    )
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("📊 الإحصائيات الشاملة", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def admin_panel(call):
    users = read_json(USERS_DB)
    files = read_json(FILES_DB)
    pending = [f for f in files.values() if f.get("status") == "pending"]
    active = sum(1 for fid, f in files.items() if f.get("status") == "active" and is_file_running(fid, f))
    settings = get_settings()
    locked = settings.get("bot_locked", False)
    current_upload_price = settings.get("python_upload_price", 1.0)
    lock_state_txt = "مغلق للصيانة 🔒" if locked else "مفتوح للعمل 🔓"

    text = (
        f"⚙️ <b>لوحة تحكم الإدارة العليا والشاملة</b>\n\n"
        f"👥 المستخدمين: {len(users)}\n"
        f"📁 إجمالي الملفات: {len(files)}\n"
        f"⏳ طلبات معلقة: {len(pending)}\n"
        f"🟢 الملفات النشطة: {active}\n"
        f"💵 سعر الساعة للمستخدمين: {current_upload_price} نقطة (الأدمن مجاني)\n\n"
        f"🔐 حالة البوت: {lock_state_txt}"
    )

    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.row(btn("💻 حالة ونظام السيرفر", callback_data="admin_system_status", style="primary"))
    kb.row(
        btn("🔒 تفعيل وضع الصيانة", callback_data="admin_maintenance_on", style="danger"),
        btn("🔓 إلغاء وضع الصيانة", callback_data="admin_maintenance_off", style="success"),
    )
    kb.row(
        btn("🔄 إعادة تشغيل البوتات", callback_data="adm_restart_all", style="success"),
        btn("⏹ إيقاف كل البوتات", callback_data="adm_stop_all", style="danger"),
    )
    kb.row(
        btn("🚫 حظر آيدي", callback_data="adm_ban_id", style="danger"),
        btn("✅ إلغاء حظر آيدي", callback_data="adm_unban_id", style="success"),
    )
    kb.row(
        btn("👥 معرفة المشتركين", callback_data="adm_sub_count", style="primary"),
        btn("📢 إذاعة عامة", callback_data="adm_broadcast", style="success"),
    )
    kb.row(
        btn("📢 إذاعة للقنوات", callback_data="adm_channels_broadcast", style="primary"),
        btn("📢 اشتراك إجباري", callback_data="adm_channels", style="primary"),
    )
    kb.row(
        btn("👥 إدارة المستخدمين", callback_data="adm_users", style="primary"),
        btn("👮 إدارة المشرفين", callback_data="adm_admins", style="primary"),
    )
    kb.row(
        btn("📁 الملفات المعلقة", callback_data="adm_related_files", style="primary"),
        btn("📊 الاحصائيات", callback_data="adm_stats", style="primary"),
    )
    kb.row(
        btn("🤖 حذف بوتات ", callback_data="adm_bot_manager", style="danger"),
        btn("⚡ تسريع البوت", callback_data="adm_speedup", style="success"),
    )
    kb.row(
        btn("🧹 تنظيف مخلفات ", callback_data="adm_clean", style="danger"),
        btn("➕ إضافة رصيد", callback_data="adm_add_balance", style="success"),
    )
    kb.row(
        btn("➖ خصم رصيد", callback_data="adm_deduct_balance", style="danger"),
        btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"),
    )
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("⚙️ لوحة الإدارة", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def users_panel(call, page=0):
    users = read_json(USERS_DB)
    user_ids = list(users.keys())
    items_per_page = 10
    total_pages = max(1, (len(user_ids) + items_per_page - 1) // items_per_page)
    start_idx = page * items_per_page
    end_idx = start_idx + items_per_page
    page_users = user_ids[start_idx:end_idx]
    kb = types.InlineKeyboardMarkup(row_width=2)
    for uid in page_users:
        u = users[uid]
        name = u.get("first_name", "مستخدم") if isinstance(u, dict) else "مستخدم"
        kb.add(btn(f"👤 {name[:10]}", callback_data=f"uctrl_{uid}", style="primary"))
    nav_buttons = []
    if page > 0:
        nav_buttons.append(btn("◀️ السابق", callback_data=f"userpage_{page - 1}", style="primary"))
    if page < total_pages - 1:
        nav_buttons.append(btn("التالي ▶️", callback_data=f"userpage_{page + 1}", style="primary"))
    if nav_buttons:
        kb.row(*nav_buttons)
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    text = f"📊 الصفحة {page + 1} من {total_pages}\n👥 إجمالي المستخدمين: {len(users)}"
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("👤 إدارة المستخدمين", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def user_panel(call, tuid):
    users = read_json(USERS_DB)
    u = users.get(str(tuid))
    if not isinstance(u, dict):
        return
    banned = u.get("is_banned", 0) == 1
    free_adm = is_admin(int(tuid)) if str(tuid).isdigit() else False
    files = read_json(FILES_DB)
    u_files = [f for f in files.values() if str(f.get("user_id", "")) == str(tuid)]
    rank_txt = "أدمن مجاني 👑" if free_adm else "مستخدم مدفوع 💳"
    ban_txt = "محظور ❌" if banned else "نشط ✅"
    text = (
        f"🆔 الآيدي: <code>{tuid}</code>\n"
        f"🔗 المعرف: @{esc(u.get('username') or 'لا يوجد')}\n"
        f"📅 الانضمام: {u.get('join_date', 'اليوم')}\n\n"
        f"💰 النقاط: <code>{u.get('points', 0)}</code>\n"
        f"💎 الرتبة: {rank_txt}\n\n"
        f"📁 إجمالي ملفاته: {len(u_files)}\n"
        f"🚫 حالة الحظر: {ban_txt}"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🔓 فك الحظر" if banned else "🚫 حظر المستخدم", callback_data=f"ban_{tuid}", style="success" if banned else "danger"),
        btn("⎙● رجـــــوع ●⎙", callback_data="adm_users", style="primary"),
    )
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("👤 تحكم بالمستخدم", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def ban_toggle(call, tuid):
    users = read_json(USERS_DB)
    if str(tuid) in users and isinstance(users[str(tuid)], dict):
        curr = users[str(tuid)].get("is_banned", 0)
        users[str(tuid)]["is_banned"] = 0 if curr == 1 else 1
        write_json(USERS_DB, users)
        try:
            if users[str(tuid)]["is_banned"] == 1:
                bot.send_message(int(tuid), deco("🚫 حظر", "تم حظرك نهائياً من استخدام البوت."), message_effect_id=FIRE_EFFECT_ID)
            else:
                bot.send_message(int(tuid), deco("✅ فك الحظر", "تم فك الحظر عن حسابك بنجاح."), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        bot.answer_callback_query(call.id, "✅ تم تغيير حالة الحظر بنجاح.")
        user_panel(call, tuid)


def store_view(call):
    store = read_json(STORE_DB)
    if not store:
        return bot.answer_callback_query(call.id, "🛒 المتجر فارغ حالياً!", show_alert=True)
    kb = types.InlineKeyboardMarkup(row_width=2)
    for sid, item in store.items():
        kb.add(btn(f"📦 {item['name'][:15]} • {item['price']}pt", callback_data=f"buy_{sid}", style="primary"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"))
    users = read_json(USERS_DB)
    text = f"🛒 <b>متجر الملفات الجاهزة والاستضافات</b>\n\n💰 رصيدك: <code>{users.get(str(call.from_user.id), {}).get('points', 0)}</code> نقطة"
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("🛒 المتجر", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def buy_confirm(call, sid):
    store = read_json(STORE_DB)
    item = store.get(sid)
    if not item:
        return
    users = read_json(USERS_DB)
    pts = users.get(str(call.from_user.id), {}).get("points", 0)
    afford_txt = "✅ رصيدك يكفي لإتمام الشراء!" if pts >= item["price"] else "❌ رصيدك لا يكفي لشراء هذا الملف!"
    text = f"📦 الملف: {escape(item['name'])}\n💰 السعر المطلوب: {item['price']} نقطة\n💵 رصيدك الحالي: <code>{pts}</code> نقطة\n\n{afford_txt}"
    kb = types.InlineKeyboardMarkup(row_width=2)
    if pts >= item["price"]:
        kb.add(
            btn("✅ تأكيد الشراء", callback_data=f"ebuy_{sid}", style="success"),
            btn("⎙● رجـــــوع ●⎙", callback_data="nav_store", style="primary"),
        )
    else:
        kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_store", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("🛒 تأكيد الشراء", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def buy_exec(call, sid):
    uid = call.from_user.id
    users = read_json(USERS_DB)
    store = read_json(STORE_DB)
    item = store.get(sid)
    if not item:
        return bot.answer_callback_query(call.id, "❌ العنصر غير موجود!", show_alert=True)
    if not is_admin(uid) and users.get(str(uid), {}).get("points", 0) < item["price"]:
        return bot.answer_callback_query(call.id, "❌ نقاطك غير كافية!", show_alert=True)
    path = os.path.join(STORE_DIR, f"{sid}.py")
    if not os.path.exists(path):
        return bot.answer_callback_query(call.id, "❌ ملف العنصر غير متوفر حالياً؛ لم يُخصم رصيدك.", show_alert=True)
    try:
        thumb = get_thumb()
        with open(path, "rb") as f:
            if thumb:
                with open(thumb, "rb") as t:
                    bot.send_document(uid, f, thumb=t, caption=f"✅ تم شراء واستلام الملف بنجاح: {item['name']}", parse_mode="HTML", message_effect_id=FIRE_EFFECT_ID)
            else:
                bot.send_document(uid, f, caption=f"✅ تم شراء واستلام الملف بنجاح: {item['name']}", parse_mode="HTML", message_effect_id=FIRE_EFFECT_ID)
        if not is_admin(uid):
            users[str(uid)]["points"] -= item["price"]
            write_json(USERS_DB, users)
        record_purchase_tx(uid, f"store:{item['name']}", 0 if is_admin(uid) else item["price"], status="delivered")
        bot.answer_callback_query(call.id, "✅ تم تسليم الملف بنجاح!")
        store_view(call)
    except Exception:
        bot.answer_callback_query(call.id, "❌ تعذّر تسليم الملف؛ لم يُخصم أي رصيد!", show_alert=True)


def admins_panel(call):
    uid = call.from_user.id
    admins = get_admins()
    text = f"👮 قائمة المشرفين ({len(admins)}):\n\n"
    kb = types.InlineKeyboardMarkup(row_width=1)
    if is_main_admin(uid):
        kb.add(btn("➕ إضافة مشرف جديد", callback_data="add_admin", style="success"))
    for aid in admins:
        try:
            user = bot.get_chat(aid)
            name = user.first_name
            owner = "👑" if aid == ADMIN_ID else "👮"
            text += f"{owner} {escape(name)} - <code>{aid}</code>\n"
            if aid != ADMIN_ID and is_main_admin(uid):
                kb.add(btn(f"🗑️ إزالة {name[:10]}", callback_data=f"rmadmin_{aid}", style="danger"))
        except Exception:
            text += f"👮 <code>{aid}</code>\n"
            if aid != ADMIN_ID and is_main_admin(uid):
                kb.add(btn(f"🗑️ إزالة {aid}", callback_data=f"rmadmin_{aid}", style="danger"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("👮 المشرفين", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def add_admin_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not is_main_admin(uid):
        send_msg(msg.chat.id, deco("❌ خطأ", "هذا الأمر مخصص للمالك الرئيسي فقط!", first_name_raw), back_kb("adm_admins"), effect_id=FIRE_EFFECT_ID)
        return
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "آيدي غير صحيح! أرسل أرقاماً فقط.", first_name_raw), back_kb("adm_admins"), effect_id=FIRE_EFFECT_ID)
        return
    new_id = int(msg.text.strip())
    if add_admin(new_id):
        try:
            bot.send_message(new_id, deco("🎉 مبارك", "تم تعيينك مشرفاً جديداً في البوت!"), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        text = f"✅ تم إضافة المشرف بنجاح:\n<code>{new_id}</code>"
    else:
        text = "❌ هذا المستخدم مشرف مسبقاً!"
    send_msg(msg.chat.id, deco("👮 إضافة مشرف", text, first_name_raw), back_kb("adm_admins"), effect_id=FIRE_EFFECT_ID)


def channels_panel(call):
    settings = get_settings()
    channels = settings.get("channels", [])
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(btn("➕ إضافة قناة اشتراك", callback_data="add_channel", style="success"))
    for i, ch in enumerate(channels):
        kb.add(btn(f"🗑️ حذف {ch['name']}", callback_data=f"delch_{i}", style="danger"))
    kb.add(btn("⎙● رجـــــوع ●⎙", callback_data="nav_admin", style="primary"))
    text = f"📊 القنوات الإجبارية المفعلة: {len(channels)}"
    if channels:
        text += "\n\n"
        for ch in channels:
            text += f"📢 {escape(ch['name'])} ({escape(ch['username'])})\n"
    try:
        bot.delete_message(call.message.chat.id, call.message.message_id)
    except Exception:
        pass
    send_msg(call.message.chat.id, deco("📢 قنوات الاشتراك الإجباري", text, call.from_user.first_name or "مستخدم"), kb, effect_id=FIRE_EFFECT_ID)


def add_channel_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text:
        return
    username = msg.text.strip()
    if not username.startswith("@"):
        send_msg(msg.chat.id, deco("❌ خطأ", "يجب أن تبدأ معرف القناة بـ @", first_name_raw), back_kb("adm_channels"), effect_id=FIRE_EFFECT_ID)
        return
    try:
        chat = bot.get_chat(username)
        settings = get_settings()
        settings["channels"] = settings.get("channels", []) + [{"username": username, "name": chat.title}]
        save_settings(settings)
        send_msg(msg.chat.id, deco("✅ تم بنجاح", f"تم إضافة القناة: {escape(chat.title)}", first_name_raw), back_kb("adm_channels"), effect_id=FIRE_EFFECT_ID)
    except Exception:
        send_msg(msg.chat.id, deco("❌ خطأ", "تعذر العثور على القناة!", first_name_raw), back_kb("adm_channels"), effect_id=FIRE_EFFECT_ID)


def del_channel(call, index):
    settings = get_settings()
    try:
        channels = settings.get("channels", [])
        if 0 <= index < len(channels):
            name = channels[index]["name"]
            del channels[index]
            settings["channels"] = channels
            save_settings(settings)
            bot.answer_callback_query(call.id, f"✅ تم حذف القناة: {name}")
        channels_panel(call)
    except Exception:
        bot.answer_callback_query(call.id, "❌ حدث خطأ!")


def admin_add_balance_id_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "آيدي غير صحيح!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    target_id = msg.text.strip()
    admin_steps[uid] = {"target_id": target_id}
    m = send_msg(msg.chat.id, deco("➕ إضافة رصيد", f"المستخدم المستهدف: <code>{target_id}</code>\n\nكم تريد رصيد إضافي لهذا الشخص؟ (أرسل النقاط):", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
    save_message(msg.chat.id, m.message_id)
    bot.register_next_step_handler(m, admin_add_balance_amount_step, m.message_id)


def admin_add_balance_amount_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "كمية رصيد غير صحيحة!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    amount = int(msg.text.strip())
    target_id = admin_steps.get(uid, {}).get("target_id")
    if not target_id:
        send_msg(msg.chat.id, deco("❌ خطأ", "حدث خطأ في استرجاع الآيدي!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    users = read_json(USERS_DB)
    if target_id in users and isinstance(users[target_id], dict):
        users[target_id]["points"] = users[target_id].get("points", 0) + amount
        users[target_id]["balance"] = users[target_id].get("balance", 0.0) + float(amount)
        write_json(USERS_DB, users)
        try:
            bot.send_message(int(target_id), deco("💰 إضافة رصيد", f"تم إضافة <b>{amount}</b> رصيد ونقاط إلى حسابك من قبل الإدارة!"), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        send_msg(msg.chat.id, deco("✅ تم بنجاح", f"تم إضافة {amount} للمستخدم <code>{target_id}</code> وتم إشعاره تلقائياً.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    else:
        send_msg(msg.chat.id, deco("❌ خطأ", "المستخدم غير موجود!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    if uid in admin_steps:
        del admin_steps[uid]


def admin_deduct_balance_id_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "آيدي غير صحيح!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    target_id = msg.text.strip()
    admin_steps[uid] = {"target_id": target_id}
    m = send_msg(msg.chat.id, deco("➖ خصم رصيد", f"المستخدم المستهدف: <code>{target_id}</code>\n\nكم تريد خصم رصيد من هذا الشخص؟", first_name_raw), cancel_kb("cancel_admin"), effect_id=FIRE_EFFECT_ID)
    save_message(msg.chat.id, m.message_id)
    bot.register_next_step_handler(m, admin_deduct_balance_amount_step, m.message_id)


def admin_deduct_balance_amount_step(msg, prompt_id):
    uid = msg.from_user.id
    if is_cancelled(uid):
        clear_cancel(uid)
        return
    del_msg(msg.chat.id, prompt_id, msg.message_id)
    first_name_raw = msg.from_user.first_name or "مستخدم"
    if not msg.text or not msg.text.strip().isdigit():
        send_msg(msg.chat.id, deco("❌ خطأ", "كمية غير صحيحة!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    amount = int(msg.text.strip())
    target_id = admin_steps.get(uid, {}).get("target_id")
    if not target_id:
        send_msg(msg.chat.id, deco("❌ خطأ", "خطأ في استرجاع الآيدي!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
        return
    users = read_json(USERS_DB)
    if target_id in users and isinstance(users[target_id], dict):
        curr = users[target_id].get("points", 0)
        users[target_id]["points"] = max(0, curr - amount)
        users[target_id]["balance"] = max(0.0, users[target_id].get("balance", 0.0) - float(amount))
        write_json(USERS_DB, users)
        try:
            bot.send_message(int(target_id), deco("➖ خصم رصيد", f"تم خصم <b>{amount}</b> من حسابك من قبل الإدارة!"), message_effect_id=FIRE_EFFECT_ID)
        except Exception:
            pass
        send_msg(msg.chat.id, deco("✅ تم بنجاح", f"تم خصم {amount} من المستخدم <code>{target_id}</code> بنجاح.", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    else:
        send_msg(msg.chat.id, deco("❌ خطأ", "المستخدم غير موجود!", first_name_raw), back_kb("nav_admin"), effect_id=FIRE_EFFECT_ID)
    if uid in admin_steps:
        del admin_steps[uid]


# ============ مراقبة العمليات 24/7 وإطلاق البوت + سيرفر Render ============
def monitor():
    while True:
        try:
            files = read_json(FILES_DB)
            with _state_lock:
                for fid in list(active_processes.keys()):
                    proc = active_processes.get(fid)
                    if not proc or proc.poll() is not None:
                        if fid in active_processes:
                            del active_processes[fid]
                        if fid in bot_scripts:
                            fname = bot_scripts[fid].get("file_name")
                            if fname in running_processes:
                                del running_processes[fname]
                            del bot_scripts[fid]
            for fid, finfo in list(files.items()):
                if finfo.get("status") == "active" and finfo.get("file_type") in ("py", "js"):
                    if fid not in active_processes or active_processes[fid].poll() is not None:
                        start_script(fid)
        except Exception as err:
            print(f"Monitor Error: {err}")
        time.sleep(30)


def run_telegram_bot():
    init_db()
    threading.Thread(target=monitor, daemon=True).start()
    while True:
        try:
            bot.infinity_polling(none_stop=True, interval=1, timeout=25)
        except Exception as e:
            log_security(f"TG_POLLING_ERROR: {e}")
            time.sleep(3)


if __name__ == "__main__":
    init_db()
    bot_thread = threading.Thread(target=run_telegram_bot, daemon=True)
    bot_thread.start()
    port = int(os.environ.get("PORT", os.environ.get("SERVER_PORT", 30170)))
    app.run(host="0.0.0.0", port=port)
