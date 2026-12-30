#!/usr/bin/env python3
"""Family knowledge DB add-on server.

Two listeners:
- API (default 8768): JSON over HTTP, Bearer API key per agent.
  Scopes kb:read / kb:propose / kb:report, plus kb:approve which an admin
  grants explicitly to one designated key (approval substitution).
  Permission changes are never available here.
- Ingress UI (default 8099, not published): human approval screen reached
  only through Home Assistant Ingress (HA login). Actor registration and
  enable/disable, API key issue/revoke and scope editing, proposal
  approve/reject, initial seed bulk import.

Sync endpoints return 501 until the replica phase.
Standard library only.
"""
import base64
import html
import json
import re
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from kb import ADDON_VERSION, KB, KBError, MAX_ATTACHMENT_BYTES, sha

DB_PATH = os.environ.get("KB_DB_PATH", "/data/family-kb.db")
API_PORT = int(os.environ.get("KB_API_PORT", "8768"))
INGRESS_PORT = int(os.environ.get("KB_INGRESS_PORT", "8099"))
EXPORT_DIR = os.environ.get("KB_EXPORT_DIR", "/data/export")
FILES_DIR = os.environ.get("KB_FILES_DIR", "/data/files")
ISSUABLE_SCOPES = ["kb:read", "kb:propose", "kb:report", "kb:approve"]
# Checked by default in the issue form. kb:approve is deliberately left
# unchecked: granting it is an explicit admin action for one key only.
DEFAULT_SCOPES = ["kb:read", "kb:propose", "kb:report"]

kb = KB(DB_PATH, files_dir=FILES_DIR)
kb.init()
LOCK = threading.RLock()
CSRF = secrets.token_urlsafe(24)


def err_status(msg):
    for code in (400, 401, 403, 404, 409, 501):
        if msg.startswith(f"{code}:"):
            return code
    if "競合" in msg:
        return 409
    if "見つかりません" in msg:
        return 404
    return 400



def parse_multipart(body, content_type):
    """Minimal multipart/form-data parser (one file field + text fields).

    Returns (fields dict, files dict name -> (filename, bytes)).
    """
    m = re.search(r"boundary=([^;]+)", content_type or "")
    if not m:
        raise KBError("400: multipart boundary がありません")
    boundary = m.group(1).strip().strip('"').encode()
    fields, files = {}, {}
    for part in body.split(b"--" + boundary):
        if part in (b"", b"--", b"--\r\n", b"\r\n"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        disposition = head.decode("utf-8", "replace")
        name_m = re.search(r'name="([^"]+)"', disposition)
        if not name_m:
            continue
        name = name_m.group(1)
        file_m = re.search(r'filename="([^"]*)"', disposition)
        if file_m:
            if file_m.group(1):
                files[name] = (file_m.group(1), data)
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


class Handler(BaseHTTPRequestHandler):
    server_version = f"FamilyKB/{ADDON_VERSION}"

    def log_message(self, fmt, *args):  # never log keys or bodies
        print(f"{self.command} {urlparse(self.path).path} {args[1] if len(args) > 1 else ''}",
              flush=True)

    # ---------- helpers ----------
    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; "
                         "form-action 'self'; base-uri 'none'; frame-ancestors 'self'")
        self.end_headers()
        self.wfile.write(body)

    def read_body(self, limit=2_000_000):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise KBError("400: リクエストが大きすぎます")
        return self.rfile.read(n) if n else b""

    def bearer(self):
        h = self.headers.get("Authorization") or ""
        return h[7:].strip() if h.lower().startswith("bearer ") else ""

    # ---------- API ----------
    def api(self, op, data):
        key = self.bearer()
        if not key:
            raise KBError("401: Authorization: Bearer <キー> が必要です")
        with LOCK:
            if op == "kb_search":
                return kb.search(key, data.get("query", ""), data.get("category"),
                                 bool(data.get("include_deprecated")),
                                 min(int(data.get("limit", 20)), 50),
                                 tags=data.get("tags"))
            if op == "kb_get":
                return kb.get_record(key, data["id"])
            if op == "kb_list_recent":
                return kb.list_recent(key, data.get("since"),
                                      min(int(data.get("limit", 20)), 50),
                                      bool(data.get("include_deprecated")))
            if op == "kb_projects":
                return {"projects": kb.projects(key, data.get("scope"), data.get("status"))}
            if op == "kb_project_get":
                return kb.project_get(key, data["project_id"],
                                      min(int(data.get("activity_limit", 20)), 100))
            if op == "kb_activity":
                return {"activity": kb.activity_list(
                    key, data.get("actor_id"), data.get("project_id"),
                    data.get("since"), min(int(data.get("limit", 50)), 200))}
            if op == "kb_status":
                st = kb.status(key)
                st["stale_projects"] = kb.stale_projects()
                st["last_sync"] = None
                return st
            if op == "kb_propose":
                if not data.get("idempotency_key"):
                    raise KBError("400: idempotency_key が必須です")
                return kb.propose(
                    key, data.get("body_md", ""), data.get("reason", ""),
                    title=data.get("title"), category=data.get("category"),
                    tags=data.get("tags", ""), summary_1line=data.get("summary_1line", ""),
                    source_url=data.get("source_url"), record_id=data.get("record_id"),
                    project_id=data.get("project_id"),
                    idempotency_key=data["idempotency_key"],
                    supersedes=(data.get("supersedes")
                                or data.get("supersedes_record_id")))
            if op == "kb_project_upsert":
                return kb.project_upsert(
                    key, data.get("title", ""), data.get("scope", "family"),
                    status=data.get("status", "active"), current=data.get("current", ""),
                    next_=data.get("next", ""), blocker=data.get("blocker", ""),
                    project_id=data.get("project_id"),
                    base_revision_no=data.get("base_revision_no"),
                    deliverable_url=data.get("deliverable_url"),
                    deliverable_summary=data.get("deliverable_summary"),
                    owner_actor_id=data.get("owner_actor_id"),
                    owner_display=data.get("owner_display"),
                    excluded_actors=data.get("excluded_actors"),
                    discord_thread_url=data.get("discord_thread_url"),
                    repo_url=data.get("repo_url"))
            if op == "kb_activity_add":
                if not data.get("idempotency_key"):
                    raise KBError("400: idempotency_key が必須です")
                return kb.activity_add(
                    key, data.get("action", ""), data.get("summary", ""),
                    project_id=data.get("project_id"),
                    evidence_url=data.get("evidence_url"),
                    idempotency_key=data["idempotency_key"])
            if op == "kb_attach":
                return kb.attach(key, data.get("filename", ""),
                                 data.get("content_b64", ""),
                                 project_id=data.get("project_id"),
                                 record_id=data.get("record_id"))
            if op == "kb_attachments":
                return kb.attachments(key, data.get("project_id"),
                                      data.get("record_id"),
                                      data.get("attachment_id"))
            if op == "kb_fetch":
                meta, blob = kb.fetch_attachment(key, data.get("attachment_id", ""))
                return {**meta,
                        "content_b64": base64.b64encode(blob).decode()}
            if op == "kb_attachment_delete":
                raise KBError("403: 添付の削除はHA Ingress画面からのみ行えます")
            if op in ("kb_project_delete", "kb_project_merge"):
                raise KBError("403: プロジェクトの削除・統合はHA Ingress画面からのみ"
                              "行えます")
            if op == "kb_proposals_pending":
                return kb.proposals_pending(key)
            if op == "kb_deprecate":
                # Manual expiry of a duplicate/old record. Same gate as
                # approval substitution: kb:approve scope, reason required.
                return kb.deprecate(key, data.get("record_id", ""),
                                    data.get("reason", ""))
            if op in ("kb_approve", "kb_reject"):
                # Approval substitution: kb:approve scope required (403
                # without it), reason mandatory. Normally a human approves
                # in Ingress; this is for the one designated key only.
                return kb.decide(key, data.get("proposal_id", ""),
                                 op == "kb_approve", data.get("reason", ""))
            if op in ("kb_set_key_scopes", "kb_set_actor_status",
                      "kb_issue_key", "kb_revoke_key"):
                raise KBError("403: 権限の変更はHA Ingress画面からのみ行えます")
            if op.startswith("kb_sync_"):
                raise KBError("501: 同期APIは副ノード実装フェーズまで未実装です")
            raise KBError(f"404: 不明な操作 {op}")

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if self.server.is_ingress:
                return self.ingress_post(path)
            if path.startswith("/api/"):
                limit = (MAX_ATTACHMENT_BYTES * 4 // 3 + 1_000_000
                         if path == "/api/kb_attach" else 2_000_000)
                data = json.loads(self.read_body(limit=limit) or b"{}")
                return self.send_json(200, self.api(path[5:], data))
            self.send_json(404, {"error": "not found"})
        except KBError as e:
            msg = str(e)
            self.send_json(err_status(msg), {"error": msg})
        except (ValueError, KeyError) as e:
            self.send_json(400, {"error": f"400: 入力が不正です ({e})"})
        except Exception as e:  # never drop the connection silently
            self.send_json(500, {"error": f"500: サーバー内部エラー ({type(e).__name__}: {e})"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        try:
            if self.server.is_ingress:
                return self.ingress_get(path, qs)
            if path == "/health":
                return self.send_json(200, {"ok": True, "node": kb.node_id})
            self.send_json(404, {"error": "not found"})
        except KBError as e:
            msg = str(e)
            self.send_json(err_status(msg), {"error": msg})

    # ---------- Ingress UI ----------
    # Server-rendered only: no JavaScript, no external assets, so the
    # Content-Security-Policy in send_html() stays as-is. Design tokens
    # follow the shadcn/ui convention (CSS variables, neutral palette,
    # small radii, subtle borders/shadows); icons are inline SVG in the
    # Lucide stroke style. Dark mode follows prefers-color-scheme, which
    # is also how the HA frontend theme reaches the Ingress iframe.
    ICONS = {
        "inbox": "<path d='M22 12h-6l-2 3h-4l-2-3H2'/><path d='M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.7 4H7.3a2 2 0 0 0-1.8 1.1z'/>",
        "book": "<path d='M4 19.5v-15A2.5 2.5 0 0 1 6.5 2H20v20H6.5a2.5 2.5 0 0 1 0-5H20'/>",
        "folder": "<path d='M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.7-.9L9.6 3.9A2 2 0 0 0 7.9 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z'/>",
        "history": "<path d='M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8'/><path d='M3 3v5h5'/><path d='M12 7v5l4 2'/>",
        "users": "<path d='M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2'/><circle cx='9' cy='7' r='4'/><path d='M22 21v-2a4 4 0 0 0-3-3.87'/><path d='M16 3.13a4 4 0 0 1 0 7.75'/>",
        "upload": "<path d='M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'/><path d='m17 8-5-5-5 5'/><path d='M12 3v12'/>",
        "download": "<path d='M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'/><path d='m7 10 5 5 5-5'/><path d='M12 15V3'/>",
        "search": "<circle cx='11' cy='11' r='8'/><path d='m21 21-4.3-4.3'/>",
        "check": "<path d='M20 6 9 17l-5-5'/>",
        "alert": "<path d='m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z'/><path d='M12 9v4'/><path d='M12 17h.01'/>",
        "key": "<circle cx='7.5' cy='15.5' r='5.5'/><path d='m21 2-9.6 9.6'/><path d='m15.5 7.5 3 3L22 7l-3-3'/>",
    }
    NAV = [("./", "inbox", "承認待ち", "home"),
           ("records", "book", "知識", "records"),
           ("projects", "folder", "プロジェクト", "projects"),
           ("activity", "history", "作業履歴", "activity"),
           ("actors", "users", "actor・キー", "actors"),
           ("seed", "upload", "初期投入", "seed"),
           ("export.json", "download", "JSONエクスポート", "export"),
           ("export.md", "download", "Markdownエクスポート", "exportmd")]

    CSS = """
:root{--background:#fafafa;--foreground:#18181b;--card:#fff;--card-foreground:#18181b;
--muted:#f4f4f5;--muted-foreground:#71717a;--border:#e4e4e7;--input:#e4e4e7;
--primary:#18181b;--primary-foreground:#fafafa;--accent:#f4f4f5;--ring:#a1a1aa;
--destructive:#dc2626;--destructive-bg:#fef2f2;--success:#15803d;--success-bg:#f0fdf4;
--warning:#b45309;--warning-bg:#fffbeb;--radius:.625rem;
--shadow:0 1px 2px rgb(0 0 0/.05);--shadow-md:0 4px 12px rgb(0 0 0/.08)}
@media(prefers-color-scheme:dark){:root{--background:#09090b;--foreground:#fafafa;
--card:#101012;--card-foreground:#fafafa;--muted:#18181b;--muted-foreground:#a1a1aa;
--border:#27272a;--input:#27272a;--primary:#fafafa;--primary-foreground:#18181b;
--accent:#1c1c1f;--ring:#52525b;--destructive:#f87171;--destructive-bg:#2a1215;
--success:#4ade80;--success-bg:#0c1f14;--warning:#fbbf24;--warning-bg:#241a05;
--shadow:0 1px 2px rgb(0 0 0/.4);--shadow-md:0 4px 12px rgb(0 0 0/.5)}}
*{box-sizing:border-box}
input[type=hidden]{display:none}
body{margin:0;background:var(--background);color:var(--foreground);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Kaku Gothic ProN",
"Noto Sans JP",sans-serif;font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}
a{color:inherit}
.layout{display:grid;grid-template-columns:13.5rem minmax(0,1fr);min-height:100vh}
aside{border-right:1px solid var(--border);padding:1.25rem .75rem;position:sticky;top:0;
height:100vh;overflow:auto}
.brand{display:flex;align-items:center;gap:.55rem;font-weight:650;padding:.15rem .6rem 1rem}
.brand .logo{display:grid;place-items:center;width:1.9rem;height:1.9rem;border-radius:.5rem;
background:var(--primary);color:var(--primary-foreground)}
nav{display:flex;flex-direction:column;gap:.15rem}
nav a{display:flex;align-items:center;gap:.6rem;padding:.5rem .6rem;border-radius:.5rem;
text-decoration:none;color:var(--muted-foreground);font-size:.92rem}
nav a:hover{background:var(--accent);color:var(--foreground)}
nav a.active{background:var(--accent);color:var(--foreground);font-weight:600}
nav svg,.brand svg{width:1.05rem;height:1.05rem;flex:none}
main{padding:1.75rem 2rem 4rem;max-width:72rem;width:100%;margin:0 auto}
h1{font-size:1.45rem;font-weight:650;letter-spacing:-.01em;margin:0 0 .25rem}
h2{font-size:1.05rem;font-weight:650;margin:2rem 0 .75rem}
h3{font-size:.98rem;font-weight:600;margin:1.25rem 0 .5rem}
.sub{color:var(--muted-foreground);margin:0 0 1.5rem;font-size:.92rem}
.card{background:var(--card);color:var(--card-foreground);border:1px solid var(--border);
border-radius:var(--radius);box-shadow:var(--shadow);padding:1rem 1.15rem;margin-bottom:.9rem}
.card:hover{box-shadow:var(--shadow-md)}
.grid{display:flex;flex-wrap:wrap;gap:.9rem}
.grid .card{margin:0;flex:1 1 19rem}
.stats{display:flex;flex-wrap:wrap;gap:.9rem;margin-bottom:1.5rem}
.stat{flex:1 1 9rem}
.stat{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
box-shadow:var(--shadow);padding:.9rem 1.1rem}
.stat .n{font-size:1.6rem;font-weight:650;line-height:1.2}
.stat .l{color:var(--muted-foreground);font-size:.85rem}
.badge{display:inline-flex;align-items:center;gap:.3rem;padding:.08rem .55rem;border-radius:999px;
border:1px solid var(--border);background:var(--muted);font-size:.78rem;font-weight:550;
white-space:nowrap}
.badge.active{background:var(--success-bg);color:var(--success);border-color:transparent}
.badge.done,.badge.deprecated{background:var(--muted);color:var(--muted-foreground)}
.badge.pending,.badge.warn{background:var(--warning-bg);color:var(--warning);border-color:transparent}
.badge.danger{background:var(--destructive-bg);color:var(--destructive);border-color:transparent}
.meta{color:var(--muted-foreground);font-size:.85rem}
.row{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap}
.spread{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem}
.title{font-weight:620;text-decoration:none}
.title:hover{text-decoration:underline}
.avatars{display:inline-flex}
.avatar{display:grid;place-items:center;width:1.65rem;height:1.65rem;border-radius:50%;
font-size:.72rem;font-weight:650;color:#fff;border:2px solid var(--card);margin-left:-.45rem}
.avatar:first-child{margin-left:0}
.kv{display:grid;grid-template-columns:5.5rem 1fr;gap:.2rem .8rem;margin:.7rem 0 0;font-size:.92rem}
.kv dt{color:var(--muted-foreground)}
.kv dd{margin:0;overflow-wrap:anywhere}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--muted);
border:1px solid var(--border);border-radius:var(--radius);padding:.9rem 1rem;
font-size:.88rem;line-height:1.55}
.warn{display:flex;gap:.55rem;align-items:flex-start;background:var(--warning-bg);
color:var(--warning);border-radius:var(--radius);padding:.75rem 1rem;font-weight:550}
.warn svg{width:1.05rem;height:1.05rem;flex:none;margin-top:.2rem}
.toast{display:flex;gap:.55rem;align-items:center;background:var(--success-bg);
color:var(--success);border-radius:var(--radius);padding:.75rem 1rem;font-weight:600;
margin-bottom:1.25rem}
.toast svg{width:1.05rem;height:1.05rem;flex:none}
.toast.error{background:var(--destructive-bg);color:var(--destructive)}
form .field{margin-bottom:.9rem}
label{display:block;font-size:.88rem;font-weight:550;margin-bottom:.3rem}
label.inline{display:inline-flex;align-items:center;gap:.4rem;font-weight:500;
margin:0 .9rem .4rem 0;min-height:2rem}
.hint{color:var(--muted-foreground);font-size:.83rem;margin:.25rem 0 0}
input[type=text],input:not([type]),select,textarea{width:100%;max-width:32rem;
padding:.55rem .7rem;border:1px solid var(--input);border-radius:.5rem;
background:var(--card);color:var(--foreground);font:inherit;font-size:.94rem}
textarea{max-width:100%}
input:focus,select:focus,textarea:focus{outline:2px solid var(--ring);outline-offset:1px}
input[type=checkbox]{width:1.05rem;height:1.05rem;accent-color:var(--primary)}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:.45rem;
min-height:2.5rem;padding:.5rem 1.05rem;border-radius:.5rem;border:1px solid transparent;
background:var(--primary);color:var(--primary-foreground);font:inherit;font-size:.92rem;
font-weight:600;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{opacity:.88}
button.secondary,.btn.secondary{background:var(--card);color:var(--foreground);
border-color:var(--border)}
button.danger{background:var(--destructive);color:#fff}
button svg{width:1rem;height:1rem}
.toolbar{display:flex;gap:.6rem;flex-wrap:wrap;align-items:flex-end;margin-bottom:1.25rem}
.toolbar .grow{flex:1;min-width:12rem}
.toolbar input,.toolbar select{max-width:none}
.searchbox{position:relative}
.searchbox svg{position:absolute;left:.65rem;top:50%;transform:translateY(-50%);
width:1rem;height:1rem;color:var(--muted-foreground)}
.searchbox input{padding-left:2.1rem}
details{border:1px solid var(--border);border-radius:var(--radius);background:var(--card);
margin-bottom:.9rem}
details>summary{cursor:pointer;padding:.8rem 1.1rem;font-weight:600;list-style:none}
details>summary::-webkit-details-marker{display:none}
details>summary::after{content:"▸";float:right;color:var(--muted-foreground)}
details[open]>summary::after{content:"▾"}
details .inner{padding:0 1.1rem 1.1rem;border-top:1px solid var(--border)}
details.danger{border-color:var(--destructive)}
table{width:100%;border-collapse:collapse;font-size:.92rem}
th{text-align:left;color:var(--muted-foreground);font-weight:550;font-size:.83rem;
padding:.55rem .7rem;border-bottom:1px solid var(--border)}
td{padding:.6rem .7rem;border-bottom:1px solid var(--border);vertical-align:top}
tr:last-child td{border-bottom:none}
.timeline{border-left:2px solid var(--border);margin-left:.4rem;padding-left:1.4rem}
.timeline .ev{position:relative;padding:.45rem 0}
.timeline .ev::before{content:"";position:absolute;left:-1.78rem;top:.95rem;width:.55rem;
height:.55rem;border-radius:50%;background:var(--muted-foreground)}
.empty{color:var(--muted-foreground);text-align:center;padding:2.5rem 1rem}
@media(max-width:46rem){.layout{grid-template-columns:1fr}
aside{position:static;height:auto;border-right:none;border-bottom:1px solid var(--border);
padding:.8rem .75rem .6rem}
.brand{padding-bottom:.5rem}
nav{flex-direction:row;overflow-x:auto;padding-bottom:.3rem}
nav a{white-space:nowrap}
main{padding:1.1rem 1rem 3rem}
.grid .card{flex-basis:100%}
button,.btn{min-height:2.75rem}}
"""

    def icon(self, name):
        return (f"<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' "
                f"stroke-width='2' stroke-linecap='round' stroke-linejoin='round' "
                f"aria-hidden='true'>{self.ICONS[name]}</svg>")

    def avatar(self, name):
        hue = sum(name.encode()) % 360
        return (f"<span class='avatar' title='{html.escape(name)}' "
                f"style='background:hsl({hue} 45% 42%)'>"
                f"{html.escape(name[:1])}</span>")

    def badge(self, text, kind=""):
        return f"<span class='badge {kind}'>{html.escape(str(text))}</span>"

    def page(self, title, body, active="", toast="", error=False, subtitle=""):
        nav = "".join(
            f"<a href='{href}'{' class=active' if key == active else ''}>"
            f"{self.icon(ic)}{html.escape(label)}</a>"
            for href, ic, label, key in self.NAV)
        toast_html = ""
        if toast:
            toast_html = (f"<div class='toast{' error' if error else ''}' role='status'>"
                          f"{self.icon('alert' if error else 'check')}"
                          f"{html.escape(toast)}</div>")
        sub = f"<p class='sub'>{html.escape(subtitle)}</p>" if subtitle else ""
        return (f"<!DOCTYPE html><html lang='ja'><head><meta charset='utf-8'>"
                f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
                f"<title>{html.escape(title)} | Family KB</title>"
                f"<style>{self.CSS}</style></head><body><div class='layout'>"
                f"<aside><div class='brand'><span class='logo'>{self.icon('book')}</span>"
                f"Family KB</div><nav>{nav}</nav></aside>"
                f"<main>{toast_html}<h1>{html.escape(title)}</h1>{sub}{body}"
                f"</main></div></body></html>")

    def actor_opts(self, actors, selected=None):
        return "".join(
            f"<option value='{a['id']}'"
            f"{' selected' if a['id'] == selected else ''}>"
            f"{html.escape(a['display_name'])}</option>" for a in actors)


    def attachment_section(self, actors, project_id=None, record_id=None):
        """Attachment list + upload form for a project/record card."""
        rows = kb.list_attachments(project_id=project_id, record_id=record_id)
        items = ""
        for a in rows:
            items += (
                f"<div class='row' style='margin:.35rem 0'>"
                f"<a href='attachment?id={a['id']}'>{html.escape(a['filename'])}</a>"
                f"<span class='meta'>{a['size']:,} bytes / "
                f"{html.escape(a['uploader'])} / {html.escape(a['created_at'][:10])}</span>"
                f"<details class='danger' style='margin:0'><summary>削除</summary>"
                f"<div class='inner'><form method='post' action='attachment_delete'>"
                f"<input type='hidden' name='csrf' value='{CSRF}'>"
                f"<input type='hidden' name='attachment_id' value='{a['id']}'>"
                f"<div class='field'><label>操作者</label>"
                f"<select name='actor_id'>{self.actor_opts(actors)}</select></div>"
                f"<button class='danger'>削除する</button></form></div></details>"
                f"</div>")
        if not items:
            items = "<p class='meta'>添付はありません</p>"
        target = (f"<input type='hidden' name='project_id' value='{project_id}'>"
                  if project_id else
                  f"<input type='hidden' name='record_id' value='{record_id}'>")
        return (
            f"<details><summary>添付ファイル（{len(rows)}件）</summary>"
            f"<div class='inner'>{items}"
            f"<form method='post' action='attachment_upload' "
            f"enctype='multipart/form-data'>"
            f"<input type='hidden' name='csrf' value='{CSRF}'>{target}"
            f"<div class='field'><label>操作者</label>"
            f"<select name='actor_id'>{self.actor_opts(actors)}</select></div>"
            f"<div class='field'><label>ファイル（上限10MB）</label>"
            f"<input type='file' name='file' required></div>"
            f"<button class='secondary'>{self.icon('upload')}添付する</button>"
            f"</form></div></details>")

    def send_attachment(self, meta, blob):
        from urllib.parse import quote
        self.send_response(200)
        self.send_header("Content-Type", meta["mime"])
        self.send_header("Content-Length", str(len(blob)))
        self.send_header(
            "Content-Disposition",
            "attachment; filename*=UTF-8''" + quote(meta["filename"]))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.end_headers()
        self.wfile.write(blob)

    def ingress_get(self, path, qs):
        # Ingress strips its prefix; paths arrive relative to the app root.
        path = "/" + path.strip("/")
        with LOCK:
            if path in ("/", ""):
                pend = kb.pending_proposals()
                stale = kb.stale_projects()
                n_records = kb.db.execute(
                    "SELECT COUNT(*) FROM records WHERE status='approved'").fetchone()[0]
                n_projects = kb.db.execute(
                    "SELECT COUNT(*) FROM projects").fetchone()[0]
                n_activity = kb.db.execute(
                    "SELECT COUNT(*) FROM activity_log").fetchone()[0]
                stats = "".join(
                    f"<div class='stat'><div class='n'>{n}</div>"
                    f"<div class='l'>{label}</div></div>"
                    for n, label in [(len(pend), "承認待ち"), (n_records, "知識レコード"),
                                     (n_projects, "プロジェクト"), (n_activity, "作業履歴")])
                cards = "".join(
                    f"<div class='card'><div class='spread'>"
                    f"<a class='title' href='proposal?id={p['id']}'>"
                    f"{html.escape(p['title'] or p['record_id'] or '')}</a>"
                    f"{self.badge('承認待ち', 'pending')}</div>"
                    f"<div class='row meta' style='margin-top:.45rem'>"
                    f"<span class='avatars'>{self.avatar(p['proposer'])}</span>"
                    f"{html.escape(p['proposer'])}"
                    f"<span>{html.escape(p['created_at'][:10])}</span>"
                    + (self.badge(p["category"]) if p["category"] else "")
                    + (self.badge(f"置き換え: {p['supersedes_title']}", "warn")
                       if p["supersedes_record_id"] else "")
                    + "</div>"
                    + (f"<p style='margin:.6rem 0 0'>{html.escape(p['summary_1line'])}</p>"
                       if p["summary_1line"] else "")
                    + "</div>" for p in pend)
                if not pend:
                    cards = "<div class='card empty'>承認待ちの提案はありません</div>"
                stale_html = ""
                if stale:
                    stale_html = ("<h2>14日以上更新のない家族共通PJ（要確認）</h2>"
                                  + "".join(
                                      f"<div class='card'><div class='spread'>"
                                      f"<span class='title'>{html.escape(s['title'])}</span>"
                                      f"{self.badge('要確認', 'warn')}</div>"
                                      f"<div class='meta'>owner {html.escape(s['owner'])}"
                                      f" / 最終更新 {html.escape(s['updated_at'][:10])}</div>"
                                      f"</div>" for s in stale))
                body = f"<div class='stats'>{stats}</div>{cards}{stale_html}"
                return self.send_html(200, self.page(
                    "承認待ち", body, active="home",
                    subtitle="提案はここで人が承認してから知識になります"))
            if path == "/proposal":
                p = kb.get_proposal(qs.get("id", [""])[0])
                if not p:
                    return self.send_html(404, self.page("見つかりません", "", active="home"))
                actors = kb.list_actors()
                warn = ""
                from kb import SECRET_RE
                if SECRET_RE.search(p["body_md"]):
                    warn = (f"<p class='warn'>{self.icon('alert')}"
                            "キーらしき文字列が含まれています。最終確認してください。</p>")
                body = (f"<div class='card'><div class='row'>"
                        f"<span class='avatars'>{self.avatar(p['proposer'])}</span>"
                        f"<span>{html.escape(p['proposer'])}</span>"
                        + (self.badge(p["category"]) if p["category"] else "")
                        + self.badge(p["status"], "pending" if p["status"] == "pending" else "")
                        + "</div>"
                        f"<dl class='kv'><dt>要約</dt><dd>{html.escape(p['summary_1line'] or '')}</dd>"
                        + (f"<dt>置き換え対象</dt><dd>「{html.escape(p['supersedes_title'] or '')}」"
                           f"（承認すると旧版は失効し、検索・一覧から外れます。"
                           f"却下なら旧版はそのままです）</dd>"
                           if p["supersedes_record_id"] else "")
                        + f"<dt>理由</dt><dd>{html.escape(p['reason'])}</dd></dl>{warn}"
                        f"<pre>{html.escape(p['body_md'])}</pre></div>"
                        f"<div class='card'><h2 style='margin-top:0'>決定</h2>"
                        f"<form method='post' action='decide'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='id' value='{p['id']}'>"
                        f"<div class='field'><label for='actor_id'>承認者</label>"
                        f"<select id='actor_id' name='actor_id'>{self.actor_opts(actors)}</select></div>"
                        f"<div class='field'><label for='note'>決定理由</label>"
                        f"<input id='note' name='note' placeholder='却下の場合は必須'>"
                        f"<p class='hint'>却下には理由が必須です。自己承認は履歴に明示されます。</p></div>"
                        f"<div class='row'>"
                        f"<button name='decision' value='approve'>{self.icon('check')}承認</button>"
                        f"<button class='secondary' name='decision' value='reject'>却下</button>"
                        f"</div></form></div>")
                return self.send_html(200, self.page(p["title"] or "提案", body, active="home"))
            if path == "/records":
                actors = kb.list_actors()
                q = qs.get("q", [""])[0].strip()
                category = qs.get("category", [""])[0].strip()
                show_all = qs.get("show_all", [""])[0] == "1"
                where = ["1=1"] if show_all else ["r.status='approved'"]
                params = []
                if q:
                    where.append("(r.title LIKE ? OR v.summary_1line LIKE ?"
                                 " OR v.body_md LIKE ? OR r.tags LIKE ?)")
                    params += [f"%{q}%"] * 4
                if category:
                    where.append("r.category=?")
                    params.append(category)
                rows = kb.db.execute(
                    "SELECT r.*, v.summary_1line, v.revision_no, a.display_name AS author"
                    " FROM records r JOIN revisions v ON v.id=r.current_revision_id"
                    " LEFT JOIN actors a ON a.id=v.author_actor_id WHERE "
                    + " AND ".join(where) + " ORDER BY r.updated_at DESC LIMIT 200",
                    params).fetchall()
                categories = [r[0] for r in kb.db.execute(
                    "SELECT DISTINCT category FROM records WHERE status='approved'"
                    " ORDER BY category")]
                cat_opts = "<option value=''>すべての分類</option>" + "".join(
                    f"<option value='{html.escape(c)}'"
                    f"{' selected' if c == category else ''}>{html.escape(c)}</option>"
                    for c in categories)
                def record_card(r):
                    status_badge = ""
                    if r["status"] == "superseded":
                        succ = kb.db.execute(
                            "SELECT title FROM records WHERE id=?",
                            (r["superseded_by"],)).fetchone()
                        status_badge = self.badge(
                            f"置き換え済み → {succ['title'] if succ else ''}",
                            "deprecated")
                    elif r["status"] != "approved":
                        status_badge = self.badge("失効", "deprecated")
                    deprecate_form = ""
                    if r["status"] == "approved":
                        deprecate_form = (
                            f"<details style='margin-top:.55rem'><summary>"
                            f"このレコードを失効させる</summary>"
                            f"<div class='inner'><p class='hint'>"
                            f"重複・旧版の整理用です。検索・一覧から外れ、"
                            f"履歴には残ります。</p>"
                            f"<form method='post' action='record_deprecate'>"
                            f"<input type='hidden' name='csrf' value='{CSRF}'>"
                            f"<input type='hidden' name='record_id' "
                            f"value='{r['id']}'>"
                            f"<div class='field'><label>理由（必須）</label>"
                            f"<input name='reason' required></div>"
                            f"<div class='field'><label>操作者（履歴に記録）"
                            f"</label><select name='actor_id'>"
                            f"{self.actor_opts(actors)}</select></div>"
                            f"<button class='danger'>失効させる</button>"
                            f"</form></div></details>")
                    return (
                    f"<div class='card'><div class='spread'>"
                    f"<span class='title'>{html.escape(r['title'])}</span>"
                    f"<span class='row'>{status_badge}"
                    f"{self.badge(r['category'])}</span></div>"
                    + (f"<p style='margin:.55rem 0 0'>{html.escape(r['summary_1line'])}</p>"
                       if r["summary_1line"] else "")
                    + f"<div class='meta' style='margin-top:.55rem'>"
                    f"{html.escape(r['author'] or '')} / rev {r['revision_no']}"
                    f" / 更新 {html.escape(r['updated_at'][:10])}"
                    + (f" / {html.escape(r['tags'])}" if r["tags"] else "")
                    + "</div>"
                    + self.attachment_section(actors, record_id=r["id"])
                    + deprecate_form
                    + "</div>")
                cards = "".join(record_card(r) for r in rows)
                if not rows:
                    cards = "<div class='card empty'>該当する知識レコードはありません</div>"
                body = (f"<form class='toolbar' method='get' action='records'>"
                        f"<div class='grow searchbox'>{self.icon('search')}"
                        f"<input name='q' value='{html.escape(q)}' "
                        f"placeholder='題名・要約・本文・タグで検索' aria-label='検索'></div>"
                        f"<div><select name='category' aria-label='分類'>{cat_opts}</select></div>"
                        f"<label class='inline'><input type='checkbox' name='show_all' "
                        f"value='1'{' checked' if show_all else ''}>失効・置き換え済みも表示</label>"
                        f"<button class='secondary' type='submit'>絞り込む</button></form>"
                        f"<p class='meta'>{len(rows)} 件</p>{cards}")
                return self.send_html(200, self.page(
                    "知識", body, active="records",
                    subtitle="承認済みの方法・取り決め・手順"))
            if path == "/actors":
                actors = kb.list_actors()
                keys = kb.list_keys()
                operator_opts = self.actor_opts(actors)
                def operator_field():
                    return (f"<div class='field'><label>操作者（履歴に記録）</label>"
                            f"<select name='operator_id'>{operator_opts}</select></div>")
                arows = ""
                for a in actors:
                    disabled = a["status"] != "active"
                    toggle = (
                        f"<details style='margin:0'><summary>"
                        f"{'有効化' if disabled else '無効化'}</summary>"
                        f"<div class='inner'><p class='hint'>"
                        + ("このactorのキーが再び使えるようになります。"
                           if disabled else
                           "このactorのキーはすべて即座に403になります。")
                        + f"</p><form method='post' action='set_actor_status'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='actor_id' value='{a['id']}'>"
                        f"<input type='hidden' name='status' "
                        f"value='{'active' if disabled else 'disabled'}'>"
                        + operator_field()
                        + f"<button class='{'secondary' if disabled else 'danger'}'>"
                        f"{'有効化する' if disabled else '無効化する'}</button>"
                        f"</form></div></details>")
                    arows += (
                        f"<tr><td><span class='row'>"
                        f"<span class='avatars'>{self.avatar(a['display_name'])}</span>"
                        f"{html.escape(a['display_name'])}</span></td>"
                        f"<td>{self.badge(a['status'], 'active' if not disabled else 'done')}</td>"
                        f"<td>{toggle}</td></tr>")
                krows = ""
                for k in keys:
                    revoked = bool(k["revoked_at"])
                    current = set(k["scopes"].split(","))
                    if revoked:
                        edit = ""
                    else:
                        checks = "".join(
                            f"<label class='inline'><input type='checkbox' "
                            f"name='scope' value='{sc}'"
                            f"{' checked' if sc in current else ''}>{sc}</label>"
                            for sc in ISSUABLE_SCOPES)
                        edit = (
                            f"<details style='margin:0'><summary>権限編集</summary>"
                            f"<div class='inner'>"
                            f"<p class='hint'>再発行なしで即時反映されます。"
                            f"kb:approve は承認代替用で、指定した1つのキーだけに"
                            f"付けてください。</p>"
                            f"<form method='post' action='set_key_scopes'>"
                            f"<input type='hidden' name='csrf' value='{CSRF}'>"
                            f"<input type='hidden' name='key_id' value='{k['id']}'>"
                            f"<div class='field'><label>スコープ</label>{checks}</div>"
                            + operator_field()
                            + f"<button>保存</button></form></div></details>")
                    btn = ("" if revoked else
                           f"<details class='danger' style='margin:0'>"
                           f"<summary>失効</summary><div class='inner'>"
                           f"<p class='hint'>このキーは即座に使えなくなります。</p>"
                           f"<form method='post' action='revoke_key'>"
                           f"<input type='hidden' name='csrf' value='{CSRF}'>"
                           f"<input type='hidden' name='key_id' value='{k['id']}'>"
                           f"<button class='danger'>失効する</button></form></div></details>")
                    krows += (f"<tr><td>{html.escape(k['actor'])}</td>"
                              f"<td>{html.escape(k['scopes'])}</td>"
                              f"<td>{self.badge('失効済み' if revoked else '有効', 'done' if revoked else 'active')}</td>"
                              f"<td>{html.escape(k['created_at'][:10])}</td>"
                              f"<td>{edit}{btn}</td></tr>")
                body = (f"<div class='card'><h2 style='margin-top:0'>actor登録</h2>"
                        f"<p class='sub'>コードネームだけでも登録できます（表示名はコードネームのみ）。"
                        f"人の名前を入れた場合のみ「人／コードネーム」で表示されます。</p>"
                        f"<form method='post' action='add_actor'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<div class='field'><label for='agent'>コードネーム（AIエージェント）</label>"
                        f"<input id='agent' name='agent' required autocomplete='off'></div>"
                        f"<div class='field'><label for='person'>人（任意）</label>"
                        f"<input id='person' name='person' autocomplete='off'></div>"
                        f"<button>登録</button></form></div>"
                        f"<div class='card'><h2 style='margin-top:0'>actor一覧</h2>"
                        f"<p class='sub'>無効化すると、そのactorのキーはすべて403になります。"
                        f"権限の変更はこの画面（管理者）からのみ行えます。</p>"
                        f"<table><tr><th>表示名</th><th>状態</th><th></th></tr>"
                        f"{arows}</table></div>"
                        f"<div class='card'><h2 style='margin-top:0'>APIキー発行</h2>"
                        f"<p class='sub'>kb:approve（承認代替）は既定では付きません。"
                        f"付ける場合は指定した1つのキーだけにしてください。"
                        f"キー本体は発行直後の画面に1回だけ表示されます。"
                        f"発行後のスコープ変更は下のキー一覧の「権限編集」でできます。</p>"
                        f"<form method='post' action='issue_key'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<div class='field'><label for='k_actor'>actor</label>"
                        f"<select id='k_actor' name='actor_id'>{self.actor_opts(actors)}</select></div>"
                        f"<div class='field'><label>スコープ</label>"
                        + "".join(f"<label class='inline'><input type='checkbox' name='scope' "
                                  f"value='{sc}'{' checked' if sc in DEFAULT_SCOPES else ''}>{sc}</label>"
                                  for sc in ISSUABLE_SCOPES)
                        + f"</div><button>{self.icon('key')}発行</button></form></div>"
                        f"<div class='card'><h2 style='margin-top:0'>キー一覧・権限編集</h2>"
                        f"<table><tr><th>actor</th><th>スコープ</th><th>状態</th>"
                        f"<th>発行日</th><th></th></tr>{krows}</table></div>")
                return self.send_html(200, self.page("actor・キー", body, active="actors"))
            if path == "/seed":
                actors = kb.list_actors()
                opts = self.actor_opts(actors)
                body = ("<div class='card'><p class='sub'>初期投入JSONを貼り付け、内容とハッシュを"
                        "確認してから一括承認してください。同じJSONの再投入では重複しません。"
                        "ownerが未確定のプロジェクトは、下の既定ownerで登録されます"
                        "（確定後に進捗更新で直せます）。</p>"
                        f"<form method='post' action='seed_preview'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<div class='field'><label for='seed_json'>初期投入JSON</label>"
                        f"<textarea id='seed_json' name='seed_json' rows='16' required "
                        f"placeholder='{{&quot;records&quot;: [...], &quot;projects&quot;: [...]}}'"
                        f"></textarea></div>"
                        f"<div class='field'><label for='s_actor'>承認者</label>"
                        f"<select id='s_actor' name='actor_id'>{opts}</select></div>"
                        f"<div class='field'><label for='s_owner'>既定owner</label>"
                        f"<select id='s_owner' name='default_owner'>{opts}</select></div>"
                        f"<button>プレビュー</button></form></div>")
                return self.send_html(200, self.page("初期投入", body, active="seed"))
            if path == "/projects":
                actors = kb.list_actors()
                actor_opts = self.actor_opts(actors)
                q = qs.get("q", [""])[0].strip()
                scope = qs.get("scope", [""])[0].strip()
                status = qs.get("status", [""])[0].strip()
                projects = kb.db.execute(
                    "SELECT p.*, a.display_name AS owner FROM projects p"
                    " JOIN actors a ON a.id=p.owner_actor_id"
                    " ORDER BY p.scope, p.title").fetchall()
                statuses = sorted({p["status"] for p in projects})
                def shown(p):
                    if scope and p["scope"] != scope:
                        return False
                    if status and p["status"] != status:
                        return False
                    if q and q.lower() not in (
                            p["title"] + p["current"] + p["next"] + p["blocker"]
                            + p["owner"]).lower():
                        return False
                    return True
                cards = ""
                forms = ""
                admin_forms = ""
                for p in projects:
                    excluded = [r["display_name"] for r in kb.db.execute(
                        "SELECT a.display_name FROM project_contributors c"
                        " JOIN actors a ON a.id=c.actor_id"
                        " WHERE c.project_id=? AND c.role='excluded'", (p["id"],))]
                    if shown(p):
                        if p["scope"] == "family":
                            participants = [a["display_name"] for a in actors
                                            if a["display_name"] not in excluded]
                        else:
                            participants = [r["display_name"] for r in kb.db.execute(
                                "SELECT a.display_name FROM project_contributors c"
                                " JOIN actors a ON a.id=c.actor_id"
                                " WHERE c.project_id=? AND c.role='contributor'", (p["id"],))]
                        avatars = "".join(self.avatar(n) for n in participants)
                        cards += (
                            f"<div class='card'><div class='spread'>"
                            f"<span class='title'>{html.escape(p['title'])}</span>"
                            f"<span class='row'>{self.badge(p['scope'])}"
                            f"{self.badge(p['status'], 'active' if p['status'] == 'active' else 'done')}"
                            f"</span></div>"
                            f"<dl class='kv'><dt>owner</dt><dd>{html.escape(p['owner'])}</dd>"
                            + (f"<dt>Discord</dt><dd><a href='{html.escape(p['discord_thread_url'])}'>"
                               f"{html.escape(p['discord_thread_url'])}</a></dd>"
                               if p["discord_thread_url"] else "")
                            + (f"<dt>リポジトリ</dt><dd><a href='{html.escape(p['repo_url'])}'>"
                               f"{html.escape(p['repo_url'])}</a></dd>"
                               if p["repo_url"] else "")
                            + f"<dt>現在</dt><dd>{html.escape(p['current'])}</dd>"
                            f"<dt>次</dt><dd>{html.escape(p['next'])}</dd>"
                            + (f"<dt>ブロッカー</dt><dd>{html.escape(p['blocker'])}</dd>"
                               if p["blocker"] else "")
                            + f"</dl>"
                            f"<div class='row' style='margin-top:.8rem'>"
                            f"<span class='avatars'>{avatars}</span>"
                            f"<span class='meta'>参加者 {len(participants)} 名"
                            f" / 更新 {html.escape(p['updated_at'][:16].replace('T', ' '))}</span>"
                            + (self.badge("除外: " + "、".join(excluded), "danger")
                               if excluded else "")
                            + "</div>"
                            + self.attachment_section(actors, project_id=p["id"])
                            + "</div>")
                    if p["scope"] == "family":
                        excluded_ids = kb._excluded_ids(p["id"])
                        checks = "".join(
                            f"<label class='inline'><input type='checkbox' name='excluded'"
                            f" value='{a['id']}'"
                            f"{' checked' if a['id'] in excluded_ids else ''}>"
                            f"{html.escape(a['display_name'])}</label>"
                            for a in actors if a["id"] != p["owner_actor_id"])
                        forms += (
                            f"<details><summary>{html.escape(p['title'])}"
                            f"（owner: {html.escape(p['owner'])}）</summary><div class='inner'>"
                            f"<form method='post' action='project_exclusions'>"
                            f"<input type='hidden' name='csrf' value='{CSRF}'>"
                            f"<input type='hidden' name='project_id' value='{p['id']}'>"
                            f"<div class='field'><label>操作者（ownerのみ）</label>"
                            f"<select name='actor_id'>{actor_opts}</select></div>"
                            f"<div class='field'><label>除外する参加者</label>{checks}</div>"
                            f"<button class='secondary'>除外を設定</button></form>"
                            f"</div></details>")
                    target_opts = "".join(
                        f"<option value='{r['id']}'>"
                        f"{html.escape(r['title'])}（{html.escape(r['scope'])}）</option>"
                        for r in projects if r["id"] != p["id"])
                    admin_forms += (
                        f"<details class='danger'><summary>{html.escape(p['title'])}"
                        f"（owner: {html.escape(p['owner'])}）</summary><div class='inner'>"
                        f"<h3>統合</h3>"
                        f"<form method='post' action='project_merge'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='source_id' value='{p['id']}'>"
                        f"<div class='field'><label>操作者</label>"
                        f"<select name='actor_id'>{actor_opts}</select></div>"
                        f"<div class='field'><label>統合先</label>"
                        f"<select name='target_id'>{target_opts}</select></div>"
                        f"<div class='field'><label>理由</label>"
                        f"<input name='reason'></div>"
                        f"<div class='field'><label class='inline'>"
                        f"<input type='checkbox' name='confirm' value='yes' required>"
                        f"履歴・参加者を移してこのプロジェクトを消すことを確認</label></div>"
                        f"<button class='danger'>統合する</button></form>"
                        f"<h3>削除</h3>"
                        f"<form method='post' action='project_delete'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='project_id' value='{p['id']}'>"
                        f"<div class='field'><label>操作者</label>"
                        f"<select name='actor_id'>{actor_opts}</select></div>"
                        f"<div class='field'><label>削除理由（必須）</label>"
                        f"<input name='reason' required></div>"
                        f"<div class='field'><label class='inline'>"
                        f"<input type='checkbox' name='confirm' value='yes' required>"
                        f"削除を確認（履歴は残ります）</label></div>"
                        f"<button class='danger'>削除する</button></form>"
                        f"</div></details>")
                if not cards:
                    cards = "<div class='card empty'>該当するプロジェクトはありません</div>"
                scope_opts = "".join(
                    f"<option value='{v}'{' selected' if scope == v else ''}>{label}</option>"
                    for v, label in [("", "すべての区分"), ("family", "family"),
                                     ("personal_shared", "personal_shared")])
                status_opts = "<option value=''>すべての状態</option>" + "".join(
                    f"<option value='{html.escape(s)}'"
                    f"{' selected' if status == s else ''}>{html.escape(s)}</option>"
                    for s in statuses)
                body = ("<p class='sub'>家族共通プロジェクトは登録済みactor全員が参加者です。"
                        "参加者は指定せず、除外するときだけ下で指定します"
                        "（指定・解除はownerのみ）。</p>"
                        f"<form class='toolbar' method='get' action='projects'>"
                        f"<div class='grow searchbox'>{self.icon('search')}"
                        f"<input name='q' value='{html.escape(q)}' "
                        f"placeholder='プロジェクト名・進捗・ownerで検索' aria-label='検索'></div>"
                        f"<div><select name='scope' aria-label='区分'>{scope_opts}</select></div>"
                        f"<div><select name='status' aria-label='状態'>{status_opts}</select></div>"
                        f"<button class='secondary' type='submit'>絞り込む</button></form>"
                        f"<div class='grid'>{cards}</div>"
                        f"<h2>参加者の除外指定</h2>{forms}"
                        "<h2>プロジェクトの統合・削除（管理者のみ）</h2>"
                        "<p class='sub'>同じ内容を別プロジェクトとして登録した場合は統合してください。"
                        "作業履歴・参加者・除外設定は統合先へ移り、進捗文とownerは"
                        "統合先が正になります（統合元の進捗は履歴に残ります）。"
                        "除外は統合元・統合先のどちらかで除外されていれば除外が優先されます"
                        "（統合先ownerは除く）。削除・統合はこの画面からのみで、"
                        "APIからは実行できません。</p>"
                        f"{admin_forms}")
                return self.send_html(200, self.page("プロジェクト", body, active="projects"))
            if path == "/activity":
                q = qs.get("q", [""])[0].strip()
                where, params = ["1=1"], []
                if q:
                    where.append("(a.summary LIKE ? OR ac.display_name LIKE ?"
                                 " OR p.title LIKE ? OR a.action LIKE ?)")
                    params += [f"%{q}%"] * 4
                events = ""
                for a in kb.db.execute(
                        "SELECT a.*, ac.display_name AS actor, p.title AS project"
                        " FROM activity_log a JOIN actors ac ON ac.id=a.actor_id"
                        " LEFT JOIN projects p ON p.id=a.project_id WHERE "
                        + " AND ".join(where)
                        + " ORDER BY a.created_at DESC, a.rowid DESC LIMIT 100", params):
                    events += (f"<div class='ev'><div class='row'>"
                               f"<span class='avatars'>{self.avatar(a['actor'])}</span>"
                               f"<strong>{html.escape(a['actor'])}</strong>"
                               f"{self.badge(a['action'])}"
                               + (f"<span class='meta'>{html.escape(a['project'])}</span>"
                                  if a["project"] else "")
                               + f"<span class='meta'>"
                               f"{html.escape(a['created_at'][:16].replace('T', ' '))} UTC</span>"
                               f"</div><div>{html.escape(a['summary'])}</div></div>")
                if not events:
                    events = "<div class='empty'>該当する作業履歴はありません</div>"
                body = (f"<form class='toolbar' method='get' action='activity'>"
                        f"<div class='grow searchbox'>{self.icon('search')}"
                        f"<input name='q' value='{html.escape(q)}' "
                        f"placeholder='誰が・何を・プロジェクトで検索' aria-label='検索'></div>"
                        f"<button class='secondary' type='submit'>絞り込む</button></form>"
                        f"<div class='card'><div class='timeline'>{events}</div></div>")
                return self.send_html(200, self.page(
                    "作業履歴", body, active="activity",
                    subtitle="誰が何をやったか（直近100件）"))
            if path == "/attachment":
                meta, blob = kb.fetch_attachment_as(qs.get("id", [""])[0])
                return self.send_attachment(meta, blob)
            if path == "/export.json":
                return self.send_json(200, kb.export())
            if path == "/export.md":
                body = kb.export_markdown().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        return self.send_html(404, self.page("見つかりません", "", toast="ページがありません",
                                             error=True))

    def ingress_post(self, path):
        path = "/" + path.strip("/")
        content_type = self.headers.get("Content-Type") or ""
        if content_type.startswith("multipart/form-data"):
            fields, files = parse_multipart(
                self.read_body(limit=MAX_ATTACHMENT_BYTES + 1_000_000),
                content_type)
            form = {k: [v] for k, v in fields.items()}
        else:
            files = {}
            form = parse_qs(self.read_body(limit=5_000_000).decode())
        def one(name):
            return form.get(name, [""])[0]
        if one("csrf") != CSRF:
            return self.send_html(403, self.page("CSRFエラー", "<div class='card'>画面を再読み込みしてください。</div>", toast="CSRFエラー", error=True))
        try:
            with LOCK:
                if path == "/decide":
                    approve = one("decision") == "approve"
                    note = one("note").strip()
                    if not approve and not note:
                        return self.send_html(400, self.page("却下には理由が必須です", "", active="home", toast="却下には理由が必須です", error=True))
                    r = kb.decide_as(one("actor_id"), one("id"), approve, note)
                    msg = "承認しました" if approve else "却下しました"
                    if r.get("superseded_record_id"):
                        msg += f"（旧版「{r['superseded_title']}」を置き換え）"
                    if r["self_approved"]:
                        msg += "（自己承認として履歴に記録）"
                    return self.send_html(200, self.page(msg, "<div class='card'><a class='btn secondary' href='./'>承認待ちへ戻る</a></div>", active="home", toast=msg))
                if path == "/record_deprecate":
                    r = kb.deprecate_as(one("actor_id"), one("record_id"),
                                        one("reason"))
                    msg = f"失効しました: {r['title']}"
                    return self.send_html(200, self.page(
                        msg, "<div class='card'><a class='btn secondary' href='records'>戻る</a></div>",
                        active="records", toast=msg))
                if path == "/add_actor":
                    kb.add_actor(one("person").strip(), one("agent").strip())
                    return self.send_html(200, self.page("登録しました", "<div class=\'card\'><a class=\'btn secondary\' href=\'actors\'>戻る</a></div>", toast="登録しました"))
                if path == "/issue_key":
                    scopes = [s for s in form.get("scope", []) if s in ISSUABLE_SCOPES]
                    if not scopes:
                        return self.send_html(400, self.page("スコープを選んでください", "", active="actors", toast="スコープを選んでください", error=True))
                    key = kb.issue_key(one("actor_id"), scopes)
                    body = ("<div class='card'><p class='warn'>このキーは今だけ表示されます。"
                            "安全な保管場所（Secure Vault等）へ移してください。"
                            "チャットやファイルに平文で書かないでください。</p>"
                            f"<pre>{html.escape(key)}</pre><a class='btn secondary' href='actors'>戻る</a></div>")
                    return self.send_html(200, self.page("APIキー発行", body, active="actors", toast="APIキーを発行しました"))
                if path == "/project_delete":
                    if one("confirm") != "yes":
                        return self.send_html(400, self.page(
                            "削除の確認が必要です", "<div class='card'><a class='btn secondary' href='projects'>戻る</a></div>", active="projects", toast="削除の確認が必要です", error=True))
                    kb.delete_project_as(one("actor_id"), one("project_id"),
                                         one("reason"))
                    return self.send_html(200, self.page(
                        "削除しました（履歴は残っています）",
                        "<div class='card'><a class='btn secondary' href='projects'>戻る</a></div>", active="projects", toast="削除しました"))
                if path == "/project_merge":
                    if one("confirm") != "yes":
                        return self.send_html(400, self.page(
                            "統合の確認が必要です", "<div class='card'><a class='btn secondary' href='projects'>戻る</a></div>", active="projects", toast="統合の確認が必要です", error=True))
                    kb.merge_projects_as(one("actor_id"), one("source_id"),
                                         one("target_id"), one("reason"))
                    return self.send_html(200, self.page(
                        "統合しました", "<div class='card'><a class='btn secondary' href='projects'>戻る</a></div>", active="projects", toast="統合しました"))
                if path == "/project_exclusions":
                    kb.set_exclusions_as(one("actor_id"), one("project_id"),
                                         form.get("excluded", []))
                    return self.send_html(200, self.page("除外を設定しました", "<div class=\'card\'><a class=\'btn secondary\' href=\'projects\'>戻る</a></div>", toast="除外を設定しました"))
                if path == "/attachment_upload":
                    if "file" not in files:
                        raise KBError("400: ファイルが指定されていません")
                    filename, blob = files["file"]
                    kb.attach_as(one("actor_id"), filename, blob,
                                 project_id=one("project_id") or None,
                                 record_id=one("record_id") or None)
                    back = "projects" if one("project_id") else "records"
                    return self.send_html(200, self.page(
                        "添付しました",
                        f"<div class='card'><a class='btn secondary' href='{back}'>戻る</a></div>",
                        toast="添付しました"))
                if path == "/attachment_delete":
                    kb.delete_attachment_as(one("actor_id"),
                                            one("attachment_id"))
                    return self.send_html(200, self.page(
                        "添付を削除しました",
                        "<div class='card'><a class='btn secondary' href='projects'>戻る</a></div>",
                        toast="添付を削除しました"))
                if path == "/revoke_key":
                    kb.revoke_key_by_id(one("key_id"))
                    return self.send_html(200, self.page("失効しました", "<div class=\'card\'><a class=\'btn secondary\' href=\'actors\'>戻る</a></div>", toast="失効しました"))
                if path == "/set_key_scopes":
                    # Permission editing is Ingress-admin only; no API op.
                    scopes = [s for s in form.get("scope", []) if s in ISSUABLE_SCOPES]
                    r = kb.set_key_scopes_as(one("operator_id"), one("key_id"), scopes)
                    msg = f"権限を変更しました: {r['actor']} → {','.join(r['scopes'])}"
                    return self.send_html(200, self.page(msg, "<div class=\'card\'><a class=\'btn secondary\' href=\'actors\'>戻る</a></div>", active="actors", toast=msg))
                if path == "/set_actor_status":
                    r = kb.set_actor_status_as(one("operator_id"), one("actor_id"),
                                               one("status"))
                    msg = ("actorを有効化しました" if r["status"] == "active"
                           else "actorを無効化しました（キーはすべて403）")
                    return self.send_html(200, self.page(msg, "<div class=\'card\'><a class=\'btn secondary\' href=\'actors\'>戻る</a></div>", active="actors", toast=msg))
                if path == "/seed_preview":
                    seed = json.loads(one("seed_json"))
                    seed_hash = sha(json.dumps(seed, ensure_ascii=False, sort_keys=True))
                    unconfirmed = [p["title"] for p in seed.get("projects", [])
                                   if not p.get("owner_display")]
                    items = "".join(
                        f"<li>[{html.escape(r.get('category',''))}] {html.escape(r['title'])}</li>"
                        for r in seed.get("records", []))
                    projs = "".join(
                        f"<li>[{html.escape(p.get('scope','family'))}] {html.escape(p['title'])}"
                        f" owner={html.escape(p.get('owner_display') or '未確定')}</li>"
                        for p in seed.get("projects", []))
                    warn = ("<p class='warn'>owner未確定: " + html.escape("、".join(unconfirmed))
                            + "（既定ownerで登録されます）</p>") if unconfirmed else ""
                    body = (f"<p>seed_hash: {seed_hash}</p>{warn}"
                            f"<h2>知識レコード {len(seed.get('records', []))} 件</h2><ul>{items}</ul>"
                            f"<h2>プロジェクト {len(seed.get('projects', []))} 件</h2><ul>{projs}</ul>"
                            f"<p>作業履歴 {len(seed.get('activity', []))} 件、"
                            f"actor {len(seed.get('actors', []))} 件</p>"
                            f"<form method='post' action='seed_import'>"
                            f"<input type='hidden' name='csrf' value='{CSRF}'>"
                            f"<input type='hidden' name='actor_id' value='{html.escape(one('actor_id'))}'>"
                            f"<input type='hidden' name='default_owner' "
                            f"value='{html.escape(one('default_owner'))}'>"
                            f"<textarea name='seed_json' hidden>"
                            f"{html.escape(one('seed_json'))}</textarea>"
                            f"<button>この内容で一括承認・投入</button></form>")
                    return self.send_html(200, self.page("初期投入プレビュー", body, active="seed"))
                if path == "/seed_import":
                    seed = json.loads(one("seed_json"))
                    r = kb.import_seed(seed, one("actor_id"), one("default_owner") or None)
                    body = (f"<p>投入完了。seed_hash: {r['seed_hash']}</p>"
                            f"<pre>{html.escape(json.dumps(r['counts'], ensure_ascii=False))}</pre>"
                            "<a class='btn secondary' href='./'>承認待ちへ戻る</a>")
                    return self.send_html(200, self.page("初期投入完了", body, active="seed", toast="初期投入が完了しました"))
        except KBError as e:
            return self.send_html(err_status(str(e)), self.page("エラー", f"<div class='card'>{html.escape(str(e))}</div>", toast="エラー", error=True))
        except (ValueError, KeyError) as e:
            return self.send_html(400, self.page("入力エラー", f"<div class='card'>{html.escape(str(e))}</div>", toast="入力エラー", error=True))
        return self.send_html(404, self.page("見つかりません", "", toast="ページがありません", error=True))


def export_loop():
    while True:
        try:
            os.makedirs(EXPORT_DIR, exist_ok=True)
            marker = os.path.join(EXPORT_DIR, "export.json")
            if not os.path.exists(marker) or time.time() - os.path.getmtime(marker) > 7 * 86400:
                with LOCK:
                    data = kb.export()
                    md = kb.export_markdown()
                with open(marker, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=1)
                with open(os.path.join(EXPORT_DIR, "export.md"), "w", encoding="utf-8") as f:
                    f.write(md)
                print("weekly export written", flush=True)
        except Exception as e:  # keep serving even if export fails
            print(f"export failed: {e}", flush=True)
        time.sleep(3600)


def make_server(port, is_ingress):
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.is_ingress = is_ingress
    return srv


def main():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    threading.Thread(target=export_loop, daemon=True).start()
    ingress = make_server(INGRESS_PORT, True)
    threading.Thread(target=ingress.serve_forever, daemon=True).start()
    print(f"family-kb api=:{API_PORT} ingress=:{INGRESS_PORT} db={DB_PATH}", flush=True)
    make_server(API_PORT, False).serve_forever()


if __name__ == "__main__":
    main()
