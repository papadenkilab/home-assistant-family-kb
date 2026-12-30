#!/usr/bin/env python3
"""Family knowledge DB add-on server.

Two listeners:
- API (default 8768): JSON over HTTP, Bearer API key per agent.
  Scopes kb:read / kb:propose / kb:report. Approval is NOT available here;
  no kb:approve key is ever issued.
- Ingress UI (default 8099, not published): human approval screen reached
  only through Home Assistant Ingress (HA login). Actor registration,
  API key issue/revoke, proposal approve/reject, initial seed bulk import.

Sync endpoints return 501 until the replica phase.
Standard library only.
"""
import html
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from kb import KB, KBError, sha

DB_PATH = os.environ.get("KB_DB_PATH", "/data/family-kb.db")
API_PORT = int(os.environ.get("KB_API_PORT", "8768"))
INGRESS_PORT = int(os.environ.get("KB_INGRESS_PORT", "8099"))
EXPORT_DIR = os.environ.get("KB_EXPORT_DIR", "/data/export")
ISSUABLE_SCOPES = ["kb:read", "kb:propose", "kb:report"]

kb = KB(DB_PATH)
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


class Handler(BaseHTTPRequestHandler):
    server_version = "FamilyKB/1.0.4"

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
                                 min(int(data.get("limit", 20)), 50))
            if op == "kb_get":
                return kb.get_record(key, data["id"])
            if op == "kb_list_recent":
                return kb.list_recent(key, data.get("since"),
                                      min(int(data.get("limit", 20)), 50))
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
                    idempotency_key=data["idempotency_key"])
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
                    excluded_actors=data.get("excluded_actors"))
            if op == "kb_activity_add":
                if not data.get("idempotency_key"):
                    raise KBError("400: idempotency_key が必須です")
                return kb.activity_add(
                    key, data.get("action", ""), data.get("summary", ""),
                    project_id=data.get("project_id"),
                    evidence_url=data.get("evidence_url"),
                    idempotency_key=data["idempotency_key"])
            if op in ("kb_project_delete", "kb_project_merge"):
                raise KBError("403: プロジェクトの削除・統合はHA Ingress画面からのみ"
                              "行えます")
            if op in ("kb_proposals_pending", "kb_approve", "kb_reject"):
                raise KBError("403: 承認はHA Ingress画面からのみ行えます。"
                              "承認用APIキーは発行されません")
            if op.startswith("kb_sync_"):
                raise KBError("501: 同期APIは副ノード実装フェーズまで未実装です")
            raise KBError(f"404: 不明な操作 {op}")

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if self.server.is_ingress:
                return self.ingress_post(path)
            if path.startswith("/api/"):
                data = json.loads(self.read_body() or b"{}")
                return self.send_json(200, self.api(path[5:], data))
            self.send_json(404, {"error": "not found"})
        except KBError as e:
            msg = str(e)
            self.send_json(err_status(msg), {"error": msg})
        except (ValueError, KeyError) as e:
            self.send_json(400, {"error": f"400: 入力が不正です ({e})"})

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
    def page(self, title, body):
        return (f"<!DOCTYPE html><html lang='ja'><head><meta charset='utf-8'>"
                f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
                f"<title>{html.escape(title)}</title><style>"
                "body{font-family:sans-serif;margin:1em;max-width:60em}"
                "pre{white-space:pre-wrap;background:#f4f4f4;padding:.7em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3em .6em}"
                ".warn{color:#b00;font-weight:bold}nav a{margin-right:1em}"
                "</style></head><body><nav>"
                "<a href='./'>承認待ち</a><a href='actors'>actor・キー</a>"
                "<a href='seed'>初期投入</a><a href='projects'>プロジェクト</a>"
                "<a href='activity'>作業履歴</a><a href='export.json'>JSONエクスポート</a>"
                f"</nav><h1>{html.escape(title)}</h1>{body}</body></html>")

    def ingress_get(self, path, qs):
        # Ingress strips its prefix; paths arrive relative to the app root.
        path = "/" + path.strip("/")
        with LOCK:
            if path in ("/", ""):
                pend = kb.pending_proposals()
                rows = "".join(
                    f"<tr><td>{html.escape(p['created_at'][:10])}</td>"
                    f"<td>{html.escape(p['proposer'])}</td>"
                    f"<td><a href='proposal?id={p['id']}'>"
                    f"{html.escape(p['title'] or p['record_id'] or '')}</a></td>"
                    f"<td>{html.escape(p['category'] or '')}</td></tr>" for p in pend)
                stale = kb.stale_projects()
                stale_html = ""
                if stale:
                    stale_html = ("<h2>14日以上更新のない家族共通PJ（要確認）</h2><ul>"
                                  + "".join(f"<li>{html.escape(s['title'])}"
                                            f"（{html.escape(s['owner'])}、"
                                            f"{html.escape(s['updated_at'][:10])}）</li>"
                                            for s in stale) + "</ul>")
                body = (f"<p>承認待ち {len(pend)} 件</p>"
                        f"<table><tr><th>日付</th><th>提案者</th><th>題名</th><th>分類</th></tr>"
                        f"{rows}</table>{stale_html}")
                return self.send_html(200, self.page("承認待ち", body))
            if path == "/proposal":
                p = kb.get_proposal(qs.get("id", [""])[0])
                if not p:
                    return self.send_html(404, self.page("見つかりません", ""))
                actors = kb.list_actors()
                opts = "".join(f"<option value='{a['id']}'>{html.escape(a['display_name'])}</option>"
                               for a in actors)
                warn = ""
                from kb import SECRET_RE
                if SECRET_RE.search(p["body_md"]):
                    warn = "<p class='warn'>キーらしき文字列が含まれています。最終確認してください。</p>"
                body = (f"<p>提案者: {html.escape(p['proposer'])} / 分類: "
                        f"{html.escape(p['category'] or '')} / 状態: {html.escape(p['status'])}</p>"
                        f"<p>要約: {html.escape(p['summary_1line'] or '')}</p>"
                        f"<p>理由: {html.escape(p['reason'])}</p>{warn}"
                        f"<pre>{html.escape(p['body_md'])}</pre>"
                        f"<form method='post' action='decide'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='id' value='{p['id']}'>"
                        f"<label>承認者 <select name='actor_id'>{opts}</select></label> "
                        f"<label>決定理由 <input name='note' size='40'></label> "
                        f"<button name='decision' value='approve'>承認</button> "
                        f"<button name='decision' value='reject'>却下（理由必須）</button></form>")
                return self.send_html(200, self.page(p["title"] or "提案", body))
            if path == "/actors":
                actors = kb.list_actors()
                keys = kb.list_keys()
                arows = "".join(f"<tr><td>{html.escape(a['display_name'])}</td>"
                                f"<td>{html.escape(a['status'])}</td></tr>" for a in actors)
                opts = "".join(f"<option value='{a['id']}'>{html.escape(a['display_name'])}</option>"
                               for a in actors)
                krows = ""
                for k in keys:
                    state = "失効済み" if k["revoked_at"] else "有効"
                    btn = ("" if k["revoked_at"] else
                           f"<form method='post' action='revoke_key'>"
                           f"<input type='hidden' name='csrf' value='{CSRF}'>"
                           f"<input type='hidden' name='key_id' value='{k['id']}'>"
                           f"<button>失効</button></form>")
                    krows += (f"<tr><td>{html.escape(k['actor'])}</td>"
                              f"<td>{html.escape(k['scopes'])}</td><td>{state}</td>"
                              f"<td>{html.escape(k['created_at'][:10])}</td><td>{btn}</td></tr>")
                body = (f"<h2>actor登録</h2>"
                        f"<p>コードネームだけでも登録できます（表示名はコードネームのみ）。"
                        f"人の名前を入れた場合のみ「人／コードネーム」で表示されます。</p>"
                        f"<form method='post' action='add_actor'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<label>コードネーム（AIエージェント） "
                        f"<input name='agent' required></label> "
                        f"<label>人（任意） <input name='person'></label> "
                        f"<button>登録</button></form>"
                        f"<table><tr><th>表示名</th><th>状態</th></tr>{arows}</table>"
                        f"<h2>APIキー発行</h2><p>発行できるのは kb:read / kb:propose / "
                        f"kb:report のみです。承認用キーは発行しません。"
                        f"キー本体は発行直後の画面に1回だけ表示されます。</p>"
                        f"<form method='post' action='issue_key'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<label>actor <select name='actor_id'>{opts}</select></label> "
                        + "".join(f"<label><input type='checkbox' name='scope' value='{s}' checked>"
                                  f"{s}</label> " for s in ISSUABLE_SCOPES)
                        + f"<button>発行</button></form>"
                        f"<table><tr><th>actor</th><th>スコープ</th><th>状態</th>"
                        f"<th>発行日</th><th></th></tr>{krows}</table>")
                return self.send_html(200, self.page("actor・キー", body))
            if path == "/seed":
                actors = kb.list_actors()
                opts = "".join(f"<option value='{a['id']}'>{html.escape(a['display_name'])}</option>"
                               for a in actors)
                body = ("<p>初期投入JSONを貼り付け、内容とハッシュを確認してから"
                        "一括承認してください。同じJSONの再投入では重複しません。"
                        "ownerが未確定のプロジェクトは、下の既定ownerで登録されます"
                        "（確定後に進捗更新で直せます）。</p>"
                        f"<form method='post' action='seed_preview'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<textarea name='seed_json' rows='18' cols='90' required></textarea><br>"
                        f"<label>承認者 <select name='actor_id'>{opts}</select></label> "
                        f"<label>既定owner <select name='default_owner'>{opts}</select></label> "
                        f"<button>プレビュー</button></form>")
                return self.send_html(200, self.page("初期投入", body))
            if path == "/projects":
                actors = kb.list_actors()
                actor_opts = "".join(
                    f"<option value='{a['id']}'>{html.escape(a['display_name'])}</option>"
                    for a in actors)
                rows = ""
                forms = ""
                admin_forms = ""
                projects = kb.db.execute(
                    "SELECT p.*, a.display_name AS owner FROM projects p"
                    " JOIN actors a ON a.id=p.owner_actor_id"
                    " ORDER BY p.scope, p.title").fetchall()
                for p in projects:
                    excluded = [r["display_name"] for r in kb.db.execute(
                        "SELECT a.display_name FROM project_contributors c"
                        " JOIN actors a ON a.id=c.actor_id"
                        " WHERE c.project_id=? AND c.role='excluded'", (p["id"],))]
                    rows += (f"<tr><td>{html.escape(p['scope'])}</td>"
                             f"<td>{html.escape(p['title'])}</td>"
                             f"<td>{html.escape(p['owner'])}</td>"
                             f"<td>{html.escape(p['status'])}</td>"
                             f"<td>{html.escape(p['current'])}</td>"
                             f"<td>{html.escape(p['next'])}</td>"
                             f"<td>{html.escape(p['blocker'])}</td>"
                             f"<td>{html.escape('、'.join(excluded) or 'なし')}</td></tr>")
                    if p["scope"] == "family":
                        excluded_ids = kb._excluded_ids(p["id"])
                        checks = "".join(
                            f"<label><input type='checkbox' name='excluded'"
                            f" value='{a['id']}'"
                            f"{' checked' if a['id'] in excluded_ids else ''}>"
                            f"{html.escape(a['display_name'])}</label> "
                            for a in actors if a["id"] != p["owner_actor_id"])
                        forms += (
                            f"<h3>{html.escape(p['title'])}（owner: "
                            f"{html.escape(p['owner'])}）</h3>"
                            f"<form method='post' action='project_exclusions'>"
                            f"<input type='hidden' name='csrf' value='{CSRF}'>"
                            f"<input type='hidden' name='project_id' value='{p['id']}'>"
                            f"<label>操作者（ownerのみ） "
                            f"<select name='actor_id'>{actor_opts}</select></label><br>"
                            f"除外する参加者: {checks}"
                            f"<button>除外を設定</button></form>")
                    target_opts = "".join(
                        f"<option value='{q['id']}'>"
                        f"{html.escape(q['title'])}（{html.escape(q['scope'])}）</option>"
                        for q in projects if q["id"] != p["id"])
                    admin_forms += (
                        f"<h3>{html.escape(p['title'])}（owner: "
                        f"{html.escape(p['owner'])}）</h3>"
                        f"<form method='post' action='project_merge'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='source_id' value='{p['id']}'>"
                        f"<label>操作者 <select name='actor_id'>{actor_opts}</select></label> "
                        f"<label>統合先 <select name='target_id'>{target_opts}</select></label> "
                        f"<label>理由 <input name='reason' size='30'></label> "
                        f"<label><input type='checkbox' name='confirm' value='yes' required>"
                        f"履歴・参加者を移してこのプロジェクトを消すことを確認</label> "
                        f"<button>統合する</button></form>"
                        f"<form method='post' action='project_delete'>"
                        f"<input type='hidden' name='csrf' value='{CSRF}'>"
                        f"<input type='hidden' name='project_id' value='{p['id']}'>"
                        f"<label>操作者 <select name='actor_id'>{actor_opts}</select></label> "
                        f"<label>削除理由（必須） <input name='reason' size='30' required></label> "
                        f"<label><input type='checkbox' name='confirm' value='yes' required>"
                        f"削除を確認（履歴は残ります）</label> "
                        f"<button>削除する</button></form>")
                body = ("<p>家族共通プロジェクトは登録済みactor全員が参加者です。"
                        "参加者は指定せず、除外するときだけここで指定します"
                        "（指定・解除はownerのみ）。</p>"
                        "<table><tr><th>区分</th><th>プロジェクト</th><th>owner</th>"
                        "<th>状態</th><th>現在</th><th>次</th><th>ブロッカー</th>"
                        f"<th>除外</th></tr>{rows}</table>"
                        f"<h2>参加者の除外指定</h2>{forms}"
                        "<h2>プロジェクトの統合・削除（管理者のみ）</h2>"
                        "<p>同じ内容を別プロジェクトとして登録した場合は統合してください。"
                        "作業履歴・参加者・除外設定は統合先へ移り、進捗文とownerは"
                        "統合先が正になります（統合元の進捗は履歴に残ります）。"
                        "除外は統合元・統合先のどちらかで除外されていれば除外が優先されます"
                        "（統合先ownerは除く）。削除・統合はこの画面からのみで、"
                        "APIからは実行できません。</p>"
                        f"{admin_forms}")
                return self.send_html(200, self.page("プロジェクト", body))
            if path == "/activity":
                rows = ""
                for a in kb.db.execute(
                        "SELECT a.*, ac.display_name AS actor, p.title AS project"
                        " FROM activity_log a JOIN actors ac ON ac.id=a.actor_id"
                        " LEFT JOIN projects p ON p.id=a.project_id"
                        " ORDER BY a.created_at DESC, a.rowid DESC LIMIT 100"):
                    rows += (f"<tr><td>{html.escape(a['created_at'][:16])}</td>"
                             f"<td>{html.escape(a['actor'])}</td>"
                             f"<td>{html.escape(a['action'])}</td>"
                             f"<td>{html.escape(a['project'] or '')}</td>"
                             f"<td>{html.escape(a['summary'])}</td></tr>")
                body = ("<table><tr><th>日時(UTC)</th><th>誰が</th><th>種別</th>"
                        f"<th>PJ</th><th>内容</th></tr>{rows}</table>")
                return self.send_html(200, self.page("作業履歴", body))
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
        return self.send_html(404, self.page("見つかりません", ""))

    def ingress_post(self, path):
        path = "/" + path.strip("/")
        form = parse_qs(self.read_body(limit=5_000_000).decode())
        def one(name):
            return form.get(name, [""])[0]
        if one("csrf") != CSRF:
            return self.send_html(403, self.page("CSRFエラー", "画面を再読み込みしてください。"))
        try:
            with LOCK:
                if path == "/decide":
                    approve = one("decision") == "approve"
                    note = one("note").strip()
                    if not approve and not note:
                        return self.send_html(400, self.page("却下には理由が必須です", ""))
                    r = kb.decide_as(one("actor_id"), one("id"), approve, note)
                    msg = "承認しました" if approve else "却下しました"
                    if r["self_approved"]:
                        msg += "（自己承認として履歴に記録）"
                    return self.send_html(200, self.page(msg, "<a href='./'>承認待ちへ戻る</a>"))
                if path == "/add_actor":
                    kb.add_actor(one("person").strip(), one("agent").strip())
                    return self.send_html(200, self.page("登録しました",
                                                         "<a href='actors'>戻る</a>"))
                if path == "/issue_key":
                    scopes = [s for s in form.get("scope", []) if s in ISSUABLE_SCOPES]
                    if not scopes:
                        return self.send_html(400, self.page("スコープを選んでください", ""))
                    key = kb.issue_key(one("actor_id"), scopes)
                    body = ("<p class='warn'>このキーは今だけ表示されます。"
                            "安全な保管場所（Secure Vault等）へ移してください。"
                            "チャットやファイルに平文で書かないでください。</p>"
                            f"<pre>{html.escape(key)}</pre><a href='actors'>戻る</a>")
                    return self.send_html(200, self.page("APIキー発行", body))
                if path == "/project_delete":
                    if one("confirm") != "yes":
                        return self.send_html(400, self.page(
                            "削除の確認が必要です", "<a href='projects'>戻る</a>"))
                    kb.delete_project_as(one("actor_id"), one("project_id"),
                                         one("reason"))
                    return self.send_html(200, self.page(
                        "削除しました（履歴は残っています）",
                        "<a href='projects'>戻る</a>"))
                if path == "/project_merge":
                    if one("confirm") != "yes":
                        return self.send_html(400, self.page(
                            "統合の確認が必要です", "<a href='projects'>戻る</a>"))
                    kb.merge_projects_as(one("actor_id"), one("source_id"),
                                         one("target_id"), one("reason"))
                    return self.send_html(200, self.page(
                        "統合しました", "<a href='projects'>戻る</a>"))
                if path == "/project_exclusions":
                    kb.set_exclusions_as(one("actor_id"), one("project_id"),
                                         form.get("excluded", []))
                    return self.send_html(200, self.page("除外を設定しました",
                                                         "<a href='projects'>戻る</a>"))
                if path == "/revoke_key":
                    kb.revoke_key_by_id(one("key_id"))
                    return self.send_html(200, self.page("失効しました",
                                                         "<a href='actors'>戻る</a>"))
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
                    return self.send_html(200, self.page("初期投入プレビュー", body))
                if path == "/seed_import":
                    seed = json.loads(one("seed_json"))
                    r = kb.import_seed(seed, one("actor_id"), one("default_owner") or None)
                    body = (f"<p>投入完了。seed_hash: {r['seed_hash']}</p>"
                            f"<pre>{html.escape(json.dumps(r['counts'], ensure_ascii=False))}</pre>"
                            "<a href='./'>承認待ちへ戻る</a>")
                    return self.send_html(200, self.page("初期投入完了", body))
        except KBError as e:
            return self.send_html(err_status(str(e)), self.page("エラー", html.escape(str(e))))
        except (ValueError, KeyError) as e:
            return self.send_html(400, self.page("入力エラー", html.escape(str(e))))
        return self.send_html(404, self.page("見つかりません", ""))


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
