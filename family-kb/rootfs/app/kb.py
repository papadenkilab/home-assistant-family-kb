#!/usr/bin/env python3
"""Family knowledge DB core (phase 2, Home Assistant add-on).

Standard library only. SQLite + FTS5 trigram (LIKE fallback for short terms).
Actors are a person/agent pair; a codename-only actor (person label empty
or equal to the agent label) is displayed by its codename alone. The actor
is always resolved server-side from the API key, never from the request body.

Participation is exclusion-based: every registered actor is automatically a
contributor to every family project, and only exclusions are specified
(project_contributors role='excluded', set by the project owner). Project
updates require the owner or a contributor; excluded actors get 403.
"""
import argparse, base64, hashlib, json, mimetypes, os, re, secrets, sqlite3, sys, uuid
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS actors(
  id TEXT PRIMARY KEY, person_label TEXT NOT NULL, agent_label TEXT NOT NULL,
  display_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, scope TEXT NOT NULL,
  owner_actor_id TEXT NOT NULL REFERENCES actors(id), status TEXT NOT NULL,
  current TEXT NOT NULL DEFAULT '', next TEXT NOT NULL DEFAULT '', blocker TEXT NOT NULL DEFAULT '',
  deliverable_url TEXT, deliverable_summary TEXT, discord_thread_url TEXT, repo_url TEXT,
  revision_no INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_by TEXT NOT NULL REFERENCES actors(id), updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS project_contributors(
  project_id TEXT NOT NULL REFERENCES projects(id), actor_id TEXT NOT NULL REFERENCES actors(id),
  role TEXT NOT NULL DEFAULT 'contributor', added_by TEXT NOT NULL, added_at TEXT NOT NULL,
  PRIMARY KEY(project_id, actor_id));
CREATE TABLE IF NOT EXISTS records(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL, project_id TEXT REFERENCES projects(id), current_revision_id TEXT,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  superseded_by TEXT);
CREATE TABLE IF NOT EXISTS revisions(
  id TEXT PRIMARY KEY, record_id TEXT NOT NULL REFERENCES records(id), revision_no INTEGER NOT NULL,
  parent_hash TEXT, content_hash TEXT NOT NULL, body_md TEXT NOT NULL, summary_1line TEXT NOT NULL,
  source_url TEXT, author_actor_id TEXT NOT NULL, approved_by TEXT, approved_at TEXT,
  UNIQUE(record_id, revision_no));
CREATE TABLE IF NOT EXISTS proposals(
  id TEXT PRIMARY KEY, record_id TEXT, project_id TEXT, base_revision_id TEXT,
  title TEXT, category TEXT, tags TEXT, summary_1line TEXT, source_url TEXT,
  body_md TEXT NOT NULL, reason TEXT NOT NULL, proposer_actor_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, decided_at TEXT, decision_note TEXT,
  idempotency_key TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL,
  supersedes_record_id TEXT);
CREATE TABLE IF NOT EXISTS activity_log(
  id TEXT PRIMARY KEY, project_id TEXT, record_id TEXT, actor_id TEXT NOT NULL,
  action TEXT NOT NULL, summary TEXT NOT NULL, evidence_url TEXT,
  idempotency_key TEXT UNIQUE, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS change_log(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT NOT NULL, node_epoch INTEGER NOT NULL DEFAULT 1,
  entity TEXT NOT NULL, entity_id TEXT NOT NULL, operation TEXT NOT NULL,
  payload_json TEXT NOT NULL, schema_version INTEGER NOT NULL DEFAULT 1,
  payload_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys(
  id TEXT PRIMARY KEY, actor_id TEXT NOT NULL, key_hash TEXT NOT NULL, scopes TEXT NOT NULL,
  created_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS attachments(
  id TEXT PRIMARY KEY, project_id TEXT REFERENCES projects(id),
  record_id TEXT REFERENCES records(id), filename TEXT NOT NULL,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL, mime TEXT NOT NULL,
  uploaded_by TEXT NOT NULL REFERENCES actors(id), created_at TEXT NOT NULL,
  CHECK ((project_id IS NULL) != (record_id IS NULL)));
CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
  record_id UNINDEXED, title, summary, body, tags, tokenize='trigram');
"""

SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|[A-Fa-f0-9]{64,}|[A-Za-z0-9+/=_-]{40,})")

# Attachments: small deliverables/documents only (large files stay as
# links). Scripts upload/download them so file content never passes
# through an agent chat. Extension allowlist is the safe side: no
# executables, installers or shell scripts.
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
# Keep in sync with config.yaml version (checked by tests).
ADDON_VERSION = "1.0.10"
# kb:approve is never granted by default: an admin must explicitly check
# it in the Ingress UI (issue or permission edit). It exists so one
# designated agent can substitute for human approval when urgent.
ALL_SCOPES = ("kb:read", "kb:propose", "kb:report", "kb:approve")
ALLOWED_ATTACHMENT_EXTS = {
    ".txt", ".md", ".csv", ".tsv", ".json", ".log", ".py", ".js", ".ts",
    ".css", ".html", ".xml", ".yaml", ".yml", ".toml", ".ini",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
    ".pdf", ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    ".mp3", ".wav", ".ogg", ".mp4", ".webm",
}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def display_name(person, agent):
    """Codename-only actors show just the codename.

    person empty or equal to agent -> agent alone (the codename serves as
    the person's name). A distinct person/agent pair keeps "person／agent".
    """
    person = (person or "").strip()
    agent = (agent or "").strip()
    if not person or person == agent:
        return agent or person
    if not agent:
        return person
    return f"{person}／{agent}"


class KBError(Exception):
    pass


class KB:
    def __init__(self, path, node_id="ha", files_dir=None):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.node_id = node_id
        # Attachment bodies live next to the DB (add-on: /data/files).
        self.files_dir = files_dir or os.path.join(
            os.path.dirname(os.path.abspath(path)), "files")

    def init(self):
        self.db.executescript(SCHEMA)
        # Columns added after the first release: migrate existing DBs.
        for table, col in (("records", "superseded_by"),
                           ("proposals", "supersedes_record_id")):
            cols = [r[1] for r in self.db.execute(
                f"PRAGMA table_info({table})")]
            if col not in cols:
                self.db.execute(
                    f"ALTER TABLE {table} ADD COLUMN {col} TEXT")
        os.makedirs(self.files_dir, exist_ok=True)
        self.db.commit()

    # ---------- 認証 ----------
    def add_actor(self, person, agent, actor_id=None):
        person = (person or "").strip()
        agent = (agent or "").strip()
        if not person and not agent:
            raise KBError("400: コードネーム（AIエージェント名）が必要です")
        # Codename-only registration: the codename is the person's name too.
        person = person or agent
        agent = agent or person
        aid = actor_id or str(uuid.uuid4())
        self.db.execute(
            "INSERT OR IGNORE INTO actors VALUES(?,?,?,?,?,?)",
            (aid, person, agent, display_name(person, agent), "active", now()))
        # Exclusion-based participation: a new actor joins every existing
        # family project (rows with role='excluded' are preserved).
        self._ensure_actor_projects(aid)
        self.db.commit()
        return aid

    @staticmethod
    def _validate_scopes(scopes):
        scopes = list(dict.fromkeys(scopes or []))
        unknown = [s for s in scopes if s not in ALL_SCOPES]
        if unknown:
            raise KBError(f"400: 不明なスコープです: {', '.join(unknown)}")
        if not scopes:
            raise KBError("400: スコープを1つ以上選んでください")
        return scopes

    def issue_key(self, actor_id, scopes):
        scopes = self._validate_scopes(scopes)
        actor = self.db.execute("SELECT id FROM actors WHERE id=?",
                                (actor_id,)).fetchone()
        if not actor:
            raise KBError("400: actorが見つかりません")
        key = "kb_" + secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO api_keys VALUES(?,?,?,?,?,NULL)",
                        (str(uuid.uuid4()), actor_id, sha(key), ",".join(scopes), now()))
        self.db.commit()
        return key  # 本体は発行時のみ返す。DBにはハッシュのみ

    def revoke_key(self, key):
        cur = self.db.execute("UPDATE api_keys SET revoked_at=? WHERE key_hash=? AND revoked_at IS NULL",
                              (now(), sha(key)))
        self.db.commit()
        return cur.rowcount > 0

    def set_key_scopes_as(self, operator_id, key_id, scopes):
        """Change a key's scopes from the Ingress UI (admin operation).

        Takes effect immediately, no re-issue needed. No API key can do
        this; granting kb:approve here is the explicit admin action that
        enables approval substitution for that one key.
        """
        self._require_actor(operator_id)
        scopes = self._validate_scopes(scopes)
        row = self.db.execute(
            "SELECT k.*, a.display_name AS actor FROM api_keys k"
            " JOIN actors a ON a.id=k.actor_id WHERE k.id=?",
            (key_id,)).fetchone()
        if not row:
            raise KBError("キーが見つかりません")
        if row["revoked_at"]:
            raise KBError("400: 失効済みのキーは編集できません")
        old = row["scopes"]
        self.db.execute("UPDATE api_keys SET scopes=? WHERE id=?",
                        (",".join(scopes), key_id))
        self._activity(operator_id, "correct",
                       f"キー権限変更: {row['actor']} {old} → {','.join(scopes)}")
        self._log_change("api_key", key_id, "upsert",
                         {"actor_id": row["actor_id"], "scopes": scopes,
                          "previous_scopes": old.split(",")})
        self.db.commit()
        return {"key_id": key_id, "actor": row["actor"], "scopes": scopes}

    def set_actor_status_as(self, operator_id, actor_id, status):
        """Enable/disable an actor from the Ingress UI (admin operation).

        A disabled actor's keys all return 403 until re-enabled.
        """
        self._require_actor(operator_id)
        if status not in ("active", "disabled"):
            raise KBError("400: status は active / disabled のどちらかです")
        row = self.db.execute("SELECT * FROM actors WHERE id=?",
                              (actor_id,)).fetchone()
        if not row:
            raise KBError("actorが見つかりません")
        if row["status"] == status:
            return {"actor_id": actor_id, "status": status, "changed": False}
        self.db.execute("UPDATE actors SET status=? WHERE id=?",
                        (status, actor_id))
        if status == "active":
            self._ensure_actor_projects(actor_id)
        label = "有効化" if status == "active" else "無効化"
        self._activity(operator_id, "correct",
                       f"actor{label}: {row['display_name']}")
        self._log_change("actor", actor_id, "upsert",
                         {"status": status, "previous_status": row["status"]})
        self.db.commit()
        return {"actor_id": actor_id, "status": status, "changed": True}

    def auth(self, key, scope):
        """actorはキーからサーバー側で確定する。本文のactor指定は受け付けない。"""
        row = self.db.execute(
            "SELECT k.*, a.status AS actor_status FROM api_keys k"
            " JOIN actors a ON a.id=k.actor_id"
            " WHERE k.key_hash=? AND k.revoked_at IS NULL", (sha(key),)).fetchone()
        if not row:
            raise KBError("403: キーが無効または失効しています")
        if row["actor_status"] != "active":
            raise KBError("403: このactorは無効化されています")
        if scope not in row["scopes"].split(","):
            raise KBError(f"403: スコープ {scope} がありません")
        return row["actor_id"]

    # ---------- 内部 ----------
    def _log_change(self, entity, entity_id, operation, payload):
        pj = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        self.db.execute(
            "INSERT INTO change_log(node_id,entity,entity_id,operation,payload_json,payload_hash,created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (self.node_id, entity, entity_id, operation, pj, sha(pj), now()))

    def _activity(self, actor_id, action, summary, project_id=None, record_id=None,
                  evidence_url=None, idempotency_key=None, created_at=None):
        aid = str(uuid.uuid4())
        try:
            self.db.execute(
                "INSERT INTO activity_log VALUES(?,?,?,?,?,?,?,?,?)",
                (aid, project_id, record_id, actor_id, action, summary, evidence_url,
                 idempotency_key, created_at or now()))
        except sqlite3.IntegrityError:
            return None  # idempotency_key重複＝再送。既存を正とする
        self._log_change("activity", aid, "upsert",
                         {"actor_id": actor_id, "action": action, "summary": summary,
                          "project_id": project_id, "record_id": record_id})
        return aid

    def _fts_refresh(self, record_id):
        self.db.execute("DELETE FROM records_fts WHERE record_id=?", (record_id,))
        row = self.db.execute(
            "SELECT r.title, r.tags, v.summary_1line, v.body_md FROM records r"
            " JOIN revisions v ON v.id=r.current_revision_id WHERE r.id=?", (record_id,)).fetchone()
        if row:
            self.db.execute("INSERT INTO records_fts VALUES(?,?,?,?,?)",
                            (record_id, row["title"], row["summary_1line"], row["body_md"], row["tags"]))

    # ---------- 参加者（除外指定方式） ----------
    def _ensure_contributors(self, project_id, added_by):
        """Materialize contributor rows for a family project.

        Every active actor is a contributor unless an exclusion row
        (role='excluded') exists; INSERT OR IGNORE keeps exclusions.
        Returns how many rows were added. No-op for other scopes.
        """
        p = self.db.execute("SELECT scope FROM projects WHERE id=?",
                            (project_id,)).fetchone()
        if not p or p["scope"] != "family":
            return 0
        added = 0
        for a in self.db.execute(
                "SELECT id FROM actors WHERE status='active'"):
            cur = self.db.execute(
                "INSERT OR IGNORE INTO project_contributors VALUES(?,?,?,?,?)",
                (project_id, a["id"], "contributor", added_by, now()))
            added += cur.rowcount
        return added

    def _ensure_actor_projects(self, actor_id):
        """Add an actor as contributor to every existing family project."""
        added = 0
        for p in self.db.execute(
                "SELECT id FROM projects WHERE scope='family'"):
            cur = self.db.execute(
                "INSERT OR IGNORE INTO project_contributors VALUES(?,?,?,?,?)",
                (p["id"], actor_id, "contributor", actor_id, now()))
            added += cur.rowcount
        return added

    def _excluded_ids(self, project_id):
        return {r["actor_id"] for r in self.db.execute(
            "SELECT actor_id FROM project_contributors"
            " WHERE project_id=? AND role='excluded'", (project_id,))}

    def _resolve_actor_list(self, refs, field):
        """Resolve a list of actor ids / display names / codenames to ids."""
        if refs is None:
            return None
        if not isinstance(refs, (list, tuple)):
            raise KBError(f"400: {field} はリストで指定してください")
        ids = []
        for ref in refs:
            if not isinstance(ref, str) or not ref.strip():
                raise KBError(f"400: {field} の要素が不正です")
            ref = ref.strip()
            row = self.db.execute("SELECT id FROM actors WHERE id=?",
                                  (ref,)).fetchone()
            if row:
                ids.append(row["id"])
                continue
            rows = self.db.execute(
                "SELECT id FROM actors WHERE display_name=? OR agent_label=?"
                " OR person_label=?", (ref, ref, ref)).fetchall()
            found = {r["id"] for r in rows}
            if not found:
                raise KBError(f"400: {field} のactorが見つかりません: {ref}")
            if len(found) > 1:
                raise KBError(f"400: {field} が複数のactorに一致します: {ref}")
            ids.append(found.pop())
        return list(dict.fromkeys(ids))

    def _apply_exclusions(self, project_id, excluded_ids, added_by):
        """Set a family project's exclusions to exactly excluded_ids.

        Excluded actors get role='excluded' (persisted, so seed re-import
        and auto-participation never bring them back); actors no longer
        excluded return to contributor. Caller checks owner permission.
        """
        for aid in excluded_ids:
            self.db.execute(
                "INSERT OR REPLACE INTO project_contributors VALUES(?,?,?,?,?)",
                (project_id, aid, "excluded", added_by, now()))
        for aid in self._excluded_ids(project_id) - set(excluded_ids):
            self.db.execute(
                "UPDATE project_contributors SET role='contributor',"
                " added_by=?, added_at=? WHERE project_id=? AND actor_id=?",
                (added_by, now(), project_id, aid))
        self._ensure_contributors(project_id, added_by)

    def set_exclusions_as(self, actor_id, project_id, excluded_ids):
        """Set exclusions from the Ingress UI; only the owner may do this."""
        p = self.db.execute("SELECT * FROM projects WHERE id=?",
                            (project_id,)).fetchone()
        if not p:
            raise KBError("プロジェクトが見つかりません")
        if p["scope"] != "family":
            raise KBError("400: 除外指定は家族共通プロジェクトのみです")
        if actor_id != p["owner_actor_id"]:
            raise KBError("403: 除外の指定・解除はownerのみ行えます")
        if p["owner_actor_id"] in excluded_ids:
            raise KBError("400: ownerは除外できません")
        self._apply_exclusions(project_id, excluded_ids, actor_id)
        names = "、".join(self._actor_display(a) for a in excluded_ids) or "なし"
        self._activity(actor_id, "correct",
                       f"参加者除外を設定: {p['title']} 除外={names}", project_id)
        self._log_change("project", project_id, "upsert",
                         {"title": p["title"], "excluded_actor_ids": excluded_ids})
        self.db.commit()
        return {"project_id": project_id, "excluded_actor_ids": excluded_ids}

    # ---------- プロジェクト削除・統合（管理者のみ、Ingress経由） ----------
    def _require_actor(self, actor_id):
        row = self.db.execute(
            "SELECT id FROM actors WHERE id=? AND status='active'",
            (actor_id,)).fetchone()
        if not row:
            raise KBError("400: 操作者のactorが見つかりません")
        return row["id"]

    def _remove_project_row(self, project_id):
        """Drop a project and its contributor rows.

        Knowledge records and pending proposals keep existing with their
        project link cleared; activity rows are handled by the caller
        (kept with a cleared link on delete, moved on merge).
        """
        self.db.execute("UPDATE records SET project_id=NULL WHERE project_id=?",
                        (project_id,))
        self.db.execute("UPDATE proposals SET project_id=NULL WHERE project_id=?",
                        (project_id,))
        # Attachments belong to the project: delete bodies and rows.
        for a in self.db.execute(
                "SELECT id FROM attachments WHERE project_id=?", (project_id,)):
            self._unlink_attachment(a["id"])
        self.db.execute("DELETE FROM attachments WHERE project_id=?",
                        (project_id,))
        self.db.execute("DELETE FROM project_contributors WHERE project_id=?",
                        (project_id,))
        self.db.execute("DELETE FROM projects WHERE id=?", (project_id,))

    def delete_project_as(self, actor_id, project_id, reason=""):
        """Delete a project from the Ingress UI (admin operation).

        No API key can do this. The project and its contributor rows are
        removed; activity history is kept with the project link cleared,
        and the deletion itself is recorded in activity/change logs.
        """
        self._require_actor(actor_id)
        reason = (reason or "").strip()
        if not reason:
            raise KBError("400: 削除理由が必須です")
        p = self.db.execute("SELECT * FROM projects WHERE id=?",
                            (project_id,)).fetchone()
        if not p:
            raise KBError("プロジェクトが見つかりません")
        title = p["title"]
        self.db.execute(
            "UPDATE activity_log SET project_id=NULL WHERE project_id=?",
            (project_id,))
        self._remove_project_row(project_id)
        self._activity(actor_id, "correct", f"削除: {title} 理由: {reason}")
        self._log_change("project", project_id, "delete",
                         {"title": title, "reason": reason})
        self.db.commit()
        return {"deleted_project_id": project_id, "title": title}

    def merge_projects_as(self, actor_id, source_id, target_id, reason=""):
        """Merge a duplicate project into another (Ingress admin operation).

        Activity history, linked records/proposals, contributors and
        exclusions move to the target; the source project is deleted.
        The target's progress text (current/next/blocker) and owner are
        kept as-is — the source's progress is preserved in the activity
        log instead of overwriting. Exclusions are unioned (exclusion
        wins), except the target owner is never excluded.
        """
        self._require_actor(actor_id)
        if source_id == target_id:
            raise KBError("400: 統合元と統合先が同じプロジェクトです")
        src = self.db.execute("SELECT * FROM projects WHERE id=?",
                              (source_id,)).fetchone()
        if not src:
            raise KBError("統合元プロジェクトが見つかりません")
        dst = self.db.execute("SELECT * FROM projects WHERE id=?",
                              (target_id,)).fetchone()
        if not dst:
            raise KBError("統合先プロジェクトが見つかりません")
        reason = (reason or "").strip()
        moved_activity = self.db.execute(
            "UPDATE activity_log SET project_id=? WHERE project_id=?",
            (target_id, source_id)).rowcount
        self.db.execute("UPDATE records SET project_id=? WHERE project_id=?",
                        (target_id, source_id))
        self.db.execute("UPDATE proposals SET project_id=? WHERE project_id=?",
                        (target_id, source_id))
        self.db.execute("UPDATE attachments SET project_id=? WHERE project_id=?",
                        (target_id, source_id))
        if dst["scope"] == "family":
            excluded = (self._excluded_ids(source_id)
                        | self._excluded_ids(target_id))
            excluded.discard(dst["owner_actor_id"])  # owner is never excluded
            self._apply_exclusions(target_id, sorted(excluded), actor_id)
        else:
            for c in self.db.execute(
                    "SELECT actor_id, role FROM project_contributors"
                    " WHERE project_id=?", (source_id,)):
                if c["role"] == "contributor":
                    self.db.execute(
                        "INSERT OR IGNORE INTO project_contributors"
                        " VALUES(?,?,?,?,?)",
                        (target_id, c["actor_id"], "contributor",
                         actor_id, now()))
        src_progress = (f"現在={src['current']} 次={src['next']}"
                        + (f" ブロッカー={src['blocker']}" if src["blocker"] else ""))
        self._remove_project_row(source_id)
        new_rev = dst["revision_no"] + 1
        self.db.execute(
            "UPDATE projects SET revision_no=?, updated_by=?, updated_at=?"
            " WHERE id=?", (new_rev, actor_id, now(), target_id))
        summary = (f"統合: 「{src['title']}」を「{dst['title']}」へ統合"
                   f"（履歴{moved_activity}件を移行、統合元の進捗: {src_progress}）")
        if reason:
            summary += f" 理由: {reason}"
        self._activity(actor_id, "correct", summary, target_id)
        self._log_change("project", target_id, "merge",
                         {"source_project_id": source_id,
                          "source_title": src["title"],
                          "moved_activity": moved_activity,
                          "revision_no": new_rev, "reason": reason})
        self._log_change("project", source_id, "delete",
                         {"title": src["title"],
                          "reason": f"「{dst['title']}」へ統合"})
        self.db.commit()
        return {"source_project_id": source_id, "target_project_id": target_id,
                "moved_activity": moved_activity, "revision_no": new_rev,
                "excluded": [self._actor_display(a)
                             for a in sorted(self._excluded_ids(target_id))]}

    def _can_write_project(self, actor_id, project_id):
        p = self.db.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not p:
            raise KBError("プロジェクトが見つかりません")
        if p["owner_actor_id"] == actor_id:
            return p
        c = self.db.execute(
            "SELECT role FROM project_contributors WHERE project_id=? AND actor_id=?",
            (project_id, actor_id)).fetchone()
        if c and c["role"] == "excluded":
            raise KBError("403: ownerまたは参加者のみ更新できます")
        if c and c["role"] == "contributor":
            return p
        if p["scope"] == "family":
            # Exclusion-based default: every registered actor participates,
            # even in projects created before this rule (row materialized).
            actor = self.db.execute(
                "SELECT id FROM actors WHERE id=? AND status='active'",
                (actor_id,)).fetchone()
            if actor:
                self.db.execute(
                    "INSERT OR IGNORE INTO project_contributors VALUES(?,?,?,?,?)",
                    (project_id, actor_id, "contributor", actor_id, now()))
                return p
        raise KBError("403: ownerまたは参加者のみ更新できます")

    # ---------- 知識レコード ----------
    def propose(self, key, body_md, reason, title=None, category=None, tags="",
                summary_1line="", source_url=None, record_id=None, project_id=None,
                idempotency_key=None, supersedes=None):
        """Propose a new record, a revision (record_id), or a replacement.

        With supersedes=<existing record id> the proposal is a new
        record that, once approved, supersedes the old one: the old
        record becomes status='superseded' (excluded from search and
        listings, kept for history with superseded_by pointing at the
        successor). Rejection leaves the old record untouched.
        """
        actor = self.auth(key, "kb:propose")
        if supersedes and record_id:
            raise KBError("400: record_id（改訂）と supersedes（置き換え）は"
                          "同時指定できません")
        supersedes_title = None
        if supersedes:
            old = self.db.execute(
                "SELECT title, status FROM records WHERE id=?",
                (supersedes,)).fetchone()
            if not old:
                raise KBError("400: supersedes の置き換え対象レコードが"
                              "見つかりません")
            if old["status"] != "approved":
                raise KBError("400: supersedes の対象は現行（approved）"
                              "レコードだけです")
            supersedes_title = old["title"]
        warnings = ["キーらしき文字列が含まれています。承認者の最終確認が必要です"] if SECRET_RE.search(body_md) else []
        pid = str(uuid.uuid4())
        try:
            self.db.execute(
                "INSERT INTO proposals(id,record_id,project_id,title,category,tags,summary_1line,"
                "source_url,body_md,reason,proposer_actor_id,idempotency_key,created_at,"
                "supersedes_record_id)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pid, record_id, project_id, title, category, tags, summary_1line, source_url,
                 body_md, reason, actor, idempotency_key or str(uuid.uuid4()), now(),
                 supersedes))
        except sqlite3.IntegrityError:
            self.db.rollback()
            return {"duplicate": True, "warnings": warnings}
        summary = f"提案: {title or record_id}"
        if supersedes:
            summary += f"（「{supersedes_title}」を置き換え）"
        self._activity(actor, "propose", summary, project_id, record_id)
        self.db.commit()
        return {"proposal_id": pid, "warnings": warnings,
                "supersedes_record_id": supersedes,
                "supersedes_title": supersedes_title}

    def _decide(self, actor, proposal_id, approve, note="", via="ingress"):
        """Shared approve/reject core for Ingress (human) and API.

        The API path requires a non-empty reason for both approve and
        reject; self-approval and secret-warning approvals are always
        marked in the activity log with the decider and the reason.
        """
        note = (note or "").strip()
        if via == "api" and not note:
            raise KBError("400: 承認・却下には理由が必須です")
        p = self.db.execute("SELECT * FROM proposals WHERE id=? AND status='pending'",
                            (proposal_id,)).fetchone()
        if not p:
            raise KBError("承認待ちの提案が見つかりません")
        self_approved = (p["proposer_actor_id"] == actor)
        secret_warning = bool(SECRET_RE.search(p["body_md"] or ""))
        superseded_id = None
        superseded_title = None
        self.db.execute(
            "UPDATE proposals SET status=?, decided_by=?, decided_at=?, decision_note=? WHERE id=?",
            ("approved" if approve else "rejected", actor, now(), note, proposal_id))
        record_id = p["record_id"]
        if approve:
            if record_id is None:
                record_id = str(uuid.uuid4())
                self.db.execute(
                    "INSERT INTO records VALUES(?,?,?,?,?,NULL,NULL,?,?,?,NULL)",
                    (record_id, p["title"], p["category"], p["tags"] or "", "approved",
                     p["proposer_actor_id"], now(), now()))
                rev_no, parent = 1, None
            else:
                cur = self.db.execute(
                    "SELECT v.revision_no, v.content_hash FROM records r"
                    " JOIN revisions v ON v.id=r.current_revision_id WHERE r.id=?",
                    (record_id,)).fetchone()
                if not cur:
                    raise KBError("改訂対象のレコードが見つかりません")
                rev_no, parent = cur["revision_no"] + 1, cur["content_hash"]
                if p["title"]:
                    self.db.execute(
                        "UPDATE records SET title=?, category=?, tags=? WHERE id=?",
                        (p["title"], p["category"] or "", p["tags"] or "", record_id))
            rid = str(uuid.uuid4())
            self.db.execute(
                "INSERT INTO revisions VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (rid, record_id, rev_no, parent, sha(p["body_md"]), p["body_md"],
                 p["summary_1line"] or "", p["source_url"], p["proposer_actor_id"], actor, now()))
            self.db.execute(
                "UPDATE records SET current_revision_id=?, status='approved', updated_at=? WHERE id=?",
                (rid, now(), record_id))
            self._fts_refresh(record_id)
            self._log_change("record", record_id, "upsert",
                             {"revision_no": rev_no, "content_hash": sha(p["body_md"])})
            if p["supersedes_record_id"]:
                old = self.db.execute(
                    "SELECT title, status FROM records WHERE id=?",
                    (p["supersedes_record_id"],)).fetchone()
                if old and old["status"] == "approved":
                    self.db.execute(
                        "UPDATE records SET status='superseded',"
                        " superseded_by=?, updated_at=? WHERE id=?",
                        (record_id, now(), p["supersedes_record_id"]))
                    self.db.execute(
                        "DELETE FROM records_fts WHERE record_id=?",
                        (p["supersedes_record_id"],))
                    self._log_change(
                        "record", p["supersedes_record_id"], "supersede",
                        {"superseded_by": record_id, "title": old["title"]})
                    superseded_id = p["supersedes_record_id"]
                    superseded_title = old["title"]
        summary = ("承認" if approve else "却下") + f": {p['title'] or record_id}"
        if via == "api":
            summary += "（承認代替API）"
        if self_approved:
            summary += "（自己承認）"
        if secret_warning:
            summary += "（秘密情報警告あり）"
        if superseded_id:
            summary += f"（旧版「{superseded_title}」を置き換え）"
        if note:
            summary += f" 理由: {note}"
        self._activity(actor, "approve" if approve else "reject", summary,
                       p["project_id"], record_id)
        self.db.commit()
        return {"proposal_id": proposal_id, "record_id": record_id,
                "status": "approved" if approve else "rejected",
                "self_approved": self_approved,
                "secret_warning": secret_warning,
                "superseded_record_id": superseded_id,
                "superseded_title": superseded_title}

    def decide(self, key, proposal_id, approve, note=""):
        """Approve/reject via API. Requires the kb:approve scope, which an
        admin grants explicitly to one designated key in the Ingress UI
        (approval substitution). Reason is mandatory."""
        actor = self.auth(key, "kb:approve")
        return self._decide(actor, proposal_id, approve, note, via="api")

    def proposals_pending(self, key):
        """List pending proposals. kb:approve scope only, so only the
        designated approver key can enumerate them over the API."""
        self.auth(key, "kb:approve")
        rows = self.pending_proposals()
        return {"proposals": [
            {k: r[k] for k in ("id", "title", "category", "tags",
                               "summary_1line", "reason", "proposer",
                               "created_at", "record_id", "project_id",
                               "supersedes_record_id", "supersedes_title")}
            | {"secret_warning": bool(SECRET_RE.search(r["body_md"] or ""))}
            for r in rows]}

    def _deprecate(self, actor, record_id, reason, via="ingress"):
        """Expire a record manually (duplicate/old version cleanup).

        The record stays for history but leaves search and listings.
        Reason is mandatory; the actor and reason go to the activity
        log. Used by the Ingress UI (admin) and by the kb:approve API.
        """
        reason = (reason or "").strip()
        if not reason:
            raise KBError("400: 失効には理由が必須です")
        row = self.db.execute("SELECT title, status FROM records WHERE id=?",
                              (record_id,)).fetchone()
        if not row:
            raise KBError("レコードが見つかりません")
        if row["status"] != "approved":
            raise KBError(f"400: 既に現行ではありません（status={row['status']}）")
        self.db.execute(
            "UPDATE records SET status='deprecated', updated_at=? WHERE id=?",
            (now(), record_id))
        self.db.execute("DELETE FROM records_fts WHERE record_id=?",
                        (record_id,))
        self._log_change("record", record_id, "deprecate",
                         {"reason": reason, "title": row["title"]})
        summary = f"失効: {row['title']} 理由: {reason}"
        if via == "api":
            summary += "（承認代替API）"
        self._activity(actor, "judge", summary, record_id=record_id)
        self.db.commit()
        return {"record_id": record_id, "title": row["title"],
                "status": "deprecated"}

    def deprecate(self, key, record_id, reason):
        """Expire via API. Requires kb:approve (the designated key)."""
        actor = self.auth(key, "kb:approve")
        return self._deprecate(actor, record_id, reason, via="api")

    def deprecate_as(self, operator_id, record_id, reason):
        """Expire from the Ingress UI (admin operation)."""
        self._require_actor(operator_id)
        return self._deprecate(operator_id, record_id, reason)

    def search(self, key, query="", category=None, include_deprecated=False,
               limit=20, tags=None):
        """Search approved records.

        query may be empty/omitted: then category/tags filters apply on
        their own, and with no conditions at all the most recently
        updated records are returned (limit applies). tags accepts a
        string ("a,b") or a list (["a", "b"]); each tag must match a
        whole comma-separated tag token exactly, and multiple tags are
        ANDed.
        """
        self.auth(key, "kb:read")
        if query is None:
            query = ""
        if not isinstance(query, str):
            raise KBError("400: query は文字列で指定してください")
        if category is not None and not isinstance(category, str):
            raise KBError("400: category は文字列で指定してください")
        tag_list = []
        if tags is not None:
            items = tags if isinstance(tags, (list, tuple)) else [tags]
            for item in items:
                if not isinstance(item, str):
                    raise KBError("400: tags は文字列または文字列の配列で指定してください")
                tag_list += [t for t in re.split(r"[,、\s]+", item.strip()) if t]
        terms = [t for t in re.split(r"\s+", query.strip()) if t]
        where = ["r.status='approved'"] if not include_deprecated else ["1=1"]
        params = []
        if category:
            where.append("r.category=?"); params.append(category)
        for tag in tag_list:
            esc = tag.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(',' || REPLACE(r.tags, ' ', '') || ',') LIKE ? ESCAPE '\\'")
            params.append(f"%,{esc},%")
        base = ("SELECT r.id, r.title, r.category, r.tags, r.status, r.updated_at,"
                " v.summary_1line FROM records r JOIN revisions v ON v.id=r.current_revision_id")
        if terms and all(len(t) >= 3 for t in terms):
            match = " AND ".join('"' + t.replace('"', '""') + '"' for t in terms)
            sql = (base + " JOIN records_fts f ON f.record_id=r.id WHERE f.records_fts MATCH ? AND "
                   + " AND ".join(where) + " ORDER BY r.updated_at DESC LIMIT ?")
            rows = self.db.execute(sql, [match] + params + [limit]).fetchall()
            method = "fts5-trigram"
        elif terms:
            # 2文字語など trigram が効かない場合はLIKE部分一致へフォールバック
            score_parts, score_params = [], []
            for t in terms:
                where.append("(r.title LIKE ? OR v.summary_1line LIKE ? OR v.body_md LIKE ? OR r.tags LIKE ?)")
                params += [f"%{t}%"] * 4
                score_parts.append("(CASE WHEN r.title LIKE ? THEN 3 ELSE 0 END"
                                   " + CASE WHEN v.summary_1line LIKE ? THEN 2 ELSE 0 END"
                                   " + CASE WHEN r.tags LIKE ? THEN 2 ELSE 0 END)")
                score_params += [f"%{t}%"] * 3
            sql = (base + " WHERE " + " AND ".join(where)
                   + " ORDER BY (" + " + ".join(score_parts) + ") DESC, r.updated_at DESC LIMIT ?")
            rows = self.db.execute(sql, params + score_params + [limit]).fetchall()
            method = "like-fallback"
        else:
            # queryなし: category/tags絞り込みのみ、条件なしなら最新順
            sql = (base + " WHERE " + " AND ".join(where)
                   + " ORDER BY r.updated_at DESC LIMIT ?")
            rows = self.db.execute(sql, params + [limit]).fetchall()
            method = "filter" if (category or tag_list) else "recent"
        return {"method": method, "node": self.node_id,
                "results": [dict(r) for r in rows]}

    def get_record(self, key, record_id):
        self.auth(key, "kb:read")
        row = self.db.execute(
            "SELECT r.*, v.revision_no, v.content_hash, v.body_md, v.summary_1line, v.source_url"
            " FROM records r JOIN revisions v ON v.id=r.current_revision_id WHERE r.id=?",
            (record_id,)).fetchone()
        if not row:
            raise KBError("レコードが見つかりません")
        out = dict(row)
        out["superseded_by_title"] = None
        if out.get("superseded_by"):
            succ = self.db.execute(
                "SELECT title FROM records WHERE id=?",
                (out["superseded_by"],)).fetchone()
            out["superseded_by_title"] = succ["title"] if succ else None
        return out

    def _actor_display(self, actor_id):
        row = self.db.execute("SELECT display_name FROM actors WHERE id=?",
                              (actor_id,)).fetchone()
        return row["display_name"] if row else actor_id

    def _resolve_actor_ref(self, owner_actor_id=None, owner_display=None):
        """Resolve an owner reference (actor id and/or display/codename).

        Returns the actor id, or None when neither form was given. A given
        but unknown or ambiguous reference is a 400, never silently ignored.
        """
        by_id = None
        if owner_actor_id:
            row = self.db.execute("SELECT id FROM actors WHERE id=?",
                                  (owner_actor_id,)).fetchone()
            if not row:
                raise KBError("400: owner_actor_id のactorが見つかりません")
            by_id = row["id"]
        by_display = None
        if owner_display:
            rows = self.db.execute(
                "SELECT id FROM actors WHERE display_name=? OR agent_label=?"
                " OR person_label=?",
                (owner_display, owner_display, owner_display)).fetchall()
            ids = {r["id"] for r in rows}
            if not ids:
                raise KBError("400: owner_display のactorが見つかりません")
            if len(ids) > 1:
                raise KBError("400: owner_display が複数のactorに一致します")
            by_display = ids.pop()
        if by_id and by_display and by_id != by_display:
            raise KBError("400: owner_actor_id と owner_display が一致しません")
        return by_id or by_display

    # ---------- プロジェクトと進捗 ----------
    def project_upsert(self, key, title, scope, status="active", current="", next_="",
                       blocker="", project_id=None, base_revision_no=None,
                       deliverable_url=None, deliverable_summary=None, owner_actor_id=None,
                       owner_display=None, excluded_actors=None,
                       discord_thread_url=None, repo_url=None):
        actor = self.auth(key, "kb:report")
        new_owner = self._resolve_actor_ref(owner_actor_id, owner_display)
        excluded_ids = self._resolve_actor_list(excluded_actors, "excluded_actors")
        for field, value in (("discord_thread_url", discord_thread_url),
                             ("repo_url", repo_url)):
            if value and not str(value).startswith(("https://", "http://")):
                raise KBError(f"400: {field} は http(s) URL で指定してください")
        if excluded_ids is not None and scope != "family":
            raise KBError("400: 除外指定は家族共通プロジェクトのみです")
        if project_id is None:
            owner = new_owner or actor
            if excluded_ids is not None:
                if actor != owner:
                    raise KBError("403: 除外の指定・解除はownerのみ行えます")
                if owner in excluded_ids:
                    raise KBError("400: ownerは除外できません")
            pid = str(uuid.uuid4())
            self.db.execute(
                "INSERT INTO projects(id,title,scope,owner_actor_id,status,current,next,blocker,"
                "deliverable_url,deliverable_summary,discord_thread_url,repo_url,"
                "created_at,updated_by,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pid, title, scope, owner, status, current, next_, blocker,
                 deliverable_url, deliverable_summary,
                 discord_thread_url or None, repo_url or None,
                 now(), actor, now()))
            if scope == "family":
                # Everyone participates by default; only exclusions are set.
                if excluded_ids is not None:
                    self._apply_exclusions(pid, excluded_ids, actor)
                else:
                    self._ensure_contributors(pid, actor)
            self._activity(actor, "progress", f"プロジェクト登録: {title}（{scope}）", pid)
            self._log_change("project", pid, "upsert",
                             {"title": title, "scope": scope, "revision_no": 1,
                              "owner_actor_id": owner,
                              "excluded_actor_ids": sorted(self._excluded_ids(pid))})
            self.db.commit()
            return {"project_id": pid, "revision_no": 1,
                    "owner_actor_id": owner,
                    "excluded": [self._actor_display(a)
                                 for a in sorted(self._excluded_ids(pid))]}
        p = self._can_write_project(actor, project_id)
        owner_change = new_owner is not None and new_owner != p["owner_actor_id"]
        if owner_change and actor != p["owner_actor_id"]:
            # Contributors may update progress, but only the current owner
            # can hand ownership over (nobody can take a project over).
            raise KBError("403: owner変更は現在のownerのみ行えます")
        if excluded_ids is not None:
            if actor != p["owner_actor_id"]:
                raise KBError("403: 除外の指定・解除はownerのみ行えます")
            if (new_owner or p["owner_actor_id"]) in excluded_ids:
                raise KBError("400: ownerは除外できません")
        if base_revision_no is not None and base_revision_no != p["revision_no"]:
            self._activity(actor, "correct",
                           f"進捗競合: {p['title']} base={base_revision_no} current={p['revision_no']}のため未適用",
                           project_id)
            self.db.commit()
            raise KBError(f"競合: 現在の版は {p['revision_no']} です。再確認してください")
        new_rev = p["revision_no"] + 1
        # discord_thread_url/repo_url: None keeps the stored value (so a
        # progress-only update never wipes links); "" clears it.
        new_discord = p["discord_thread_url"] if discord_thread_url is None \
            else (discord_thread_url or None)
        new_repo = p["repo_url"] if repo_url is None else (repo_url or None)
        self.db.execute(
            "UPDATE projects SET title=?, scope=?, status=?, current=?, next=?, blocker=?,"
            " deliverable_url=?, deliverable_summary=?, discord_thread_url=?, repo_url=?,"
            " owner_actor_id=?, revision_no=?, updated_by=?, updated_at=? WHERE id=?",
            (title, scope, status, current, next_, blocker, deliverable_url,
             deliverable_summary, new_discord, new_repo,
             new_owner or p["owner_actor_id"], new_rev, actor, now(), project_id))
        if scope == "family":
            if excluded_ids is not None:
                self._apply_exclusions(project_id, excluded_ids, actor)
            else:
                self._ensure_contributors(project_id, actor)
        summary = (f"進捗更新: {title} 現在={current} 次={next_}"
                   + (f" ブロッカー={blocker}" if blocker else ""))
        if owner_change:
            summary += (f" owner変更: {self._actor_display(p['owner_actor_id'])}"
                        f"→{self._actor_display(new_owner)}")
        if excluded_ids is not None:
            names = "、".join(self._actor_display(a) for a in excluded_ids) or "なし"
            summary += f" 参加者除外={names}"
        self._activity(actor, "progress", summary, project_id)
        self._log_change("project", project_id, "upsert",
                         {"title": title, "revision_no": new_rev,
                          "owner_actor_id": new_owner or p["owner_actor_id"],
                          "excluded_actor_ids": sorted(self._excluded_ids(project_id))})
        self.db.commit()
        return {"project_id": project_id, "revision_no": new_rev,
                "owner_actor_id": new_owner or p["owner_actor_id"],
                "excluded": [self._actor_display(a)
                             for a in sorted(self._excluded_ids(project_id))]}

    def add_contributor(self, key, project_id, actor_id, role="contributor"):
        actor = self.auth(key, "kb:report")
        self._can_write_project(actor, project_id)
        self.db.execute("INSERT OR REPLACE INTO project_contributors VALUES(?,?,?,?,?)",
                        (project_id, actor_id, role, actor, now()))
        self.db.commit()

    def activity_add(self, key, action, summary, project_id=None, evidence_url=None,
                     idempotency_key=None):
        actor = self.auth(key, "kb:report")
        if project_id:
            p = self._can_write_project(actor, project_id)
            if p["scope"] == "personal_shared" and action != "post":
                raise KBError("403: personal_shared PJは成果登録（post）のみ受け付けます")
        aid = self._activity(actor, action, summary, project_id, evidence_url=evidence_url,
                             idempotency_key=idempotency_key)
        self.db.commit()
        return {"activity_id": aid, "duplicate": aid is None}

    def activity_list(self, key, actor_id=None, project_id=None, since=None, limit=50):
        self.auth(key, "kb:read")
        where, params = ["1=1"], []
        if actor_id: where.append("a.actor_id=?"); params.append(actor_id)
        if project_id: where.append("a.project_id=?"); params.append(project_id)
        if since: where.append("a.created_at>=?"); params.append(since)
        rows = self.db.execute(
            "SELECT a.*, ac.display_name AS actor, p.title AS project FROM activity_log a"
            " JOIN actors ac ON ac.id=a.actor_id LEFT JOIN projects p ON p.id=a.project_id"
            " WHERE " + " AND ".join(where) + " ORDER BY a.created_at DESC, a.rowid DESC LIMIT ?",
            params + [limit]).fetchall()
        return [dict(r) for r in rows]

    def projects(self, key, scope=None, status=None):
        self.auth(key, "kb:read")
        where, params = ["1=1"], []
        if scope: where.append("p.scope=?"); params.append(scope)
        if status: where.append("p.status=?"); params.append(status)
        rows = self.db.execute(
            "SELECT p.*, ac.display_name AS owner FROM projects p"
            " JOIN actors ac ON ac.id=p.owner_actor_id WHERE " + " AND ".join(where)
            + " ORDER BY p.updated_at DESC", params).fetchall()
        return [dict(r) for r in rows]

    def status(self, key):
        self.auth(key, "kb:read")
        q = lambda s: self.db.execute(s).fetchone()[0]
        return {"node": self.node_id, "version": ADDON_VERSION,
                "records": q("SELECT COUNT(*) FROM records WHERE status='approved'"),
                "projects": q("SELECT COUNT(*) FROM projects"),
                "pending_proposals": q("SELECT COUNT(*) FROM proposals WHERE status='pending'"),
                "attachments": q("SELECT COUNT(*) FROM attachments"),
                "activity": q("SELECT COUNT(*) FROM activity_log")}

    # ---------- 添付ファイル ----------
    # Bodies are stored under files_dir named by attachment id (never by
    # the user-supplied filename), so path traversal is impossible by
    # construction; the original filename is metadata only.
    def _attachment_path(self, attachment_id):
        if not re.fullmatch(r"[0-9a-f-]{36}", attachment_id or ""):
            raise KBError("400: 添付idが不正です")
        return os.path.join(self.files_dir, attachment_id)

    def _unlink_attachment(self, attachment_id):
        try:
            os.unlink(self._attachment_path(attachment_id))
        except (FileNotFoundError, KBError):
            pass

    @staticmethod
    def _validate_filename(filename):
        name = (filename or "").strip()
        if (not name or len(name) > 200 or "/" in name or "\\" in name
                or name in (".", "..") or name.startswith(".")
                or any(ord(c) < 32 for c in name)):
            raise KBError("400: ファイル名が不正です")
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_ATTACHMENT_EXTS:
            raise KBError(f"400: この拡張子は添付できません: {ext or '(なし)'}")
        return name, ext

    def _check_attach_target(self, actor_id, project_id, record_id):
        """Validate target + write permission for an upload."""
        if bool(project_id) == bool(record_id):
            raise KBError("400: project_id と record_id のどちらか一方を指定してください")
        if project_id:
            self._can_write_project(actor_id, project_id)  # owner/参加者のみ
            return
        rec = self.db.execute("SELECT * FROM records WHERE id=?",
                              (record_id,)).fetchone()
        if not rec:
            raise KBError("レコードが見つかりません")
        if rec["project_id"]:
            self._can_write_project(actor_id, rec["project_id"])

    def _check_not_excluded(self, actor_id, project_id):
        if project_id and actor_id in self._excluded_ids(project_id):
            raise KBError("403: このプロジェクトからは除外されています")

    def _store_attachment(self, actor_id, filename, data, project_id=None,
                          record_id=None):
        """Shared store path for API and Ingress uploads. Caller checked
        permissions and size; filename is validated here."""
        name, ext = self._validate_filename(filename)
        if not data:
            raise KBError("400: ファイルが空です")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise KBError(
                f"400: ファイルが大きすぎます（上限{MAX_ATTACHMENT_BYTES // (1024 * 1024)}MB）")
        aid = str(uuid.uuid4())
        digest = hashlib.sha256(data).hexdigest()
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        os.makedirs(self.files_dir, exist_ok=True)
        tmp = self._attachment_path(aid) + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, self._attachment_path(aid))
        try:
            self.db.execute(
                "INSERT INTO attachments VALUES(?,?,?,?,?,?,?,?,?)",
                (aid, project_id, record_id, name, len(data), digest, mime,
                 actor_id, now()))
        except Exception:
            self._unlink_attachment(aid)
            raise
        target = project_id or record_id
        self._activity(actor_id, "post",
                       f"添付: {name}（{len(data)} bytes）",
                       project_id, record_id)
        self._log_change("attachment", aid, "upsert",
                         {"filename": name, "size": len(data),
                          "sha256": digest, "project_id": project_id,
                          "record_id": record_id})
        self.db.commit()
        return {"attachment_id": aid, "filename": name, "size": len(data),
                "sha256": digest, "mime": mime}

    def attach(self, key, filename, content_b64, project_id=None, record_id=None):
        actor = self.auth(key, "kb:report")
        self._check_attach_target(actor, project_id, record_id)
        try:
            data = base64.b64decode(content_b64 or "", validate=True)
        except Exception:
            raise KBError("400: content_b64 がbase64として不正です")
        return self._store_attachment(actor, filename, data,
                                      project_id, record_id)

    def attach_as(self, actor_id, filename, data, project_id=None, record_id=None):
        """Upload from the Ingress UI (human admin)."""
        self._require_actor(actor_id)
        self._check_attach_target(actor_id, project_id, record_id)
        return self._store_attachment(actor_id, filename, data,
                                      project_id, record_id)

    def _attachment_rows(self, project_id=None, record_id=None, attachment_id=None):
        where, params = ["1=1"], []
        if project_id:
            where.append("a.project_id=?"); params.append(project_id)
        if record_id:
            where.append("a.record_id=?"); params.append(record_id)
        if attachment_id:
            where.append("a.id=?"); params.append(attachment_id)
        rows = self.db.execute(
            "SELECT a.id, a.project_id, a.record_id, a.filename, a.size,"
            " a.sha256, a.mime, a.created_at, ac.display_name AS uploader"
            " FROM attachments a JOIN actors ac ON ac.id=a.uploaded_by"
            " WHERE " + " AND ".join(where) + " ORDER BY a.created_at",
            params).fetchall()
        return [dict(r) for r in rows]

    def attachments(self, key, project_id=None, record_id=None, attachment_id=None):
        actor = self.auth(key, "kb:read")
        if not (project_id or record_id or attachment_id):
            raise KBError("400: project_id / record_id / attachment_id のいずれかが必要です")
        self._check_not_excluded(actor, project_id)
        rows = self._attachment_rows(project_id, record_id, attachment_id)
        if attachment_id:
            if not rows:
                raise KBError("添付が見つかりません")
            self._check_not_excluded(actor, rows[0]["project_id"])
        return {"attachments": rows}

    def fetch_attachment(self, key, attachment_id):
        actor = self.auth(key, "kb:read")
        rows = self._attachment_rows(attachment_id=attachment_id)
        if not rows:
            raise KBError("添付が見つかりません")
        meta = rows[0]
        self._check_not_excluded(actor, meta["project_id"])
        return meta, self._read_attachment_bytes(meta)

    def _read_attachment_bytes(self, meta):
        try:
            with open(self._attachment_path(meta["id"]), "rb") as f:
                data = f.read()
        except FileNotFoundError:
            raise KBError("添付ファイル本体が見つかりません")
        if hashlib.sha256(data).hexdigest() != meta["sha256"]:
            raise KBError("添付ファイルのSHA-256が一致しません")
        return data

    def fetch_attachment_as(self, attachment_id):
        """Download from the Ingress UI (HA login is the gate)."""
        rows = self._attachment_rows(attachment_id=attachment_id)
        if not rows:
            raise KBError("添付が見つかりません")
        return rows[0], self._read_attachment_bytes(rows[0])

    def list_attachments(self, project_id=None, record_id=None):
        """Metadata for the Ingress UI."""
        return self._attachment_rows(project_id=project_id, record_id=record_id)

    def delete_attachment_as(self, actor_id, attachment_id):
        """Delete an attachment (Ingress admin only; no API key can)."""
        self._require_actor(actor_id)
        rows = self._attachment_rows(attachment_id=attachment_id)
        if not rows:
            raise KBError("添付が見つかりません")
        meta = rows[0]
        self.db.execute("DELETE FROM attachments WHERE id=?", (attachment_id,))
        self._unlink_attachment(attachment_id)
        self._activity(actor_id, "correct",
                       f"添付削除: {meta['filename']}",
                       meta["project_id"], meta["record_id"])
        self._log_change("attachment", attachment_id, "delete",
                         {"filename": meta["filename"]})
        self.db.commit()
        return {"deleted_attachment_id": attachment_id,
                "filename": meta["filename"]}

    # ---------- phase 2 additions ----------
    def list_actors(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM actors ORDER BY created_at")]

    def list_keys(self):
        return [dict(r) for r in self.db.execute(
            "SELECT k.id, k.actor_id, k.scopes, k.created_at, k.revoked_at,"
            " a.display_name AS actor FROM api_keys k JOIN actors a ON a.id=k.actor_id"
            " ORDER BY k.created_at")]

    def revoke_key_by_id(self, key_id):
        cur = self.db.execute(
            "UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (now(), key_id))
        self.db.commit()
        return cur.rowcount > 0

    def pending_proposals(self):
        rows = self.db.execute(
            "SELECT p.*, a.display_name AS proposer,"
            " sr.title AS supersedes_title FROM proposals p"
            " JOIN actors a ON a.id=p.proposer_actor_id"
            " LEFT JOIN records sr ON sr.id=p.supersedes_record_id"
            " WHERE p.status='pending' ORDER BY p.created_at").fetchall()
        return [dict(r) for r in rows]

    def get_proposal(self, proposal_id):
        row = self.db.execute(
            "SELECT p.*, a.display_name AS proposer,"
            " sr.title AS supersedes_title FROM proposals p"
            " JOIN actors a ON a.id=p.proposer_actor_id"
            " LEFT JOIN records sr ON sr.id=p.supersedes_record_id"
            " WHERE p.id=?",
            (proposal_id,)).fetchone()
        return dict(row) if row else None

    def decide_as(self, actor_id, proposal_id, approve, note=""):
        """Approval by a human via the Ingress UI. No API key is involved."""
        self._require_actor(actor_id)
        return self._decide(actor_id, proposal_id, approve, note, via="ingress")

    def list_recent(self, key, since=None, limit=20,
                    include_deprecated=False):
        self.auth(key, "kb:read")
        where = ["1=1"] if include_deprecated else ["r.status='approved'"]
        params = []
        if since:
            where.append("r.updated_at>=?"); params.append(since)
        rows = self.db.execute(
            "SELECT r.id, r.title, r.category, r.tags, r.status, r.updated_at,"
            " v.summary_1line, v.revision_no FROM records r"
            " JOIN revisions v ON v.id=r.current_revision_id WHERE "
            + " AND ".join(where) + " ORDER BY r.updated_at DESC LIMIT ?",
            params + [limit]).fetchall()
        return {"node": self.node_id, "results": [dict(r) for r in rows]}

    def project_get(self, key, project_id, activity_limit=20):
        self.auth(key, "kb:read")
        row = self.db.execute(
            "SELECT p.*, a.display_name AS owner FROM projects p"
            " JOIN actors a ON a.id=p.owner_actor_id WHERE p.id=?",
            (project_id,)).fetchone()
        if not row:
            raise KBError("プロジェクトが見つかりません")
        acts = self.db.execute(
            "SELECT a.*, ac.display_name AS actor FROM activity_log a"
            " JOIN actors ac ON ac.id=a.actor_id WHERE a.project_id=?"
            " ORDER BY a.created_at DESC, a.rowid DESC LIMIT ?", (project_id, activity_limit)).fetchall()
        contribs = self.db.execute(
            "SELECT c.actor_id, c.role, a.display_name FROM project_contributors c"
            " JOIN actors a ON a.id=c.actor_id WHERE c.project_id=?",
            (project_id,)).fetchall()
        excluded = [dict(r) for r in contribs if r["role"] == "excluded"]
        if row["scope"] == "family":
            # Everyone participates unless excluded, even if no row was
            # materialized yet (projects predating this rule).
            excluded_ids = {r["actor_id"] for r in excluded}
            contributors = [
                {"actor_id": a["id"], "role": "contributor",
                 "display_name": a["display_name"]}
                for a in self.db.execute(
                    "SELECT id, display_name FROM actors"
                    " WHERE status='active' ORDER BY created_at")
                if a["id"] not in excluded_ids]
        else:
            contributors = [dict(r) for r in contribs if r["role"] == "contributor"]
        return {"project": dict(row), "activity": [dict(r) for r in acts],
                "contributors": contributors, "excluded": excluded,
                "attachments": self._attachment_rows(project_id=project_id)}

    def stale_projects(self, days=14):
        rows = self.db.execute(
            "SELECT p.id, p.title, p.updated_at, a.display_name AS owner FROM projects p"
            " JOIN actors a ON a.id=p.owner_actor_id"
            " WHERE p.scope='family' AND p.status='active'"
            " AND p.updated_at < datetime('now', ?) ORDER BY p.updated_at",
            (f"-{int(days)} days",)).fetchall()
        return [dict(r) for r in rows]

    def import_seed(self, seed, approver_actor_id, default_owner_actor_id=None):
        """Bulk-approve an initial seed (records/projects/activity).

        Idempotent: deterministic UUIDs derived from seed ids, so re-importing
        the same seed does not duplicate rows. The seed hash is recorded in
        the activity log as evidence.
        """
        seed_json = json.dumps(seed, ensure_ascii=False, sort_keys=True)
        seed_hash = sha(seed_json)
        ns = uuid.UUID("6f1c2a90-0000-4000-8000-000000000001")
        def det(kind, sid):
            return str(uuid.uuid5(ns, f"{kind}:{sid}"))
        actor_by_display = {}
        def register_aliases(row_id, person, agent, display):
            # Resolve by display name, codename alone, or legacy pair form.
            for alias in (display, agent, person,
                          f"{person}／{agent}" if person and agent else None):
                if alias:
                    actor_by_display.setdefault(alias, row_id)
        for row in self.list_actors():
            register_aliases(row["id"], row["person_label"], row["agent_label"],
                             row["display_name"])
        for a in seed.get("actors", []):
            agent = (a.get("agent_label") or "").strip()
            person = (a.get("person_label") or "").strip() or agent
            agent = agent or person
            display = display_name(person, agent)
            if display not in actor_by_display:
                actor_by_display[display] = self.add_actor(
                    person, agent, det("actor", display))
            register_aliases(actor_by_display[display], person, agent, display)
        def resolve(display):
            if display and display in actor_by_display:
                return actor_by_display[display]
            return None
        counts = {"actors": len(seed.get("actors", [])), "records": 0,
                  "projects": 0, "activity": 0, "skipped": 0, "owner_updated": 0,
                  "contributors_added": 0}
        project_ids = {}
        for pr in seed.get("projects", []):
            pid = det("project", pr["id"])
            project_ids[pr["id"]] = pid
            seed_owner = resolve(pr.get("owner_display"))
            owner = seed_owner or default_owner_actor_id or approver_actor_id
            exists = self.db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
            if exists:
                counts["skipped"] += 1
                # Re-import fixes a late-confirmed owner: only when the seed
                # owner resolves and actually differs, so re-importing the
                # same seed stays idempotent (no revision bump, no log spam).
                # An unresolved/null seed owner never touches the current one.
                if seed_owner and seed_owner != exists["owner_actor_id"]:
                    new_rev = exists["revision_no"] + 1
                    self.db.execute(
                        "UPDATE projects SET owner_actor_id=?, revision_no=?,"
                        " updated_by=?, updated_at=? WHERE id=?",
                        (seed_owner, new_rev, approver_actor_id, now(), pid))
                    self._activity(
                        approver_actor_id, "correct",
                        f"owner変更（seed再投入）: {exists['title']}"
                        f" {self._actor_display(exists['owner_actor_id'])}"
                        f"→{self._actor_display(seed_owner)}", pid)
                    self._log_change(
                        "project", pid, "upsert",
                        {"title": exists["title"], "revision_no": new_rev,
                         "owner_actor_id": seed_owner,
                         "previous_owner_actor_id": exists["owner_actor_id"],
                         "seed": True})
                    counts["owner_updated"] += 1
            else:
                self.db.execute(
                    "INSERT INTO projects(id,title,scope,owner_actor_id,status,current,next,"
                    "blocker,deliverable_url,deliverable_summary,discord_thread_url,repo_url,"
                    "created_at,updated_by,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (pid, pr["title"], pr.get("scope", "family"), owner,
                     pr.get("status", "active"), pr.get("current", ""), pr.get("next", ""),
                     pr.get("blocker", ""), pr.get("deliverable_url"),
                     pr.get("deliverable_summary"), pr.get("discord_thread_url"),
                     pr.get("repo_url"), now(), approver_actor_id, now()))
                self._log_change("project", pid, "upsert",
                                 {"title": pr["title"], "scope": pr.get("scope", "family"),
                                  "revision_no": 1, "owner_actor_id": owner,
                                  "seed": True})
                counts["projects"] += 1
            # Exclusion-based participation: family projects get every
            # registered actor as contributor. A seed "excluded" list, when
            # present, sets the exclusions exactly; when absent, existing
            # exclusions are preserved (re-import never brings anyone back).
            # Legacy "contributors" lists are still honored but never
            # override an exclusion.
            effective_scope = exists["scope"] if exists else pr.get("scope", "family")
            if effective_scope == "family":
                if "excluded" in pr:
                    excluded_ids = [resolve(d) for d in pr.get("excluded") or []]
                    self._apply_exclusions(
                        pid, [i for i in excluded_ids if i], approver_actor_id)
                counts["contributors_added"] += self._ensure_contributors(
                    pid, approver_actor_id)
            for disp in pr.get("contributors", []):
                cid = resolve(disp)
                if cid:
                    cur = self.db.execute(
                        "INSERT OR IGNORE INTO project_contributors VALUES(?,?,?,?,?)",
                        (pid, cid, "contributor", approver_actor_id, now()))
                    counts["contributors_added"] += cur.rowcount
        for rec in seed.get("records", []):
            rid = det("record", rec["id"])
            if self.db.execute("SELECT id FROM records WHERE id=?", (rid,)).fetchone():
                counts["skipped"] += 1
                continue
            author = resolve(rec.get("author_display")) or approver_actor_id
            self.db.execute(
                "INSERT INTO records VALUES(?,?,?,?,?,?,NULL,?,?,?,NULL)",
                (rid, rec["title"], rec["category"], rec.get("tags", ""), "approved",
                 project_ids.get(rec.get("project_id")), author, now(), now()))
            vid = det("revision", rec["id"] + ":1")
            self.db.execute(
                "INSERT INTO revisions VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (vid, rid, 1, None, sha(rec["body_md"]), rec["body_md"],
                 rec.get("summary_1line", ""), rec.get("source_url"), author,
                 approver_actor_id, now()))
            self.db.execute("UPDATE records SET current_revision_id=? WHERE id=?", (vid, rid))
            self._fts_refresh(rid)
            self._log_change("record", rid, "upsert",
                             {"revision_no": 1, "content_hash": sha(rec["body_md"]),
                              "seed": True})
            counts["records"] += 1
        for act in seed.get("activity", []):
            actor = resolve(act.get("actor_display")) or approver_actor_id
            aid = self._activity(
                actor, act["action"], act["summary"],
                project_ids.get(act.get("project_id")), None,
                act.get("evidence_url"), act.get("idempotency_key"),
                act.get("created_at"))
            if aid:
                counts["activity"] += 1
            else:
                counts["skipped"] += 1
        self._activity(approver_actor_id, "approve",
                       f"初期投入を一括承認: レコード{counts['records']}件"
                       f"プロジェクト{counts['projects']}件 履歴{counts['activity']}件"
                       f" seed_hash={seed_hash}",
                       idempotency_key=f"seed-import:{seed_hash}")
        self.db.commit()
        return {"seed_hash": seed_hash, "counts": counts}

    def export_markdown(self):
        lines = ["# Family knowledge DB export", "", f"Exported: {now()}", ""]
        for r in self.db.execute(
                "SELECT r.title, r.category, r.tags, r.status, v.summary_1line, v.body_md"
                " FROM records r JOIN revisions v ON v.id=r.current_revision_id"
                " ORDER BY r.category, r.title"):
            lines += [f"## [{r['category']}] {r['title']}", "",
                      f"- status: {r['status']}", f"- tags: {r['tags']}",
                      f"- summary: {r['summary_1line']}", "", r["body_md"], ""]
        lines += ["# Projects", ""]
        for p in self.db.execute(
                "SELECT p.*, a.display_name AS owner FROM projects p"
                " JOIN actors a ON a.id=p.owner_actor_id ORDER BY p.scope, p.title"):
            lines.append(f"- [{p['scope']}/{p['status']}] {p['title']} owner={p['owner']}"
                         f" current={p['current']} next={p['next']}"
                         + (f" blocker={p['blocker']}" if p["blocker"] else "")
                         + (f" discord={p['discord_thread_url']}"
                            if p["discord_thread_url"] else "")
                         + (f" repo={p['repo_url']}" if p["repo_url"] else ""))
        lines += ["", "# Attachments (metadata only)", ""]
        for a in self.db.execute(
                "SELECT a.filename, a.size, a.sha256, a.mime, a.created_at,"
                " p.title AS project, r.title AS record,"
                " ac.display_name AS uploader FROM attachments a"
                " LEFT JOIN projects p ON p.id=a.project_id"
                " LEFT JOIN records r ON r.id=a.record_id"
                " JOIN actors ac ON ac.id=a.uploaded_by ORDER BY a.created_at"):
            lines.append(f"- {a['filename']} ({a['size']} bytes, {a['mime']},"
                         f" sha256={a['sha256']}) project={a['project'] or '-'}"
                         f" record={a['record'] or '-'} by={a['uploader']}"
                         f" at={a['created_at']}")
        return "\n".join(lines) + "\n"


    def export(self):
        out = {}
        for table in ["actors", "projects", "project_contributors", "records", "revisions",
                      "proposals", "activity_log", "attachments"]:
            out[table] = [dict(r) for r in self.db.execute(f"SELECT * FROM {table}")]
        out["exported_at"] = now()
        return out


def main():
    ap = argparse.ArgumentParser(description="家族共通知識DB フェーズ1試作")
    ap.add_argument("--db", default="family-kb.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    s = sub.add_parser("search"); s.add_argument("query"); s.add_argument("--key", required=True)
    s = sub.add_parser("status"); s.add_argument("--key", required=True)
    s = sub.add_parser("activity"); s.add_argument("--key", required=True); s.add_argument("--since")
    s = sub.add_parser("projects"); s.add_argument("--key", required=True); s.add_argument("--scope")
    sub.add_parser("export")
    args = ap.parse_args()
    kb = KB(args.db)
    kb.init()
    if args.cmd == "init":
        print("initialized", args.db)
    elif args.cmd == "search":
        print(json.dumps(kb.search(args.key, args.query), ensure_ascii=False, indent=1))
    elif args.cmd == "status":
        print(json.dumps(kb.status(args.key), ensure_ascii=False))
    elif args.cmd == "activity":
        for r in kb.activity_list(args.key, since=args.since):
            print(r["created_at"], r["actor"], r["action"], r["summary"])
    elif args.cmd == "projects":
        for r in kb.projects(args.key, scope=args.scope):
            print(f"[{r['scope']}] {r['title']} owner={r['owner']} current={r['current']} next={r['next']}"
                  + (f" blocker={r['blocker']}" if r["blocker"] else ""))
    elif args.cmd == "export":
        print(json.dumps(kb.export(), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    try:
        main()
    except KBError as e:
        print(str(e), file=sys.stderr); sys.exit(1)
