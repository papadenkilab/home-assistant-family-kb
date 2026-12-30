#!/usr/bin/env python3
"""HTTP-level tests for the Family KB add-on (API + Ingress UI)."""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

APP = os.path.join(os.path.dirname(__file__), "..", "family-kb", "rootfs", "app")
sys.path.insert(0, os.path.abspath(APP))

_tmp = tempfile.mkdtemp()
os.environ["KB_DB_PATH"] = os.path.join(_tmp, "test.db")
os.environ["KB_EXPORT_DIR"] = os.path.join(_tmp, "export")
os.environ["KB_FILES_DIR"] = os.path.join(_tmp, "files")
import server  # noqa: E402


def req(port, path, data=None, key=None, form=None):
    url = f"http://127.0.0.1:{port}{path}"
    headers = {}
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form, doseq=True).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    if key:
        headers["Authorization"] = f"Bearer {key}"
    r = urllib.request.Request(url, data=body, headers=headers,
                               method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class FamilyKBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api_srv = server.make_server(0, False)
        cls.ing = server.make_server(0, True)
        cls.api_port = cls.api_srv.server_address[1]
        cls.ing_port = cls.ing.server_address[1]
        for s in (cls.api_srv, cls.ing):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        kb = server.kb
        cls.alice = kb.add_actor("Alice", "agent-a")
        cls.bob = kb.add_actor("Bob", "agent-b")
        cls.key_a = kb.issue_key(cls.alice, ["kb:read", "kb:propose", "kb:report"])
        cls.key_b = kb.issue_key(cls.bob, ["kb:read", "kb:propose", "kb:report"])
        cls.key_ro = kb.issue_key(cls.bob, ["kb:read"])

    def api(self, op, data, key):
        code, text = req(self.api_port, f"/api/{op}", data, key)
        return code, json.loads(text)

    def test_01_seed_import_and_search(self):
        seed = {
            "actors": [{"person_label": "Alice", "agent_label": "agent-a"}],
            "records": [
                {"id": "r1", "title": "Memory curation principles", "category": "方法",
                 "tags": "記憶整理,MEMORY", "summary_1line": "One fact per entry.",
                 "body_md": "記憶整理の原則。本文はリンクを正とする。",
                 "author_display": "Alice／agent-a"},
                {"id": "r2", "title": "Posting rules", "category": "取り決め",
                 "tags": "Discord,投稿", "summary_1line": "Final versions only.",
                 "body_md": "完成・最終版のみ投稿する。素材は別フォーラム。",
                 "author_display": "Alice／agent-a"},
            ],
            "projects": [
                {"id": "p1", "title": "Shared project", "scope": "family",
                 "owner_display": "Alice／agent-a", "current": "phase 2",
                 "next": "deploy", "blocker": "",
                 "contributors": ["Bob／agent-b"]},
                {"id": "p2", "title": "Personal deliverable", "scope": "personal_shared",
                 "owner_display": None, "deliverable_url": "https://example.com",
                 "deliverable_summary": "one line"},
            ],
            "activity": [
                {"actor_display": "Alice／agent-a", "action": "release",
                 "summary": "seed milestone", "project_id": "p1",
                 "idempotency_key": "seed-act-1"},
            ],
        }
        # preview then import through the Ingress UI
        code, text = req(self.ing_port, "/seed_preview", form={
            "csrf": server.CSRF, "seed_json": json.dumps(seed, ensure_ascii=False),
            "actor_id": self.alice, "default_owner": self.alice})
        self.assertEqual(code, 200)
        self.assertIn("seed_hash", text)
        self.assertIn("owner未確定", text)
        code, text = req(self.ing_port, "/seed_import", form={
            "csrf": server.CSRF, "seed_json": json.dumps(seed, ensure_ascii=False),
            "actor_id": self.alice, "default_owner": self.alice})
        self.assertEqual(code, 200)
        # re-import is idempotent
        code, text = req(self.ing_port, "/seed_import", form={
            "csrf": server.CSRF, "seed_json": json.dumps(seed, ensure_ascii=False),
            "actor_id": self.alice, "default_owner": self.alice})
        self.assertIn("&quot;records&quot;: 0", text)

        for query, expect in [("記憶整理", "Memory curation principles"),
                              ("投稿", "Posting rules"),      # 2-char LIKE fallback
                              ("素材", "Posting rules"),
                              ("終版", "Posting rules")]:       # substring trigram
            code, res = self.api("kb_search", {"query": query}, self.key_a)
            self.assertEqual(code, 200, res)
            self.assertTrue(res["results"], query)
            self.assertEqual(res["results"][0]["title"], expect, query)

        code, res = self.api("kb_activity", {}, self.key_a)
        self.assertTrue(any("seed milestone" in a["summary"] for a in res["activity"]))
        code, res = self.api("kb_status", {}, self.key_a)
        self.assertEqual(res["records"], 2)
        self.assertEqual(res["projects"], 2)

    def test_02_permissions_and_approval_flow(self):
        # read-only key cannot propose
        code, res = self.api("kb_propose",
                             {"body_md": "x", "reason": "y", "title": "t",
                              "idempotency_key": "t-ro"}, self.key_ro)
        self.assertEqual(code, 403)
        # propose -> not searchable -> approve via Ingress -> searchable
        code, res = self.api("kb_propose",
                             {"body_md": "新しい手順の本文", "reason": "追加",
                              "title": "New procedure", "category": "手順",
                              "summary_1line": "s", "idempotency_key": "t-prop-1"},
                             self.key_b)
        self.assertEqual(code, 200, res)
        pid = res["proposal_id"]
        code, res = self.api("kb_search", {"query": "New procedure"}, self.key_a)
        self.assertEqual(res["results"], [])
        # API approval without the kb:approve scope is refused
        code, res = self.api("kb_approve", {"proposal_id": pid}, self.key_b)
        self.assertEqual(code, 403)
        # Ingress approval
        code, text = req(self.ing_port, f"/proposal?id={pid}")
        self.assertEqual(code, 200)
        self.assertIn("新しい手順の本文", text)
        code, text = req(self.ing_port, "/decide", form={
            "csrf": server.CSRF, "id": pid, "actor_id": self.alice,
            "decision": "approve", "note": "ok"})
        self.assertEqual(code, 200)
        code, res = self.api("kb_search", {"query": "New procedure"}, self.key_a)
        self.assertEqual(len(res["results"]), 1)
        # reject requires a reason
        code, res = self.api("kb_propose",
                             {"body_md": "却下テスト", "reason": "r", "title": "Reject me",
                              "category": "注意", "summary_1line": "s",
                              "idempotency_key": "t-prop-2"}, self.key_b)
        pid2 = res["proposal_id"]
        code, text = req(self.ing_port, "/decide", form={
            "csrf": server.CSRF, "id": pid2, "actor_id": self.alice,
            "decision": "reject", "note": ""})
        self.assertEqual(code, 400)
        code, text = req(self.ing_port, "/decide", form={
            "csrf": server.CSRF, "id": pid2, "actor_id": self.alice,
            "decision": "reject", "note": "不要"})
        self.assertEqual(code, 200)

    def test_03_secret_warning(self):
        code, res = self.api("kb_propose",
                             {"body_md": "key sk-1234567890abcdefghij here",
                              "reason": "r", "title": "Secret", "category": "注意",
                              "summary_1line": "s", "idempotency_key": "t-secret"},
                             self.key_b)
        self.assertTrue(res["warnings"])

    def test_04_project_conflict_and_personal_shared(self):
        code, res = self.api("kb_projects", {"scope": "family"}, self.key_a)
        proj = [p for p in res["projects"] if p["title"] == "Shared project"][0]
        # contributor can update with the right base revision
        code, res = self.api("kb_project_upsert",
                             {"title": "Shared project", "scope": "family",
                              "current": "updated by contributor",
                              "project_id": proj["id"],
                              "base_revision_no": proj["revision_no"]}, self.key_b)
        self.assertEqual(code, 200, res)
        # stale base revision conflicts
        code, res = self.api("kb_project_upsert",
                             {"title": "Shared project", "scope": "family",
                              "current": "stale", "project_id": proj["id"],
                              "base_revision_no": proj["revision_no"]}, self.key_a)
        self.assertEqual(code, 409)
        # personal_shared: only deliverable posts
        code, res = self.api("kb_projects", {"scope": "personal_shared"}, self.key_a)
        personal = res["projects"][0]
        code, res = self.api("kb_activity_add",
                             {"action": "implement", "summary": "progress",
                              "project_id": personal["id"],
                              "idempotency_key": "t-ps-1"}, self.key_a)
        self.assertEqual(code, 403)
        code, res = self.api("kb_activity_add",
                             {"action": "post", "summary": "deliverable",
                              "project_id": personal["id"],
                              "evidence_url": "https://example.com",
                              "idempotency_key": "t-ps-2"}, self.key_a)
        self.assertEqual(code, 200, res)
        # idempotent activity
        code, res = self.api("kb_activity_add",
                             {"action": "post", "summary": "deliverable",
                              "project_id": personal["id"],
                              "idempotency_key": "t-ps-2"}, self.key_a)
        self.assertTrue(res["duplicate"])

    def test_05_revoked_key_and_sync_501(self):
        tmp = server.kb.issue_key(self.bob, ["kb:read"])
        server.kb.revoke_key(tmp)
        code, res = self.api("kb_search", {"query": "x"}, tmp)
        self.assertEqual(code, 403)
        code, res = self.api("kb_sync_pull", {"since_seq": 0}, self.key_a)
        self.assertEqual(code, 501)
        code, text = req(self.api_port, "/health")
        self.assertEqual(code, 200)

    def test_06_ingress_csrf_and_key_issue(self):
        code, text = req(self.ing_port, "/add_actor",
                         form={"person": "Eve", "agent": "agent-e"})
        self.assertEqual(code, 403)
        code, text = req(self.ing_port, "/issue_key", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "scope": ["kb:read", "kb:approve"]})
        self.assertEqual(code, 200)
        self.assertIn("kb_", text)  # shown once
        # kb:approve is issuable only when explicitly checked (admin action)
        keys = server.kb.list_keys()
        self.assertTrue(any("kb:approve" in k["scopes"] for k in keys))

    def test_07_codename_only_actors(self):
        # Ingress registration with codename only (person name omitted)
        code, text = req(self.ing_port, "/add_actor", form={
            "csrf": server.CSRF, "person": "", "agent": "agent-c"})
        self.assertEqual(code, 200)
        actors = {a["display_name"]: a for a in server.kb.list_actors()}
        self.assertIn("agent-c", actors)
        self.assertEqual(actors["agent-c"]["person_label"], "agent-c")
        self.assertEqual(actors["agent-c"]["agent_label"], "agent-c")
        # a distinct person/agent pair keeps the legacy display form
        server.kb.add_actor("Carol", "agent-d")
        actors = {a["display_name"]: a for a in server.kb.list_actors()}
        self.assertIn("Carol／agent-d", actors)
        # seed with codename-only actors and displays (person_label may be
        # equal to the codename, or omitted entirely)
        seed = {
            "actors": [{"person_label": "agent-e", "agent_label": "agent-e"},
                       {"agent_label": "agent-f"}],
            "records": [{"id": "r-code", "title": "Codename record",
                         "category": "方法", "tags": "コードネーム",
                         "summary_1line": "s", "body_md": "コードネームだけの本文。",
                         "author_display": "agent-e"}],
            "projects": [{"id": "p-code", "title": "Codename project",
                          "scope": "family", "owner_display": "agent-f",
                          "current": "c", "next": "n", "blocker": "",
                          "contributors": ["agent-e"]}],
            "activity": [{"actor_display": "agent-f", "action": "release",
                          "summary": "codename milestone", "project_id": "p-code",
                          "idempotency_key": "seed-act-code"}],
        }
        r = server.kb.import_seed(seed, self.alice, self.alice)
        self.assertEqual(r["counts"]["records"], 1)
        self.assertEqual(r["counts"]["projects"], 1)
        actors = {a["display_name"]: a for a in server.kb.list_actors()}
        self.assertIn("agent-e", actors)
        self.assertIn("agent-f", actors)
        self.assertNotIn("agent-e／agent-e", actors)
        self.assertNotIn("agent-f／agent-f", actors)
        code, res = self.api("kb_projects", {"scope": "family"}, self.key_a)
        proj = [p for p in res["projects"] if p["title"] == "Codename project"][0]
        self.assertEqual(proj["owner"], "agent-f")
        code, res = self.api("kb_project_get", {"project_id": proj["id"]}, self.key_a)
        self.assertIn("agent-e", [c["display_name"] for c in res["contributors"]])
        self.assertEqual(res["excluded"], [])
        code, res = self.api("kb_activity", {}, self.key_a)
        acts = [a for a in res["activity"] if a["summary"] == "codename milestone"]
        self.assertEqual([a["actor"] for a in acts], ["agent-f"])
        code, res = self.api("kb_search", {"query": "コードネーム"}, self.key_a)
        self.assertEqual(res["results"][0]["title"], "Codename record")
        # re-import stays idempotent
        r = server.kb.import_seed(seed, self.alice, self.alice)
        self.assertEqual(r["counts"]["records"], 0)
        self.assertEqual(r["counts"]["projects"], 0)

    def test_08_owner_correction(self):
        def project(title):
            code, res = self.api("kb_projects", {"scope": "family"}, self.key_a)
            return [p for p in res["projects"] if p["title"] == title][0]

        # old seed: owner unconfirmed -> registered under the default owner
        old_seed = {
            "actors": [{"agent_label": "agent-g"}],
            "records": [], "activity": [],
            "projects": [{"id": "p-owner", "title": "Owner project",
                          "scope": "family", "owner_display": None,
                          "current": "c", "next": "n", "blocker": "",
                          "contributors": ["Bob／agent-b"]}],
        }
        r = server.kb.import_seed(old_seed, self.alice, self.alice)
        self.assertEqual(r["counts"]["projects"], 1)
        proj = project("Owner project")
        self.assertEqual(proj["owner"], "Alice／agent-a")
        rev_before = proj["revision_no"]
        # new seed with the late-confirmed owner fixes it on re-import
        new_seed = json.loads(json.dumps(old_seed))
        new_seed["projects"][0]["owner_display"] = "agent-g"
        r = server.kb.import_seed(new_seed, self.alice, self.alice)
        self.assertEqual(r["counts"]["projects"], 0)
        self.assertEqual(r["counts"]["owner_updated"], 1)
        proj = project("Owner project")
        self.assertEqual(proj["owner"], "agent-g")
        self.assertEqual(proj["revision_no"], rev_before + 1)
        code, res = self.api("kb_activity", {"project_id": proj["id"]}, self.key_a)
        self.assertTrue(any("owner変更（seed再投入）" in a["summary"]
                            and "agent-g" in a["summary"] for a in res["activity"]))
        # re-importing the same seed is idempotent (no revision bump)
        r = server.kb.import_seed(new_seed, self.alice, self.alice)
        self.assertEqual(r["counts"]["owner_updated"], 0)
        self.assertEqual(project("Owner project")["revision_no"], rev_before + 1)
        # null / unresolved seed owners never touch the current owner
        for disp in (None, "no-such-actor"):
            s = json.loads(json.dumps(old_seed))
            s["projects"][0]["owner_display"] = disp
            r = server.kb.import_seed(s, self.alice, self.alice)
            self.assertEqual(r["counts"]["owner_updated"], 0)
            self.assertEqual(project("Owner project")["owner"], "agent-g")

        # project_upsert owner handover: contributor cannot take over,
        # an unrelated actor cannot update at all, the owner can hand over
        actors = {a["display_name"]: a for a in server.kb.list_actors()}
        key_g = server.kb.issue_key(actors["agent-g"]["id"],
                                    ["kb:read", "kb:report"])
        agent_h = server.kb.add_actor("", "agent-h")
        key_h = server.kb.issue_key(agent_h, ["kb:read", "kb:report"])
        proj = project("Owner project")
        base = {"title": "Owner project", "scope": "family", "current": "c2",
                "project_id": proj["id"], "base_revision_no": proj["revision_no"]}
        code, res = self.api("kb_project_upsert",
                             dict(base, owner_display="Bob／agent-b"), self.key_b)
        self.assertEqual(code, 403, res)
        # every registered actor auto-participates, so agent-h may update
        # progress but still cannot take ownership over
        code, res = self.api("kb_project_upsert",
                             dict(base, owner_display="agent-h"), key_h)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_project_upsert",
                             dict(base, owner_display="no-such-actor"), key_g)
        self.assertEqual(code, 400, res)
        # stale base revision still conflicts, even for the owner
        code, res = self.api("kb_project_upsert",
                             dict(base, base_revision_no=proj["revision_no"] - 1,
                                  owner_actor_id=self.alice), key_g)
        self.assertEqual(code, 409, res)
        self.assertEqual(project("Owner project")["owner"], "agent-g")
        # the current owner hands over by actor id
        code, res = self.api("kb_project_upsert",
                             dict(base, owner_actor_id=self.alice), key_g)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["owner_actor_id"], self.alice)
        proj = project("Owner project")
        self.assertEqual(proj["owner"], "Alice／agent-a")
        code, res = self.api("kb_activity", {"project_id": proj["id"]}, self.key_a)
        self.assertTrue(any("owner変更: agent-g→Alice／agent-a" in a["summary"]
                            for a in res["activity"]))
        # naming the same owner again is a plain progress update
        code, res = self.api("kb_project_upsert",
                             {"title": "Owner project", "scope": "family",
                              "current": "c3", "project_id": proj["id"],
                              "base_revision_no": proj["revision_no"],
                              "owner_display": "agent-a"}, self.key_a)
        self.assertEqual(code, 200, res)


    def test_09_exclusion_based_participation(self):
        kb = server.kb
        # a new family project: everyone participates without specification
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "c"}, self.key_a)
        self.assertEqual(code, 200, res)
        pid, rev = res["project_id"], res["revision_no"]
        self.assertEqual(res["excluded"], [])
        code, res = self.api("kb_project_get", {"project_id": pid}, self.key_a)
        names = [c["display_name"] for c in res["contributors"]]
        self.assertIn("Alice／agent-a", names)
        self.assertIn("Bob／agent-b", names)
        # bob (contributor) can update; only the owner may set exclusions
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "by bob", "project_id": pid,
                              "base_revision_no": rev}, self.key_b)
        self.assertEqual(code, 200, res)
        rev = res["revision_no"]
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "x", "project_id": pid,
                              "base_revision_no": rev,
                              "excluded_actors": ["Alice／agent-a"]}, self.key_b)
        self.assertEqual(code, 403, res)
        # owner excludes bob by codename; bob then gets 403 on update/activity
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "exclude bob", "project_id": pid,
                              "base_revision_no": rev,
                              "excluded_actors": ["agent-b"]}, self.key_a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["excluded"], ["Bob／agent-b"])
        rev = res["revision_no"]
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "by bob again", "project_id": pid,
                              "base_revision_no": rev}, self.key_b)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_activity_add",
                             {"action": "progress", "summary": "s",
                              "project_id": pid, "idempotency_key": "t-excl-1"},
                             self.key_b)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_project_get", {"project_id": pid}, self.key_a)
        self.assertNotIn("Bob／agent-b",
                         [c["display_name"] for c in res["contributors"]])
        self.assertEqual([c["display_name"] for c in res["excluded"]],
                         ["Bob／agent-b"])
        # the owner cannot be excluded; unknown names are a 400
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "x", "project_id": pid,
                              "base_revision_no": rev,
                              "excluded_actors": ["agent-a"]}, self.key_a)
        self.assertEqual(code, 400, res)
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "x", "project_id": pid,
                              "base_revision_no": rev,
                              "excluded_actors": ["no-such-actor"]}, self.key_a)
        self.assertEqual(code, 400, res)
        # seed re-import (no excluded key) must not bring bob back, and a
        # newly registered actor auto-joins but the exclusion persists
        seed = {"actors": [{"person_label": "Bob", "agent_label": "agent-b"}],
                "records": [], "activity": [],
                "projects": [{"id": "p-excl", "title": "Seed exclusion project",
                              "scope": "family", "owner_display": "Alice／agent-a",
                              "current": "c", "next": "n", "blocker": ""}]}
        kb.import_seed(seed, self.alice, self.alice)
        code, res = self.api("kb_projects", {"scope": "family"}, self.key_a)
        seed_pid = [p for p in res["projects"]
                    if p["title"] == "Seed exclusion project"][0]["id"]
        code, res = self.api("kb_project_get", {"project_id": seed_pid}, self.key_a)
        self.assertIn("Bob／agent-b",
                      [c["display_name"] for c in res["contributors"]])
        # exclude bob there via the Ingress UI (owner only)
        code, text = req(self.ing_port, "/project_exclusions", form={
            "csrf": server.CSRF, "project_id": seed_pid,
            "actor_id": self.bob, "excluded": [self.bob]})
        self.assertEqual(code, 403)
        code, text = req(self.ing_port, "/project_exclusions", form={
            "csrf": server.CSRF, "project_id": seed_pid,
            "actor_id": self.alice, "excluded": [self.bob]})
        self.assertEqual(code, 200)
        kb.import_seed(seed, self.alice, self.alice)  # re-import: stays excluded
        agent_i = kb.add_actor("", "agent-i")  # new actor auto-joins family PJs
        code, res = self.api("kb_project_get", {"project_id": seed_pid}, self.key_a)
        names = [c["display_name"] for c in res["contributors"]]
        self.assertNotIn("Bob／agent-b", names)
        self.assertIn("agent-i", names)
        self.assertEqual([c["display_name"] for c in res["excluded"]],
                         ["Bob／agent-b"])
        # a seed with an explicit excluded list sets it; clearing restores
        seed2 = json.loads(json.dumps(seed))
        seed2["projects"][0]["excluded"] = []
        kb.import_seed(seed2, self.alice, self.alice)
        code, res = self.api("kb_project_get", {"project_id": seed_pid}, self.key_a)
        self.assertIn("Bob／agent-b",
                      [c["display_name"] for c in res["contributors"]])
        self.assertEqual(res["excluded"], [])
        # owner clears the API exclusion; bob can update again
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "clear", "project_id": pid,
                              "base_revision_no": rev,
                              "excluded_actors": []}, self.key_a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["excluded"], [])
        code, res = self.api("kb_project_upsert",
                             {"title": "Exclusion project", "scope": "family",
                              "current": "bob back", "project_id": pid,
                              "base_revision_no": res["revision_no"]}, self.key_b)
        self.assertEqual(code, 200, res)
        # personal_shared is out of scope: no auto-participation, no exclusion
        code, res = self.api("kb_project_upsert",
                             {"title": "Personal exclusion", "scope": "personal_shared",
                              "current": "c"}, self.key_a)
        self.assertEqual(code, 200, res)
        personal_pid = res["project_id"]
        code, res = self.api("kb_project_get", {"project_id": personal_pid},
                             self.key_a)
        self.assertEqual(res["contributors"], [])
        code, res = self.api("kb_project_upsert",
                             {"title": "Personal exclusion",
                              "scope": "personal_shared", "current": "x",
                              "project_id": personal_pid, "base_revision_no": 1,
                              "excluded_actors": ["agent-b"]}, self.key_a)
        self.assertEqual(code, 400, res)
        code, res = self.api("kb_activity_add",
                             {"action": "post", "summary": "deliverable",
                              "project_id": personal_pid,
                              "idempotency_key": "t-excl-ps"}, self.key_b)
        self.assertEqual(code, 403, res)

    def test_10_project_delete_and_merge(self):
        kb = server.kb
        # target (owner alice, bob excluded) and duplicate source
        # (owner bob, alice excluded) with its own history/progress
        code, res = self.api("kb_project_upsert",
                             {"title": "Merge target", "scope": "family",
                              "current": "target current", "next": "target next",
                              "excluded_actors": ["agent-b"]}, self.key_a)
        self.assertEqual(code, 200, res)
        target = res["project_id"]
        code, res = self.api("kb_project_upsert",
                             {"title": "Merge target (duplicate)",
                              "scope": "family", "current": "source current",
                              "next": "source next", "blocker": "source blocker",
                              "excluded_actors": ["agent-a"]}, self.key_b)
        self.assertEqual(code, 200, res)
        source = res["project_id"]
        code, res = self.api("kb_activity_add",
                             {"action": "progress", "summary": "source work",
                              "project_id": source,
                              "idempotency_key": "t-merge-1"}, self.key_b)
        self.assertEqual(code, 200, res)
        # API cannot delete or merge
        for op in ("kb_project_delete", "kb_project_merge"):
            code, res = self.api(op, {"project_id": source,
                                      "source_id": source,
                                      "target_id": target}, self.key_a)
            self.assertEqual(code, 403, (op, res))
        # Ingress merge requires the confirmation checkbox
        code, text = req(self.ing_port, "/project_merge", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "source_id": source, "target_id": target, "reason": "duplicate"})
        self.assertEqual(code, 400)
        # same-project and unknown-project merges are errors
        with self.assertRaises(Exception):
            kb.merge_projects_as(self.alice, target, target)
        with self.assertRaises(Exception):
            kb.merge_projects_as(self.alice, "no-such-id", target)
        with self.assertRaises(Exception):
            kb.merge_projects_as(self.alice, source, "no-such-id")
        # merge via Ingress
        code, text = req(self.ing_port, "/project_merge", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "source_id": source, "target_id": target,
            "reason": "duplicate registration", "confirm": "yes"})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_projects", {}, self.key_a)
        titles = [p["title"] for p in res["projects"]]
        self.assertIn("Merge target", titles)
        self.assertNotIn("Merge target (duplicate)", titles)
        code, res = self.api("kb_project_get", {"project_id": target},
                             self.key_a)
        # target progress and owner unchanged; source progress kept in history
        self.assertEqual(res["project"]["current"], "target current")
        self.assertEqual(res["project"]["next"], "target next")
        self.assertEqual(res["project"]["owner"], "Alice／agent-a")
        summaries = [a["summary"] for a in res["activity"]]
        self.assertTrue(any("source work" in s for s in summaries))
        self.assertTrue(any("統合" in s and "source current" in s
                            for s in summaries))
        # exclusions unioned (exclusion wins), but target owner never excluded:
        # bob was excluded on target, alice only on source -> only bob stays
        self.assertEqual([c["display_name"] for c in res["excluded"]],
                         ["Bob／agent-b"])
        self.assertIn("Alice／agent-a",
                      [c["display_name"] for c in res["contributors"]])
        # delete: reason + confirmation required, history kept
        code, res = self.api("kb_project_upsert",
                             {"title": "Delete me", "scope": "family",
                              "current": "c"}, self.key_a)
        self.assertEqual(code, 200, res)
        doomed = res["project_id"]
        code, res = self.api("kb_activity_add",
                             {"action": "progress", "summary": "doomed work",
                              "project_id": doomed,
                              "idempotency_key": "t-del-1"}, self.key_a)
        self.assertEqual(code, 200, res)
        code, text = req(self.ing_port, "/project_delete", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "project_id": doomed, "reason": "mistake"})
        self.assertEqual(code, 400)  # no confirmation
        code, text = req(self.ing_port, "/project_delete", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "project_id": doomed, "reason": "", "confirm": "yes"})
        self.assertEqual(code, 400)  # reason required
        code, text = req(self.ing_port, "/project_delete", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "project_id": doomed, "reason": "mistake", "confirm": "yes"})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_projects", {}, self.key_a)
        self.assertNotIn("Delete me", [p["title"] for p in res["projects"]])
        code, res = self.api("kb_project_get", {"project_id": doomed},
                             self.key_a)
        self.assertEqual(code, 404, res)
        code, res = self.api("kb_activity", {"limit": 100}, self.key_a)
        summaries = [a["summary"] for a in res["activity"]]
        self.assertTrue(any("doomed work" in s for s in summaries))
        self.assertTrue(any(s.startswith("削除: Delete me") for s in summaries))
        # deleting again is an error, not a silent success
        with self.assertRaises(Exception):
            kb.delete_project_as(self.alice, doomed, "again")

    def test_11_ingress_ui_smoke(self):
        # Every Ingress page renders with the design tokens, sidebar nav
        # and inline SVG icons; no JavaScript and no external assets, so
        # the CSP (default-src 'none') is unchanged.
        for path in ("/", "/records", "/projects", "/activity",
                     "/actors", "/seed"):
            code, text = req(self.ing_port, path)
            self.assertEqual(code, 200, (path, text[:200]))
            self.assertIn("--background", text, path)
            self.assertIn("prefers-color-scheme:dark", text, path)
            self.assertIn("<aside>", text, path)
            self.assertIn("<svg", text, path)
            self.assertNotIn("<script", text, path)
            self.assertNotIn("http://", text, path)
            self.assertNotIn("https://", text, path)
        # project cards: badges, participant avatars, search/filter
        code, text = req(self.ing_port, "/projects")
        self.assertIn("class='grid'", text)
        self.assertIn("class='badge", text)
        self.assertIn("class='avatar'", text)
        self.assertIn("参加者", text)
        code, text = req(self.ing_port, "/projects?q=Merge%20target")
        self.assertIn("Merge target", text)
        code, text = req(self.ing_port, "/projects?q=no-such-project-xyz")
        self.assertIn("該当するプロジェクトはありません", text)
        code, text = req(self.ing_port, "/projects?scope=personal_shared")
        self.assertEqual(code, 200, text)
        # knowledge list + search
        code, text = req(self.ing_port, "/records")
        self.assertIn("知識", text)
        code, text = req(self.ing_port, "/records?q=no-such-record-xyz")
        self.assertIn("該当する知識レコードはありません", text)
        # activity timeline + search
        code, text = req(self.ing_port, "/activity")
        self.assertIn("class='timeline'", text)
        # destructive actions stay behind a confirmation disclosure
        code, text = req(self.ing_port, "/projects")
        self.assertIn("details class='danger'", text)
        self.assertIn("name='confirm'", text)
        # CSP header is unchanged (checked on a raw response)
        r = urllib.request.Request(f"http://127.0.0.1:{self.ing_port}/")
        with urllib.request.urlopen(r, timeout=10) as resp:
            csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("script-src", csp)

    def test_12_attachments_and_project_links(self):
        import base64
        import hashlib
        kb = server.kb
        # project links: set on create, kept on progress-only update,
        # cleared with "", invalid scheme rejected
        code, res = self.api("kb_project_upsert",
                             {"title": "Attach target", "scope": "family",
                              "current": "c1",
                              "discord_thread_url":
                                  "https://discord.com/channels/1/2",
                              "repo_url": "https://github.com/example/repo"},
                             self.key_a)
        self.assertEqual(code, 200, res)
        pid = res["project_id"]
        code, res = self.api("kb_project_get", {"project_id": pid}, self.key_a)
        self.assertEqual(res["project"]["discord_thread_url"],
                         "https://discord.com/channels/1/2")
        self.assertEqual(res["project"]["repo_url"],
                         "https://github.com/example/repo")
        self.assertEqual(res["attachments"], [])
        code, res = self.api("kb_project_upsert",
                             {"project_id": pid, "title": "Attach target",
                              "scope": "family", "current": "c2",
                              "base_revision_no": 1}, self.key_a)
        self.assertEqual(code, 200, res)
        code, res = self.api("kb_project_get", {"project_id": pid}, self.key_a)
        self.assertEqual(res["project"]["discord_thread_url"],
                         "https://discord.com/channels/1/2")  # not wiped
        code, res = self.api("kb_project_upsert",
                             {"project_id": pid, "title": "Attach target",
                              "scope": "family", "current": "c2",
                              "discord_thread_url": "javascript:alert(1)"},
                             self.key_a)
        self.assertEqual(code, 400, res)

        # upload via API (base64), list metadata, fetch round-trip
        body = "# 手順\n\n## 準備\n材料をそろえる。\n\n## 実行\nスクリプトで送る。\n".encode()
        code, res = self.api("kb_attach",
                             {"filename": "手順メモ.md", "project_id": pid,
                              "content_b64": base64.b64encode(body).decode()},
                             self.key_a)
        self.assertEqual(code, 200, res)
        aid = res["attachment_id"]
        self.assertEqual(res["size"], len(body))
        self.assertEqual(res["sha256"], hashlib.sha256(body).hexdigest())
        code, res = self.api("kb_attachments", {"project_id": pid}, self.key_b)
        self.assertEqual(code, 200, res)
        self.assertEqual([a["filename"] for a in res["attachments"]],
                         ["手順メモ.md"])
        self.assertNotIn("content_b64", res["attachments"][0])
        code, res = self.api("kb_fetch", {"attachment_id": aid}, self.key_ro)
        self.assertEqual(code, 200, res)
        self.assertEqual(base64.b64decode(res["content_b64"]), body)

        # record attachment
        code, res = self.api("kb_search", {"query": "記憶整理"}, self.key_a)
        rid = res["results"][0]["id"]
        code, res = self.api("kb_attach",
                             {"filename": "note.txt", "record_id": rid,
                              "content_b64": base64.b64encode(b"hello").decode()},
                             self.key_a)
        self.assertEqual(code, 200, res)
        code, res = self.api("kb_attachments", {"record_id": rid}, self.key_a)
        self.assertEqual(len(res["attachments"]), 1)

        # validation: extension, traversal name, empty, bad base64,
        # both/neither target, oversize
        for payload in (
                {"filename": "evil.exe", "project_id": pid,
                 "content_b64": base64.b64encode(b"x").decode()},
                {"filename": "../escape.md", "project_id": pid,
                 "content_b64": base64.b64encode(b"x").decode()},
                {"filename": "a.md", "project_id": pid, "content_b64": ""},
                {"filename": "a.md", "project_id": pid,
                 "content_b64": "!!!not-base64!!!"},
                {"filename": "a.md", "project_id": pid, "record_id": rid,
                 "content_b64": base64.b64encode(b"x").decode()},
                {"filename": "a.md",
                 "content_b64": base64.b64encode(b"x").decode()},
                {"filename": "big.md", "project_id": pid,
                 "content_b64": base64.b64encode(
                     b"x" * (10 * 1024 * 1024 + 1)).decode()}):
            code, res = self.api("kb_attach", payload, self.key_a)
            self.assertEqual(code, 400, (payload["filename"], res))

        # permissions: read-only key cannot attach; excluded actor cannot
        # attach/list/fetch; delete is Ingress-only (API 403)
        code, res = self.api("kb_attach",
                             {"filename": "a.md", "project_id": pid,
                              "content_b64": base64.b64encode(b"x").decode()},
                             self.key_ro)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_attachment_delete",
                             {"attachment_id": aid}, self.key_a)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_project_upsert",
                             {"title": "Attach excluded", "scope": "family",
                              "excluded_actors": ["agent-b"]}, self.key_a)
        self.assertEqual(code, 200, res)
        epid = res["project_id"]
        code, res = self.api("kb_attach",
                             {"filename": "a.md", "project_id": epid,
                              "content_b64": base64.b64encode(b"x").decode()},
                             self.key_a)
        self.assertEqual(code, 200, res)
        eaid = res["attachment_id"]
        for op, payload in (("kb_attach", {"filename": "b.md",
                                           "project_id": epid,
                                           "content_b64": "eA=="}),
                            ("kb_attachments", {"project_id": epid}),
                            ("kb_fetch", {"attachment_id": eaid})):
            code, res = self.api(op, payload, self.key_b)
            self.assertEqual(code, 403, (op, res))

        # Ingress: upload (multipart), download, list on project page, delete
        boundary = "----kbtestboundary"
        parts = []
        for name, value in (("csrf", server.CSRF), ("actor_id", self.alice),
                            ("project_id", pid)):
            parts.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                         f"name=\"{name}\"\r\n\r\n{value}\r\n")
        head = (f"--{boundary}\r\nContent-Disposition: form-data; "
                f"name=\"file\"; filename=\"ingress.txt\"\r\n"
                f"Content-Type: text/plain\r\n\r\n").encode()
        raw = ("".join(parts).encode() + head + b"from ingress"
               + f"\r\n--{boundary}--\r\n".encode())
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.ing_port}/attachment_upload", data=raw,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST")
        with urllib.request.urlopen(r, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
        code, res = self.api("kb_attachments", {"project_id": pid}, self.key_a)
        names = [a["filename"] for a in res["attachments"]]
        self.assertIn("ingress.txt", names)
        iaid = [a["id"] for a in res["attachments"]
                if a["filename"] == "ingress.txt"][0]
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.ing_port}/attachment?id={iaid}")
        with urllib.request.urlopen(r, timeout=10) as resp:
            self.assertEqual(resp.read(), b"from ingress")
            self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        code, text = req(self.ing_port, "/projects")
        self.assertIn("添付ファイル", text)
        self.assertIn("手順メモ.md", text)
        self.assertIn("https://discord.com/channels/1/2", text)
        code, text = req(self.ing_port, "/attachment_delete", form={
            "csrf": server.CSRF, "actor_id": self.alice, "attachment_id": iaid})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_fetch", {"attachment_id": iaid}, self.key_a)
        self.assertEqual(code, 404, res)

        # merge moves attachments; project delete removes them
        code, res = self.api("kb_project_upsert",
                             {"title": "Attach merge dst", "scope": "family"},
                             self.key_a)
        dst = res["project_id"]
        kb.merge_projects_as(self.alice, epid, dst, "duplicate")
        code, res = self.api("kb_attachments", {"project_id": dst}, self.key_a)
        self.assertEqual([a["id"] for a in res["attachments"]], [eaid])
        kb.delete_project_as(self.alice, dst, "cleanup")
        code, res = self.api("kb_fetch", {"attachment_id": eaid}, self.key_a)
        self.assertEqual(code, 404, res)
        # status counts attachments; export carries metadata only
        code, res = self.api("kb_status", {}, self.key_a)
        self.assertGreaterEqual(res["attachments"], 2)
        self.assertIn("attachments", kb.export())
        self.assertIn("手順メモ.md", kb.export_markdown())

    def test_13_status_reports_version(self):
        code, res = self.api("kb_status", {}, self.key_a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["version"], server.kb.__class__.__module__ and
                         __import__("kb").ADDON_VERSION)
        # constant must match config.yaml and versions.json
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "family-kb", "config.yaml"),
                  encoding="utf-8") as f:
            self.assertIn(f'version: "{res["version"]}"', f.read())
        with open(os.path.join(root, "versions.json"), encoding="utf-8") as f:
            versions = json.load(f)
        self.assertEqual(versions["addon"], res["version"])
        for key in ("integration", "tools", "familypod"):
            self.assertTrue(versions[key])

    def test_14_search_empty_query_and_tags(self):
        # empty/omitted query: category-only filter, no 502/500
        for payload in ({"category": "方法"}, {"query": "", "category": "方法"},
                        {"query": None, "category": "方法"}):
            code, res = self.api("kb_search", payload, self.key_a)
            self.assertEqual(code, 200, res)
            self.assertEqual(res["method"], "filter")
            self.assertTrue(res["results"])
            self.assertTrue(all(r["category"] == "方法" for r in res["results"]))
        # no conditions at all: most recent first, limit applies
        code, res = self.api("kb_search", {"limit": 2}, self.key_a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["method"], "recent")
        self.assertEqual(len(res["results"]), 2)
        # tags: string and list, exact token match, ANDed
        for tags in ("Discord", ["Discord"], "Discord,投稿", ["Discord", "投稿"]):
            code, res = self.api("kb_search", {"tags": tags}, self.key_a)
            self.assertEqual(code, 200, res)
            self.assertEqual([r["title"] for r in res["results"]],
                             ["Posting rules"], tags)
        # partial tag does not match; unknown tag is 0 results, not an error
        for tags in ("Disc", "存在しないタグ", ["Discord", "記憶整理"]):
            code, res = self.api("kb_search", {"tags": tags}, self.key_a)
            self.assertEqual(code, 200, res)
            self.assertEqual(res["results"], [], tags)
        # tags combine with query and category
        code, res = self.api("kb_search",
                             {"query": "投稿", "tags": ["Discord"]}, self.key_a)
        self.assertEqual([r["title"] for r in res["results"]], ["Posting rules"])
        code, res = self.api("kb_search",
                             {"category": "方法", "tags": "Discord"}, self.key_a)
        self.assertEqual(res["results"], [])
        # bad types are a clear 400, never 502
        for payload in ({"query": 123}, {"tags": [123]}, {"category": ["方法"]}):
            code, res = self.api("kb_search", payload, self.key_a)
            self.assertEqual(code, 400, res)
            self.assertIn("400", res["error"])

    def test_15_permission_edit_and_approval_substitution(self):
        kb = server.kb
        # a fresh actor + key without kb:approve
        carol = kb.add_actor("", "agent-approver")
        key_c = kb.issue_key(carol, ["kb:read", "kb:propose", "kb:report"])
        code, res = self.api("kb_propose",
                             {"body_md": "代替承認テスト本文", "reason": "r",
                              "title": "Substitute approval", "category": "手順",
                              "summary_1line": "s", "idempotency_key": "t-sub-1"},
                             self.key_b)
        pid = res["proposal_id"]
        # no kb:approve scope -> pending list and approve both 403
        code, res = self.api("kb_proposals_pending", {}, key_c)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_approve",
                             {"proposal_id": pid, "reason": "急ぎ"}, key_c)
        self.assertEqual(code, 403, res)
        # permission changes over the API are always refused
        key_row = [k for k in kb.list_keys()
                   if k["actor_id"] == carol and not k["revoked_at"]][0]
        for op in ("kb_set_key_scopes", "kb_set_actor_status"):
            code, res = self.api(op, {"key_id": key_row["id"],
                                      "actor_id": carol,
                                      "scopes": ["kb:approve"]}, key_c)
            self.assertEqual(code, 403, (op, res))
        # admin grants kb:approve via Ingress permission edit; the same
        # key works immediately without re-issue
        code, text = req(self.ing_port, "/actors")
        self.assertEqual(code, 200)
        self.assertIn("権限編集", text)
        self.assertIn("無効化", text)
        code, text = req(self.ing_port, "/set_key_scopes", form={
            "csrf": server.CSRF, "operator_id": self.alice,
            "key_id": key_row["id"],
            "scope": ["kb:read", "kb:propose", "kb:report", "kb:approve"]})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_proposals_pending", {}, key_c)
        self.assertEqual(code, 200, res)
        self.assertTrue(any(p["id"] == pid for p in res["proposals"]))
        self.assertNotIn("body_md", res["proposals"][0])
        # reason is mandatory for approve and reject (400 without)
        code, res = self.api("kb_approve", {"proposal_id": pid}, key_c)
        self.assertEqual(code, 400, res)
        code, res = self.api("kb_reject",
                             {"proposal_id": pid, "reason": "  "}, key_c)
        self.assertEqual(code, 400, res)
        # approve with reason -> searchable; history marks substitution
        code, res = self.api("kb_approve",
                             {"proposal_id": pid, "reason": "急ぐため代替承認"},
                             key_c)
        self.assertEqual(code, 200, res)
        self.assertFalse(res["self_approved"])
        code, res = self.api("kb_search", {"query": "Substitute approval"},
                             self.key_a)
        self.assertEqual(len(res["results"]), 1)
        code, res = self.api("kb_activity", {"limit": 50}, self.key_a)
        self.assertTrue(any("承認代替API" in a["summary"]
                            and "急ぐため代替承認" in a["summary"]
                            for a in res["activity"]))
        self.assertTrue(any("キー権限変更" in a["summary"]
                            and "kb:approve" in a["summary"]
                            for a in res["activity"]))
        # self-approval is marked; secret-warning approval is marked too
        code, res = self.api("kb_propose",
                             {"body_md": "自己承認テスト sk-1234567890abcdefghij",
                              "reason": "r", "title": "Self approval",
                              "category": "注意", "summary_1line": "s",
                              "idempotency_key": "t-sub-2"}, key_c)
        pid2 = res["proposal_id"]
        self.assertTrue(res["warnings"])
        code, res = self.api("kb_approve",
                             {"proposal_id": pid2, "reason": "確認済み"}, key_c)
        self.assertEqual(code, 200, res)
        self.assertTrue(res["self_approved"])
        self.assertTrue(res["secret_warning"])
        code, res = self.api("kb_activity", {"limit": 50}, self.key_a)
        self.assertTrue(any("自己承認" in a["summary"]
                            and "秘密情報警告あり" in a["summary"]
                            for a in res["activity"]))
        # scope removal takes effect immediately too
        code, text = req(self.ing_port, "/set_key_scopes", form={
            "csrf": server.CSRF, "operator_id": self.alice,
            "key_id": key_row["id"], "scope": ["kb:read"]})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_proposals_pending", {}, key_c)
        self.assertEqual(code, 403, res)
        code, res = self.api("kb_propose",
                             {"body_md": "x", "reason": "y", "title": "t",
                              "idempotency_key": "t-sub-3"}, key_c)
        self.assertEqual(code, 403, res)
        # disabling the actor makes all of its keys 403; re-enable restores
        code, text = req(self.ing_port, "/set_actor_status", form={
            "csrf": server.CSRF, "operator_id": self.alice,
            "actor_id": carol, "status": "disabled"})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_status", {}, key_c)
        self.assertEqual(code, 403, res)
        self.assertIn("無効化", res["error"])
        code, text = req(self.ing_port, "/set_actor_status", form={
            "csrf": server.CSRF, "operator_id": self.alice,
            "actor_id": carol, "status": "active"})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_status", {}, key_c)
        self.assertEqual(code, 200, res)
        code, res = self.api("kb_activity", {"limit": 50}, self.key_a)
        self.assertTrue(any("actor無効化" in a["summary"] for a in res["activity"]))
        self.assertTrue(any("actor有効化" in a["summary"] for a in res["activity"]))

    def test_16_supersede_and_deprecate(self):
        kb = server.kb
        key_appr = kb.issue_key(self.alice, ["kb:read", "kb:propose",
                                             "kb:report", "kb:approve"])
        def propose_approve(title, body, idem, **extra):
            code, res = self.api("kb_propose", {
                "body_md": body, "reason": "r", "title": title,
                "category": "手順", "summary_1line": title,
                "idempotency_key": idem, **extra}, self.key_a)
            self.assertEqual(code, 200, res)
            return res
        def approve(pid):
            code, res = self.api("kb_approve",
                                 {"proposal_id": pid, "reason": "確認済み"},
                                 key_appr)
            self.assertEqual(code, 200, res)
            return res
        # old version, then a replacement proposal that supersedes it
        old = approve(propose_approve(
            "Tool versions", "addon 1.0.7", "t-sup-1")["proposal_id"])
        old_id = old["record_id"]
        prop = propose_approve("Tool versions", "addon 1.0.10", "t-sup-2",
                               supersedes=old_id)
        self.assertEqual(prop["supersedes_record_id"], old_id)
        self.assertEqual(prop["supersedes_title"], "Tool versions")
        # pending list (API + Ingress) shows the replacement target
        code, res = self.api("kb_proposals_pending", {}, key_appr)
        pend = [x for x in res["proposals"] if x["id"] == prop["proposal_id"]]
        self.assertEqual(pend[0]["supersedes_title"], "Tool versions")
        code, text = req(self.ing_port, f"/proposal?id={prop['proposal_id']}")
        self.assertEqual(code, 200)
        self.assertIn("置き換え対象", text)
        # rejection leaves the old record current
        code, res = self.api("kb_reject",
                             {"proposal_id": prop["proposal_id"],
                              "reason": "まだ早い"}, key_appr)
        self.assertEqual(code, 200, res)
        self.assertIsNone(res["superseded_record_id"])
        code, res = self.api("kb_search", {"query": "Tool versions"},
                             self.key_a)
        self.assertEqual([r["id"] for r in res["results"]], [old_id])
        # approval supersedes: old leaves search/list, get shows successor
        prop2 = propose_approve("Tool versions", "addon 1.0.10", "t-sup-3",
                                supersedes=old_id)
        new = approve(prop2["proposal_id"])
        self.assertEqual(new["superseded_record_id"], old_id)
        new_id = new["record_id"]
        self.assertNotEqual(new_id, old_id)
        code, res = self.api("kb_search", {"query": "Tool versions"},
                             self.key_a)
        self.assertEqual([r["id"] for r in res["results"]], [new_id])
        code, res = self.api("kb_list_recent", {"limit": 50}, self.key_a)
        self.assertNotIn(old_id, [r["id"] for r in res["results"]])
        code, res = self.api("kb_get", {"id": old_id}, self.key_a)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["status"], "superseded")
        self.assertEqual(res["superseded_by"], new_id)
        self.assertEqual(res["superseded_by_title"], "Tool versions")
        # invalid supersedes targets are 400
        code, res = self.api("kb_propose", {
            "body_md": "x", "reason": "r", "title": "t",
            "idempotency_key": "t-sup-4", "supersedes": old_id}, self.key_a)
        self.assertEqual(code, 400, res)  # already superseded
        code, res = self.api("kb_propose", {
            "body_md": "x", "reason": "r", "title": "t",
            "idempotency_key": "t-sup-5", "supersedes": "nope"}, self.key_a)
        self.assertEqual(code, 400, res)
        code, res = self.api("kb_propose", {
            "body_md": "x", "reason": "r", "title": "t",
            "idempotency_key": "t-sup-6", "supersedes": new_id,
            "record_id": new_id}, self.key_a)
        self.assertEqual(code, 400, res)  # revision + supersede conflict
        # manual deprecate: kb:approve only, reason mandatory
        dup = approve(propose_approve(
            "Duplicate note", "old copy", "t-sup-7")["proposal_id"])
        dup_id = dup["record_id"]
        code, res = self.api("kb_deprecate",
                             {"record_id": dup_id, "reason": "重複"},
                             self.key_a)
        self.assertEqual(code, 403, res)  # no kb:approve scope
        code, res = self.api("kb_deprecate",
                             {"record_id": dup_id, "reason": ""}, key_appr)
        self.assertEqual(code, 400, res)
        code, res = self.api("kb_deprecate",
                             {"record_id": dup_id, "reason": "新版と重複"},
                             key_appr)
        self.assertEqual(code, 200, res)
        self.assertEqual(res["status"], "deprecated")
        code, res = self.api("kb_search", {"query": "Duplicate note"},
                             self.key_a)
        self.assertEqual(res["results"], [])
        code, res = self.api("kb_deprecate",
                             {"record_id": dup_id, "reason": "again"},
                             key_appr)
        self.assertEqual(code, 400, res)  # already expired
        # Ingress records page: hidden by default, toggle shows them,
        # and the admin deprecate form works
        code, text = req(self.ing_port, "/records?q=Tool+versions")
        self.assertEqual(code, 200)
        self.assertNotIn("置き換え済み →", text)
        code, text = req(self.ing_port,
                         "/records?q=Tool+versions&show_all=1")
        self.assertIn("置き換え済み →", text)
        code, text = req(self.ing_port, "/record_deprecate", form={
            "csrf": server.CSRF, "actor_id": self.alice,
            "record_id": new_id, "reason": "整理のため"})
        self.assertEqual(code, 200, text)
        code, res = self.api("kb_get", {"id": new_id}, self.key_a)
        self.assertEqual(res["status"], "deprecated")
        code, res = self.api("kb_activity", {"limit": 50}, self.key_a)
        self.assertTrue(any("旧版「Tool versions」を置き換え" in a["summary"]
                            for a in res["activity"]))
        self.assertTrue(any("失効: Duplicate note" in a["summary"]
                            and "新版と重複" in a["summary"]
                            for a in res["activity"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
