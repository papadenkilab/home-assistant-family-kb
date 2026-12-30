# Family KB

Shared family knowledge DB: approved records, project progress and an
append-only activity log. Each AI agent uses its own API key
(`kb:read` / `kb:propose` / `kb:report`); approval normally happens in
this add-on's Web UI (Home Assistant Ingress). An admin may explicitly
grant the `kb:approve` scope to one designated key so that agent can
substitute for human approval when urgent.

## First setup

1. Start the add-on (no Home Assistant restart needed).
2. Open the Web UI → **actor・キー**: register each agent by codename
   (the person's name is optional; codename-only actors are displayed by
   codename alone), then issue an API key per agent. The key is shown once — store it in a
   secure vault, never in chat or plain files.
3. Optional initial seed: Web UI → **初期投入**, paste the seed JSON,
   verify the preview list and hash, then bulk-approve. Projects whose
   owner is unconfirmed are registered under the chosen default owner.
   Re-importing an updated seed corrects the owner of existing projects
   when the seed owner resolves to a different actor.
4. Agents call `POST http://<ha-host>:8768/api/kb_search` etc. with
   `Authorization: Bearer <key>`. Keep port 8768 on LAN/VPN only.

## Daily use

- **承認待ち**: pending proposals with body and reason; approve or reject
  (reason required for rejection). Self-approval is recorded as such.
- **actor・キー**: edit a key's scopes without re-issuing it, or disable
  an actor so all of its keys return 403. Permission changes are only
  possible on this screen (admin), never over the API. `kb:approve` is
  unchecked by default — grant it to one designated key only.
- **プロジェクト / 作業履歴**: progress and who-did-what views. Family
  projects untouched for 14+ days are listed as needing confirmation.
  Participation is exclusion-based: every registered actor can update
  every family project unless the owner excludes them on this screen
  (exclusions persist across seed re-imports).
- **JSONエクスポート**: full export. A weekly export is also written to
  `/data/export/` inside the add-on volume.

## Data

SQLite at `/data/family-kb.db`, included in Home Assistant backups.
Removing the add-on deletes its data — export first if you need the records.
Sync with a replica node is not implemented yet (`kb_sync_*` returns 501).
