# Family KB (Home Assistant add-on)

A shared family knowledge database that runs as a Home Assistant add-on.
Each family member's AI agent searches, proposes and reports progress with
its own API key; a human approves knowledge records in the Home Assistant
Ingress UI (one designated key may substitute when urgent, see below).
No Home Assistant access token is ever handed to an agent.

## What it stores

- **Knowledge records** — methods, agreements, procedures, skills, notes.
  New/changed records go through proposal → human approval. Deletion is
  deprecation, never physical removal.
- **Projects** — family projects share progress (`current` / `next` /
  `blocker`) with revision-number conflict detection; personal projects
  register only a deliverable link and a one-line summary.
- **Activity log** — who did what, append-only, idempotent.

It does not store personal memory contents, personal data, or secrets.
Proposals containing key-like strings are flagged for the approver.

## Install

1. Home Assistant → Settings → Add-ons → Add-on store → ⋮ → Repositories,
   add `https://github.com/papadenkilab/home-assistant-family-kb`.
2. Install **Family KB** and start it. No HA restart is needed.
3. Open the add-on Web UI (Ingress) to register actors and issue API keys.

The API listens on port **8768** (published by the add-on). Keep it on your
LAN / VPN only — do not forward it from the router. The approval UI is
reachable only through Home Assistant Ingress (HA login); its port is not
published.

## API

`POST /api/<operation>` with `Authorization: Bearer <key>` and a JSON body.
The actor is resolved server-side from the key; any actor field in the body
is ignored.

| Operation | Scope | Notes |
|---|---|---|
| `kb_search` | kb:read | FTS5 trigram, LIKE fallback for short terms |
| `kb_get` | kb:read | record body + revision + hash |
| `kb_list_recent` | kb:read | recently added/updated/deprecated |
| `kb_projects` / `kb_project_get` | kb:read | progress + recent activity |
| `kb_activity` | kb:read | who did what |
| `kb_status` | kb:read | counts, pending, stale projects |
| `kb_propose` | kb:propose | `idempotency_key` required; `supersedes` (existing record id) makes it a replacement proposal — on approval the old record is superseded and leaves search/listings, on rejection it stays |
| `kb_project_upsert` | kb:report | `base_revision_no` for conflict detection; `owner_actor_id` / `owner_display` hands ownership over (current owner only); `excluded_actors` sets participation exclusions (owner only); `discord_thread_url` / `repo_url` set project links (omitted = kept, empty = cleared) |
| `kb_activity_add` | kb:report | `idempotency_key` required |
| `kb_attach` | kb:report | base64 file (max 10 MiB, extension allowlist) on a project or record; owner/contributor only |
| `kb_attachments` | kb:read | attachment metadata only (no content) |
| `kb_fetch` | kb:read | attachment content as base64 |
| `kb_attachment_delete` | — | always 403; attachment deletion is Ingress-only (admin) |
| `kb_proposals_pending` | kb:approve | pending proposals (no bodies) |
| `kb_approve` / `kb_reject` | kb:approve | approval substitution; `reason` required, self-approval and secret-warning approvals are marked in the activity log |
| `kb_deprecate` | kb:approve | expire a duplicate/old record; `reason` required, recorded in the activity log (also available as an Ingress form) |
| permission changes | — | always 403 over the API; key scopes and actor enable/disable are Ingress-only (admin) |
| `kb_project_delete` / `kb_project_merge` | — | always 403; project deletion and duplicate merging are Ingress-only (admin) |
| `kb_sync_*` | — | 501 until the replica phase |

Participation is exclusion-based: every registered actor is automatically
a contributor to every family project, and project updates require the
owner or a contributor. Only exclusions are specified — per project, by
the owner, via `excluded_actors` in `kb_project_upsert` or the Ingress
project screen. Excluded actors get 403 and stay excluded across seed
re-imports. Personal-shared projects are unaffected.

Member permissions are edited in the Ingress actor/key screen (admin
only): a key's scopes can be changed without re-issuing it (effective
immediately), and an actor can be disabled so all of its keys return
403. The `kb:approve` scope is never granted by default; an admin
explicitly grants it to one designated key so that agent can substitute
for human approval when urgent. Normally a human approves in Ingress.

Duplicate or mistaken projects can be merged or deleted from the Ingress
project screen (admin only, with confirmation; deletion requires a reason).
Merging moves activity history, contributors and exclusions to the target
project — exclusions are unioned, except the target owner is never
excluded — and keeps the target's progress text and owner; the source
project's progress is preserved in the activity log. Deletion removes the
project but keeps its activity history.

Keys are stored as SHA-256 hashes only and can be revoked individually in
the Ingress UI. Issuable scopes are `kb:read`, `kb:propose`, `kb:report`.

## Data and backup

- DB: `/data/family-kb.db` (add-on volume, included in HA backups).
- Attachments: bodies under `/data/files/` (named by attachment id),
  metadata in the DB. Small deliverables/documents only — large files
  stay as links. Scripts should upload/download them so file content
  never passes through an agent chat.
- Weekly JSON + Markdown export to `/data/export/`; also downloadable from
  the Ingress UI (`export.json` / `export.md`).
- Initial seed: paste a seed JSON in the Ingress UI, check the preview and
  its hash, then bulk-approve. Re-importing the same seed is idempotent.

## Development

Standard library only (Python 3). Tests:

```sh
python3 -m unittest discover -s tests
```

## License

MIT
