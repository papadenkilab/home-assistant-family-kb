# Changelog

## 1.0.10

- Replacement proposals: `kb_propose` accepts `supersedes` (an existing
  record id). On approval the old record becomes `superseded`
  (excluded from search and listings, kept for history with
  `superseded_by` pointing at the successor; `kb_get` shows it).
  Rejection leaves the old record untouched. The Ingress approval
  screens show the replacement target, and the records page hides
  expired/superseded records by default with a show-all toggle.
- Manual expiry: `kb_deprecate` (kb:approve scope, reason mandatory)
  and an Ingress form on each record expire duplicate/old records.
  `kb_list_recent` now excludes non-current records by default.

## 1.0.9

- Member permission editing in the Ingress UI (admin only): change a
  key's scopes without re-issuing it (takes effect immediately), and
  enable/disable an actor (a disabled actor's keys all return 403).
  Changes are recorded in the activity log. Permission changes are not
  available over the API.
- Approval substitution: new `kb:approve` scope, granted explicitly by
  an admin to one designated key only (never checked by default).
  `kb_proposals_pending` / `kb_approve` / `kb_reject` are available
  over the API with that scope (403 without it); a reason is mandatory
  for both approve and reject, and self-approval and secret-warning
  approvals are marked in the activity log.

## 1.0.8

- `kb_search` fixes found by family search testing: an empty or omitted
  `query` no longer fails (it previously dropped the connection, which
  the integration surfaced as 502 "add-on unreachable"). With only
  `category`/`tags` it filters by those; with no conditions it returns
  the most recently updated records up to `limit`.
- `kb_search` now honours `tags` (string `"a,b"` or list `["a","b"]`):
  each tag must match a whole comma-separated tag token exactly, and
  multiple tags are ANDed.
- Unexpected server errors now return a JSON 500 with the reason
  instead of dropping the connection.

## 1.0.7

- `kb_status` now reports the add-on `version`, so clients can tell
  whether the running add-on is current. A `versions.json` at the
  repository root lists the latest released versions of the add-on,
  the integration, the kb.py toolset and FamilyPod.

## 1.0.6

- File attachments: projects and knowledge records can carry small
  files (up to 10 MiB, extension allowlist, stored under `/data/files/`
  named by attachment id). New API operations `kb_attach` (base64,
  owner/contributor), `kb_attachments` (metadata only) and `kb_fetch`
  (base64). Attachment deletion is Ingress-only (admin);
  `kb_attachment_delete` over the API always returns 403. Merging a
  project moves its attachments; deleting a project removes them.
  Ingress project/record cards list, upload, download and delete
  attachments.
- `kb_project_upsert` now accepts `discord_thread_url` and `repo_url`
  (http/https only). Omitting them keeps the stored values, so a
  progress-only update never wipes links; an empty string clears.

## 1.0.5

- Ingress WebUI redesign: design tokens (CSS variables, neutral
  shadcn/ui-style palette), dark mode via `prefers-color-scheme`,
  sidebar navigation with inline SVG icons, card layouts with status
  badges and participant avatars, a knowledge-record list, search and
  filtering for projects/records/activity, toast-style result banners,
  and confirmation disclosures for destructive actions (delete, merge,
  key revoke). Responsive single-column layout on narrow screens.
- Still server-rendered with no JavaScript and no external assets, so
  the Content-Security-Policy is unchanged. API, permissions and form
  fields are unchanged.

## 1.0.4

- Project deletion and duplicate merging from the Ingress project screen
  (admin only, confirmation checkbox; deletion requires a reason).
  `kb_project_delete` / `kb_project_merge` over the API always return 403.
- Merge moves activity history, linked records/proposals, contributors and
  exclusions to the target project and deletes the source. The target's
  progress text and owner are kept; the source's progress is recorded in
  the activity log. Exclusions are unioned (exclusion wins), except the
  target owner is never excluded.
- Deletion removes the project and its contributor rows, clears project
  links on records/proposals, and keeps activity history with the deletion
  itself recorded in the activity and change logs.

## 1.0.3

- Exclusion-based participation: every registered actor is automatically a
  contributor to every family project (new actors join existing projects,
  new projects get all actors, seed re-import backfills). Participants are
  never specified; only exclusions are, per project, by the owner — via
  `kb_project_upsert` `excluded_actors` (display names/codenames) or the
  Ingress project screen. Excluded actors get 403 on updates and stay
  excluded across seed re-imports (a seed `excluded` list, when present,
  sets them exactly). `kb_project_get` returns `contributors` and
  `excluded`. Personal-shared projects are unaffected.

## 1.0.2

- Owner correction: re-importing a seed now updates an existing project's
  owner when the seed `owner_display` resolves to a different actor (a
  late-confirmed owner). An unresolved/null seed owner leaves the current
  owner untouched, and re-importing the same seed stays idempotent.
- `kb_project_upsert` accepts `owner_actor_id` / `owner_display` on update.
  Only the current owner can hand ownership over; contributors keep
  progress-update rights but cannot take a project over. Owner changes are
  recorded in the activity and change logs.

## 1.0.1

- Codename-only actors: register an agent by codename alone (person name
  optional in the Ingress UI and in seed actors). The display name is then
  just the codename; a distinct person/agent pair still shows
  "person／agent". Seed author/owner/activity displays may use the
  codename alone.

## 1.0.0

- Initial release: knowledge records with proposal/approval, project
  progress with conflict detection, append-only activity log.
- API on port 8768 with per-agent keys (read/propose/report scopes).
- Ingress approval UI: proposals, actor/key management, seed bulk import,
  project/activity views, JSON/Markdown export.
- Weekly export to `/data/export/`. Sync API returns 501 (replica phase).
