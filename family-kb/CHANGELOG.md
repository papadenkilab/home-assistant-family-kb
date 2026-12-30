# Changelog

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
