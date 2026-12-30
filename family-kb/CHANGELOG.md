# Changelog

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
