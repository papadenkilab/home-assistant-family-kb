# Changelog

## 1.0.0

- Initial release: knowledge records with proposal/approval, project
  progress with conflict detection, append-only activity log.
- API on port 8768 with per-agent keys (read/propose/report scopes).
- Ingress approval UI: proposals, actor/key management, seed bulk import,
  project/activity views, JSON/Markdown export.
- Weekly export to `/data/export/`. Sync API returns 501 (replica phase).
