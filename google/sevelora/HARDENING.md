# Sevelora Google LanguageApp hardening

The approved Google production integration is active. See PRODUCTION_GATE.md for the authoritative paths and release evidence.

- The signed Apps Script endpoint validates timestamp, nonce, authentication and quota state. Updating GitHub alone does not redeploy the Apps Script web app.
- The existing systemd worker uses isolated credentials, strict filesystem permissions, a private lock and bounded resources. The Portuguese source is read-only to the localization worker.
- Cache changes are serialized, schema- and source-hash checked, and atomically persisted. Unchanged text is reused. Provider interruption retains checkpoints and cannot authorize new translations.
- Structural checks are not editorial approval. Changed source, candidate or final text invalidates the relevant approval; the active review queue and approved overlay are authoritative.
- The production read-only audit validates the actual approved overlay, review queue, runtime and timers without calling Google or writing files. Never read or log secret values or private texts.
- Preserve the current source, final R9 approval package, production runtime, approved overlay and verified rollback. Historical offline model experiments and one-time initial stages are not runtime dependencies.

Official references: https://developers.google.com/apps-script/guides/services/quotas ; https://developers.google.com/apps-script/guides/content ; https://developers.google.com/apps-script/reference/language/language-app .
