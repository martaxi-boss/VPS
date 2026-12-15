# Sevelora / Google LanguageApp hardening

Production is governed by [PRODUCTION_GATE.md](PRODUCTION_GATE.md). The installed worker uses signed requests, anti-replay and quota protections in the reviewed Apps Script protocol. GitHub changes do not redeploy the Apps Script web app; separately verify any future script deployment.

- Keep credentials in protected Actions/systemd locations and out of logs.
- Serialize cache changes and atomically save exact source-bound candidates.
- Reject stale source, altered source hashes, invalid schema and unsafe text.
- Preserve reviewed editorial corrections, approved overlay and private current working state. Never approve machine output solely through structural validation.
- Provider interruption retains checkpoints; Portuguese source and site remain independent.
- Maintain zero paid-model dependencies. The former Argos, M2M100 and MADLAD experiments are obsolete.
- Preserve the final R9 approval package and the valid release rollback, not superseded preparation snapshots.
- Official quota and API references: https://developers.google.com/apps-script/guides/services/quotas ; https://developers.google.com/apps-script/reference/language/language-app .
