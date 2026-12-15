# Sevelora / Google LanguageApp hardening (draft)
The private cache from run 49413918058 is retained. 2,400 fields saved is coverage, not editorial approval.
- PR checks are offline and the separate read-only audit reads a private temporary snapshot. No translation on PR changes; no plaintext artifacts.
- The completed initial remote pilot is retired from the active workflow. Offline checks never access credentials, SSH or the provider. The staged VPS-local refresh remains gated; it uses a separate working cache and must not overwrite the original private evidence.
- Local worker serializes cache changes, validates schema and source hashes, fsyncs atomic writes, and splits long future fields only on sentence boundaries. Unsafe long sentences remain pending. A segmented field is never approved automatically.
- Integrity uses the existing stricter source validator isolated from model code. Audit reports coverage, numeric/model/reference/brand/trademark and possible truncation issues, never semantic equivalence.
- The Apps Script draft rejects invalid quota state. Updating GitHub does not redeploy the Apps Script web app; redeploy the exact reviewed script separately before relying on that check.
- The Google quota is per user, rolling 24-hour window. The project cap of 4,000 reserves headroom but cannot guarantee availability; unauthenticated calls may still consume Apps Script execution resources, not translation calls.
- Retain the current PT midnight job, product selections, IP routing and prior evidence. No automatic promotion, no model installation, no public catalogue exports.
- Before activation: reconcile Sexshop with current main, bind reviewed pairs to exact hashes, implement durable production runner, validate actual texts, run browser/integration tests and certify nightly updates.
Official references: https://developers.google.com/apps-script/guides/services/quotas ; https://developers.google.com/apps-script/guides/content ; https://developers.google.com/apps-script/reference/language/language-app .
