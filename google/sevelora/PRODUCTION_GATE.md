# Sevelora Google LanguageApp — production contract

The initial R9 review has been published: the protected VPS deployment 49540350220 verified 300 products and 1,200 approved foreign-language pairs. International SEO deployment 49565484573 preserved the approved catalogue and overlay. Application production is Sexshop main 8730d482994445b95c41a9851dc73a140ffbcb80; rollback is 4a0d538a41944f3700067551fcc7f13dc636078f. Subsequent deployments must use a fresh, reviewed release approval and the actual active and rollback identities, not replay the one-time initial approval.

## Retained operational files

- Authoritative PT source: `data/vivelavita-catalog.json`.
- Published overlay: `data/localization/vivelavita-catalog.json.translations.json`.
- Private working cache, activation, editorial decisions, review queue and locks: `.private/google-localization/`.
- Root-owned installed worker and its eight hash-pinned modules: `.private/google-localization-runtime/`.
- Protected Google and ViveLaVita credentials: never copy or print.
- Final initial-review evidence: `.private/google-localization-stage/eligibility-3296a78042dac65b14ca1b50ff4954b93690191a539a36bc54174eb7d96a4120/`. The final catalogue, candidate cache and review-package.zip have verified SHA-256 digests. Preserve this independent initial approval evidence and the active application rollback.

The service runs as ubuntu, using systemd LoadCredential, ProtectSystem=strict, ProtectHome, UMask0077, a 512 MiB memory limit and a narrow approved-overlay writable directory. The base unit plus production drop-in together form the effective configuration. PT catalogue refresh runs at midnight Lisbon, followed by Google localization through the existing OnSuccess hook. An hourly retry is isolated.

The current worker retains only exact hash-bound approvals, prunes removed/stale pairs and lists pending candidates. New or modified text is never automatically approved merely by structural checks; until reviewed, the affected product-language pair falls back to PT and must not be indexed as a translated variant. Price-only changes reuse existing approvals. Existing review decisions and source corrections remain part of the production mechanism.

The offline regression workflow retains protocol, integrity, current cache, promotion and daily-refresh tests. The live read-only cache audit checks the installed current working state, not the superseded initial pilot snapshot. It performs no provider calls, semantic approval or writes. The initial repair, consolidation and R9 import scripts were one-time preparation tools and are retired from active source. Historical Git commits and the final approved evidence are retained.

## Daily review and rollback

Both installed units use the shared supplier lock with a 15-second wait. The publisher requires exclusive access. Keep the active timer, OnSuccess ordering, retry timer, unit overrides and runtime hashes under verification. The one-time bootstrap has finished. Do not reinstall it or remove a live override as part of routine maintenance.

[Incremental review](NIGHT_REVIEW.md) is the current operating procedure. The delegated reviewer handles only missing or invalidated pairs. Keep approved translations for returning products in the private bounded archive for at most 90 days and 16 MB. Check product identity, source, brand and valid approval before reuse. No price, availability or commercial terms belong in the archive. Keep the initial evidence, current manifest and protected release rollback.

## Historical receipts

The initial deep audit was recorded in run 49608654373. Runs 52117277582 and 52117390988 covered the closed one-time review transfer. The previous procedures are retained in Git history. Those receipts do not certify the current catalogue and do not authorize reuse of any prior transfer or publication.
