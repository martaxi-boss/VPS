# Active Google LanguageApp localization — production

Production activation completed 2026-12-15 in protected deployment 49540350220, after private review 49536472126. The international SEO release 49565484573 preserved the approved catalogue and overlay, all 1,200 foreign-language product pairs, and the five locale routes. The final public audit 49574336373 validated 1,879 URLs. The active application release is 8730d482994445b95c41a9851dc73a140ffbcb80; the tested application rollback 4a0d538a41944f3700067551fcc7f13dc636078f uses the same approved translation mechanism.

## Current authoritative paths

All paths below are relative to /srv/projects/Sexshop. Never commit or print the private catalogue texts, candidates, review records or credentials.

- `data/vivelavita-catalog.json`: authoritative Portuguese catalogue, updated by the existing ViveLaVita midnight service.
- `data/localization/vivelavita-catalog.json.translations.json`: approved multilingual overlay; validates source and projected hashes before serving text.
- `.private/google-localization-runtime/`: eight root-owned installed runtime files corresponding exactly to the current repository. Names containing "pilot" or "review-proposals" include helpers imported by the active daily worker and are not retired offline engines.
- `.private/google-localization/`: active production activation, candidate cache, hash-bound review, review queue and locks. Never delete or overwrite these with an old pilot snapshot.
- `.private/google-localization-stage/eligibility-3296a78042dac65b14ca1b50ff4954b93690191a539a36bc54174eb7d96a4120/`: final private evidence, including the preserved `review-package.zip`. Catalogue SHA-256 3296a78042dac65b14ca1b50ff4954b93690191a539a36bc54174eb7d96a4120; candidate SHA-256 874ba2ea2bedd900d9c7ceb11f5a49235f3349c2f5b9cf7858fa0eb3158b8165; package SHA-256 9ba6a431f5bf70ec0848bcf0c889d06288a1794c9ac36abc68d09558a5c4159e. Keep the final approval evidence.
- The existing protected credential files, systemd LoadCredential and root-owned runtime must be preserved. The approved-overlay service drop-in grants write access only to the localization output directory, in addition to the private working cache.

## Update and verification

The Portuguese source timer remains scheduled for 00:00 Lisbon. Its OnSuccess hook starts the existing Google worker. The hourly retry is isolated. No local AI model, external paid service or runtime page translation is required. No-change and price-only refreshes reuse existing hashes and do not call Google. Invalid, removed or newly changed text cannot inherit semantic approvals. Pending products use the safe Portuguese fallback until exact hash-bound human/editorial approval; foreign variants lacking valid approvals are not advertised as indexable. A pending queue is a review requirement, not proof of an automatic linguistic approval.

Use the current production read-only cache audit (or the retained preflight entry point). It checks the installed runtime against Git blobs, production activation, all current approved pairs and the queue, source and overlay immutability, credential file presence/mode, timers, active release alignment and rollback. It makes no translation requests and writes no production data. An integrity pass with pending pairs is reported separately from complete multilingual approval.

Offline tests continue to validate the current Google authentication, quotas, cache, incremental refresh, protected literals, hash binding and approval safeguards using synthetic fixtures. One-time initial pilot scripts, intermediate source snapshots and unapproved proposals are no longer active operational inputs. Do not rerun the initial activation transaction or use a retired stage to replace production. Any subsequent application deployment requires a new reviewed release manifest and a baseline matching the current international release. Retain the proven current rollback and final private approval evidence; never erase protected Git history.

The first nightly refresh after international publication is scheduled for 2026-12-16 00:00 Lisbon. Verify its actual result before declaring it passed.
