# Low Cost Europa - historical one-time deployment retired

The one-time AliExpress rate-limit correction was applied in December 2026 and subsequently superseded by validated source fd065ba5f24ace5ce87a0e604619cda2c2f46d81. Its old deployment entry point pinned PRs 308 and 309, so it must not be used on current production.

Retired from active automation: .github/workflows/lowcost-availability-deploy.yml and qa/lowcost/availability-deploy.sh. Exact historical files remain in Git at eb2e3bcd6267af11facb0ad0c69e98c431b41cf3; no history rewrite or recovery-data deletion. The installed availability service, current timers, current image deployment workflow and post-deployment checks are unchanged. Any future availability code change needs a newly approved, exact-SHA deployment plan.

Evidence: [current installed-source and availability check](https://github.com/martaxi-boss/VPS/actions/runs/48686111043); [approved iOS validation](https://github.com/martaxi-boss/VPS/actions/runs/48690165961); [final hygiene audit](https://github.com/martaxi-boss/VPS/actions/runs/48692413846).

## Availability evidence correction #318 — 2027-01-01

The exact reviewed application tree was deployed as `ae7ee6eb9fa39e3c8c1d050bb8d48473442b195b`. [First rollout](https://github.com/martaxi-boss/VPS/actions/runs/53135778608) failed before migration because the source checkout inherited a private umask; the public service temporarily returned 502. [Corrective rollout](https://github.com/martaxi-boss/VPS/actions/runs/53136278053) repaired only the exact tracked public files, recovered HTTPS, and successfully applied additive migration 0023, verified fresh private backup, unchanged commercial data, read-only ORM canary, Gunicorn reload, 23 public sitemap URLs, service/timer restoration and GitHub/VPS source equality at 12:09 UTC. Real supplier stock is not certified by these checks. Natural monitor cadence remains unchanged.

Retired the one-time `.github/workflows/lowcost-availability-318-rollout.yml` and `qa/lowcost/availability-318-rollout.sh` after success. Both are recoverable in Git history at `f01dda6ea1882e3f3ec369e9f8f2a669ac520131`; do not rerun this pinned historical rollout. Private recovery archives are intentionally preserved. Independent read-only follow-up: [run 53136447798](https://github.com/martaxi-boss/VPS/actions/runs/53136447798).
