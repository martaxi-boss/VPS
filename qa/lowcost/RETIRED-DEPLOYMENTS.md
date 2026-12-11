# Low Cost Europa - historical one-time deployment retired

The one-time AliExpress rate-limit correction was applied in December 2026 and subsequently superseded by validated source fd065ba5f24ace5ce87a0e604619cda2c2f46d81. Its old deployment entry point pinned PRs 308 and 309, so it must not be used on current production.

Retired from active automation: .github/workflows/lowcost-availability-deploy.yml and qa/lowcost/availability-deploy.sh. Exact historical files remain in Git at eb2e3bcd6267af11facb0ad0c69e98c431b41cf3; no history rewrite or recovery-data deletion. The installed availability service, current timers, current image deployment workflow and post-deployment checks are unchanged. Any future availability code change needs a newly approved, exact-SHA deployment plan.

Evidence: [current installed-source and availability check](https://github.com/martaxi-boss/VPS/actions/runs/48686111043); [approved iOS validation](https://github.com/martaxi-boss/VPS/actions/runs/48690165961); [final hygiene audit](https://github.com/martaxi-boss/VPS/actions/runs/48692413846).
