#!/usr/bin/env python3
"""Owner-approved retirement of the exact legacy VPS branch inventory.

No VPS SSH, filesystem, app data, secrets or runtime changes. Old unmerged
work is never merged into main: non-ancestor tips are retained as immutable
archive tags before the branch is removed. Only trusted main may write refs.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO = "martaxi-boss/VPS"
DEFAULT_BRANCH = "main"
SELF_BRANCH = "hygiene/vps-legacy-refs-20261213"
CUTOFF = int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp())
MAX_PAGES = 12
MAX_PRUNE = 250
BATCH_SIZE = 10
ARCHIVE = "archive/vps-20261213/"
VALID_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}\Z")
RESERVED = {"main", "master", "develop"}
RECOVERY_PREFIXES = ("release/", "recovery/", "vault/", "security/")
# Exact branch-tip snapshot approved for this one-time cleanup.
SNAPSHOT = json.loads(r'''{
  "align/rea-final-only-bridge-cleanup-20261030": "ec0987b96ed435951cc753aa0185bc617573340f",
  "audit/ferrari-f9-apt-dpkg-confirm-20261106": "c0bc8685eff9626459321c97c206116207b13fd9",
  "audit/ferrari-f9-global-apt-consumers-20261106": "4e3f893ec0a52bb00f22c89d7bb99eae0d178b3e",
  "audit/ferrari-f9-qgis-native-real-20261106": "75a0381af6bdb787d0ac9efc5c9ec742c8e8f3dd",
  "audit/ferrari-f9-qgis-providers-isolated-20261106": "7ddfefdc3c01543cfdc3c681dd16c8c2d83e5af2",
  "audit/ferrari-private-releases-20261106": "3216dfee542e90712196e04bf7ed65bee4660ad0",
  "audit/leads-live-runtime-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/online-projects-readonly-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/rea-vps-capacity-20261022": "71945d88bb26981fbbaefdd4cfdb55f1c3e0e0a1",
  "audit/read-only-vault-location-20261010": "53afe343a571338cf31bd72d0b89d85bbca6e4bd",
  "audit/telegram-coffer-bot-usernames-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-readiness-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-rename-dependencies-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-two-sessions-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-upgrade-postflight-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-upgrade-recovery-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-leads-vault-presence-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-robot-leads-vault-postflight-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "audit/telegram-token-vault-classification-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "brand/fadego-scissors-20261017": "46ee354964653b80743f6ed97d81657095cb98f7",
  "builder/canonical-diagnostic-030": "f18072ec54eebe41ef6936cc8a82a388d1e68e63",
  "builder/canonical-execute-compatible-030": "400498e4bc81cad2c49e1bc8a89a874b64c2c526",
  "builder/canonical-execute-effective-030": "5e58cb7e61f6013f7421559575b59a3ae2395c53",
  "builder/canonical-execute-readable-030": "61e87e7c528be1d428760ac77246555c03082bbb",
  "builder/canonical-execute-stable-030": "07062333645bcbf79d54c38b73d00f030b1003a5",
  "builder/canonical-nginx-diagnose-030": "3b4ecc33dd18f95291445b607629238a51db2dc4",
  "builder/canonical-transitions-018": "44002fb163bbf570aec73081032380831bfd286a",
  "builder/canonical-transitions-020": "0373e59e9b10de658d5a3599b4917b4507dd81c7",
  "builder/canonical-transitions-021": "4ebfc1ddecdd0655f359e59ed8afe96ee6b9fb18",
  "builder/canonical-transitions-022": "d6ce9f7b883840ed456d2633dd1b308826500e0d",
  "builder/canonical-transitions-024": "0bee674f150dea135f7338230158406ea6bed8b2",
  "builder/canonical-transitions-025": "0e7060690fd919cc3805a48160b0edf10eba7787",
  "builder/canonical-transitions-026": "c4d05c39606a178be4e3ccb247cce78933f30c97",
  "builder/canonical-transitions-029": "8fbd719c5e74fe62ffa1274133d017bc8e67a8a4",
  "builder/canonical-transitions-030": "5744c55ea9c505815f384c52223303c710680bf3",
  "builder/canonical-transitions-032": "323f5a916b2cd07d26e297cac11f3fedf608897d",
  "builder/canonical-transitions-033": "9f98ba970726612c77443a64699e4371ddeabbc8",
  "builder/canonical-transitions-034": "f845df1c19438f96e24b4f6847b39a72e2023cf6",
  "builder/canonical-transitions-035": "9353fee8023ffa2ffcacba2715e2896c1ee0e775",
  "cert/ferrari-f9-librecad-main-aligned-20261106": "fd28b6412f9f04a4b11603d4c0bb9c57732f0962",
  "cert/ferrari-f9-librecad-real-20261106": "cb542f2df19edc96869506c4606d87fb0cf9642d",
  "cert/ferrari-f9-librecad-xvfb-20261106": "f35704a3a9640ad6f9496e935763b063017833cd",
  "cert/ferrari-f9-pdal-runtime-load-20261106": "95033a45323170dc9deca2a6cd0451f97c9a5d04",
  "cert/ferrari-qgis-native-geojson-20261106": "4eb211f366ddacf5deedd2c82d10bc118cd476d9",
  "chore/ferrari-retire-stale-oneoff-workflows-20261106": "21b094a3a52b0d1ed2aee56f021badb3e0640e67",
  "ci/ferrari-opencv-protected-release-20261108": "519e55e4c8a86af4141091bd9f1dbaf14bb923a5",
  "ci/ferrari-opencv-skill-validator-pin-20261108": "22c63a3192ca989264f922de6b3cd4deba7b8b2b",
  "ci/20261108-f12-guarded-hygiene-and-cert": "ddcc7476e49a08e3986bfd1eb080961b6dea1b05",
  "ci/20261108-f13-openshot-certify-r2": "457aa1479fee42a92ec278a277fe252f4d8dcde7",
  "ci/20261108-f13-openshot-headless-probe": "3c9e5f8ee48defe63b240f7524e28192b12e153b",
  "ci/20261108-f14-final-four-gui-audit": "ebb89dff78d4753ce90a7c08104c70327404bbad",
  "ci/20261108-f14-obs-final-mp4": "43a79de9931addba25c9ef29c740fd70b5a3ba33",
  "ci/20261108-f14-obs-graceful-retry": "3e59a675a2162c24e4dc5fffdf7ca04a81a2ffc2",
  "cleanup/ferrari-nine-empty-runtime-releases-20261106": "f9c2093909651019e377af7241ea83cf1e034a67",
  "cleanup/20261108-completed-ferrari-qa-envelopes": "f9d0f0c0c1f9b8cac18a6348e53470d5e5259f41",
  "codex/issue-290-39464842507-1": "e1e9d0be04293b2297173f7ccd5251358e71f09a",
  "codex/issue-292-39468386308-1-1": "aff209352d3100df3bfd10bad85671461d18776a",
  "codex/issue-292-39468386308-1-2": "f3eb0c7623d4b020f4ceaf4ac89e85518c3bc370",
  "control/gateway-certification-054-merge": "89aade13c0103d9a9db127a5e528cd03c63d2d05",
  "control/merge-authorization-056-certified": "6a5d3f2481d50670470936607efe2d59be77b3e4",
  "control/merge-authorization-058-certified": "6ebc1e2b9827770cdca0b8a57aa4e125e4882473",
  "control/remove-stale-codex-skill-anchors-115": "81410dd2d62e9a1f592715e0d9198d4389c8fa0f",
  "control/vps-codex-live-smoke-117-merge-auth": "b15e614848017ef479c8c13bdbd0e5b4c55c0719",
  "control/vps-hygiene-050": "b7979f988f5039eced6ae263755ed5ae08176b51",
  "deploy/fadego-staging-20261017": "3888e1d6d248a73d04acdd8990bf9eb61a1011e7",
  "deploy/ferrari-asr-private-20261108": "c657ba0788a5f403269acb2517ea20359dc70469",
  "deploy/telegram-leads-queue-metrics-d1accce6-20261031": "16d37310ddb527525bac7c3d2372f62ca8b3dacb",
  "deploy/telegram-robot-leads-58a206a6-20261031": "617ae326ad28b0a66350366ff534661b732d1a6b",
  "deploy/telegram-robot-leads-hotfix-8298503f-20261031": "270921120ea926e2626a2166c68c54682f62cd84",
  "diag/leads-usernames-20261019": "8287b91d6ccf16b717c8a147e2ebfe9d72330739",
  "diagnose/ssh-mobile-login-20261018": "0fa1ba82eccb731440842c8ec334cea1a6fadba3",
  "diagnostic/codex-model-20261010": "e0c6e2acad039c00a0388ce75911a12ab1d10713",
  "diagnostic/vps-hygiene-owner-20261010": "f0d28802638fa9830628819d265dcd8ea2c62895",
  "diagnostic/vps-live-hygiene-readonly-20261010": "8e5ff689de59f5ecde7e46133de396d6e2b5f22e",
  "docs/physical-vps-project-roots-20261104-0705": "a1e410a5dc893d94a00c0547f1ce68504b7378e0",
  "docs/pm2-separation-and-rea-cleanup-20261104": "7ff297c29f7b64fc996e321f5ed1b4d88160c87c",
  "docs/private-pm2-final-status-20261104": "37aa03029d721d9854218a7eb4c9653801d99f14",
  "docs/project-roots-postcutover-20261104": "e945c20da5bdbcf77c9133275c230a2f8fca46c1",
  "docs/rea-clarificar-regra-infra-unica-20261027": "465e0392fab80454ea47fdb5337c6fc381382e34",
  "docs/rea-trial-legacy-state-isolation-20261104": "40d9545eedf18ed0d3b9e935e1d2eae8c0474aab",
  "docs/vps-hopper-physical-migration-20261104": "1b2df359064fe9b3e1ab233b94b603f8832e0bd4",
  "docs/vps-project-isolation-current-20261104-0940": "dbd567e171e7ada80c9ab8de998eba79886ef166",
  "docs/vps-rea-final-isolated-20261104": "9110485abe01f3acd8969a157997f81b8f7d3c5a",
  "feat/agy-oauth-private-mobile-flow-20261010": "cccb0967fbf8547f714bf5327b834141aef7775a",
  "feat/antigravity-oauth-mobile-20261010": "4e0945583ef009f0f4ff1f923ebdc50aa2c60161",
  "feat/ferrari-universal-release-guarded-20261106": "85d43e966d6509c4b5a7d26ce23e311e8b4d3ec4",
  "feat/telegram-voice-vps-service-20261010": "86368304e062c7464badc42767b8de45ef3945e4",
  "feature/codex-audit-allowlisted-project-leader-20261010": "cbf21b5127380d0fa1206b1fb5d9f975a3d79ad9",
  "feature/route-project-leader-codex-parallel": "8e68c421ad3bedd615732bbf2c9e390e0e8abbc2",
  "feature/seo-growth-core-v1-20261119": "c9257e54d94b1663621a70490cdc8fafb4112c72",
  "ferrari/f6-flag-safe-launchers-20261105": "64837c802a5b8863f4ee36211de28fb24e30cda9",
  "ferrari/f6-last-shebang-fix-20261105": "b9da74f0b7f48f5eed67c9ef065c867ae7735759",
  "ferrari/f10-legacy-state-inspect-20261106": "49f801e5946e1835250037940d912d420b5a2f8b",
  "ferrari/f10-retire-old-394-only-20261106": "4b7a0f766bdeb2bcc375aac97280ddd444158ce6",
  "ferrari/f10-safe-legacy-hygiene-audited-ref-20261106": "f310ee07ff3d481389e9f9df067fedb28e67797d",
  "ferrari/f10-safe-modern-fallback-20261106": "d8a5c70aacb33234b841c9db2476628daffe230b",
  "ferrari/f11-pdal-las-existing-workflow-20261107": "33151f754aff492b594a48c50fd71a1781d7ae01",
  "ferrari/final-installation-acceptance-vps-20261107": "b2e3814e5cccd0783b8856bf6f90d74736aaaa96",
  "ferrari/phase5-isolated-release-20261105": "d223eb75eca004f45b459416ba4e1f265ab33aa8",
  "ferrari/phase5-recheck-private-fixtures-20261105": "68c6725d0fa91620d56b4418bf8568ed0fa4540d",
  "ferrari/phase5-rollback-cert-20261105": "cbba20f37e6ae66b424de70c94f057e04aa3fbea",
  "ferrari/phase6-deep-audit-20261105b": "ba7397a0ca414d83463ec5995cc9969819ea7f2f",
  "ferrari/phase6-deep-final-recheck-20261105": "1d34ada78d7779666ecd7cfce27ee14243720909",
  "ferrari/phase6-final-private-artifacts-20261105": "3b0fa45598435eea20ec85bf27ce28cdf39a5ef5",
  "ferrari/phase6-full-dependency-audit-20261105": "4e4b8081bb7eaf28e71bf3abcdc12c68e8838c2c",
  "ferrari/phase6-post-audit-20261105": "8756580de206b225d888bee26286d41d40092a25",
  "ferrari/phase6-private-audit-20261105": "3f6cd5ad317b045d71f08d8a75a7c4f6f94d173a",
  "ferrari/phase6-python-venv-private-20261105": "a6f2af672132f29481cd03cb396a458b0f035f3b",
  "ferrari/phase6-release-check-activate-20261105": "9cb31eae5893d02df7bd7bb48647ff7ec77c04b2",
  "ferrari/phase6-safe-hygiene-20261105": "557da35afff2bdc97a140c89f2e4cbee0ab1ae12",
  "ferrari/phase7-private-release-20261105": "fc742c93cc98bb861a1ac9e4354b4d0b7b406572",
  "ferrari/triage-mode-guard-r2-20261108": "35289133eb6ab2a44b699888cbaa2d23d039f4b3",
  "ferrari/triage-protected-release-20261108": "8a3c67d243782815f69e6854bcc4cb2fa93ab47e",
  "fix/agy-oauth-screen-inspect-20261010": "e8e85b990152920646f779b13657796b7555ab03",
  "fix/antigravity-oauth-tui-diagnose-20261010": "09684bd1ce7f2d0efc7a18e1ed6e541213388fe3",
  "fix/continue-independent-vps-phases-20261015": "21e94ca7e40556e0c957bf9e91f459cf6a2bec58",
  "fix/ferrari-f9-qgis-ogr-readback-20261106": "de1b4d20918aa8e00047d47c707d276f0f5503d0",
  "fix/ferrari-qa-release-20261108": "e7e2564b80d32ec7b971951f7424db5a1cfdfa60",
  "fix/ferrari-runtime-release-20261108": "2a2d0274f51732b6c2500d93722c7fa0f0e818ca",
  "fix/ferrari-valkey-release-20261108": "b7a33123945fef5bd6f585a3029451abe06784eb",
  "fix/ferrari-webdiag-release-20261108": "6d5eff709e18b5c91a1c09f5f9f8da10d3e22f2f",
  "fix/ferrari-webnav-release-20261108": "1962c509402838aa0d5e84265a8998d2f63be452",
  "fix/passive-supervisor-vps-telegram-20261031": "5b89aadc43f0fe2d406b6e19b411e0bdc4599ca3",
  "fix/rea-reutilizar-ligacao-por-projeto-20261027": "eb95edb81ca3f21becfb47a3bfb81da4f6c0888e",
  "fix/ruflo-validator-pin-20261108": "01b66261e0d2430e7de17235f236689e2dad66ec",
  "fix/telegram-leads-central-workflow-20261031": "a321835fd2c1a71de7ab7fb87e82b203056e1d2f",
  "fix/20261108-ferrari-promrules-release-gate": "e3a6893fe09bd70e4e6df9b57f3644c984045445",
  "fix/20261108-ferrari-skill-pin-280": "b7a4d59eecd8d260dbfa67e71f784abf6a4eb0e7",
  "hygiene/codex-bridge-canonical-20261104": "4bf69a781ced88ac117c9984f6cd96685c0439ff",
  "hygiene/ferrari-completed-request-log-20261104": "943ae16fb702d3d95e871b5ea9cbd9b19de62a24",
  "hygiene/safe-vps-caches-and-merged-refs-20261012": "1694e3cf8bf8ff6931ac207621429ed11300cb29",
  "hygiene/vps-open-inode-race-20261012": "f9d85db56146849faccac046b62f8631b453f105",
  "hygiene/vps-passive-supervisor-only-20261031": "6ba5b8110bf121ae74fa06e4ea1e361511e85ff8",
  "hygiene/20261108-close-f12-f14-requests": "4023205e90df3f97fadde22b28d6dd2a8b8fc89a",
  "install/ferrari-f9-hdf5-abi320-20261106": "9c8e2fd9117759fc2bb82f1543c33a1a9c5d6548",
  "integration/20261108-ferrari-adapters-precheck-r2": "febeea5c32b26043e530494cef0cf6c794ec3853",
  "integration/20261108-ferrari-adapters-precheck-r3": "c8140480da5e8cfde64e3e27d2684c68d3c549a3",
  "integration/20261108-ferrari-adapters-protected": "04d28ab03dbd8ca0f8bb5e6c79166f8a7c7fe2ed",
  "integration/20261108-ferrari-adapters-skill-pin": "c19ea8458c976502b6db1ef2ac6f19e635c3c38b",
  "integration/20261108-ferrari-docling-inventory-certified": "9c1e5ea35216cbcc98da078b0cd53f773d5f6a2f",
  "integration/20261108-ferrari-docling-inventory-fix": "d94bd81c1e4dc48231b3d97173ea644c9a7274b0",
  "integration/20261108-ferrari-docling-inventory-skill-sync": "1215035f228121cdeae9f5b93c6bdd04d086bbde",
  "integration/20261108-ferrari-docling-valkey-protected": "6930e1e64af98cc9e7974eb9e5bdcc76dbf11fc5",
  "integration/20261108-ferrari-docling-valkey-skill-pin": "0b5fdd040e3d84676b4ebef96532e9f76fefadff",
  "marketing/fadego-explainer-20261017": "a2180cc5c2e55944b9f8fe33592f208ccb0382db",
  "marketing/fadego-public-website-20261017": "e68d75d8d03720d4e6c9476e0c1efc2fd66a4e36",
  "ops/fadego-consolidation-20261020": "894e28dfd8c9a38820e15e3fd2813fc80df23191",
  "ops/fadego-owner-password-choice-20261018": "14cb69a1404ee9026f70df1ad1e730e213cafc3b",
  "ops/fadego-owner-password-command-20261018": "36f601fde7e3c3ff56f7685c708d0ee683059319",
  "ops/fadego-staff-operations-20261018": "0b68ab7a044d7df75dd76b1ff2ada2534a91d1f7",
  "ops/fadego-staff-panel-20261018": "9bafbb97335fa0e07ce4830981b726bbebc59534",
  "ops/fadego-staging-pilot-20261018": "5c70bd6b106f0d0c440b81c743b9112237ea18af",
  "ops/fadego-tenant-panels-20261018": "120e815ebf50f7581973858bcc9a0d41e850546a",
  "ops/ferrari-ruflo-activation-cleanup-20261107": "f06ddbd53ff1ca26fb27ac357f5e729d934749f9",
  "ops/ferrari-ruflo-team-cert-pythonpath-r2-20261107": "27507daf84ca15c5f8360b8f644d26f1922c4a18",
  "ops/ferrari-ruflo-team-guarded-activation-20261107": "c3c488dddbe3225b82ea3c0711b64ddbee19855d",
  "ops/ferrari-ruflo-team-pin-after-activation-20261107": "ef51190f4aed11a7049e951bb29f9478504557d0",
  "ops/infra-current-audit-20260928": "5d87dd1f7f7e1805ce3f815b42f32ebb19f80531",
  "ops/infra-gap-audit-20260928": "ab8d3802335b941f10830ca81d722d918bdbbf66",
  "ops/leads-two-sessions-online-readonly-20261019": "b1a008894a21f914e7994b188dfde208d965e2a6",
  "ops/leads-vault-credentials-and-accounts-readonly-20261019": "0ee5efd85d77ca0fd1fb210dadda78ef02af7247",
  "ops/live-project-root-inventory-20261104": "62e5b4a1554f46b0706101f58da138aa06979d5c",
  "ops/maintenance-001": "f4dfe8f33cedd097239d0d7751addca190713131",
  "ops/rename-telegram-leads-vault-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "ops/residue-audit-001": "956d37b83ebe3e845f60aa85e6a55f54b6529004",
  "ops/secure-owner-2fa-vault-transfer-20261010": "ba179885bf4ee4d8a7d1480b338549c02c370e0d",
  "ops/ssh-access-probe": "db3e60f6ce269f4196cec73d0536d8c6c6bc989e",
  "ops/stage-leads-consent-metrics-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "ops/telegram-leads-cache-hygiene-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "ops/telegram-leads-credential-source-check-20261019": "801fa0c05767a90eafb14e3448c3893462ae9243",
  "ops/traffic-audit-20260925-0346": "72fe5ae222fa460a2f080e9ca91f8227ab0bec95",
  "ops/upgrade-telegram-leads-inert-20261018": "c516f3df8af5c82829bf6b75f2adc62cecd7b480",
  "ops/vault-audit-20260928": "3029dbc302067cfba55dfbc4c80585bdb2162c13",
  "policy/project-root-obrigatorio-20261104": "a7974e23b297361345d6f20606cf8aca22933b70",
  "portal/fadego-owner-password-only-20261017": "3c74b86876a540cdcdba774cdefedc9acff7e1bd",
  "portal/fadego-single-login-20261017": "ada07f21f35e5931b87e03fe7fb439c87f8715cb",
  "preflight/fadego-staging-20261016": "a69f062da9e9a87d98bb6af51e52554921f390f5",
  "preview/fadego-20261017": "0d8eb4024dd787aa0ba60e1e0bf50dfe66d7dca5",
  "project-leader/chatgpt-mcp-private-ingress-20261014": "e1cb816dec22a38f239b252ea426af723c4ecc8e",
  "project-leader/chatgpt-private-selected-file-params-20261014": "f689a1c61fa6b2785fc12c2367c8d959cba84826",
  "project-leader/continuous-execution-human-gate-20261013": "e66d18598e058c0bbd826fa38203db0239dc9650",
  "project-leader/coordinator-audit-schema-diagnostics": "060b78aca1818ab81ec83d94c93c4184de2728c0",
  "project-leader/coordinator-live-readonly-gate": "8bd60833ddef0ab7b412e9feffb2495d0d530e38",
  "project-leader/coordinator-owner-routing": "451fd34a9b2ddb07e8e4bb2ac5f130ade8412a65",
  "project-leader/coordinator-smoke-168-fast-e1": "3c671dfe04266f8e4b62092c22fa80aa38eb4974",
  "project-leader/decouple-coordinator-worker-rules": "e761b38078db64db53215b8d9ece4a7f5a52414b",
  "project-leader/fix-coordinator-workflow-expressions": "b5ca7a4024da8a2b79c9edc2596887c1382f719a",
  "project-leader/human-gate-supervisor-telegram-20261013": "0c8679ad42f4e4226b1fbeb6a848b0c005a931f7",
  "project-leader/human-gate-telegram-resume-20261013": "c46078ba21fab8ae462160ea917a01f8dea98531",
  "project-leader/media-1gib-streaming-20261014": "c852c057d3fd3b72e9b54f8f540cd3192bece85c",
  "project-leader/phase-continuation-and-dual-fix": "c87f4c0632ea18860765d60fee37c5f171487aac",
  "project-leader/private-attachment-handoff-20261014": "4ecd75086c4f20aac9a501e7f50a77301915b559",
  "project-leader/provider-quota-safe-hold": "93cc4fb87c2f44ca6ae42274b5bf63979525a48b",
  "project-leader/quota-hold-actions-read": "8d6afa023c6912b7898c3c74ed6b7c71853213f5",
  "project-leader/quota-supervisor-residue-hygiene": "0d91a27224fc7d78d240c7c99e7084d782d4bb8b",
  "project-leader/real-chatgpt-quota-owner-hold": "944cf2578a4c383d347fa3c4f50bcfc8a18c916b",
  "project-leader/resume-verified-coordinator-phases": "53f9934cabadf910d55be3ae4029e9b2a3c20387",
  "project-leader/secure-private-media-relay-20261014": "817b0537d1bcadbc9f2f993e8ed8552a2405f4d9",
  "project-leader/security-pin-codex-ssh-20261014": "abe484b87483e862cea000509d7d1ef09092afa6",
  "project-leader/supervise-two-codex-ci-rebase": "577a7f22d662a889acae4b85c8d592ccd2d4d608",
  "project-leader/supervisor-live-owner-observer": "bb500cf0391d2f5f85808591176f2d6e302bdba2",
  "project-leader/supervisor-passive-telegram-20261013": "aa840d23fd531edc7173441348d13d57ae962443",
  "project-leader/supervisor-quota-watch-only": "50b09705384d6427defed3918fcd37967fee63c7",
  "project-leader/supervisor-telegram-delivery-evidence-20261013": "2c5711fd4e0586d9922a262f4e16f4e2621ca30f",
  "project-leader/telegram-observer-completed-only-20261014": "c558c3ea934a1c78d1df9bc179dc263087f3e3f4",
  "project-leader/telegram-outbound-only-20261014": "e92296062e50ad061efc7a2bc03da4851240b619",
  "project-leader/telegram-owner-coordinator-ingress-20261014": "c5bb734b04943aab59e275df3e4e77d36b7ab1c7",
  "project-leader/universal-pr-stage-handoff-20261014": "2fee005efc306bbad8b2bbfa14f01b2b6942c27f",
  "project-leader/universal-target-routing-20261014": "bf08ef107b088e74301369951b82f6df0dff0f71",
  "project-leader/verified-private-phase-archive-20261015": "9f7dd15b13daf11e154498d156dfddd85056e940",
  "project-leader/vps-specialized-worker-overlay-20261015": "cff6354e779654b3781341e6ee68cf880c110818",
  "project-leader/worker-supervisor-terminal-gate": "8c28114562458b0e2b5e314c67ea4322f76407ea",
  "rea/fix-portable-codex-worker-p37-20261023": "194851476b08a41a8d302d445271d03ba063652b",
  "rea/one-skill-bridge-20261023": "f286b1086733dbf2f4f398370fc454998cd254df",
  "rea/p311-autonomia-escopos-20261026": "729d96af18c8196f03645175a9a3032710e6c7ba",
  "rea/skill-final-cli-bridge-20261029": "059e1a332f1899b383d1755ac13a40b9312b51c6",
  "recovery/codex-dual-git-cause-120": "6d0feba6fc127d1b8d068393ec86f7fafacea402",
  "recovery/codex-dual-smoke-no-bytecode-120": "8ffdbb117d63460a23b17aa5431b8d44b7910576",
  "recovery/codex-dual-smoke-readonly-diagnosis-120": "2cba72ce5ac55eabd72db963aafecf420f7c1d79",
  "recovery/codex-publish-write-preflight-134": "301e90e82b60a57d01a2990d074c5f61bf1ead85",
  "release/pink-signing-readiness-20261016": "572d39e87f083c0258bbd3ff897c71f81d107682",
  "release/ruflo-direct-ops-20261108": "d4ae56a9500bb1316e4a21c0b230920238554470",
  "security/pin-vps-ssh-host-key": "c9b18c2d261669ddf9be760a997386074a2b0398",
  "trial/rea-android-bridge-20261022": "4ce15d0494c291f42c1b6c9e088f29d8e309562f",
  "trial/rea-chatgpt-20261022": "dcc2a692664423879d7fd3b65db42741cd59ab27",
  "vault/pink-iptv-signing-custody-20261016": "c516f3df8af5c82829bf6b75f2adc62cecd7b480"
}''')
SELF_FILES = {
    "ops/vps_merged_ref_hygiene_20261020.py",
    "ops/tests/test_vps_merged_ref_hygiene_20261020.py",
    ".github/workflows/vps-merged-ref-hygiene-20261020.yml",
}


class HygieneBlocked(RuntimeError):
    pass


class GitHub:
    def __init__(self, token: str):
        if not token:
            raise HygieneBlocked("github_token_unavailable")
        self.token = token

    def request(self, path: str, method: str = "GET", params: dict | None = None):
        if not path.startswith("/repos/" + REPO + "/"):
            raise HygieneBlocked("github_api_scope_invalid")
        url = "https://api.github.com" + path
        if params:
            url += "?" + urlencode(params)
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "vps-oneoff-merged-ref-hygiene",
        }
        request = Request(url, headers=headers, method=method)
        try:
            with urlopen(request, timeout=20) as response:
                data = response.read(6_000_000)
                return json.loads(data) if data else None
        except HTTPError as exc:
            # Never include URL, response body or credentials in error details.
            raise HygieneBlocked(f"github_api_http_{exc.code}") from exc

    def list_pages(self, resource: str) -> list[dict]:
        out: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            items = self.request(f"/repos/{REPO}/{resource}",
                                 params={"per_page": 100, "page": page})
            if not isinstance(items, list):
                raise HygieneBlocked("github_list_invalid")
            out.extend(items)
            if len(items) < 100:
                return out
        raise HygieneBlocked("github_pagination_limit_exceeded")


def pages(github, resource, **params):
    result = []
    for page in range(1, MAX_PAGES + 1):
        values = github.request(
            f"/repos/{REPO}/{resource}",
            params={**params, "per_page": 100, "page": page},
        )
        if not isinstance(values, list):
            raise HygieneBlocked("invalid_paginated_response")
        result.extend(values)
        if len(values) < 100:
            return result
    raise HygieneBlocked("pagination_limit_exceeded")


def git(*args):
    p = subprocess.run(["git", *args], capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise HygieneBlocked("git_" + args[0] + "_failed")
    return p.stdout


def ancestor(sha, main):
    p = subprocess.run(
        ["git", "merge-base", "--is-ancestor", sha, main],
        capture_output=True, timeout=30,
    )
    if p.returncode not in (0, 1):
        raise HygieneBlocked("ancestry_unavailable")
    return p.returncode == 0


def valid_name(name):
    return (
        isinstance(name, str) and VALID_BRANCH.fullmatch(name) is not None
        and name not in RESERVED and ".." not in name
        and "//" not in name and not name.endswith("/")
    )


def used_by_pr(prs):
    return {
        obj.get("ref")
        for p in prs
        for obj in (p.get("head") or {}, p.get("base") or {})
        if (obj.get("repo") or {}).get("full_name") == REPO
    }


def exact_merged(closed, name, sha):
    return [
        p for p in closed
        if p.get("merged_at")
        and (p.get("head") or {}).get("ref") == name
        and (p.get("head") or {}).get("sha") == sha
        and ((p.get("head") or {}).get("repo") or {}).get("full_name") == REPO
        and (p.get("base") or {}).get("ref") == DEFAULT_BRANCH
        and ((p.get("base") or {}).get("repo") or {}).get("full_name") == REPO
    ]


def decide(b, snapshot, closed, used, referenced, active, timestamp, integrated, main):
    name = b.get("name")
    sha = (b.get("commit") or {}).get("sha", "")
    if name == DEFAULT_BRANCH:
        return "main"
    if not valid_name(name) or b.get("protected") is not False:
        return "protected_or_reserved"
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return "invalid_tip"
    if name in used or name in active:
        return "active"
    if name in referenced:
        return "referenced"
    if name == SELF_BRANCH:
        if integrated and any(
            p.get("merge_commit_sha") == main for p in exact_merged(closed, name, sha)
        ):
            return "retire_integrated"
        return "current_cleanup_pr"
    if snapshot.get(name) != sha:
        return "outside_snapshot_or_changed"
    if timestamp >= CUTOFF:
        return "recent_tip"
    # Preserve deliberately named recovery / signing / security anchors;
    # only retire them after a separate evidence-based owner review.
    if name.casefold().startswith(RECOVERY_PREFIXES):
        return "recovery_anchor"
    if integrated:
        return "retire_integrated"
    if exact_merged(closed, name, sha):
        return "archive_merged_tip"
    return "archive_unmerged_tip"


def references(names):
    """Preserve any exact branch reference in tracked current source/evidence."""
    found = set()
    for path in git("ls-files", "-z").split("\0"):
        if not path or path in SELF_FILES:
            continue
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            continue
        if p.stat().st_size > 5_000_000:
            # Do not silently skip an oversized tracked file.
            raise HygieneBlocked("tracked_reference_scan_size_limit")
        data = p.read_bytes()
        if b"\0" in data[:8192]:
            continue
        for name in names - found:
            if name.encode() in data:
                found.add(name)
    return found


def active_refs(github):
    active = set()
    for status in ("queued", "in_progress", "requested", "waiting", "pending"):
        for page in range(1, MAX_PAGES + 1):
            result = github.request(
                f"/repos/{REPO}/actions/runs",
                params={"status": status, "per_page": 100, "page": page},
            )
            runs = result.get("workflow_runs") if isinstance(result, dict) else None
            if not isinstance(runs, list):
                raise HygieneBlocked("active_workflow_inventory_invalid")
            for run in runs:
                if isinstance(run.get("head_branch"), str):
                    active.add(run["head_branch"])
                active.update(used_by_pr(run.get("pull_requests") or []))
            if len(runs) < 100:
                break
        else:
            raise HygieneBlocked("active_workflow_pagination_limit")
    return active


def live_main(github):
    b = github.request(f"/repos/{REPO}/branches/main")
    sha = (b.get("commit") or {}).get("sha")
    if b.get("protected") is not True or not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        raise HygieneBlocked("main_not_protected_or_unknown")
    return sha


def remote_refs():
    return {
        ref: sha for sha, ref in
        (line.split("\t", 1) for line in git("ls-remote", "--refs", "origin").splitlines())
    }


def make_plan(github, main, branches, closed):
    names = {b["name"] for b in branches if b["name"] != DEFAULT_BRANCH}
    referenced = references(names)
    used = used_by_pr(pages(github, "pulls", state="open"))
    active = active_refs(github)
    plan = []
    for b in branches:
        name, sha = b["name"], b["commit"]["sha"]
        if name == DEFAULT_BRANCH:
            continue
        local = git("rev-parse", "--verify", "refs/remotes/origin/" + name).strip()
        if local != sha:
            raise HygieneBlocked("branch_fetch_snapshot_mismatch")
        stamp = int(git("show", "-s", "--format=%ct", sha).strip())
        integrated = ancestor(sha, main)
        decision = decide(b, SNAPSHOT, closed, used, referenced, active,
                          stamp, integrated, main)
        plan.append({"name": name, "sha": sha, "decision": decision})
    return sorted(plan, key=lambda x: x["name"])


def retire(github, main, eligible, report):
    for index in range(0, len(eligible), BATCH_SIZE):
        if live_main(github) != main:
            raise HygieneBlocked("main_changed_during_cleanup")
        branches = {b["name"]: b for b in pages(github, "branches")}
        used = used_by_pr(pages(github, "pulls", state="open"))
        active = active_refs(github)
        refs = remote_refs()
        leases = []
        updates = []
        batch = []
        for item in eligible[index:index+BATCH_SIZE]:
            name, sha, decision = item["name"], item["sha"], item["decision"]
            ref = "refs/heads/" + name
            current = branches.get(name)
            if (not current or current.get("protected") is not False
                    or current["commit"]["sha"] != sha or refs.get(ref) != sha
                    or name in used or name in active):
                report["preserved_changed_or_active"] += 1
                continue
            if decision.startswith("archive_"):
                tag = "refs/tags/" + ARCHIVE + name
                if tag in refs and refs[tag] != sha:
                    report["preserved_archive_collision"] += 1
                    continue
                if tag not in refs:
                    leases.append("--force-with-lease=" + tag + ":")
                    updates.append(sha + ":" + tag)
            leases.append("--force-with-lease=" + ref + ":" + sha)
            updates.append(":" + ref)
            batch.append(item)
        if not batch:
            continue
        # The archive tag creation and branch deletion are one atomic push.
        # Explicit leases ensure no concurrent branch update is discarded.
        git("push", "--atomic", *leases, "origin", *updates)
        after = remote_refs()
        for item in batch:
            name, sha, decision = item["name"], item["sha"], item["decision"]
            if "refs/heads/" + name in after:
                raise HygieneBlocked("retired_branch_still_present")
            if decision.startswith("archive_"):
                if after.get("refs/tags/" + ARCHIVE + name) != sha:
                    raise HygieneBlocked("archive_tip_not_verified")
                report["archive_verified"] += 1
            report["retired"] += 1
        print("VPS_REF_BATCH=" + json.dumps({"retired": report["retired"],
                                             "archive_verified": report["archive_verified"]}),
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=["audit", "clean"])
    args = parser.parse_args()
    if os.environ.get("GITHUB_REPOSITORY") != REPO:
        raise HygieneBlocked("repository_mismatch")
    if args.mode == "clean" and (
        os.environ.get("GITHUB_EVENT_NAME") != "push"
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
    ):
        raise HygieneBlocked("cleanup_requires_trusted_main_push")
    github = GitHub(os.environ.get("GITHUB_TOKEN", ""))
    main_sha = live_main(github)
    if args.mode == "clean" and main_sha != os.environ.get("GITHUB_SHA"):
        raise HygieneBlocked("main_no_longer_exact_reviewed_revision")
    if git("rev-parse", "refs/remotes/origin/main").strip() != main_sha:
        raise HygieneBlocked("main_fetch_snapshot_mismatch")
    branches = pages(github, "branches")
    closed = pages(github, "pulls", state="closed")
    plan = make_plan(github, main_sha, branches, closed)
    eligible = [p for p in plan if p["decision"].startswith(("retire_", "archive_"))]
    if len(eligible) > MAX_PRUNE:
        raise HygieneBlocked("candidate_count_over_strict_limit")
    counts = dict(Counter(p["decision"] for p in plan))
    report = {"status": "AUDIT_ONLY" if args.mode == "audit" else "REFS_RETIRED",
              "total_branches_before": len(branches), "decisions": counts,
              "eligible": len(eligible), "retired": 0, "archive_verified": 0,
              "preserved_changed_or_active": 0, "preserved_archive_collision": 0,
              "runtime_files_deleted": 0, "vps_actions": 0}
    print("VPS_REF_PLAN=" + json.dumps(plan, sort_keys=True), flush=True)
    if args.mode == "clean":
        retire(github, main_sha, eligible, report)
        if live_main(github) != main_sha:
            raise HygieneBlocked("main_changed_after_cleanup")
        remaining = pages(github, "branches")
        report["total_branches_after"] = len(remaining)
        print("VPS_REF_REMAINING=" + json.dumps([b["name"] for b in remaining]), flush=True)
    print("VPS_GITHUB_REF_HYGIENE=" + json.dumps(report, sort_keys=True), flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write("## VPS branch retirement\n\n")
            file.write("\x60\x60\x60json\n" + json.dumps(report, indent=2) + "\n\x60\x60\x60\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HygieneBlocked as exc:
        print("VPS_GITHUB_REF_HYGIENE=" + json.dumps({"status": "BLOCKED",
                                                     "reason": str(exc)}), flush=True)
        raise SystemExit(2)
