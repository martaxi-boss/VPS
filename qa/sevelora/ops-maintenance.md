# Sevelora operations maintenance — 13 Dec 2026

QA and counter workflow only, plus the pinned Core audit revision. No
application deployment, proxy replacement, credential or Low Cost changes.
Job 151247331089 showed WebDriverAgent starting shortly before the default
Node fetch 300 s headers deadline; Safari idling continued after the client
timed out. Use an explicit bounded HTTP session deadline, WDA launch budget
and the existing simulator boot gate. Keep all seven page and search/navigation
assertions, screenshots and failure reporting mandatory. Transport tests alone
are not browser QA; native simulator result remains required.

The hourly counter verifies installed script blob hashes, dedicated active
Nginx configuration, log rotation and service status and writes its private
aggregate. It never reinstalls scripts or emits synthetic page requests on
hourly runs. Installation/marked verification is reserved for deployment or
deliberate manual run. Keep the existing pinned host and source scripts. Avoid
unrelated apt repositories on the disposable runner, never change apt on VPS.
Preserve existing counters, recording-start marker, affiliate links and other
projects.

The optional Core language profile documents consumer configuration; runtime
adoption requires its own separate validation. The SEO audit uses the exact
approved Core revision.
