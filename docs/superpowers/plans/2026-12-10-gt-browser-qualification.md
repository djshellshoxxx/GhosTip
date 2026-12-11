# GhosTip browser qualification checkpoint

Baseline: `6b60fb37ef68c122c3e1a20c06265e9d7e096067`.

1. Reproduce the gap: Pages job 149056765812 passed the locked build, tests and static audit, but ran no browser tests. The existing local Playwright suite covered 320px layout and served the standalone over loopback, not a true offline downloaded file.
2. Add a loopback-only 320px Studio journey, then open the downloaded asset using a new offline context. Compare the exact public fixture address, QR, URI and clipboard feedback. Use no payment calls or live wallet.
3. Add a validation-only Actions workflow for pull requests (main target) and pushes to main. Pin action commits, the Ubuntu runner family and the Python bindings/dependencies. Keep the Pages workflow, deployment permissions, and application unchanged.
4. Validate syntax, the locked dependencies, build and checksums; execute each browser and inspect the exact CI checkout and logs. Independent review is required before integration. Main pushes currently automatically publish Pages: do not merge until publication is authorized.
5. Do not count simulated viewports as physical mobile, loopback/offline as native Tor/I2P, or browser tests as independent cryptography review.
