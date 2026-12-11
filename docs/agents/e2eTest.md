# End-to-end test

Part of the [Tests](tests.md) topic; the [shared standards](tests.md#shared-standards-all-test-files) apply here. Governed by all Process topics.

Reserved for real end-to-end validation of the full stack against real infrastructure in a dedicated, isolated pipeline outside package checks.

- Adapter-level live service verification is governed separately by [port verification](integrationTest.md#port-substitutes-and-port-verification) (re-running the port-contract test runner against a live test service at the adapter's configured cadence, where a failure fails no folder and routes to the owner queue as fixture/substitute drift).
- Reach for a full-stack E2E test only when a system-wide deployment property genuinely cannot be proven at the form, producer, consumer, port, or composition-root plan-test tier.


