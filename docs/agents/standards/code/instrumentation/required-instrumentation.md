# Required instrumentation

Part of [Instrumentation](../instrumentation.md).

Built code is observable in operation. Through the instrumentation facade:

- every family call, every port call across a process boundary, every irreversible effect, and every reconciliation runs inside a span carrying the run key, the stage identifier, and the member identifier;
- every outcome emits a structured event in that span carrying its duration and, for an error, its disposition and refusal detail, rendered as identifiers and form descriptors;
- every elapsed deadline, retry, reached bound, and lapsed lease emits a structured event naming the setting that governed it, so each configured default is adjusted from what it measured.

A test proves this instrumentation through the capture [telemetry capture](../../testing/tests/telemetry-capture.md) defines.
