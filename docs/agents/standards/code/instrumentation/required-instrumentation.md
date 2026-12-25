# Required instrumentation

Part of [Instrumentation](../instrumentation.md).

Built code is observable in operation. Adapters report it. In each adapter:

- every port operation it performs, and every call it makes into the application, runs inside a span carrying each identifier the call names, such as the run key, the stage identifier, and the member identifier;
- every outcome emits a structured event in that span, and an error's event carries its disposition and refusal detail, rendered as identifiers and form descriptors;
- every elapsed deadline, retry, reached bound, and lapsed lease emits a structured event naming the setting that governed it, so each configured default is adjusted from what it measured.

The collector timestamps the start of every span and every event. A duration is the difference between two timestamps, calculated by whoever reads them.

A test proves this instrumentation through the capture [telemetry capture](../../testing/tests/telemetry-capture.md) defines.
