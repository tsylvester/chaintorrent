# Process-boundary sources

Part of [Dependency Injection](../dependency-injection.md).

- **OS and outside sources are injected adapters.** Any source an in-process concrete draws from outside the process — the operating system's entropy, clock, or file system, as well as durable idempotency stores, at-rest secret ciphers, and operator-escalation channels — lies across a process boundary. It is an adapter dependency injected into the concrete, and its family package provides a stateful port substitute so tests control what the source returns, and reach each failure it can produce, without touching the live OS or service (see [families](../../families/ports.md)).
