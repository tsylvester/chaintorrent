# Durable store and at-rest encryption

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Durable store and at-rest encryption.** Records live in an injected durable store adapter port and are retained for the stage's configured retention. Any secret-wrapped encoding held in in-flight custody or in an outcome record is encrypted at rest under an injected cipher port and erased when claimed or expired.
