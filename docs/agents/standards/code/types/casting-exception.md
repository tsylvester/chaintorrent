# The one casting exception

Part of [Types](../types.md).

Casting is permitted **only** for external-service client SDKs whose types the repo does not own and that are not publicly, fully defined. This is a closed list of a kind, not a general escape hatch.

Intentionally malformed test data is **not** an exception. Corruption is produced by the per-type invalidator or malformed-encoding generator, which returns `unknown` or untrusted bytes — no cast is needed or allowed. See [mocks](../../testing/mocks.md). (This retires the former "use `as` on an incomplete test object" rule; it no longer exists.)
