# Least authority

Part of [Information hiding and least authority](../hiding-and-authority.md).

Authority is the port handles a holder holds: each holder holds only the handles it calls, each scoped to what its declaration names.

## Realized by

- [composition](../../code/composition/standalone-signature.md) ("Deps hold only what the function calls")
- [dependency-injection](../../code/dependency-injection/least-authority.md)
- [dependency-injection](../../code/dependency-injection/composition-root-lifecycle.md)
