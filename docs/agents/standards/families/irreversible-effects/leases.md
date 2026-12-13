# In-flight leases

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **In-flight leases.** An unsettled record holds a configured lease with a fencing token the store increments on every grant. The holder renews the lease and writes the outcome under its token; the store rejects any renewal or write carrying a superseded token. A retry while a lease is live is refused as `LiveLeaseConflict`.
