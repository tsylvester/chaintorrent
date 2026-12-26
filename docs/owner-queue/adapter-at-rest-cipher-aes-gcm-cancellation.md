# `adapter-at-rest-cipher-aes-gcm/adapter` cancellation contract and `spawn_blocking` abort-on-drop

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `388736b8-ad52-4525-951f-b27784902297`)
- **Source:** Split from `docs/owner-queue/port-and-adapter-cancellation-defects.md` (Discovery 5; origin: `.agent/handoffs/archive/orchestrate@132e3d33.md`).
- **Required edit (single built folder, no coupled set):**
  - `packages/adapter-at-rest-cipher-aes-gcm/src/adapter/mod.rs` (line 63 and affected `BRANCH-INVOKE-{SEAL,OPEN}-*@vN` descriptions): separate operational deadline expiry (returns `Err(AtRestCipherError)` `PreEffectFailure` with `AtRestRecoverableInput` intact by move) from future drop (returns no value, leaves zero partial custody state), and document abort-on-drop guarding of `spawn_blocking`.
  - `crypto_and_ports.rs:218-243, 254-279`: wrap `tokio::task::spawn_blocking` `JoinHandle` in a private abort-on-drop guard (`handle.abort()` on `Drop`) and add a unit test proving drop-cancel safety (zero custody mutation).
- **Blocks:** `packages/adapter-at-rest-cipher-aes-gcm/src/adapter`.
- **Resolution:** (pending `correction` -> `validate` -> doc commit -> `revise`)
