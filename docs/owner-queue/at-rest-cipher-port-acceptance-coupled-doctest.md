# Proposed correction: include `at-rest-cipher-port/acceptance` (`CR-07@v2`, `IW-05@v2`) in the `AtRestCipherDeclaration::canonical_for_member` coupled revision set

- **Kind:** proposed correction
- **Source:** `rev-at-rest-cipher-port` (`revise` on `packages/at-rest-cipher-port/src/{declaration,error,port}` in `.agent/worktrees/rev-at-rest-cipher-port`) and `corr-propose-at-rest-cipher-acceptance-doctest` (`correction` on the discovery report):

  > - **Discovery:** Built `packages/at-rest-cipher-port/src/acceptance` (`at_rest_cipher_port::acceptance`, unselected in the `at-rest-cipher-port/{declaration,error,port}` coupled set) compiles and passes all library and unit tests against the updated `declaration` surface, while the public executable `///` documentation example on `accept_at_rest_cipher_forms` in `packages/at-rest-cipher-port/src/acceptance/mod.rs` (doctest at line 132, call at line 153) fails to compile (`E0599`) because it invokes retired `AtRestCipherDeclaration::try_canonical_for_member` instead of infallible `AtRestCipherDeclaration::canonical_for_member` with `AtRestCanonicalDeclarationParams`.
  > - **Proposed planning update (`corr-propose-at-rest-cipher-acceptance-doctest`):**
  >   - **Planning documents (`docs/planning`), research areas (`docs/research`), `Cargo.toml`, and `src/lib.rs`:** None.
  >   - **Coupled revision set:** Yes — four built folders `packages/at-rest-cipher-port/src/{declaration,error,port,acceptance}` revised and committed together (`revise` removes `Coupled:` from all four module headers before the coupled revision commit).
  >   - **Per-folder module-documentation updates:**
  >     1. `packages/at-rest-cipher-port/src/declaration/mod.rs`: add `Coupled: [`crate::error`], [`crate::port`], [`crate::acceptance`]` (`CR-07@v3`, `IW-05@v3`, and `@v2` branch tags unchanged).
  >     2. `packages/at-rest-cipher-port/src/error/mod.rs`: add `Coupled: [`crate::declaration`], [`crate::port`], [`crate::acceptance`]` (`CR-07@v2` and `@v2` branch tags unchanged).
  >     3. `packages/at-rest-cipher-port/src/port/mod.rs`: add `Coupled: [`crate::declaration`], [`crate::error`], [`crate::acceptance`]` (`CR-07@v2`, `IW-05@v2`, and branch tags unchanged).
  >     4. `packages/at-rest-cipher-port/src/acceptance/mod.rs`:
  >        - Version `CR-07` -> `CR-07@v2` and `IW-05` -> `IW-05@v2` in `Requirements:` (and inline prose citations).
  >        - Insert `Coupled: [`crate::declaration`], [`crate::error`], [`crate::port`]` after `Requirements:`.
  >        - Update `AtRestCipherAcceptanceParams` architectural-surface prose (line 16) to state that `declaration: AtRestCipherDeclaration` is constructed in typed callers and public examples via infallible `AtRestCipherDeclaration::canonical_for_member` (`AtRestCanonicalDeclarationParams`) and at untrusted boundaries via `AtRestCipherDeclaration::try_new` in `[`crate::declaration`]`.
  >        - Version `BRANCH-ACCEPT-SEAL-COMPUTED-FORM` -> `BRANCH-ACCEPT-SEAL-COMPUTED-FORM@v2` so `revise` updates `acceptance`'s `///` doctest on `accept_at_rest_cipher_forms` and `@v2` `Covers:` headers alongside the already-revised `{declaration,error,port}` files in `.agent/worktrees/rev-at-rest-cipher-port`.

- **Blocks:** `packages/at-rest-cipher-port/src/declaration`, `packages/at-rest-cipher-port/src/error`, `packages/at-rest-cipher-port/src/port`, `packages/at-rest-cipher-port/src/acceptance`, `packages/at-rest-cipher-port/src/call`, `packages/at-rest-cipher-port/src/port_substitute`
- **Status:** `released`
- **Resolution:** released by owner; pending `correction` application and documentation commit.
