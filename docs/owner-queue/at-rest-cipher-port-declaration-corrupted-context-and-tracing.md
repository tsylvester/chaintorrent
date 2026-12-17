# Proposed correction: add `test-support` corrupted-context builder and `raw_encoding_bytes` on `at-rest-cipher-port/declaration` (`CR-07@v2`, `IW-05@v2`) and `tracing` dependency in `packages/at-rest-cipher-port/Cargo.toml`

- **Kind:** proposed correction
- **Source:** `impl-at-rest-cipher-port-call` (`implement` on `at-rest-cipher-port/call`) and `corr-propose-at-rest-cipher-port` (`correction` on the discovery report):

  > ### Discovery (`impl-at-rest-cipher-port-call`)
  >
  > - **Discovery:** Built folder `at-rest-cipher-port/declaration` (`packages/at-rest-cipher-port/src/declaration`) needs `#[cfg(any(test, feature = "test-support"))]` `AtRestCorruptedContextOverrides { pub form_descriptor: Option<AtRestContextFormDescriptor>, pub corrupted_encoding: Option<Vec<u8>> }`, `build_corrupted_at_rest_associated_data_context`, and `AtRestAssociatedDataContext::raw_encoding_bytes(&self) -> &[u8]` (`BRANCH-CONTEXT-TEST-SUPPORT-RAW-FRAME`) so `at-rest-cipher-port/call` can replay `AtRestConsumerRegressionCase::corrupted_context_bytes` and `keyring_blob_version == 0` / `slot_index == 16` boundary frames through `call_at_rest_cipher`; and `packages/at-rest-cipher-port/Cargo.toml` needs `tracing = { version = "0.1", default-features = false, features = ["std"] }` under `[dependencies]`.
  >
  > ### Proposed Planning Update (`corr-propose-at-rest-cipher-port`)
  >
  > - **Planning-document edits (`docs/planning`) and research-area changes (`docs/research`):** None required.
  > - **Package build-manifest and package-root updates (`packages/at-rest-cipher-port`):**
  >   - Build manifest `packages/at-rest-cipher-port/Cargo.toml`: under `[dependencies]` (after `subtle = { version = "2.6", optional = true }`), add `tracing = { version = "0.1", default-features = false, features = ["std"] }`.
  >   - Package root `packages/at-rest-cipher-port/src/lib.rs`: none required.
  > - **Named built folder update — `at-rest-cipher-port/declaration` (`packages/at-rest-cipher-port/src/declaration/mod.rs`):**
  >   - **Cross-references:** Unchanged.
  >   - **`Requirements:` tags (`REQ-ID@vN`):**
  >     - Version `CR-07` -> `CR-07@v2` (covering `SettledOutcomeSlot` `slot_index == 16` out-of-bounds neighbor framing and malformed-context `ValueRefusal` single-use/secret wrapper recovery in consumer-contract replay).
  >     - Version `IW-05` -> `IW-05@v2` (covering `HolderKeyring` `keyring_blob_version == 0` out-of-bounds neighbor framing and `Reader` / `PairwiseReaderSync` corrupted-context replay).
  >   - **Architectural surface (`//!` module documentation):**
  >     - Under `AtRestAssociatedDataContext` and under `Behind #[cfg(any(test, feature = "test-support"))]:`, document:
  >       - `#[cfg(any(test, feature = "test-support"))]` `AtRestAssociatedDataContext::raw_encoding_bytes(&self) -> &[u8]`, borrowing `&self.encoding` directly so `test-support` callers inspect canonical or malformed context frames for `AtRestConsumerRegressionCase` capture and boundary-neighbor byte mutation while keeping `encoding` private in production builds (exposing zero secret bytes because `AtRestAssociatedDataContext` holds public/non-secret AEAD associated-data bindings alone; `CR-07@v2`, `IW-05@v2`).
  >       - `#[cfg(any(test, feature = "test-support"))]` `AtRestCorruptedContextOverrides { pub form_descriptor: Option<AtRestContextFormDescriptor>, pub corrupted_encoding: Option<Vec<u8>> }` (`Clone`, `Debug`, `Default`, `PartialEq`, `Eq`, `Hash`) and `build_corrupted_at_rest_associated_data_context(overrides: AtRestCorruptedContextOverrides) -> AtRestAssociatedDataContext` (re-exported from `crate::declaration` behind `#[cfg(any(test, feature = "test-support"))]`), wrapping `overrides.form_descriptor` (defaulting to `AtRestContextFormDescriptor::HolderKeyringRootEvm` when `None`) and `overrides.corrupted_encoding` (defaulting to `vec![0_u8]` when `None`, an unsupported `0_u8` encoding-version frame refused by `decode_receipt`) directly into `AtRestAssociatedDataContext` without calling `AtRestAssociatedDataContext::try_new`.
  >   - **Branch contract tags (`BRANCH-ID`):**
  >     - Keep all existing branch tags unchanged and add `BRANCH-CONTEXT-TEST-SUPPORT-RAW-FRAME`:
  >       - **Condition:** under `#[cfg(any(test, feature = "test-support"))]`, `AtRestAssociatedDataContext::raw_encoding_bytes(&self)` is called on any valid or corrupted `AtRestAssociatedDataContext`, or `build_corrupted_at_rest_associated_data_context(overrides)` is called with `Default` or caller-supplied `AtRestCorruptedContextOverrides { form_descriptor, corrupted_encoding }`.
  >       - **Decision:** `raw_encoding_bytes(&self)` borrows `&self.encoding` directly as `&[u8]`, and `build_corrupted_at_rest_associated_data_context` constructs `AtRestAssociatedDataContext` directly from `overrides.form_descriptor.unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm)` and `overrides.corrupted_encoding.unwrap_or_else(|| vec![0_u8])` without invoking `AtRestAssociatedDataContext::try_new`; rationale: production code constructs `AtRestAssociatedDataContext` exclusively through `try_new` and reads it exclusively through `decode_receipt`, whereas `test-support` consumer-contract and port-contract runners require deterministic raw-frame inspection and arbitrary byte-frame wrapping under an accepted `AtRestContextFormDescriptor` to replay `AtRestConsumerRegressionCase::corrupted_context_bytes` and out-of-bounds neighbor frames (`keyring_blob_version == 0`, `slot_index == 16`) through `call_at_rest_cipher` with zero secret exposure (`CR-07@v2`, `IW-05@v2`).
  >       - **Dependency:** none.
  >       - **Outcome:** `raw_encoding_bytes(&self)` returns `&[u8]` matching the wrapper's stored encoding slice, and `build_corrupted_at_rest_associated_data_context` returns an `AtRestAssociatedDataContext` whose `form_descriptor()` equals the selected `AtRestContextFormDescriptor` and whose `raw_encoding_bytes()` equals the selected `corrupted_encoding` bytes.
  > - **Coupled revision set:** **No** (`Coupled:` line: none).

- **Blocks:** `packages/at-rest-cipher-port/src/declaration` (`at-rest-cipher-port/declaration`), `packages/at-rest-cipher-port/src/call` (`at-rest-cipher-port/call`), and `packages/at-rest-cipher-port/src/port_substitute` (`at-rest-cipher-port/port_substitute`)
- **Status:** `released`
- **Resolution:** owner approved and released in-turn; awaiting `correction` application and validation.
