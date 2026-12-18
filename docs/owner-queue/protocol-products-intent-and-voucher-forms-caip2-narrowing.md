# Proposed correction: add namespace-narrowed `Eip155Caip2ChainId`, `ChainPqCaip2ChainId`, consuming `Caip2ChainId::into_narrowing`, and infallible `from_validated` constructors to `protocol-products/intent_and_voucher_forms` (`BS32@v3`, `XA-01@v3`)

- **Kind:** proposed correction
- **Source:** `val-r3-gen-chain-port-declaration` (`validate` on `chain-port/declaration`) and `corr-propose-caip2-narrowing` (`correction` on the discovery report):

  > ### Discovery (`val-r3-gen-chain-port-declaration`)
  >
  > - **Discovery:** `Caip2ChainId` and `Caip2ChainNamespace` (`Eip155`, `ChainPq`) are owned by built shared-product folder `protocol-products/intent_and_voucher_forms`, where `Caip2ChainId` exposes only fallible boundary constructors (`Caip2ChainId::try_new` and `Caip2ChainId::try_from_caip2_text`) and neither namespace-narrowed types with `Caip2ChainId::into_narrowing(self)` nor an infallible constructor over `std::num::NonZeroU64`.
  >   To type `ValidatedChainContractBinding`, `ValidatedBaseServiceCapabilitiesParams`, `ValidatedChainPqServiceCapabilitiesParams`, `VerifiedBaseScopeAndCapabilities`, `VerifiedChainPqScopeAndCapabilities`, `VerifiedBaseOperationScope`, and `VerifiedChainPqOperationScope`, `chain-port/declaration/mod.rs` declared local `BaseCaip2ChainId`, `ChainPqCaip2ChainId`, and `Caip2ChainIdChainNarrowing::from_caip2_chain_id`, placing a narrowing outside the folder that owns both types (`docs/agents/standards/code/composition/classes.md` line 25).
  >
  > ### Proposed Planning Update (`corr-propose-caip2-narrowing`)
  >
  > - **Planning-document edits (`docs/planning`) and research-area changes (`docs/research`):** None required.
  > - **Package build-manifest (`Cargo.toml`) and package-root (`src/lib.rs`) updates:** None required.
  > - **Coupled revision set:** **No** (`Coupled:` line: none). `protocol-products/intent_and_voucher_forms` (`packages/protocol-products/src/intent_and_voucher_forms`) is the sole affected built folder; all 17 built downstream consumer folders remain source- and behavior-compatible without modification because every existing type, variant, derive, method signature, `IntentAndVoucherFormsError` variant set, and `test-support` symbol is preserved unchanged.
  > - **Built folder module-documentation update — `protocol-products/intent_and_voucher_forms` (`packages/protocol-products/src/intent_and_voucher_forms/mod.rs`):**
  >   1. **Cross-references and `Coupled:` line:** Unchanged (`Coupled:` none).
  >   2. **`Requirements:` tags:**
  >      - Version `BS32@v2` -> `BS32@v3` and `XA-01@v2` -> `XA-01@v3` (`LC-13@v2`, `PC-03@v2`, `X33@v2` unchanged), updating inline `//!` prose citations accordingly.
  >   3. **Architectural surface, owned types, producers, `test-support`, and fuzz surface:**
  >      - **`Caip2ChainId` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`):**
  >        - Hold private fields `(namespace: Caip2ChainNamespace, chain_id: std::num::NonZeroU64, reference: String, caip2_text: String)` in canonical derived-`Ord` order (`Eip155` before `ChainPq`, then ascending numeric `chain_id`).
  >        - Preserve `Caip2ChainId::try_new` (refusing `chain_id == 0` with `Err(IntentAndVoucherFormsError::ZeroChainId)` and delegating to `Self::from_validated`) and `Caip2ChainId::try_from_caip2_text` (`TryFrom<&str>`).
  >        - Add infallible `Caip2ChainId::from_validated(params: ValidatedCaip2ChainIdParams) -> Self` over `ValidatedCaip2ChainIdParams { pub namespace: Caip2ChainNamespace, pub chain_id: std::num::NonZeroU64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), plus `const fn nonzero_chain_id(&self) -> std::num::NonZeroU64` and consuming `pub fn into_narrowing(self) -> Caip2ChainIdNarrowing`.
  >      - **Namespace-narrowed `Eip155Caip2ChainId` and `ChainPqCaip2ChainId` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`):**
  >        - Private `Caip2ChainId` guaranteed `Caip2ChainNamespace::Eip155` (`eip155:<chain_id>`) vs `Caip2ChainNamespace::ChainPq` (`chainpq:<chain_id>`), paired with `*AdmissionReturn = Result<..., IntentAndVoucherFormsError>`, `*ConstructorParams { pub chain_id: u64 }`, and `Validated*Params { pub chain_id: std::num::NonZeroU64 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`).
  >        - Producers: boundary `try_new` (refusing `chain_id == 0` with `Err(IntentAndVoucherFormsError::ZeroChainId)`), infallible `from_validated` (delegating to `Caip2ChainId::from_validated` with fixed namespace and zero runtime checks), and `Caip2ChainId::into_narrowing`.
  >        - Accessors and widening: `const fn namespace(&self) -> Caip2ChainNamespace`, `const fn chain_id(&self) -> u64`, `const fn nonzero_chain_id(&self) -> std::num::NonZeroU64`, `fn reference(&self) -> &str`, `fn as_caip2_text(&self) -> &str`, `const fn as_caip2_chain_id(&self) -> &Caip2ChainId`, total infallible `fn into_caip2_chain_id(self) -> Caip2ChainId`, and `Display::fmt`.
  >      - **Closed consuming namespace-narrowing sum `Caip2ChainIdNarrowing` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):**
  >        - Variants `Eip155(Eip155Caip2ChainId)` and `ChainPq(ChainPqCaip2ChainId)`, returned by `Caip2ChainId::into_narrowing(self)` via one exhaustive consuming `match` on `self.namespace` checking nothing again, exposing `const fn namespace(&self) -> Caip2ChainNamespace`, `const fn as_caip2_chain_id(&self) -> &Caip2ChainId`, and `fn into_caip2_chain_id(self) -> Caip2ChainId`.
  >      - **`#[cfg(any(test, feature = "test-support"))]` and fuzz target (`fuzz/fuzz_targets/intent_and_voucher_forms.rs`):**
  >        - Add `*Overrides` and `build_*` builders (`ValidatedCaip2ChainIdParamsOverrides` + `build_validated_caip2_chain_id_params`, `Eip155Caip2ChainIdConstructorParamsOverrides` + `build_eip155_caip2_chain_id_constructor_params` + `build_eip155_caip2_chain_id`, `ValidatedEip155Caip2ChainIdParamsOverrides` + `build_validated_eip155_caip2_chain_id_params`, `ChainPqCaip2ChainIdConstructorParamsOverrides` + `build_chain_pq_caip2_chain_id_constructor_params` + `build_chain_pq_caip2_chain_id`, `ValidatedChainPqCaip2ChainIdParamsOverrides` + `build_validated_chain_pq_caip2_chain_id_params`).
  >        - Add named `proptest` strategy aliases (`Caip2ChainIdStrategy`, `Eip155Caip2ChainIdStrategy`, `ChainPqCaip2ChainIdStrategy`) and multi-sample strategies `arb_caip2_chain_id`, `arb_eip155_caip2_chain_id`, and `arb_chain_pq_caip2_chain_id`, and extend `fuzz/fuzz_targets/intent_and_voucher_forms.rs` across `Eip155Caip2ChainId::try_new`, `ChainPqCaip2ChainId::try_new`, and `Caip2ChainId::into_narrowing` round-trips.
  >   4. **Branch contract tag updates and additions (`Branches`):**
  >      - Version `BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID` -> `BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID@v2`, `BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION` -> `BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION@v2`, and `BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER` -> `BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER@v2`.
  >      - Add `BRANCH-CAIP2-CHAIN-ID-FROM-VALIDATED`, `BRANCH-CAIP2-CHAIN-ID-NARROW-EIP155`, `BRANCH-CAIP2-CHAIN-ID-NARROW-CHAIN-PQ`, `BRANCH-NARROWED-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL`, `BRANCH-NARROWED-CAIP2-CHAIN-ID-VALID-INFALLIBLE-AND-WIDENING`, and `BRANCH-PROPTEST-CAIP2-CHAIN-ID-STRATEGIES`.
  > - **Downstream plan-only follow-up — `chain-port/declaration` (`packages/chain-port/src/declaration/mod.rs`):**
  >   - Reuse `Eip155Caip2ChainId`, `ChainPqCaip2ChainId`, and `Caip2ChainIdNarrowing` (`Caip2ChainId::into_narrowing`) from `[`protocol_products::intent_and_voucher_forms`]` in place of local `BaseCaip2ChainId`, `ChainPqCaip2ChainId`, and `Caip2ChainIdChainNarrowing`.

- **Blocks:** `packages/protocol-products/src/intent_and_voucher_forms`, `packages/chain-port/src/declaration`
- **Status:** `released`
- **Resolution:** released by owner; awaiting `correction` -> `validate` -> `documentation` commit.
