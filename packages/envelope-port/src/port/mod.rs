//! Cohesive dynamically dispatchable `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, and `unwrap`) trait and boundary operation types over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!
//! This interface-only family-port folder owns the future-returning `dyn`-compatible `IEnvelopePort` trait (`Send + Sync`, zero associated constants, zero associated types, zero type-generic methods, zero `async fn`, zero `impl Trait` opaque returns, and zero leaked concrete, vendor, or algebraic-capability types) alongside its channel-partitioned boundary parameter, input, invocation-envelope, payload, output, direct two-arm return, and named heap-allocated `Send` call-future types, plus `#[cfg(any(test, feature = "test-support"))]` owned-object builders, holding zero production functions and therefore carrying no function branch contract.
//! Every boundary slot exchanges invariant-checked product and wrapper values from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`], paired with pre-run computable plan parameters and auxiliary descriptors from [`crate::declaration`] and failing closed into `EnvelopeError` from [`crate::error`].
//!
//! Requirements:
//! - `CR-04`
//! - `LC-08`
//! - `IW-05`
//!
//! Coupled: `envelope-port/error`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Cohesive dynamically dispatchable port trait, direct two-arm return aliases, and named heap-allocated `Send` call-future aliases (`interface.rs`):
//!   - Direct two-arm return aliases over `EnvelopeError` from [`crate::error`] (declaring named `Result<Output, EnvelopeError>` aliases directly in `interface.rs` with zero per-method `<Op>SuccessReturn` or `<Op>ErrorReturn` wrapper structs, avoiding inline composed `Result` signatures and `clippy::type_complexity`):
//!     - `EnvelopeGenerateKeysReturn` (`Result<EnvelopeGenerateKeysOutput, EnvelopeError>`);
//!     - `EnvelopeVerifyPopReturn` (`Result<EnvelopeVerifyPopOutput, EnvelopeError>`);
//!     - `EnvelopeWrapReturn` (`Result<EnvelopeWrapOutput, EnvelopeError>`);
//!     - `EnvelopeUnwrapReturn` (`Result<EnvelopeUnwrapOutput, EnvelopeError>`).
//!   - Named heap-allocated `Send` future aliases over `std::pin::Pin` and `std::future::Future` (pairing each operation's direct two-arm `*Return` alias with a `Send` boxed future in `interface.rs` so trait methods avoid inline `Pin<Box<dyn Future<...>>>` signatures and `clippy::type_complexity`):
//!     - `EnvelopeGenerateKeysCallFuture<'a>` (`Pin<Box<dyn Future<Output = EnvelopeGenerateKeysReturn> + Send + 'a>>`);
//!     - `EnvelopeVerifyPopCallFuture<'a>` (`Pin<Box<dyn Future<Output = EnvelopeVerifyPopReturn> + Send + 'a>>`);
//!     - `EnvelopeWrapCallFuture<'a>` (`Pin<Box<dyn Future<Output = EnvelopeWrapReturn> + Send + 'a>>`);
//!     - `EnvelopeUnwrapCallFuture<'a>` (`Pin<Box<dyn Future<Output = EnvelopeUnwrapReturn> + Send + 'a>>`).
//!   - `IEnvelopePort: Send + Sync` (requiring zero `Sized` bound on implementers or supertraits, declaring zero associated constants, zero associated types, zero type-generic methods, zero `async fn`, and zero `impl Trait` opaque returns, naming the implementing type nowhere outside `&'a self`, and fixing every method at `&'a self`, one `params` struct, and one `payload` struct returning its named `*CallFuture<'a>` alias so `clippy::too_many_arguments` and `clippy::type_complexity` cannot fire):
//!     - `fn generate_keys<'a>(&'a self, params: EnvelopeGenerateKeysParams, payload: EnvelopeGenerateKeysPayload) -> EnvelopeGenerateKeysCallFuture<'a>;`
//!     - `fn verify_pop<'a>(&'a self, params: EnvelopeVerifyPopParams, payload: EnvelopeVerifyPopPayload) -> EnvelopeVerifyPopCallFuture<'a>;`
//!     - `fn wrap<'a>(&'a self, params: EnvelopeWrapParams, payload: EnvelopeWrapPayload) -> EnvelopeWrapCallFuture<'a>;`
//!     - `fn unwrap<'a>(&'a self, params: EnvelopeUnwrapParams, payload: EnvelopeUnwrapPayload) -> EnvelopeUnwrapCallFuture<'a>;`
//!   - Rationale: even though every member declared in [`crate::declaration`] (`mlwe_cat5`, `mlwe_cat3`, `ml_kem_1024`, `ml_kem_1024_p384`, `dual_mlwe_elgamal_bls12_381`, `elgamal_bls12_381_arkworks`, `elgamal_bls12_381_halo2curves`, `elgamal_bn254_arkworks`, and `elgamal_bn254_halo2curves`) carries `EnvelopeDeclaredEffect::StatelessInProcess`, `concrete-envelope-*` concretes invoke OS-boundary `entropy-port`, so `IEnvelopePort` returns named heap-allocated `Send` futures (`Pin<Box<dyn Future<Output = ...> + Send + 'a>>`) without `async fn`, `impl Trait`, or type-generic methods to avoid blocking outer stage futures while preserving `dyn IEnvelopePort` object safety (`&dyn IEnvelopePort`, `Box<dyn IEnvelopePort>`, and `Arc<dyn IEnvelopePort>`, `Send + Sync`) and isolating the family surface from lattice and pairing capability types (`CR-04`).
//!   - Rationale: grouping `generate_keys`, `verify_pop`, `wrap`, and `unwrap` on one cohesive trait matches `EnvelopeOperation` in [`crate::declaration`] because every recipient (`Module-LWE`, `Alternative D` `DualModuleLweBls12_381`, and curve-instantiated `ElGamal`) and `Q17g` pairwise (`ML-KEM-1024` `0x0042` and `MLKEM1024-P384` `0x0051`) concrete provides all four envelope lifecycle operations whole without leaving any method unimplemented (`CR-04`, `LC-08`, `IW-05`).
//! - Key-generation boundary types (`generate_keys`, partitioned by channel role into `RecipientDelivery` and `PairwiseDevicePairing` with zero `Option` sentinels so cross-channel inputs and outputs are unrepresentable):
//!   - `EnvelopeGenerateKeysPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `RecipientDelivery(RecipientGenerateKeysPlanParams)` and `PairwiseDevicePairing(PairwiseGenerateKeysPlanParams)` over plan-parameter structs from [`crate::declaration`], wrapped in `EnvelopeGenerateKeysParams { pub plan_params: EnvelopeGenerateKeysPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) so the trait method takes a named `params` struct.
//!   - `RecipientGenerateKeysInput` (`Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub key_generation_seed: SecretWrapper, pub compatibility_suite: CompatibilitySuiteId, pub recipient_principal: PrincipalId, pub signer_key_commitment: HandshakeKeyCommitment }` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`], `CompatibilitySuiteId` and `PrincipalId` from [`protocol_products::deployment_identity`], and `HandshakeKeyCommitment` from [`protocol_products::key_commitment`].
//!   - `PairwiseGenerateKeysInput` (`Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub key_generation_seed: SecretWrapper, pub reader_pq_anchor: PqKeyCommitment }` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] and `PqKeyCommitment` from [`protocol_products::key_commitment`].
//!   - `EnvelopeGenerateKeysInput` (`RecipientDelivery(RecipientGenerateKeysInput)` and `PairwiseDevicePairing(PairwiseGenerateKeysInput)`), `EnvelopeGenerateKeysInvocation` (`Fresh(EnvelopeGenerateKeysInput)` and `ResumeByKey`), and `EnvelopeGenerateKeysPayload { pub idempotency_key: StageIdempotencyKey, pub invocation: EnvelopeGenerateKeysInvocation }` (over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], each deriving `Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`).
//!   - `RecipientGenerateKeysOutput` (`{ pub generated_public_key: EnvelopePublicKeyProduct, pub generated_secret_key: EnvelopeSecretKeyProduct, pub registration_pop: PopStatementProduct }`), `PairwiseGenerateKeysOutput` (`{ pub generated_public_key: EnvelopePublicKeyProduct, pub generated_secret_key: EnvelopeSecretKeyProduct }`), and `EnvelopeGenerateKeysOutput` (`RecipientDelivery(RecipientGenerateKeysOutput)` and `PairwiseDevicePairing(PairwiseGenerateKeysOutput)`) over products from [`protocol_products::envelope_and_pop_forms`], each deriving `Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`.
//!   - Rationale: passing caller-supplied `key_generation_seed: SecretWrapper` (`DerivedKeyMaterial` or `EntropyDraw` bounded to `32..=64` bytes, excluding `HolderSeed` per `IW-05`) on `payload` separates caller-controlled key-derivation seed custody from fresh OS-boundary `entropy-port` draws awaited inside `EnvelopeGenerateKeysCallFuture` without blocking outer stage futures while preserving `dyn IEnvelopePort` object safety; `PairwiseGenerateKeysOutput` omits `registration_pop` because `Q17g` `MlKem1024*PairwiseDeviceBinding` statements carry a `4_627`-byte `ML-DSA-87` reader device signature authored via `signature-port` (`IW-05`), whereas `RecipientGenerateKeysOutput` emits algebraic `T1` short-key, Schnorr, or `Alternative D` dual PoPs computed from the recipient secret key (`CR-04`, `LC-08`).
//! - Proof-of-possession and `Q17g` device-binding verification boundary types (`verify_pop`):
//!   - `EnvelopeVerifyPopPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `RecipientDelivery(RecipientVerifyPopPlanParams)` and `PairwiseDevicePairing(PairwiseVerifyPopPlanParams)` from [`crate::declaration`], wrapped in `EnvelopeVerifyPopParams { pub plan_params: EnvelopeVerifyPopPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `RecipientVerifyPopInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!     `{ pub recipient_public_key: EnvelopePublicKeyProduct, pub pop_statement: PopStatementProduct, pub compatibility_suite: CompatibilitySuiteId, pub recipient_principal: PrincipalId, pub signer_key_commitment: HandshakeKeyCommitment }` over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::deployment_identity`], and [`protocol_products::key_commitment`].
//!   - `PairwiseVerifyPopInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!     `{ pub recipient_public_key: EnvelopePublicKeyProduct, pub pop_statement: PopStatementProduct, pub reader_pq_anchor: PqKeyCommitment }` over [`protocol_products::envelope_and_pop_forms`] and [`protocol_products::key_commitment`].
//!   - `EnvelopeVerifyPopInput` (`RecipientDelivery(RecipientVerifyPopInput)` and `PairwiseDevicePairing(PairwiseVerifyPopInput)`), `EnvelopeVerifyPopInvocation` (`Fresh(EnvelopeVerifyPopInput)` and `ResumeByKey`), and `EnvelopeVerifyPopPayload { pub idempotency_key: StageIdempotencyKey, pub invocation: EnvelopeVerifyPopInvocation }` (over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], all deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash` unconditionally because `verify_pop` carries only public boundary products).
//!   - `RecipientVerifyPopOutput` (`{ pub verified_pop_form: VerifiedPopFormDescriptor, pub recipient_public_key: EnvelopePublicKeyProduct, pub compatibility_suite: CompatibilitySuiteId, pub recipient_principal: PrincipalId, pub signer_key_commitment: HandshakeKeyCommitment }`), `PairwiseVerifyPopOutput` (`{ pub verified_pop_form: VerifiedPopFormDescriptor, pub recipient_public_key: EnvelopePublicKeyProduct, pub reader_pq_anchor: PqKeyCommitment }`), and `EnvelopeVerifyPopOutput` (`RecipientDelivery(RecipientVerifyPopOutput)` and `PairwiseDevicePairing(PairwiseVerifyPopOutput)`) over `VerifiedPopFormDescriptor` from [`crate::declaration`] and the bound public products, all deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`.
//!   - Rationale: returning a typed verified-binding witness carrying `VerifiedPopFormDescriptor` and the bound public products on `Ok` while refusing invalid proofs, degenerate or identity-element keys, non-canonical `FIPS 203` `ek_pair` encodings, and suite/principal/commitment mismatches as `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`) eliminates boolean blindness so callers cannot advance past an unverified registration or `Q17g` pairing key by ignoring a `false` flag (`LC-08`, `IW-05`).
//! - Credential-delivery and `Q17g` pairwise secret-sync wrapping boundary types (`wrap`):
//!   - `EnvelopeWrapPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `RecipientDelivery(RecipientWrapPlanParams)` and `PairwiseDevicePairing(PairwiseWrapPlanParams)` from [`crate::declaration`], wrapped in `EnvelopeWrapParams { pub plan_params: EnvelopeWrapPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `RecipientWrapInput` (move-only `!Clone`, `!Copy`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub recipient_public_key: EnvelopePublicKeyProduct, pub parameter_set_digest: ParameterSetDigest, pub credential_payload: CredentialProduct, pub wrap_coins: WrapCoinsProduct }` over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::deployment_identity`], and [`protocol_products::credential_forms`].
//!   - `PairwiseWrapInput` (move-only `!Clone`, `!Copy`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub recipient_public_key: EnvelopePublicKeyProduct, pub root_pq_anchor: PqKeyCommitment, pub reader_pq_anchor: PqKeyCommitment, pub pairwise_secrets_payload: SecretWrapper, pub wrap_coins: WrapCoinsProduct }` over [`protocol_products::envelope_and_pop_forms`], [`protocol_products::key_commitment`], and [`boundary_wrappers::secret_wrapper`].
//!   - `EnvelopeWrapInput` (`RecipientDelivery(RecipientWrapInput)` and `PairwiseDevicePairing(PairwiseWrapInput)`), `EnvelopeWrapInvocation` (`Fresh(Box<EnvelopeWrapInput>)` and `ResumeByKey`), and `EnvelopeWrapPayload { pub idempotency_key: StageIdempotencyKey, pub invocation: EnvelopeWrapInvocation }` (over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], all move-only `!Clone`, `!Copy`, deriving `Debug` and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`).
//!   - `RecipientWrapOutput` (`{ pub wrapped_envelope: EnvelopeProduct, pub wrap_coins_commit_receipt: SingleUseCommitReceipt }`), `PairwiseWrapOutput` (`{ pub wrapped_envelope: EnvelopeProduct, pub wrap_coins_commit_receipt: SingleUseCommitReceipt }`), and `EnvelopeWrapOutput` (`RecipientDelivery(RecipientWrapOutput)` and `PairwiseDevicePairing(PairwiseWrapOutput)`) over `EnvelopeProduct` from [`protocol_products::envelope_and_pop_forms`] and `SingleUseCommitReceipt` from [`boundary_wrappers::single_use_wrapper`], all deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`.
//!   - Rationale: omitting `Clone` and `Copy` across `RecipientWrapInput`, `PairwiseWrapInput`, `EnvelopeWrapInput`, `EnvelopeWrapInvocation`, and `EnvelopeWrapPayload` enforces single-use custody of `WrapCoinsProduct` (`CR-04` recipient wrap randomness and `IW-05` `Q17g` hedged coin `m`) at compile time; concretes validate and decode every slot before committing `WrapCoinsProduct`, returning unconsumed `WrapCoinsProduct` by move inside `EnvelopeError` from [`crate::error`] on pre-effect refusal and recording `SingleUseCommitReceipt` (whose `form_descriptor.scope()` matches `wrap_coins_commit_scope` in [`crate::declaration`]) on success.
//! - Credential-delivery and `Q17g` pairwise secret-sync unwrapping boundary types (`unwrap`):
//!   - `EnvelopeUnwrapPlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `RecipientDelivery(RecipientUnwrapPlanParams)` and `PairwiseDevicePairing(PairwiseUnwrapPlanParams)` from [`crate::declaration`], wrapped in `EnvelopeUnwrapParams { pub plan_params: EnvelopeUnwrapPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `RecipientUnwrapInput` (`Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub recipient_secret_key: EnvelopeSecretKeyProduct, pub recipient_public_key: EnvelopePublicKeyProduct, pub parameter_set_digest: ParameterSetDigest, pub wrapped_envelope: EnvelopeProduct }` over [`protocol_products::envelope_and_pop_forms`] and [`protocol_products::deployment_identity`].
//!   - `PairwiseUnwrapInput` (`Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`):
//!     `{ pub recipient_secret_key: EnvelopeSecretKeyProduct, pub recipient_public_key: EnvelopePublicKeyProduct, pub root_pq_anchor: PqKeyCommitment, pub reader_pq_anchor: PqKeyCommitment, pub wrapped_envelope: EnvelopeProduct }` over [`protocol_products::envelope_and_pop_forms`] and [`protocol_products::key_commitment`].
//!   - `EnvelopeUnwrapInput` (`RecipientDelivery(RecipientUnwrapInput)` and `PairwiseDevicePairing(PairwiseUnwrapInput)`), `EnvelopeUnwrapInvocation` (`Fresh(EnvelopeUnwrapInput)` and `ResumeByKey`), and `EnvelopeUnwrapPayload { pub idempotency_key: StageIdempotencyKey, pub invocation: EnvelopeUnwrapInvocation }` (over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], each deriving `Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`).
//!   - `RecipientUnwrapOutput` (`{ pub decrypted_credential: CredentialProduct }` over `CredentialProduct` from [`protocol_products::credential_forms`]), `PairwiseUnwrapOutput` (`{ pub synced_secrets_form: PairwiseSyncedSecretsFormDescriptor, pub synced_envelope_secrets: SecretWrapper }` over `PairwiseSyncedSecretsFormDescriptor` from [`crate::declaration`] and `SecretWrapper` from [`boundary_wrappers::secret_wrapper`]), and `EnvelopeUnwrapOutput` (`RecipientDelivery(RecipientUnwrapOutput)` and `PairwiseDevicePairing(PairwiseUnwrapOutput)`), each deriving `Clone`, `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`.
//!   - Rationale: `RecipientUnwrapOutput` yields memory-only `CredentialProduct` (`DecryptedCredential` refusing at-rest persistence), whereas `PairwiseUnwrapOutput` pairs `PairwiseSyncedSecretsFormDescriptor` (`RecipientEnvelopeSecretBundle`) with custody-protected `SecretWrapper` (`RecipientEnvelopeSecret` bounded to `16..=262_128` bytes, never `HolderSeed` and keeping `dk_pair` memory-only per `IW-05`); carrying `StageIdempotencyKey` and `Fresh` / `ResumeByKey` across all four `*Payload` structs preserves the uniform stage invocation contract while enabling pre-effect `UnsupportedKeyOnlyResume` refusal in [`crate::error`], and deriving `Debug` unconditionally alongside test-only `PartialEq, Eq` delegates diagnostics to form-descriptor-only `Debug` with zero secret-byte leakage or production variable-time secret comparison.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, `mock_inputs.rs`, and `mock_outputs.rs`, providing `<StructName>Overrides` with `#[derive(Default)]` and `build_<struct_name>` for every owned struct, zero builders on closed enums, zero stateless port stub because `envelope-port` is an in-process concrete family rather than an outside-service port, and zero mock variant on `EnvelopeIdentifier`):
//!   - Operation `Params` and `Payload` builders: `EnvelopeGenerateKeysParamsOverrides` / `build_envelope_generate_keys_params`, `EnvelopeGenerateKeysPayloadOverrides` / `build_envelope_generate_keys_payload`, `EnvelopeVerifyPopParamsOverrides` / `build_envelope_verify_pop_params`, `EnvelopeVerifyPopPayloadOverrides` / `build_envelope_verify_pop_payload`, `EnvelopeWrapParamsOverrides` / `build_envelope_wrap_params`, `EnvelopeWrapPayloadOverrides` / `build_envelope_wrap_payload`, `EnvelopeUnwrapParamsOverrides` / `build_envelope_unwrap_params`, and `EnvelopeUnwrapPayloadOverrides` / `build_envelope_unwrap_payload`, composing plan-parameter builders from [`crate::declaration`] and `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`].
//!   - Per-role `Input` builders: `RecipientGenerateKeysInputOverrides` / `build_recipient_generate_keys_input`, `PairwiseGenerateKeysInputOverrides` / `build_pairwise_generate_keys_input`, `RecipientVerifyPopInputOverrides` / `build_recipient_verify_pop_input`, `PairwiseVerifyPopInputOverrides` / `build_pairwise_verify_pop_input`, `RecipientWrapInputOverrides` / `build_recipient_wrap_input`, `PairwiseWrapInputOverrides` / `build_pairwise_wrap_input`, `RecipientUnwrapInputOverrides` / `build_recipient_unwrap_input`, and `PairwiseUnwrapInputOverrides` / `build_pairwise_unwrap_input`.
//!     - Per-role `Input` builder defaults: compose upstream builders from [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`] with `MIN_KEY_GENERATION_SEED_BYTES` `DerivedKeyMaterial` seeds, `MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES` `RecipientEnvelopeSecret` bundles, and distinct `InitialMlDsa87Anchor` `root_pq_anchor` and `reader_pq_anchor` commitments.
//!   - Per-role `Output` builders: `RecipientGenerateKeysOutputOverrides` / `build_recipient_generate_keys_output`, `PairwiseGenerateKeysOutputOverrides` / `build_pairwise_generate_keys_output`, `RecipientVerifyPopOutputOverrides` / `build_recipient_verify_pop_output`, `PairwiseVerifyPopOutputOverrides` / `build_pairwise_verify_pop_output`, `RecipientWrapOutputOverrides` / `build_recipient_wrap_output`, `PairwiseWrapOutputOverrides` / `build_pairwise_wrap_output`, `RecipientUnwrapOutputOverrides` / `build_recipient_unwrap_output`, and `PairwiseUnwrapOutputOverrides` / `build_pairwise_unwrap_output`, composing product and `SingleUseCommitReceipt` builders from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//! - Verification obligations (interface-only folder, omitting any function branch contract):
//!   - Proves `CR-04`, `LC-08`, and `IW-05` through `///` executable documentation examples on the public trait and boundary surface and tagged `#[cfg(test)]` unit tests (`test.rs` and `test_*.rs`) exercising `&dyn IEnvelopePort`, `Box<dyn IEnvelopePort>`, and `Arc<dyn IEnvelopePort>` dynamic dispatch (`Send + Sync`) and `Send` `*CallFuture` polling, recipient and `Q17g` pairwise channel-role boundary construction, secret-free form-descriptor-only `Debug` rendering, and pre-effect move-only `WrapCoinsProduct` recovery through `EnvelopeError` from [`crate::error`].
//!   - Proves derived `Ord` ordering on parameterized closed-set `EnvelopeGenerateKeysPlanParams`, `EnvelopeVerifyPopPlanParams`, `EnvelopeWrapPlanParams`, and `EnvelopeUnwrapPlanParams` (verifying one value of each variant in declared `RecipientDelivery` then `PairwiseDevicePairing` order is strictly ascending under `Ord`, and two values of one variant differing in a single field order by that field).

mod interface;
mod interface_keygen_and_pop;
mod interface_wrap_and_unwrap;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_inputs;
#[cfg(any(test, feature = "test-support"))]
mod mock_outputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_builders;
#[cfg(test)]
mod test_builders_pairwise;
#[cfg(test)]
mod test_dispatch_and_recovery;
#[cfg(test)]
mod test_dispatch_wrap_and_unwrap;
#[cfg(test)]
mod test_port_lifecycle;
#[cfg(test)]
mod test_wrap_recovery;

pub use self::interface::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation,
    EnvelopeGenerateKeysOutput, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeGenerateKeysPlanParams, EnvelopeGenerateKeysReturn, EnvelopeUnwrapCallFuture,
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams, EnvelopeUnwrapReturn,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation,
    EnvelopeVerifyPopOutput, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeVerifyPopPlanParams, EnvelopeVerifyPopReturn, EnvelopeWrapCallFuture,
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput, EnvelopeWrapParams,
    EnvelopeWrapPayload, EnvelopeWrapPlanParams, EnvelopeWrapReturn, IEnvelopePort,
    PairwiseGenerateKeysInput, PairwiseGenerateKeysOutput, PairwiseUnwrapInput,
    PairwiseUnwrapOutput, PairwiseVerifyPopInput, PairwiseVerifyPopOutput, PairwiseWrapInput,
    PairwiseWrapOutput, RecipientGenerateKeysInput, RecipientGenerateKeysOutput,
    RecipientUnwrapInput, RecipientUnwrapOutput, RecipientVerifyPopInput, RecipientVerifyPopOutput,
    RecipientWrapInput, RecipientWrapOutput,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EnvelopeGenerateKeysParamsOverrides, EnvelopeGenerateKeysPayloadOverrides,
    EnvelopeUnwrapParamsOverrides, EnvelopeUnwrapPayloadOverrides,
    EnvelopeVerifyPopParamsOverrides, EnvelopeVerifyPopPayloadOverrides,
    EnvelopeWrapParamsOverrides, EnvelopeWrapPayloadOverrides, PairwiseGenerateKeysInputOverrides,
    PairwiseGenerateKeysOutputOverrides, PairwiseUnwrapInputOverrides,
    PairwiseUnwrapOutputOverrides, PairwiseVerifyPopInputOverrides,
    PairwiseVerifyPopOutputOverrides, PairwiseWrapInputOverrides, PairwiseWrapOutputOverrides,
    RecipientGenerateKeysInputOverrides, RecipientGenerateKeysOutputOverrides,
    RecipientUnwrapInputOverrides, RecipientUnwrapOutputOverrides,
    RecipientVerifyPopInputOverrides, RecipientVerifyPopOutputOverrides,
    RecipientWrapInputOverrides, RecipientWrapOutputOverrides, build_envelope_generate_keys_params,
    build_envelope_generate_keys_payload, build_envelope_unwrap_params,
    build_envelope_unwrap_payload, build_envelope_verify_pop_params,
    build_envelope_verify_pop_payload, build_envelope_wrap_params, build_envelope_wrap_payload,
    build_pairwise_generate_keys_input, build_pairwise_generate_keys_output,
    build_pairwise_unwrap_input, build_pairwise_unwrap_output, build_pairwise_verify_pop_input,
    build_pairwise_verify_pop_output, build_pairwise_wrap_input, build_pairwise_wrap_output,
    build_recipient_generate_keys_input, build_recipient_generate_keys_output,
    build_recipient_unwrap_input, build_recipient_unwrap_output, build_recipient_verify_pop_input,
    build_recipient_verify_pop_output, build_recipient_wrap_input, build_recipient_wrap_output,
};
