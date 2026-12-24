//! Public constants, constructor parameters, post-fold initialization error, return alias, and stateless `Send + Sync + 'static` [`ElgamalBls12_381ArkworksConcrete`] struct for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::error::EnvelopeError;
use envelope_port::port::{
    EnvelopeGenerateKeysOutput, EnvelopeUnwrapOutput, EnvelopeVerifyPopOutput, EnvelopeWrapOutput,
};
use hash_to_scalar_capability::keccak256_scalar::Keccak256ScalarHasher;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use pairing_capability::bls12_381_arkworks::Bls12_381ArkworksCapability;
use pairing_capability::pairing_trait::WIDE_SCALAR_REDUCTION_BYTES;
use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeCapability;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, CredentialProduct,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, WrapCoinsProduct,
};

use crate::declaration::{
    ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ElgamalBls12_381ArkworksDeclaration,
};
use crate::error::{ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause};

/// Direct workspace `tracing` span name attached across every `IEnvelopePort` call future (`CR-04`, `CR-07`).
pub const ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME: &str =
    "concrete_envelope_elgamal_bls12_381_arkworks.envelope";

/// Domain-separated inner `hashing-port` tag deriving the `64`-byte wide `G1` recipient scalar `x` seed (`49` bytes, `CR-04`).
pub const ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG: &[u8] =
    b"chaintorrent.elgamal-bls12-381.keygen.scalar-x.v1";

/// Domain-separated inner `hashing-port` tag deriving the `64`-byte wide `G2` recipient scalar `y` seed (`49` bytes, `CR-04`).
pub const ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG: &[u8] =
    b"chaintorrent.elgamal-bls12-381.keygen.scalar-y.v1";

/// Domain-separated inner `hashing-port` tag computing the `64`-byte recipient public-key digest (`51` bytes, `CR-04`, `LC-08`).
pub const ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG: &[u8] =
    b"chaintorrent.elgamal-bls12-381.public-key-digest.v1";

/// Child `StageIdempotencyKey` derivation label for inner `hashing-port` `scalar_x` expansion (`CR-04`).
pub const ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_CHILD_LABEL: &[u8] =
    b"elgamal-bls12-381.keygen.scalar-x";

/// Child `StageIdempotencyKey` derivation label for inner `hashing-port` `scalar_y` expansion (`CR-04`).
pub const ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_CHILD_LABEL: &[u8] =
    b"elgamal-bls12-381.keygen.scalar-y";

/// Child `StageIdempotencyKey` derivation label for inner `hashing-port` public-key digest derivation (`CR-04`, `LC-08`).
pub const ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_CHILD_LABEL: &[u8] =
    b"elgamal-bls12-381.public-key-digest";

/// Child `StageIdempotencyKey` derivation label for inner `entropy-port` `G1` Schnorr PoP nonce `k1` draw (`CR-04`, `LC-08`).
pub const ELGAMAL_BLS12_381_POP_NONCE_K1_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.pop-nonce-k1";

/// Child `StageIdempotencyKey` derivation label for inner `entropy-port` `G2` Schnorr PoP nonce `k2` draw (`CR-04`, `LC-08`).
pub const ELGAMAL_BLS12_381_POP_NONCE_K2_CHILD_LABEL: &[u8] = b"elgamal-bls12-381.pop-nonce-k2";

/// Fixed `64`-byte wide scalar-reduction width anchored to [`ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES`], [`BYTES64_IDENTIFIER_BYTES`], and [`WIDE_SCALAR_REDUCTION_BYTES`] (`CR-04`).
pub const ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES: usize = ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES;

/// Fixed `448`-byte public-key digest preimage width (`64 + 128 + 256` over `suite_id_bytes || pk1_g1 || pk2_g2`, `CR-04`, `LC-08`).
pub const ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES: usize =
    BYTES64_IDENTIFIER_BYTES + BLS12_381_EIP2537_G1_BYTES + BLS12_381_EIP2537_G2_BYTES;

const _: () = assert!(ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES == BYTES64_IDENTIFIER_BYTES);
const _: () = assert!(ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES == WIDE_SCALAR_REDUCTION_BYTES);
const _: () = assert!(ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES == 448);

/// Concrete post-fold initialization parameters binding the static [`ElgamalBls12_381ArkworksDeclaration`] to injected inner [`EntropyCallDeps`] and [`HashingCallDeps`] collaborator bundles (`CR-04`).
#[derive(Clone, Debug)]
pub struct ElgamalBls12_381ArkworksConcreteConstructorParams {
    /// Validated static `BLS12-381` `arkworks` ElGamal member declaration.
    pub declaration: ElgamalBls12_381ArkworksDeclaration,
    /// Injected inner `entropy-port` collaborator bundle containing `EntropyIdentifier::Os`.
    pub entropy_deps: EntropyCallDeps,
    /// Injected inner `hashing-port` collaborator bundle containing compatible `HashingIdentifier::CtMerkle`.
    pub hashing_deps: HashingCallDeps,
}

/// Uniquely owned, thread-safe, secret-free distinct post-fold construction error for [`ElgamalBls12_381ArkworksConcrete::try_new`] (`CR-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, CR-07, BRANCH-CONCRETE-INIT-MISSING-ENTROPY, BRANCH-INIT-ERROR-DISPLAY-AND-SOURCE
/// // Contract: ElgamalBls12_381ArkworksConcrete::try_new refuses missing EntropyIdentifier::Os with MissingEntropy, formatting canonical member and entropy names with Error::source() == None.
/// // Arrange: admitted ElgamalBls12_381ArkworksDeclaration alongside empty EntropyCallDeps and empty HashingCallDeps.
/// // Act: call ElgamalBls12_381ArkworksConcrete::try_new, format Display output, and inspect Error::source().
/// // Assert: returns Err(MissingEntropy { expected: EntropyIdentifier::Os }), Display mentions "elgamal_bls12_381_arkworks" and "os", and source() is None.
/// use std::collections::BTreeMap;
/// use std::error::Error;
///
/// use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
///     ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParams,
///     ElgamalBls12_381ArkworksConcreteInitError,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use entropy_port::call::EntropyCallDeps;
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyIdentifier,
/// };
/// use envelope_port::declaration::EnvelopeIdentifier;
/// use hashing_port::call::HashingCallDeps;
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )?
/// .settings;
/// let declaration = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds: EntropyDrawBounds::try_new(
///             EntropyDrawBoundsConstructorParams {
///                 min_draw_byte_length: 1,
///                 max_draw_byte_length: 4096,
///             },
///         )?,
///     },
///     DeclareMemberPayload { settings },
/// )?
/// .declaration;
/// let params = ElgamalBls12_381ArkworksConcreteConstructorParams {
///     declaration,
///     entropy_deps: EntropyCallDeps {
///         members: BTreeMap::new(),
///     },
///     hashing_deps: HashingCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
///
/// // Act
/// let error = ElgamalBls12_381ArkworksConcrete::try_new(params)
///     .expect_err("missing EntropyIdentifier::Os must refuse construction");
/// let rendered = error.to_string();
/// let source_is_none = error.source().is_none();
///
/// // Assert
/// assert_eq!(
///     error,
///     ElgamalBls12_381ArkworksConcreteInitError::MissingEntropy {
///         expected: EntropyIdentifier::Os,
///     }
/// );
/// assert!(rendered.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
/// assert!(rendered.contains(EntropyIdentifier::Os.name()));
/// assert!(source_is_none);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElgamalBls12_381ArkworksConcreteInitError {
    /// Required inner `entropy-port` member (`EntropyIdentifier::Os`) was absent from `entropy_deps.members`.
    MissingEntropy {
        /// Expected inner `entropy-port` identifier (`EntropyIdentifier::Os`).
        expected: EntropyIdentifier,
    },
    /// Required inner `hashing-port` member (`HashingIdentifier::CtMerkle`) was absent from `hashing_deps.members`.
    AbsentHashing {
        /// Expected inner `hashing-port` identifier (`HashingIdentifier::CtMerkle`).
        expected: HashingIdentifier,
    },
    /// Registered inner `hashing-port` member declaration failed compatibility or capacity checks.
    IncompatibleHashingDeclaration {
        /// Registered inner `hashing-port` identifier (`HashingIdentifier::CtMerkle`).
        member: HashingIdentifier,
    },
    /// Private pairing or ElGamal algebraic capability initialization failed closed.
    BackendCapabilityInit,
}

/// Direct two-arm return type for [`ElgamalBls12_381ArkworksConcrete::try_new`].
pub type ElgamalBls12_381ArkworksConcreteTryNewReturn =
    Result<ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteInitError>;

/// Stateless `Send + Sync + 'static` pure-Rust `IEnvelopePort` concrete implementation for `BLS12-381` `arkworks` dual-secret pairing ElGamal and Schnorr proof-of-possession (`CR-04`, `CR-07`, `LC-08`, `E93`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, CR-07, LC-08, BRANCH-CONCRETE-INIT-VALID, BRANCH-CONCRETE-ACCESSORS-AND-DEBUG-SECRET-FREE, BRANCH-GENERATE-KEYS-SUCCESS, BRANCH-VERIFY-POP-SUCCESS
/// // Contract: ElgamalBls12_381ArkworksConcrete initializes over EntropyIdentifier::Os and HashingIdentifier::CtMerkle, exposes read-only accessors and secret-free Debug, generates a BLS12-381 keypair + Schnorr PoP, and verifies the PoP cleanly.
/// // Arrange: admitted ElgamalBls12_381ArkworksDeclaration, EntropyPortSubstitute scoped to [32, 64] B, real CtMerkleHashingConcrete, and valid Evm recipient generate_keys inputs.
/// // Act: construct ElgamalBls12_381ArkworksConcrete::try_new, inspect accessors and Debug, poll IEnvelopePort::generate_keys, and poll IEnvelopePort::verify_pop on the emitted outputs.
/// // Assert: accessors report ElgamalBls12_381Arkworks, Debug omits private algebraic capability names, generate_keys emits CustodyProtected recipient secret key and SchnorrBls12_381Pop, and verify_pop succeeds with zero additional entropy draws.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::concrete::{
///     ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParams,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::declaration::{
///     DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
/// };
/// use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleSettings, CtMerkleSettingsConstructorParams,
/// };
/// use entropy_port::call::EntropyCallDeps;
/// use entropy_port::declaration::{
///     EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyIdentifier,
/// };
/// use entropy_port::port::IEntropyPort;
/// use entropy_port::port_substitute::{
///     EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
///     build_entropy_port_substitute,
/// };
/// use envelope_port::declaration::{
///     EnvelopeIdentifier, RecipientGenerateKeysPlanParams, RecipientVerifyPopPlanParams,
///     VerifiedPopFormDescriptor,
/// };
/// use envelope_port::port::{
///     EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
///     EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
///     EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput,
///     EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams,
///     IEnvelopePort, RecipientGenerateKeysInput, RecipientVerifyPopInput,
/// };
/// use hashing_port::call::{HashingCallDeps, HashingCallMember};
/// use hashing_port::declaration::HashingIdentifier;
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::Value::Object(serde_json::Map::new()),
/// )?
/// .settings;
/// let entropy_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
/// })?;
/// let declaration = declare_member(
///     &DeclareMemberDeps {},
///     DeclareMemberParams {
///         entropy_member_draw_bounds: entropy_bounds,
///     },
///     DeclareMemberPayload { settings },
/// )?
/// .declaration;
/// let entropy_sub = Arc::new(build_entropy_port_substitute(
///     EntropyPortSubstituteConstructorParamsOverrides {
///         handle_scope: Some(declaration.inner_selections().entropy().handle_scope()),
///         initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 42 }),
///         ..EntropyPortSubstituteConstructorParamsOverrides::default()
///     },
/// ));
/// let entropy_port: Arc<dyn IEntropyPort> = entropy_sub.clone();
/// let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })?;
/// let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: Some(ct_settings),
/// })?;
/// let ct_concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
///     settings: ct_settings,
///     declaration: ct_decl,
/// });
/// let concrete = ElgamalBls12_381ArkworksConcrete::try_new(
///     ElgamalBls12_381ArkworksConcreteConstructorParams {
///         declaration: declaration.clone(),
///         entropy_deps: EntropyCallDeps {
///             members: BTreeMap::from([(EntropyIdentifier::Os, entropy_port)]),
///         },
///         hashing_deps: HashingCallDeps {
///             members: BTreeMap::from([(
///                 HashingIdentifier::CtMerkle,
///                 HashingCallMember {
///                     declaration: ct_concrete.member_declaration().clone(),
///                     port: Arc::new(ct_concrete),
///                 },
///             )]),
///         },
///     },
/// )?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let signer_commitment = HandshakeKeyCommitment::try_new(
///     HandshakeKeyCommitmentConstructorParams {
///         form_descriptor: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
///         view: HandshakeKeyCommitmentView {
///             scheme_id: SignatureSchemeId::Ed25519,
///             commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     },
/// )?;
/// let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x66_u8; 32],
/// })?;
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let debug_text = format!("{concrete:?}");
/// let mut keygen_fut = concrete.generate_keys(
///     EnvelopeGenerateKeysParams {
///         plan_params: EnvelopeGenerateKeysPlanParams::RecipientDelivery(
///             RecipientGenerateKeysPlanParams {
///                 chain_forms: SuiteChainFormsIdentifier::Evm,
///                 signer_commitment_form:
///                     HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
///             },
///         ),
///     },
///     EnvelopeGenerateKeysPayload {
///         idempotency_key: key,
///         invocation: EnvelopeGenerateKeysInvocation::Fresh(
///             EnvelopeGenerateKeysInput::RecipientDelivery(RecipientGenerateKeysInput {
///                 key_generation_seed: seed,
///                 compatibility_suite: suite_id.clone(),
///                 recipient_principal: principal.clone(),
///                 signer_key_commitment: signer_commitment.clone(),
///             }),
///         ),
///     },
/// );
/// let Poll::Ready(Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(keygen_out))) =
///     keygen_fut.as_mut().poll(&mut cx)
/// else {
///     return Err("expected ready generate_keys success".into());
/// };
/// let draws_after_keygen = entropy_sub.snapshot()?.emitted_draw_count;
/// let secret_key_form = keygen_out.generated_secret_key.form_descriptor();
/// let secret_key_custody_ok = keygen_out.generated_secret_key.expose_for_custody().is_ok();
/// let registration_pop_form = keygen_out.registration_pop.form_descriptor();
/// let mut verify_fut = concrete.verify_pop(
///     EnvelopeVerifyPopParams {
///         plan_params: EnvelopeVerifyPopPlanParams::RecipientDelivery(
///             RecipientVerifyPopPlanParams {
///                 chain_forms: SuiteChainFormsIdentifier::Evm,
///                 signer_commitment_form:
///                     HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
///             },
///         ),
///     },
///     EnvelopeVerifyPopPayload {
///         idempotency_key: key,
///         invocation: EnvelopeVerifyPopInvocation::Fresh(
///             EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
///                 recipient_public_key: keygen_out.generated_public_key.clone(),
///                 pop_statement: keygen_out.registration_pop,
///                 compatibility_suite: suite_id,
///                 recipient_principal: principal,
///                 signer_key_commitment: signer_commitment,
///             }),
///         ),
///     },
/// );
/// let Poll::Ready(Ok(EnvelopeVerifyPopOutput::RecipientDelivery(verify_out))) =
///     verify_fut.as_mut().poll(&mut cx)
/// else {
///     return Err("expected ready verify_pop success".into());
/// };
/// let draws_after_verify = entropy_sub.snapshot()?.emitted_draw_count;
///
/// // Assert
/// assert_eq!(concrete.identifier(), EnvelopeIdentifier::ElgamalBls12_381Arkworks);
/// assert_eq!(concrete.declaration(), &declaration);
/// assert_eq!(concrete.settings(), settings);
/// assert!(!debug_text.contains("ElGamalEnvelopeCapability"));
/// assert!(!debug_text.contains("Bls12_381ArkworksCapability"));
/// assert_eq!(
///     secret_key_form,
///     EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
/// );
/// assert!(secret_key_custody_ok);
/// assert_eq!(
///     registration_pop_form,
///     PopStatementFormDescriptor::SchnorrBls12_381Pop
/// );
/// assert_eq!(draws_after_keygen, 2);
/// assert_eq!(draws_after_verify, 2);
/// assert_eq!(
///     verify_out.verified_pop_form,
///     VerifiedPopFormDescriptor::RecipientRegistration {
///         algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ElgamalBls12_381ArkworksConcrete {
    pub(super) declaration: ElgamalBls12_381ArkworksDeclaration,
    pub(super) entropy_deps: EntropyCallDeps,
    pub(super) hashing_deps: HashingCallDeps,
    pub(super) capability:
        ElGamalEnvelopeCapability<Bls12_381ArkworksCapability, Keccak256ScalarHasher>,
}

pub(super) type InnerChildKeyReturn =
    Result<StageIdempotencyKey, ElgamalBls12_381ArkworksErrorCause>;
pub(super) type InnerSecretReturn = Result<SecretWrapper, ElgamalBls12_381ArkworksErrorCause>;
pub(super) type InnerDigest64Return =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], ElgamalBls12_381ArkworksErrorCause>;
pub(super) type KeygenUnitReturn = Result<(), ElgamalBls12_381ArkworksError>;
pub(super) type PublicKeyEncodeReturn =
    Result<EnvelopePublicKeyProduct, ElgamalBls12_381ArkworksError>;
pub(super) type InternalGenerateKeysReturn = Result<EnvelopeGenerateKeysOutput, Box<EnvelopeError>>;
pub(super) type InternalVerifyPopReturn = Result<EnvelopeVerifyPopOutput, Box<EnvelopeError>>;

#[derive(Debug)]
pub(super) struct EncodedWrappedEnvelopeWithCoins {
    pub(super) wrapped_envelope: EnvelopeProduct,
    pub(super) wrap_coins: WrapCoinsProduct,
}

pub(super) type EncodeWrappedEnvelopeReturn =
    Result<EncodedWrappedEnvelopeWithCoins, Box<EnvelopeError>>;
pub(super) type CommitWrapCoinsReturn = Result<SingleUseCommitReceipt, Box<EnvelopeError>>;
pub(super) type InternalWrapReturn = Result<EnvelopeWrapOutput, Box<EnvelopeError>>;
pub(super) type EncodeUnwrappedCredentialReturn =
    Result<CredentialProduct, ElgamalBls12_381ArkworksError>;
pub(super) type InternalUnwrapReturn = Result<EnvelopeUnwrapOutput, Box<EnvelopeError>>;
