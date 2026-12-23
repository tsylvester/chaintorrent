//! Public constants, narrow collaborator bundle, constructor parameters, direct construction return alias, and cohesive `ISignaturePort` concrete type [`MlDsa87SignatureConcrete`] for [`super`] (`CR-03@v2`, `E93`).

use entropy_port::call::{EntropyCallDeps, EntropyCallFn};
use entropy_port::declaration::EntropyDeclaration;
use fips204::ml_dsa_87::PrivateKey;
use signature_port::declaration::{DigitalSignatureProduct, SignatureVerificationProduct};
use zeroize::Zeroizing;

use crate::declaration::{
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_KEY_COMMITMENT_BYTES,
    ML_DSA_87_VERIFYING_KEY_BYTES, MlDsa87Declaration,
};
use crate::error::MlDsa87Error;
use crate::settings::MlDsa87Settings;

/// Deterministic `IdempotencyScopeKind::InnerFamilyCall` child-key label (`51` bytes within `1..=256`) isolating hedged `ML-DSA-87` inner `entropy-port` draws (`CR-03`).
pub const ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL: &[u8] =
    b"concrete-signature-ml-dsa-87.hedged-sign.entropy.v1";

/// Direct `tracing` span name attached across `ISignaturePort::sign` futures (`CR-03`).
pub const ML_DSA_87_SIGN_SPAN_NAME: &str = "concrete_signature_ml_dsa_87.sign";

/// Direct `tracing` span name attached across `ISignaturePort::verify` futures (`CR-03`).
pub const ML_DSA_87_VERIFY_SPAN_NAME: &str = "concrete_signature_ml_dsa_87.verify";

/// Narrow collaborator bundle holding only the hedged `entropy-port` inner-call dependency (`CR-03`).
///
/// Formats deterministically via custom secret-free `std::fmt::Debug` over sorted registered
/// `EntropyIdentifier` keys without requiring `Debug` on `dyn IEntropyPort`.
#[derive(Clone)]
pub struct MlDsa87SignatureConcreteDeps {
    /// Constructed `entropy-port` member table carrying registered `IEntropyPort` handles.
    pub entropy_deps: EntropyCallDeps,
    /// Standalone `entropy-port` family-call function pointer invoked for `32`-byte hedged `rnd` draws.
    pub call_entropy: EntropyCallFn,
}

/// Construction parameters validated by [`MlDsa87SignatureConcrete::try_new`] (`CR-03`).
#[derive(Clone, Debug)]
pub struct MlDsa87SignatureConcreteConstructorParams {
    /// Narrow collaborator bundle supplying injected `entropy-port` hedged signing randomness.
    pub deps: MlDsa87SignatureConcreteDeps,
    /// Admitted zero-setting operational `ML-DSA-87` settings value.
    pub settings: MlDsa87Settings,
    /// Inner `entropy-port` member declaration admitted against `32`-byte hedged draw forms and narrowed strictly to `32..=32` bytes.
    pub inner_entropy_declaration: EntropyDeclaration,
}

/// Direct two-arm construction return alias for [`MlDsa87SignatureConcrete::try_new`] (`CR-03`).
pub type MlDsa87SignatureConcreteReturn = Result<MlDsa87SignatureConcrete, MlDsa87Error>;

/// Cohesive pure-Rust Category 5 `FIPS 204` `ML-DSA-87` concrete implementing [`signature_port::port::ISignaturePort`] whole with zero leaked vendor types (`CR-03@v2`, `E93`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, E93, BRANCH-CONCRETE-TRY-NEW-VALID, BRANCH-CONCRETE-ACCESSORS-AND-SECRET-FREE-DEBUG, BRANCH-SIGN-SEED-KEY-SUCCESS@v2
/// // Contract: MlDsa87SignatureConcrete::try_new narrows inner entropy to 32..=32 bytes, exposes sealed metadata and secret-free Debug, and signs with a 32-byte seed key carrying its canonical CT-KEY-COMMIT-V1 cSHAKE256-512 commitment via injected entropy-port while committing SingleUseSigningMaterial once on emission.
/// // Arrange: a 32-byte IEntropyPort wired under EntropyIdentifier::Os in MlDsa87SignatureConcreteDeps, a 1..=4,096 Os EntropyDeclaration, MlDsa87Settings, 32-byte MlDsa87IdentitySeed SingleUseSigningMaterial with its canonical CT-KEY-COMMIT-V1 commitment, and HandshakeAndContentNonEmptyContext message.
/// // Act: construct MlDsa87SignatureConcrete::try_new, inspect accessors and Debug, and poll ISignaturePort::sign over SingleUseSigningMaterial.
/// // Assert: member_identifier equals SignatureIdentifier::MlDsa87, scoped entropy bounds equal 32..=32, Debug names MlDsa87SignatureConcrete while omitting vendor names, and sign emits a 4,627-byte MlDsa87 DigitalSignatureProduct inheriting SchemeId and SignerKeyCommitment.
/// use std::collections::BTreeSet;
/// use std::future::Future;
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
/// use concrete_signature_ml_dsa_87::concrete::{
///     MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
///     MlDsa87SignatureConcreteDeps,
/// };
/// use concrete_signature_ml_dsa_87::declaration::{
///     ML_DSA_87_KEY_USAGE_ISOLATION, ML_DSA_87_SCHEME_ID, ML_DSA_87_SEED_SIGNING_KEY_BYTES,
///     ML_DSA_87_SIGNATURE_BYTE_LENGTH,
/// };
/// use concrete_signature_ml_dsa_87::settings::{
///     ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87Settings, MlDsa87SettingsParams,
/// };
/// use entropy_port::call::{EntropyCallDeps, EntropyMemberMap, call_entropy};
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParams, EntropyDeclaration, EntropyDeclarationConstructorParams,
///     EntropyDeclarationOrigin, EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawView,
///     EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections, EntropyOutput,
///     EntropyOutputInheritance, EntropyPostAdmissionFailureCapability, EntropySlotRelation,
/// };
/// use entropy_port::error::{EntropyDisposition, EntropyError, EntropyMemberSourceParams};
/// use entropy_port::port::{EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, DigitalSignatureReceiptParams, SignatureContextPolicy,
///     SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
///     SignatureMessageProduct, SignatureMessageView, SignatureOperationKind,
///     SignatureReplayBinding, SignatureStagePlanParams, SignatureStagePlanParamsInput,
///     SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView, SigningMaterialSlot,
///     SingleUseSigningMaterial,
/// };
/// use signature_port::port::{
///     ISignaturePort, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
/// };
///
/// struct FixedRndPort;
///
/// impl IEntropyPort for FixedRndPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EntropyDraw {
///                 declared_byte_length: 32,
///             },
///             secret_bytes: vec![0x5A_u8; 32],
///         });
///         let outcome = secret
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })
///             .and_then(|random_bytes| {
///                 EntropyDrawProduct::encode(EncodeEntropyDrawParams {
///                     form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
///                         draw_byte_length: 32,
///                     },
///                     view: EntropyDrawView { random_bytes },
///                 })
///                 .map_err(|source| {
///                     EntropyError::from_member_source(EntropyMemberSourceParams {
///                         disposition: EntropyDisposition::PreEffectFailure,
///                         source,
///                     })
///                 })
///             })
///             .map(|random_bytes| EntropyOutput { random_bytes });
///         Box::pin(std::future::ready(outcome))
///     }
/// }
///
/// // Arrange
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, Arc::new(FixedRndPort));
/// let inner_entropy_declaration = EntropyDeclaration::try_new(
///     EntropyDeclarationConstructorParams {
///         identifier: EntropyIdentifier::Os,
///         min_draw_byte_length: 1,
///         max_draw_byte_length: 4_096,
///         slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///         output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///         inner_selections: EntropyInnerSelections::None,
///         effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///         post_admission_failure:
///             EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///         origin: EntropyDeclarationOrigin::Static,
///     },
/// )?;
/// let concrete = MlDsa87SignatureConcrete::try_new(MlDsa87SignatureConcreteConstructorParams {
///     deps: MlDsa87SignatureConcreteDeps {
///         entropy_deps: EntropyCallDeps { members },
///         call_entropy,
///     },
///     settings: MlDsa87Settings::new(MlDsa87SettingsParams {}),
///     inner_entropy_declaration,
/// })?;
/// let commitment: [u8; BYTES64_IDENTIFIER_BYTES] = [
///     0xAD, 0x11, 0xAD, 0x5F, 0xDB, 0xF8, 0x1F, 0xE0,
///     0x92, 0x84, 0x26, 0x66, 0x34, 0x50, 0xE3, 0x14,
///     0x08, 0x70, 0xFE, 0x03, 0xBD, 0x77, 0x59, 0xCE,
///     0x83, 0x36, 0x0D, 0x16, 0x5B, 0x0B, 0x22, 0x20,
///     0x0E, 0xC8, 0x86, 0xC0, 0xCB, 0x8C, 0x58, 0x2B,
///     0x7E, 0xB0, 0xA7, 0xD0, 0x3B, 0x1C, 0x05, 0xD1,
///     0x48, 0xAA, 0x7F, 0x2A, 0x6A, 0xAC, 0xE8, 0xEC,
///     0xB9, 0x20, 0x91, 0x7F, 0x80, 0x95, 0xB8, 0xC5,
/// ];
/// let single_use = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: ML_DSA_87_SCHEME_ID,
///         usage_isolation: ML_DSA_87_KEY_USAGE_ISOLATION,
///         public_key_commitment: commitment,
///         composite_component_commitments: None,
///         signing_key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///                 declared_byte_length: ML_DSA_87_SEED_SIGNING_KEY_BYTES,
///             },
///             secret_bytes: vec![0x42_u8; ML_DSA_87_SEED_SIGNING_KEY_BYTES],
///         })?,
///     },
/// })?;
/// let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
///     form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     view: SignatureMessageView {
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         domain_context: b"chaintorrent.handshake.v1".to_vec(),
///         replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
///         message_bytes: b"category5-handshake-transcript".to_vec(),
///     },
/// })?;
/// let sign_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///     operation: SignatureOperationKind::Sign,
///     layer_role: SignatureLayerRole::HandshakeAndContent,
///     context_policy: SignatureContextPolicy::RequiredNonEmpty,
///     declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
///     required_replay_mode: None,
///     disallowed_component_commitments: BTreeSet::new(),
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let debug_text = format!("{concrete:?}");
/// let port: &dyn ISignaturePort = &concrete;
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut sign_fut = port.sign(
///     SignatureSignParams {
///         plan_params: sign_plan,
///     },
///     SignatureSignPayload {
///         idempotency_key,
///         input: SignatureSignInput {
///             signing_material: SigningMaterialSlot::SingleUse(single_use),
///             message,
///         },
///     },
/// );
/// let Poll::Ready(Ok(signature)) = sign_fut.as_mut().poll(&mut cx) else {
///     return Err("sign future did not resolve to Ok".into());
/// };
///
/// // Assert
/// assert_eq!(concrete.member_identifier(), ML_DSA_87_MEMBER_IDENTIFIER);
/// assert_eq!(
///     concrete
///         .scoped_entropy_declaration()
///         .draw_bounds()
///         .min_draw_byte_length(),
///     32
/// );
/// assert_eq!(
///     concrete
///         .scoped_entropy_declaration()
///         .draw_bounds()
///         .max_draw_byte_length(),
///     32
/// );
/// assert!(debug_text.contains("MlDsa87SignatureConcrete"));
/// assert!(!debug_text.contains("fips204"));
/// assert!(!debug_text.contains("tiny-keccak"));
/// assert!(!debug_text.contains("tiny_keccak"));
/// assert_eq!(
///     signature.form_descriptor(),
///     DigitalSignatureFormDescriptor::MlDsa87
/// );
/// let sig_view = signature.decode_receipt(DigitalSignatureReceiptParams {
///     accepted_form: DigitalSignatureFormDescriptor::MlDsa87,
/// })?;
/// assert_eq!(sig_view.scheme_id, SignatureSchemeId::MlDsa87);
/// assert_eq!(sig_view.signer_key_commitment, commitment);
/// assert_eq!(sig_view.signature_bytes.len(), ML_DSA_87_SIGNATURE_BYTE_LENGTH);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg_attr(
    feature = "test-support",
    doc = r#"

### Full Sign + Verify Round-Trip (`test-support`)

```
// Covers: CR-03@v2, E93, BRANCH-SIGN-SEED-KEY-SUCCESS@v2, BRANCH-VERIFY-SUCCESS@v2
// Contract: build_ml_dsa_87_signature_concrete and build_ml_dsa_87_contract_keypair_fixtures execute a full hedged sign and deterministic verify round-trip emitting a signature-byte-free SignatureVerificationProduct.
// Arrange: built MlDsa87SignatureConcrete, MlDsa87IdentitySeed keypair fixture, and HandshakeAndContentNonEmptyContext message.
// Act: poll ISignaturePort::sign and ISignaturePort::verify over &dyn ISignaturePort.
// Assert: verify emits SignatureVerificationFormDescriptor::MlDsa87 carrying SignatureSchemeId::MlDsa87, verified_key_commitment, and LayerScopedNoCounter.
use std::collections::BTreeSet;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use concrete_signature_ml_dsa_87::concrete::{
    MlDsa87SignatureConcreteConstructorParamsOverrides,
    build_ml_dsa_87_contract_keypair_fixtures, build_ml_dsa_87_signature_concrete,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::{
    SignatureContextPolicy, SignatureLayerRole, SignatureMessageConstructorParams,
    SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageView,
    SignatureOperationKind, SignatureReplayBinding, SignatureStagePlanParams,
    SignatureStagePlanParamsInput, SignatureVerificationFormDescriptor,
    SignatureVerificationReceiptParams, SigningKeyFormDescriptor, SigningMaterialSlot,
    SingleUseSigningMaterial,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyInput, SignatureVerifyParams, SignatureVerifyPayload,
};

// Arrange
let concrete = build_ml_dsa_87_signature_concrete(
    MlDsa87SignatureConcreteConstructorParamsOverrides::default(),
);
let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
let seed_fixture = fixtures
    .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
    .ok_or("missing seed fixture")?;
let single_use = SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())?;
let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
    form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
    view: SignatureMessageView {
        layer_role: SignatureLayerRole::HandshakeAndContent,
        context_policy: SignatureContextPolicy::RequiredNonEmpty,
        domain_context: b"chaintorrent.handshake.v1".to_vec(),
        replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
        message_bytes: b"round-trip-transcript".to_vec(),
    },
})?;
let bounds = SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds();
let sign_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
    operation: SignatureOperationKind::Sign,
    layer_role: SignatureLayerRole::HandshakeAndContent,
    context_policy: SignatureContextPolicy::RequiredNonEmpty,
    declared_context_bounds: bounds,
    required_replay_mode: None,
    disallowed_component_commitments: BTreeSet::new(),
})?;
let verify_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
    operation: SignatureOperationKind::Verify,
    layer_role: SignatureLayerRole::HandshakeAndContent,
    context_policy: SignatureContextPolicy::RequiredNonEmpty,
    declared_context_bounds: bounds,
    required_replay_mode: None,
    disallowed_component_commitments: BTreeSet::new(),
})?;
let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
    scope_kind: IdempotencyScopeKind::StageExecution,
    correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
    stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    issued_at_unix_millis: 1_700_000_000_000,
})?;

// Act
let port: &dyn ISignaturePort = &concrete;
let mut cx = Context::from_waker(Waker::noop());
let mut sign_fut = port.sign(
    SignatureSignParams {
        plan_params: sign_plan,
    },
    SignatureSignPayload {
        idempotency_key,
        input: SignatureSignInput {
            signing_material: SigningMaterialSlot::SingleUse(single_use),
            message: message.clone(),
        },
    },
);
let Poll::Ready(Ok(signature)) = sign_fut.as_mut().poll(&mut cx) else {
    return Err("sign future did not resolve to Ok".into());
};
let mut verify_fut = port.verify(
    SignatureVerifyParams {
        plan_params: verify_plan,
    },
    SignatureVerifyPayload {
        idempotency_key,
        input: SignatureVerifyInput {
            verifying_key: seed_fixture.verifying_key.clone(),
            message,
            signature,
        },
    },
);
let Poll::Ready(Ok(verification)) = verify_fut.as_mut().poll(&mut cx) else {
    return Err("verify future did not resolve to Ok".into());
};

// Assert
assert_eq!(
    verification.form_descriptor(),
    SignatureVerificationFormDescriptor::MlDsa87
);
let ver_view = verification.decode_receipt(SignatureVerificationReceiptParams {
    accepted_form: SignatureVerificationFormDescriptor::MlDsa87,
})?;
assert_eq!(ver_view.scheme_id, SignatureSchemeId::MlDsa87);
assert_eq!(
    ver_view.verified_key_commitment,
    seed_fixture.signing_key_params.view.public_key_commitment
);
assert_eq!(
    ver_view.replay_binding,
    SignatureReplayBinding::LayerScopedNoCounter
);
# Ok::<(), Box<dyn std::error::Error>>(())
```"#
)]
pub struct MlDsa87SignatureConcrete {
    pub(super) deps: MlDsa87SignatureConcreteDeps,
    pub(super) declaration: MlDsa87Declaration,
    pub(super) scoped_entropy_declaration: EntropyDeclaration,
}

pub(super) struct InternalMlDsa87ReconstructedSigningKey {
    pub(super) sk: Box<PrivateKey>,
    pub(super) derived_public_key_bytes: [u8; ML_DSA_87_VERIFYING_KEY_BYTES],
}

pub(super) type InternalMlDsa87PrivateKeyReturn =
    Result<InternalMlDsa87ReconstructedSigningKey, MlDsa87Error>;

pub(super) type InternalMlDsa87KeyCommitmentReturn =
    Result<[u8; ML_DSA_87_KEY_COMMITMENT_BYTES], MlDsa87Error>;

pub(super) type InternalMlDsa87SignatureBytesReturn = Result<Vec<u8>, MlDsa87Error>;

pub(super) struct InternalMlDsa87CryptographicVerifyOk;

pub(super) type InternalMlDsa87CryptographicVerifyReturn =
    Result<InternalMlDsa87CryptographicVerifyOk, MlDsa87Error>;

pub(super) type InternalMlDsa87SignProductReturn = Result<DigitalSignatureProduct, MlDsa87Error>;

pub(super) type InternalMlDsa87VerifyProductReturn =
    Result<SignatureVerificationProduct, MlDsa87Error>;

pub(super) type InternalMlDsa87HedgedRndReturn =
    Result<Zeroizing<[u8; ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES]>, MlDsa87Error>;
