//! Channel-partitioned `generate_keys` and `verify_pop` boundary parameter, input, invocation, payload, and output types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{CompatibilitySuiteId, PrincipalId};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::declaration::{
    PairwiseGenerateKeysPlanParams, PairwiseVerifyPopPlanParams, RecipientGenerateKeysPlanParams,
    RecipientVerifyPopPlanParams, VerifiedPopFormDescriptor,
};

/// Closed channel-partitioned plan parameters for [`super::IEnvelopePort::generate_keys`].
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, IW-05
/// // Contract: Derived Ord orders channel-partitioned EnvelopeGenerateKeysPlanParams and EnvelopeWrapPlanParams strictly from RecipientDelivery to PairwiseDevicePairing and orders intra-variant values by their declared plan fields.
/// // Arrange: RecipientDelivery and PairwiseDevicePairing values across EnvelopeGenerateKeysPlanParams and EnvelopeWrapPlanParams differing in variant and in single inner fields.
/// // Act: collect reversed plan-parameter arrays into BTreeSet and compare intra-variant pairs via Ord.
/// // Assert: RecipientDelivery precedes PairwiseDevicePairing in BTreeSet iteration order, Evm precedes ChainPq, PureMlKem1024 precedes HybridMlKem1024P384, and OutputEmission precedes HolderAssistedGrantEmission.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use envelope_port::declaration::{
///     EnvelopeIdentifier, PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId,
///     PairwiseWrapPlanParams, RecipientGenerateKeysPlanParams, RecipientWrapPlanParams,
/// };
/// use envelope_port::port::{EnvelopeGenerateKeysPlanParams, EnvelopeWrapPlanParams};
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
///
/// // Arrange
/// let chain_forms = EnvelopeIdentifier::MlweCat5.admitted_chain_forms();
/// let recipient_evm = EnvelopeGenerateKeysPlanParams::RecipientDelivery(
///     RecipientGenerateKeysPlanParams {
///         chain_forms: chain_forms[0],
///         signer_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     },
/// );
/// let recipient_pq = EnvelopeGenerateKeysPlanParams::RecipientDelivery(
///     RecipientGenerateKeysPlanParams {
///         chain_forms: chain_forms[1],
///         signer_commitment_form:
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     },
/// );
/// let pairwise_pure = EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
///     PairwiseGenerateKeysPlanParams {
///         hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///     },
/// );
/// let pairwise_hybrid = EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
///     PairwiseGenerateKeysPlanParams {
///         hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
///     },
/// );
/// let wrap_emission = EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     commit_mode: SingleUseCommitMode::OutputEmission,
/// });
/// let wrap_grant = EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
/// });
/// let wrap_pairwise = EnvelopeWrapPlanParams::PairwiseDevicePairing(PairwiseWrapPlanParams {
///     hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///     commit_mode: SingleUseCommitMode::OutputEmission,
/// });
///
/// // Act
/// let ordered_keygen: Vec<EnvelopeGenerateKeysPlanParams> =
///     [pairwise_hybrid, pairwise_pure, recipient_pq, recipient_evm]
///         .into_iter()
///         .collect::<BTreeSet<_>>()
///         .into_iter()
///         .collect();
///
/// // Assert
/// assert_eq!(
///     ordered_keygen,
///     vec![recipient_evm, recipient_pq, pairwise_pure, pairwise_hybrid]
/// );
/// assert!(wrap_emission < wrap_grant);
/// assert!(wrap_grant < wrap_pairwise);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeGenerateKeysPlanParams {
    /// Persistent suite-tagged recipient bearer-credential delivery plan parameters.
    RecipientDelivery(RecipientGenerateKeysPlanParams),
    /// Ephemeral `Q17g` reader device-pairing plan parameters.
    PairwiseDevicePairing(PairwiseGenerateKeysPlanParams),
}

/// Call `params` struct for [`super::IEnvelopePort::generate_keys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeGenerateKeysParams {
    /// Pre-run channel-partitioned stage plan parameters.
    pub plan_params: EnvelopeGenerateKeysPlanParams,
}

/// Recipient bearer-delivery key-generation input slots (`CR-04`, `LC-08`, `IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecipientGenerateKeysInput {
    /// Caller-supplied `DerivedKeyMaterial` or `EntropyDraw` seed (`32..=64` B; never `HolderSeed`).
    pub key_generation_seed: SecretWrapper,
    /// Compatibility-suite identifier bound into generated keys and registration PoP.
    pub compatibility_suite: CompatibilitySuiteId,
    /// Recipient principal identifier bound into registration PoP.
    pub recipient_principal: PrincipalId,
    /// Handshake signer key commitment bound into registration PoP.
    pub signer_key_commitment: HandshakeKeyCommitment,
}

/// `Q17g` pairwise reader device-pairing key-generation input slots (`IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairwiseGenerateKeysInput {
    /// Caller-supplied `DerivedKeyMaterial` or `EntropyDraw` seed (`32..=64` B; never `HolderSeed`).
    pub key_generation_seed: SecretWrapper,
    /// Reader device initial post-quantum `ML-DSA-87` anchor commitment.
    pub reader_pq_anchor: PqKeyCommitment,
}

/// Channel-partitioned fresh input for [`super::IEnvelopePort::generate_keys`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeGenerateKeysInput {
    /// Recipient bearer-credential delivery key-generation input.
    RecipientDelivery(RecipientGenerateKeysInput),
    /// `Q17g` pairwise reader device-pairing key-generation input.
    PairwiseDevicePairing(PairwiseGenerateKeysInput),
}

/// Uniform stage invocation envelope for [`super::IEnvelopePort::generate_keys`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeGenerateKeysInvocation {
    /// Fresh invocation supplying channel-partitioned key-generation inputs.
    Fresh(EnvelopeGenerateKeysInput),
    /// Key-only idempotency resume probe (refused pre-effect as `UnsupportedKeyOnlyResume`).
    ResumeByKey,
}

/// Call `payload` struct for [`super::IEnvelopePort::generate_keys`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeGenerateKeysPayload {
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh key-generation input or key-only resume probe.
    pub invocation: EnvelopeGenerateKeysInvocation,
}

/// Recipient bearer-delivery key-generation output products (`CR-04`, `LC-08`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecipientGenerateKeysOutput {
    /// Generated recipient envelope public key.
    pub generated_public_key: EnvelopePublicKeyProduct,
    /// Generated `CustodyProtected` recipient envelope secret key.
    pub generated_secret_key: EnvelopeSecretKeyProduct,
    /// Generated algebraic recipient registration proof-of-possession statement.
    pub registration_pop: PopStatementProduct,
}

/// `Q17g` pairwise reader device-pairing key-generation output products (`IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairwiseGenerateKeysOutput {
    /// Generated pairwise ephemeral encapsulation public key (`ek_pair`).
    pub generated_public_key: EnvelopePublicKeyProduct,
    /// Generated `MemoryOnly` pairwise ephemeral decapsulation secret key (`dk_pair`).
    pub generated_secret_key: EnvelopeSecretKeyProduct,
}

/// Channel-partitioned output for [`super::IEnvelopePort::generate_keys`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeGenerateKeysOutput {
    /// Recipient bearer-delivery public key, secret key, and registration PoP.
    RecipientDelivery(RecipientGenerateKeysOutput),
    /// `Q17g` pairwise ephemeral public and secret keys (PoP authored separately via `signature-port`).
    PairwiseDevicePairing(PairwiseGenerateKeysOutput),
}

/// Closed channel-partitioned plan parameters for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeVerifyPopPlanParams {
    /// Persistent suite-tagged recipient registration PoP verification plan parameters.
    RecipientDelivery(RecipientVerifyPopPlanParams),
    /// Ephemeral `Q17g` pairwise device-binding verification plan parameters.
    PairwiseDevicePairing(PairwiseVerifyPopPlanParams),
}

/// Call `params` struct for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeVerifyPopParams {
    /// Pre-run channel-partitioned stage plan parameters.
    pub plan_params: EnvelopeVerifyPopPlanParams,
}

/// Recipient registration proof-of-possession verification input slots (`LC-08`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopInput {
    /// Candidate recipient envelope public key.
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Candidate algebraic registration proof-of-possession statement.
    pub pop_statement: PopStatementProduct,
    /// Expected compatibility-suite identifier.
    pub compatibility_suite: CompatibilitySuiteId,
    /// Expected recipient principal identifier.
    pub recipient_principal: PrincipalId,
    /// Expected handshake signer key commitment.
    pub signer_key_commitment: HandshakeKeyCommitment,
}

/// `Q17g` pairwise reader device-binding verification input slots (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopInput {
    /// Candidate pairwise ephemeral encapsulation public key (`ek_pair`).
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Candidate `ML-DSA-87` pairwise device-binding PoP statement.
    pub pop_statement: PopStatementProduct,
    /// Expected reader device initial post-quantum `ML-DSA-87` anchor commitment.
    pub reader_pq_anchor: PqKeyCommitment,
}

/// Channel-partitioned fresh input for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeVerifyPopInput {
    /// Recipient registration PoP verification input.
    RecipientDelivery(RecipientVerifyPopInput),
    /// `Q17g` pairwise device-binding PoP verification input.
    PairwiseDevicePairing(PairwiseVerifyPopInput),
}

/// Uniform stage invocation envelope for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeVerifyPopInvocation {
    /// Fresh invocation supplying channel-partitioned PoP verification inputs.
    Fresh(EnvelopeVerifyPopInput),
    /// Key-only idempotency resume probe (refused pre-effect as `UnsupportedKeyOnlyResume`).
    ResumeByKey,
}

/// Call `payload` struct for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnvelopeVerifyPopPayload {
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh PoP verification input or key-only resume probe.
    pub invocation: EnvelopeVerifyPopInvocation,
}

/// Verified recipient registration binding witness output (`LC-08`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientVerifyPopOutput {
    /// Closed verified PoP form descriptor naming the bound recipient algebra and identity forms.
    pub verified_pop_form: VerifiedPopFormDescriptor,
    /// Verified recipient envelope public key.
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Bound compatibility-suite identifier.
    pub compatibility_suite: CompatibilitySuiteId,
    /// Bound recipient principal identifier.
    pub recipient_principal: PrincipalId,
    /// Bound handshake signer key commitment.
    pub signer_key_commitment: HandshakeKeyCommitment,
}

/// Verified `Q17g` pairwise reader device-binding witness output (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseVerifyPopOutput {
    /// Closed verified PoP form descriptor naming the bound `Q17g` `HPKE` KEM ID and anchor form.
    pub verified_pop_form: VerifiedPopFormDescriptor,
    /// Verified pairwise ephemeral encapsulation public key (`ek_pair`).
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Bound reader device initial post-quantum `ML-DSA-87` anchor commitment.
    pub reader_pq_anchor: PqKeyCommitment,
}

/// Channel-partitioned output for [`super::IEnvelopePort::verify_pop`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeVerifyPopOutput {
    /// Verified recipient registration binding witness.
    RecipientDelivery(RecipientVerifyPopOutput),
    /// Verified `Q17g` pairwise reader device-binding witness.
    PairwiseDevicePairing(PairwiseVerifyPopOutput),
}
