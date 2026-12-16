//! Channel-partitioned `wrap` and `unwrap` boundary parameter, input, invocation, payload, and output types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::credential_forms::CredentialProduct;
use protocol_products::deployment_identity::ParameterSetDigest;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, WrapCoinsProduct,
};
use protocol_products::key_commitment::PqKeyCommitment;

use crate::declaration::{
    PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapPlanParams, PairwiseWrapPlanParams,
    RecipientUnwrapPlanParams, RecipientWrapPlanParams,
};

/// Closed channel-partitioned plan parameters for [`super::IEnvelopePort::wrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeWrapPlanParams {
    /// Persistent suite-tagged recipient bearer-credential wrapping plan parameters.
    RecipientDelivery(RecipientWrapPlanParams),
    /// Ephemeral `Q17g` pairwise `envelope_secrets` wrapping plan parameters.
    PairwiseDevicePairing(PairwiseWrapPlanParams),
}

/// Call `params` struct for [`super::IEnvelopePort::wrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeWrapParams {
    /// Pre-run channel-partitioned stage plan parameters.
    pub plan_params: EnvelopeWrapPlanParams,
}

/// Move-only recipient bearer-credential wrapping input slots (`CR-04`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecipientWrapInput {
    /// Target recipient envelope public key.
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Live parameter-set digest bound into the wrapped credential envelope.
    pub parameter_set_digest: ParameterSetDigest,
    /// Bearer credential payload to wrap for the recipient.
    pub credential_payload: CredentialProduct,
    /// Move-only single-use wrap randomness returned unconsumed on pre-effect refusal.
    pub wrap_coins: WrapCoinsProduct,
}

/// Move-only `Q17g` pairwise `envelope_secrets` wrapping input slots (`IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairwiseWrapInput {
    /// Target reader pairwise ephemeral encapsulation public key (`ek_pair`).
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Root device initial post-quantum `ML-DSA-87` anchor commitment.
    pub root_pq_anchor: PqKeyCommitment,
    /// Reader device initial post-quantum `ML-DSA-87` anchor commitment.
    pub reader_pq_anchor: PqKeyCommitment,
    /// `CustodyProtected` `RecipientEnvelopeSecret` bundle (`16..=262_128` B; never `HolderSeed`).
    pub pairwise_secrets_payload: SecretWrapper,
    /// Move-only single-use hedged encapsulation coin `m` returned unconsumed on pre-effect refusal.
    pub wrap_coins: WrapCoinsProduct,
}

/// Move-only channel-partitioned fresh input for [`super::IEnvelopePort::wrap`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeWrapInput {
    /// Recipient bearer-credential wrapping input.
    RecipientDelivery(RecipientWrapInput),
    /// `Q17g` pairwise `envelope_secrets` wrapping input.
    PairwiseDevicePairing(PairwiseWrapInput),
}

/// Move-only uniform stage invocation envelope for [`super::IEnvelopePort::wrap`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeWrapInvocation {
    /// Fresh invocation moving boxed single-use [`EnvelopeWrapInput`] into the stage.
    Fresh(Box<EnvelopeWrapInput>),
    /// Key-only idempotency resume probe (refused pre-effect as `UnsupportedKeyOnlyResume`).
    ResumeByKey,
}

/// Move-only call `payload` struct for [`super::IEnvelopePort::wrap`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeWrapPayload {
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh wrapping input or key-only resume probe.
    pub invocation: EnvelopeWrapInvocation,
}

/// Recipient bearer-credential wrapping output (`CR-04`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientWrapOutput {
    /// Emitted wrapped recipient credential envelope.
    pub wrapped_envelope: EnvelopeProduct,
    /// Consumption receipt recording single-use `WrapCoinsProduct` commit mode and scope.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

/// `Q17g` pairwise `envelope_secrets` wrapping output (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseWrapOutput {
    /// Emitted `Q17g` pairwise secret-sync envelope.
    pub wrapped_envelope: EnvelopeProduct,
    /// Consumption receipt recording single-use hedged `WrapCoinsProduct` commit mode and scope.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

/// Channel-partitioned output for [`super::IEnvelopePort::wrap`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeWrapOutput {
    /// Wrapped recipient bearer-credential envelope and single-use commit receipt.
    RecipientDelivery(RecipientWrapOutput),
    /// Wrapped `Q17g` pairwise secret-sync envelope and single-use commit receipt.
    PairwiseDevicePairing(PairwiseWrapOutput),
}

/// Closed channel-partitioned plan parameters for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeUnwrapPlanParams {
    /// Persistent suite-tagged recipient bearer-credential unwrapping plan parameters.
    RecipientDelivery(RecipientUnwrapPlanParams),
    /// Ephemeral `Q17g` pairwise `envelope_secrets` unwrapping plan parameters.
    PairwiseDevicePairing(PairwiseUnwrapPlanParams),
}

/// Call `params` struct for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeUnwrapParams {
    /// Pre-run channel-partitioned stage plan parameters.
    pub plan_params: EnvelopeUnwrapPlanParams,
}

/// Recipient bearer-credential unwrapping input slots (`CR-04`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecipientUnwrapInput {
    /// `CustodyProtected` recipient envelope secret key.
    pub recipient_secret_key: EnvelopeSecretKeyProduct,
    /// Paired recipient envelope public key.
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Expected live parameter-set digest bound into the wrapped credential envelope.
    pub parameter_set_digest: ParameterSetDigest,
    /// Wrapped recipient bearer-credential envelope to decrypt.
    pub wrapped_envelope: EnvelopeProduct,
}

/// `Q17g` pairwise `envelope_secrets` unwrapping input slots (`IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairwiseUnwrapInput {
    /// `MemoryOnly` reader pairwise ephemeral decapsulation secret key (`dk_pair`).
    pub recipient_secret_key: EnvelopeSecretKeyProduct,
    /// Paired reader pairwise ephemeral encapsulation public key (`ek_pair`).
    pub recipient_public_key: EnvelopePublicKeyProduct,
    /// Expected root device initial post-quantum `ML-DSA-87` anchor commitment.
    pub root_pq_anchor: PqKeyCommitment,
    /// Expected reader device initial post-quantum `ML-DSA-87` anchor commitment.
    pub reader_pq_anchor: PqKeyCommitment,
    /// Incoming `Q17g` pairwise secret-sync envelope to decrypt.
    pub wrapped_envelope: EnvelopeProduct,
}

/// Channel-partitioned fresh input for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeUnwrapInput {
    /// Recipient bearer-credential unwrapping input.
    RecipientDelivery(RecipientUnwrapInput),
    /// `Q17g` pairwise `envelope_secrets` unwrapping input.
    PairwiseDevicePairing(PairwiseUnwrapInput),
}

/// Uniform stage invocation envelope for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeUnwrapInvocation {
    /// Fresh invocation supplying channel-partitioned unwrapping inputs.
    Fresh(EnvelopeUnwrapInput),
    /// Key-only idempotency resume probe (refused pre-effect as `UnsupportedKeyOnlyResume`).
    ResumeByKey,
}

/// Call `payload` struct for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeUnwrapPayload {
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh unwrapping input or key-only resume probe.
    pub invocation: EnvelopeUnwrapInvocation,
}

/// Recipient bearer-credential unwrapping output (`CR-04`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RecipientUnwrapOutput {
    /// Decrypted `MemoryOnly` bearer credential refusing at-rest persistence.
    pub decrypted_credential: CredentialProduct,
}

/// `Q17g` pairwise `envelope_secrets` unwrapping output (`IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairwiseUnwrapOutput {
    /// Closed bounded output form descriptor (`RecipientEnvelopeSecretBundle`).
    pub synced_secrets_form: PairwiseSyncedSecretsFormDescriptor,
    /// Unwrapped `CustodyProtected` `RecipientEnvelopeSecret` bundle (`16..=262_128` B; never `HolderSeed`).
    pub synced_envelope_secrets: SecretWrapper,
}

/// Channel-partitioned output for [`super::IEnvelopePort::unwrap`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeUnwrapOutput {
    /// Decrypted `MemoryOnly` recipient bearer credential.
    RecipientDelivery(RecipientUnwrapOutput),
    /// Unwrapped `CustodyProtected` recipient envelope secret bundle.
    PairwiseDevicePairing(PairwiseUnwrapOutput),
}
