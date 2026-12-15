//! Stage plan-parameter, input-form, output-form, and slot-inheritance bundles for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    EnvelopeCrossSlotRelation, EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputSlot,
    PairwiseHpkeKemId, PairwiseSyncedSecretsFormDescriptor, VerifiedPopFormDescriptor,
};

/// Pre-run plan parameters for recipient bearer-delivery `generate_keys` stages (`CR-04`, `LC-08`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientGenerateKeysPlanParams {
    /// Suite chain-forms profile governing recipient principal form admission.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Expected handshake signer key-commitment form bound into the registration PoP.
    pub signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Pre-run plan parameters for `Q17g` pairwise device-pairing `generate_keys` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseGenerateKeysPlanParams {
    /// Admitted `Q17g` `HPKE` KEM code point (`0x0042` or `0x0051`).
    pub hpke_kem_id: PairwiseHpkeKemId,
}

/// Pre-run plan parameters for recipient bearer-delivery `verify_pop` stages (`CR-04`, `LC-08`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientVerifyPopPlanParams {
    /// Suite chain-forms profile governing recipient principal form admission.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Expected handshake signer key-commitment form bound into the registration PoP.
    pub signer_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Pre-run plan parameters for `Q17g` pairwise device-pairing `verify_pop` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseVerifyPopPlanParams {
    /// Admitted `Q17g` `HPKE` KEM code point (`0x0042` or `0x0051`).
    pub hpke_kem_id: PairwiseHpkeKemId,
}

/// Pre-run plan parameters for recipient bearer-delivery `wrap` stages (`CR-04`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientWrapPlanParams {
    /// Target credential form to wrap under the selected recipient envelope algebra.
    pub credential_form: CredentialForm,
    /// Single-use wrap-coins consumption transition mode (`OutputEmission` or `HolderAssistedGrantEmission`).
    pub commit_mode: SingleUseCommitMode,
}

/// Pre-run plan parameters for `Q17g` pairwise device-pairing `wrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseWrapPlanParams {
    /// Admitted `Q17g` `HPKE` KEM code point (`0x0042` or `0x0051`).
    pub hpke_kem_id: PairwiseHpkeKemId,
    /// Single-use wrap-coins consumption transition mode (`OutputEmission`).
    pub commit_mode: SingleUseCommitMode,
}

/// Pre-run plan parameters for recipient bearer-delivery `unwrap` stages (`CR-04`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientUnwrapPlanParams {
    /// Expected unwrapped credential form matching the incoming recipient envelope form.
    pub credential_form: CredentialForm,
}

/// Pre-run plan parameters for `Q17g` pairwise device-pairing `unwrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseUnwrapPlanParams {
    /// Admitted `Q17g` `HPKE` KEM code point (`0x0042` or `0x0051`).
    pub hpke_kem_id: PairwiseHpkeKemId,
}

/// Closed stage plan-parameter bundle partitioned by `(`[`super::EnvelopeChannelRole`]`, `[`EnvelopeOperation`]`)` with zero `Option` sentinels or runtime payload values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeStagePlanParams {
    /// Recipient bearer-delivery `generate_keys` stage plan parameters.
    RecipientGenerateKeys(RecipientGenerateKeysPlanParams),
    /// `Q17g` pairwise device-pairing `generate_keys` stage plan parameters.
    PairwiseGenerateKeys(PairwiseGenerateKeysPlanParams),
    /// Recipient bearer-delivery `verify_pop` stage plan parameters.
    RecipientVerifyPop(RecipientVerifyPopPlanParams),
    /// `Q17g` pairwise device-pairing `verify_pop` stage plan parameters.
    PairwiseVerifyPop(PairwiseVerifyPopPlanParams),
    /// Recipient bearer-delivery `wrap` stage plan parameters.
    RecipientWrap(RecipientWrapPlanParams),
    /// `Q17g` pairwise device-pairing `wrap` stage plan parameters.
    PairwiseWrap(PairwiseWrapPlanParams),
    /// Recipient bearer-delivery `unwrap` stage plan parameters.
    RecipientUnwrap(RecipientUnwrapPlanParams),
    /// `Q17g` pairwise device-pairing `unwrap` stage plan parameters.
    PairwiseUnwrap(PairwiseUnwrapPlanParams),
}

/// Input slot form descriptors for recipient bearer-delivery `generate_keys` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientGenerateKeysInputForms {
    /// Key-generation seed `SecretFormDescriptor` (`DerivedKeyMaterial` or `EntropyDraw`, `32..=64` B).
    pub key_generation_seed_form: SecretFormDescriptor,
    /// Suite identifier form descriptor bound into generated recipient keys and PoP.
    pub compatibility_suite_form: CompatibilitySuiteIdFormDescriptor,
    /// Recipient principal form descriptor (`EvmBytes20` or `ProtocolBytes64`) matching `chain_forms`.
    pub recipient_principal_form: PrincipalIdFormDescriptor,
    /// Handshake signer key-commitment form descriptor bound into the registration PoP.
    pub signer_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Input slot form descriptors for `Q17g` pairwise device-pairing `generate_keys` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseGenerateKeysInputForms {
    /// Key-generation seed `SecretFormDescriptor` (`DerivedKeyMaterial` or `EntropyDraw`, `32..=64` B).
    pub key_generation_seed_form: SecretFormDescriptor,
    /// Reader post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub reader_pq_anchor_form: PqKeyCommitmentFormDescriptor,
}

/// Input slot form descriptors for recipient bearer-delivery `verify_pop` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientVerifyPopInputForms {
    /// Recipient envelope public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Recipient registration proof-of-possession form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Expected compatibility-suite identifier form descriptor.
    pub compatibility_suite_form: CompatibilitySuiteIdFormDescriptor,
    /// Expected recipient principal form descriptor matching `chain_forms`.
    pub recipient_principal_form: PrincipalIdFormDescriptor,
    /// Expected handshake signer key-commitment form descriptor.
    pub signer_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Input slot form descriptors for `Q17g` pairwise device-pairing `verify_pop` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseVerifyPopInputForms {
    /// Ephemeral pairwise encapsulation public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Pairwise `ML-DSA-87` device-binding PoP form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Reader post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub reader_pq_anchor_form: PqKeyCommitmentFormDescriptor,
}

/// Input slot form descriptors for recipient bearer-delivery `wrap` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientWrapInputForms {
    /// Recipient envelope public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Live parameter-set digest form descriptor bound into the envelope header.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Bearer credential payload form descriptor to encrypt for the recipient.
    pub credential_payload_form: CredentialProductFormDescriptor,
    /// Single-use wrap-coins randomness form descriptor.
    pub wrap_coins_form: WrapCoinsFormDescriptor,
}

/// Input slot form descriptors for `Q17g` pairwise device-pairing `wrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseWrapInputForms {
    /// Ephemeral reader pairwise encapsulation public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Root device post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub root_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub reader_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Recipient envelope secret bundle `SecretFormDescriptor` (`RecipientEnvelopeSecret`, `16..=262_128` B; never `HolderSeed`).
    pub pairwise_secrets_form: SecretFormDescriptor,
    /// Single-use hedged encapsulation coins form descriptor.
    pub wrap_coins_form: WrapCoinsFormDescriptor,
}

/// Input slot form descriptors for recipient bearer-delivery `unwrap` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientUnwrapInputForms {
    /// Recipient envelope secret-key form descriptor (`CustodyProtected`).
    pub recipient_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Paired recipient envelope public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Expected live parameter-set digest form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Incoming wrapped recipient credential envelope form descriptor.
    pub wrapped_envelope_form: EnvelopeProductFormDescriptor,
}

/// Input slot form descriptors for `Q17g` pairwise device-pairing `unwrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseUnwrapInputForms {
    /// Ephemeral reader pairwise decapsulation secret-key form descriptor (`MemoryOnly` `dk_pair`).
    pub recipient_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Paired ephemeral reader pairwise encapsulation public-key form descriptor.
    pub recipient_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Root device post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub root_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device post-quantum anchor form descriptor (`InitialMlDsa87Anchor`).
    pub reader_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Incoming `Q17g` pairwise secret-sync envelope form descriptor.
    pub wrapped_envelope_form: EnvelopeProductFormDescriptor,
}

/// Closed input-slot form-descriptor bundle partitioned by `(`[`super::EnvelopeChannelRole`]`, `[`EnvelopeOperation`]`)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeInputForms {
    /// Recipient bearer-delivery `generate_keys` input forms.
    RecipientGenerateKeys(RecipientGenerateKeysInputForms),
    /// `Q17g` pairwise device-pairing `generate_keys` input forms.
    PairwiseGenerateKeys(PairwiseGenerateKeysInputForms),
    /// Recipient bearer-delivery `verify_pop` input forms.
    RecipientVerifyPop(RecipientVerifyPopInputForms),
    /// `Q17g` pairwise device-pairing `verify_pop` input forms.
    PairwiseVerifyPop(PairwiseVerifyPopInputForms),
    /// Recipient bearer-delivery `wrap` input forms.
    RecipientWrap(RecipientWrapInputForms),
    /// `Q17g` pairwise device-pairing `wrap` input forms.
    PairwiseWrap(PairwiseWrapInputForms),
    /// Recipient bearer-delivery `unwrap` input forms.
    RecipientUnwrap(RecipientUnwrapInputForms),
    /// `Q17g` pairwise device-pairing `unwrap` input forms.
    PairwiseUnwrap(PairwiseUnwrapInputForms),
}

/// Computed output slot form descriptors for recipient bearer-delivery `generate_keys` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientGenerateKeysOutputForms {
    /// Emitted recipient envelope public-key form descriptor.
    pub public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Emitted `CustodyProtected` recipient envelope secret-key form descriptor.
    pub secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Emitted recipient registration PoP statement form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
}

/// Computed output slot form descriptors for `Q17g` pairwise device-pairing `generate_keys` stages (`IW-05`).
///
/// Omits `RegistrationPop` because `MlKem1024*PairwiseDeviceBinding` carries a `4_627`-byte `SignatureSchemeId::MlDsa87` reader device signature authored via `signature-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseGenerateKeysOutputForms {
    /// Emitted pairwise ephemeral encapsulation public-key form descriptor.
    pub public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Emitted `MemoryOnly` pairwise ephemeral decapsulation secret-key (`dk_pair`) form descriptor.
    pub secret_key_form: EnvelopeSecretKeyFormDescriptor,
}

/// Computed output slot form descriptors for recipient bearer-delivery `verify_pop` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientVerifyPopOutputForms {
    /// Verified recipient registration PoP binding form descriptor.
    pub verified_pop_form: VerifiedPopFormDescriptor,
}

/// Computed output slot form descriptors for `Q17g` pairwise device-pairing `verify_pop` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseVerifyPopOutputForms {
    /// Verified `Q17g` pairwise device-binding PoP form descriptor.
    pub verified_pop_form: VerifiedPopFormDescriptor,
}

/// Computed output slot form descriptors for recipient bearer-delivery `wrap` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientWrapOutputForms {
    /// Emitted wrapped recipient credential envelope form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Single-use wrap-coins scope (`AssetScope` or `EntitlementScope`) committed upon emission.
    pub wrap_coins_commit_scope: SingleUseScope,
}

/// Computed output slot form descriptors for `Q17g` pairwise device-pairing `wrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseWrapOutputForms {
    /// Emitted `Q17g` pairwise secret-sync envelope form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Single-use hedged wrap-coins scope (`Unscoped`) committed upon emission.
    pub wrap_coins_commit_scope: SingleUseScope,
}

/// Computed output slot form descriptors for recipient bearer-delivery `unwrap` stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientUnwrapOutputForms {
    /// Unwrapped bearer credential product form descriptor inherited from the incoming envelope form.
    pub credential_form: CredentialProductFormDescriptor,
}

/// Computed output slot form descriptors for `Q17g` pairwise device-pairing `unwrap` stages (`IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairwiseUnwrapOutputForms {
    /// Closed bounded `CustodyProtected` synced recipient envelope secret-bundle form descriptor.
    pub synced_secrets_form: PairwiseSyncedSecretsFormDescriptor,
}

/// Closed output-slot form-descriptor bundle partitioned by `(`[`super::EnvelopeChannelRole`]`, `[`EnvelopeOperation`]`)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeOutputForms {
    /// Recipient bearer-delivery `generate_keys` output forms.
    RecipientGenerateKeys(RecipientGenerateKeysOutputForms),
    /// `Q17g` pairwise device-pairing `generate_keys` output forms.
    PairwiseGenerateKeys(PairwiseGenerateKeysOutputForms),
    /// Recipient bearer-delivery `verify_pop` output forms.
    RecipientVerifyPop(RecipientVerifyPopOutputForms),
    /// `Q17g` pairwise device-pairing `verify_pop` output forms.
    PairwiseVerifyPop(PairwiseVerifyPopOutputForms),
    /// Recipient bearer-delivery `wrap` output forms.
    RecipientWrap(RecipientWrapOutputForms),
    /// `Q17g` pairwise device-pairing `wrap` output forms.
    PairwiseWrap(PairwiseWrapOutputForms),
    /// Recipient bearer-delivery `unwrap` output forms.
    RecipientUnwrap(RecipientUnwrapOutputForms),
    /// `Q17g` pairwise device-pairing `unwrap` output forms.
    PairwiseUnwrap(PairwiseUnwrapOutputForms),
}

/// Provenance mapping declaring which named input slots an emitted [`EnvelopeOutputSlot`] inherits form properties from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeOutputSlotInheritance {
    /// Emitted named output slot.
    pub output_slot: EnvelopeOutputSlot,
    /// Static slice of named input slots whose form properties `output_slot` inherits.
    pub inherited_from_inputs: &'static [EnvelopeInputSlot],
}

/// Static per-operation named input-slot, single-use input-slot, output-slot, cross-slot relation, and output-inheritance declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeOperationSlotDeclaration {
    /// Cohesive `IEnvelopePort` operation governed by this slot table.
    pub operation: EnvelopeOperation,
    /// Ordered named input slots consumed by `operation`.
    pub input_slots: &'static [EnvelopeInputSlot],
    /// Subset of `input_slots` carrying move-only single-use custody (`WrapCoins` on `Wrap`; empty otherwise).
    pub single_use_input_slots: &'static [EnvelopeInputSlot],
    /// Ordered named output slots emitted by `operation`.
    pub output_slots: &'static [EnvelopeOutputSlot],
    /// Cross-slot relations enforced across `input_slots` and stage plan parameters.
    pub cross_slot_relations: &'static [EnvelopeCrossSlotRelation],
    /// Per-output-slot input form-property provenance rules.
    pub output_inheritances: &'static [EnvelopeOutputSlotInheritance],
}
