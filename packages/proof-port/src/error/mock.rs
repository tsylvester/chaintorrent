//! Reusable `test-support` sample opaque member error, `Overrides` structs, and `build_*` builders for [`super`] owned types.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};

use crate::declaration::{DeliveryProofIdentifier, DeliveryProofOperationKind};

use super::interface::{
    DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofErrorContext,
    DeliveryProofFailureEnvelope, DeliveryProofUnconsumedInputDescriptors,
    DeliveryProofUnconsumedInputs,
};

const DEFAULT_SAMPLE_SEQUENCE: u32 = 1_u32;
const DEFAULT_SINGLE_USE_SECRET_BYTES: usize = 32;
const DEFAULT_SINGLE_USE_WRAPPER_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: DEFAULT_SINGLE_USE_SECRET_BYTES,
        },
    };

/// Sample concrete-independent opaque member error for `test-support` downcasting tests and builder defaults (`CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryProofSampleMemberError {
    /// Simulated concrete member [`DeliveryProofIdentifier`].
    pub member_identifier: DeliveryProofIdentifier,
    /// Simulated stage [`DeliveryProofOperationKind`].
    pub operation: DeliveryProofOperationKind,
    /// Deterministic sample failure sequence distinguishing distinct concrete error instances.
    pub sample_sequence: u32,
}

impl std::fmt::Display for DeliveryProofSampleMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample delivery-proof member error (member={}, operation={}, sequence={})",
            self.member_identifier.name(),
            self.operation.name(),
            self.sample_sequence
        )
    }
}

impl std::error::Error for DeliveryProofSampleMemberError {}

/// Optional field overrides for [`build_delivery_proof_sample_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofSampleMemberErrorOverrides {
    /// Optional replacement [`DeliveryProofIdentifier`].
    pub member_identifier: Option<DeliveryProofIdentifier>,
    /// Optional replacement [`DeliveryProofOperationKind`].
    pub operation: Option<DeliveryProofOperationKind>,
    /// Optional replacement sample failure sequence.
    pub sample_sequence: Option<u32>,
}

/// Builds a valid [`DeliveryProofSampleMemberError`] defaulting to `Lnp22VeCat5` `ProveMint` sequence `1`.
#[must_use]
pub fn build_delivery_proof_sample_member_error(
    overrides: DeliveryProofSampleMemberErrorOverrides,
) -> DeliveryProofSampleMemberError {
    DeliveryProofSampleMemberError {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(DeliveryProofIdentifier::Lnp22VeCat5),
        operation: overrides
            .operation
            .unwrap_or(DeliveryProofOperationKind::ProveMint),
        sample_sequence: overrides.sample_sequence.unwrap_or(DEFAULT_SAMPLE_SEQUENCE),
    }
}

/// Optional field overrides for [`build_delivery_proof_error_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofErrorContextOverrides {
    /// Optional replacement `member_identifier` (`Some(None)` overrides to `None`).
    pub member_identifier: Option<Option<DeliveryProofIdentifier>>,
    /// Optional replacement `operation` (`Some(None)` overrides to `None`).
    pub operation: Option<Option<DeliveryProofOperationKind>>,
    /// Optional replacement `purpose` (`Some(None)` overrides to `None`).
    pub purpose: Option<Option<DeliveryPurpose>>,
    /// Optional replacement `verifier_form` (`Some(None)` overrides to `None`).
    pub verifier_form: Option<Option<VerifierForm>>,
}

/// Builds a valid [`DeliveryProofErrorContext`] defaulting to `Lnp22VeCat5` `ProveMint` `Mint` `Lnp22VeCat5RegimeB`.
#[must_use]
pub fn build_delivery_proof_error_context(
    overrides: DeliveryProofErrorContextOverrides,
) -> DeliveryProofErrorContext {
    DeliveryProofErrorContext {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
        operation: overrides
            .operation
            .unwrap_or(Some(DeliveryProofOperationKind::ProveMint)),
        purpose: overrides.purpose.unwrap_or(Some(DeliveryPurpose::Mint)),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(Some(VerifierForm::Lnp22VeCat5RegimeB)),
    }
}

/// Optional field overrides for [`build_delivery_proof_unconsumed_input_descriptors`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofUnconsumedInputDescriptorsOverrides {
    /// Optional replacement `witness_form` (`Some(None)` overrides to `None`).
    pub witness_form: Option<Option<ReissueWitnessFormDescriptor>>,
    /// Optional replacement `credential_form` (`Some(None)` overrides to `None`).
    pub credential_form: Option<Option<CredentialProductFormDescriptor>>,
    /// Optional replacement `wrap_coins_form` (`Some(None)` overrides to `None`).
    pub wrap_coins_form: Option<Option<WrapCoinsFormDescriptor>>,
    /// Optional replacement `single_use_wrapper_form` (`Some(None)` overrides to `None`).
    pub single_use_wrapper_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds [`DeliveryProofUnconsumedInputDescriptors`] aligned with [`build_delivery_proof_unconsumed_inputs`] defaults.
#[must_use]
pub fn build_delivery_proof_unconsumed_input_descriptors(
    overrides: DeliveryProofUnconsumedInputDescriptorsOverrides,
) -> DeliveryProofUnconsumedInputDescriptors {
    DeliveryProofUnconsumedInputDescriptors {
        witness_form: overrides
            .witness_form
            .unwrap_or(Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)),
        credential_form: overrides
            .credential_form
            .unwrap_or(Some(CredentialProductFormDescriptor::C12MpCat5Asset)),
        wrap_coins_form: overrides
            .wrap_coins_form
            .unwrap_or(Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)),
        single_use_wrapper_form: overrides
            .single_use_wrapper_form
            .unwrap_or(Some(DEFAULT_SINGLE_USE_WRAPPER_FORM)),
    }
}

/// Optional field overrides for [`build_delivery_proof_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryProofUnconsumedInputsOverrides {
    /// Optional replacement `witness` (`Some(None)` overrides to `None`).
    pub witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement `credential` (`Some(None)` overrides to `None`).
    pub credential: Option<Option<SingleUseCredentialProduct>>,
    /// Optional replacement `wrap_coins` (`Some(None)` overrides to `None`).
    pub wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement `single_use_wrapper` (`Some(None)` overrides to `None`).
    pub single_use_wrapper: Option<Option<SingleUseWrapper>>,
}

/// Builds a populated move-only [`DeliveryProofUnconsumedInputs`] bundle with overridable single-use slots.
#[must_use]
pub fn build_delivery_proof_unconsumed_inputs(
    overrides: DeliveryProofUnconsumedInputsOverrides,
) -> DeliveryProofUnconsumedInputs {
    DeliveryProofUnconsumedInputs {
        witness: overrides.witness.unwrap_or_else(|| {
            Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                    view: None,
                },
            ))
        }),
        credential: overrides.credential.unwrap_or_else(|| {
            Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ))
        }),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                },
            ))
        }),
        single_use_wrapper: overrides.single_use_wrapper.unwrap_or_else(|| {
            Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(DEFAULT_SINGLE_USE_WRAPPER_FORM),
                    material: None,
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_error_constructor_params`].
#[derive(Debug, Default)]
pub struct DeliveryProofErrorConstructorParamsOverrides {
    /// Optional replacement [`DeliveryProofErrorContext`].
    pub context: Option<DeliveryProofErrorContext>,
    /// Optional replacement [`DeliveryProofFailureEnvelope`].
    pub envelope: Option<DeliveryProofFailureEnvelope>,
}

/// Builds valid [`DeliveryProofErrorConstructorParams`] defaulting to `ValueRefusalWithMember` over [`DeliveryProofSampleMemberError`].
#[must_use]
pub fn build_delivery_proof_error_constructor_params(
    overrides: DeliveryProofErrorConstructorParamsOverrides,
) -> DeliveryProofErrorConstructorParams {
    DeliveryProofErrorConstructorParams {
        context: overrides.context.unwrap_or_else(|| {
            build_delivery_proof_error_context(DeliveryProofErrorContextOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                source: Box::new(build_delivery_proof_sample_member_error(
                    DeliveryProofSampleMemberErrorOverrides::default(),
                )),
                unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                    DeliveryProofUnconsumedInputsOverrides::default(),
                ),
            }
        }),
    }
}

/// Optional field overrides for [`build_delivery_proof_error`].
#[derive(Debug, Default)]
pub struct DeliveryProofErrorOverrides {
    /// Optional replacement [`DeliveryProofErrorContext`].
    pub context: Option<DeliveryProofErrorContext>,
    /// Optional replacement [`DeliveryProofFailureEnvelope`].
    pub envelope: Option<DeliveryProofFailureEnvelope>,
}

/// Builds a real [`DeliveryProofError`] via [`DeliveryProofError::new`] from [`build_delivery_proof_error_constructor_params`].
#[must_use]
pub fn build_delivery_proof_error(overrides: DeliveryProofErrorOverrides) -> DeliveryProofError {
    DeliveryProofError::new(build_delivery_proof_error_constructor_params(
        DeliveryProofErrorConstructorParamsOverrides {
            context: overrides.context,
            envelope: overrides.envelope,
        },
    ))
}
