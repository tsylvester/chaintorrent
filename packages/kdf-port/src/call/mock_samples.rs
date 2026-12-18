//! Closed contract-check metadata, secret-free `Debug`/`Display`/`Error` diagnostics, checked sample counting, and sample-to-payload reconstruction helpers for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyProduct, EncapsulatedKeyProductConstructorParams, EncapsulatedKeyView,
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParams,
    arb_malformed_encapsulated_key_product, arb_malformed_single_use_encapsulated_key_product,
};

use crate::declaration::KdfKeyInputFormDescriptor;
use crate::port::{KdfInput, KdfInvocationEnvelope, KdfKeyInput, KdfPayload};

use super::interface::{
    InternalCounterReturn, InternalKeyInputBuildReturn, InternalPayloadBuildReturn,
    KdfConsumerContractCheck, KdfContractCheck, KdfContractEnvelopeSample,
    KdfContractInvocationSample, KdfContractKeySample, KdfContractRunnerError,
    KdfOutputConformanceSource, KdfProducerContractCheck, KdfPublicSingleUseKeySample,
    KdfSecretKeySample, KdfSeededMalformedKeySample,
};

impl KdfProducerContractCheck {
    /// Complete ordered array of all four closed [`KdfProducerContractCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFormsEmitTargetDescriptor,
        Self::EmittedOutputPassesReceiptConformance,
        Self::CustodyAndSingleUseCommitDiscipline,
        Self::DeterministicRepeatabilityAndDomainSeparation,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsEmitTargetDescriptor => "accepted_forms_emit_target_descriptor",
            Self::EmittedOutputPassesReceiptConformance => {
                "emitted_output_passes_receipt_conformance"
            }
            Self::CustodyAndSingleUseCommitDiscipline => "custody_and_single_use_commit_discipline",
            Self::DeterministicRepeatabilityAndDomainSeparation => {
                "deterministic_repeatability_and_domain_separation"
            }
        }
    }
}

impl KdfConsumerContractCheck {
    /// Complete ordered array of all four closed [`KdfConsumerContractCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFormsAndRelatedTuplesSucceed,
        Self::UnacceptedDescriptorAndEnvelopeVariantsRefused,
        Self::ExactBoundaryAcceptanceAndOutsideBoundRefusal,
        Self::MalformedEncodingValueRefusalAndSingleUseRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndRelatedTuplesSucceed => {
                "accepted_forms_and_related_tuples_succeed"
            }
            Self::UnacceptedDescriptorAndEnvelopeVariantsRefused => {
                "unaccepted_descriptor_and_envelope_variants_refused"
            }
            Self::ExactBoundaryAcceptanceAndOutsideBoundRefusal => {
                "exact_boundary_acceptance_and_outside_bound_refusal"
            }
            Self::MalformedEncodingValueRefusalAndSingleUseRecovery => {
                "malformed_encoding_value_refusal_and_single_use_recovery"
            }
        }
    }
}

impl KdfContractCheck {
    /// Complete ordered array of all eight closed [`KdfContractCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Producer(KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor),
        Self::Producer(KdfProducerContractCheck::EmittedOutputPassesReceiptConformance),
        Self::Producer(KdfProducerContractCheck::CustodyAndSingleUseCommitDiscipline),
        Self::Producer(KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation),
        Self::Consumer(KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed),
        Self::Consumer(KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused),
        Self::Consumer(KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal),
        Self::Consumer(KdfConsumerContractCheck::MalformedEncodingValueRefusalAndSingleUseRecovery),
    ];

    /// Total canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Producer(check) => check.name(),
            Self::Consumer(check) => check.name(),
        }
    }
}

impl Debug for KdfPublicSingleUseKeySample {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdfPublicSingleUseKeySample")
            .field("material_kind", &self.material_kind.name())
            .field("byte_length", &self.public_bytes.len())
            .finish()
    }
}

impl Display for KdfOutputConformanceSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(error) => write!(f, "secret_wrapper conformance refusal: {error}"),
            Self::SingleUseWrapper(error) => {
                write!(f, "single_use_wrapper conformance refusal: {error}")
            }
            Self::SingleUseCommit(error) => {
                write!(f, "single_use_wrapper commit refusal: {error}")
            }
            Self::CapsuleAndKeyForms(error) => {
                write!(f, "capsule_and_key_forms conformance refusal: {error}")
            }
            Self::PieceGroupKeyCommit(error) => {
                write!(f, "single_use_piece_group_key commit refusal: {error}")
            }
            Self::EncapsulatedKeyCommit(error) => {
                write!(f, "single_use_encapsulated_key commit refusal: {error}")
            }
        }
    }
}

impl Error for KdfOutputConformanceSource {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(error) => Some(error),
            Self::SingleUseWrapper(error) => Some(error),
            Self::SingleUseCommit(error) => Some(error.as_ref()),
            Self::CapsuleAndKeyForms(error) => Some(error),
            Self::PieceGroupKeyCommit(error) => Some(error.as_ref()),
            Self::EncapsulatedKeyCommit(error) => Some(error.as_ref()),
        }
    }
}

pub(super) fn write_output_form_summary(
    form: crate::declaration::KdfOutputFormDescriptor,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "{}({}B)",
        form.kind().name(),
        form.declared_output_byte_length()
    )
}

impl Display for KdfContractRunnerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingTargetMemberInDeps { expected_member } => write!(
                f,
                "kdf contract runner missing target member {} in KdfCallDeps",
                expected_member.name()
            ),
            Self::DeclarationMemberMismatch {
                expected_member,
                declared_member,
            } => write!(
                f,
                "kdf contract runner expected member {} disagrees with declaration member {}",
                expected_member.name(),
                declared_member.name()
            ),
            Self::InvalidRegressionSample {
                minimized_regression,
            } => write!(
                f,
                "kdf contract runner invalid regression sample (case_label={})",
                minimized_regression.case_label
            ),
            Self::AcceptanceFoldMismatch { refusal } => {
                write!(f, "kdf contract runner acceptance fold mismatch: {refusal}")
            }
            Self::SampleCounterOverflow => {
                f.write_str("kdf contract runner sample counter overflowed usize::MAX")
            }
            Self::UnexpectedCallRefusal {
                check,
                call_error,
                minimized_regression,
            } => write!(
                f,
                "kdf contract check {} encountered unexpected call refusal (case_label={}): {call_error}",
                check.name(),
                minimized_regression.case_label
            ),
            Self::OutputFormOrWidthMismatch {
                check,
                expected_form,
                actual_form,
                expected_bytes,
                actual_bytes,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kdf producer check {} output form or width mismatch (case_label={}, expected=",
                    check.name(),
                    minimized_regression.case_label
                )?;
                write_output_form_summary(*expected_form, f)?;
                write!(f, "/{expected_bytes}B, actual=")?;
                write_output_form_summary(*actual_form, f)?;
                write!(f, "/{actual_bytes}B)")
            }
            Self::OutputConformanceFailure {
                check,
                source,
                minimized_regression,
            } => write!(
                f,
                "kdf producer check {} output conformance failure (case_label={}): {source}",
                check.name(),
                minimized_regression.case_label
            ),
            Self::MemoryOnlyOutputAdmittedToCustody {
                check,
                output_form,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kdf producer check {} memory-only output admitted to custody (case_label={}, output_form=",
                    check.name(),
                    minimized_regression.case_label
                )?;
                write_output_form_summary(*output_form, f)?;
                f.write_str(")")
            }
            Self::BoundProvenanceInheritanceMismatch {
                check,
                inherited_property,
                minimized_regression,
            } => write!(
                f,
                "kdf producer check {} violated inherited provenance {} (case_label={})",
                check.name(),
                inherited_property.name(),
                minimized_regression.case_label
            ),
            Self::NonDeterministicReplayOutput {
                check,
                output_form,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kdf producer check {} non-deterministic replay output (case_label={}, output_form=",
                    check.name(),
                    minimized_regression.case_label
                )?;
                write_output_form_summary(*output_form, f)?;
                f.write_str(")")
            }
            Self::UnseparatedCustomizationOutput {
                check,
                output_form,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kdf producer check {} unseparated customization output (case_label={}, output_form=",
                    check.name(),
                    minimized_regression.case_label
                )?;
                write_output_form_summary(*output_form, f)?;
                f.write_str(")")
            }
            Self::UnacceptedOrMalformedInputSucceeded {
                check,
                unexpected_output_form,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kdf consumer check {} unaccepted or malformed input succeeded (case_label={}, unexpected_output_form=",
                    check.name(),
                    minimized_regression.case_label
                )?;
                write_output_form_summary(*unexpected_output_form, f)?;
                f.write_str(")")
            }
            Self::WrongRefusalDisposition {
                check,
                call_error,
                minimized_regression,
            } => write!(
                f,
                "kdf consumer check {} wrong refusal disposition {} (case_label={}): {call_error}",
                check.name(),
                call_error.disposition().name(),
                minimized_regression.case_label
            ),
            Self::SingleUseInputRecoveryMismatch {
                check,
                expected_count,
                recovered_count,
                minimized_regression,
            } => write!(
                f,
                "kdf consumer check {} single-use input recovery mismatch (case_label={}, expected_count={expected_count}, recovered_count={recovered_count})",
                check.name(),
                minimized_regression.case_label
            ),
        }
    }
}

impl Error for KdfContractRunnerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptanceFoldMismatch { refusal } => Some(refusal),
            Self::UnexpectedCallRefusal { call_error, .. }
            | Self::WrongRefusalDisposition { call_error, .. } => Some(call_error.as_ref()),
            Self::OutputConformanceFailure { source, .. } => Some(source),
            Self::MissingTargetMemberInDeps { .. }
            | Self::DeclarationMemberMismatch { .. }
            | Self::InvalidRegressionSample { .. }
            | Self::SampleCounterOverflow
            | Self::OutputFormOrWidthMismatch { .. }
            | Self::MemoryOnlyOutputAdmittedToCustody { .. }
            | Self::BoundProvenanceInheritanceMismatch { .. }
            | Self::NonDeterministicReplayOutput { .. }
            | Self::UnseparatedCustomizationOutput { .. }
            | Self::UnacceptedOrMalformedInputSucceeded { .. }
            | Self::SingleUseInputRecoveryMismatch { .. } => None,
        }
    }
}

pub(super) fn checked_increment_counter(current: usize, delta: usize) -> InternalCounterReturn {
    current
        .checked_add(delta)
        .ok_or(KdfContractRunnerError::SampleCounterOverflow)
}

pub(super) fn reconstruct_secret_key_sample(
    sample: &KdfSecretKeySample,
) -> InternalKeyInputBuildReturn {
    match sample.form_descriptor {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => {
            if sample.parameter_set_digest.is_some()
                || sample.key_material.form_descriptor() != secret_form
            {
                return None;
            }
            Some(KdfKeyInput::MultiUseSecret(sample.key_material.clone()))
        }
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => {
            if sample.parameter_set_digest.is_some() {
                return None;
            }
            let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: single_use_form,
                material: SingleUseMaterial::Secret(sample.key_material.clone()),
            })
            .ok()?;
            Some(KdfKeyInput::SingleUseSecret(wrapper))
        }
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let digest = sample.parameter_set_digest.clone()?;
            let product =
                EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
                    form_descriptor: encapsulated_key_form,
                    view: EncapsulatedKeyView {
                        form_descriptor: encapsulated_key_form,
                        parameter_set_digest: digest,
                        key_material: sample.key_material.clone(),
                    },
                })
                .ok()?;
            Some(KdfKeyInput::MultiUseEncapsulatedKey(product))
        }
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let digest = sample.parameter_set_digest.clone()?;
            let product = SingleUseEncapsulatedKeyProduct::try_new(
                SingleUseEncapsulatedKeyProductConstructorParams {
                    form_descriptor: encapsulated_key_form,
                    view: EncapsulatedKeyView {
                        form_descriptor: encapsulated_key_form,
                        parameter_set_digest: digest,
                        key_material: sample.key_material.clone(),
                    },
                },
            )
            .ok()?;
            Some(KdfKeyInput::SingleUseEncapsulatedKey(product))
        }
    }
}

pub(super) fn reconstruct_public_single_use_sample(
    sample: &KdfPublicSingleUseKeySample,
) -> InternalKeyInputBuildReturn {
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: sample.material_kind,
            declared_byte_length: sample.public_bytes.len(),
        },
        material: SingleUseMaterial::Public(sample.public_bytes.clone()),
    })
    .ok()?;
    Some(KdfKeyInput::SingleUseSecret(wrapper))
}

pub(super) fn reconstruct_seeded_malformed_key_sample(
    sample: KdfSeededMalformedKeySample,
) -> InternalKeyInputBuildReturn {
    let config = Config::default();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &sample.generator_seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    if sample.single_use {
        let strategy = arb_malformed_single_use_encapsulated_key_product(sample.accepted_form);
        let mut tree = strategy.new_tree(&mut runner).ok()?;
        for _ in 0_u32..sample.shrink_steps {
            if !tree.simplify() {
                break;
            }
        }
        Some(KdfKeyInput::SingleUseEncapsulatedKey(tree.current()))
    } else {
        let strategy = arb_malformed_encapsulated_key_product(sample.accepted_form);
        let mut tree = strategy.new_tree(&mut runner).ok()?;
        for _ in 0_u32..sample.shrink_steps {
            if !tree.simplify() {
                break;
            }
        }
        Some(KdfKeyInput::MultiUseEncapsulatedKey(tree.current()))
    }
}

pub(super) fn reconstruct_key_sample(
    sample: &KdfContractKeySample,
    admit_seeded_malformed: bool,
) -> InternalKeyInputBuildReturn {
    match sample {
        KdfContractKeySample::SecretMaterial(secret) => reconstruct_secret_key_sample(secret),
        KdfContractKeySample::PublicSingleUse(public_sample) => {
            reconstruct_public_single_use_sample(public_sample)
        }
        KdfContractKeySample::SeededMalformedEncapsulatedKey(seeded) => {
            if admit_seeded_malformed {
                reconstruct_seeded_malformed_key_sample(*seeded)
            } else {
                None
            }
        }
    }
}

pub(super) fn reconstruct_producer_payload(
    sample: &KdfContractInvocationSample,
) -> InternalPayloadBuildReturn {
    let KdfContractEnvelopeSample::Fresh(fresh) = &sample.envelope else {
        return None;
    };
    let primary_key = reconstruct_key_sample(&fresh.primary_key, false)?;
    let secondary_key = match &fresh.secondary_key {
        Some(secondary) => Some(reconstruct_key_sample(secondary, false)?),
        None => None,
    };
    Some(KdfPayload {
        stage_key: sample.stage_key,
        envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
            primary_key,
            secondary_key,
            derivation_context: fresh.derivation_context.clone(),
        })),
    })
}

pub(super) fn reconstruct_consumer_payload(
    sample: &KdfContractInvocationSample,
) -> InternalPayloadBuildReturn {
    match &sample.envelope {
        KdfContractEnvelopeSample::ResumeByKey => Some(KdfPayload {
            stage_key: sample.stage_key,
            envelope: KdfInvocationEnvelope::ResumeByKey,
        }),
        KdfContractEnvelopeSample::Fresh(fresh) => {
            let primary_key = reconstruct_key_sample(&fresh.primary_key, true)?;
            let secondary_key = match &fresh.secondary_key {
                Some(secondary) => Some(reconstruct_key_sample(secondary, true)?),
                None => None,
            };
            Some(KdfPayload {
                stage_key: sample.stage_key,
                envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                    primary_key,
                    secondary_key,
                    derivation_context: fresh.derivation_context.clone(),
                })),
            })
        }
    }
}
