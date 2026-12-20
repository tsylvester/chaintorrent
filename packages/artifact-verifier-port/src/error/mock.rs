//! Reusable `test-support` sample member error and owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{ArtifactVerifierIdentifier, SignedArtifactBundleFormDescriptor};

use super::interface::{
    AlreadyClaimedOutputErrorParams, ArtifactVerifierDisposition, ArtifactVerifierError,
    ArtifactVerifierErrorCause, ArtifactVerifierErrorConstructionError,
    ArtifactVerifierErrorConstructorParams, ArtifactVerifierErrorTicketSplit,
    ArtifactVerifierSingleUseGuardReason, ArtifactVerifierSlotForm,
    PostOrInFlightArtifactVerifierDisposition, PostOrInFlightMemberSourceErrorParams,
    PostOrInFlightRefusalDetailErrorParams, PreEffectArtifactVerifierDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ReplayedFailureErrorParams,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_CODE: u16 = 4_001;
const DEFAULT_SINGLE_USE_TICKET_BYTES: usize = 32;

/// Concrete-independent secret-free sample member error for opaque member-source round-trip and downcasting fixtures (`S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleArtifactVerifierMemberError {
    /// Closed verifier member identifier owning this sample failure.
    pub verifier: ArtifactVerifierIdentifier,
    /// Non-secret numeric diagnostic code distinguishing sample member errors.
    pub detail_code: u16,
}

impl Display for SampleArtifactVerifierMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample_artifact_verifier_member_error(verifier={}, detail_code={})",
            self.verifier.name(),
            self.detail_code
        )
    }
}

impl Error for SampleArtifactVerifierMemberError {}

/// Optional field overrides for [`build_sample_artifact_verifier_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleArtifactVerifierMemberErrorOverrides {
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement numeric diagnostic code.
    pub detail_code: Option<u16>,
}

/// Builds a valid [`SampleArtifactVerifierMemberError`] with documented defaults.
#[must_use]
pub fn build_sample_artifact_verifier_member_error(
    overrides: SampleArtifactVerifierMemberErrorOverrides,
) -> SampleArtifactVerifierMemberError {
    SampleArtifactVerifierMemberError {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_ERROR_CODE),
    }
}

fn build_default_secret_verification_ticket() -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: DEFAULT_SINGLE_USE_TICKET_BYTES,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: None,
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

fn build_default_public_presence_ticket() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_SINGLE_USE_TICKET_BYTES,
        }),
        material: None,
    })
}

/// Optional field overrides for [`build_artifact_verifier_error_constructor_params`] and [`build_artifact_verifier_error`].
#[derive(Debug, Default)]
pub struct ArtifactVerifierErrorConstructorParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDisposition`].
    pub disposition: Option<ArtifactVerifierDisposition>,
    /// Optional replacement [`ArtifactVerifierErrorCause`].
    pub cause: Option<ArtifactVerifierErrorCause>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`ArtifactVerifierErrorConstructorParams`] defaulting to a pre-effect `ValueRefusal` carrying [`SampleArtifactVerifierMemberError`].
#[must_use]
pub fn build_artifact_verifier_error_constructor_params(
    overrides: ArtifactVerifierErrorConstructorParamsOverrides,
) -> ArtifactVerifierErrorConstructorParams {
    ArtifactVerifierErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ArtifactVerifierDisposition::ValueRefusal),
        cause: overrides
            .cause
            .unwrap_or_else(|| ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides::default(),
                )),
            }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Builds a valid real [`ArtifactVerifierError`] via [`ArtifactVerifierError::try_new`].
#[must_use]
pub fn build_artifact_verifier_error(
    overrides: ArtifactVerifierErrorConstructorParamsOverrides,
) -> ArtifactVerifierError {
    ArtifactVerifierError::try_new(build_artifact_verifier_error_constructor_params(overrides))
        .expect(
            "built ArtifactVerifierErrorConstructorParams satisfy ArtifactVerifierError::try_new invariants",
        )
}

/// Optional field overrides for [`build_artifact_verifier_error_ticket_split`].
#[derive(Debug, Default)]
pub struct ArtifactVerifierErrorTicketSplitOverrides {
    /// Optional replacement intact [`ArtifactVerifierError`] without ticket.
    pub error_without_ticket: Option<ArtifactVerifierError>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`ArtifactVerifierErrorTicketSplit`] pairing an intact error with a default public presence-confirmation ticket.
#[must_use]
pub fn build_artifact_verifier_error_ticket_split(
    overrides: ArtifactVerifierErrorTicketSplitOverrides,
) -> ArtifactVerifierErrorTicketSplit {
    ArtifactVerifierErrorTicketSplit {
        error_without_ticket:
            overrides.error_without_ticket.unwrap_or_else(|| {
                build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides::default(),
                )
            }),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(|| Some(build_default_public_presence_ticket())),
    }
}

/// Optional field overrides for [`build_artifact_verifier_error_construction_error`].
#[derive(Debug, Default)]
pub struct ArtifactVerifierErrorConstructionErrorOverrides {
    /// Optional replacement [`ArtifactVerifierSingleUseGuardReason`].
    pub reason: Option<ArtifactVerifierSingleUseGuardReason>,
    /// Optional replacement preserved [`SingleUseWrapper`].
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Builds a move-preserving [`ArtifactVerifierErrorConstructionError`] with a default secret-backed verification ticket.
#[must_use]
pub fn build_artifact_verifier_error_construction_error(
    overrides: ArtifactVerifierErrorConstructionErrorOverrides,
) -> ArtifactVerifierErrorConstructionError {
    ArtifactVerifierErrorConstructionError {
        reason: overrides.reason.unwrap_or(
            ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
                disposition: PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
            },
        ),
        unconsumed_single_use_ticket: overrides
            .unconsumed_single_use_ticket
            .unwrap_or_else(build_default_secret_verification_ticket),
    }
}

/// Optional field overrides for [`build_pre_effect_member_source_error_params`].
#[derive(Debug, Default)]
pub struct PreEffectMemberSourceErrorParamsOverrides {
    /// Optional replacement [`PreEffectArtifactVerifierDisposition`].
    pub disposition: Option<PreEffectArtifactVerifierDisposition>,
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement opaque member error box.
    pub source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`PreEffectMemberSourceErrorParams`] with documented defaults.
#[must_use]
pub fn build_pre_effect_member_source_error_params(
    overrides: PreEffectMemberSourceErrorParamsOverrides,
) -> PreEffectMemberSourceErrorParams {
    let verifier = overrides
        .verifier
        .unwrap_or(ArtifactVerifierIdentifier::Sigstore);
    PreEffectMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectArtifactVerifierDisposition::ValueRefusal),
        verifier,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_artifact_verifier_member_error(
                SampleArtifactVerifierMemberErrorOverrides {
                    verifier: Some(verifier),
                    detail_code: None,
                },
            ))
        }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_post_or_in_flight_member_source_error_params`].
#[derive(Debug, Default)]
pub struct PostOrInFlightMemberSourceErrorParamsOverrides {
    /// Optional replacement [`PostOrInFlightArtifactVerifierDisposition`].
    pub disposition: Option<PostOrInFlightArtifactVerifierDisposition>,
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement opaque member error box.
    pub source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Builds valid [`PostOrInFlightMemberSourceErrorParams`] with documented defaults.
#[must_use]
pub fn build_post_or_in_flight_member_source_error_params(
    overrides: PostOrInFlightMemberSourceErrorParamsOverrides,
) -> PostOrInFlightMemberSourceErrorParams {
    let verifier = overrides
        .verifier
        .unwrap_or(ArtifactVerifierIdentifier::Sigstore);
    PostOrInFlightMemberSourceErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostOrInFlightArtifactVerifierDisposition::SettledPostEffect),
        verifier,
        source: overrides.source.unwrap_or_else(|| {
            Box::new(build_sample_artifact_verifier_member_error(
                SampleArtifactVerifierMemberErrorOverrides {
                    verifier: Some(verifier),
                    detail_code: None,
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_pre_effect_refusal_detail_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreEffectRefusalDetailErrorParamsOverrides {
    /// Optional replacement [`PreEffectArtifactVerifierDisposition`].
    pub disposition: Option<PreEffectArtifactVerifierDisposition>,
    /// Optional replacement [`RecoverableArtifactVerifierRefusalDetail`].
    pub detail: Option<RecoverableArtifactVerifierRefusalDetail>,
    /// Optional replacement `Option<SingleUseWrapper>` (outer `Some` overrides presence).
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds valid [`PreEffectRefusalDetailErrorParams`] with documented defaults.
#[must_use]
pub fn build_pre_effect_refusal_detail_error_params(
    overrides: PreEffectRefusalDetailErrorParamsOverrides,
) -> PreEffectRefusalDetailErrorParams {
    PreEffectRefusalDetailErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PreEffectArtifactVerifierDisposition::ValueRefusal),
        detail: overrides.detail.unwrap_or(
            RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                slot_form: ArtifactVerifierSlotForm::SignedBundle {
                    received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                },
            },
        ),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_post_or_in_flight_refusal_detail_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostOrInFlightRefusalDetailErrorParamsOverrides {
    /// Optional replacement [`PostOrInFlightArtifactVerifierDisposition`].
    pub disposition: Option<PostOrInFlightArtifactVerifierDisposition>,
    /// Optional replacement [`RecoverableArtifactVerifierRefusalDetail`].
    pub detail: Option<RecoverableArtifactVerifierRefusalDetail>,
}

/// Builds valid [`PostOrInFlightRefusalDetailErrorParams`] with documented defaults.
#[must_use]
pub fn build_post_or_in_flight_refusal_detail_error_params(
    overrides: PostOrInFlightRefusalDetailErrorParamsOverrides,
) -> PostOrInFlightRefusalDetailErrorParams {
    PostOrInFlightRefusalDetailErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight),
        detail: overrides
            .detail
            .unwrap_or(RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict),
    }
}

/// Optional field overrides for [`build_replayed_failure_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayedFailureErrorParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDisposition`].
    pub disposition: Option<ArtifactVerifierDisposition>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
}

/// Builds valid [`ReplayedFailureErrorParams`] delegating default outcome creation to [`build_observed_settlement_outcome`].
#[must_use]
pub fn build_replayed_failure_error_params(
    overrides: ReplayedFailureErrorParamsOverrides,
) -> ReplayedFailureErrorParams {
    ReplayedFailureErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ArtifactVerifierDisposition::SettledPostEffectFailure),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_already_claimed_output_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlreadyClaimedOutputErrorParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDisposition`].
    pub disposition: Option<ArtifactVerifierDisposition>,
}

/// Builds valid [`AlreadyClaimedOutputErrorParams`] with documented defaults.
#[must_use]
pub fn build_already_claimed_output_error_params(
    overrides: AlreadyClaimedOutputErrorParamsOverrides,
) -> AlreadyClaimedOutputErrorParams {
    AlreadyClaimedOutputErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ArtifactVerifierDisposition::SettledPostEffectFailure),
    }
}

/// Optional field overrides for [`build_validated_artifact_verifier_error_params`].
#[derive(Debug, Default)]
pub struct ValidatedArtifactVerifierErrorParamsOverrides {
    /// Optional replacement [`ValidatedArtifactVerifierErrorSpec`].
    pub spec: Option<ValidatedArtifactVerifierErrorSpec>,
}

/// Builds valid [`ValidatedArtifactVerifierErrorParams`] for [`ArtifactVerifierError::from_validated`].
#[must_use]
pub fn build_validated_artifact_verifier_error_params(
    overrides: ValidatedArtifactVerifierErrorParamsOverrides,
) -> ValidatedArtifactVerifierErrorParams {
    ValidatedArtifactVerifierErrorParams {
        spec: overrides.spec.unwrap_or_else(|| {
            ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                build_pre_effect_member_source_error_params(
                    PreEffectMemberSourceErrorParamsOverrides::default(),
                ),
            )
        }),
    }
}
