//! Implementations of [`super::CasOperationDeclaration`] and [`super::CasDeclarationError`] diagnostics.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::interface::{
    CasAdmittedFinalityMode, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
    CasDeclarationError, CasOperationDeclaration, CasOperationDeclarationConstructorParams,
    CasOperationDeclarationTryNewReturn, CasOperationKind, CasPrimaryExecutionScopeProfile,
    CasPrimaryFinalityProfile, CasValidOperationDeclarationParams,
};
use super::interface_error::RefusalCapabilities;

fn execution_scopes_for_profile(
    profile: CasPrimaryExecutionScopeProfile,
) -> BTreeSet<ExecutionIdempotencyScopeKind> {
    match profile {
        CasPrimaryExecutionScopeProfile::StageExecutionOnly => {
            BTreeSet::from([ExecutionIdempotencyScopeKind::StageExecution])
        }
        CasPrimaryExecutionScopeProfile::InnerFamilyCallOnly => {
            BTreeSet::from([ExecutionIdempotencyScopeKind::InnerFamilyCall])
        }
        CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall => BTreeSet::from([
            ExecutionIdempotencyScopeKind::StageExecution,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ]),
    }
}

const fn refusal_capabilities_for_profile(
    profile: CasCompensableRefusalProfile,
) -> RefusalCapabilities {
    match profile {
        CasCompensableRefusalProfile::NoPostAdmissionRefusal => RefusalCapabilities {
            can_raise_post_admission_refusal: false,
            can_refuse_after_own_effect: false,
        },
        CasCompensableRefusalProfile::PreEffectRefusalOnly => RefusalCapabilities {
            can_raise_post_admission_refusal: true,
            can_refuse_after_own_effect: false,
        },
        CasCompensableRefusalProfile::MayRefuseAfterOwnEffect => RefusalCapabilities {
            can_raise_post_admission_refusal: true,
            can_refuse_after_own_effect: true,
        },
    }
}

impl CasOperationDeclaration {
    /// Infallibly constructs a valid [`CasOperationDeclaration`] from closed valid-by-construction parameters.
    #[must_use]
    pub fn from_valid(params: CasValidOperationDeclarationParams) -> Self {
        match params {
            CasValidOperationDeclarationParams::ReadOnly { operation, params } => Self {
                operation: operation.into_operation_kind(),
                performs_irreversible_effect: false,
                admitted_finality_modes: BTreeSet::new(),
                admitted_execution_scopes: BTreeSet::new(),
                crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                can_refuse_after_own_effect: false,
            },
            CasValidOperationDeclarationParams::PrimaryIrreversible { operation, params } => {
                let (admitted_finality_modes, capabilities) = match params.finality_profile {
                    CasPrimaryFinalityProfile::ResumableOnly {
                        can_raise_post_admission_refusal,
                    } => (
                        BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
                        RefusalCapabilities {
                            can_raise_post_admission_refusal,
                            can_refuse_after_own_effect: false,
                        },
                    ),
                    CasPrimaryFinalityProfile::CompensableOnly { refusal_profile } => (
                        BTreeSet::from([CasAdmittedFinalityMode::Compensable]),
                        refusal_capabilities_for_profile(refusal_profile),
                    ),
                    CasPrimaryFinalityProfile::CompensableAndResumable { refusal_profile } => (
                        BTreeSet::from([
                            CasAdmittedFinalityMode::Compensable,
                            CasAdmittedFinalityMode::Resumable,
                        ]),
                        refusal_capabilities_for_profile(refusal_profile),
                    ),
                };
                Self {
                    operation: operation.into_operation_kind(),
                    performs_irreversible_effect: true,
                    admitted_finality_modes,
                    admitted_execution_scopes: execution_scopes_for_profile(
                        params.execution_scope_profile,
                    ),
                    crash_repetition: params.crash_repetition,
                    can_raise_post_admission_refusal: capabilities.can_raise_post_admission_refusal,
                    can_refuse_after_own_effect: capabilities.can_refuse_after_own_effect,
                }
            }
            CasValidOperationDeclarationParams::Finalizer(params) => Self {
                operation: CasOperationKind::FinalizeCommit,
                performs_irreversible_effect: true,
                admitted_finality_modes: BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
                admitted_execution_scopes: BTreeSet::from([
                    ExecutionIdempotencyScopeKind::SagaFinalizer,
                ]),
                crash_repetition: params.crash_repetition,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                can_refuse_after_own_effect: false,
            },
            CasValidOperationDeclarationParams::Compensation(params) => Self {
                operation: CasOperationKind::CompensateCommit,
                performs_irreversible_effect: true,
                admitted_finality_modes: BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
                admitted_execution_scopes: BTreeSet::from([
                    ExecutionIdempotencyScopeKind::SagaCompensation,
                ]),
                crash_repetition: params.crash_repetition,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                can_refuse_after_own_effect: false,
            },
            CasValidOperationDeclarationParams::Eviction(params) => Self {
                operation: CasOperationKind::EnforceQuotaEviction,
                performs_irreversible_effect: true,
                admitted_finality_modes: BTreeSet::from([CasAdmittedFinalityMode::Resumable]),
                admitted_execution_scopes: execution_scopes_for_profile(
                    params.execution_scope_profile,
                ),
                crash_repetition: params.crash_repetition,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                can_refuse_after_own_effect: false,
            },
        }
    }

    /// Validates an unvalidated boundary operation declaration against per-kind finality, scope, and refusal invariants.
    pub fn try_new(
        params: CasOperationDeclarationConstructorParams,
    ) -> CasOperationDeclarationTryNewReturn {
        if !params.operation.performs_irreversible_effect() {
            let has_irreversible_metadata = params.performs_irreversible_effect
                || !params.admitted_finality_modes.is_empty()
                || !params.admitted_execution_scopes.is_empty()
                || params.crash_repetition
                    != CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
                || params.can_refuse_after_own_effect;
            if has_irreversible_metadata {
                return Err(
                    CasDeclarationError::ReadOnlyOperationDeclaresIrreversibleMetadata {
                        operation: params.operation,
                    },
                );
            }
            return Ok(Self {
                operation: params.operation,
                performs_irreversible_effect: false,
                admitted_finality_modes: params.admitted_finality_modes,
                admitted_execution_scopes: params.admitted_execution_scopes,
                crash_repetition: params.crash_repetition,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                can_refuse_after_own_effect: false,
            });
        }

        if !params.performs_irreversible_effect || params.admitted_finality_modes.is_empty() {
            return Err(
                CasDeclarationError::IrreversibleOperationMissingFinalityModes {
                    operation: params.operation,
                },
            );
        }
        if params.admitted_execution_scopes.is_empty() {
            return Err(
                CasDeclarationError::IrreversibleOperationMissingExecutionScopes {
                    operation: params.operation,
                },
            );
        }

        match params.operation {
            CasOperationKind::FinalizeCommit
            | CasOperationKind::CompensateCommit
            | CasOperationKind::EnforceQuotaEviction => {
                if params
                    .admitted_finality_modes
                    .contains(&CasAdmittedFinalityMode::Compensable)
                {
                    return Err(CasDeclarationError::InvalidOperationFinalityModes {
                        operation: params.operation,
                    });
                }
            }
            CasOperationKind::CommitArtifact
            | CasOperationKind::PinProject
            | CasOperationKind::UnpinProject
            | CasOperationKind::ServeHit
            | CasOperationKind::InspectCachePolicy => {}
        }

        let scopes_valid = match params.operation {
            CasOperationKind::FinalizeCommit => {
                params.admitted_execution_scopes.len() == 1
                    && params
                        .admitted_execution_scopes
                        .contains(&ExecutionIdempotencyScopeKind::SagaFinalizer)
            }
            CasOperationKind::CompensateCommit => {
                params.admitted_execution_scopes.len() == 1
                    && params
                        .admitted_execution_scopes
                        .contains(&ExecutionIdempotencyScopeKind::SagaCompensation)
            }
            CasOperationKind::CommitArtifact
            | CasOperationKind::PinProject
            | CasOperationKind::UnpinProject
            | CasOperationKind::EnforceQuotaEviction => {
                !params
                    .admitted_execution_scopes
                    .contains(&ExecutionIdempotencyScopeKind::SagaFinalizer)
                    && !params
                        .admitted_execution_scopes
                        .contains(&ExecutionIdempotencyScopeKind::SagaCompensation)
            }
            CasOperationKind::ServeHit | CasOperationKind::InspectCachePolicy => false,
        };
        if !scopes_valid {
            return Err(CasDeclarationError::InvalidOperationExecutionScopes {
                operation: params.operation,
            });
        }

        if params.can_refuse_after_own_effect
            && (!params.can_raise_post_admission_refusal
                || !params
                    .admitted_finality_modes
                    .contains(&CasAdmittedFinalityMode::Compensable))
        {
            return Err(
                CasDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                    operation: params.operation,
                },
            );
        }

        Ok(Self {
            operation: params.operation,
            performs_irreversible_effect: params.performs_irreversible_effect,
            admitted_finality_modes: params.admitted_finality_modes,
            admitted_execution_scopes: params.admitted_execution_scopes,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            can_refuse_after_own_effect: params.can_refuse_after_own_effect,
        })
    }

    /// Returns the declared [`CasOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> CasOperationKind {
        self.operation
    }

    /// Returns whether this operation performs durable mutations.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Borrows the ordered set of admitted [`CasAdmittedFinalityMode`] values.
    #[must_use]
    pub const fn admitted_finality_modes(&self) -> &BTreeSet<CasAdmittedFinalityMode> {
        &self.admitted_finality_modes
    }

    /// Borrows the ordered set of admitted [`ExecutionIdempotencyScopeKind`] values.
    #[must_use]
    pub const fn admitted_execution_scopes(&self) -> &BTreeSet<ExecutionIdempotencyScopeKind> {
        &self.admitted_execution_scopes
    }

    /// Returns the declared [`CasCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition(&self) -> CasCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Returns whether this operation may raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether this operation may refuse after its own durable effect.
    #[must_use]
    pub const fn can_refuse_after_own_effect(&self) -> bool {
        self.can_refuse_after_own_effect
    }
}

impl Display for CasDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(formatter, "secret wrapper failure: {inner}"),
            Self::IdempotencyPrimitive(inner) => {
                write!(formatter, "idempotency primitive failure: {inner}")
            }
            Self::UnknownBoundarySpelling { domain } => {
                write!(
                    formatter,
                    "unrecognized CAS boundary spelling in domain {}",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized CAS wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::NonPlaintextPublicCtMerkle512RootForm { actual_form } => write!(
                formatter,
                "plaintext CAS requires CtMerkle512_4kV1 PlaintextPublic root form, got role {} codec {}",
                actual_form.role().name(),
                actual_form.codec_kind().name()
            ),
            Self::AllZeroProjectPinId => {
                write!(formatter, "live-project pin identifier must be non-zero")
            }
            Self::ZeroQuotaByteCeiling => {
                write!(
                    formatter,
                    "bounded plaintext CAS quota ceiling must be positive"
                )
            }
            Self::ZeroMaxTarballByteLength => {
                write!(
                    formatter,
                    "declared per-tarball byte ceiling must be positive"
                )
            }
            Self::MaxTarballByteLengthExceedsCeiling {
                declared_bytes,
                max_bytes,
            } => write!(
                formatter,
                "declared per-tarball byte ceiling {declared_bytes} exceeds maximum {max_bytes}"
            ),
            Self::SecretSingleUseFormForbiddenInCas { actual_form } => write!(
                formatter,
                "secret single-use form {actual_form} is forbidden in plaintext CAS"
            ),
            Self::SingleUseByteLengthOutOfBounds {
                declared_byte_length,
                min_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "public single-use byte length {declared_byte_length} outside [{min_byte_length}, {max_byte_length}]"
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "CAS fingerprint caller context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::TranscriptLengthOverflow => {
                write!(
                    formatter,
                    "CAS fingerprint transcript length overflowed integer bounds"
                )
            }
            Self::ReadOnlyOperationDeclaresIrreversibleMetadata { operation } => write!(
                formatter,
                "read-only CAS operation {} must not declare irreversible metadata",
                operation.name()
            ),
            Self::IrreversibleOperationMissingFinalityModes { operation } => write!(
                formatter,
                "mutating CAS operation {} requires irreversible flag and non-empty finality modes",
                operation.name()
            ),
            Self::IrreversibleOperationMissingExecutionScopes { operation } => write!(
                formatter,
                "mutating CAS operation {} requires non-empty execution scopes",
                operation.name()
            ),
            Self::InvalidOperationFinalityModes { operation } => write!(
                formatter,
                "CAS operation {} admits Resumable finality only",
                operation.name()
            ),
            Self::InvalidOperationExecutionScopes { operation } => write!(
                formatter,
                "CAS operation {} declared disallowed execution idempotency scopes",
                operation.name()
            ),
            Self::PostEffectRefusalRequiresCompensableFinality { operation } => write!(
                formatter,
                "CAS operation {} post-effect refusal requires post-admission refusal and Compensable finality",
                operation.name()
            ),
            Self::InvalidOutputSlotCombination { operation } => write!(
                formatter,
                "CAS operation {} output slot combination or policy guarantees are invalid",
                operation.name()
            ),
            Self::InvalidOutputInheritanceSet { operation } => write!(
                formatter,
                "CAS operation {} output inheritance rules do not match canonical set",
                operation.name()
            ),
            Self::EmptyAcceptedRootForms => {
                write!(
                    formatter,
                    "CAS member declaration accepted_root_forms must be non-empty"
                )
            }
            Self::EmptyAcceptedPinForms => {
                write!(
                    formatter,
                    "CAS member declaration accepted_pin_forms must be non-empty"
                )
            }
            Self::EmptyAcceptedQuotaModes => {
                write!(
                    formatter,
                    "CAS member declaration accepted_quota_modes must be non-empty"
                )
            }
            Self::EmptyAcceptedEvictionForms => {
                write!(
                    formatter,
                    "CAS member declaration accepted_eviction_forms must be non-empty"
                )
            }
            Self::EmptyAcceptedCommitProvenanceKinds => write!(
                formatter,
                "CAS member declaration accepted_commit_provenance_kinds must be non-empty"
            ),
            Self::MissingAcceptedDeploymentIdForms => write!(
                formatter,
                "authorized ciphertext decryption provenance requires non-empty accepted_deployment_id_forms"
            ),
            Self::SymlinksNotPermittedOnCasMember => {
                write!(formatter, "plaintext CAS member must enforce zero symlinks")
            }
            Self::CiphertextStoreCouplingRefused => write!(
                formatter,
                "plaintext CAS member must isolate lifecycle and quota from seed-host ciphertext obligations"
            ),
            Self::RemoteOrAuthOnCasHitRefused => write!(
                formatter,
                "plaintext CAS local hit serving must require zero remote, chain, or authorization access"
            ),
            Self::NonPublicOutputSlotCustodyRefused { actual_mode } => write!(
                formatter,
                "plaintext CAS settlement outputs require public_multi_use custody, got {}",
                actual_mode.name()
            ),
            Self::MissingCohesiveOperation { missing_operation } => write!(
                formatter,
                "CAS member declaration omitted cohesive operation {}",
                missing_operation.name()
            ),
            Self::MismatchedOperationDeclarationKind {
                key_operation,
                declared_operation,
            } => write!(
                formatter,
                "CAS member declaration mapped {} to declaration for {}",
                key_operation.name(),
                declared_operation.name()
            ),
        }
    }
}

impl Error for CasDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::UnknownBoundarySpelling { .. }
            | Self::UnknownWireCode { .. }
            | Self::NonPlaintextPublicCtMerkle512RootForm { .. }
            | Self::AllZeroProjectPinId
            | Self::ZeroQuotaByteCeiling
            | Self::ZeroMaxTarballByteLength
            | Self::MaxTarballByteLengthExceedsCeiling { .. }
            | Self::SecretSingleUseFormForbiddenInCas { .. }
            | Self::SingleUseByteLengthOutOfBounds { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::TranscriptLengthOverflow
            | Self::ReadOnlyOperationDeclaresIrreversibleMetadata { .. }
            | Self::IrreversibleOperationMissingFinalityModes { .. }
            | Self::IrreversibleOperationMissingExecutionScopes { .. }
            | Self::InvalidOperationFinalityModes { .. }
            | Self::InvalidOperationExecutionScopes { .. }
            | Self::PostEffectRefusalRequiresCompensableFinality { .. }
            | Self::InvalidOutputSlotCombination { .. }
            | Self::InvalidOutputInheritanceSet { .. }
            | Self::EmptyAcceptedRootForms
            | Self::EmptyAcceptedPinForms
            | Self::EmptyAcceptedQuotaModes
            | Self::EmptyAcceptedEvictionForms
            | Self::EmptyAcceptedCommitProvenanceKinds
            | Self::MissingAcceptedDeploymentIdForms
            | Self::SymlinksNotPermittedOnCasMember
            | Self::CiphertextStoreCouplingRefused
            | Self::RemoteOrAuthOnCasHitRefused
            | Self::NonPublicOutputSlotCustodyRefused { .. }
            | Self::MissingCohesiveOperation { .. }
            | Self::MismatchedOperationDeclarationKind { .. } => None,
        }
    }
}
