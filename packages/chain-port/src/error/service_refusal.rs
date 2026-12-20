//! Pre-fold [`ServiceDeclarationFailureDetail`], validated endpoint/quorum proof values, and standalone [`ServiceDeclarationRefusal`] constructors, opaque-source downcasting, outer equality, and secret-free diagnostics for [`super`].

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{MIN_QUORUM_ENDPOINT_COUNT, REQUIRED_QUORUM_AGREEMENT_COUNT};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainErrorInvariantViolation, ChainSafeRecoveryAction, ServiceDeclarationFailureKind,
};
use super::interface_service::{
    ServiceDeclarationFailureDetail, ServiceDeclarationRefusal,
    ServiceDeclarationRefusalConstructorParams, ServiceDeclarationRefusalTryNewReturn,
    ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, ValidUnreachableEndpointsParams,
    VerifiedQuorumReadinessDeficit, VerifiedQuorumReadinessDeficitConstructorParams,
    VerifiedQuorumReadinessDeficitTryNewReturn, VerifiedUnreachableEndpoints,
    VerifiedUnreachableEndpointsConstructorParams, VerifiedUnreachableEndpointsTryNewReturn,
    ZeroAgreeingQuorumReadinessParams,
};

const fn chain_from_principal_form(form: PrincipalIdFormDescriptor) -> ChainIdentifier {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => ChainIdentifier::Base,
        PrincipalIdFormDescriptor::ProtocolBytes64 => ChainIdentifier::ChainPq,
    }
}

impl ServiceDeclarationFailureDetail {
    /// Projects the closed [`ServiceDeclarationFailureKind`] classifying `self`.
    #[must_use]
    pub const fn failure_kind(&self) -> ServiceDeclarationFailureKind {
        match self {
            Self::EndpointUnreachable { .. } => ServiceDeclarationFailureKind::EndpointUnreachable,
            Self::TlsProfileRejected { .. } => ServiceDeclarationFailureKind::TlsProfileRejected,
            Self::ChainIdMismatch { .. } => ServiceDeclarationFailureKind::ChainIdMismatch,
            Self::ContractBindingInvalid { .. } => {
                ServiceDeclarationFailureKind::ContractBindingInvalid
            }
            Self::CapabilityPolicyViolation { .. } => {
                ServiceDeclarationFailureKind::CapabilityPolicyViolation
            }
            Self::QuorumReadinessInsufficient { .. } => {
                ServiceDeclarationFailureKind::QuorumReadinessInsufficient
            }
            Self::DeclarationInvariantRejected { .. } => {
                ServiceDeclarationFailureKind::DeclarationInvariantRejected
            }
        }
    }

    /// Projects the actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`IC-05`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> ChainSafeRecoveryAction {
        self.failure_kind().recovery_action()
    }
}

impl VerifiedUnreachableEndpoints {
    /// Validates `configured_endpoint_count >= 1` and `reachable_endpoint_count <= configured_endpoint_count` (`IC-05`).
    pub fn try_new(
        params: VerifiedUnreachableEndpointsConstructorParams,
    ) -> VerifiedUnreachableEndpointsTryNewReturn {
        if params.configured_endpoint_count == 0
            || params.reachable_endpoint_count > params.configured_endpoint_count
        {
            return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
        }
        Ok(Self {
            configured_endpoint_count: params.configured_endpoint_count,
            reachable_endpoint_count: params.reachable_endpoint_count,
        })
    }

    /// Infallibly constructs a zero-reachable endpoint count witness from a nonzero configured count.
    #[must_use]
    pub const fn from_valid(params: ValidUnreachableEndpointsParams) -> Self {
        Self {
            configured_endpoint_count: params.configured_endpoint_count.get(),
            reachable_endpoint_count: 0_u8,
        }
    }

    /// Configured endpoint count.
    #[must_use]
    pub const fn configured_endpoint_count(&self) -> u8 {
        self.configured_endpoint_count
    }

    /// Reachable endpoint count during pre-fold discovery.
    #[must_use]
    pub const fn reachable_endpoint_count(&self) -> u8 {
        self.reachable_endpoint_count
    }
}

impl VerifiedQuorumReadinessDeficit {
    /// Validates failing pre-fold `2`-of-`3` quorum readiness counts (`IC-05`).
    pub fn try_new(
        params: VerifiedQuorumReadinessDeficitConstructorParams,
    ) -> VerifiedQuorumReadinessDeficitTryNewReturn {
        if params.required_endpoint_count < REQUIRED_QUORUM_AGREEMENT_COUNT
            || params.agreeing_endpoint_count > params.configured_endpoint_count
            || (params.configured_endpoint_count >= MIN_QUORUM_ENDPOINT_COUNT
                && params.agreeing_endpoint_count >= params.required_endpoint_count)
        {
            return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
        }
        Ok(Self {
            configured_endpoint_count: params.configured_endpoint_count,
            agreeing_endpoint_count: params.agreeing_endpoint_count,
            required_endpoint_count: params.required_endpoint_count,
        })
    }

    /// Infallibly constructs a zero-agreeing quorum readiness deficit with `required_endpoint_count = REQUIRED_QUORUM_AGREEMENT_COUNT`.
    #[must_use]
    pub const fn from_valid(params: ZeroAgreeingQuorumReadinessParams) -> Self {
        Self {
            configured_endpoint_count: params.configured_endpoint_count,
            agreeing_endpoint_count: 0_u8,
            required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT,
        }
    }

    /// Configured endpoint count.
    #[must_use]
    pub const fn configured_endpoint_count(&self) -> u8 {
        self.configured_endpoint_count
    }

    /// Agreeing endpoint count observed during pre-fold readiness check.
    #[must_use]
    pub const fn agreeing_endpoint_count(&self) -> u8 {
        self.agreeing_endpoint_count
    }

    /// Required agreeing endpoint floor (`>= REQUIRED_QUORUM_AGREEMENT_COUNT`).
    #[must_use]
    pub const fn required_endpoint_count(&self) -> u8 {
        self.required_endpoint_count
    }
}

impl ServiceDeclarationRefusal {
    /// Validates pre-fold service-declaration refusal invariants across `Base` and `Chain_PQ` (`IC-05`).
    pub fn try_new(
        params: ServiceDeclarationRefusalConstructorParams,
    ) -> ServiceDeclarationRefusalTryNewReturn {
        match &params.failure_detail {
            ServiceDeclarationFailureDetail::EndpointUnreachable {
                configured_endpoint_count,
                reachable_endpoint_count,
            } => {
                let _ = VerifiedUnreachableEndpoints::try_new(
                    VerifiedUnreachableEndpointsConstructorParams {
                        configured_endpoint_count: *configured_endpoint_count,
                        reachable_endpoint_count: *reachable_endpoint_count,
                    },
                )?;
            }
            ServiceDeclarationFailureDetail::TlsProfileRejected { .. }
            | ServiceDeclarationFailureDetail::DeclarationInvariantRejected { .. } => {}
            ServiceDeclarationFailureDetail::ChainIdMismatch { expected_chain, .. } => {
                if *expected_chain != params.chain_identifier {
                    return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
                }
            }
            ServiceDeclarationFailureDetail::ContractBindingInvalid {
                principal_form,
                contract_principal,
            } => {
                if *principal_form != params.chain_identifier.principal_form() {
                    return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
                }
                if let Some(principal) = contract_principal
                    && principal.form_descriptor() != *principal_form
                {
                    return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
                }
            }
            ServiceDeclarationFailureDetail::CapabilityPolicyViolation { release_form, .. } => {
                if let (
                    ChainIdentifier::Base,
                    Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                ) = (params.chain_identifier, *release_form)
                {
                    return Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid);
                }
            }
            ServiceDeclarationFailureDetail::QuorumReadinessInsufficient {
                configured_endpoint_count,
                agreeing_endpoint_count,
                required_endpoint_count,
            } => {
                let _ = VerifiedQuorumReadinessDeficit::try_new(
                    VerifiedQuorumReadinessDeficitConstructorParams {
                        configured_endpoint_count: *configured_endpoint_count,
                        agreeing_endpoint_count: *agreeing_endpoint_count,
                        required_endpoint_count: *required_endpoint_count,
                    },
                )?;
            }
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            failure_detail: params.failure_detail,
            member_source: params.member_source,
        })
    }

    /// Infallibly constructs [`ServiceDeclarationRefusal`] from compile-time-valid [`ValidServiceDeclarationRefusalParams`] with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ValidServiceDeclarationRefusalParams) -> Self {
        let (chain_identifier, failure_detail) = match params.failure {
            ValidServiceDeclarationFailure::EndpointUnreachable {
                chain_identifier,
                counts,
            } => (
                chain_identifier,
                ServiceDeclarationFailureDetail::EndpointUnreachable {
                    configured_endpoint_count: counts.configured_endpoint_count,
                    reachable_endpoint_count: counts.reachable_endpoint_count,
                },
            ),
            ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier,
                expected_profile_form,
            } => (
                chain_identifier,
                ServiceDeclarationFailureDetail::TlsProfileRejected {
                    expected_profile_form,
                },
            ),
            ValidServiceDeclarationFailure::ChainIdMismatch {
                expected_chain,
                observed_chain_id,
            } => (
                expected_chain,
                ServiceDeclarationFailureDetail::ChainIdMismatch {
                    expected_chain,
                    observed_chain_id,
                },
            ),
            ValidServiceDeclarationFailure::ContractBindingInvalid(binding) => match binding {
                ValidInvalidContractBinding::UnconfiguredSlot { chain_identifier } => (
                    chain_identifier,
                    ServiceDeclarationFailureDetail::ContractBindingInvalid {
                        principal_form: chain_identifier.principal_form(),
                        contract_principal: None,
                    },
                ),
                ValidInvalidContractBinding::RejectedPrincipal { contract_principal } => {
                    let principal_form = contract_principal.form_descriptor();
                    (
                        chain_from_principal_form(principal_form),
                        ServiceDeclarationFailureDetail::ContractBindingInvalid {
                            principal_form,
                            contract_principal: Some(contract_principal),
                        },
                    )
                }
            },
            ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                release_form,
                hash_card_form,
                declaration_error,
            } => (
                ChainIdentifier::Base,
                ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                    release_form: release_form
                        .map(super::interface::BaseAdmittedReleaseForm::into_release_form),
                    hash_card_form,
                    declaration_error,
                },
            ),
            ValidServiceDeclarationFailure::ChainPqCapabilityPolicy {
                release_form,
                hash_card_form,
                declaration_error,
            } => (
                ChainIdentifier::ChainPq,
                ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                    release_form,
                    hash_card_form,
                    declaration_error,
                },
            ),
            ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
                chain_identifier,
                deficit,
            } => (
                chain_identifier,
                ServiceDeclarationFailureDetail::QuorumReadinessInsufficient {
                    configured_endpoint_count: deficit.configured_endpoint_count,
                    agreeing_endpoint_count: deficit.agreeing_endpoint_count,
                    required_endpoint_count: deficit.required_endpoint_count,
                },
            ),
            ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                chain_identifier,
                declaration_error,
            } => (
                chain_identifier,
                ServiceDeclarationFailureDetail::DeclarationInvariantRejected { declaration_error },
            ),
        };
        Self {
            chain_identifier,
            failure_detail,
            member_source: params.member_source,
        }
    }

    /// Target chain member (`Base` or `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Validated pre-fold refusal detail.
    #[must_use]
    pub const fn failure_detail(&self) -> &ServiceDeclarationFailureDetail {
        &self.failure_detail
    }

    /// Closed [`ServiceDeclarationFailureKind`] classifying `self`.
    #[must_use]
    pub const fn failure_kind(&self) -> ServiceDeclarationFailureKind {
        self.failure_detail.failure_kind()
    }

    /// Actionable, bypass-free [`ChainSafeRecoveryAction`] for `self` (`IC-05`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> ChainSafeRecoveryAction {
        self.failure_detail.recovery_action()
    }

    /// Borrows the uniquely owned opaque concrete/adapter reader error when present.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.member_source.as_deref()
    }

    /// Recovers a concrete adapter reader error by reference when `member_source` holds runtime type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.member_source
            .as_deref()
            .and_then(|source| source.downcast_ref::<E>())
    }
}

impl PartialEq for ServiceDeclarationRefusal {
    fn eq(&self, other: &Self) -> bool {
        self.chain_identifier == other.chain_identifier
            && self.failure_detail == other.failure_detail
    }
}

impl Eq for ServiceDeclarationRefusal {}

impl std::fmt::Debug for ServiceDeclarationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceDeclarationRefusal")
            .field("chain_identifier", &self.chain_identifier)
            .field("failure_kind", &self.failure_kind())
            .field("recovery_action", &self.recovery_action())
            .field("failure_detail", &self.failure_detail)
            .field("has_member_source", &self.member_source.is_some())
            .finish()
    }
}

impl std::fmt::Display for ServiceDeclarationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "chain service declaration refused on `{}` (`{}`): recovery=`{}`",
            self.chain_identifier.name(),
            self.failure_kind().name(),
            self.recovery_action().name(),
        )
    }
}

impl std::error::Error for ServiceDeclarationRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(source) = self.member_source.as_deref() {
            return Some(source);
        }
        match &self.failure_detail {
            ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                declaration_error: Some(err),
                ..
            }
            | ServiceDeclarationFailureDetail::DeclarationInvariantRejected {
                declaration_error: err,
            } => Some(err),
            ServiceDeclarationFailureDetail::EndpointUnreachable { .. }
            | ServiceDeclarationFailureDetail::TlsProfileRejected { .. }
            | ServiceDeclarationFailureDetail::ChainIdMismatch { .. }
            | ServiceDeclarationFailureDetail::ContractBindingInvalid { .. }
            | ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                declaration_error: None,
                ..
            }
            | ServiceDeclarationFailureDetail::QuorumReadinessInsufficient { .. } => None,
        }
    }
}
