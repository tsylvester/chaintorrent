//! Public pre-fold [`ServiceDeclarationFailureDetail`], validated pre-fold endpoint/quorum proof values, infallible [`ValidServiceDeclarationFailure`], and standalone [`ServiceDeclarationRefusal`] for [`super`].

use std::num::NonZeroU8;

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::ChainDeclarationError;
use crate::ledger_views::ChainIdentifier;

use super::interface::{BaseAdmittedReleaseForm, ChainErrorInvariantViolation};

/// Uniquely owned thread-safe opaque concrete/adapter member error source (`Send + Sync + 'static`, zero `Arc`/`Rc`).
pub type OpaqueChainMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed pre-fold service-declaration refusal payload paired with [`super::ServiceDeclarationFailureKind`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceDeclarationFailureDetail {
    /// Configured endpoints could not be reached during pre-fold read.
    EndpointUnreachable {
        /// Total configured independent endpoints (`>= 1`).
        configured_endpoint_count: u8,
        /// Endpoints reached before refusal (`<= configured_endpoint_count`).
        reachable_endpoint_count: u8,
    },
    /// Endpoint TLS 1.3 profile failed mandatory `0-RTT`-rejecting profile verification.
    TlsProfileRejected {
        /// Required TLS 1.3 profile form descriptor.
        expected_profile_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Remote chain ID disagreed with the expected chain member.
    ChainIdMismatch {
        /// Expected chain member (`Base` or `ChainPq`).
        expected_chain: ChainIdentifier,
        /// Observed numeric chain ID when readable.
        observed_chain_id: Option<u64>,
    },
    /// Registry or adapter-registry contract principal binding was missing or width-mismatched.
    ContractBindingInvalid {
        /// Required chain-matched principal form (`EvmBytes20` on `Base`, `ProtocolBytes64` on `ChainPq`).
        principal_form: PrincipalIdFormDescriptor,
        /// Rejected contract principal when present.
        contract_principal: Option<PrincipalId>,
    },
    /// Remote chain service violated declared release, hash-card, or capability policy.
    CapabilityPolicyViolation {
        /// Offending release compatibility set form when applicable.
        release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
        /// Offending deployment hash-card form when applicable.
        hash_card_form: Option<DeploymentHashCardFormDescriptor>,
        /// Underlying declaration error when applicable.
        declaration_error: Option<ChainDeclarationError>,
    },
    /// Pre-fold endpoint quorum readiness fell below `2`-of-`3` requirements.
    QuorumReadinessInsufficient {
        /// Configured endpoint count.
        configured_endpoint_count: u8,
        /// Agreeing endpoint count (`<= configured_endpoint_count`).
        agreeing_endpoint_count: u8,
        /// Required agreeing endpoint count (`>= REQUIRED_QUORUM_AGREEMENT_COUNT`).
        required_endpoint_count: u8,
    },
    /// Constructed service declaration violated a [`ChainDeclarationError`] invariant.
    DeclarationInvariantRejected {
        /// Underlying declaration error.
        declaration_error: ChainDeclarationError,
    },
}

/// Closed contract-binding target making principal-width mismatches unrepresentable in [`ValidServiceDeclarationFailure::ContractBindingInvalid`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidInvalidContractBinding {
    /// Required contract binding slot was unconfigured on `chain_identifier`.
    UnconfiguredSlot {
        /// Target chain member fixing `principal_form`.
        chain_identifier: ChainIdentifier,
    },
    /// Configured `contract_principal` failed binding verification (its `form_descriptor()` fixes `chain_identifier`).
    RejectedPrincipal {
        /// Rejected contract principal whose width determines `chain_identifier` and `principal_form`.
        contract_principal: PrincipalId,
    },
}

/// Boundary constructor parameters for [`VerifiedUnreachableEndpoints::try_new`] (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedUnreachableEndpointsConstructorParams {
    /// Total configured endpoints (`>= 1`).
    pub configured_endpoint_count: u8,
    /// Reachable endpoints (`<= configured_endpoint_count`).
    pub reachable_endpoint_count: u8,
}

/// Two-arm boundary constructor return type for [`VerifiedUnreachableEndpoints::try_new`].
pub type VerifiedUnreachableEndpointsTryNewReturn =
    Result<VerifiedUnreachableEndpoints, ChainErrorInvariantViolation>;

/// Infallible parameters constructing a zero-reachable [`VerifiedUnreachableEndpoints`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidUnreachableEndpointsParams {
    /// Nonzero configured endpoint count mapped with `reachable_endpoint_count: 0_u8`.
    pub configured_endpoint_count: NonZeroU8,
}

/// Validated pre-fold endpoint reachability counts (`configured >= 1`, `reachable <= configured`, `IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedUnreachableEndpoints {
    pub(super) configured_endpoint_count: u8,
    pub(super) reachable_endpoint_count: u8,
}

/// Boundary constructor parameters for [`VerifiedQuorumReadinessDeficit::try_new`] (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedQuorumReadinessDeficitConstructorParams {
    /// Configured endpoint count.
    pub configured_endpoint_count: u8,
    /// Agreeing endpoint count (`<= configured_endpoint_count`).
    pub agreeing_endpoint_count: u8,
    /// Required agreeing endpoint count (`>= REQUIRED_QUORUM_AGREEMENT_COUNT`).
    pub required_endpoint_count: u8,
}

/// Two-arm boundary constructor return type for [`VerifiedQuorumReadinessDeficit::try_new`].
pub type VerifiedQuorumReadinessDeficitTryNewReturn =
    Result<VerifiedQuorumReadinessDeficit, ChainErrorInvariantViolation>;

/// Infallible parameters constructing a zero-agreeing [`VerifiedQuorumReadinessDeficit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZeroAgreeingQuorumReadinessParams {
    /// Configured endpoint count mapped with `agreeing_endpoint_count: 0_u8` and `required_endpoint_count: REQUIRED_QUORUM_AGREEMENT_COUNT`.
    pub configured_endpoint_count: u8,
}

/// Validated pre-fold quorum readiness deficit (`required >= 2`, `agreeing <= configured`, failing `>= 3` configured and `>= required` agreeing, `IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedQuorumReadinessDeficit {
    pub(super) configured_endpoint_count: u8,
    pub(super) agreeing_endpoint_count: u8,
    pub(super) required_endpoint_count: u8,
}

/// Closed compile-time-valid pre-fold failure sum reaching every valid [`ServiceDeclarationRefusal`] state without runtime checks (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidServiceDeclarationFailure {
    /// Validated pre-fold endpoint reachability failure.
    EndpointUnreachable {
        /// Target chain member.
        chain_identifier: ChainIdentifier,
        /// Validated endpoint counts.
        counts: VerifiedUnreachableEndpoints,
    },
    /// Pre-fold TLS 1.3 profile refusal.
    TlsProfileRejected {
        /// Target chain member.
        chain_identifier: ChainIdentifier,
        /// Required TLS 1.3 profile descriptor.
        expected_profile_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Pre-fold remote chain ID mismatch.
    ChainIdMismatch {
        /// Expected chain member (fixes `chain_identifier`).
        expected_chain: ChainIdentifier,
        /// Observed remote chain ID when readable.
        observed_chain_id: Option<u64>,
    },
    /// Pre-fold contract principal binding refusal.
    ContractBindingInvalid(ValidInvalidContractBinding),
    /// Stage-1 `Base` capability policy violation (`PostQuantumOnly` release sets unrepresentable).
    BaseCapabilityPolicy {
        /// Optional `Base`-admitted release compatibility set form.
        release_form: Option<BaseAdmittedReleaseForm>,
        /// Optional deployment hash-card form.
        hash_card_form: Option<DeploymentHashCardFormDescriptor>,
        /// Optional underlying declaration error.
        declaration_error: Option<ChainDeclarationError>,
    },
    /// Stage-2 `Chain_PQ` capability policy violation.
    ChainPqCapabilityPolicy {
        /// Optional release compatibility set form.
        release_form: Option<ReleaseCompatibilitySetFormDescriptor>,
        /// Optional deployment hash-card form.
        hash_card_form: Option<DeploymentHashCardFormDescriptor>,
        /// Optional underlying declaration error.
        declaration_error: Option<ChainDeclarationError>,
    },
    /// Validated pre-fold quorum readiness deficit.
    QuorumReadinessInsufficient {
        /// Target chain member.
        chain_identifier: ChainIdentifier,
        /// Validated quorum readiness deficit.
        deficit: VerifiedQuorumReadinessDeficit,
    },
    /// Pre-fold declaration invariant rejection.
    DeclarationInvariantRejected {
        /// Target chain member.
        chain_identifier: ChainIdentifier,
        /// Underlying declaration error.
        declaration_error: ChainDeclarationError,
    },
}

/// Boundary constructor parameters for [`ServiceDeclarationRefusal::try_new`] (`IC-05`).
#[derive(Debug)]
pub struct ServiceDeclarationRefusalConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Candidate pre-fold service-declaration refusal detail.
    pub failure_detail: ServiceDeclarationFailureDetail,
    /// Optional uniquely owned opaque concrete/adapter reader error (`Send + Sync + 'static`).
    pub member_source: Option<OpaqueChainMemberSource>,
}

/// Pre-validated parameters consumed by infallible [`ServiceDeclarationRefusal::from_valid`] (`IC-05`).
#[derive(Debug)]
pub struct ValidServiceDeclarationRefusalParams {
    /// Compile-time-valid pre-fold failure arm.
    pub failure: ValidServiceDeclarationFailure,
    /// Optional uniquely owned opaque concrete/adapter reader error (`Send + Sync + 'static`).
    pub member_source: Option<OpaqueChainMemberSource>,
}

/// Two-arm boundary constructor return type for [`ServiceDeclarationRefusal::try_new`].
pub type ServiceDeclarationRefusalTryNewReturn =
    Result<ServiceDeclarationRefusal, ChainErrorInvariantViolation>;

/// Distinct pre-fold service-declaration refusal carrying zero side effects and zero `From` conversions to or from [`super::ChainError`] (`IC-05`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-04, BRANCH-SERVICE-DECLARATION-REFUSAL-TRY-NEW-AND-ACCESSORS, BRANCH-SERVICE-DECLARATION-REFUSAL-OPAQUE-SOURCE-AND-EQUALITY
/// // Contract: ServiceDeclarationRefusal::from_valid constructs a pre-fold refusal with safe recovery guidance and compares outer fields ignoring opaque member_source.
/// // Arrange: ValidServiceDeclarationFailure::TlsProfileRejected for Base with PinnedMlDsa87Channel, once without and once with a boxed std::io::Error.
/// // Act: construct both refusals via from_valid, inspect failure_kind and recovery_action, downcast the opaque source, and compare equality.
/// // Assert: failure_kind is TlsProfileRejected, recovery_action is InspectPlanAndAdapterSelection, downcast recovers io::Error, and both refusals compare equal.
/// use chain_port::error::{
///     ChainSafeRecoveryAction, ServiceDeclarationFailureKind, ServiceDeclarationRefusal,
///     ValidServiceDeclarationFailure, ValidServiceDeclarationRefusalParams,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
///
/// // Arrange
/// let without_source = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
///     failure: ValidServiceDeclarationFailure::TlsProfileRejected {
///         chain_identifier: ChainIdentifier::Base,
///         expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     },
///     member_source: None,
/// });
/// let with_source = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
///     failure: ValidServiceDeclarationFailure::TlsProfileRejected {
///         chain_identifier: ChainIdentifier::Base,
///         expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     },
///     member_source: Some(Box::new(std::io::Error::other("tls profile rejected"))),
/// });
///
/// // Act
/// let recovered = with_source.downcast_member_source_ref::<std::io::Error>();
///
/// // Assert
/// assert_eq!(without_source.failure_kind(), ServiceDeclarationFailureKind::TlsProfileRejected);
/// assert_eq!(
///     without_source.recovery_action(),
///     ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
/// );
/// assert!(recovered.is_some());
/// assert_eq!(without_source, with_source);
/// ```
pub struct ServiceDeclarationRefusal {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) failure_detail: ServiceDeclarationFailureDetail,
    pub(super) member_source: Option<OpaqueChainMemberSource>,
}
