//! Uniquely owned, thread-safe, move-only, secret-free [`TransportPortContractViolation`] error surface for [`super`].

use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::acceptance::TransportCompositionRefusal;
use crate::call::TransportContractViolation;
use crate::declaration::{
    TransportDeclarationError, TransportIdentifier, TransportStagePlanParams,
    TransportVerifiedOutputForm,
};
use crate::error::{TransportDisposition, TransportError, TransportResumableWindowProgress};

use super::interface::{TransportPortContractPhase, TransportSubstituteDomain};

/// Uniquely owned, thread-safe, move-only, secret-free port-contract violation error preserving intact cause chains (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, EC-02@v2, BRANCH-PORT-VIOLATION-DISPLAY-SECRET-FREE, BRANCH-PORT-VIOLATION-SOURCE-DELEGATE, BRANCH-PORT-VIOLATION-SOURCE-LOCAL
/// // Contract: TransportPortContractViolation formats secret-free canonical diagnostics via Display, returns None from Error::source on local variants, and exposes wrapped TransportError causes unchanged for member-source downcasting.
/// // Arrange: a local ZeroSamplesPerFormConfigured violation and a PortOperationFailed violation wrapping a TransportError over SyntheticTransportMemberError.
/// // Act: format both violations through Display, query Error::source, and downcast TransportError and SyntheticTransportMemberError.
/// // Assert: local Display names "rqbit" with None source, and delegating Display surfaces the phase and wrapped error while Error::source recovers the exact SyntheticTransportMemberError.
/// use std::error::Error;
/// use transport_port::declaration::{
///     TransportIdentifier, TransportStagePlanParamsOverrides, build_transport_stage_plan_params,
/// };
/// use transport_port::error::{
///     SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportError,
///     TransportMemberSourceErrorParamsOverrides, build_synthetic_transport_member_error,
///     build_transport_member_source_error_params,
/// };
/// use transport_port::port_substitute::{
///     TransportPortContractPhase, TransportPortContractViolation,
/// };
///
/// // Arrange
/// let local = TransportPortContractViolation::ZeroSamplesPerFormConfigured {
///     identifier: TransportIdentifier::Rqbit,
/// };
/// let synthetic = build_synthetic_transport_member_error(
///     SyntheticTransportMemberErrorOverrides {
///         label: Some("peer_socket_reset"),
///         detail_code: Some(4_201),
///     },
/// );
/// let transport_err = TransportError::from_member_source(
///     build_transport_member_source_error_params(TransportMemberSourceErrorParamsOverrides {
///         source: Some(Box::new(synthetic.clone())),
///         ..Default::default()
///     }),
/// );
/// let plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
/// let delegated = TransportPortContractViolation::PortOperationFailed {
///     phase: TransportPortContractPhase::InterruptionAndMissingWindowResume,
///     stage_plan_params: Box::new(plan),
///     error: Box::new(transport_err),
/// };
///
/// // Act
/// let local_text = format!("{local}");
/// let delegated_text = format!("{delegated}");
/// let recovered_transport = delegated
///     .source()
///     .and_then(|cause| cause.downcast_ref::<TransportError>());
/// let recovered_member = recovered_transport.and_then(|err| {
///     err.downcast_member_source_ref::<SyntheticTransportMemberError>()
/// });
///
/// // Assert
/// assert!(local_text.contains("rqbit"));
/// assert!(local.source().is_none());
/// assert!(delegated_text.contains("interruption_and_missing_window_resume"));
/// assert!(delegated_text.contains("peer_socket_reset"));
/// assert_eq!(recovered_member, Some(&synthetic));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum TransportPortContractViolation {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed substitute identifier domain rejecting `unrecognized_name`.
        domain: TransportSubstituteDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed substitute identifier domain rejecting `wire_code`.
        domain: TransportSubstituteDomain,
        /// Unrecognized `u8` wire code (`0_u8` or out of range).
        wire_code: u8,
    },
    /// `params.declaration.identifier()` disagreed with `params.identifier`.
    DeclarationIdentifierMismatch {
        /// Expected [`TransportIdentifier`] supplied on runner parameters.
        expected_identifier: TransportIdentifier,
        /// Declared [`TransportIdentifier`] reported by `params.declaration`.
        declared_identifier: TransportIdentifier,
    },
    /// `params.sample_params.samples_per_form` was configured as `0`.
    ZeroSamplesPerFormConfigured {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
    },
    /// `params.identifier` was absent from `deps.call_deps.members`.
    SubjectMemberMissingFromCallDeps {
        /// Missing [`TransportIdentifier`] key.
        identifier: TransportIdentifier,
    },
    /// `params.narrowed_holder_scope` excluded zero stage configurations admitted by `params.declaration`.
    NarrowedHolderScopeDoesNotRestrictDeclaration {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
    },
    /// `(params.declaration, params.holder_scope)` admitted zero network (`AcquireVerifiedPieces` and `StageVerifiedObjectForSeeding`) stage configurations.
    NoNetworkFormAdmittedForPortVerification {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
    },
    /// Underlying [`crate::call::run_transport_producer_contract`] or [`crate::call::run_transport_consumer_contract`] reported a violation.
    ProducerOrConsumerContract(Box<TransportContractViolation>),
    /// [`crate::acceptance::accept_transport_composition`] rejected an admitted port-contract stage configuration.
    AcceptanceRejectedAdmittedPortForm {
        /// Port-contract phase where composition acceptance failed.
        phase: TransportPortContractPhase,
        /// Admitted stage plan parameters rejected by acceptance.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Intact [`TransportCompositionRefusal`] cause.
        refusal: Box<TransportCompositionRefusal>,
    },
    /// Expected-valid port or family-call invocation returned `Err(TransportError)`.
    PortOperationFailed {
        /// Port-contract phase where the operation failed.
        phase: TransportPortContractPhase,
        /// Stage plan parameters of the failed operation.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Intact move-only [`TransportError`] preserving opaque member source downcasting.
        error: Box<TransportError>,
    },
    /// Emitted port output or synthesized test fixture failed receipt or relational request validation.
    PortOutputValidationFailed {
        /// Port-contract phase where validation failed.
        phase: TransportPortContractPhase,
        /// Intact [`TransportDeclarationError`] cause.
        error: Box<TransportDeclarationError>,
    },
    /// Repeat `TranslateRootToLocator` calls for one authenticated `SwarmObjectTarget` emitted differing [`SwarmLocatorProduct`] values.
    NonDeterministicRootToLocatorTranslation {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// First emitted [`SwarmLocatorProduct`].
        initial_locator: Box<SwarmLocatorProduct>,
        /// Divergent second [`SwarmLocatorProduct`].
        repeated_locator: Box<SwarmLocatorProduct>,
    },
    /// Multi-homed compatible locators bound to one `bytes64`-root-keyed object yielded divergent `MerkleRoot` or verified piece bytes (`SW-01`, `EC-02`).
    MultiHomedObjectDivergence {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Expected authenticated `bytes64` [`MerkleRoot`].
        expected_root: Box<MerkleRoot>,
        /// Divergent observed [`MerkleRoot`].
        actual_root: Box<MerkleRoot>,
    },
    /// Incremental multi-window `StageVerifiedObjectForSeeding` reported inconsistent `staged_piece_count` or `complete_object_staged`.
    IncrementalStagingProgressInconsistent {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Expected cumulative staged piece count.
        expected_staged_count: u64,
        /// Actual `staged_piece_count` reported by the port.
        actual_staged_count: u64,
        /// Actual `complete_object_staged` flag reported by the port.
        complete_object_staged: bool,
    },
    /// Sequential `MissingPieces` acquisition window reported an invalid `remaining_unfetched_piece_count`.
    IncrementalAcquisitionRemainingCountInvalid {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Expected remaining unfetched piece count after the window.
        expected_remaining: u64,
        /// Actual `remaining_unfetched_piece_count` reported by the port.
        actual_remaining: u64,
    },
    /// A probe requiring a port refusal or interruption unexpectedly returned `Ok`.
    ExpectedPortRefusalAccepted {
        /// Port-contract phase expecting refusal or interruption.
        phase: TransportPortContractPhase,
        /// Stage plan parameters under which the unexpected `Ok` occurred.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Emitted [`TransportVerifiedOutputForm`] returned by the port.
        output_form: TransportVerifiedOutputForm,
    },
    /// A probe requiring a specific [`TransportDisposition`] or `TransportRefusalDetail` shape failed with the wrong refusal classification.
    UnexpectedPortRefusalShape {
        /// Port-contract phase expecting the refusal shape.
        phase: TransportPortContractPhase,
        /// Expected [`TransportDisposition`].
        expected_disposition: TransportDisposition,
        /// Actual [`TransportDisposition`] reported by `error`.
        actual_disposition: TransportDisposition,
        /// Intact move-only [`TransportError`] cause.
        error: Box<TransportError>,
    },
    /// Interrupted transfer reported an out-of-bounds or completed [`TransportResumableWindowProgress`] snapshot.
    InterruptedWindowProgressInvalid {
        /// Subject [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Invalid [`TransportResumableWindowProgress`] snapshot reported by the port.
        progress: TransportResumableWindowProgress,
    },
    /// Checked `usize` counter addition overflowed while aggregating verified probe counts.
    CheckedCounterOverflow {
        /// Port-contract phase whose counter overflowed.
        phase: TransportPortContractPhase,
    },
}
