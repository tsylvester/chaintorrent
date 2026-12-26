//! Pre-fold `chain-port` service-read declaration wrapper/collection, unified borrowed declaration view, and sealed [`DeclarationCollectionEnvelope`] types for [`super`].

use chain_port::declaration::ChainMemberDeclaration;
use chain_port::error::ServiceDeclarationRefusal as ChainServiceDeclarationRefusal;
use chain_port::ledger_views::{ChainIdentifier, SettlementReference};
use chain_port::port::{ReadServiceDeclarationOutput, ReadServiceDeclarationReturn};

use crate::error::{CompositionRefusal, ServiceDeclarationRefusal, StageId};

use super::interface::{
    AcyclicDeclarationGraph, ChainServiceDeclarationMap, StaticMemberDeclarationMap,
};
use super::interface_static::{StaticMemberDeclaration, StaticMemberDeclarationSet};

/// Boundary constructor parameters for [`CollectedChainServiceDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationConstructorParams {
    /// Optional attributed workflow stage identifier for refusal reporting.
    pub stage_id: Option<StageId>,
    /// Expected `chain-port` member identifier whose declaration was read pre-fold.
    pub expected_chain: ChainIdentifier,
    /// Pre-fold read output pairing `member_declaration` and `observed_head_reference`.
    pub output: ReadServiceDeclarationOutput,
}

/// Parameter struct for infallible [`CollectedChainServiceDeclaration::lift_chain_refusal`].
#[derive(Debug)]
pub struct LiftChainServiceRefusalParams {
    /// Optional attributed workflow stage identifier for refusal reporting.
    pub stage_id: Option<StageId>,
    /// Uniquely owned upstream `chain-port` service-declaration refusal preserved unchanged as opaque source.
    pub chain_refusal: ChainServiceDeclarationRefusal,
}

/// Parameter struct for [`CollectedChainServiceDeclaration::from_read_result`].
#[derive(Debug)]
pub struct ChainServiceReadResultParams {
    /// Optional attributed workflow stage identifier for refusal reporting.
    pub stage_id: Option<StageId>,
    /// Expected `chain-port` member identifier whose pre-fold read was attempted.
    pub expected_chain: ChainIdentifier,
    /// Raw two-arm result returned by `chain-port` pre-fold `read_service_declaration`.
    pub read_result: ReadServiceDeclarationReturn,
}

/// Validated pre-fold read-only `chain-port` service declaration maintaining `member_declaration.identifier() == observed_head_reference.chain_identifier()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedChainServiceDeclaration {
    pub(super) member_declaration: ChainMemberDeclaration,
    pub(super) observed_head_reference: SettlementReference,
}

/// Two-arm constructor return type for [`CollectedChainServiceDeclaration::try_new`] and [`CollectedChainServiceDeclaration::from_read_result`].
pub type CollectedChainServiceDeclarationReturn =
    Result<CollectedChainServiceDeclaration, ServiceDeclarationRefusal>;

/// Boundary constructor parameters for [`CollectedChainServiceDeclarations::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarationsConstructorParams<'a> {
    /// Cycle-free declaration graph fixing the exact required `ChainIdentifier` set.
    pub acyclic_graph: &'a AcyclicDeclarationGraph,
    /// Candidate collected pre-fold chain service declarations checked for exact bijection.
    pub declarations: Vec<CollectedChainServiceDeclaration>,
}

/// Parameter struct for infallible [`CollectedChainServiceDeclarations::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyCollectedChainServiceDeclarationsParams {}

/// Validated pre-fold `chain-port` service-declaration collection bounded to [`super::MAX_COLLECTED_CHAIN_DECLARATIONS`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, BRANCH-CHAIN-SET-VALID-AND-ACCESSORS@v2
/// // Contract: CollectedChainServiceDeclarations::empty constructs an empty validated collection infallibly and exposes declarations() and get().
/// // Arrange: EmptyCollectedChainServiceDeclarationsParams and ChainIdentifier::Base.
/// // Act: construct an empty CollectedChainServiceDeclarations and inspect declarations() and get().
/// // Assert: declarations() is empty and get(ChainIdentifier::Base) returns None.
/// use chain_port::ledger_views::ChainIdentifier;
/// use plan_orchestrator::declaration_graph::{
///     CollectedChainServiceDeclarations, EmptyCollectedChainServiceDeclarationsParams,
/// };
///
/// // Arrange
/// let params = EmptyCollectedChainServiceDeclarationsParams {};
///
/// // Act
/// let set = CollectedChainServiceDeclarations::empty(params);
///
/// // Assert
/// assert!(set.declarations().is_empty());
/// assert_eq!(set.get(ChainIdentifier::Base), None);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedChainServiceDeclarations {
    pub(super) declarations: ChainServiceDeclarationMap,
}

/// Two-arm constructor return type for [`CollectedChainServiceDeclarations::try_new`].
pub type CollectedChainServiceDeclarationsReturn =
    Result<CollectedChainServiceDeclarations, ServiceDeclarationRefusal>;

/// Unified borrowed view over either a static package declaration or a pre-fold service-read chain declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberDeclarationRef<'a> {
    /// Borrowed static member declaration from one of the `45` non-`Chain` families.
    Static(&'a StaticMemberDeclaration),
    /// Borrowed pre-fold service-read declaration for `Chain` (`Base` or `ChainPq`).
    ChainServiceRead(&'a CollectedChainServiceDeclaration),
}

/// Boundary constructor parameters for [`DeclarationCollectionEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclarationCollectionEnvelopeConstructorParams {
    /// Cycle-free pre-fold declaration graph emitted by [`super::check_declaration_graph_cycles`].
    pub acyclic_graph: AcyclicDeclarationGraph,
    /// Validated static member declarations covering every reachable static member.
    pub static_declarations: StaticMemberDeclarationSet,
    /// Validated pre-fold chain service declarations covering every reachable chain member.
    pub chain_service_declarations: CollectedChainServiceDeclarations,
}

/// Sealed pre-fold declaration collection envelope handed to Phase (3) DAG folding and composition roots (`IC-05`, `SI-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclarationCollectionEnvelope {
    pub(super) acyclic_graph: AcyclicDeclarationGraph,
    pub(super) static_declarations: StaticMemberDeclarationMap,
    pub(super) chain_service_declarations: ChainServiceDeclarationMap,
}

/// Two-arm constructor return type for [`DeclarationCollectionEnvelope::try_new`].
pub type DeclarationCollectionEnvelopeReturn =
    Result<DeclarationCollectionEnvelope, CompositionRefusal>;
