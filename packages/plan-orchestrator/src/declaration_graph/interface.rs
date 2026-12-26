//! Public declaration-graph bounds, origin classifier, primitive validation error, named collection aliases, inner-selection table, cycle-check entrypoint types, and validated [`AcyclicDeclarationGraph`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use chain_forms_port::declaration::ChainFormsDeclarationError;
use chain_port::ledger_views::ChainIdentifier;
use payment_port::declaration::PaymentDeclarationError;

use crate::error::{CompositionRefusal, OrchestratorFamilyIdentifier, StageId};
use crate::plan_intake::{AdmittedMemberSelection, AdmittedPlanDocument};

use super::interface_envelope::CollectedChainServiceDeclaration;
use super::interface_static::StaticMemberDeclaration;

/// Upper bound on distinct reachable declared graph members (`256`, exceeding all concrete and adapter selections across all `46` upstream family ports).
pub const MAX_DECLARED_GRAPH_MEMBERS: usize = 256;

/// Upper bound on declared inner member selections per outer member (`64`, bounding per-member out-degree while accommodating multi-member families).
pub const MAX_INNER_SELECTIONS_PER_MEMBER: usize = 64;

/// Upper bound on pre-fold service-read chain declarations in one envelope (`2`, matching `ChainIdentifier::ALL.len()` across `Base` and `ChainPq`).
pub const MAX_COLLECTED_CHAIN_DECLARATIONS: usize = 2;

/// Closed declaration origin classifier distinguishing static package declarations from pre-fold service-read chain declarations (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-DECLARATION-ORIGIN-SPELLING, BRANCH-DECLARATION-ORIGIN-FOR-CHAIN, BRANCH-DECLARATION-ORIGIN-FOR-STATIC
/// // Contract: DeclarationOriginKind ranks StaticPackage ahead of PreFoldServiceRead, maps canonical spellings, and classifies Chain as PreFoldServiceRead and non-Chain families as StaticPackage.
/// // Arrange: DeclarationOriginKind::ALL alongside OrchestratorFamilyIdentifier::Chain and Clock.
/// // Act: inspect ALL ordering, name(), and for_family().
/// // Assert: StaticPackage < PreFoldServiceRead, spellings match canonical snake-case, Chain maps to PreFoldServiceRead, and Clock maps to StaticPackage.
/// use plan_orchestrator::declaration_graph::DeclarationOriginKind;
/// use plan_orchestrator::error::OrchestratorFamilyIdentifier;
///
/// // Arrange
/// let all = DeclarationOriginKind::ALL;
///
/// // Act
/// let chain_origin = DeclarationOriginKind::for_family(OrchestratorFamilyIdentifier::Chain);
/// let clock_origin = DeclarationOriginKind::for_family(OrchestratorFamilyIdentifier::Clock);
///
/// // Assert
/// assert!(all[0] < all[1]);
/// assert_eq!(all[0].name(), "static_package");
/// assert_eq!(all[1].name(), "pre_fold_service_read");
/// assert_eq!(chain_origin, DeclarationOriginKind::PreFoldServiceRead);
/// assert_eq!(clock_origin, DeclarationOriginKind::StaticPackage);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclarationOriginKind {
    /// Member declaration exported statically by its owning package (`"static_package"`).
    StaticPackage,
    /// Member declaration read pre-fold over a read-only external service session (`"pre_fold_service_read"`).
    PreFoldServiceRead,
}

/// Secret-free, uniquely owned primitive validation error for [`DeclaredInnerSelections`] and [`super::StaticMemberDeclarationSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclarationGraphPrimitiveError {
    /// Outer member's inner-selection target set exceeded [`MAX_INNER_SELECTIONS_PER_MEMBER`].
    InnerSelectionsExceedMaximum {
        /// Family identifier of the outer member whose target set exceeded the ceiling.
        member_family: OrchestratorFamilyIdentifier,
        /// Observed target set cardinality (`> max_count`).
        actual_count: usize,
        /// Inclusive maximum target set cardinality ([`MAX_INNER_SELECTIONS_PER_MEMBER`]).
        max_count: usize,
    },
    /// Two entries in a static declaration list projected to the same [`AdmittedMemberSelection`].
    DuplicateStaticDeclaration {
        /// Family identifier of the duplicated static member selection.
        family: OrchestratorFamilyIdentifier,
    },
    /// Upstream `chain-forms-port` static declaration failed validation (surfaced unchanged via `Error::source`).
    ChainFormsDeclaration(ChainFormsDeclarationError),
    /// Upstream `payment-port` static declaration failed validation (surfaced unchanged via `Error::source`).
    PaymentDeclaration(PaymentDeclarationError),
}

/// Named ordered set of admitted member selections (eliminating nested generics in public signatures).
pub type MemberInnerSelectionSet = BTreeSet<AdmittedMemberSelection>;

/// Named ordered map from outer member selection to its declared inner member selections.
pub type MemberInnerSelectionMap = BTreeMap<AdmittedMemberSelection, MemberInnerSelectionSet>;

/// Named ordered map from workflow stage identifier to its selected admitted member.
pub type StageMemberSelectionMap = BTreeMap<StageId, AdmittedMemberSelection>;

/// Named ordered map from reachable member selection to the lowest ascending [`StageId`] reaching it.
pub type MemberStageAttributionMap = BTreeMap<AdmittedMemberSelection, StageId>;

/// Named ordered map from static member selection to its validated [`StaticMemberDeclaration`].
pub type StaticMemberDeclarationMap = BTreeMap<AdmittedMemberSelection, StaticMemberDeclaration>;

/// Named ordered map from [`ChainIdentifier`] to its validated [`CollectedChainServiceDeclaration`].
pub type ChainServiceDeclarationMap = BTreeMap<ChainIdentifier, CollectedChainServiceDeclaration>;

/// Boundary constructor parameters for [`DeclaredInnerSelections::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredInnerSelectionsConstructorParams {
    /// Outer-to-inner member selection map where every target set has cardinality `<= MAX_INNER_SELECTIONS_PER_MEMBER`.
    pub edges: MemberInnerSelectionMap,
}

/// Parameter struct for infallible [`DeclaredInnerSelections::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDeclaredInnerSelectionsParams {}

/// Validated pre-fold inner-selection descriptor table bounding per-member out-degree to [`MAX_INNER_SELECTIONS_PER_MEMBER`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v2, BRANCH-INNER-SELECTIONS-VALID-AND-ACCESSORS
/// // Contract: DeclaredInnerSelections::try_new admits bounded inner-selection maps, empty constructs an empty table infallibly, and edges/inner_selections_for borrow stored targets.
/// // Arrange: a single-edge map linking Wallet::Eip1193 to Signature::MlDsa87 and EmptyDeclaredInnerSelectionsParams.
/// // Act: construct via try_new and empty and query edges() and inner_selections_for().
/// // Assert: try_new stores the Wallet -> Signature edge and empty() holds zero edges.
/// use std::collections::{BTreeMap, BTreeSet};
/// use plan_orchestrator::declaration_graph::{
///     DeclarationGraphPrimitiveError, DeclaredInnerSelections,
///     DeclaredInnerSelectionsConstructorParams, EmptyDeclaredInnerSelectionsParams,
/// };
/// use plan_orchestrator::plan_intake::AdmittedMemberSelection;
/// use signature_port::declaration::SignatureIdentifier;
/// use wallet_port::declaration::WalletIdentifier;
///
/// // Arrange
/// let wallet = AdmittedMemberSelection::Wallet(WalletIdentifier::Eip1193);
/// let sig = AdmittedMemberSelection::Signature(SignatureIdentifier::MlDsa87);
/// let mut edges = BTreeMap::new();
/// edges.insert(wallet, BTreeSet::from([sig]));
///
/// // Act
/// let admitted = DeclaredInnerSelections::try_new(DeclaredInnerSelectionsConstructorParams {
///     edges,
/// })?;
/// let empty = DeclaredInnerSelections::empty(EmptyDeclaredInnerSelectionsParams {});
///
/// // Assert
/// assert_eq!(admitted.inner_selections_for(wallet), Some(&BTreeSet::from([sig])));
/// assert_eq!(admitted.edges().len(), 1);
/// assert!(empty.edges().is_empty());
/// # Ok::<(), DeclarationGraphPrimitiveError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredInnerSelections {
    pub(super) edges: MemberInnerSelectionMap,
}

/// Two-arm constructor return type for [`DeclaredInnerSelections::try_new`].
pub type DeclaredInnerSelectionsReturn =
    Result<DeclaredInnerSelections, DeclarationGraphPrimitiveError>;

/// Fieldless `deps` slot for [`super::check_declaration_graph_cycles`] confirming zero process-boundary collaborators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckDeclarationGraphCyclesDeps {}

/// Configuration parameters for [`super::check_declaration_graph_cycles`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckDeclarationGraphCyclesParams {
    /// Bounded outer-to-inner member selection map inspected transitively ahead of adapter sessions.
    pub inner_selections: DeclaredInnerSelections,
}

/// Borrowed plan-document payload handed to [`super::check_declaration_graph_cycles`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckDeclarationGraphCyclesPayload<'a> {
    /// Admitted plan document whose stage selections anchor the pre-fold declaration-graph walk.
    pub admitted_plan: &'a AdmittedPlanDocument,
}

/// Validated cycle-free pre-fold declaration graph emitted exclusively by [`super::check_declaration_graph_cycles`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcyclicDeclarationGraph {
    pub(super) selected_stage_members: StageMemberSelectionMap,
    pub(super) reachable_members: MemberInnerSelectionSet,
    pub(super) inner_selections_by_member: MemberInnerSelectionMap,
    pub(super) attributing_stages: MemberStageAttributionMap,
    pub(super) deepest_first_construction_order: Vec<AdmittedMemberSelection>,
}

/// Two-arm return type for [`super::check_declaration_graph_cycles`].
pub type CheckDeclarationGraphCyclesReturn = Result<AcyclicDeclarationGraph, CompositionRefusal>;

/// Named four-slot function-pointer type for [`super::check_declaration_graph_cycles`].
pub type CheckDeclarationGraphCyclesFn = fn(
    &CheckDeclarationGraphCyclesDeps,
    CheckDeclarationGraphCyclesParams,
    CheckDeclarationGraphCyclesPayload<'_>,
) -> CheckDeclarationGraphCyclesReturn;

/// Private family adjacency map used during envelope intrinsic-inner cycle checks.
pub(super) type FamilyAdjacencyMap =
    BTreeMap<OrchestratorFamilyIdentifier, BTreeSet<OrchestratorFamilyIdentifier>>;

/// Private single-member visit return type inside cycle checking.
pub(super) type CycleVisitReturn = Result<(), CompositionRefusal>;

/// Private inner cycle-check return type forwarded to [`super::check_declaration_graph_cycles`].
pub(super) type CheckDeclarationGraphCyclesInnerReturn =
    Result<AcyclicDeclarationGraph, Box<CompositionRefusal>>;

/// Private closing family and intermediate path returned when tracing an already-completed member back to an active family.
pub(super) struct CompletedActiveFamilyPath {
    /// Active ancestor family reached through the completed subgraph.
    pub(super) closing_family: OrchestratorFamilyIdentifier,
    /// Intermediate families traversed from the completed entry member up to `closing_family`.
    pub(super) suffix_families: Vec<OrchestratorFamilyIdentifier>,
}
