//! Public registered member entry, canonically ordered collaborator map, stage call parameter bundle, and four-slot
//! family call return and function-pointer aliases for [`super`].

use std::collections::BTreeMap;

use crate::declaration::{
    HashingIdentifier, HashingMemberDeclaration, HashingOutput, HashingStagePlanParams,
};
use crate::error::HashingError;
use crate::port::{HashingPortPayload, SharedHashingPort};

/// Constructed `hashing-port` member pairing a static [`HashingMemberDeclaration`] beside its dynamically dispatched
/// [`SharedHashingPort`] handle.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-CALL-DIAGNOSTICS-SECRET-FREE
/// // Contract: HashingCallMember formats declaration metadata alone via Debug without requiring Debug on dyn IHashingPort or touching secret material.
/// // Arrange: a non-Debug IHashingPort implementer and a CtMerkle HashingMemberDeclaration.
/// // Act: construct HashingCallMember and format it via std::fmt::Debug.
/// // Assert: formatted output names HashingCallMember and CtMerkle declaration metadata without requiring Debug on the port type.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use hashing_port::call::HashingCallMember;
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
///     HashingDeclarationError, HashingIdentifier, HashingMemberDeclaration,
///     HashingMemberDeclarationConstructorParams, HashingSecurityTier,
/// };
/// use hashing_port::port::{
///     HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
/// };
///
/// struct NonDebugPort;
/// impl IHashingPort for NonDebugPort {
///     fn invoke(&self, _params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
///         unreachable!("Debug formatting never invokes port")
///     }
/// }
///
/// // Arrange
/// let declaration = HashingMemberDeclaration::try_new(
///     HashingMemberDeclarationConstructorParams {
///         identifier: HashingIdentifier::CtMerkle,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         security_tier: HashingSecurityTier::PostQuantumCategory5,
///         accepted_object_roles: BTreeSet::from([MerkleObjectRole::Plaintext]),
///         accepted_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Public]),
///         accepted_codec_kinds: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///         accepted_byte_input_roles: BTreeSet::from([HashingByteInputRole::AsServedPlaintext]),
///         accepted_customization_modes: BTreeSet::from([HashingCustomizationMode::Uncustomized]),
///         cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
///         max_public_input_bytes: 4_096,
///         max_secret_input_bytes: 64,
///         max_single_use_input_bytes: 64,
///         max_verified_slice_bytes: 4_096,
///         max_domain_tag_bytes: 64,
///         max_xof_output_bytes: 64,
///         max_secret_xof_output_bytes: 64,
///     },
/// )?;
/// let member = HashingCallMember {
///     declaration,
///     port: Arc::new(NonDebugPort),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("HashingCallMember"));
/// assert!(rendered.contains("CtMerkle"));
/// assert!(!rendered.contains("NonDebugPort"));
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone)]
pub struct HashingCallMember {
    /// Validated static capability declaration governing receipt form acceptance and emitted output form verification.
    pub declaration: HashingMemberDeclaration,
    /// Thread-safe dynamically dispatched `IHashingPort` handle invoked after pre-dispatch form verification.
    pub port: SharedHashingPort,
}

/// Canonically ordered collaborator map keying constructed [`HashingCallMember`] entries by [`HashingIdentifier`] with
/// zero production `Default`.
#[derive(Clone, Debug)]
pub struct HashingCallDeps {
    /// Deterministically ordered map of wired `hashing-port` members selected by stage plan parameters.
    pub members: BTreeMap<HashingIdentifier, HashingCallMember>,
}

/// Admitted stage call parameters pairing the selected [`HashingIdentifier`] with [`HashingStagePlanParams`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CALL-PARAMS-PROJECTIONS
/// // Contract: HashingCallParams orders deterministically by identifier then plan_params and projects identifier, operation_kind, and into_port_params.
/// // Arrange: CtMerkle and Blake3Bao HashingCallParams values over AuditCustodyResponse.
/// // Act: compare CtMerkle against Blake3Bao, query identifier and operation_kind, and consume into_port_params.
/// // Assert: CtMerkle < Blake3Bao, projections return CtMerkle and AuditCustodyResponse, and into_port_params preserves plan_params.
/// use hashing_port::call::HashingCallParams;
/// use hashing_port::declaration::{
///     HashingIdentifier, HashingOperationKind, HashingStagePlanParams,
/// };
/// use hashing_port::port::HashingPortParams;
///
/// // Arrange
/// let ct_params = HashingCallParams {
///     identifier: HashingIdentifier::CtMerkle,
///     plan_params: HashingStagePlanParams::AuditCustodyResponse,
/// };
/// let bao_params = HashingCallParams {
///     identifier: HashingIdentifier::Blake3Bao,
///     plan_params: HashingStagePlanParams::AuditCustodyResponse,
/// };
///
/// // Act
/// let is_ordered = ct_params < bao_params;
/// let projected = (ct_params.identifier(), ct_params.operation_kind());
/// let port_params = ct_params.into_port_params();
///
/// // Assert
/// assert!(is_ordered);
/// assert_eq!(
///     projected,
///     (
///         HashingIdentifier::CtMerkle,
///         HashingOperationKind::AuditCustodyResponse,
///     )
/// );
/// assert_eq!(
///     port_params,
///     HashingPortParams {
///         plan_params: HashingStagePlanParams::AuditCustodyResponse,
///     }
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingCallParams {
    /// Closed member identifier selected by the admitted DAG plan for this stage.
    pub identifier: HashingIdentifier,
    /// Pre-admitted stage plan parameters fixing the selected operation and output form metadata.
    pub plan_params: HashingStagePlanParams,
}

/// Direct two-arm synchronous family call return yielding [`HashingOutput`] or [`HashingError`] with zero per-function
/// return wrapper struct.
pub type HashingCallReturn = Result<HashingOutput, HashingError>;

/// Named four-slot function-pointer signature for [`super::call_hashing`].
pub type HashingCallFn =
    fn(&HashingCallDeps, HashingCallParams, HashingPortPayload) -> HashingCallReturn;
