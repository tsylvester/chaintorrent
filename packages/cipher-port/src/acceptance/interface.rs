//! Public DAG provenance tokens, compatibility-suite geometry expectations, four-slot acceptance input and output records, return aliases, and composition-refusal surface for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier, SuitePayloadCipherIdentifier,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm, PieceGeometryForm};

use crate::declaration::{
    CipherCrossSlotRelation, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherMemberDeclaration, CipherOperation,
    CipherOutputInheritanceRule, CipherOutputSlot, CipherPlanParams, CipherSliceFormDescriptor,
    CipherSlicePayloadKind,
};

/// Constructor parameters for [`CipherProvenanceId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProvenanceIdConstructorParams {
    /// Candidate upstream DAG stage or product provenance token (`>= 1`, refusing `0_u64`).
    pub raw_id: u64,
}

/// Two-arm return type for [`CipherProvenanceId::try_new`].
pub type CipherProvenanceIdTryNewReturn = Result<CipherProvenanceId, CipherCompositionRefusal>;

/// Non-zero upstream DAG provenance token identifying one `DeploymentId`, `GroupIndex`, or `PieceGeometry` lineage (`IC-05`, `CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-01, BRANCH-PROVENANCE-ID-ZERO-REFUSED, BRANCH-PROVENANCE-ID-VALID
/// // Contract: CipherProvenanceId::try_new refuses 0_u64 with ZeroProvenanceIdentifier and admits non-zero identifiers preserving raw_id via get().
/// // Arrange: zero raw_id 0_u64 and non-zero raw_id 7_u64.
/// // Act: invoke CipherProvenanceId::try_new on both candidate identifiers and call get() on the admitted token.
/// // Assert: 0_u64 returns Err(CipherCompositionRefusal::ZeroProvenanceIdentifier) and 7_u64 returns Ok(token) with token.get() == 7_u64.
/// use cipher_port::acceptance::{
///     CipherCompositionRefusal, CipherProvenanceId, CipherProvenanceIdConstructorParams,
/// };
///
/// // Arrange
/// let zero_params = CipherProvenanceIdConstructorParams { raw_id: 0 };
/// let valid_params = CipherProvenanceIdConstructorParams { raw_id: 7 };
///
/// // Act
/// let zero_result = CipherProvenanceId::try_new(zero_params);
/// let admitted = CipherProvenanceId::try_new(valid_params)?;
///
/// // Assert
/// assert_eq!(zero_result, Err(CipherCompositionRefusal::ZeroProvenanceIdentifier));
/// assert_eq!(admitted.get(), 7_u64);
/// # Ok::<(), CipherCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProvenanceId {
    pub(super) id: NonZeroU64,
}

/// Cross-slot DAG lineage tokens supplied during pre-run fold admission to verify `DeploymentId`, `GroupIndex`, and `PieceGeometry` window agreement (`IC-05`, `CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherDagProvenance {
    /// Closed [`DeploymentIdFormDescriptor`] governing the deployment stream lineage.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Closed [`GroupIndexForm`] governing the piece-group index lineage.
    pub group_index_form: GroupIndexForm,
    /// Provenance token of the product wired into [`CipherInputSlot::PieceGeometry`].
    pub piece_geometry_source: CipherProvenanceId,
    /// `DeploymentId` provenance token carried by [`CipherInputSlot::InitializationVector`].
    pub iv_deployment_source: CipherProvenanceId,
    /// `DeploymentId` provenance token carried by [`CipherInputSlot::PieceGroupKey`].
    pub key_deployment_source: CipherProvenanceId,
    /// `DeploymentId` provenance token carried by [`CipherInputSlot::InputSlice`].
    pub slice_deployment_source: CipherProvenanceId,
    /// `GroupIndex` provenance token carried by [`CipherInputSlot::PieceGroupKey`].
    pub key_group_index_source: CipherProvenanceId,
    /// `GroupIndex` provenance token carried by [`CipherInputSlot::InputSlice`].
    pub slice_group_index_source: CipherProvenanceId,
    /// `PieceGeometry` window provenance token against which [`CipherInputSlot::InputSlice`] was resolved.
    pub slice_geometry_window_source: CipherProvenanceId,
}

/// Inherited `DeploymentId`, `GroupIndex`, and `PieceGeometry` window provenance propagated onto [`CipherOutputSlot::OutputSlice`] (`IC-05`, `CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherOutputSliceProvenance {
    /// Target output slot ([`CipherOutputSlot::OutputSlice`]).
    pub output_slot: CipherOutputSlot,
    /// Inherited [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Inherited [`GroupIndexForm`].
    pub group_index_form: GroupIndexForm,
    /// Inherited `DeploymentId` provenance token from [`CipherInputSlot::InputSlice`].
    pub deployment_source: CipherProvenanceId,
    /// Inherited `GroupIndex` provenance token from [`CipherInputSlot::InputSlice`].
    pub group_index_source: CipherProvenanceId,
    /// Inherited `PieceGeometry` window provenance token from [`CipherInputSlot::InputSlice`].
    pub geometry_window_source: CipherProvenanceId,
}

/// Inherited `DeploymentId` provenance propagated onto [`CipherOutputSlot::CommittedInitializationVector`] on single-use encryption IV allocation (`IC-05`, `CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherCommittedIvProvenance {
    /// Target output slot ([`CipherOutputSlot::CommittedInitializationVector`]).
    pub output_slot: CipherOutputSlot,
    /// Inherited [`DeploymentIdFormDescriptor`].
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Inherited `DeploymentId` provenance token from [`CipherInputSlot::InitializationVector`].
    pub deployment_source: CipherProvenanceId,
}

/// Compatibility-statement and deployment hash-card geometry expectations checked during pre-run DAG fold admission (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherSuiteExpectations {
    /// Admitted suite payload stream-cipher identifier ([`SuitePayloadCipherIdentifier::Aes256Ctr`]).
    pub payload_cipher: SuitePayloadCipherIdentifier,
    /// Expected canonical framing codec for [`CipherInputSlot::PieceGeometry`] (`FieldFrame` vs `EvmAbi`).
    pub geometry_codec: SuiteCanonicalCodecIdentifier,
    /// Expected addressable-extent wire integer width for [`CipherInputSlot::PieceGeometry`] (`SixtyFour` vs `TwoFiftySix`).
    pub geometry_extent_width: SuiteExtentWireWidthIdentifier,
}

/// Fieldless collaborator slot for [`super::accept_cipher_forms`] (pure deterministic synchronous descriptor acceptance).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptCipherFormsDeps {}

/// Member declaration, stage plan parameters, and optional suite expectations supplied to [`super::accept_cipher_forms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptCipherFormsParams {
    /// Static capability, counter-layout, slot-form, and inheritance declaration of the selected `cipher-port` member.
    pub declaration: CipherMemberDeclaration,
    /// Stage operation, counter layout, initialization-vector custody mode, and piece-group key custody mode.
    pub plan_params: CipherPlanParams,
    /// Optional compatibility-statement and hash-card geometry expectations (`Some` in DAG fold; `None` on standalone receipt).
    pub suite_expectations: Option<CipherSuiteExpectations>,
}

/// Input slot form descriptors, optional wrapper descriptors, and optional DAG provenance supplied to [`super::accept_cipher_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptCipherFormsPayload {
    /// Form descriptor of [`CipherInputSlot::PieceGeometry`].
    pub piece_geometry_form: PieceGeometryForm,
    /// Slot-form descriptor of [`CipherInputSlot::InitializationVector`].
    pub iv_slot_form: CipherIvSlotFormDescriptor,
    /// Product form descriptor of [`CipherInputSlot::InitializationVector`].
    pub iv_form: CipherIvFormDescriptor,
    /// Optional [`SingleUseFormDescriptor`] declared on [`CipherInputSlot::InitializationVector`] (`Some` required on `SingleUseAllocation`, `None` required on `MultiUseDeployment`).
    pub declared_iv_single_use_form: Option<SingleUseFormDescriptor>,
    /// Slot-form descriptor of [`CipherInputSlot::PieceGroupKey`].
    pub key_slot_form: CipherKeySlotFormDescriptor,
    /// Product form descriptor of [`CipherInputSlot::PieceGroupKey`].
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Optional [`SecretFormDescriptor`] declared on [`CipherInputSlot::PieceGroupKey`] (`161`-byte `MemoryOnly` `PieceGroupKey` when present).
    pub declared_key_secret_form: Option<SecretFormDescriptor>,
    /// Optional [`SingleUseFormDescriptor`] declared on [`CipherInputSlot::PieceGroupKey`] (`Unscoped` `161`-byte `PieceGroupKey` when present under `SingleUseMoveOnly`).
    pub declared_key_single_use_form: Option<SingleUseFormDescriptor>,
    /// Form descriptor of [`CipherInputSlot::InputSlice`].
    pub input_slice_form: CipherSliceFormDescriptor,
    /// Optional cross-slot DAG lineage tokens (`Some` during DAG fold; `None` on pre-decode runtime receipt checks).
    pub dag_provenance: Option<CipherDagProvenance>,
}

/// Admitted slot forms, wrapper forms, computed output-slice and committed-IV forms, inheritance rules, checked-overflow ceilings, and inherited DAG lineage returned by [`super::accept_cipher_forms`] (`IC-05`, `CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherAcceptedOutputForms {
    /// Admitted `cipher-port` member identifier.
    pub member: CipherIdentifier,
    /// Admitted compatibility-suite payload stream-cipher identifier.
    pub suite_payload_cipher: SuitePayloadCipherIdentifier,
    /// Admitted stage operation (`Encrypt` vs `Decrypt`).
    pub operation: CipherOperation,
    /// Admitted uniform AES-CTR initialization-vector and block-counter layout.
    pub counter_layout: CounterLayout,
    /// Admitted initialization-vector custody mode (`MultiUseDeployment` vs `SingleUseAllocation`).
    pub iv_custody_mode: CipherIvCustodyMode,
    /// Admitted piece-group key custody mode (`MultiUseInMemory` vs `SingleUseMoveOnly`).
    pub key_custody_mode: CipherKeyCustodyMode,
    /// Admitted [`PieceGeometryForm`] on [`CipherInputSlot::PieceGeometry`].
    pub accepted_piece_geometry_form: PieceGeometryForm,
    /// Admitted [`CipherIvSlotFormDescriptor`] on [`CipherInputSlot::InitializationVector`].
    pub accepted_iv_slot_form: CipherIvSlotFormDescriptor,
    /// Admitted [`CipherIvFormDescriptor`] on [`CipherInputSlot::InitializationVector`].
    pub accepted_iv_form: CipherIvFormDescriptor,
    /// Admitted raw initialization-vector width in bytes (`8` on `64/64`; `12` on `96/32`).
    pub accepted_iv_byte_length: usize,
    /// Admitted [`SingleUseFormDescriptor`] on [`CipherInputSlot::InitializationVector`] (`Some` on `SingleUseAllocation`; `None` on `MultiUseDeployment`).
    pub accepted_iv_single_use_form: Option<SingleUseFormDescriptor>,
    /// Whether this stage invocation commits a single-use encryption IV allocation (`true` solely on `Encrypt` with `SingleUseAllocation`).
    pub consumes_single_use_initialization_vector: bool,
    /// Admitted [`CipherKeySlotFormDescriptor`] on [`CipherInputSlot::PieceGroupKey`].
    pub accepted_key_slot_form: CipherKeySlotFormDescriptor,
    /// Admitted [`PieceGroupKeyFormDescriptor`] on [`CipherInputSlot::PieceGroupKey`].
    pub accepted_piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Admitted raw symmetric piece-group key width in bytes (`32`).
    pub accepted_key_byte_length: usize,
    /// Admitted outer `161`-byte versioned product wrapper [`SecretFormDescriptor`].
    pub accepted_key_wrapper_secret_form: SecretFormDescriptor,
    /// Admitted decoded `32`-byte key view [`SecretFormDescriptor`].
    pub accepted_key_view_secret_form: SecretFormDescriptor,
    /// Admitted [`SingleUseFormDescriptor`] on [`CipherInputSlot::PieceGroupKey`] (`Some` under `SingleUseMoveOnly`; `None` under `MultiUseInMemory`).
    pub accepted_key_single_use_form: Option<SingleUseFormDescriptor>,
    /// Whether this stage invocation consumes a move-only single-use piece-group key.
    pub consumes_single_use_piece_group_key: bool,
    /// Admitted [`CipherSliceFormDescriptor`] on [`CipherInputSlot::InputSlice`].
    pub accepted_input_slice_form: CipherSliceFormDescriptor,
    /// Computed [`CipherSliceFormDescriptor`] emitted on [`CipherOutputSlot::OutputSlice`].
    pub emitted_output_slice_form: CipherSliceFormDescriptor,
    /// Fixed 3-slot inheritance table ordered strictly by ascending `CipherInheritedProperty::ALL` for [`CipherOutputSlot::OutputSlice`].
    pub output_inheritance_rules: [CipherOutputInheritanceRule; 3],
    /// Computed [`CipherIvFormDescriptor`] emitted on [`CipherOutputSlot::CommittedInitializationVector`] (`Some` under `Encrypt` + `SingleUseAllocation`; `None` under `MultiUseDeployment`).
    pub emitted_committed_iv_form: Option<CipherIvFormDescriptor>,
    /// Optional fixed 2-slot inheritance table (`[CounterLayout, DeploymentIdentity]`) for [`CipherOutputSlot::CommittedInitializationVector`].
    pub committed_iv_inheritance_rules: Option<[CipherOutputInheritanceRule; 2]>,
    /// Symmetric cipher block width in bytes (`16`).
    pub block_byte_length: u32,
    /// Maximum non-wrapping addressable `16`-byte cipher blocks (`1_u128 << 64` on `64/64`).
    pub max_blocks: u128,
    /// Highest valid block counter state before checked overflow (`u64::MAX` on `64/64`).
    pub max_counter_value: u64,
    /// Maximum non-wrapping addressable deployment byte extent (`1_u128 << 68` on `64/64`).
    pub max_addressable_bytes: u128,
    /// Inclusive per-invocation slice payload byte ceiling (`<= MAX_CIPHER_SLICE_BYTES` `4 MiB`).
    pub max_slice_payload_bytes: u32,
    /// Inherited DAG provenance propagated onto [`CipherOutputSlot::OutputSlice`] when `dag_provenance` is `Some`.
    pub emitted_output_provenance: Option<CipherOutputSliceProvenance>,
    /// Inherited DAG provenance propagated onto [`CipherOutputSlot::CommittedInitializationVector`] when `SingleUseAllocation` and `dag_provenance` is `Some`.
    pub emitted_committed_iv_provenance: Option<CipherCommittedIvProvenance>,
}

/// Direct two-arm return alias for [`super::accept_cipher_forms`].
pub type AcceptCipherFormsReturn = Result<CipherAcceptedOutputForms, CipherCompositionRefusal>;

/// Function pointer type alias for [`super::accept_cipher_forms`].
pub type AcceptCipherFormsFn = fn(
    &AcceptCipherFormsDeps,
    AcceptCipherFormsParams,
    AcceptCipherFormsPayload,
) -> AcceptCipherFormsReturn;

pub(super) type InternalUnitReturn = Result<(), CipherCompositionRefusal>;
pub(super) type InternalSuiteCipherReturn =
    Result<SuitePayloadCipherIdentifier, CipherCompositionRefusal>;
pub(super) type InternalOptionalSingleUseFormReturn =
    Result<Option<SingleUseFormDescriptor>, CipherCompositionRefusal>;

/// Secret-free thread-safe pre-run and pre-decode composition refusal owned by `cipher-port/acceptance` (`IC-05`, `CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-01, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: CipherCompositionRefusal formats canonical identifier spellings via Display with zero secret material and returns None from Error::source.
/// // Arrange: Construct IvCustodyUnsupportedForOperation for Decrypt and SingleUseAllocation.
/// // Act: Format via Display and query std::error::Error::source.
/// // Assert: Rendered text names "decrypt", "initialization_vector", and "single_use_allocation", and source() is None.
/// use std::error::Error;
/// use cipher_port::acceptance::CipherCompositionRefusal;
/// use cipher_port::declaration::{
///     CipherCrossSlotRelation, CipherInputSlot, CipherIvCustodyMode, CipherOperation,
/// };
///
/// // Arrange
/// let refusal = CipherCompositionRefusal::IvCustodyUnsupportedForOperation {
///     operation: CipherOperation::Decrypt,
///     slot: CipherInputSlot::InitializationVector,
///     relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
///     custody_mode: CipherIvCustodyMode::SingleUseAllocation,
/// };
///
/// // Act
/// let rendered = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(rendered.contains("decrypt"));
/// assert!(rendered.contains("initialization_vector"));
/// assert!(rendered.contains("single_use_allocation"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherCompositionRefusal {
    /// [`CipherProvenanceId::try_new`] refused a zero (`0_u64`) DAG provenance identifier.
    ZeroProvenanceIdentifier,
    /// `params.plan_params.counter_layout` is not admitted by `params.declaration`.
    PlanCounterLayoutUnsupportedByMember {
        /// Selected payload-cipher member identifier.
        member: CipherIdentifier,
        /// Counter layout declared by `member`.
        declared_layout: CounterLayout,
        /// Counter layout requested by `plan_params`.
        planned_layout: CounterLayout,
    },
    /// `payload.piece_geometry_form.wire_encoding()` disagreed with `suite_expectations.geometry_codec`.
    SuiteGeometryCodecConflict {
        /// Expected canonical codec declared by the compatibility suite.
        expected_codec: SuiteCanonicalCodecIdentifier,
        /// Actual [`PieceGeometryForm`] supplied on [`CipherInputSlot::PieceGeometry`].
        actual_geometry_form: PieceGeometryForm,
    },
    /// `payload.piece_geometry_form.extent_width()` disagreed with `suite_expectations.geometry_extent_width`.
    SuiteGeometryExtentWidthConflict {
        /// Expected extent wire width declared by the deployment hash card.
        expected_extent_width: SuiteExtentWireWidthIdentifier,
        /// Actual [`PieceGeometryForm`] supplied on [`CipherInputSlot::PieceGeometry`].
        actual_geometry_form: PieceGeometryForm,
    },
    /// An input slot form descriptor disagreed with `params.plan_params.counter_layout`.
    SlotCounterLayoutConflict {
        /// Input slot whose counter layout conflicted with `expected_layout`.
        slot: CipherInputSlot,
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::UniformCounterLayout`]).
        relation: CipherCrossSlotRelation,
        /// Expected counter layout from `plan_params`.
        expected_layout: CounterLayout,
        /// Actual counter layout projected by `slot`.
        actual_layout: CounterLayout,
    },
    /// `payload.piece_geometry_form` is excluded from `params.declaration`'s accepted geometry forms.
    UnacceptedPieceGeometryForm {
        /// Selected payload-cipher member identifier.
        member: CipherIdentifier,
        /// Input slot ([`CipherInputSlot::PieceGeometry`]).
        slot: CipherInputSlot,
        /// Refused [`PieceGeometryForm`].
        actual_form: PieceGeometryForm,
    },
    /// `params.plan_params.iv_custody_mode` is disallowed for `params.plan_params.operation` (`SingleUseAllocation` on `Decrypt`).
    IvCustodyUnsupportedForOperation {
        /// Requested cipher operation.
        operation: CipherOperation,
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation`]).
        relation: CipherCrossSlotRelation,
        /// Disallowed initialization-vector custody mode.
        custody_mode: CipherIvCustodyMode,
    },
    /// `payload.iv_slot_form.iv_form()` disagreed with `payload.iv_form`.
    IvSlotDescriptorDisagreement {
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Supplied [`CipherIvSlotFormDescriptor`].
        iv_slot_form: CipherIvSlotFormDescriptor,
        /// Conflicting [`CipherIvFormDescriptor`].
        iv_form: CipherIvFormDescriptor,
    },
    /// `payload.iv_slot_form.custody_mode()` disagreed with `params.plan_params.iv_custody_mode`.
    IvCustodyConflict {
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation`]).
        relation: CipherCrossSlotRelation,
        /// Expected initialization-vector custody mode from `plan_params`.
        expected_custody: CipherIvCustodyMode,
        /// Actual initialization-vector custody mode declared by `iv_slot_form`.
        actual_custody: CipherIvCustodyMode,
    },
    /// `payload.iv_slot_form` is excluded from `params.declaration`'s accepted IV-slot forms for `operation`.
    UnacceptedIvSlotForm {
        /// Selected payload-cipher member identifier.
        member: CipherIdentifier,
        /// Requested cipher operation.
        operation: CipherOperation,
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Refused [`CipherIvSlotFormDescriptor`].
        actual_form: CipherIvSlotFormDescriptor,
    },
    /// `payload.declared_iv_single_use_form` was `Some` under [`CipherIvCustodyMode::MultiUseDeployment`].
    UnexpectedSingleUseIvWrapper {
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Planned multi-use custody mode ([`CipherIvCustodyMode::MultiUseDeployment`]).
        custody_mode: CipherIvCustodyMode,
        /// Unexpected [`SingleUseFormDescriptor`].
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// `payload.declared_iv_single_use_form` was `None` under [`CipherIvCustodyMode::SingleUseAllocation`].
    MissingSingleUseIvWrapper {
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Planned single-use custody mode ([`CipherIvCustodyMode::SingleUseAllocation`]).
        custody_mode: CipherIvCustodyMode,
        /// Required [`SingleUseFormDescriptor`] (`PublicUnscoped` `PayloadCipherIv`).
        expected_single_use_form: SingleUseFormDescriptor,
    },
    /// `payload.declared_iv_single_use_form` disagreed with `payload.iv_form.single_use_form_descriptor()`.
    IvSingleUseWrapperFormMismatch {
        /// Input slot ([`CipherInputSlot::InitializationVector`]).
        slot: CipherInputSlot,
        /// Required [`SingleUseFormDescriptor`].
        expected_single_use_form: SingleUseFormDescriptor,
        /// Conflicting [`SingleUseFormDescriptor`].
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// `payload.key_slot_form.piece_group_key_form()` disagreed with `payload.piece_group_key_form`.
    KeySlotDescriptorDisagreement {
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Supplied [`CipherKeySlotFormDescriptor`].
        key_slot_form: CipherKeySlotFormDescriptor,
        /// Conflicting [`PieceGroupKeyFormDescriptor`].
        piece_group_key_form: PieceGroupKeyFormDescriptor,
    },
    /// `payload.key_slot_form.custody_mode()` disagreed with `params.plan_params.key_custody_mode`.
    KeyCustodyConflict {
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::KeyCustodyMatchesPlan`]).
        relation: CipherCrossSlotRelation,
        /// Expected key custody mode from `plan_params`.
        expected_custody: CipherKeyCustodyMode,
        /// Actual key custody mode declared by `key_slot_form`.
        actual_custody: CipherKeyCustodyMode,
    },
    /// `payload.key_slot_form` is excluded from `params.declaration`'s accepted key-slot forms.
    UnacceptedKeySlotForm {
        /// Selected payload-cipher member identifier.
        member: CipherIdentifier,
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Refused [`CipherKeySlotFormDescriptor`].
        actual_form: CipherKeySlotFormDescriptor,
    },
    /// `payload.declared_key_secret_form` disagreed with `161`-byte `MemoryOnly` `SecretFormDescriptor::PieceGroupKey`.
    KeySecretWrapperFormMismatch {
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Expected `161`-byte `MemoryOnly` `PieceGroupKey` [`SecretFormDescriptor`].
        expected_secret_form: SecretFormDescriptor,
        /// Conflicting [`SecretFormDescriptor`].
        actual_secret_form: SecretFormDescriptor,
    },
    /// `payload.declared_key_single_use_form` was `Some` under [`CipherKeyCustodyMode::MultiUseInMemory`].
    UnexpectedSingleUseKeyWrapper {
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Planned multi-use custody mode ([`CipherKeyCustodyMode::MultiUseInMemory`]).
        custody_mode: CipherKeyCustodyMode,
        /// Unexpected [`SingleUseFormDescriptor`].
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// `payload.declared_key_single_use_form` disagreed with `Unscoped` `161`-byte `PieceGroupKey` under [`CipherKeyCustodyMode::SingleUseMoveOnly`].
    KeySingleUseWrapperFormMismatch {
        /// Input slot ([`CipherInputSlot::PieceGroupKey`]).
        slot: CipherInputSlot,
        /// Required `Unscoped` `161`-byte `PieceGroupKey` [`SingleUseFormDescriptor`].
        expected_single_use_form: SingleUseFormDescriptor,
        /// Conflicting [`SingleUseFormDescriptor`].
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// `payload.input_slice_form.payload_kind()` disagreed with `params.plan_params.operation.input_slice_kind()`.
    InputSlicePayloadKindConflict {
        /// Requested cipher operation.
        operation: CipherOperation,
        /// Input slot ([`CipherInputSlot::InputSlice`]).
        slot: CipherInputSlot,
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::InputSliceKindMatchesOperation`]).
        relation: CipherCrossSlotRelation,
        /// Expected slice payload kind (`Plaintext` on `Encrypt`; `Ciphertext` on `Decrypt`).
        expected_kind: CipherSlicePayloadKind,
        /// Actual slice payload kind projected by `actual_form`.
        actual_kind: CipherSlicePayloadKind,
        /// Refused [`CipherSliceFormDescriptor`].
        actual_form: CipherSliceFormDescriptor,
    },
    /// `InitializationVector`, `PieceGroupKey`, and `InputSlice` carried distinct upstream `DeploymentId` provenance tokens.
    DeploymentProvenanceConflict {
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::MatchingDeploymentIdentity`]).
        relation: CipherCrossSlotRelation,
        /// Governing [`DeploymentIdFormDescriptor`].
        deployment_id_form: DeploymentIdFormDescriptor,
        /// `DeploymentId` provenance token on [`CipherInputSlot::InitializationVector`].
        iv_source: CipherProvenanceId,
        /// `DeploymentId` provenance token on [`CipherInputSlot::PieceGroupKey`].
        key_source: CipherProvenanceId,
        /// `DeploymentId` provenance token on [`CipherInputSlot::InputSlice`].
        slice_source: CipherProvenanceId,
    },
    /// `PieceGroupKey` and `InputSlice` carried distinct upstream `GroupIndex` provenance tokens.
    GroupIndexProvenanceConflict {
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::MatchingPieceGroupIndex`]).
        relation: CipherCrossSlotRelation,
        /// Governing [`GroupIndexForm`].
        group_index_form: GroupIndexForm,
        /// `GroupIndex` provenance token on [`CipherInputSlot::PieceGroupKey`].
        key_group_source: CipherProvenanceId,
        /// `GroupIndex` provenance token on [`CipherInputSlot::InputSlice`].
        slice_group_source: CipherProvenanceId,
    },
    /// `InputSlice` was resolved against a `PieceGeometry` source distinct from [`CipherInputSlot::PieceGeometry`].
    GeometryWindowProvenanceConflict {
        /// Violated cross-slot relation ([`CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds`]).
        relation: CipherCrossSlotRelation,
        /// [`PieceGeometryForm`] on [`CipherInputSlot::PieceGeometry`].
        piece_geometry_form: PieceGeometryForm,
        /// Provenance token of [`CipherInputSlot::PieceGeometry`].
        geometry_slot_source: CipherProvenanceId,
        /// Conflicting geometry-window provenance token carried by [`CipherInputSlot::InputSlice`].
        slice_window_source: CipherProvenanceId,
    },
}
