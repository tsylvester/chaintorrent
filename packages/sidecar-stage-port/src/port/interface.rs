//! Public `dyn`-compatible `Send`-future [`ISidecarStagePort`] trait, return/future aliases, and per-operation and unified boundary parameter, input, payload, and output types for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, SidecarEntryProduct, WrappedPieceGroupKeyProduct,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::piece_geometry::GroupIndexProduct;

use crate::declaration::{
    SidecarBuildInputForm, SidecarEncapsulatedKeyInput, SidecarInputSlot,
    SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput, SidecarStageIdentifier,
    SidecarStageInputForm, SidecarUnwrapPlanParams, SidecarValidateInputForm,
    SidecarWrapPlanParams,
};
use crate::derivation_context::DerivationContext;
use crate::error::SidecarStageError;

pub use super::interface_build_validate::{
    BuildHeaderSidecarInput, BuildHeaderSidecarOutput, BuildHeaderSidecarParams,
    BuildHeaderSidecarPayload, SidecarBuildSourceInput, SidecarEncapsulateGroupBuildInput,
    SidecarKeyedVerificationBuildInput, SidecarStageInput, SidecarStageOutput,
    SidecarVerificationCarrierInput, ValidateManifestAndSidecarInput,
    ValidateManifestAndSidecarOutput, ValidateManifestAndSidecarParams,
    ValidateManifestAndSidecarPayload,
};

/// Direct two-arm return type for [`ISidecarStagePort::wrap_piece_group_key`].
pub type WrapPieceGroupKeyReturn = Result<WrapPieceGroupKeyOutput, SidecarStageError>;

/// Heap-allocated `Send` future returned by [`ISidecarStagePort::wrap_piece_group_key`].
pub type WrapPieceGroupKeyFuture<'a> =
    Pin<Box<dyn Future<Output = WrapPieceGroupKeyReturn> + Send + 'a>>;

/// Direct two-arm return type for [`ISidecarStagePort::unwrap_piece_group_key`].
pub type UnwrapPieceGroupKeyReturn = Result<UnwrapPieceGroupKeyOutput, SidecarStageError>;

/// Heap-allocated `Send` future returned by [`ISidecarStagePort::unwrap_piece_group_key`].
pub type UnwrapPieceGroupKeyFuture<'a> =
    Pin<Box<dyn Future<Output = UnwrapPieceGroupKeyReturn> + Send + 'a>>;

/// Direct two-arm return type for [`ISidecarStagePort::build_header_sidecar`].
pub type BuildHeaderSidecarReturn = Result<BuildHeaderSidecarOutput, SidecarStageError>;

/// Heap-allocated `Send` future returned by [`ISidecarStagePort::build_header_sidecar`].
pub type BuildHeaderSidecarFuture<'a> =
    Pin<Box<dyn Future<Output = BuildHeaderSidecarReturn> + Send + 'a>>;

/// Direct two-arm return type for [`ISidecarStagePort::validate_manifest_and_sidecar`].
pub type ValidateManifestAndSidecarReturn =
    Result<ValidateManifestAndSidecarOutput, SidecarStageError>;

/// Heap-allocated `Send` future returned by [`ISidecarStagePort::validate_manifest_and_sidecar`].
pub type ValidateManifestAndSidecarFuture<'a> =
    Pin<Box<dyn Future<Output = ValidateManifestAndSidecarReturn> + Send + 'a>>;

/// Pre-decode collection slot-form verification return alias for [`BuildHeaderSidecarInput::validate_slot_forms`].
pub type BuildHeaderSidecarSlotCheckReturn = Result<SidecarBuildInputForm, SidecarInputSlot>;

/// Pre-decode collection slot-form verification return alias for [`ValidateManifestAndSidecarInput::validate_slot_forms`].
pub type ValidateManifestAndSidecarSlotCheckReturn =
    Result<SidecarValidateInputForm, SidecarInputSlot>;

/// Pre-decode collection slot-form verification return alias for [`SidecarStageInput::validate_slot_forms`].
pub type SidecarStageSlotCheckReturn = Result<SidecarStageInputForm, SidecarInputSlot>;

/// Shared dynamically dispatchable `sidecar-stage-port` trait-object handle (`Clone`, `Send + Sync + 'static`).
pub type SharedSidecarStagePort = Arc<dyn ISidecarStagePort>;

/// Cohesive `dyn`-compatible `Send`-future port trait for piece-group key wrapping and unwrapping, per-live-parameter-set header-sidecar construction, and pre-decapsulation manifest and sidecar validation (`CR-06`, `CR-11`, `EC-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-CLOSED-SET-PARAMS-ORDER
/// // Contract: ReceiptFormRefusalParams orders canonically under BTreeSet and ISidecarStagePort is object-safe behind SharedSidecarStagePort.
/// // Arrange: two ReceiptFormRefusalParams values differing by member_identifier and a minimal ISidecarStagePort trait-object type alias check.
/// // Act: insert both ReceiptFormRefusalParams into a BTreeSet and check SharedSidecarStagePort Send + Sync + 'static bounds.
/// // Assert: BTreeSet orders None ahead of Some(SidecarStage) and SharedSidecarStagePort satisfies Send + Sync + 'static.
/// use std::collections::BTreeSet;
/// use sidecar_stage_port::declaration::{SidecarInputSlot, SidecarStageIdentifier};
/// use sidecar_stage_port::port::{ReceiptFormRefusalParams, SharedSidecarStagePort};
///
/// fn assert_shared_port_bounds<T: Clone + Send + Sync + 'static>() {}
///
/// // Arrange
/// let first = ReceiptFormRefusalParams {
///     member_identifier: None,
///     expected_slot: SidecarInputSlot::WrapContext,
/// };
/// let second = ReceiptFormRefusalParams {
///     member_identifier: Some(SidecarStageIdentifier::SidecarStage),
///     expected_slot: SidecarInputSlot::WrapContext,
/// };
///
/// // Act
/// assert_shared_port_bounds::<SharedSidecarStagePort>();
/// let ordered: Vec<ReceiptFormRefusalParams> =
///     BTreeSet::from([second, first]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered, vec![first, second]);
/// ```
pub trait ISidecarStagePort: Send + Sync {
    /// Wraps a symmetric piece-group key under an encapsulated key and binds it to a per-group capsule and sidecar entry.
    fn wrap_piece_group_key<'a>(
        &'a self,
        params: WrapPieceGroupKeyParams,
        payload: WrapPieceGroupKeyPayload,
    ) -> WrapPieceGroupKeyFuture<'a>;

    /// Unwraps a symmetric piece-group key from a sidecar entry or standalone wrapped key.
    fn unwrap_piece_group_key<'a>(
        &'a self,
        params: UnwrapPieceGroupKeyParams,
        payload: UnwrapPieceGroupKeyPayload,
    ) -> UnwrapPieceGroupKeyFuture<'a>;

    /// Builds a per-live-parameter-set header-sidecar bundle over contiguous piece-group entries and optional `Keyed` verification entry.
    fn build_header_sidecar<'a>(
        &'a self,
        params: BuildHeaderSidecarParams,
        payload: BuildHeaderSidecarPayload,
    ) -> BuildHeaderSidecarFuture<'a>;

    /// Authenticates hash-card, manifest geometry, live parameter set, `bytes64` `sidecar_root`, sidecar locators, and entries ahead of credential exercise.
    fn validate_manifest_and_sidecar<'a>(
        &'a self,
        params: ValidateManifestAndSidecarParams,
        payload: ValidateManifestAndSidecarPayload,
    ) -> ValidateManifestAndSidecarFuture<'a>;
}

/// Pre-effect receipt-form refusal parameter record naming the optional member identifier and rejected [`SidecarInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptFormRefusalParams {
    /// Optional closed [`SidecarStageIdentifier`] naming the member refusing receipt admission.
    pub member_identifier: Option<SidecarStageIdentifier>,
    /// Closed [`SidecarInputSlot`] whose form descriptor failed pre-decode admission.
    pub expected_slot: SidecarInputSlot,
}

/// Boundary parameters for [`ISidecarStagePort::wrap_piece_group_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrapPieceGroupKeyParams {
    /// Closed stage plan parameters for piece-group key wrapping.
    pub plan_params: SidecarWrapPlanParams,
}

/// Move-only boundary input for [`ISidecarStagePort::wrap_piece_group_key`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct WrapPieceGroupKeyInput {
    /// Domain-separated `SidecarKeyWrap` derivation context.
    pub wrap_context: DerivationContext,
    /// Multi-use or single-use encapsulated KEM shared-secret key input carrier.
    pub encapsulated_key: SidecarEncapsulatedKeyInput,
    /// Multi-use or single-use symmetric `AES-256-CTR` piece-group key input carrier.
    pub piece_group_key: SidecarPieceGroupKeyInput,
    /// Authenticated `64`-byte deployment identifier product.
    pub deployment_id: DeploymentId,
    /// Authenticated `64`-byte live parameter-set digest product.
    pub parameter_set_digest: ParameterSetDigest,
    /// Encoded zero-based piece-group index product.
    pub group_index: GroupIndexProduct,
    /// Pre-encapsulated per-group `O(1)` capsule product.
    pub capsule: CapsuleProduct,
}

/// Move-only boundary payload for [`ISidecarStagePort::wrap_piece_group_key`] pairing [`StageIdempotencyKey`] with [`WrapPieceGroupKeyInput`].
pub struct WrapPieceGroupKeyPayload {
    /// Execution-scoped idempotency key for this stage call.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only piece-group key wrap input.
    pub input: WrapPieceGroupKeyInput,
}

/// Boundary output returned by [`ISidecarStagePort::wrap_piece_group_key`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WrapPieceGroupKeyOutput {
    /// Emitted standalone wrapped piece-group key product.
    pub wrapped_piece_group_key: WrappedPieceGroupKeyProduct,
    /// Emitted per-group header-sidecar entry product.
    pub sidecar_entry: SidecarEntryProduct,
}

/// Source carrier for [`ISidecarStagePort::unwrap_piece_group_key`] supplying either a per-group sidecar entry or a standalone wrapped key.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, BRANCH-SLOT-AND-CARRIER-DESCRIPTOR-PROJECTIONS
/// // Contract: SidecarUnwrapSourceInput::StandaloneWrappedKey projects SidecarUnwrapSourceKind::StandaloneWrappedKey and SidecarUnwrapSourceSlotForm::StandaloneWrappedKey without decoding bytes.
/// // Arrange: a Kmac256SixtyFourIvSixtyFour WrappedPieceGroupKeyProduct paired with CredentialForm::C12MpCat5Asset.
/// // Act: inspect source_kind() and slot_form().
/// // Assert: source_kind is StandaloneWrappedKey and slot_form carries Kmac256SixtyFourIvSixtyFour and C12MpCat5Asset.
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, SidecarWrapSuiteIdentifier,
///     WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProduct,
///     WrappedPieceGroupKeyProductConstructorParams, WrappedPieceGroupKeyView,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, GroupIndex, GroupIndexConstructorParams,
/// };
/// use sidecar_stage_port::declaration::{
///     SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm,
/// };
/// use sidecar_stage_port::port::SidecarUnwrapSourceInput;
///
/// // Arrange
/// let wrapped = WrappedPieceGroupKeyProduct::try_new(
///     WrappedPieceGroupKeyProductConstructorParams {
///         form_descriptor: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///         view: WrappedPieceGroupKeyView {
///             wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             deployment_id: DeploymentId::try_new(DeploymentIdConstructorParams {
///                 form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///                 view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
///             })?,
///             parameter_set_digest: ParameterSetDigest::try_new(
///                 ParameterSetDigestConstructorParams {
///                     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///                     view: ParameterSetDigestView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
///                 },
///             )?,
///             group_index: GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?,
///             wrapped_key_bytes: [0x33_u8; AES_256_PIECE_GROUP_KEY_BYTES],
///         },
///     },
/// )?;
/// let source = SidecarUnwrapSourceInput::StandaloneWrappedKey {
///     wrapped_key: wrapped,
///     credential_form: CredentialForm::C12MpCat5Asset,
/// };
///
/// // Act
/// let kind = source.source_kind();
/// let slot_form = source.slot_form();
///
/// // Assert
/// assert_eq!(kind, SidecarUnwrapSourceKind::StandaloneWrappedKey);
/// assert_eq!(
///     slot_form,
///     SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
///         wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///         credential_form: CredentialForm::C12MpCat5Asset,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SidecarUnwrapSourceInput {
    /// Per-group header-sidecar entry product carrying both capsule and wrapped key.
    SidecarEntry(SidecarEntryProduct),
    /// Standalone wrapped piece-group key product paired with its governing [`CredentialForm`].
    StandaloneWrappedKey {
        /// Standalone wrapped piece-group key product.
        wrapped_key: WrappedPieceGroupKeyProduct,
        /// Governing [`CredentialForm`] checked against Option H1.
        credential_form: CredentialForm,
    },
}

/// Boundary parameters for [`ISidecarStagePort::unwrap_piece_group_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnwrapPieceGroupKeyParams {
    /// Closed stage plan parameters for piece-group key unwrapping.
    pub plan_params: SidecarUnwrapPlanParams,
}

/// Move-only boundary input for [`ISidecarStagePort::unwrap_piece_group_key`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct UnwrapPieceGroupKeyInput {
    /// Domain-separated `SidecarKeyWrap` derivation context.
    pub wrap_context: DerivationContext,
    /// Multi-use or single-use encapsulated KEM shared-secret key input carrier.
    pub encapsulated_key: SidecarEncapsulatedKeyInput,
    /// Sidecar-entry or standalone wrapped-key source carrier.
    pub unwrap_source: SidecarUnwrapSourceInput,
    /// Authenticated `64`-byte deployment identifier product.
    pub deployment_id: DeploymentId,
    /// Authenticated `64`-byte live parameter-set digest product.
    pub parameter_set_digest: ParameterSetDigest,
    /// Encoded zero-based piece-group index product.
    pub group_index: GroupIndexProduct,
}

/// Move-only boundary payload for [`ISidecarStagePort::unwrap_piece_group_key`] pairing [`StageIdempotencyKey`] with [`UnwrapPieceGroupKeyInput`].
pub struct UnwrapPieceGroupKeyPayload {
    /// Execution-scoped idempotency key for this stage call.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only piece-group key unwrap input.
    pub input: UnwrapPieceGroupKeyInput,
}

/// Move-only boundary output returned by [`ISidecarStagePort::unwrap_piece_group_key`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-SLOT-AND-CARRIER-DESCRIPTOR-PROJECTIONS, BRANCH-OPERATION-INPUT-AND-OUTPUT-FORM-PROJECTIONS, BRANCH-SECRET-FREE-DIAGNOSTICS-AND-CONSTANT-TIME-TEST-EQUALITY
/// // Contract: UnwrapPieceGroupKeyOutput projects its piece-group-key slot and emitted output form without exposing raw key bytes in Debug or Display.
/// // Arrange: a SingleUsePieceGroupKeyProduct carrying an ASCII secret marker wrapped in UnwrapPieceGroupKeyOutput.
/// // Act: project piece_group_key_slot_form and emitted_output_form and format Debug and Display.
/// // Assert: slot form reports SixtyFourIvSixtyFour + SingleUseMoveOnly, emitted_output_form matches, and Debug/Display omit the secret marker.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyView,
///     SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, GroupIndex, GroupIndexConstructorParams,
/// };
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarPieceGroupKeyOutput, SidecarPieceGroupKeySlotForm,
///     SidecarUnwrapOutputForm,
/// };
/// use sidecar_stage_port::port::UnwrapPieceGroupKeyOutput;
///
/// // Arrange
/// let dep = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PieceGroupKey {
///         declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///     },
///     secret_bytes: b"SECRET_PGK_DOCTEST_MARKER_000001".to_vec(),
/// })?;
/// let single_use_pgk = SingleUsePieceGroupKeyProduct::try_new(
///     SingleUsePieceGroupKeyProductConstructorParams {
///         form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         view: PieceGroupKeyView {
///             deployment_id: dep,
///             group_index: GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             key_material,
///         },
///     },
/// )?;
/// let output = UnwrapPieceGroupKeyOutput {
///     piece_group_key: SidecarPieceGroupKeyOutput::SingleUseMoveOnly(single_use_pgk),
/// };
///
/// // Act
/// let slot = output.piece_group_key_slot_form();
/// let emitted = output.emitted_output_form();
/// let dbg = format!("{output:?}");
/// let disp = format!("{output}");
///
/// // Assert
/// let expected_slot = SidecarPieceGroupKeySlotForm {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
/// };
/// assert_eq!(slot, expected_slot);
/// assert_eq!(
///     emitted,
///     SidecarUnwrapOutputForm {
///         emitted_piece_group_key_slot: expected_slot,
///     }
/// );
/// assert!(!dbg.contains("SECRET_PGK_DOCTEST_MARKER"));
/// assert!(!disp.contains("SECRET_PGK_DOCTEST_MARKER"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct UnwrapPieceGroupKeyOutput {
    /// Emitted multi-use or single-use decrypted piece-group key carrier.
    pub piece_group_key: SidecarPieceGroupKeyOutput,
}
