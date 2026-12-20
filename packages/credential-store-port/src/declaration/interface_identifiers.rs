//! Width, length, and cardinality constants, closed-set identifiers, slot descriptors, and pre-run declaration error surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::WrappingKeySlotId;

/// Fixed byte length of a [`WrappingKeySlotId`] (`64`, equal to [`BYTES64_IDENTIFIER_BYTES`]).
pub const WRAPPING_KEY_SLOT_ID_BYTE_LENGTH: usize = BYTES64_IDENTIFIER_BYTES;

/// Byte length of a `256`-bit symmetric wrapping key (`32`, for `AES-256-GCM` at-rest custody encryption).
pub const WRAPPING_KEY_256_BYTE_LENGTH: usize = 32;

/// Byte length of a `512`-bit symmetric wrapping key (`64`, for `KMAC256` wrapping hierarchies).
pub const WRAPPING_KEY_512_BYTE_LENGTH: usize = 64;

/// Inclusive minimum authorized holder principal count in a [`super::CredentialStoreHolderScope`] (`1`).
pub const MIN_HOLDER_SCOPE_PRINCIPALS: usize = 1;

/// Inclusive maximum authorized holder principal count in a [`super::CredentialStoreHolderScope`] (`64`).
pub const MAX_HOLDER_SCOPE_PRINCIPALS: usize = 64;

/// Inclusive minimum visible-ASCII byte length of a keystore namespace label (`1`).
pub const MIN_KEYSTORE_NAMESPACE_LABEL_BYTES: usize = 1;

/// Inclusive maximum visible-ASCII byte length of a keystore namespace label (`128`).
pub const MAX_KEYSTORE_NAMESPACE_LABEL_BYTES: usize = 128;

/// Closed identifier naming each selectable operating-system native keystore adapter member.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-TAG
/// // Contract: CredentialStoreIdentifier::ALL orders members by ascending Ord and nonzero tags 1..=3 with canonical snake-case names.
/// // Arrange: all three closed CredentialStoreIdentifier variants from ALL.
/// // Act: read name() and tag() on each variant.
/// // Assert: pairs match ("macos_keychain", 1), ("windows_dpapi", 2), and ("linux_secret_service", 3).
/// use credential_store_port::declaration::CredentialStoreIdentifier;
///
/// // Arrange
/// let all = CredentialStoreIdentifier::ALL;
///
/// // Act
/// let pairs = all.map(|member| (member.name(), member.tag()));
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("macos_keychain", 1_u8),
///         ("windows_dpapi", 2_u8),
///         ("linux_secret_service", 3_u8),
///     ]
/// );
/// assert!(all[0] < all[1] && all[1] < all[2]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreIdentifier {
    /// macOS Keychain native keystore adapter (`"macos_keychain"`, tag `1_u8`).
    MacosKeychain,
    /// Windows DPAPI native keystore adapter (`"windows_dpapi"`, tag `2_u8`).
    WindowsDpapi,
    /// Linux Secret Service native keystore adapter (`"linux_secret_service"`, tag `3_u8`).
    LinuxSecretService,
}

/// Closed symmetric wrapping-key byte-width class admitted into operating-system keystore slots.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-WRAPPING-KEY-WIDTH-PROJECTIONS, BRANCH-ADMIT-SECRET-FORM-VALID, BRANCH-ADMIT-SINGLE-USE-FORM-DELEGATE-SECRET
/// // Contract: WrappingKeyWidthClass projects 32-byte and 64-byte WrappingKey descriptors and round-trips through admit_secret_form and admit_single_use_form.
/// // Arrange: WrappingKeyWidthClass::Bits256 and WrappingKeyWidthClass::Bits512.
/// // Act: project secret_form_descriptor and single_use_form_descriptor and admit both forms back.
/// // Assert: byte lengths equal 32 and 64, and admissions return Ok(Bits256) and Ok(Bits512).
/// use credential_store_port::declaration::{
///     CredentialStoreDeclarationError, WRAPPING_KEY_256_BYTE_LENGTH, WRAPPING_KEY_512_BYTE_LENGTH,
///     WrappingKeyWidthClass,
/// };
///
/// // Arrange
/// let w256 = WrappingKeyWidthClass::Bits256;
/// let w512 = WrappingKeyWidthClass::Bits512;
///
/// // Act
/// let admitted_256 = WrappingKeyWidthClass::admit_secret_form(w256.secret_form_descriptor())?;
/// let admitted_512 =
///     WrappingKeyWidthClass::admit_single_use_form(w512.single_use_form_descriptor())?;
///
/// // Assert
/// assert_eq!(w256.declared_byte_length(), WRAPPING_KEY_256_BYTE_LENGTH);
/// assert_eq!(w512.declared_byte_length(), WRAPPING_KEY_512_BYTE_LENGTH);
/// assert_eq!(admitted_256, WrappingKeyWidthClass::Bits256);
/// assert_eq!(admitted_512, WrappingKeyWidthClass::Bits512);
/// Ok::<(), CredentialStoreDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WrappingKeyWidthClass {
    /// `256`-bit (`32`-byte) symmetric wrapping key (`"wrapping_key_256_bit"`, tag `1_u8`).
    Bits256,
    /// `512`-bit (`64`-byte) symmetric wrapping key (`"wrapping_key_512_bit"`, tag `2_u8`).
    Bits512,
}

/// Two-arm return type for [`WrappingKeyWidthClass::admit_secret_form`] and [`WrappingKeyWidthClass::admit_single_use_form`].
pub type WrappingKeyWidthAdmissionReturn =
    Result<WrappingKeyWidthClass, CredentialStoreDeclarationError>;

/// Closed holder-scoped wrapping-key slot lifecycle state across staging, finalization, compensation, and retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WrappingKeySlotLifecycleState {
    /// Provisionally staged wrapping-key slot awaiting saga finalization or rollback compensation (`"provisional"`, tag `1_u8`).
    Provisional,
    /// Finalized active wrapping-key slot eligible for custody reads and subsequent rotation (`"active"`, tag `2_u8`).
    Active,
    /// Provisional wrapping-key slot erased by reverse-topological saga compensation (`"compensated_removed"`, tag `3_u8`).
    CompensatedRemoved,
    /// Superseded wrapping-key slot retired after replacement-key decryption verification (`"retired"`, tag `4_u8`).
    Retired,
}

/// Closed finality mode governing irreversible operating-system keystore operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreFinalityMode {
    /// Provisional effect requiring both saga finalization and rollback compensation wiring (`"compensable"`, tag `1_u8`).
    Compensable,
    /// Idempotent effect retried to completion without provisional rollback wiring (`"resumable"`, tag `2_u8`).
    Resumable,
}

/// Closed crash-repetition deduplication policy declared by a keystore adapter member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreCrashRepetitionPolicy {
    /// Adapter deduplicates retries across crashes by deterministic slot identifier (`"deduplicated_by_slot_id"`, tag `1_u8`).
    DeduplicatedBySlotId,
    /// Adapter may repeat an operation across a crash boundary and requires explicit stage-plan admission (`"may_repeat_after_crash"`, tag `2_u8`).
    MayRepeatAfterCrash,
}

/// Closed identifier enumerating every holder-scoped keystore operation in the family.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-OPERATION-COMPENSABLE-FRESH-WRITE, BRANCH-OPERATION-READ-ONLY-LOAD, BRANCH-OPERATION-EXECUTION-SCOPE-ADMITTED
/// // Contract: StoreWrappingKey is irreversible Compensable consuming a single-use key into Provisional PublicMultiUse, while LoadWrappingKey is a non-irreversible EncryptedMultiUse read.
/// // Arrange: StoreWrappingKey and LoadWrappingKey operations with StageExecution scope.
/// // Act: query effect, finality, single-use consumption, resulting state, custody mode, and scope admission.
/// // Assert: StoreWrappingKey and LoadWrappingKey return their declared classifications and both admit StageExecution.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreFinalityMode, CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
/// };
///
/// // Arrange
/// let store = CredentialStoreOperationKind::StoreWrappingKey;
/// let load = CredentialStoreOperationKind::LoadWrappingKey;
///
/// // Act
/// let store_finality = store.finality_mode();
/// let load_finality = load.finality_mode();
///
/// // Assert
/// assert!(store.performs_irreversible_effect());
/// assert_eq!(store_finality, Some(CredentialStoreFinalityMode::Compensable));
/// assert!(store.consumes_single_use_wrapping_key());
/// assert_eq!(store.resulting_slot_state(), WrappingKeySlotLifecycleState::Provisional);
/// assert_eq!(store.output_custody_mode(), OutputSlotCustodyMode::PublicMultiUse);
/// assert!(store.admits_execution_scope(ExecutionIdempotencyScopeKind::StageExecution));
/// assert!(!load.performs_irreversible_effect());
/// assert_eq!(load_finality, None);
/// assert!(!load.consumes_single_use_wrapping_key());
/// assert_eq!(load.resulting_slot_state(), WrappingKeySlotLifecycleState::Active);
/// assert_eq!(load.output_custody_mode(), OutputSlotCustodyMode::EncryptedMultiUse);
/// assert!(load.admits_execution_scope(ExecutionIdempotencyScopeKind::StageExecution));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreOperationKind {
    /// Provisional initial storage of a single-use wrapping key (`"store_wrapping_key"`, tag `1_u8`).
    StoreWrappingKey,
    /// Non-irreversible read of an active holder-scoped wrapping key (`"load_wrapping_key"`, tag `2_u8`).
    LoadWrappingKey,
    /// Provisional storage of a replacement wrapping key into a distinct slot (`"rotate_wrapping_key"`, tag `3_u8`).
    RotateWrappingKey,
    /// Idempotent promotion of a provisional wrapping-key slot to active state (`"finalize_wrapping_key"`, tag `4_u8`).
    FinalizeWrappingKey,
    /// Idempotent rollback erasure of a provisional wrapping-key slot (`"compensate_wrapping_key"`, tag `5_u8`).
    CompensateWrappingKey,
    /// Idempotent post-verification retirement of a superseded wrapping-key slot (`"retire_wrapping_key"`, tag `6_u8`).
    RetireWrappingKey,
}

/// Closed identifier naming each input slot of a credential-store stage call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreInputSlot {
    /// Holder principal input slot (`"holder_principal"`, tag `1_u8`).
    HolderPrincipal,
    /// Single-use wrapping-key input slot (`"single_use_wrapping_key"`, tag `2_u8`).
    SingleUseWrappingKey,
}

/// Closed identifier naming each output slot emitted by a credential-store stage call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreOutputSlot {
    /// Non-secret slot lifecycle receipt output slot (`"slot_receipt"`, tag `1_u8`).
    SlotReceipt,
    /// Loaded active wrapping-key secret output slot (`"loaded_wrapping_key"`, tag `2_u8`).
    LoadedWrappingKey,
}

/// Closed output-form provenance classification recording how output wrapping-key width is determined without reading runtime payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WrappingKeyWidthProvenance {
    /// Width is inherited statically from the named [`CredentialStoreInputSlot`] form descriptor.
    InheritedFromInputSlot(CredentialStoreInputSlot),
    /// Width is fixed statically by the stage operation plan parameters.
    FixedByStagePlanParams,
}

/// Closed cross-slot invariant identifier declared by credential-store family members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSlotRelation {
    /// Stage holder principal belongs to the member's declared [`super::CredentialStoreHolderScope`] (`"holder_principal_within_declared_scope"`, tag `1_u8`).
    HolderPrincipalWithinDeclaredScope,
    /// Single-use wrapping-key input form matches the stage plan's expected [`WrappingKeyWidthClass`] (`"single_use_wrapping_key_matches_expected_width"`, tag `2_u8`).
    SingleUseWrappingKeyMatchesExpectedWidth,
    /// Transition target slot identifier differs from the prior active or replacement slot identifier (`"transition_target_slot_distinct_from_prior_or_replacement"`, tag `3_u8`).
    TransitionTargetSlotDistinctFromPriorOrReplacement,
}

/// Closed inner-family selection policy declaring that credential-store adapters make zero inner family selections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreInnerSelectionPolicy {
    /// Member delegates to zero inner family selections (`"zero_inner_family_selections"`, tag `1_u8`).
    ZeroInnerFamilySelections,
}

/// Closed post-effect refusal capability declared by a keystore adapter member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStorePostEffectRefusalCapability {
    /// Refusals occur only prior to effect mutation or leave effect outcome ambiguous (`"refusal_precedes_or_ambiguates_effect_only"`, tag `1_u8`).
    RefusalPrecedesOrAmbiguatesEffectOnly,
    /// Refusals may occur after provisional staging and therefore require compensable finality (`"refusal_may_follow_provisional_effect"`, tag `2_u8`).
    RefusalMayFollowProvisionalEffect,
}

/// Secret-free uniquely owned pre-run declaration validation error for [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStoreDeclarationError {
    /// Wrapping-key slot identifier bytes were all zero.
    ZeroWrappingKeySlotId,
    /// Rotation or retirement transition named the same slot identifier for both origin and target slots.
    CoincidentTransitionSlotIds {
        /// The duplicated non-secret wrapping-key slot identifier.
        slot_id: WrappingKeySlotId,
    },
    /// Holder-scope keystore namespace label was empty.
    EmptyKeystoreNamespace,
    /// Holder-scope keystore namespace label exceeded [`MAX_KEYSTORE_NAMESPACE_LABEL_BYTES`].
    KeystoreNamespaceExceedsMaximum {
        /// Actual byte length supplied by the caller.
        actual_byte_length: usize,
        /// Inclusive maximum allowed byte length (`128`).
        max_byte_length: usize,
    },
    /// Holder-scope keystore namespace label contained a byte outside visible ASCII `0x21..=0x7E`.
    InvalidKeystoreNamespaceByte {
        /// Zero-based byte offset of the earliest offending byte.
        byte_offset: usize,
        /// Offending byte value outside `0x21..=0x7E`.
        offending_byte: u8,
    },
    /// Holder scope contained zero authorized principals.
    EmptyAuthorizedPrincipals,
    /// Holder scope authorized principal count exceeded [`MAX_HOLDER_SCOPE_PRINCIPALS`].
    AuthorizedPrincipalsExceedMaximum {
        /// Actual principal count supplied by the caller.
        actual_count: usize,
        /// Inclusive maximum allowed principal count (`64`).
        max_count: usize,
    },
    /// Secret form descriptor classified as `MemoryOnly` cannot enter operating-system keystore persistence.
    MemoryOnlySecretMaterialForbidden {
        /// Closed non-secret material-kind identifier refused from keystore persistence.
        material_kind: SecretMaterialKind,
    },
    /// Custody-protected secret form descriptor was not `SecretMaterialKind::WrappingKey`.
    NonWrappingKeyMaterial {
        /// Closed non-secret material-kind identifier refused from wrapping-key slots.
        material_kind: SecretMaterialKind,
    },
    /// Wrapping-key form descriptor carried a byte length outside `32` (`Bits256`) and `64` (`Bits512`).
    UnsupportedWrappingKeyByteLength {
        /// Declared byte length supplied on the wrapping-key form descriptor.
        declared_byte_length: usize,
    },
    /// Non-secret public single-use material was supplied to the wrapping-key input slot.
    PublicSingleUseMaterial,
    /// Asset- or entitlement-scoped single-use secret material was supplied to the operating-system wrapping-key slot.
    ScopedSingleUseMaterial {
        /// Closed non-secret single-use scope identifier refused from wrapping-key slots.
        scope: SingleUseScope,
    },
    /// Member declaration accepted zero wrapping-key widths.
    EmptyAcceptedWrappingKeyWidths,
    /// Member declaration supported zero operations.
    EmptySupportedOperations,
    /// Member declaration supported a compensable operation without declaring both `FinalizeWrappingKey` and `CompensateWrappingKey`.
    CompensableOperationMissingSagaCounterparts {
        /// Compensable operation missing one or both saga counterparts.
        operation: CredentialStoreOperationKind,
    },
    /// Member declaration declared zero required cross-slot relations.
    EmptyRequiredSlotRelations,
    /// Member declaration supported zero settlement outcome-record versions.
    EmptySupportedOutcomeRecordVersions,
    /// Member declaration's `performs_irreversible_effect` flag disagreed with its supported operations.
    IrreversibleEffectFlagMismatch {
        /// Flag value supplied on the declaration constructor parameters.
        declared: bool,
        /// Expected flag derived from the declared supported operations.
        expected: bool,
    },
    /// Member declaration's `supported_finality_modes` set differed from the finality modes projected across its supported operations.
    SupportedFinalityModesMismatch,
    /// Process-boundary keystore adapter declaration claimed zero post-admission refusal or failure capability.
    PostAdmissionRefusalCapabilityRequired,
    /// Member declaration declared `RefusalMayFollowProvisionalEffect` without supporting `CredentialStoreFinalityMode::Compensable`.
    PostEffectRefusalRequiresCompensableFinality,
}
