//! Static `CustodyMemberDeclaration` builder for `adapter-custody-keyring` (`CustodyIdentifier::Keyring`, `CustodyBlobVersion::V1`, `DeviceRole::Root` and `DeviceRole::Reader` confinement, `Compensable` and `Resumable` finality, `has_fixed_inner_family_selections == false`, and `SecretCustodyClass::MemoryOnly` and `Q17g` pairwise exclusions) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`custody_port::declaration`].
//!
//! This pre-fold adapter folder has zero process-boundary dependencies, zero secret storage, zero production `Default` implementations, and zero production edges to sibling concretes, sibling adapters, or inner family ports.
//! It projects an already-admitted [`crate::settings`] `KeyringCustodySettings` value into a validated `CustodyMemberDeclaration` from [`custody_port::declaration`] ahead of the composition-root DAG fold, binding persistent keyring member identity, additive `V1` custody-blob framing, and `SettlementOutcomeRecordVersion::V1` data-only outcome records from [`boundary_wrappers::idempotency_primitives`].
//! It confines `holder_seed`, root signing and `ML-DSA-87` PQ-anchor keys, publisher derivation seeds, and `R_Z`-erased single-use `IssuanceSecret` forms compatible with [`boundary_wrappers::single_use_wrapper`] strictly to `DeviceRole::Root`, refuses `SecretCustodyClass::MemoryOnly` material from [`boundary_wrappers::secret_wrapper`] and `Q17g` pairwise algebras from [`protocol_products::envelope_and_pop_forms`], and declares `IW-04` held-envelope upgrade-verification suites across [`protocol_products::credential_forms`].
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`custody_port::declaration`]
//!
//! Requirements:
//! - `IW-02`
//! - `IW-04`
//! - `IW-05`
//! - `CR-07`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero vendor or inner-port crate types on the public surface):
//! - Fixed keyring custody member-policy constants aligned with [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::key_commitment`], and [`custody_port::declaration`]:
//!   - `KEYRING_CUSTODY_IDENTIFIER: CustodyIdentifier = CustodyIdentifier::Keyring` (`"keyring"`, wire code `1_u8`, `IW-02`).
//!   - `KEYRING_EMITTED_BLOB_VERSION: CustodyBlobVersion = CustodyBlobVersion::V1` (`"v1"`, wire code `1_u8`, additive custody-blob encoding, `IW-02`).
//!   - `KEYRING_EMITTED_OUTCOME_RECORD_VERSION: SettlementOutcomeRecordVersion = SettlementOutcomeRecordVersion::V1` (additive-versioned data-only settlement outcome records from [`boundary_wrappers::idempotency_primitives`]).
//!   - `KEYRING_CRASH_REPETITION_BEHAVIOR: CustodyCrashRepetitionBehavior = CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity` (lease-fenced deduplication by `StageIdempotencyKey` and blob identity).
//!   - `KEYRING_HAS_FIXED_INNER_FAMILY_SELECTIONS: bool = false` (inner process-boundary and cryptographic family ports are selected and wired exclusively by the composition root rather than fixed inside the custody declaration).
//!   - `KEYRING_SUPPORTED_FINALITY_MODES: [CustodyFinalityMode; 2] = [CustodyFinalityMode::Compensable, CustodyFinalityMode::Resumable]` (in strictly ascending `Ord` and `wire_code` order, matching `CustodyFinalityMode::ALL`).
//!   - `KEYRING_ROOT_SUPPORTED_OPERATIONS: [CustodyOperationKind; 9] = CustodyOperationKind::ALL` (`ProvisionRootAuthority`, `ProvisionDeviceAndEnvelopeSecrets`, `StoreErasedRzIssuanceSecret`, `PersistEntitlementEnvelope`, `VerifyAndStageInPlaceUpgrade`, `FinalizeVerifiedUpgrade`, `RecoverRootFromHolderSeed`, `PurgeRevokedDeviceCustody`, `ReadCustodiedMaterial` in strictly ascending `Ord` and `wire_code` order `1_u8..=9_u8`).
//!   - `KEYRING_READER_SUPPORTED_OPERATIONS: [CustodyOperationKind; 6] = [CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets, CustodyOperationKind::PersistEntitlementEnvelope, CustodyOperationKind::VerifyAndStageInPlaceUpgrade, CustodyOperationKind::FinalizeVerifiedUpgrade, CustodyOperationKind::PurgeRevokedDeviceCustody, CustodyOperationKind::ReadCustodiedMaterial]` (in strictly ascending `Ord` and `wire_code` order, excluding `Root`-confined `ProvisionRootAuthority`, `StoreErasedRzIssuanceSecret`, and `RecoverRootFromHolderSeed` per `IW-04` and `IW-05`).
//!   - `KEYRING_ROOT_SIGNING_SCHEMES: [SignatureSchemeId; 8] = SignatureSchemeId::ALL` and `KEYRING_READER_SIGNING_SCHEMES: [SignatureSchemeId; 1] = [SignatureSchemeId::MlDsa87]` (confining `DeviceRole::Reader` to per-device `ML-DSA-87` signers while `DeviceRole::Root` supports Day-1 `ML-DSA-87` anchors, `ExplicitRotation`, post-quantum/hybrid and launch-stage handshakes, and Stage-1 `Base` signers per `IW-02` and `IW-05`).
//! - Standalone four-slot pre-fold member declaration function and slot structs (zero production `Default` implementations):
//!   - `KeyringDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because static member declaration is pure pre-fold projection with zero external ports).
//!   - `KeyringDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because device role, multi-device mode, publisher-seed enablement, blob versions, wrapping protections, KDF profiles, and user-presence modes arrive inside the validated `KeyringCustodySettings` payload).
//!   - `KeyringDeclarationPayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub settings: &'a KeyringCustodySettings`) borrowing the validated pre-fold settings from [`crate::settings`].
//!   - `KeyringDeclarationReturn = CustodyMemberDeclaration` and `DeclareKeyringCustodyMemberFn = fn(&KeyringDeclarationDeps, KeyringDeclarationParams, KeyringDeclarationPayload<'_>) -> KeyringDeclarationReturn`.
//!   - `declare_keyring_custody_member(deps: &KeyringDeclarationDeps, params: KeyringDeclarationParams, payload: KeyringDeclarationPayload<'_>) -> KeyringDeclarationReturn`:
//!     - Projects `payload.settings` infallibly through `CustodyMemberDeclaration::new(CustodyMemberDeclarationInfallibleParams { ... })` over `CustodyRoleTopologySpec` from [`custody_port::declaration`].
//!     - Rationale for infallible `CustodyMemberDeclaration::new` returning `CustodyMemberDeclaration` directly: [`crate::settings`] already validates every blob-version, wrapping-protection, KDF-profile, user-presence, `Reader` role-confinement, and multi-device invariant before declaration construction, so matching `payload.settings.device_role()` and `payload.settings.multi_device_mode()` onto `CustodyRoleTopologySpec::{RootSingleDevice, RootAndPairedReaders, ReaderOnly}` makes invalid declaration states unrepresentable with zero unreachable error arms and zero panics.
//!     - Excludes `SecretCustodyClass::MemoryOnly` material from [`boundary_wrappers::secret_wrapper`] and `Q17g` pairwise `EnvelopeAlgebraIdentifier::{MlKem1024Pairwise, MlKem1024P384Pairwise}` `dk_pair` algebras from [`protocol_products::envelope_and_pop_forms`] by declaring strictly `RecipientEnvelopeAlgebra::ALL`, paired with `CredentialForm::ALL` for `IW-04` held-envelope upgrade verification, `PrincipalIdFormDescriptor::ALL` (`EvmBytes20`, `ProtocolBytes64`) from [`protocol_products::deployment_identity`], and `HandshakeKeyCommitmentFormDescriptor::ALL` from [`protocol_products::key_commitment`].
//!     - On `DeviceRole::Root` topologies, also declares `PqKeyCommitmentFormDescriptor::ALL` (including `RotationGuardedMlDsa87` for `CustodyRecoveryMode::ExplicitRotation`), `IssuanceSecretFormDescriptor::ALL` (`R_Z`-erased single-use `IssuanceSecret` forms compatible with `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]), and `CustodyRecoveryMode::ALL` (`PreserveBindings`, `ExplicitRotation`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `KeyringDeclarationDeps` (`KeyringDeclarationDepsOverrides`, `build_keyring_declaration_deps`), `KeyringDeclarationParams` (`KeyringDeclarationParamsOverrides`, `build_keyring_declaration_params`), `KeyringDeclarationPayload` (`KeyringDeclarationPayloadOverrides`, `build_keyring_declaration_payload` taking handed borrow `settings: &'a KeyringCustodySettings` ahead of `overrides`), and `build_keyring_custody_member_declaration` (building a valid `CustodyMemberDeclaration` from `build_keyring_custody_settings` in [`crate::settings`]).
//!   - Standalone function mock `mock_declare_keyring_custody_member` matching `DeclareKeyringCustodyMemberFn`.
//!
//! Branches (closed-set static slice ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `KEYRING_SUPPORTED_FINALITY_MODES`, `KEYRING_ROOT_SUPPORTED_OPERATIONS`, `KEYRING_READER_SUPPORTED_OPERATIONS`, `KEYRING_ROOT_SIGNING_SCHEMES`, and `KEYRING_READER_SIGNING_SCHEMES` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: every static slice is ordered strictly ascending under derived `Ord` and `wire_code`.
//!   Dependency: `Ord::cmp` and `<Identifier>::wire_code`.
//!   Outcome: slice iteration and `BTreeSet` iteration orders match identically.
//!
//! Branches (`declare_keyring_custody_member`):
//! - `BRANCH-KEYRING-DECLARATION-ROOT-SINGLE-DEVICE`: Condition: `payload.settings.device_role() == DeviceRole::Root` and `payload.settings.multi_device_mode() == MultiDeviceCustodyMode::SingleRootOnly`.
//!   Decision: builds `CustodyRoleTopologySpec::RootSingleDevice` with `IssuanceSecretFormDescriptor::ALL`, `PqKeyCommitmentFormDescriptor::ALL`, `CustodyRecoveryMode::ALL`, `supports_root_publisher_seed = payload.settings.allow_root_publisher_seed()`, and `KEYRING_ROOT_SUPPORTED_OPERATIONS`.
//!   Pairs that topology with `KEYRING_CUSTODY_IDENTIFIER`, `payload.settings` blob-version, wrapping-protection, KDF, and user-presence policy sets, `{KEYRING_EMITTED_OUTCOME_RECORD_VERSION}`, `KEYRING_ROOT_SIGNING_SCHEMES`, `PrincipalIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `RecipientEnvelopeAlgebra::ALL`, `CredentialForm::ALL`, and `KEYRING_CRASH_REPETITION_BEHAVIOR` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyMemberDeclaration::new` from [`custody_port::declaration`].
//!   Outcome: returns `CustodyMemberDeclaration` with `supported_device_roles == {DeviceRole::Root}`, `multi_device_mode == MultiDeviceCustodyMode::SingleRootOnly`, `device_admission == DeviceAdmissionCapability::Disabled`, all `9` `KEYRING_ROOT_SUPPORTED_OPERATIONS`, and `has_fixed_inner_family_selections() == false`.
//! - `BRANCH-KEYRING-DECLARATION-ROOT-AND-PAIRED-READERS`: Condition: `payload.settings.device_role() == DeviceRole::Root` and `payload.settings.multi_device_mode() == MultiDeviceCustodyMode::AccountRegistryPairedReaders`.
//!   Decision: builds `CustodyRoleTopologySpec::RootAndPairedReaders` with `IssuanceSecretFormDescriptor::ALL`, `PqKeyCommitmentFormDescriptor::ALL`, `CustodyRecoveryMode::ALL`, `supports_root_publisher_seed = payload.settings.allow_root_publisher_seed()`, and `KEYRING_ROOT_SUPPORTED_OPERATIONS`, paired with `KEYRING_CUSTODY_IDENTIFIER`, `payload.settings` blob-version, wrapping-protection, KDF, and user-presence policy sets, `KEYRING_ROOT_SIGNING_SCHEMES` (including `SignatureSchemeId::MlDsa87`), `PrincipalIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `RecipientEnvelopeAlgebra::ALL`, `CredentialForm::ALL`, `{KEYRING_EMITTED_OUTCOME_RECORD_VERSION}`, and `KEYRING_CRASH_REPETITION_BEHAVIOR` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyMemberDeclaration::new` from [`custody_port::declaration`].
//!   Outcome: returns `CustodyMemberDeclaration` with `supported_device_roles == {DeviceRole::Root, DeviceRole::Reader}`, `multi_device_mode == MultiDeviceCustodyMode::AccountRegistryPairedReaders`, `device_admission == DeviceAdmissionCapability::AccountSignerAndRoleDelegation`, all `9` `KEYRING_ROOT_SUPPORTED_OPERATIONS`, and `has_fixed_inner_family_selections() == false`.
//! - `BRANCH-KEYRING-DECLARATION-READER-ONLY`: Condition: `payload.settings.device_role() == DeviceRole::Reader` (admitted by [`crate::settings`] strictly under `MultiDeviceCustodyMode::AccountRegistryPairedReaders` with `allow_root_publisher_seed == false`).
//!   Decision: builds `CustodyRoleTopologySpec::ReaderOnly` with `SharedCompensableOperation::ALL`, `SharedResumableOperation::ALL`, and `supports_read_operation == true` (exactly the `6` `KEYRING_READER_SUPPORTED_OPERATIONS`, omitting `Root`-only operations), paired with `KEYRING_CUSTODY_IDENTIFIER`, `payload.settings` blob-version, wrapping-protection, KDF, and user-presence policy sets, `KEYRING_READER_SIGNING_SCHEMES` (`{SignatureSchemeId::MlDsa87}`), `PrincipalIdFormDescriptor::ALL`, `HandshakeKeyCommitmentFormDescriptor::ALL`, `RecipientEnvelopeAlgebra::ALL`, `CredentialForm::ALL`, `{KEYRING_EMITTED_OUTCOME_RECORD_VERSION}`, and `KEYRING_CRASH_REPETITION_BEHAVIOR` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyMemberDeclaration::new` from [`custody_port::declaration`].
//!   Outcome: returns `CustodyMemberDeclaration` with `supported_device_roles == {DeviceRole::Reader}`, `multi_device_mode == MultiDeviceCustodyMode::AccountRegistryPairedReaders`, `device_admission == DeviceAdmissionCapability::AccountSignerAndRoleDelegation`, `supports_root_publisher_seed == false`, empty `supported_erased_rz_issuance_forms`, empty `supported_pq_anchor_forms`, empty `supported_recovery_modes`, `supported_signing_schemes == {SignatureSchemeId::MlDsa87}`, `KEYRING_READER_SUPPORTED_OPERATIONS`, and `has_fixed_inner_family_selections() == false`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use custody_port::declaration::{
    CustodyMemberDeclaration, CustodyMemberDeclarationInfallibleParams, CustodyOperationKind,
    CustodyRecoveryMode, CustodyRoleTopologySpec, DeviceAdmissionCapability, DeviceRole,
    MultiDeviceCustodyMode, RecipientEnvelopeAlgebra, SharedCompensableOperation,
    SharedResumableOperation,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

/// Projects an already-admitted [`crate::settings::KeyringCustodySettings`] into a validated [`CustodyMemberDeclaration`] infallibly ahead of the composition-root DAG fold (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-DECLARATION-ROOT-AND-PAIRED-READERS
/// // Contract: declare_keyring_custody_member projects shipped_defaults KeyringCustodySettings into a RootAndPairedReaders CustodyMemberDeclaration with Keyring identity, V1 blobs, all 9 Root operations including ReadCustodiedMaterial, and has_fixed_inner_family_selections() == false.
/// // Arrange: shipped_defaults KeyringCustodySettings and four-slot declaration inputs.
/// // Act: invoke declare_keyring_custody_member.
/// // Assert: returned declaration carries Keyring identity, Root and Reader roles, AccountSignerAndRoleDelegation, all 9 Root operations, and has_fixed_inner_family_selections() == false.
/// use std::collections::BTreeSet;
///
/// use adapter_custody_keyring::declaration::{
///     KEYRING_CUSTODY_IDENTIFIER, KEYRING_EMITTED_BLOB_VERSION,
///     KEYRING_ROOT_SUPPORTED_OPERATIONS, KeyringDeclarationDeps, KeyringDeclarationParams,
///     KeyringDeclarationPayload, declare_keyring_custody_member,
/// };
/// use adapter_custody_keyring::settings::KeyringCustodySettings;
/// use custody_port::declaration::{
///     DeviceAdmissionCapability, DeviceRole, MultiDeviceCustodyMode,
/// };
///
/// // Arrange
/// let settings = KeyringCustodySettings::shipped_defaults();
/// let deps = KeyringDeclarationDeps {};
/// let params = KeyringDeclarationParams {};
/// let payload = KeyringDeclarationPayload {
///     settings: &settings,
/// };
///
/// // Act
/// let declaration = declare_keyring_custody_member(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), KEYRING_CUSTODY_IDENTIFIER);
/// assert_eq!(declaration.emitted_blob_version(), KEYRING_EMITTED_BLOB_VERSION);
/// assert_eq!(
///     declaration.supported_device_roles(),
///     &BTreeSet::from([DeviceRole::Root, DeviceRole::Reader])
/// );
/// assert_eq!(
///     declaration.multi_device_mode(),
///     MultiDeviceCustodyMode::AccountRegistryPairedReaders
/// );
/// assert_eq!(
///     declaration.device_admission(),
///     DeviceAdmissionCapability::AccountSignerAndRoleDelegation
/// );
/// assert_eq!(
///     declaration.supported_operations(),
///     &BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS)
/// );
/// assert!(!declaration.has_fixed_inner_family_selections());
/// ```
#[must_use]
pub fn declare_keyring_custody_member(
    _deps: &KeyringDeclarationDeps,
    _params: KeyringDeclarationParams,
    payload: KeyringDeclarationPayload<'_>,
) -> KeyringDeclarationReturn {
    let settings = payload.settings;
    let (role_topology, primary_signing_scheme, additional_signing_schemes) = match settings
        .device_role()
    {
        DeviceRole::Root => {
            let topology = match settings.multi_device_mode() {
                MultiDeviceCustodyMode::SingleRootOnly => {
                    CustodyRoleTopologySpec::RootSingleDevice {
                        device_admission: DeviceAdmissionCapability::Disabled,
                        primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        additional_issuance_forms: BTreeSet::from(
                            IssuanceSecretFormDescriptor::ALL,
                        ),
                        primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        additional_pq_anchor_forms: BTreeSet::from(
                            PqKeyCommitmentFormDescriptor::ALL,
                        ),
                        primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
                        additional_recovery_modes: BTreeSet::from(CustodyRecoveryMode::ALL),
                        supports_root_publisher_seed: settings.allow_root_publisher_seed(),
                        primary_operation: CustodyOperationKind::ProvisionRootAuthority,
                        additional_operations: BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS),
                    }
                }
                MultiDeviceCustodyMode::AccountRegistryPairedReaders => {
                    CustodyRoleTopologySpec::RootAndPairedReaders {
                        primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        additional_issuance_forms: BTreeSet::from(
                            IssuanceSecretFormDescriptor::ALL,
                        ),
                        primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        additional_pq_anchor_forms: BTreeSet::from(
                            PqKeyCommitmentFormDescriptor::ALL,
                        ),
                        primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
                        additional_recovery_modes: BTreeSet::from(CustodyRecoveryMode::ALL),
                        supports_root_publisher_seed: settings.allow_root_publisher_seed(),
                        primary_operation: CustodyOperationKind::ProvisionRootAuthority,
                        additional_operations: BTreeSet::from(KEYRING_ROOT_SUPPORTED_OPERATIONS),
                    }
                }
            };
            (
                topology,
                SignatureSchemeId::MlDsa87,
                BTreeSet::from(KEYRING_ROOT_SIGNING_SCHEMES),
            )
        }
        DeviceRole::Reader => (
            CustodyRoleTopologySpec::ReaderOnly {
                primary_shared_compensable:
                    SharedCompensableOperation::ProvisionDeviceAndEnvelopeSecrets,
                additional_shared_compensable: BTreeSet::from(SharedCompensableOperation::ALL),
                shared_resumable_operations: BTreeSet::from(SharedResumableOperation::ALL),
                supports_read_operation: true,
            },
            SignatureSchemeId::MlDsa87,
            BTreeSet::from(KEYRING_READER_SIGNING_SCHEMES),
        ),
    };

    CustodyMemberDeclaration::new(CustodyMemberDeclarationInfallibleParams {
        identifier: KEYRING_CUSTODY_IDENTIFIER,
        emitted_blob_version: settings.emitted_blob_version(),
        additional_readable_blob_versions: settings.readable_blob_versions().clone(),
        primary_outcome_record_version: KEYRING_EMITTED_OUTCOME_RECORD_VERSION,
        additional_outcome_record_versions: BTreeSet::new(),
        role_topology,
        primary_wrapping_protection: settings.default_wrapping_key_protection(),
        additional_wrapping_protections: settings.allowed_wrapping_key_protections().clone(),
        primary_kdf_profile: settings.default_kdf_profile(),
        additional_kdf_profiles: settings.allowed_kdf_profiles().clone(),
        primary_user_presence_mode: settings.default_user_presence_mode(),
        additional_user_presence_modes: settings.allowed_user_presence_modes().clone(),
        primary_signing_scheme,
        additional_signing_schemes,
        primary_principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        additional_principal_id_forms: BTreeSet::from(PrincipalIdFormDescriptor::ALL),
        primary_handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        additional_handshake_commitment_forms: BTreeSet::from(
            HandshakeKeyCommitmentFormDescriptor::ALL,
        ),
        primary_recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
        additional_recipient_envelope_algebras: BTreeSet::from(RecipientEnvelopeAlgebra::ALL),
        primary_upgrade_verification_suite: CredentialForm::C12MpCat5Asset,
        additional_upgrade_verification_suites: BTreeSet::from(CredentialForm::ALL),
        crash_repetition_behavior: KEYRING_CRASH_REPETITION_BEHAVIOR,
    })
}
