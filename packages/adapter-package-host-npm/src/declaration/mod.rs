//! Static `PackageHostMemberDeclaration` for `adapter-package-host-npm` over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`hashing_port::declaration`], [`storage_port::declaration`], [`cas_port::declaration`], and [`package_host_port::declaration`].
//!
//! This pre-fold member-declaration folder translates validated `NpmPackageHostSettings` from [`crate::settings`] into the static `PackageHostMemberDeclaration` from [`package_host_port::declaration`] for `PackageHostIdentifier::Npm` and verifies pre-fold compatibility of the three declared inner family declarations (`Hashing`, `Storage`, `Cas`) from [`hashing_port::declaration`], [`storage_port::declaration`], and [`cas_port::declaration`] ahead of DAG fold admission (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//! It fixes read-only least-authority capability scope (`ReadOnlyResolutionAndCasServe`, zero `SecretWrapper` or `SingleUseFormDescriptor` custody over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`]), zero local metadata storage (`ZeroLocalMetadataStore`, `BestEffortMutableSourceState`), Option C1 `CtMerkle512_4kV1` plaintext commitment and `CanonicalBytes64` deployment identity forms over [`protocol_products::merkle_commitment`] and [`protocol_products::deployment_identity`], and non-irreversible repeatable execution-key admission over [`boundary_wrappers::idempotency_primitives`].
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Fixed protocol and posture constants for `adapter-package-host-npm`:
//!   - `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER` (`PackageHostIdentifier::Npm`), `NPM_PACKAGE_HOST_NAMESPACE` (`PackageNamespaceIdentifier::Npm`), `NPM_PACKAGE_HOST_AUTHORITY_SCOPE` (`PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`), `NPM_PACKAGE_HOST_METADATA_STORE_POLICY` (`MetadataStorePolicy::ZeroLocalMetadataStore`), `NPM_PACKAGE_HOST_DIST_TAGS_TRUST` (`DistTagsTrustClass::BestEffortMutableSourceState`), `NPM_PACKAGE_HOST_EFFECT_POSTURE` (`PackageHostEffectPosture::ReadOnlyNonIrreversible`), `NPM_PACKAGE_HOST_CRASH_REPETITION` (`PackageHostCrashRepetition::SafeReadOnlyRepeatable`), and `NPM_PACKAGE_HOST_INNER_SELECTIONS` (`[PackageHostInnerSelection::Hashing, PackageHostInnerSelection::Storage, PackageHostInnerSelection::Cas]`) from [`package_host_port::declaration`].
//!   - Zero secret and zero single-use authority posture (`XA-02`): no input or output slot of `adapter-package-host-npm` admits `SecretWrapper` or `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] or any `Some(SingleUseFormDescriptor)` from [`boundary_wrappers::single_use_wrapper`], preventing project processes from acquiring custody, decrypted credentials, piece-group keys, or presence-confirmation authority through the loopback package host.
//! - Fixed inner-family capability expectations `NpmPackageHostInnerExpectations` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed infallibly via `NpmPackageHostInnerExpectations::fixed() -> Self` with read-only accessors for every field:
//!   - Inner `hashing-port` expectations (`PackageHostInnerSelection::Hashing`, `PR-02`, `XA-01`): `required_hashing_commitment_scheme` (`CommitmentSchemeId::CtMerkle512_4kV1`), `required_hashing_disclosure_mode` (`PlaintextRootDisclosureMode::Public`) from [`protocol_products::merkle_commitment`], `required_hashing_byte_input_role` (`HashingByteInputRole::AsServedPlaintext`), and `required_hashing_security_tier` (`HashingSecurityTier::PostQuantumCategory5`) from [`hashing_port::declaration`].
//!   - Inner `storage-port` expectations (`PackageHostInnerSelection::Storage`, `PR-02`, `PR-09`): `required_storage_table_schema` (`StorageTableSchemaForm::Resolutions { schema_version: StorageSchemaVersion::V1 }`) and `required_storage_transaction_form` (`StorageTransactionForm::ReadSnapshot { table_schema: StorageTableSchemaForm::Resolutions { schema_version: StorageSchemaVersion::V1 } }`) from [`storage_port::declaration`], confining storage access strictly to read-only alias resolution snapshots with zero local package-metadata store.
//!   - Inner `cas-port` expectations (`PackageHostInnerSelection::Cas`, `XA-02`, `PR-01`, `PR-09`): `required_cas_root_form` (`CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::FieldFrame }`), `required_cas_operation` (`CasOperationKind::ServeHit`), `required_cas_symlink_policy` (`CasSymlinkPolicyForm::ZeroSymlinks`), `required_cas_ciphertext_isolation` (`CasCiphertextIsolationForm::IndependentFromSeedHostObligations`), and `required_cas_hit_access_boundary` (`CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`) from [`cas_port::declaration`].
//! - Owned validated declaration bundle `NpmPackageHostDeclarationBundle` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `(member_declaration: PackageHostMemberDeclaration, inner_expectations: NpmPackageHostInnerExpectations, admitted_settings: NpmPackageHostSettings)`:
//!   - Exposes read-only accessors `member_declaration(&self) -> &PackageHostMemberDeclaration`, `inner_expectations(&self) -> &NpmPackageHostInnerExpectations`, and `admitted_settings(&self) -> &NpmPackageHostSettings`.
//!   - Exposes `admits_execution_key(&self, key: &ExecutionStageIdempotencyKey) -> bool` delegating to `PackageHostMemberDeclaration::admits_execution_key` over `ExecutionStageIdempotencyKey` and `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (admitting `StageExecution` and `InnerFamilyCall` while refusing `SagaCompensation` and `SagaFinalizer` because `ReadOnlyNonIrreversible` owns neither compensation nor finalizer stages).
//! - Standalone four-slot declaration builder `declare_npm_package_host_member(deps: &DeclareNpmPackageHostMemberDeps, params: DeclareNpmPackageHostMemberParams, payload: NpmPackageHostSettings) -> DeclareNpmPackageHostMemberReturn` (`DeclareNpmPackageHostMemberFn`, `Result<NpmPackageHostDeclarationBundle, NpmPackageHostDeclarationError>`) over fieldless `DeclareNpmPackageHostMemberDeps {}` and `DeclareNpmPackageHostMemberParams {}`:
//!   - Constructs `PackageHostMemberDeclaration` via `PackageHostMemberDeclaration::try_new` from [`package_host_port::declaration`] using `payload`'s fixed protocol projections (`PackageHostIdentifier::Npm`, `PackageNamespaceIdentifier::Npm`, `PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`, `MetadataStorePolicy::ZeroLocalMetadataStore`, `DistTagsTrustClass::BestEffortMutableSourceState`), pre-parse ceiling range `[MIN_PRE_PARSE_REQUEST_CEILING_BYTES (256), payload.pre_parse_request_ceiling()]` (`XA-01`), upstream availability set `{Available, Outage}` (`PR-09`), universal Option C1 `accepted_commitment_schemes == {CommitmentSchemeId::CtMerkle512_4kV1}` (`PR-02`), and `accepted_deployment_id_forms == {DeploymentIdFormDescriptor::CanonicalBytes64}` (`PR-02`).
//!   - Sets `admitted_evidence_policies` to `{SignedStatementOrDecryptedIntegrity, SignedStatementOnly}` when `payload.alias_evidence_policy()` is `SignedStatementOrDecryptedIntegrity` or `{SignedStatementOnly}` when `payload.alias_evidence_policy()` is `SignedStatementOnly` (so stage plans may tighten but never loosen configured alias-evidence policy under `PR-02`).
//!   - Populates `declared_single_use_slot_forms` with `None` for every `PackageHostInputSlot::ALL` variant (`LoopbackInboundRequest`, `AliasLookupQuery`, `PackumentSynthesisInput`) (`XA-02`), all twelve `PackageHostOutputInheritance` rules (`Namespace` and `AuthorityScope` from `LoopbackInboundRequest` to `LoopbackOutboundResponse`; `Namespace`, `EvidencePolicy`, `CommitmentScheme`, and `DeploymentIdForm` from `AliasLookupQuery` to `AliasResolutionRecord`; `Namespace`, `MetadataStorePolicy`, `DistTagsTrustClass`, `UpstreamAvailability`, `CommitmentScheme`, and `DeploymentIdForm` from `PackumentSynthesisInput` to `AssembledPortablePackument`), all six `PackageHostCrossSlotRelation::ALL` variants, `fixed_inner_selections == {Hashing, Storage, Cas}`, `effect_posture: ReadOnlyNonIrreversible`, `crash_repetition: SafeReadOnlyRepeatable`, and `can_raise_post_admission_refusal: true`.
//! - Standalone four-slot pre-fold inner-declaration verifier `verify_npm_package_host_inner_declarations(deps: &VerifyNpmPackageHostInnerDeclarationsDeps, params: VerifyNpmPackageHostInnerDeclarationsParams, payload: NpmPackageHostInnerDeclarationsPayload<'_>) -> VerifyNpmPackageHostInnerDeclarationsReturn` (`VerifyNpmPackageHostInnerDeclarationsFn`, `Result<NpmPackageHostInnerExpectations, NpmPackageHostDeclarationError>`) over fieldless `VerifyNpmPackageHostInnerDeclarationsDeps {}`, `VerifyNpmPackageHostInnerDeclarationsParams {}`, and `NpmPackageHostInnerDeclarationsPayload<'a> { pub hashing: &'a HashingMemberDeclaration, pub storage: &'a StorageDeclaration, pub cas: &'a CasMemberDeclaration }`:
//!   - Verifies that the injected `HashingMemberDeclaration` ([`hashing_port::declaration`]), `StorageDeclaration` ([`storage_port::declaration`]), and `CasMemberDeclaration` ([`cas_port::declaration`]) satisfy every invariant of `NpmPackageHostInnerExpectations::fixed()` ahead of fold admission, failing closed with a typed member-incompatibility refusal on any mismatch (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//! - Secret-free uniquely owned thread-safe error `NpmPackageHostDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `PackageHostDeclaration(PackageHostDeclarationError)` (carrying declaration validation errors from [`package_host_port::declaration`] unchanged via `std::error::Error::source`), `IncompatibleHashingMember { actual_identifier: HashingIdentifier, actual_commitment_scheme: CommitmentSchemeId, actual_security_tier: HashingSecurityTier }`, `IncompatibleStorageMember { actual_identifier: StorageIdentifier }`, and `IncompatibleCasMember { actual_identifier: CasIdentifier }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `DeclareNpmPackageHostMemberDeps`, `DeclareNpmPackageHostMemberParams`, `NpmPackageHostDeclarationBundle`, `VerifyNpmPackageHostInnerDeclarationsDeps`, `VerifyNpmPackageHostInnerDeclarationsParams`, and `NpmPackageHostInnerDeclarationsPayload` (taking handed `&'a HashingMemberDeclaration`, `&'a StorageDeclaration`, and `&'a CasMemberDeclaration` ahead of `NpmPackageHostInnerDeclarationsPayloadOverrides`).
//!
//! Branches (`NpmPackageHostInnerExpectations::fixed` and read-only accessors):
//! - `BRANCH-INNER-EXPECTATIONS-FIXED-AND-ACCESSORS`: Condition: caller constructs `NpmPackageHostInnerExpectations::fixed()` and queries any of its eleven read-only accessors.
//!   Decision: fixes the exact Option C1 `CtMerkle512_4kV1` / `PostQuantumCategory5` / `Public` / `AsServedPlaintext` hashing expectation, `Resolutions` `V1` `ReadSnapshot` storage expectation, and `CtMerkle512PlaintextPublic` (`FieldFrame`) / `ServeHit` / `ZeroSymlinks` / `IndependentFromSeedHostObligations` / `LocalRetainedZeroRemoteZeroAuth` CAS expectation with zero runtime fallback (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: none.
//!   Outcome: returns `NpmPackageHostInnerExpectations` whose accessors expose those fixed closed descriptors.
//!
//! Branches (`declare_npm_package_host_member`):
//! - `BRANCH-DECLARE-MEMBER-BROAD-EVIDENCE-POLICY`: Condition: `payload.alias_evidence_policy()` equals `AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity`.
//!   Decision: constructs `min_pre_parse_ceiling` at `MIN_PRE_PARSE_REQUEST_CEILING_BYTES` (`256`), caps `max_pre_parse_ceiling` at `payload.pre_parse_request_ceiling()`, admits both `SignedStatementOrDecryptedIntegrity` and `SignedStatementOnly` in `admitted_evidence_policies` so downstream stages may tighten policy (`PR-02`), populates `None` for every `PackageHostInputSlot::ALL` single-use slot (`XA-02`), populates all twelve `PackageHostOutputInheritance` rules, all six `PackageHostCrossSlotRelation::ALL` variants, `{Available, Outage}`, `{CtMerkle512_4kV1}`, `{CanonicalBytes64}`, and `{Hashing, Storage, Cas}`, and delegates final validation to `PackageHostMemberDeclaration::try_new`.
//!   Dependency: `PreParseRequestCeiling::try_new` and `PackageHostMemberDeclaration::try_new` from [`package_host_port::declaration`], `NpmPackageHostSettings` accessors from [`crate::settings`], `NpmPackageHostInnerExpectations::fixed`.
//!   Outcome: returns `Ok(NpmPackageHostDeclarationBundle)` whose `member_declaration()` admits both `AliasEvidencePolicy` variants, `performs_irreversible_effect() == false`, and `refusal_can_follow_irreversible_effect() == false`.
//! - `BRANCH-DECLARE-MEMBER-STRICT-SIGNED-ONLY-POLICY`: Condition: `payload.alias_evidence_policy()` equals `AliasEvidencePolicy::SignedStatementOnly`.
//!   Decision: constructs the same static `PackageHostMemberDeclaration` with `admitted_evidence_policies` restricted strictly to `{AliasEvidencePolicy::SignedStatementOnly}` so no stage plan can weaken the operator's signed-statement-only configuration (`PR-02`, `XA-01`).
//!   Dependency: `PreParseRequestCeiling::try_new` and `PackageHostMemberDeclaration::try_new` from [`package_host_port::declaration`], `NpmPackageHostSettings` accessors from [`crate::settings`], `NpmPackageHostInnerExpectations::fixed`.
//!   Outcome: returns `Ok(NpmPackageHostDeclarationBundle)` whose `member_declaration()` admits `AliasEvidencePolicy::SignedStatementOnly` exclusively.
//! - `BRANCH-DECLARE-MEMBER-PORT-DECLARATION-PROPAGATION`: Condition: `PreParseRequestCeiling::try_new` or `PackageHostMemberDeclaration::try_new` returns `Err(error)`.
//!   Decision: propagates the upstream `PackageHostDeclarationError` unchanged inside `NpmPackageHostDeclarationError::PackageHostDeclaration` without swallowing or reclassifying declaration refusals (`XA-01`).
//!   Dependency: `PreParseRequestCeiling::try_new` and `PackageHostMemberDeclaration::try_new` from [`package_host_port::declaration`].
//!   Outcome: returns `Err(NpmPackageHostDeclarationError::PackageHostDeclaration(error))`.
//!
//! Branches (`NpmPackageHostDeclarationBundle` accessors and `admits_execution_key`):
//! - `BRANCH-BUNDLE-ACCESSORS-AND-ADMIT-EXECUTION-KEY`: Condition: caller borrows `member_declaration()`, `inner_expectations()`, or `admitted_settings()`, or invokes `admits_execution_key(&self, key)` with an `ExecutionStageIdempotencyKey` whose `execution_scope_kind()` is `ExecutionIdempotencyScopeKind::StageExecution` or `ExecutionIdempotencyScopeKind::InnerFamilyCall`.
//!   Decision: returns the sealed immutable references and delegates `admits_execution_key` directly to `PackageHostMemberDeclaration::admits_execution_key`, admitting read-only stage and inner-call scopes (`XA-02`, `PR-01`).
//!   Dependency: `PackageHostMemberDeclaration::admits_execution_key` from [`package_host_port::declaration`].
//!   Outcome: returns borrowed `&PackageHostMemberDeclaration`, `&NpmPackageHostInnerExpectations`, `&NpmPackageHostSettings`, or `true`.
//! - `BRANCH-BUNDLE-REFUSE-COMPENSATION-OR-FINALIZER-KEY`: Condition: `admits_execution_key(&self, key)` receives an `ExecutionStageIdempotencyKey` whose `execution_scope_kind()` is `ExecutionIdempotencyScopeKind::SagaCompensation` or `ExecutionIdempotencyScopeKind::SagaFinalizer`.
//!   Decision: delegates to `PackageHostMemberDeclaration::admits_execution_key`, refusing saga compensation and finalizer keys because `adapter-package-host-npm` declares `PackageHostEffectPosture::ReadOnlyNonIrreversible` (`XA-02`).
//!   Dependency: `PackageHostMemberDeclaration::admits_execution_key` from [`package_host_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`verify_npm_package_host_inner_declarations`):
//! - `BRANCH-VERIFY-INNER-HASHING-INCOMPATIBLE`: Condition: `payload.hashing` has `commitment_scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, `security_tier() != HashingSecurityTier::PostQuantumCategory5`, `!accepted_disclosure_modes().contains(&PlaintextRootDisclosureMode::Public)`, or `!accepted_byte_input_roles().contains(&HashingByteInputRole::AsServedPlaintext)`.
//!   Decision: refuses any inner hashing member that cannot compute Option C1 `CtMerkle512_4kV1` post-quantum public plaintext commitments over raw tarball bytes (`PR-02`, `XA-01`).
//!   Dependency: `HashingMemberDeclaration` accessors from [`hashing_port::declaration`].
//!   Outcome: returns `Err(NpmPackageHostDeclarationError::IncompatibleHashingMember { actual_identifier, actual_commitment_scheme, actual_security_tier })`.
//! - `BRANCH-VERIFY-INNER-STORAGE-INCOMPATIBLE`: Condition: `payload.hashing` passes all checks and `payload.storage` lacks `StorageTableSchemaForm::Resolutions { schema_version: StorageSchemaVersion::V1 }` in `accepted_table_schemas()` or lacks `StorageTransactionForm::ReadSnapshot { table_schema: StorageTableSchemaForm::Resolutions { schema_version: StorageSchemaVersion::V1 } }` in `accepted_transaction_forms()`.
//!   Decision: refuses any inner storage member that cannot serve read-only `Resolutions` `V1` snapshots for alias lookup without a local metadata store (`PR-02`, `PR-09`).
//!   Dependency: `StorageDeclaration` accessors from [`storage_port::declaration`].
//!   Outcome: returns `Err(NpmPackageHostDeclarationError::IncompatibleStorageMember { actual_identifier })`.
//! - `BRANCH-VERIFY-INNER-CAS-INCOMPATIBLE`: Condition: `payload.hashing` and `payload.storage` pass all checks and `payload.cas` lacks `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::FieldFrame }` in `accepted_root_forms()`, has `accepted_symlink_policy() != CasSymlinkPolicyForm::ZeroSymlinks`, has `ciphertext_isolation() != CasCiphertextIsolationForm::IndependentFromSeedHostObligations`, has `hit_access_boundary() != CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`, or declares `operation_declaration(CasOperationKind::ServeHit).performs_irreversible_effect() == true`.
//!   Decision: refuses any inner CAS member that violates `ZeroSymlinks`, ciphertext-store isolation, local zero-remote/zero-auth hit serving, or read-only `ServeHit` posture (`XA-02`, `PR-01`, `PR-09`).
//!   Dependency: `CasMemberDeclaration` accessors and `operation_declaration` from [`cas_port::declaration`].
//!   Outcome: returns `Err(NpmPackageHostDeclarationError::IncompatibleCasMember { actual_identifier })`.
//! - `BRANCH-VERIFY-INNER-ALL-COMPATIBLE`: Condition: `payload.hashing`, `payload.storage`, and `payload.cas` all satisfy every expectation of `NpmPackageHostInnerExpectations::fixed()`.
//!   Decision: admits the three inner family member declarations for pre-fold wiring under `PackageHostInnerSelection::{Hashing, Storage, Cas}` (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `HashingMemberDeclaration` from [`hashing_port::declaration`], `StorageDeclaration` from [`storage_port::declaration`], `CasMemberDeclaration` from [`cas_port::declaration`], `NpmPackageHostInnerExpectations::fixed`.
//!   Outcome: returns `Ok(NpmPackageHostInnerExpectations::fixed())`.
//!
//! Branches (`NpmPackageHostDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `NpmPackageHostDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical member identifiers, commitment scheme, security tier, or inner `PackageHostDeclarationError` diagnostics with zero raw secret bytes (`XA-01`, `XA-02`).
//!   Dependency: `PackageHostDeclarationError::fmt`, `HashingIdentifier::name`, `CommitmentSchemeId::name`, `HashingSecurityTier::name`, `StorageIdentifier::name`, `CasIdentifier::name`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE`: Condition: `self` is `NpmPackageHostDeclarationError::PackageHostDeclaration(inner)`.
//!   Decision: exhaustive `match` exposes the carried `PackageHostDeclarationError` reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-NONE`: Condition: `self` is `IncompatibleHashingMember`, `IncompatibleStorageMember`, or `IncompatibleCasMember`.
//!   Decision: exhaustive `match` reports zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_inner;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::fmt;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasOperationKind, CasRootFormDescriptor,
    CasSymlinkPolicyForm,
};
use hashing_port::declaration::{HashingByteInputRole, HashingSecurityTier};
use package_host_port::declaration::{
    AliasEvidencePolicy, MIN_PRE_PARSE_REQUEST_CEILING_BYTES, PackageHostCrossSlotRelation,
    PackageHostInheritedProperty, PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostMemberDeclarationConstructorParams, PackageHostOutputInheritance,
    PackageHostOutputSlot, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
    UpstreamRegistryAvailability,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use storage_port::declaration::{
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::NpmPackageHostSettings;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

const RESOLUTIONS_V1_TABLE_SCHEMA: StorageTableSchemaForm = StorageTableSchemaForm::Resolutions {
    schema_version: StorageSchemaVersion::V1,
};

impl NpmPackageHostInnerExpectations {
    /// Constructs the fixed inner-family capability expectations for `adapter-package-host-npm` (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
    #[must_use]
    pub const fn fixed() -> Self {
        Self {
            required_hashing_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            required_hashing_disclosure_mode: PlaintextRootDisclosureMode::Public,
            required_hashing_byte_input_role: HashingByteInputRole::AsServedPlaintext,
            required_hashing_security_tier: HashingSecurityTier::PostQuantumCategory5,
            required_storage_table_schema: RESOLUTIONS_V1_TABLE_SCHEMA,
            required_storage_transaction_form: StorageTransactionForm::ReadSnapshot {
                table_schema: RESOLUTIONS_V1_TABLE_SCHEMA,
            },
            required_cas_root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            required_cas_operation: CasOperationKind::ServeHit,
            required_cas_symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
            required_cas_ciphertext_isolation:
                CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            required_cas_hit_access_boundary:
                CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        }
    }

    /// Returns the required inner `hashing-port` commitment scheme (`CommitmentSchemeId::CtMerkle512_4kV1`).
    #[must_use]
    pub const fn required_hashing_commitment_scheme(&self) -> CommitmentSchemeId {
        self.required_hashing_commitment_scheme
    }

    /// Returns the required inner `hashing-port` plaintext disclosure mode (`PlaintextRootDisclosureMode::Public`).
    #[must_use]
    pub const fn required_hashing_disclosure_mode(&self) -> PlaintextRootDisclosureMode {
        self.required_hashing_disclosure_mode
    }

    /// Returns the required inner `hashing-port` byte-input role (`HashingByteInputRole::AsServedPlaintext`).
    #[must_use]
    pub const fn required_hashing_byte_input_role(&self) -> HashingByteInputRole {
        self.required_hashing_byte_input_role
    }

    /// Returns the required inner `hashing-port` security tier (`HashingSecurityTier::PostQuantumCategory5`).
    #[must_use]
    pub const fn required_hashing_security_tier(&self) -> HashingSecurityTier {
        self.required_hashing_security_tier
    }

    /// Returns the required inner `storage-port` table schema (`Resolutions { schema_version: V1 }`).
    #[must_use]
    pub const fn required_storage_table_schema(&self) -> StorageTableSchemaForm {
        self.required_storage_table_schema
    }

    /// Returns the required inner `storage-port` transaction form (`ReadSnapshot` over `Resolutions` `V1`).
    #[must_use]
    pub const fn required_storage_transaction_form(&self) -> StorageTransactionForm {
        self.required_storage_transaction_form
    }

    /// Returns the required inner `cas-port` root form (`CtMerkle512PlaintextPublic { codec_kind: FieldFrame }`).
    #[must_use]
    pub const fn required_cas_root_form(&self) -> CasRootFormDescriptor {
        self.required_cas_root_form
    }

    /// Returns the required inner `cas-port` read-only operation (`CasOperationKind::ServeHit`).
    #[must_use]
    pub const fn required_cas_operation(&self) -> CasOperationKind {
        self.required_cas_operation
    }

    /// Returns the required inner `cas-port` symlink policy (`CasSymlinkPolicyForm::ZeroSymlinks`).
    #[must_use]
    pub const fn required_cas_symlink_policy(&self) -> CasSymlinkPolicyForm {
        self.required_cas_symlink_policy
    }

    /// Returns the required inner `cas-port` ciphertext isolation policy (`CasCiphertextIsolationForm::IndependentFromSeedHostObligations`).
    #[must_use]
    pub const fn required_cas_ciphertext_isolation(&self) -> CasCiphertextIsolationForm {
        self.required_cas_ciphertext_isolation
    }

    /// Returns the required inner `cas-port` hit access boundary (`CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`).
    #[must_use]
    pub const fn required_cas_hit_access_boundary(&self) -> CasHitAccessBoundaryForm {
        self.required_cas_hit_access_boundary
    }
}

impl NpmPackageHostDeclarationBundle {
    /// Returns the validated static [`PackageHostMemberDeclaration`].
    #[must_use]
    pub fn member_declaration(&self) -> &PackageHostMemberDeclaration {
        &self.member_declaration
    }

    /// Returns the fixed [`NpmPackageHostInnerExpectations`].
    #[must_use]
    pub fn inner_expectations(&self) -> &NpmPackageHostInnerExpectations {
        &self.inner_expectations
    }

    /// Returns the validated [`NpmPackageHostSettings`] from which this declaration bundle was built.
    #[must_use]
    pub fn admitted_settings(&self) -> &NpmPackageHostSettings {
        &self.admitted_settings
    }

    /// Returns whether `key` is admitted under this member's `ReadOnlyNonIrreversible` execution posture (`XA-02`, `PR-01`).
    #[must_use]
    pub fn admits_execution_key(&self, key: &ExecutionStageIdempotencyKey) -> bool {
        self.member_declaration.admits_execution_key(key)
    }
}

fn npm_output_inheritances() -> BTreeSet<PackageHostOutputInheritance> {
    BTreeSet::from([
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::LoopbackInboundRequest,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
            property: PackageHostInheritedProperty::AuthorityScope,
            source_input_slot: PackageHostInputSlot::LoopbackInboundRequest,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::EvidencePolicy,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::CommitmentScheme,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::DeploymentIdForm,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::MetadataStorePolicy,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::DistTagsTrustClass,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::UpstreamAvailability,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::CommitmentScheme,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::DeploymentIdForm,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
    ])
}

pub(super) fn build_npm_member_declaration_with_min_ceiling(
    payload: NpmPackageHostSettings,
    min_pre_parse_ceiling_bytes: u32,
) -> DeclareNpmPackageHostMemberReturn {
    let min_pre_parse_ceiling =
        PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
            max_bytes: min_pre_parse_ceiling_bytes,
        })
        .map_err(NpmPackageHostDeclarationError::PackageHostDeclaration)?;
    let admitted_evidence_policies = match payload.alias_evidence_policy() {
        AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity => BTreeSet::from([
            AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            AliasEvidencePolicy::SignedStatementOnly,
        ]),
        AliasEvidencePolicy::SignedStatementOnly => {
            BTreeSet::from([AliasEvidencePolicy::SignedStatementOnly])
        }
    };
    let declared_single_use_slot_forms: BTreeMap<_, _> = PackageHostInputSlot::ALL
        .into_iter()
        .map(|slot| (slot, None))
        .collect();
    let member_declaration =
        PackageHostMemberDeclaration::try_new(PackageHostMemberDeclarationConstructorParams {
            identifier: payload.member_identifier(),
            namespace: payload.namespace(),
            authority_scope: payload.authority_scope(),
            min_pre_parse_ceiling,
            max_pre_parse_ceiling: payload.pre_parse_request_ceiling(),
            admitted_evidence_policies,
            admitted_upstream_availabilities: BTreeSet::from([
                UpstreamRegistryAvailability::Available,
                UpstreamRegistryAvailability::Outage,
            ]),
            accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
            accepted_deployment_id_forms: BTreeSet::from([
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ]),
            metadata_store_policy: payload.metadata_store_policy(),
            dist_tags_trust: payload.dist_tags_trust(),
            declared_single_use_slot_forms,
            output_inheritances: npm_output_inheritances(),
            cross_slot_relations: BTreeSet::from(PackageHostCrossSlotRelation::ALL),
            fixed_inner_selections: BTreeSet::from(NPM_PACKAGE_HOST_INNER_SELECTIONS),
            effect_posture: NPM_PACKAGE_HOST_EFFECT_POSTURE,
            crash_repetition: NPM_PACKAGE_HOST_CRASH_REPETITION,
            can_raise_post_admission_refusal: true,
        })
        .map_err(NpmPackageHostDeclarationError::PackageHostDeclaration)?;
    Ok(NpmPackageHostDeclarationBundle {
        member_declaration,
        inner_expectations: NpmPackageHostInnerExpectations::fixed(),
        admitted_settings: payload,
    })
}

/// Translates validated [`NpmPackageHostSettings`] into the static [`NpmPackageHostDeclarationBundle`] ahead of DAG fold admission (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-DECLARE-MEMBER-STRICT-SIGNED-ONLY-POLICY
/// // Contract: declare_npm_package_host_member seals a read-only zero-metadata-store PackageHostMemberDeclaration whose admitted_evidence_policies allow tightening but never loosening.
/// // Arrange: validated NpmPackageHostSettings under SignedStatementOnly.
/// // Act: invoke declare_npm_package_host_member.
/// // Assert: returns a non-irreversible declaration admitting SignedStatementOnly exclusively.
/// use std::collections::BTreeSet;
/// use adapter_package_host_npm::declaration::{
///     DeclareNpmPackageHostMemberDeps, DeclareNpmPackageHostMemberParams,
///     NpmPackageHostDeclarationError, declare_npm_package_host_member,
/// };
/// use adapter_package_host_npm::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CANONICAL_REGISTRY_HOST, DEFAULT_LOOPBACK_BIND_PORT,
///     DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS, DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES,
///     NpmPackageHostSettings, NpmPackageHostSettingsConstructorParams,
///     NpmPackageHostSettingsSchemaVersion,
/// };
/// use package_host_port::declaration::AliasEvidencePolicy;
///
/// // Arrange
/// let settings = NpmPackageHostSettings::try_new(NpmPackageHostSettingsConstructorParams {
///     schema_version: NpmPackageHostSettingsSchemaVersion::V1,
///     loopback_bind_port: DEFAULT_LOOPBACK_BIND_PORT,
///     pre_parse_request_ceiling_bytes: DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES,
///     canonical_registry_host: DEFAULT_CANONICAL_REGISTRY_HOST.to_owned(),
///     alias_evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
///     call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
///     max_concurrent_loopback_requests: DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
/// })
/// .unwrap_or_else(|err| panic!("valid settings must construct: {err}"));
/// let deps = DeclareNpmPackageHostMemberDeps {};
/// let params = DeclareNpmPackageHostMemberParams {};
///
/// // Act
/// let bundle = declare_npm_package_host_member(&deps, params, settings)?;
///
/// // Assert
/// assert_eq!(
///     bundle.member_declaration().admitted_evidence_policies(),
///     &BTreeSet::from([AliasEvidencePolicy::SignedStatementOnly])
/// );
/// assert!(!bundle.member_declaration().performs_irreversible_effect());
/// # Ok::<(), NpmPackageHostDeclarationError>(())
/// ```
pub fn declare_npm_package_host_member(
    _deps: &DeclareNpmPackageHostMemberDeps,
    _params: DeclareNpmPackageHostMemberParams,
    payload: NpmPackageHostSettings,
) -> DeclareNpmPackageHostMemberReturn {
    build_npm_member_declaration_with_min_ceiling(payload, MIN_PRE_PARSE_REQUEST_CEILING_BYTES)
}

/// Verifies pre-fold compatibility of declared inner `hashing-port`, `storage-port`, and `cas-port` member declarations against [`NpmPackageHostInnerExpectations::fixed`] (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-VERIFY-INNER-ALL-COMPATIBLE
/// // Contract: verify_npm_package_host_inner_declarations admits compatible Option C1 hashing, Resolutions V1 ReadSnapshot storage, and zero-symlink FieldFrame CAS declarations.
/// // Arrange: compatible HashingMemberDeclaration, StorageDeclaration, and CasMemberDeclaration.
/// // Act: call verify_npm_package_host_inner_declarations.
/// // Assert: returns Ok(NpmPackageHostInnerExpectations::fixed()).
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), adapter_package_host_npm::declaration::NpmPackageHostDeclarationError> {
/// use adapter_package_host_npm::declaration::{
///     NpmPackageHostInnerDeclarationsPayload, NpmPackageHostInnerExpectations,
///     VerifyNpmPackageHostInnerDeclarationsDeps, VerifyNpmPackageHostInnerDeclarationsParams,
///     verify_npm_package_host_inner_declarations,
/// };
/// use cas_port::declaration::{
///     CasMemberDeclarationConstructorParamsOverrides, build_cas_member_declaration,
/// };
/// use hashing_port::declaration::{
///     HashingMemberDeclarationConstructorParamsOverrides, build_hashing_member_declaration,
/// };
/// use storage_port::declaration::{
///     StorageDeclarationConstructorParamsOverrides, build_storage_declaration,
/// };
///
/// // Arrange
/// let deps = VerifyNpmPackageHostInnerDeclarationsDeps {};
/// let params = VerifyNpmPackageHostInnerDeclarationsParams {};
/// let hashing =
///     build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides::default());
/// let storage =
///     build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
/// let cas = build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides::default());
/// let payload = NpmPackageHostInnerDeclarationsPayload {
///     hashing: &hashing,
///     storage: &storage,
///     cas: &cas,
/// };
///
/// // Act
/// let verified = verify_npm_package_host_inner_declarations(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(verified, NpmPackageHostInnerExpectations::fixed());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
pub fn verify_npm_package_host_inner_declarations(
    _deps: &VerifyNpmPackageHostInnerDeclarationsDeps,
    _params: VerifyNpmPackageHostInnerDeclarationsParams,
    payload: NpmPackageHostInnerDeclarationsPayload<'_>,
) -> VerifyNpmPackageHostInnerDeclarationsReturn {
    let expected = NpmPackageHostInnerExpectations::fixed();
    let hashing_compatible = payload.hashing.commitment_scheme_id()
        == expected.required_hashing_commitment_scheme()
        && payload.hashing.security_tier() == expected.required_hashing_security_tier()
        && payload
            .hashing
            .accepted_disclosure_modes()
            .contains(&expected.required_hashing_disclosure_mode())
        && payload
            .hashing
            .accepted_byte_input_roles()
            .contains(&expected.required_hashing_byte_input_role());
    if !hashing_compatible {
        return Err(NpmPackageHostDeclarationError::IncompatibleHashingMember {
            actual_identifier: payload.hashing.identifier(),
            actual_commitment_scheme: payload.hashing.commitment_scheme_id(),
            actual_security_tier: payload.hashing.security_tier(),
        });
    }

    let storage_compatible = payload
        .storage
        .accepted_table_schemas()
        .contains(&expected.required_storage_table_schema())
        && payload
            .storage
            .accepted_transaction_forms()
            .contains(&expected.required_storage_transaction_form());
    if !storage_compatible {
        return Err(NpmPackageHostDeclarationError::IncompatibleStorageMember {
            actual_identifier: payload.storage.member_id(),
        });
    }

    let cas_compatible = payload
        .cas
        .accepted_root_forms()
        .contains(&expected.required_cas_root_form())
        && payload.cas.accepted_symlink_policy() == expected.required_cas_symlink_policy()
        && payload.cas.ciphertext_isolation() == expected.required_cas_ciphertext_isolation()
        && payload.cas.hit_access_boundary() == expected.required_cas_hit_access_boundary()
        && !payload
            .cas
            .operation_declaration(expected.required_cas_operation())
            .performs_irreversible_effect();
    if !cas_compatible {
        return Err(NpmPackageHostDeclarationError::IncompatibleCasMember {
            actual_identifier: payload.cas.identifier(),
        });
    }

    Ok(expected)
}

impl fmt::Display for NpmPackageHostDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackageHostDeclaration(inner) => {
                write!(f, "package-host declaration error: {inner}")
            }
            Self::IncompatibleHashingMember {
                actual_identifier,
                actual_commitment_scheme,
                actual_security_tier,
            } => write!(
                f,
                "incompatible inner hashing member `{}` (scheme `{}`, security tier `{}`): npm package host requires Option C1 ct_merkle_512_4k_v1 post_quantum_category_5 public as_served_plaintext",
                actual_identifier.name(),
                actual_commitment_scheme.name(),
                actual_security_tier.name()
            ),
            Self::IncompatibleStorageMember { actual_identifier } => write!(
                f,
                "incompatible inner storage member `{}`: npm package host requires resolutions v1 read_snapshot capability",
                actual_identifier.name()
            ),
            Self::IncompatibleCasMember { actual_identifier } => write!(
                f,
                "incompatible inner CAS member `{}`: npm package host requires ct_merkle_512_plaintext_public field_frame, zero_symlinks, ciphertext isolation, local hit access boundary, and read-only serve_hit",
                actual_identifier.name()
            ),
        }
    }
}

impl StdError for NpmPackageHostDeclarationError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::PackageHostDeclaration(inner) => Some(inner),
            Self::IncompatibleHashingMember { .. }
            | Self::IncompatibleStorageMember { .. }
            | Self::IncompatibleCasMember { .. } => None,
        }
    }
}
