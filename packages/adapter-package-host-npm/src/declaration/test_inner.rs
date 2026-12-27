//! Unit tests for `verify_npm_package_host_inner_declarations` and `NpmPackageHostDeclarationError` in [`super`].

use std::collections::BTreeSet;
use std::error::Error as StdError;

use cas_port::declaration::{
    CasIdentifier, CasMemberDeclarationConstructorParamsOverrides, CasRootFormDescriptor,
    build_cas_member_declaration,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides,
    HashingSecurityTier, build_hashing_member_declaration,
};
use package_host_port::declaration::PackageHostDeclarationError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use storage_port::declaration::{
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier, StorageSchemaVersion,
    StorageTableSchemaForm, StorageTransactionForm, build_storage_declaration,
};

use super::{
    NpmPackageHostDeclarationError, NpmPackageHostInnerDeclarationsPayloadOverrides,
    NpmPackageHostInnerExpectations, VerifyNpmPackageHostInnerDeclarationsDepsOverrides,
    VerifyNpmPackageHostInnerDeclarationsFn, VerifyNpmPackageHostInnerDeclarationsParamsOverrides,
    build_npm_package_host_inner_declarations_payload,
    build_verify_npm_package_host_inner_declarations_deps,
    build_verify_npm_package_host_inner_declarations_params,
    verify_npm_package_host_inner_declarations,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-VERIFY-INNER-ALL-COMPATIBLE
/// Contract: `verify_npm_package_host_inner_declarations` admits compatible Option C1 hashing, `Resolutions` `V1` `ReadSnapshot` storage, and `FieldFrame` `ZeroSymlinks` local CAS declarations.
/// Arrange: default compatible `HashingMemberDeclaration`, `StorageDeclaration`, and `CasMemberDeclaration` wrapped in `NpmPackageHostInnerDeclarationsPayload`.
/// Act: invoke `verify_npm_package_host_inner_declarations` through its `VerifyNpmPackageHostInnerDeclarationsFn` signature.
/// Assert: returns `Ok(NpmPackageHostInnerExpectations::fixed())`.
#[test]
fn verify_inner_declarations_admits_compatible_members() {
    // Arrange
    let verify_fn: VerifyNpmPackageHostInnerDeclarationsFn =
        verify_npm_package_host_inner_declarations;
    let deps = build_verify_npm_package_host_inner_declarations_deps(
        VerifyNpmPackageHostInnerDeclarationsDepsOverrides::default(),
    );
    let params = build_verify_npm_package_host_inner_declarations_params(
        VerifyNpmPackageHostInnerDeclarationsParamsOverrides::default(),
    );
    let hashing = build_hashing_member_declaration(
        HashingMemberDeclarationConstructorParamsOverrides::default(),
    );
    let storage =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let cas =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides::default());
    let payload = build_npm_package_host_inner_declarations_payload(
        &hashing,
        &storage,
        &cas,
        NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
    );

    // Act
    let result = verify_fn(&deps, params, payload);

    // Assert
    assert_eq!(result, Ok(NpmPackageHostInnerExpectations::fixed()));
} // verify_inner_declarations_admits_compatible_members

/// Covers: XA-01, PR-02, BRANCH-VERIFY-INNER-HASHING-INCOMPATIBLE
/// Contract: `verify_npm_package_host_inner_declarations` refuses any hashing member lacking `CtMerkle512_4kV1`, `PostQuantumCategory5`, `Public` disclosure mode, or `AsServedPlaintext` byte input role.
/// Arrange: incompatible hashing declarations (classical `Blake3Bao`, `CtMerkle` missing `Public` disclosure, `CtMerkle` missing `AsServedPlaintext` input role) paired with valid storage and CAS declarations.
/// Act: invoke `verify_npm_package_host_inner_declarations` on each incompatible hashing declaration.
/// Assert: each returns `Err(NpmPackageHostDeclarationError::IncompatibleHashingMember { .. })` carrying the actual identifier, scheme, and security tier.
#[test]
fn verify_inner_declarations_refuses_incompatible_hashing_members() {
    // Arrange
    let deps = build_verify_npm_package_host_inner_declarations_deps(
        VerifyNpmPackageHostInnerDeclarationsDepsOverrides::default(),
    );
    let params = build_verify_npm_package_host_inner_declarations_params(
        VerifyNpmPackageHostInnerDeclarationsParamsOverrides::default(),
    );
    let storage =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let cas =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides::default());
    let blake3_hashing =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let keyed_only_hashing =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_disclosure_modes: Some(BTreeSet::from([PlaintextRootDisclosureMode::Keyed])),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let no_plaintext_role_hashing =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_byte_input_roles: Some(BTreeSet::from([
                HashingByteInputRole::EncryptedPayload,
            ])),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let blake3_err = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &blake3_hashing,
            &storage,
            &cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );
    let keyed_only_err = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &keyed_only_hashing,
            &storage,
            &cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );
    let no_plaintext_role_err = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &no_plaintext_role_hashing,
            &storage,
            &cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        blake3_err,
        Err(NpmPackageHostDeclarationError::IncompatibleHashingMember {
            actual_identifier: HashingIdentifier::Blake3Bao,
            actual_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            actual_security_tier: HashingSecurityTier::Classical128,
        })
    );
    assert_eq!(
        keyed_only_err,
        Err(NpmPackageHostDeclarationError::IncompatibleHashingMember {
            actual_identifier: HashingIdentifier::CtMerkle,
            actual_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_security_tier: HashingSecurityTier::PostQuantumCategory5,
        })
    );
    assert_eq!(
        no_plaintext_role_err,
        Err(NpmPackageHostDeclarationError::IncompatibleHashingMember {
            actual_identifier: HashingIdentifier::CtMerkle,
            actual_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_security_tier: HashingSecurityTier::PostQuantumCategory5,
        })
    );
} // verify_inner_declarations_refuses_incompatible_hashing_members

/// Covers: PR-02, PR-09, BRANCH-VERIFY-INNER-STORAGE-INCOMPATIBLE
/// Contract: `verify_npm_package_host_inner_declarations` refuses any storage member lacking `Resolutions` `V1` table schema or `ReadSnapshot` transaction form for `Resolutions` `V1`.
/// Arrange: valid hashing and CAS declarations paired with storage declarations omitting `Resolutions` table schema or omitting `ReadSnapshot` over `Resolutions`.
/// Act: invoke `verify_npm_package_host_inner_declarations` on both incompatible storage declarations.
/// Assert: each returns `Err(NpmPackageHostDeclarationError::IncompatibleStorageMember { actual_identifier: StorageIdentifier::Redb })`.
#[test]
fn verify_inner_declarations_refuses_incompatible_storage_members() {
    // Arrange
    let deps = build_verify_npm_package_host_inner_declarations_deps(
        VerifyNpmPackageHostInnerDeclarationsDepsOverrides::default(),
    );
    let params = build_verify_npm_package_host_inner_declarations_params(
        VerifyNpmPackageHostInnerDeclarationsParamsOverrides::default(),
    );
    let hashing = build_hashing_member_declaration(
        HashingMemberDeclarationConstructorParamsOverrides::default(),
    );
    let cas =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let resolutions_schema = StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };
    let missing_resolutions_table =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
            accepted_transaction_forms: Some(BTreeSet::from([
                StorageTransactionForm::ReadSnapshot {
                    table_schema: jobs_schema,
                },
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let write_only_resolutions =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            accepted_table_schemas: Some(BTreeSet::from([resolutions_schema])),
            accepted_transaction_forms: Some(BTreeSet::from([
                StorageTransactionForm::AtomicWrite {
                    table_schema: resolutions_schema,
                },
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let missing_table_err = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &hashing,
            &missing_resolutions_table,
            &cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );
    let write_only_err = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &hashing,
            &write_only_resolutions,
            &cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        missing_table_err,
        Err(NpmPackageHostDeclarationError::IncompatibleStorageMember {
            actual_identifier: StorageIdentifier::Redb,
        })
    );
    assert_eq!(
        write_only_err,
        Err(NpmPackageHostDeclarationError::IncompatibleStorageMember {
            actual_identifier: StorageIdentifier::Redb,
        })
    );
} // verify_inner_declarations_refuses_incompatible_storage_members

/// Covers: XA-02, PR-01, PR-09, BRANCH-VERIFY-INNER-CAS-INCOMPATIBLE
/// Contract: `verify_npm_package_host_inner_declarations` refuses any CAS member lacking `CtMerkle512PlaintextPublic { codec_kind: FieldFrame }`.
/// Arrange: valid hashing and storage declarations paired with a CAS member accepting only `MerkleCodecKind::EvmAbi`.
/// Act: invoke `verify_npm_package_host_inner_declarations`.
/// Assert: returns `Err(NpmPackageHostDeclarationError::IncompatibleCasMember { actual_identifier: CasIdentifier::Filesystem })`.
#[test]
fn verify_inner_declarations_refuses_incompatible_cas_member() {
    // Arrange
    let deps = build_verify_npm_package_host_inner_declarations_deps(
        VerifyNpmPackageHostInnerDeclarationsDepsOverrides::default(),
    );
    let params = build_verify_npm_package_host_inner_declarations_params(
        VerifyNpmPackageHostInnerDeclarationsParamsOverrides::default(),
    );
    let hashing = build_hashing_member_declaration(
        HashingMemberDeclarationConstructorParamsOverrides::default(),
    );
    let storage =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let evm_only_cas =
        build_cas_member_declaration(CasMemberDeclarationConstructorParamsOverrides {
            accepted_root_forms: Some(BTreeSet::from([
                CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            ])),
            ..CasMemberDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let result = verify_npm_package_host_inner_declarations(
        &deps,
        params,
        build_npm_package_host_inner_declarations_payload(
            &hashing,
            &storage,
            &evm_only_cas,
            NpmPackageHostInnerDeclarationsPayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        result,
        Err(NpmPackageHostDeclarationError::IncompatibleCasMember {
            actual_identifier: CasIdentifier::Filesystem,
        })
    );
} // verify_inner_declarations_refuses_incompatible_cas_member

/// Covers: XA-01, XA-02, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: `NpmPackageHostDeclarationError` is `Send + Sync + 'static`, formats secret-free canonical diagnostics across all four variants, delegates `Error::source()` on `PackageHostDeclaration`, and returns `None` on member-incompatibility variants.
/// Arrange: all four `NpmPackageHostDeclarationError` variants.
/// Act: format each via `Display` and inspect `std::error::Error::source()`.
/// Assert: `PackageHostDeclaration` delegates `source()` to its inner error; the three incompatibility variants return `source() == None`; every display string carries canonical member identifiers and zero secret text.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<NpmPackageHostDeclarationError>();
    let inner = PackageHostDeclarationError::IncompleteMemberDeclaration;
    let wrapped = NpmPackageHostDeclarationError::PackageHostDeclaration(inner.clone());
    let bad_hashing = NpmPackageHostDeclarationError::IncompatibleHashingMember {
        actual_identifier: HashingIdentifier::Blake3Bao,
        actual_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        actual_security_tier: HashingSecurityTier::Classical128,
    };
    let bad_storage = NpmPackageHostDeclarationError::IncompatibleStorageMember {
        actual_identifier: StorageIdentifier::Redb,
    };
    let bad_cas = NpmPackageHostDeclarationError::IncompatibleCasMember {
        actual_identifier: CasIdentifier::Filesystem,
    };

    // Act
    let wrapped_text = wrapped.to_string();
    let hashing_text = bad_hashing.to_string();
    let storage_text = bad_storage.to_string();
    let cas_text = bad_cas.to_string();

    // Assert
    assert_eq!(
        wrapped.source().map(ToString::to_string),
        Some(inner.to_string())
    );
    assert!(bad_hashing.source().is_none());
    assert!(bad_storage.source().is_none());
    assert!(bad_cas.source().is_none());
    assert!(wrapped_text.contains(&inner.to_string()));
    assert!(hashing_text.contains(HashingIdentifier::Blake3Bao.name()));
    assert!(hashing_text.contains(CommitmentSchemeId::Blake3Bao1k.name()));
    assert!(hashing_text.contains(HashingSecurityTier::Classical128.name()));
    assert!(storage_text.contains(StorageIdentifier::Redb.name()));
    assert!(cas_text.contains(CasIdentifier::Filesystem.name()));
} // declaration_error_display_and_source_cover_all_variants
