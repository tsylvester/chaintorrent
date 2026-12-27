//! Shared test fixtures and unit tests covering `FilesystemCasAdapter::try_new`, inspectors, and metadata-only `Debug` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use cas_port::declaration::CasIdentifier;
use cas_port::error::CasDisposition;
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams, FilesystemSubstituteState,
    SUBSTITUTE_INTEGRITY_KEY_BYTES,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParams,
    IdempotencyStoreSubstituteState, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
};
use storage_port::call::{
    SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::port_substitute::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParams, StorageSubstituteServiceState,
};

use crate::error::FilesystemCasErrorCauseKind;

use super::{
    FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES, FilesystemCasAdapter,
    FilesystemCasAdapterConstructorParams, FilesystemCasAdapterConstructorParamsOverrides,
    FilesystemCasAdapterDeps, FilesystemCasAdapterDepsOverrides,
    build_cas_plaintext_filesystem_declaration, build_cas_plaintext_storage_declaration,
    build_default_cas_fingerprint_key, build_default_cas_settings, build_filesystem_cas_adapter,
    build_filesystem_cas_adapter_deps,
};

pub(super) fn make_ct_merkle_hashing_deps() -> HashingCallDeps {
    let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .expect("empty ct-merkle settings valid");
    let decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(settings),
    })
    .expect("canonical ct-merkle declaration valid");
    let member_decl = decl.member_declaration().clone();
    let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings,
        declaration: decl,
    });
    HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: member_decl,
                port: Arc::new(concrete),
            },
        )]),
    }
}

pub(super) fn make_wired_deps(
    fs_state: FilesystemSubstituteState,
    storage_state: StorageSubstituteServiceState,
) -> FilesystemCasAdapterDeps {
    let fs_decl = build_cas_plaintext_filesystem_declaration();
    let integrity_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        },
        secret_bytes: vec![0x4B_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES],
    })
    .expect("valid integrity key");
    let fs_port = Arc::new(
        FilesystemPortSubstitute::try_new(FilesystemPortSubstituteConstructorParams {
            declaration: fs_decl.clone(),
            initial_state: fs_state,
            integrity_key,
        })
        .expect("valid fs substitute"),
    );

    let store_decl = build_idempotency_store_declaration(Default::default());
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x63_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES],
    })
    .expect("valid wrapping key");
    let store_sub: Arc<dyn IIdempotencyStorePort> = Arc::new(
        IdempotencyStorePortSubstitute::try_new(IdempotencyStorePortSubstituteConstructorParams {
            declaration: store_decl.clone(),
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis: 1_700_000_000_000,
            wrapping_key,
            confined_namespace: None,
        })
        .expect("valid idempotency substitute"),
    );
    let idemp_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_sub,
            },
        )]),
    };

    let storage_decl = build_cas_plaintext_storage_declaration();
    let storage_port: SharedStoragePort = Arc::new(InMemoryStoragePort::new(
        InMemoryStoragePortConstructorParams {
            declaration: storage_decl.clone(),
            initial_state: storage_state,
        },
    ));
    let storage_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
        members: vec![StorageRegisteredMember {
            declaration: storage_decl,
            port: storage_port,
        }],
    })
    .expect("valid storage deps");

    build_filesystem_cas_adapter_deps(
        fs_port,
        idemp_deps,
        make_ct_merkle_hashing_deps(),
        storage_deps,
        FilesystemCasAdapterDepsOverrides {
            filesystem_declaration: Some(fs_decl),
            ..FilesystemCasAdapterDepsOverrides::default()
        },
    )
}

pub(super) fn make_stage_key(scope_kind: IdempotencyScopeKind, salt: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [salt.max(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [salt.wrapping_add(1).max(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid stage key")
}

pub(super) fn make_public_ticket(bytes: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .expect("valid public ticket")
}

/// Covers: PR-04, XA-04, BRANCH-ADAPTER-TRY-NEW-REJECT-FINGERPRINT-KEY
/// Contract: FilesystemCasAdapter::try_new refuses wrong key form and all-zero 32-byte keys with SecretMaterialForbidden without leaking raw bytes.
/// Arrange: one WrappingKey SecretWrapper and one all-zero 32-byte DerivedKeyMaterial SecretWrapper.
/// Act: invoke FilesystemCasAdapter::try_new with each invalid key.
/// Assert: both return Err(FilesystemCasError) with SecretMaterialForbidden and ValueRefusal disposition.
#[test]
fn try_new_rejects_invalid_and_all_zero_fingerprint_keys() {
    // Arrange
    let wrong_form_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        },
        secret_bytes: vec![0x99_u8; FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES],
    })
    .expect("valid wrapping key");
    let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES],
    })
    .expect("valid zero key");

    // Act
    let err_wrong_form = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
        settings: build_default_cas_settings(),
        fingerprint_key: wrong_form_key,
        deps: make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
    })
    .expect_err("wrong key form must fail");
    let err_zero = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
        settings: build_default_cas_settings(),
        fingerprint_key: zero_key,
        deps: make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
    })
    .expect_err("all-zero key must fail");

    // Assert
    assert_eq!(
        err_wrong_form.cause_kind(),
        FilesystemCasErrorCauseKind::SecretMaterialForbidden
    );
    assert_eq!(
        err_zero.cause_kind(),
        FilesystemCasErrorCauseKind::SecretMaterialForbidden
    );
    assert_eq!(err_zero.disposition(), CasDisposition::ValueRefusal);
} // try_new_rejects_invalid_and_all_zero_fingerprint_keys

/// Covers: PR-04, PR-05, XA-04, BRANCH-ADAPTER-TRY-NEW-REJECT-UNWIRED-COLLABORATOR
/// Contract: FilesystemCasAdapter::try_new refuses non-PlaintextCasStore filesystem scope and missing collaborator registrations fail-closed.
/// Arrange: one deps bundle with ConfigurationStore holder scope and one deps bundle with empty hashing members.
/// Act: invoke FilesystemCasAdapter::try_new with each miswired deps bundle.
/// Assert: both return Err(FilesystemCasError) with ValueRefusal disposition.
#[test]
fn try_new_rejects_misscoped_or_unwired_collaborators() {
    // Arrange
    let wrong_scope_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: true,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::new(),
        max_supported_io_bytes: 1_048_576,
        max_supported_deadline_millis: 15_000,
    })
    .expect("valid config-store declaration");
    let mut deps_wrong_scope = make_wired_deps(
        FilesystemSubstituteState::Healthy,
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
    );
    deps_wrong_scope.filesystem_declaration = wrong_scope_decl;

    let mut deps_missing_hash = make_wired_deps(
        FilesystemSubstituteState::Healthy,
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
    );
    deps_missing_hash.hashing_deps.members.clear();

    // Act
    let err_scope = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
        settings: build_default_cas_settings(),
        fingerprint_key: build_default_cas_fingerprint_key(),
        deps: deps_wrong_scope,
    })
    .expect_err("wrong holder scope must fail");
    let err_hash = FilesystemCasAdapter::try_new(FilesystemCasAdapterConstructorParams {
        settings: build_default_cas_settings(),
        fingerprint_key: build_default_cas_fingerprint_key(),
        deps: deps_missing_hash,
    })
    .expect_err("missing hashing member must fail");

    // Assert
    assert_eq!(err_scope.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        err_scope.cause_kind(),
        FilesystemCasErrorCauseKind::BoundaryFailure
    );
    assert_eq!(err_hash.disposition(), CasDisposition::ValueRefusal);
} // try_new_rejects_misscoped_or_unwired_collaborators

/// Covers: PR-04, PR-05, PR-06, BRANCH-ADAPTER-TRY-NEW-VALID-AND-INSPECT
/// Contract: FilesystemCasAdapter::try_new derives settings-bound declaration, exposes inspectors, and formats metadata-only Debug with zero secret bytes.
/// Arrange: valid 32-byte DerivedKeyMaterial SecretWrapper with sentinel marker bytes and wired collaborator deps.
/// Act: build FilesystemCasAdapter and format via Debug.
/// Assert: inspectors match expected metadata and Debug omits the raw secret marker bytes.
#[test]
fn try_new_valid_exposes_inspectors_and_secret_free_debug() {
    // Arrange
    let secret_marker = b"SUPER_SECRET_KEY_BYTES_32_CHARS!".to_vec();
    let key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        },
        secret_bytes: secret_marker,
    })
    .expect("valid secret key");
    let deps = make_wired_deps(
        FilesystemSubstituteState::Healthy,
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
    );

    // Act
    let adapter = build_filesystem_cas_adapter(
        deps,
        FilesystemCasAdapterConstructorParamsOverrides {
            fingerprint_key: Some(key),
            ..FilesystemCasAdapterConstructorParamsOverrides::default()
        },
    );
    let debug_text = format!("{adapter:?}");

    // Assert
    assert_eq!(adapter.member_identifier(), CasIdentifier::Filesystem);
    assert_eq!(
        adapter.fingerprint_key_form(),
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        }
    );
    assert_eq!(
        adapter.declaration().identifier(),
        CasIdentifier::Filesystem
    );
    assert_eq!(
        adapter.settings().cas_root_path().as_str(),
        "/var/lib/chaintorrent/plaintext-cas"
    );
    assert!(debug_text.contains("FilesystemCasAdapter"));
    assert!(!debug_text.contains("SUPER_SECRET_KEY_BYTES_32_CHARS!"));
} // try_new_valid_exposes_inspectors_and_secret_free_debug
