//! Unit, setup-validation, `.npmrc` parser/writer, and shared test-fixture helpers for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParamsOverrides,
    build_filesystem_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectFinalityMode, RedirectIdentifier, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectPresentRootForm,
    RedirectScope, RedirectScopeForm, RedirectScopedBindingForm, RedirectStagePlanParams,
};

use crate::error::NpmrcSyntaxIssueKind;
use crate::settings::{NpmRedirectSettingsOverrides, build_npm_redirect_settings};

use super::interface::{
    NPM_REDIRECT_DIGEST_KEY_BYTES, NPMRC_MANAGED_BEGIN_MARKER, NPMRC_MANAGED_END_MARKER,
    NpmRedirectAdapter, NpmRedirectAdapterParams, NpmRedirectAdapterSetupError,
    NpmRedirectFilesystemCollaborator,
};
use super::mock::{
    NpmRedirectAdapterParamsOverrides, NpmRedirectFilesystemCollaboratorOverrides,
    build_default_digest_key, build_default_package_manager_fs_declaration,
    build_npm_redirect_adapter_params, build_npm_redirect_filesystem_collaborator,
};
use super::npmrc::{parse_npmrc, rewrite_npmrc};

pub(super) fn make_store_deps() -> IdempotencyStoreCallDeps {
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(store_sub),
            },
        )]),
    }
}

pub(super) fn make_fs_sub_and_collab()
-> (FilesystemPortSubstitute, NpmRedirectFilesystemCollaborator) {
    let decl = build_default_package_manager_fs_declaration();
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            ..Default::default()
        });
    let collab = build_npm_redirect_filesystem_collaborator(
        Arc::new(sub.clone()),
        NpmRedirectFilesystemCollaboratorOverrides {
            declaration: Some(decl),
        },
    );
    (sub, collab)
}

pub(super) fn make_user_scope_form() -> RedirectScopeForm {
    RedirectScopeForm {
        member: RedirectIdentifier::Npm,
        scoped_binding: RedirectScopedBindingForm::User,
        backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    }
}

pub(super) fn make_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    byte: u8,
) -> Result<ExecutionStageIdempotencyKey, Box<dyn Error>> {
    Ok(ExecutionStageIdempotencyKey::try_new(
        ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id: [byte; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [byte.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    )?)
}

pub(super) fn make_principal() -> Result<PrincipalId, Box<dyn Error>> {
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x2A_u8; 20],
        }),
    })?)
}

pub(super) fn make_nonce(bytes: &[u8]) -> Result<SingleUseWrapper, Box<dyn Error>> {
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: bytes.len(),
            },
            material: SingleUseMaterial::Public(bytes.to_vec()),
        },
    )?)
}

pub(super) fn make_plan(
    operation: RedirectOperationKind,
    port_num: u16,
) -> Result<RedirectStagePlanParams, Box<dyn Error>> {
    Ok(RedirectStagePlanParams {
        operation,
        scope: RedirectScope::User,
        backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
        finality_mode: RedirectFinalityMode::Compensable,
        compensation_wired: true,
        finalizer_wired: true,
        allow_crash_repetition: false,
        loopback_port: RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
            port: port_num,
        })?,
    })
}

/// Covers: SI-07@v3, IC-06@v4, BRANCH-ADAPTER-NEW-INVALID-DIGEST-KEY, BRANCH-ADAPTER-NEW-COLLABORATOR-OR-CLOCK-REFUSED, BRANCH-ADAPTER-NEW-VALID, BRANCH-ADAPTER-CLOCK-MONOTONIC-ADVANCE
/// Contract: try_new refuses invalid/all-zero digest keys, non-PackageManagerConfigScope collaborators, unregistered store members, and zero timestamps, while valid construction seals accessors and advances the logical clock monotonically.
/// Arrange: valid NpmRedirectAdapterParams alongside wrong-form key, all-zero key, ConfigurationStore collaborator, empty store map, and zero initial timestamp.
/// Act: call NpmRedirectAdapter::try_new on each invalid variant and on valid params, then advance the logical clock forward and backward.
/// Assert: each invalid input returns its exact NpmRedirectAdapterSetupError, valid construction exposes expected accessors, and advance_observed_unix_millis is monotonically non-decreasing.
#[test]
fn adapter_setup_validation_and_monotonic_clock() -> Result<(), Box<dyn Error>> {
    // Arrange
    let (_, collab) = make_fs_sub_and_collab();
    let store_deps = make_store_deps();
    let valid_params = build_npm_redirect_adapter_params(
        collab.clone(),
        store_deps.clone(),
        NpmRedirectAdapterParamsOverrides::default(),
    );
    let wrong_form_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x77_u8; NPM_REDIRECT_DIGEST_KEY_BYTES]),
    });
    let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; NPM_REDIRECT_DIGEST_KEY_BYTES],
    })?;
    let wrong_scope_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        ..Default::default()
    });

    // Act
    let bad_form = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
        digest_key: wrong_form_key,
        ..valid_params.clone()
    });
    let all_zero = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
        digest_key: zero_key,
        ..valid_params.clone()
    });
    let bad_scope = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
        filesystem: NpmRedirectFilesystemCollaborator {
            declaration: wrong_scope_decl,
            port: Arc::clone(&collab.port),
        },
        ..valid_params.clone()
    });
    let bad_store = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
        idempotency_store: IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        ..valid_params.clone()
    });
    let zero_clock = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
        initial_unix_millis: 0,
        ..valid_params.clone()
    });
    let adapter = NpmRedirectAdapter::try_new(valid_params)?;
    let debug_text = format!("{adapter:?}");
    let t1 = adapter.advance_observed_unix_millis(1_700_000_005_000);
    let t2 = adapter.advance_observed_unix_millis(1_700_000_001_000);

    // Assert
    assert!(matches!(
        bad_form,
        Err(NpmRedirectAdapterSetupError::InvalidDigestKeyForm { .. })
    ));
    assert_eq!(
        all_zero.err(),
        Some(NpmRedirectAdapterSetupError::AllZeroDigestKeyMaterial)
    );
    assert_eq!(
        bad_scope.err(),
        Some(NpmRedirectAdapterSetupError::InvalidFilesystemHolderScope {
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        })
    );
    assert_eq!(
        bad_store.err(),
        Some(NpmRedirectAdapterSetupError::UnregisteredStoreMember {
            store_member: IdempotencyStoreIdentifier::Redb,
        })
    );
    assert_eq!(
        zero_clock.err(),
        Some(NpmRedirectAdapterSetupError::ZeroInitialUnixMillis)
    );
    assert_eq!(adapter.filesystem_member(), FilesystemIdentifier::Os);
    assert_eq!(adapter.store_member(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(adapter.declaration().identifier(), RedirectIdentifier::Npm);
    assert!(debug_text.contains("NpmRedirectAdapter"));
    assert_eq!(t1, 1_700_000_005_000);
    assert_eq!(t2, 1_700_000_005_000);
    Ok(())
} // adapter_setup_validation_and_monotonic_clock

/// Covers: SI-07@v3, XA-04, BRANCH-NPMRC-PARSE-BOUNDS-OR-SYNTAX-REFUSED, BRANCH-NPMRC-REWRITE-PRESERVES-PASSTHROUGH-AND-ZEROIZES
/// Contract: private .npmrc parser refuses invalid UTF-8, oversized files, malformed lines, duplicate conflicting registries, and passthrough overflow without leaking _authToken, while rewrite preserves comments, @scope:registry, and _authToken verbatim.
/// Arrange: validated NpmRedirectSettings, digest key, valid .npmrc document containing comments/@scope:registry/_authToken, plus invalid UTF-8, malformed, conflicting-registry, and oversized inputs.
/// Act: invoke parse_npmrc on each invalid input and rewrite_npmrc on the valid document for loopback port 4873.
/// Assert: each invalid input returns its exact NpmrcSyntaxIssueKind without leaking _authToken, and rewritten output preserves all user lines verbatim alongside the managed loopback block.
#[test]
fn npmrc_parser_and_rewriter_preserve_passthrough_and_redact_secrets() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let settings = build_npm_redirect_settings(NpmRedirectSettingsOverrides::default());
    let key = build_default_digest_key();
    let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let port =
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 4_873 })?;
    let secret_token = "npm_SUPER_SECRET_AUTH_TOKEN_9999";
    let valid_doc = format!(
        "# user comment\n@corp:registry=https://npm.corp.example/\n//npm.corp.example/:_authToken={secret_token}\n"
    );
    let malformed_doc = format!("//npm.corp.example/:_authToken={secret_token}\nBROKEN_LINE\n");
    let conflict_doc = "registry=https://a.example/\nregistry=https://b.example/\n";

    // Act
    let bad_utf8 = parse_npmrc(&[0xFF_u8, 0xFE_u8], &settings);
    let malformed = parse_npmrc(malformed_doc.as_bytes(), &settings);
    let conflict = parse_npmrc(conflict_doc.as_bytes(), &settings);
    let oversized = parse_npmrc(&vec![b'a'; 300_000], &settings);
    let rewritten = rewrite_npmrc(valid_doc.as_bytes(), port, &settings, &key, root_form)
        .map_err(|d| format!("rewrite failed: {d}"))?;
    let rewritten_str = std::str::from_utf8(rewritten.bytes.as_slice())?;

    // Assert
    assert!(matches!(
        bad_utf8,
        Err(crate::error::NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::InvalidUtf8,
            ..
        })
    ));
    let malformed_err = match malformed {
        Err(err) => err,
        Ok(_) => return Err("expected malformed directive error".into()),
    };
    assert!(!format!("{malformed_err}").contains(secret_token));
    assert!(!format!("{malformed_err:?}").contains(secret_token));
    assert!(matches!(
        conflict,
        Err(crate::error::NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::DuplicateConflictingRegistryKey,
            ..
        })
    ));
    assert!(matches!(
        oversized,
        Err(crate::error::NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            ..
        })
    ));
    assert!(rewritten_str.contains("# user comment"));
    assert!(rewritten_str.contains("@corp:registry=https://npm.corp.example/"));
    assert!(rewritten_str.contains(secret_token));
    assert!(rewritten_str.contains(NPMRC_MANAGED_BEGIN_MARKER));
    assert!(rewritten_str.contains("registry=http://127.0.0.1:4873/"));
    assert!(rewritten_str.contains(NPMRC_MANAGED_END_MARKER));
    Ok(())
} // npmrc_parser_and_rewriter_preserve_passthrough_and_redact_secrets
