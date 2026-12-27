//! Default inner collaborator builders and stub hashing port for [`super::mock`] and
//! [`super::mock_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use hashing_port::call::{
    HashingCallDeps, HashingCallDepsOverrides, HashingCallMemberOverrides, build_hashing_call_deps,
    build_hashing_call_member,
};
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind,
    build_hashing_member_declaration, build_hashing_output,
};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use storage_port::call::{
    StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member,
};
use storage_port::declaration::{
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier, StorageRootIdentifier,
    build_storage_declaration,
};
use storage_port::port_substitute::{
    InMemoryStoragePortConstructorParamsOverrides, build_in_memory_storage_port,
};
use transport_port::call::{TransportCallDepsOverrides, build_transport_call_deps};
use transport_port::declaration::TransportIdentifier;
use transport_port::port_substitute::{
    TransportPortSubstituteConstructorParamsOverrides, build_transport_port_substitute,
};

use super::interface::{
    OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE, OwnedSeedHostInnerDeps, SharedClockCallDeps,
};
use super::mock::{
    OwnedFilesystemCollaboratorOverrides, OwnedSeedHostInnerDepsOverrides,
    build_owned_filesystem_collaborator, build_owned_seed_host_inner_deps,
};

const DEFAULT_DIGEST_SECRET_BYTES: usize = 32;
const DEFAULT_DIGEST_SECRET_FILL: u8 = 0x5A_u8;

struct DefaultStubHashingPort;

impl IHashingPort for DefaultStubHashingPort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        let _ = HashingOperationKind::AuditCustodyResponse;
        if let hashing_port::declaration::HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes,
        } = params.plan_params
            && let hashing_port::port::HashingInvocationEnvelope::Fresh(
                hashing_port::declaration::HashingInput::VerifySliceProof {
                    candidate_slice, ..
                },
            ) = payload.envelope
            && let Ok(decoded) = candidate_slice.decode_receipt(
                protocol_products::merkle_commitment::DecodeMerkleVerifiedSliceParams {
                    accepted_form: candidate_slice.form(),
                },
            )
        {
            let (verified_form, view) = match candidate_slice.form().role() {
                protocol_products::merkle_commitment::MerkleObjectRole::Sidecar => (
                    hashing_port::declaration::HashingVerifiedBytesForm::Sidecar {
                        scheme_id: decoded.view.scheme_id,
                        max_slice_bytes,
                    },
                    hashing_port::declaration::HashingVerifiedBytesView::Sidecar {
                        scheme_id: decoded.view.scheme_id,
                        root: decoded.view.root,
                        total_byte_length: decoded.view.total_byte_length,
                        slice_start: decoded.view.slice_start,
                        verified_bytes: decoded.view.slice_bytes,
                    },
                ),
                protocol_products::merkle_commitment::MerkleObjectRole::Plaintext
                | protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext
                | protocol_products::merkle_commitment::MerkleObjectRole::ClaimSet => (
                    hashing_port::declaration::HashingVerifiedBytesForm::Ciphertext {
                        scheme_id: decoded.view.scheme_id,
                        max_slice_bytes,
                    },
                    hashing_port::declaration::HashingVerifiedBytesView::Ciphertext {
                        scheme_id: decoded.view.scheme_id,
                        root: decoded.view.root,
                        total_byte_length: decoded.view.total_byte_length,
                        slice_start: decoded.view.slice_start,
                        verified_bytes: decoded.view.slice_bytes,
                    },
                ),
            };
            if let Ok(verified_bytes) =
                hashing_port::declaration::HashingVerifiedBytesProduct::try_new(
                    hashing_port::declaration::HashingVerifiedBytesProductConstructorParams {
                        form: verified_form,
                        view,
                    },
                )
            {
                return Ok(hashing_port::declaration::HashingOutput::VerifySliceProof {
                    verified_bytes,
                });
            }
        }
        Ok(build_hashing_output(Default::default()))
    }
}

pub(super) fn build_default_digest_secret() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: DEFAULT_DIGEST_SECRET_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_DIGEST_SECRET_FILL;
            DEFAULT_DIGEST_SECRET_BYTES
        ]),
    })
}

pub(super) fn build_default_store_namespace() -> IdempotencyNamespace {
    build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some(String::from(OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE)),
    })
}

pub(super) fn build_default_store_timing_policy() -> RetentionAndLeasePolicy {
    build_retention_and_lease_policy(RetentionAndLeasePolicyConstructorParamsOverrides::default())
}

pub(super) fn build_default_clock_declaration() -> clock_port::declaration::ClockDeclaration {
    build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides::default(),
            )),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    })
}

pub(super) fn build_default_ciphertext_fs_declaration() -> FilesystemDeclaration {
    build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::CiphertextStore),
        ..FilesystemDeclarationOverrides::default()
    })
}

pub(super) fn build_default_storage_declaration() -> storage_port::declaration::StorageDeclaration {
    let _ = StorageRootIdentifier::OwnedCiphertext;
    build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        member_id: Some(StorageIdentifier::Redb),
        ..StorageDeclarationConstructorParamsOverrides::default()
    })
}

pub(super) fn build_default_hashing_deps() -> HashingCallDeps {
    let ct_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::CtMerkle),
            commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let bao_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::Blake3Bao),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let stub: Arc<dyn IHashingPort> = Arc::new(DefaultStubHashingPort);
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        build_hashing_call_member(
            Arc::clone(&stub),
            HashingCallMemberOverrides {
                declaration: Some(ct_decl),
            },
        ),
    );
    members.insert(
        HashingIdentifier::Blake3Bao,
        build_hashing_call_member(
            stub,
            HashingCallMemberOverrides {
                declaration: Some(bao_decl),
            },
        ),
    );
    build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(members),
    })
}

pub(super) fn build_default_inner_deps() -> OwnedSeedHostInnerDeps {
    let clock_decl = build_default_clock_declaration();
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let clock_member = build_wired_clock_member(
        Box::new(clock_sub),
        WiredClockMemberOverrides {
            declaration: Some(clock_decl),
        },
    );
    let clock_deps: SharedClockCallDeps = Arc::new(build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, clock_member)]),
        CallClockDepsOverrides::default(),
    ));

    let fs_decl = build_default_ciphertext_fs_declaration();
    let fs_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            ..FilesystemPortSubstituteConstructorParamsOverrides::default()
        });
    let filesystem = build_owned_filesystem_collaborator(
        Arc::new(fs_sub),
        OwnedFilesystemCollaboratorOverrides {
            identifier: Some(FilesystemIdentifier::Os),
            declaration: Some(fs_decl),
        },
    );

    let storage_decl = build_default_storage_declaration();
    let storage_sub = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
        declaration: Some(storage_decl.clone()),
        initial_state: None,
    });
    let storage_member = build_storage_registered_member(
        Arc::new(storage_sub),
        StorageRegisteredMemberOverrides {
            declaration: Some(storage_decl),
        },
    );
    let storage_deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![storage_member]),
    });

    let transport_sub = build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides::default(),
    );
    let transport_handle: transport_port::port::SharedTransportPort = Arc::new(transport_sub);
    let transport_deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, transport_handle)]),
        TransportCallDepsOverrides,
    );

    let hashing_deps = build_default_hashing_deps();

    let store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            ..IdempotencyStoreDeclarationConstructorParamsOverrides::default()
        },
    );
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            ..IdempotencyStorePortSubstituteConstructorParamsOverrides::default()
        },
    );
    let store_member = build_idempotency_store_registered_member(
        Arc::new(store_sub),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    let idempotency_store_deps =
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                store_member,
            )])),
        });

    build_owned_seed_host_inner_deps(
        clock_deps,
        filesystem,
        storage_deps,
        transport_deps,
        hashing_deps,
        idempotency_store_deps,
        OwnedSeedHostInnerDepsOverrides::default(),
    )
}
