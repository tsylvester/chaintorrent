//! Unit tests and shared test fixtures for [`super`] covering constructor validation, metadata-only `Debug`, and accessors.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_kdf_kmac256::concrete::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParams, EntropySubstituteInitialState,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode, HashingIdentifier,
    HashingMemberDeclaration, HashingMemberDeclarationConstructorParams, HashingSecurityTier,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use kdf_port::call::{KdfCallDeps, KdfMemberMap};
use kdf_port::declaration::KdfIdentifier;
use kem_port::declaration::KemIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmUint256EntitlementView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    Bb1Bls12_381ArkworksDeclarationError, Bb1Bls12_381ArkworksVerificationPosture,
    build_bb1_bls12_381_arkworks_declaration,
};
use crate::error::Bb1Bls12_381ArkworksErrorKind;
use crate::settings::{
    Bb1Bls12_381ArkworksSettingsOverrides, build_bb1_bls12_381_arkworks_settings,
};

use super::{
    Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksConcreteConstructorParams,
    Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides, Bb1Bls12_381ArkworksConcreteDeps,
    Bb1Bls12_381ArkworksConcreteDepsOverrides, build_bb1_bls12_381_arkworks_concrete,
    build_bb1_bls12_381_arkworks_concrete_deps,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("pure in-process BB1 BLS12-381 future must resolve immediately"),
    }
}

pub(super) fn test_stage_key(seed_byte: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [seed_byte.max(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [seed_byte.wrapping_add(0x41).max(1);
            STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid StageIdempotencyKey")
}

pub(super) fn test_deployment_id(seed_byte: u8) -> DeploymentId {
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [seed_byte.max(1); BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid DeploymentId")
}

pub(super) fn test_entitlement_id(seed_byte: u8) -> EntitlementId {
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [seed_byte.max(1); EVM_UINT256_ENTITLEMENT_ID_BYTES],
        }),
    })
    .expect("valid EntitlementId")
}

pub(super) fn make_entropy_substitute(
    initial_state: EntropySubstituteInitialState,
) -> Arc<EntropyPortSubstitute> {
    let raw_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let concrete_decl = build_bb1_bls12_381_arkworks_declaration();
    let narrowed_decl = concrete_decl
        .narrow_entropy_declaration(&raw_decl)
        .expect("narrowed [32, 64] entropy declaration");
    Arc::new(
        EntropyPortSubstitute::try_new(EntropyPortSubstituteConstructorParams {
            declaration: narrowed_decl,
            handle_scope: concrete_decl.entropy_handle_scope(),
            initial_state,
        })
        .expect("valid EntropyPortSubstitute"),
    )
}

pub(super) fn make_real_hashing_deps() -> HashingCallDeps {
    let concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let declaration = concrete.declaration().member_declaration().clone();
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration,
            port: Arc::new(concrete),
        },
    );
    HashingCallDeps { members }
}

pub(super) fn make_real_kdf_deps() -> KdfCallDeps {
    let concrete = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut members = KdfMemberMap::new();
    members.insert(KdfIdentifier::Kmac256, Arc::new(concrete));
    KdfCallDeps { members }
}

pub(super) fn make_healthy_concrete_and_entropy(
    seed: u64,
) -> (Bb1Bls12_381ArkworksConcrete, Arc<EntropyPortSubstitute>) {
    let entropy_sub =
        make_entropy_substitute(EntropySubstituteInitialState::SeededHealthy { seed });
    let mut entropy_members = EntropyMemberMap::new();
    let cloned_entropy = Arc::clone(&entropy_sub);
    let entropy_port: Arc<dyn entropy_port::port::IEntropyPort> = cloned_entropy;
    entropy_members.insert(EntropyIdentifier::Os, entropy_port);
    let deps = build_bb1_bls12_381_arkworks_concrete_deps(
        EntropyCallDeps {
            members: entropy_members,
        },
        make_real_hashing_deps(),
        make_real_kdf_deps(),
        Bb1Bls12_381ArkworksConcreteDepsOverrides::default(),
    );
    let concrete = build_bb1_bls12_381_arkworks_concrete(
        deps,
        Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    (concrete, entropy_sub)
}

pub(super) struct FailingHashingPort;

impl IHashingPort for FailingHashingPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        }))
    }
}

/// Covers: CR-08, BRANCH-TRY-NEW-COLLABORATOR-REFUSAL
/// Contract: `try_new` refuses missing `Os` entropy, missing or uncustomized `CtMerkle` hashing, or missing `Kmac256` KDF collaborators with typed errors.
/// Arrange: valid settings, declaration, and four collaborator bundles each missing or mismatching one required inner family member.
/// Act:     call `Bb1Bls12_381ArkworksConcrete::try_new` on each invalid collaborator bundle.
/// Assert:  each refusal carries the expected `Bb1Bls12_381ArkworksErrorKind` and declaration error variant.
#[test]
fn try_new_refuses_missing_or_incompatible_inner_collaborators() {
    // Arrange
    let settings =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let entropy_sub =
        make_entropy_substitute(EntropySubstituteInitialState::SeededHealthy { seed: 1 });
    let mut entropy_members = EntropyMemberMap::new();
    entropy_members.insert(EntropyIdentifier::Os, entropy_sub);
    let valid_entropy = EntropyCallDeps {
        members: entropy_members,
    };
    let valid_hashing = make_real_hashing_deps();
    let valid_kdf = make_real_kdf_deps();

    let missing_entropy = Bb1Bls12_381ArkworksConcreteDeps {
        entropy_call_deps: EntropyCallDeps {
            members: BTreeMap::new(),
        },
        hashing_call_deps: valid_hashing.clone(),
        kdf_call_deps: valid_kdf.clone(),
    };
    let missing_hashing = Bb1Bls12_381ArkworksConcreteDeps {
        entropy_call_deps: valid_entropy.clone(),
        hashing_call_deps: HashingCallDeps {
            members: BTreeMap::new(),
        },
        kdf_call_deps: valid_kdf.clone(),
    };
    let incompatible_hashing_decl =
        HashingMemberDeclaration::try_new(HashingMemberDeclarationConstructorParams {
            identifier: HashingIdentifier::CtMerkle,
            commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            security_tier: HashingSecurityTier::PostQuantumCategory5,
            accepted_object_roles: BTreeSet::from([MerkleObjectRole::Plaintext]),
            accepted_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Public]),
            accepted_codec_kinds: BTreeSet::from([MerkleCodecKind::FieldFrame]),
            accepted_byte_input_roles: BTreeSet::from([HashingByteInputRole::DomainMessage]),
            accepted_customization_modes: BTreeSet::from([HashingCustomizationMode::Uncustomized]),
            cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
            max_public_input_bytes: 4_096,
            max_secret_input_bytes: 64,
            max_single_use_input_bytes: 64,
            max_verified_slice_bytes: 4_096,
            max_domain_tag_bytes: 64,
            max_xof_output_bytes: 64,
            max_secret_xof_output_bytes: 64,
        })
        .expect("valid uncustomized declaration");
    let mut bad_hashing_members = BTreeMap::new();
    bad_hashing_members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: incompatible_hashing_decl,
            port: Arc::new(FailingHashingPort),
        },
    );
    let incompatible_hashing = Bb1Bls12_381ArkworksConcreteDeps {
        entropy_call_deps: valid_entropy.clone(),
        hashing_call_deps: HashingCallDeps {
            members: bad_hashing_members,
        },
        kdf_call_deps: valid_kdf.clone(),
    };
    let missing_kdf = Bb1Bls12_381ArkworksConcreteDeps {
        entropy_call_deps: valid_entropy,
        hashing_call_deps: valid_hashing,
        kdf_call_deps: KdfCallDeps {
            members: BTreeMap::new(),
        },
    };

    // Act
    let err_entropy =
        Bb1Bls12_381ArkworksConcrete::try_new(Bb1Bls12_381ArkworksConcreteConstructorParams {
            settings,
            declaration: declaration.clone(),
            deps: missing_entropy,
        })
        .expect_err("missing Os entropy must fail");
    let err_hashing =
        Bb1Bls12_381ArkworksConcrete::try_new(Bb1Bls12_381ArkworksConcreteConstructorParams {
            settings,
            declaration: declaration.clone(),
            deps: missing_hashing,
        })
        .expect_err("missing CtMerkle hashing must fail");
    let err_incompat_hashing =
        Bb1Bls12_381ArkworksConcrete::try_new(Bb1Bls12_381ArkworksConcreteConstructorParams {
            settings,
            declaration: declaration.clone(),
            deps: incompatible_hashing,
        })
        .expect_err("incompatible CtMerkle declaration must fail");
    let err_kdf =
        Bb1Bls12_381ArkworksConcrete::try_new(Bb1Bls12_381ArkworksConcreteConstructorParams {
            settings,
            declaration,
            deps: missing_kdf,
        })
        .expect_err("missing Kmac256 kdf must fail");

    // Assert
    assert_eq!(err_entropy.kind(), Bb1Bls12_381ArkworksErrorKind::Entropy);
    assert_eq!(err_hashing.kind(), Bb1Bls12_381ArkworksErrorKind::Hashing);
    assert_eq!(
        err_incompat_hashing.kind(),
        Bb1Bls12_381ArkworksErrorKind::Declaration
    );
    assert_eq!(
        err_incompat_hashing.declaration_error(),
        Some(
            &Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
                member: HashingIdentifier::CtMerkle,
            }
        )
    );
    assert_eq!(err_kdf.kind(), Bb1Bls12_381ArkworksErrorKind::Kdf);
} // try_new_refuses_missing_or_incompatible_inner_collaborators

/// Covers: CR-08, EC-06, BRANCH-TRY-NEW-VALID, BRANCH-CONCRETE-ACCESSORS-AND-METADATA-DEBUG
/// Contract: valid construction yields a `Send + Sync + 'static` concrete member whose accessors and metadata-only `Debug` expose identifier and verification posture.
/// Arrange: compile-time `Send + Sync + 'static` assertions for the concrete, deps, and constructor-params types.
/// Act:     construct a healthy concrete member and format it with `Debug`.
/// Assert:  `declaration()`, `settings()`, verification posture, and `Debug` output match `Bb1Bls12_381Arkworks` and `PublicPairingCredentialAndCapsuleCheck`.
#[test]
fn try_new_valid_accessors_debug_and_thread_safety() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<Bb1Bls12_381ArkworksConcrete>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksConcreteDeps>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksConcreteConstructorParams>();

    // Act
    let (concrete, _entropy) = make_healthy_concrete_and_entropy(7);
    let rendered = format!("{concrete:?}");

    // Assert
    assert_eq!(
        concrete.declaration().member_declaration().identifier(),
        KemIdentifier::Bb1Bls12_381Arkworks
    );
    assert_eq!(
        concrete.settings().member_identifier(),
        KemIdentifier::Bb1Bls12_381Arkworks
    );
    assert_eq!(
        concrete.declaration().verification_posture(),
        Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck
    );
    assert!(rendered.contains("Bb1Bls12_381ArkworksConcrete"));
    assert!(rendered.contains("Bb1Bls12_381Arkworks"));
    assert!(rendered.contains("PublicPairingCredentialAndCapsuleCheck"));
} // try_new_valid_accessors_debug_and_thread_safety
