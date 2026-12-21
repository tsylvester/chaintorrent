//! Shared `#[cfg(test)]` helpers, real collaborator factories, deterministic fault-injecting collaborator stubs, and constant/strategy unit tests for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_kdf_kmac256::concrete::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};
use entropy_port::call::{
    EntropyCallDeps, EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps,
};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclaration, MAX_HASHING_DOMAIN_TAG_BYTES,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::{KdfIdentifier, KdfMemberDeclaration};
use kdf_port::error::{KdfError, KdfPreEffectDisposition, KdfUnselectedIdentifierErrorParams};
use kdf_port::port::{IKdfPort, KdfPayload, KdfPortParams, KdfPortReturn};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};

use crate::declaration::{C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES};

use super::{
    C12_MP_CAT5_CANONICAL_PROFILE, C12_MP_CAT5_CAPSULE_XOF_DOMAIN_TAG,
    C12_MP_CAT5_CHILD_ENTROPY_ENCAPS_LABEL, C12_MP_CAT5_CHILD_ENTROPY_ISSUE_LABEL,
    C12_MP_CAT5_CHILD_ENTROPY_REISSUE_LABEL, C12_MP_CAT5_CHILD_ENTROPY_SETUP_LABEL,
    C12_MP_CAT5_CHILD_HASHING_ENCAPS_XOF_LABEL, C12_MP_CAT5_CHILD_HASHING_PARAM_DIGEST_LABEL,
    C12_MP_CAT5_CHILD_HASHING_SETUP_XOF_LABEL, C12_MP_CAT5_CHILD_KDF_DECAPS_LABEL,
    C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL, C12_MP_CAT5_ENCAPSULATE_SAMPLER_DOMAIN_TAG,
    C12_MP_CAT5_ISSUE_SAMPLER_DOMAIN_TAG, C12_MP_CAT5_ISSUE_SEED_BYTES, C12_MP_CAT5_OP_SPAN_NAME,
    C12_MP_CAT5_PARAMSET_DIGEST_DOMAIN_TAG, C12_MP_CAT5_REISSUE_SAMPLER_DOMAIN_TAG,
    C12_MP_CAT5_REISSUE_SEED_BYTES, C12_MP_CAT5_SETUP_SAMPLER_DOMAIN_TAG,
    C12_MP_CAT5_SETUP_SEED_BYTES, C12_MP_CAT5_SETUP_XOF_DOMAIN_TAG, C12MpCat5ParameterProfile,
    arb_c12_mp_cat5_parameter_profile,
};

pub(super) struct WiredHashingCollaborator {
    pub(super) declaration: HashingMemberDeclaration,
    pub(super) call_deps: HashingCallDeps,
}

pub(super) struct WiredKdfCollaborator {
    pub(super) declaration: KdfMemberDeclaration,
    pub(super) call_deps: KdfCallDeps,
}

pub(super) fn poll_ready<F: Future>(future: Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match future.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-process C12MpCat5Kem future resolved to Pending"),
    }
}

pub(super) fn real_hashing_deps() -> WiredHashingCollaborator {
    let ct_merkle = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let declaration = ct_merkle.declaration().member_declaration().clone();
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: declaration.clone(),
            port: Arc::new(ct_merkle),
        },
    );
    WiredHashingCollaborator {
        declaration,
        call_deps: HashingCallDeps { members },
    }
}

pub(super) fn real_kdf_deps() -> WiredKdfCollaborator {
    let kmac = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let declaration = kmac.member_declaration().clone();
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kmac.into_port_handle());
    WiredKdfCollaborator {
        declaration,
        call_deps: KdfCallDeps { members },
    }
}

pub(super) fn build_unavailable_entropy_deps() -> EntropyCallDeps {
    let decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let mut members = EntropyMemberMap::new();
    members.insert(
        EntropyIdentifier::Os,
        Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl),
                handle_scope: None,
                initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
            },
        )),
    );
    build_entropy_call_deps(members, EntropyCallDepsOverrides::default())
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

pub(super) fn build_failing_hashing_deps() -> WiredHashingCollaborator {
    let WiredHashingCollaborator { declaration, .. } = real_hashing_deps();
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: declaration.clone(),
            port: Arc::new(FailingHashingPort),
        },
    );
    WiredHashingCollaborator {
        declaration,
        call_deps: HashingCallDeps { members },
    }
}

pub(super) struct FailingKdfPort;

impl IKdfPort for FailingKdfPort {
    fn derive(&self, params: KdfPortParams, payload: KdfPayload) -> KdfPortReturn {
        let stage_key = *payload.stage_key();
        let unconsumed = payload.into_unconsumed_inputs();
        Err(KdfError::unselected_identifier(
            KdfUnselectedIdentifierErrorParams {
                disposition: KdfPreEffectDisposition::PreEffectFailure,
                identifier: KdfIdentifier::Kmac256,
                domain_profile: Some(params.domain_profile()),
                stage_key: Some(stage_key),
                unconsumed_inputs: unconsumed,
            },
        ))
    }
}

pub(super) fn build_failing_kdf_deps() -> WiredKdfCollaborator {
    let WiredKdfCollaborator { declaration, .. } = real_kdf_deps();
    let mut members = BTreeMap::new();
    let port: kdf_port::call::KdfPortHandle = Arc::new(FailingKdfPort);
    members.insert(KdfIdentifier::Kmac256, port);
    WiredKdfCollaborator {
        declaration,
        call_deps: KdfCallDeps { members },
    }
}

pub(super) fn distinct_digest(digest: &ParameterSetDigest) -> ParameterSetDigest {
    let mut bytes = digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .expect("valid digest decodes")
        .bytes;
    bytes[0] ^= 0xFF;
    build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides { bytes: Some(bytes) },
        )),
    })
}

/// Covers: CR-08, E93, E94, BRANCH-CLOSED-SET-ORDER
/// Contract: All exported Category 5 draw-width, domain-tag, child-label, and span constants lie within declared family bounds and arb_c12_mp_cat5_parameter_profile samples every closed Category 5 profile variant.
/// Arrange: all exported concrete constants alongside a deterministic ChaCha TestRunner over arb_c12_mp_cat5_parameter_profile().
/// Act: check constant intervals/lengths and draw 32 samples from arb_c12_mp_cat5_parameter_profile().
/// Assert: draw widths lie in 32..=512, domain tags and child labels are non-empty and within 256 bytes, span name equals "concrete_kem_c12_mp_cat5.op", and all three C12MpCat5ParameterProfile variants appear across sampled outputs.
#[test]
fn exported_constants_and_profile_strategy_satisfy_bounds() {
    // Arrange
    let draw_widths = [
        C12_MP_CAT5_SETUP_SEED_BYTES,
        C12_MP_CAT5_ISSUE_SEED_BYTES,
        C12_MP_CAT5_REISSUE_SEED_BYTES,
    ];
    let domain_tags = [
        C12_MP_CAT5_PARAMSET_DIGEST_DOMAIN_TAG,
        C12_MP_CAT5_SETUP_XOF_DOMAIN_TAG,
        C12_MP_CAT5_CAPSULE_XOF_DOMAIN_TAG,
        C12_MP_CAT5_SETUP_SAMPLER_DOMAIN_TAG,
        C12_MP_CAT5_ISSUE_SAMPLER_DOMAIN_TAG,
        C12_MP_CAT5_REISSUE_SAMPLER_DOMAIN_TAG,
        C12_MP_CAT5_ENCAPSULATE_SAMPLER_DOMAIN_TAG,
    ];
    let child_labels = [
        C12_MP_CAT5_CHILD_ENTROPY_SETUP_LABEL,
        C12_MP_CAT5_CHILD_HASHING_SETUP_XOF_LABEL,
        C12_MP_CAT5_CHILD_HASHING_PARAM_DIGEST_LABEL,
        C12_MP_CAT5_CHILD_ENTROPY_ISSUE_LABEL,
        C12_MP_CAT5_CHILD_ENTROPY_REISSUE_LABEL,
        C12_MP_CAT5_CHILD_ENTROPY_ENCAPS_LABEL,
        C12_MP_CAT5_CHILD_HASHING_ENCAPS_XOF_LABEL,
        C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL,
        C12_MP_CAT5_CHILD_KDF_DECAPS_LABEL,
    ];
    let strategy = arb_c12_mp_cat5_parameter_profile();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xC5_u8; 32]),
    );

    // Act
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..32_usize {
        let profile = strategy
            .new_tree(&mut runner)
            .expect("profile strategy produces ValueTree")
            .current();
        seen.insert(profile);
    }

    // Assert
    assert_eq!(
        C12_MP_CAT5_CANONICAL_PROFILE,
        C12MpCat5ParameterProfile::SubgaussianFo
    );
    assert_eq!(C12_MP_CAT5_OP_SPAN_NAME, "concrete_kem_c12_mp_cat5.op");
    for width in draw_widths {
        assert!(
            (C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES..=C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES)
                .contains(&width)
        );
    }
    for tag in domain_tags {
        assert!(!tag.is_empty() && tag.len() <= MAX_HASHING_DOMAIN_TAG_BYTES);
    }
    for label in child_labels {
        assert!(!label.is_empty() && label.len() <= boundary_wrappers::idempotency_primitives::MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH);
    }
    let collected: Vec<_> = seen.into_iter().collect();
    assert_eq!(collected, C12MpCat5ParameterProfile::ALL.to_vec());
} // exported_constants_and_profile_strategy_satisfy_bounds
