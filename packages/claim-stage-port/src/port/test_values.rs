//! Unit tests for validated non-single-use port value objects (`ClaimVerifierKeyRecord`, `ClaimVoucherSpendKey`, `ClaimStageDeduplicationIdentity`, `ClaimStageEscrowHashCardSlot`, and `ClaimStageSidecarBundle`) in [`super`].

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    build_sidecar_entry_product,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorScope, build_swarm_locator_product,
};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageOperation, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};

use super::interface::{
    ClaimStageDeduplicationIdentity, ClaimStageEscrowHashCardSlot, ClaimStagePortValidationError,
    ClaimStageSidecarBundle, ClaimVerifierKeyRecord, ClaimVoucherSpendKey,
    MAX_SIDECAR_ENTRIES_PER_BUNDLE,
};
use super::mock::{
    ClaimStageDeduplicationIdentityConstructorParamsOverrides,
    ClaimStageEscrowHashCardSlotConstructorParamsOverrides,
    ClaimStageSidecarBundleConstructorParamsOverrides,
    ClaimVerifierKeyRecordConstructorParamsOverrides,
    ClaimVoucherSpendKeyConstructorParamsOverrides,
    build_claim_stage_deduplication_identity_constructor_params,
    build_claim_stage_escrow_hash_card_slot_constructor_params,
    build_claim_stage_sidecar_bundle_constructor_params,
    build_claim_verifier_key_record_constructor_params,
    build_claim_voucher_spend_key_constructor_params,
};

/// Covers: PC-07, BRANCH-VERIFIER-KEY-ZERO-ID-REFUSED, BRANCH-VERIFIER-KEY-SCHEME-DISALLOWED, BRANCH-VERIFIER-KEY-WINDOW-INVALID, BRANCH-VERIFIER-KEY-VALID-AND-WINDOW-CHECK
/// Contract: ClaimVerifierKeyRecord::try_new refuses zero verifier_key_id, disallowed verifier_scheme, and zero-start/non-positive validity windows, admits valid records, checks inclusive timestamp bounds, and projects VerifierKey form descriptors.
/// Arrange: valid verifier key params plus invalid variations for zero key ID, Ed25519 under PostQuantumOrHybridHandshake, valid_from == 0, and valid_until <= valid_from.
/// Act: invoke ClaimVerifierKeyRecord::try_new on each case and query readers, contains_timestamp, and input_form_descriptor on the valid record.
/// Assert: each invalid case returns its exact ClaimStagePortValidationError variant and the valid record exposes exact readers, inclusive timestamp containment, and VerifierKey form descriptor.
#[test]
fn verifier_key_record_validates_id_scheme_window_and_projects_form() {
    // Arrange
    let zero_id_params = build_claim_verifier_key_record_constructor_params(
        ClaimVerifierKeyRecordConstructorParamsOverrides {
            verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let bad_scheme_params = build_claim_verifier_key_record_constructor_params(
        ClaimVerifierKeyRecordConstructorParamsOverrides {
            verifier_scheme: Some(SignatureSchemeId::Ed25519),
            ..Default::default()
        },
    );
    let zero_start_params = build_claim_verifier_key_record_constructor_params(
        ClaimVerifierKeyRecordConstructorParamsOverrides {
            valid_from_unix_seconds: Some(0),
            valid_until_unix_seconds: Some(100),
            ..Default::default()
        },
    );
    let inverted_window_params = build_claim_verifier_key_record_constructor_params(
        ClaimVerifierKeyRecordConstructorParamsOverrides {
            valid_from_unix_seconds: Some(500),
            valid_until_unix_seconds: Some(500),
            ..Default::default()
        },
    );
    let valid_params = build_claim_verifier_key_record_constructor_params(
        ClaimVerifierKeyRecordConstructorParamsOverrides {
            valid_from_unix_seconds: Some(1_000),
            valid_until_unix_seconds: Some(2_000),
            ..Default::default()
        },
    );

    // Act
    let zero_res = ClaimVerifierKeyRecord::try_new(zero_id_params);
    let scheme_res = ClaimVerifierKeyRecord::try_new(bad_scheme_params);
    let zero_start_res = ClaimVerifierKeyRecord::try_new(zero_start_params);
    let inverted_res = ClaimVerifierKeyRecord::try_new(inverted_window_params);
    let valid = ClaimVerifierKeyRecord::try_new(valid_params.clone()).expect("valid record");

    // Assert
    assert_eq!(
        zero_res,
        Err(ClaimStagePortValidationError::ZeroVerifierKeyId)
    );
    assert_eq!(
        scheme_res,
        Err(ClaimStagePortValidationError::DisallowedVerifierKeyScheme {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        zero_start_res,
        Err(
            ClaimStagePortValidationError::InvalidVerifierKeyValidityWindow {
                valid_from_unix_seconds: 0,
                valid_until_unix_seconds: 100,
            }
        )
    );
    assert_eq!(
        inverted_res,
        Err(
            ClaimStagePortValidationError::InvalidVerifierKeyValidityWindow {
                valid_from_unix_seconds: 500,
                valid_until_unix_seconds: 500,
            }
        )
    );
    assert_eq!(valid.verifier_key_id(), &valid_params.verifier_key_id);
    assert_eq!(valid.commitment(), &valid_params.commitment);
    assert_eq!(valid.verifier_scheme(), SignatureSchemeId::MlDsa87);
    assert_eq!(
        valid.status_policy(),
        VerifierKeyStatusPolicy::ActiveWithinWindow
    );
    assert_eq!(valid.valid_from_unix_seconds(), 1_000);
    assert_eq!(valid.valid_until_unix_seconds(), 2_000);
    assert!(!valid.contains_timestamp(999));
    assert!(valid.contains_timestamp(1_000));
    assert!(valid.contains_timestamp(1_500));
    assert!(valid.contains_timestamp(2_000));
    assert!(!valid.contains_timestamp(2_001));
    assert_eq!(
        valid.input_form_descriptor(),
        ClaimStageInputFormDescriptor::VerifierKey {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            verifier_scheme: SignatureSchemeId::MlDsa87,
            key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
        }
    );
} // verifier_key_record_validates_id_scheme_window_and_projects_form

/// Covers: PC-03, PC-04, PC-07, X33, BRANCH-VOUCHER-SPEND-KEY-ZERO-ID-REFUSED, BRANCH-VOUCHER-SPEND-KEY-VALID, BRANCH-DEDUP-IDENTITY-PRINCIPAL-NAMESPACE-MISMATCH, BRANCH-DEDUP-IDENTITY-VOUCHER-SPEND-MISMATCH, BRANCH-DEDUP-IDENTITY-VALID
/// Contract: ClaimVoucherSpendKey refuses all-zero verifier_key_id and admits non-zero spend keys; ClaimStageDeduplicationIdentity refuses principal-namespace mismatches and voucher_spend mismatches while admitting aligned ClaimEscrow and non-voucher operations.
/// Arrange: zero/non-zero spend key params, mismatched principal-namespace params, missing/unexpected voucher_spend params, and valid ChainPq ClaimEscrow plus Eip155 AddSidecar deduplication params.
/// Act: invoke ClaimVoucherSpendKey::try_new and ClaimStageDeduplicationIdentity::try_new across all cases.
/// Assert: invalid cases return exact errors and valid objects expose exact readers.
#[test]
fn voucher_spend_key_and_deduplication_identity_enforce_namespace_and_nonce_rules() {
    // Arrange
    let zero_spend = build_claim_voucher_spend_key_constructor_params(
        ClaimVoucherSpendKeyConstructorParamsOverrides {
            verifier_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let valid_spend_params = build_claim_voucher_spend_key_constructor_params(Default::default());
    let mismatch_ns_params = build_claim_stage_deduplication_identity_constructor_params(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            acting_identity: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: None,
            })),
            ..Default::default()
        },
    );
    let missing_spend_params = build_claim_stage_deduplication_identity_constructor_params(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::ClaimEscrow),
            voucher_spend: Some(None),
            ..Default::default()
        },
    );
    let valid_spend = ClaimVoucherSpendKey::try_new(valid_spend_params).expect("valid spend key");
    let unexpected_spend_params = build_claim_stage_deduplication_identity_constructor_params(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            voucher_spend: Some(Some(valid_spend)),
            ..Default::default()
        },
    );
    let valid_escrow_params =
        build_claim_stage_deduplication_identity_constructor_params(Default::default());
    let valid_evm_params = build_claim_stage_deduplication_identity_constructor_params(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::Eip155),
                    chain_id: Some(8_453),
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let zero_spend_res = ClaimVoucherSpendKey::try_new(zero_spend);
    let mismatch_ns_res = ClaimStageDeduplicationIdentity::try_new(mismatch_ns_params);
    let missing_spend_res = ClaimStageDeduplicationIdentity::try_new(missing_spend_params);
    let unexpected_spend_res = ClaimStageDeduplicationIdentity::try_new(unexpected_spend_params);
    let valid_escrow =
        ClaimStageDeduplicationIdentity::try_new(valid_escrow_params.clone()).expect("valid");
    let valid_evm =
        ClaimStageDeduplicationIdentity::try_new(valid_evm_params.clone()).expect("valid evm");

    // Assert
    assert_eq!(
        zero_spend_res,
        Err(ClaimStagePortValidationError::ZeroVerifierKeyId)
    );
    assert_eq!(
        valid_spend.verifier_key_id(),
        &valid_spend_params.verifier_key_id
    );
    assert_eq!(
        valid_spend.voucher_nonce(),
        valid_spend_params.voucher_nonce
    );
    assert_eq!(
        mismatch_ns_res,
        Err(ClaimStagePortValidationError::PrincipalNamespaceMismatch {
            caip2_namespace: Caip2ChainNamespace::ChainPq,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        missing_spend_res,
        Err(ClaimStagePortValidationError::MissingVoucherSpendKey)
    );
    assert_eq!(
        unexpected_spend_res,
        Err(ClaimStagePortValidationError::UnexpectedVoucherSpendKey {
            operation: ClaimStageOperation::AddSidecar,
        })
    );
    assert_eq!(valid_escrow.operation(), ClaimStageOperation::ClaimEscrow);
    assert_eq!(
        valid_escrow.caip2_chain_id(),
        &valid_escrow_params.caip2_chain_id
    );
    assert_eq!(
        valid_escrow.acting_identity(),
        &valid_escrow_params.acting_identity
    );
    assert_eq!(
        valid_escrow.intent_nonce(),
        valid_escrow_params.intent_nonce
    );
    assert_eq!(
        valid_escrow.voucher_spend(),
        valid_escrow_params.voucher_spend
    );
    assert_eq!(valid_evm.operation(), ClaimStageOperation::AddSidecar);
    assert_eq!(valid_evm.voucher_spend(), None);
} // voucher_spend_key_and_deduplication_identity_enforce_namespace_and_nonce_rules

/// Covers: PC-05, CD-06, LC-09, BRANCH-HASH-CARD-SLOT-DISCLOSURE-DISALLOWED, BRANCH-HASH-CARD-SLOT-VALID
/// Contract: ClaimStageEscrowHashCardSlot::try_new refuses disclosure modes disallowed by the hash card form descriptor and admits valid slots projecting EscrowHashCard without decoding bytes.
/// Arrange: FirstFinderEscrowPublic hash card paired with disallowed PlaintextRootDisclosureMode::Keyed vs admitted PlaintextRootDisclosureMode::Public.
/// Act: construct ClaimStageEscrowHashCardSlot via try_new on both cases and read all accessors and input_form_descriptor.
/// Assert: disallowed disclosure returns HashCardDisclosureDisallowed and valid slot exposes exact readers and EscrowHashCard form descriptor.
#[test]
fn escrow_hash_card_slot_validates_disclosure_and_projects_form() {
    // Arrange
    let bad_params = build_claim_stage_escrow_hash_card_slot_constructor_params(
        ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
            plaintext_disclosure: Some(PlaintextRootDisclosureMode::Keyed),
            ..Default::default()
        },
    );
    let valid_params =
        build_claim_stage_escrow_hash_card_slot_constructor_params(Default::default());

    // Act
    let bad_res = ClaimStageEscrowHashCardSlot::try_new(bad_params);
    let valid = ClaimStageEscrowHashCardSlot::try_new(valid_params.clone()).expect("valid slot");

    // Assert
    assert_eq!(
        bad_res,
        Err(
            ClaimStagePortValidationError::HashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            }
        )
    );
    assert_eq!(valid.hash_card(), &valid_params.hash_card);
    assert_eq!(valid.statement_form(), valid_params.statement_form);
    assert_eq!(valid.chain_forms(), valid_params.chain_forms);
    assert_eq!(valid.geometry_form(), valid_params.geometry_form);
    assert_eq!(
        valid.plaintext_disclosure(),
        PlaintextRootDisclosureMode::Public
    );
    assert_eq!(
        valid.input_form_descriptor(),
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form: valid_params.hash_card.form_descriptor(),
            statement_form: valid_params.statement_form,
            chain_forms: valid_params.chain_forms,
            authority_posture: valid_params.hash_card.form_descriptor().authority_posture(),
            geometry_form: valid_params.geometry_form,
            plaintext_disclosure: valid_params.plaintext_disclosure,
        }
    );
} // escrow_hash_card_slot_validates_disclosure_and_projects_form

/// Covers: PC-05, CD-06, LC-09, BRANCH-SIDECAR-BUNDLE-ROOT-ROLE-INVALID, BRANCH-SIDECAR-BUNDLE-LOCATORS-INVALID, BRANCH-SIDECAR-BUNDLE-ENTRIES-INVALID, BRANCH-SIDECAR-BUNDLE-VALID
/// Contract: ClaimStageSidecarBundle::try_new enforces Sidecar Merkle root role, bounded uniform duplicate-free DeploymentSidecar locators, and bounded uniform sidecar entries, projecting SidecarBundle form descriptor on admission.
/// Arrange: invalid sidecar-bundle params covering wrong root role, empty/oversized/wrong-scope/mixed-form/duplicate locators, empty/oversized/mixed-form sidecar entries, plus valid params.
/// Act: call ClaimStageSidecarBundle::try_new on every invalid and valid case.
/// Assert: every invalid case returns its exact ClaimStagePortValidationError and the valid bundle exposes exact readers and SidecarBundle form descriptor.
#[test]
fn sidecar_bundle_validates_root_locators_entries_and_projects_form() {
    // Arrange
    let wrong_root = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let empty_locators = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_locators: Some(Vec::new()),
            ..Default::default()
        },
    );
    let wrong_scope_locator = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]),
            ..Default::default()
        },
    );
    let bt_sidecar_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: None,
        });
    let ms_sidecar_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: None,
        });
    let mixed_locators = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_locators: Some(vec![bt_sidecar_loc.clone(), ms_sidecar_loc]),
            ..Default::default()
        },
    );
    let duplicate_locators = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_locators: Some(vec![bt_sidecar_loc.clone(), bt_sidecar_loc.clone()]),
            ..Default::default()
        },
    );
    let too_many_locators = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_locators: Some(vec![bt_sidecar_loc; MAX_LOCATORS_PER_SWARM_OBJECT + 1]),
            ..Default::default()
        },
    );
    let empty_entries = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_entries: Some(Vec::new()),
            ..Default::default()
        },
    );
    let cat5_entry = build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        view: None,
    });
    let cat3_entry = build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
        view: None,
    });
    let mixed_entries = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_entries: Some(vec![cat5_entry.clone(), cat3_entry]),
            ..Default::default()
        },
    );
    let too_many_entries = build_claim_stage_sidecar_bundle_constructor_params(
        ClaimStageSidecarBundleConstructorParamsOverrides {
            sidecar_entries: Some(vec![cat5_entry; MAX_SIDECAR_ENTRIES_PER_BUNDLE + 1]),
            ..Default::default()
        },
    );
    let valid_params = build_claim_stage_sidecar_bundle_constructor_params(Default::default());

    // Act
    let valid = ClaimStageSidecarBundle::try_new(valid_params.clone()).expect("valid bundle");

    // Assert
    assert_eq!(
        ClaimStageSidecarBundle::try_new(wrong_root),
        Err(ClaimStagePortValidationError::InvalidSidecarRootRole {
            actual_role: MerkleObjectRole::Ciphertext,
        })
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(empty_locators),
        Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_count: 0,
        })
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(too_many_locators),
        Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count: MAX_LOCATORS_PER_SWARM_OBJECT,
            actual_count: MAX_LOCATORS_PER_SWARM_OBJECT + 1,
        })
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(wrong_scope_locator),
        Err(ClaimStagePortValidationError::InvalidLocatorScope {
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_scope: SwarmLocatorScope::DeploymentCiphertext,
        })
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(mixed_locators),
        Err(ClaimStagePortValidationError::MixedSwarmLocatorForms)
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(duplicate_locators),
        Err(ClaimStagePortValidationError::DuplicateSwarmLocator)
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(empty_entries),
        Err(
            ClaimStagePortValidationError::SidecarEntryCountOutOfBounds {
                min_count: 1,
                max_count: MAX_SIDECAR_ENTRIES_PER_BUNDLE,
                actual_count: 0,
            }
        )
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(too_many_entries),
        Err(
            ClaimStagePortValidationError::SidecarEntryCountOutOfBounds {
                min_count: 1,
                max_count: MAX_SIDECAR_ENTRIES_PER_BUNDLE,
                actual_count: MAX_SIDECAR_ENTRIES_PER_BUNDLE + 1,
            }
        )
    );
    assert_eq!(
        ClaimStageSidecarBundle::try_new(mixed_entries),
        Err(ClaimStagePortValidationError::MixedSidecarEntryForms)
    );
    assert_eq!(
        valid.parameter_set_digest(),
        &valid_params.parameter_set_digest
    );
    assert_eq!(valid.sidecar_root(), &valid_params.sidecar_root);
    assert_eq!(
        valid.sidecar_locators(),
        valid_params.sidecar_locators.as_slice()
    );
    assert_eq!(
        valid.sidecar_entries(),
        valid_params.sidecar_entries.as_slice()
    );
    assert_eq!(
        valid.mutation_policy(),
        SidecarMutationPolicy::AppendForNewlyLiveSet
    );
    let entry_form = valid_params.sidecar_entries[0].form_descriptor();
    assert_eq!(
        valid.input_form_descriptor(),
        ClaimStageInputFormDescriptor::SidecarBundle {
            sidecar_entry_form: entry_form,
            capsule_form: entry_form.capsule_form(),
            wrap_suite: entry_form.wrap_suite(),
            sidecar_root_form: valid_params.sidecar_root.form(),
            sidecar_locator_form: valid_params.sidecar_locators[0].form(),
            mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
        }
    );
} // sidecar_bundle_validates_root_locators_entries_and_projects_form
