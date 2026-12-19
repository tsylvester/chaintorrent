//! Unit tests for `ChainLedgerViewError` `Display`, `Error::source` opaque-source recovery across all 15 upstream modules, `Send + Sync + 'static` bounds, and deterministic seeded `proptest` multi-sample strategies across all owned closed identifiers and views.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use chain_forms_port::declaration::ChainFormsDeclarationError;
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeDeclarationError};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialFormsError};
use protocol_products::delivery_statements::DeliveryStatementsError;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use super::{
    ArchiveEnvelopeSourceKind, ChainIdentifier, ChainLedgerViewError, ChainLedgerViewsDomain,
    SponsorshipQuotaStatus, arb_account_device_signer_entry, arb_alias_binding_record_view,
    arb_archive_envelope_lookup_key, arb_archive_envelope_source_kind, arb_asset_ledger_state_view,
    arb_asset_parameter_set_record_view, arb_attempt_context, arb_attempt_context_for_chain,
    arb_authorization_batch_page_view, arb_authorization_decision, arb_authorization_denial_reason,
    arb_authorization_evaluation_batch_request, arb_authorization_item_evaluation,
    arb_b_freeze_continuity_posture, arb_base_catalog_pricing_policy, arb_base_fee_estimate,
    arb_chain_account_state_view, arb_chain_identifier, arb_chain_ledger_views_domain,
    arb_chain_pq_vector_resource_estimate, arb_chain_read_observation_context,
    arb_chain_receipt_event_proof_packet, arb_chain_resource_estimate,
    arb_ct_jmt_state_proof_packet, arb_deployment_ledger_record_view, arb_deployment_locators_view,
    arb_deployment_sidecar_locator_entry, arb_entitlement_interval_state_view,
    arb_entitlement_supply_state_view, arb_entitlement_transition_kind,
    arb_entitlement_transition_record_view, arb_escrow_and_claim_state_view,
    arb_grant_request_batch_page_view, arb_grant_request_record_view, arb_grant_request_status,
    arb_parameter_set_lifecycle_state, arb_payment_lock_state_view, arb_payment_lock_status,
    arb_pq_pairing_precompile_mode, arb_pq_stark_verifier_posture,
    arb_pq_utility_precompile_posture, arb_recovered_archive_envelope,
    arb_reference_tier_inspection_view, arb_registered_envelope_key_record_view,
    arb_settlement_header_roots, arb_settlement_header_roots_for_chain, arb_settlement_reference,
    arb_settlement_reference_for_chain, arb_sponsorship_allowance_evaluation,
    arb_sponsorship_quota_status, arb_verified_chain_proof_bundle,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: LC-01, LC-06, LC-08, LC-10, LC-11, LC-12, LC-13, R10, BS29, BS36, S23, X33, BRANCH-LEDGER-VIEW-ERROR-DISPLAY-AND-SOURCE
/// Contract: ChainLedgerViewError satisfies Send + Sync + 'static, renders secret-free Display diagnostics formatting closed identifiers via canonical snake-case name() with Error::source() == None on all 55 domain variants, and surfaces exact typed Error::source() references for downcast_ref equality on all 15 upstream callee-error variants.
/// Arrange: all 55 domain ChainLedgerViewError variants and all 15 wrapped upstream callee-error variants.
/// Act: check Send + Sync + 'static, format every variant via Display, query Error::source() on all 55 domain variants, and downcast Error::source() by reference on all 15 upstream variants.
/// Assert: every domain variant renders non-empty snake-case diagnostic text with source().is_none(), and every upstream variant downcasts via Error::source() to equal the whole expected upstream error.
#[test]
fn chain_ledger_view_error_renders_secret_free_display_and_preserves_all_fifteen_upstream_sources()
{
    // Arrange
    assert_send_sync_static::<ChainLedgerViewError>();

    let domain_errors = [
        ChainLedgerViewError::UnknownIdentifierName {
            domain: ChainLedgerViewsDomain::ChainMember,
            unrecognized_name: "solana".to_owned(),
        },
        ChainLedgerViewError::UnknownWireCode {
            domain: ChainLedgerViewsDomain::PaymentLockStatus,
            wire_code: 0_u8,
        },
        ChainLedgerViewError::ZeroChainIdNumber,
        ChainLedgerViewError::ZeroTimestamp,
        ChainLedgerViewError::AllZeroHeaderDigest,
        ChainLedgerViewError::ChainIdentifierMismatch {
            expected: ChainIdentifier::ChainPq,
            actual: ChainIdentifier::Base,
        },
        ChainLedgerViewError::SettlementReferenceMismatch,
        ChainLedgerViewError::ObservationPrecedesReference {
            reference_unix_seconds: 100,
            observed_unix_seconds: 99,
        },
        ChainLedgerViewError::InvalidFreshnessWindowSeconds {
            actual_seconds: 0,
            max_seconds: 86_400,
        },
        ChainLedgerViewError::StricterFloorBelowDeclaredMinimum {
            declared_minimum: SettlementTierIdentifier::Soft,
            local_floor: SettlementTierIdentifier::Included,
        },
        ChainLedgerViewError::InsufficientSettlementTier {
            required_minimum: SettlementTierIdentifier::Hard,
            actual_tier: SettlementTierIdentifier::Soft,
        },
        ChainLedgerViewError::InvalidHardDestructionReference,
        ChainLedgerViewError::PrincipalFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        ChainLedgerViewError::EntitlementFormMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_form: EntitlementIdFormDescriptor::EvmUint256,
        },
        ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
            capability: AlgebraicCapabilityChoice::Bls12_381,
        },
        ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
            scheme_id: SignatureSchemeId::Secp256k1,
        },
        ChainLedgerViewError::InvalidPqRotationAuthorityFlag {
            scheme_id: SignatureSchemeId::Secp256k1,
        },
        ChainLedgerViewError::BaseCatalogPricingPolicyViolation {
            is_priced: true,
            disclosure_mode: PlaintextRootDisclosureMode::Keyed,
        },
        ChainLedgerViewError::BasePricingPolicyPresenceMismatch {
            chain: ChainIdentifier::ChainPq,
        },
        ChainLedgerViewError::CollectionCountOutOfBounds {
            min_items: 1,
            max_items: 256,
            actual_items: 0,
        },
        ChainLedgerViewError::DuplicateCollectionKey,
        ChainLedgerViewError::NonAscendingSequenceOrder,
        ChainLedgerViewError::InvalidPaginationBounds {
            page_offset: 0,
            page_items: 1,
            total_items: 0,
        },
        ChainLedgerViewError::ArithmeticOverflow,
        ChainLedgerViewError::InconsistentAuthorizationEvaluation,
        ChainLedgerViewError::OpenGrantRequestCannotAuthorize,
        ChainLedgerViewError::InvalidGrantRequestState,
        ChainLedgerViewError::InvalidAccountSignerState,
        ChainLedgerViewError::InvalidRegisteredEnvelopeKeyState,
        ChainLedgerViewError::LocatorBindingMismatch,
        ChainLedgerViewError::CommitmentSchemeMismatch {
            expected: CommitmentSchemeId::CtMerkle512_4kV1,
            actual: CommitmentSchemeId::Blake3Bao1k,
        },
        ChainLedgerViewError::PlaintextRootDisclosureMismatch,
        ChainLedgerViewError::AdvisoryPresenceMismatch,
        ChainLedgerViewError::InvalidAliasBindingRecord,
        ChainLedgerViewError::RecordFieldMismatch,
        ChainLedgerViewError::RetiredParameterSetHasLiveEntitlements {
            live_entitlement_count: 2,
        },
        ChainLedgerViewError::NoLiveParameterSetForDeployedAsset,
        ChainLedgerViewError::ProtocolSupplyCapForbidden,
        ChainLedgerViewError::SupplyCountInconsistent,
        ChainLedgerViewError::InvalidEscrowOrClaimState,
        ChainLedgerViewError::DirectTransferOrApprovalNotDisabled,
        ChainLedgerViewError::MissingIntervalEnvelopeDigest,
        ChainLedgerViewError::ReentrancyGuardNotPostFinalState,
        ChainLedgerViewError::InvalidTransitionIntervalProgression,
        ChainLedgerViewError::InvalidUnsignedTxidWidth {
            chain: ChainIdentifier::ChainPq,
            actual_bytes: 32,
        },
        ChainLedgerViewError::AllZeroUnsignedTxid,
        ChainLedgerViewError::InvalidPaymentLockBounds,
        ChainLedgerViewError::ProofPacketRequiresChainPq {
            actual_chain: ChainIdentifier::Base,
        },
        ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
            actual_bytes: 4_096,
            exclusive_ceiling_bytes: 4_096,
        },
        ChainLedgerViewError::InvalidProofInclusionPayload,
        ChainLedgerViewError::NonRecipientEnvelopeChannel {
            channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
        },
        ChainLedgerViewError::ArchiveSourceChainMismatch {
            chain: ChainIdentifier::ChainPq,
            source_kind: ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        },
        ChainLedgerViewError::FeeEstimateArithmeticMismatch,
        ChainLedgerViewError::InconsistentSponsorshipQuotaStatus {
            expected: SponsorshipQuotaStatus::GlobalWindowExhausted,
            actual: SponsorshipQuotaStatus::AdmittedWithinCap,
        },
        ChainLedgerViewError::ChainPqPosturePresenceMismatch {
            chain: ChainIdentifier::Base,
        },
    ];

    let e_secret = SecretWrapperError::EmptyDigestKey;
    let e_single = SingleUseWrapperError::ZeroDeclaredByteLength;
    let e_idem = IdempotencyPrimitiveError::ZeroCorrelationId;
    let e_deploy = DeploymentIdentityError::EmptyProductEncoding;
    let e_geom = PieceGeometryError::EmptyProductEncoding;
    let e_merkle = MerkleCommitmentError::EmptyCanonicalEncoding;
    let e_key = KeyCommitmentError::EmptyProductEncoding;
    let e_swarm = SwarmLocatorsError::EmptyCanonicalEncoding;
    let e_cred = CredentialFormsError::EmptyProductEncoding;
    let e_env = EnvelopeFormsError::EmptyProductEncoding;
    let e_deliv = DeliveryStatementsError::EmptyProductEncoding;
    let e_intent = IntentAndVoucherFormsError::EmptyProductEncoding;
    let e_suite = CompatibilitySuiteError::EmptyProductEncoding;
    let e_cforms = ChainFormsDeclarationError::EmptyProductEncoding;
    let e_edecl = EnvelopeDeclarationError::UnknownHpkeKemId {
        iana_kem_id: 0x0020,
    };

    // Act
    let w_secret = ChainLedgerViewError::SecretWrapper(e_secret);
    let w_single = ChainLedgerViewError::SingleUseWrapper(e_single);
    let w_idem = ChainLedgerViewError::IdempotencyPrimitive(e_idem);
    let w_deploy = ChainLedgerViewError::DeploymentIdentity(e_deploy.clone());
    let w_geom = ChainLedgerViewError::PieceGeometry(e_geom.clone());
    let w_merkle = ChainLedgerViewError::MerkleCommitment(e_merkle.clone());
    let w_key = ChainLedgerViewError::KeyCommitment(e_key.clone());
    let w_swarm = ChainLedgerViewError::SwarmLocators(e_swarm.clone());
    let w_cred = ChainLedgerViewError::CredentialForms(e_cred.clone());
    let w_env = ChainLedgerViewError::EnvelopeForms(e_env.clone());
    let w_deliv = ChainLedgerViewError::DeliveryStatements(e_deliv.clone());
    let w_intent = ChainLedgerViewError::IntentAndVoucherForms(e_intent.clone());
    let w_suite = ChainLedgerViewError::CompatibilitySuite(e_suite.clone());
    let w_cforms = ChainLedgerViewError::ChainFormsDeclaration(e_cforms.clone());
    let w_edecl = ChainLedgerViewError::EnvelopeDeclaration(e_edecl.clone());

    // Assert
    for err in &domain_errors {
        let msg = err.to_string();
        assert!(!msg.is_empty());
        assert!(err.source().is_none());
    }
    assert!(domain_errors[0].to_string().contains("chain_member"));
    assert!(domain_errors[5].to_string().contains("chain_pq"));
    assert!(domain_errors[15].to_string().contains("secp256k1"));
    assert!(
        domain_errors[50]
            .to_string()
            .contains("pairwise_device_pairing")
    );
    assert!(
        domain_errors[53]
            .to_string()
            .contains("global_window_exhausted")
    );

    assert_eq!(
        w_secret
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&e_secret)
    );
    assert_eq!(
        w_single
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&e_single)
    );
    assert_eq!(
        w_idem
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&e_idem)
    );
    assert_eq!(
        w_deploy
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&e_deploy)
    );
    assert_eq!(
        w_geom
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&e_geom)
    );
    assert_eq!(
        w_merkle
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&e_merkle)
    );
    assert_eq!(
        w_key
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&e_key)
    );
    assert_eq!(
        w_swarm
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&e_swarm)
    );
    assert_eq!(
        w_cred
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&e_cred)
    );
    assert_eq!(
        w_env
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&e_env)
    );
    assert_eq!(
        w_deliv
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&e_deliv)
    );
    assert_eq!(
        w_intent
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&e_intent)
    );
    assert_eq!(
        w_suite
            .source()
            .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>()),
        Some(&e_suite)
    );
    assert_eq!(
        w_cforms
            .source()
            .and_then(|s| s.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&e_cforms)
    );
    assert_eq!(
        w_edecl
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeDeclarationError>()),
        Some(&e_edecl)
    );
    assert!(!w_secret.to_string().is_empty());
    assert!(!w_edecl.to_string().is_empty());
} // chain_ledger_view_error_renders_secret_free_display_and_preserves_all_fifteen_upstream_sources

/// Covers: LC-01, LC-02, LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-09, LC-10, LC-11, LC-12, LC-13, FF-04, LI-01, R10, R11, R13, LC04, LC09, BS20, BS29, BS36, BX09, BX12, S23, S43, X33, BRANCH-SETTLEMENT-REFERENCE-VALID-AND-INFALLIBLE, BRANCH-PROOF-PACKET-AND-BUNDLE-VALID
/// Contract: every exported deterministic seeded proptest strategy emits validated multi-sample closed identifiers, references, batches, deployments, assets, entitlements, locks, transitions, grant requests, accounts, < 4 KiB proof packets, archive envelopes, resource estimates, sponsorship allowances, and observation contexts across boundary extremes and interior values.
/// Arrange: fixed 32-byte ChaCha TestRng seed and TestRunner over all 51 exported arb_* strategies.
/// Act: draw 8 deterministic samples per identifier strategy and 2 to 4 deterministic samples per view/proof strategy.
/// Assert: every draw succeeds, state/event proof packets strictly obey < 4,096 B (< 4 KiB), supply views carry has_protocol_supply_cap == false, and grant requests carry confers_decryption_authority == false.
#[test]
fn deterministic_seeded_proptest_strategies_emit_valid_multi_sample_identifiers_and_views() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5C_u8; 32]),
    );
    macro_rules! sample_n {
        ($strat:expr, $count:expr, |$val:ident| $check:block) => {
            let strategy = $strat;
            for _ in 0..$count {
                let tree_res = strategy.new_tree(&mut runner);
                assert!(tree_res.is_ok());
                if let Ok(tree) = tree_res {
                    let $val = tree.current();
                    $check
                }
            }
        };
    }

    // Act & Assert
    sample_n!(arb_chain_ledger_views_domain(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_chain_identifier(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_base_catalog_pricing_policy(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_pq_pairing_precompile_mode(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_pq_utility_precompile_posture(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_pq_stark_verifier_posture(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_b_freeze_continuity_posture(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_authorization_decision(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_authorization_denial_reason(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_parameter_set_lifecycle_state(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_entitlement_transition_kind(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_payment_lock_status(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_grant_request_status(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_sponsorship_quota_status(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });
    sample_n!(arb_archive_envelope_source_kind(), 8, |v| {
        assert_ne!(v.wire_code(), 0_u8);
    });

    sample_n!(arb_settlement_header_roots(), 4, |v| {
        assert!(matches!(
            v.chain_identifier(),
            ChainIdentifier::Base | ChainIdentifier::ChainPq
        ));
    });
    sample_n!(arb_settlement_reference(), 4, |v| {
        assert_ne!(v.chain_id_number(), 0);
    });
    sample_n!(arb_reference_tier_inspection_view(), 4, |v| {
        assert_ne!(v.tau_soft_seconds(), 0);
    });
    sample_n!(arb_attempt_context(), 4, |v| {
        assert_eq!(
            v.holder_principal().form_descriptor(),
            v.settlement_reference().chain_identifier().principal_form()
        );
    });
    sample_n!(arb_authorization_evaluation_batch_request(), 4, |v| {
        assert!(!v.contexts().is_empty());
    });
    sample_n!(arb_authorization_item_evaluation(), 4, |v| {
        assert_ne!(v.declared_tau_soft_seconds(), 0);
    });
    sample_n!(arb_authorization_batch_page_view(), 4, |v| {
        assert!(!v.evaluations().is_empty());
    });
    sample_n!(arb_deployment_sidecar_locator_entry(), 4, |v| {
        assert!(!v.locators().is_empty());
    });
    sample_n!(arb_deployment_locators_view(), 4, |v| {
        assert!(!v.ciphertext_locators().is_empty());
    });
    sample_n!(arb_deployment_ledger_record_view(), 2, |v| {
        assert_ne!(v.tau_soft_seconds(), 0);
    });
    sample_n!(arb_alias_binding_record_view(), 4, |v| {
        assert!(!v.opaque_key().is_empty());
    });
    sample_n!(arb_asset_parameter_set_record_view(), 4, |v| {
        assert_eq!(v.identity_scope(), v.credential_form().identity_scope());
    });
    sample_n!(arb_escrow_and_claim_state_view(), 4, |v| {
        if v.claimed_from_escrow() {
            assert!(v.settled_claim_voucher_nonce().is_some());
        }
    });
    sample_n!(arb_entitlement_supply_state_view(), 4, |v| {
        assert!(!v.has_protocol_supply_cap());
    });
    sample_n!(arb_asset_ledger_state_view(), 2, |v| {
        assert!(!v.parameter_sets().is_empty());
    });
    sample_n!(arb_entitlement_interval_state_view(), 4, |v| {
        assert!(v.direct_transfer_and_approval_disabled());
    });
    sample_n!(arb_payment_lock_state_view(), 4, |v| {
        assert!(v.expires_at_unix_seconds() > v.opened_at_unix_seconds());
    });
    sample_n!(arb_entitlement_transition_record_view(), 4, |v| {
        assert!(v.reentrancy_guard_post_final_state());
    });
    sample_n!(arb_grant_request_record_view(), 4, |v| {
        assert!(!v.confers_decryption_authority());
    });
    sample_n!(arb_grant_request_batch_page_view(), 4, |v| {
        assert!(v.requests().len() <= 256);
    });
    sample_n!(arb_account_device_signer_entry(), 4, |v| {
        assert_ne!(v.role_wire_code(), 0_u8);
    });
    sample_n!(arb_registered_envelope_key_record_view(), 4, |v| {
        assert_eq!(
            v.envelope_member().channel_role(),
            EnvelopeChannelRole::RecipientDelivery
        );
    });
    sample_n!(arb_chain_account_state_view(), 2, |v| {
        assert!(!v.device_signers().is_empty());
    });
    sample_n!(arb_ct_jmt_state_proof_packet(), 4, |v| {
        let total = v
            .ancestry_mmr_peak_bytes()
            .len()
            .checked_add(v.jmt_proof_bytes().len());
        assert!(total < Some(4_096));
    });
    sample_n!(arb_chain_receipt_event_proof_packet(), 4, |v| {
        assert!(v.receipt_merkle_proof_bytes().len() < 4_096);
    });
    sample_n!(arb_verified_chain_proof_bundle(), 4, |v| {
        assert_eq!(
            v.settlement_reference().chain_identifier(),
            ChainIdentifier::ChainPq
        );
    });
    sample_n!(arb_archive_envelope_lookup_key(), 4, |v| {
        assert_eq!(
            v.entitlement_contract().form_descriptor(),
            v.chain_identifier().principal_form()
        );
    });
    sample_n!(arb_recovered_archive_envelope(), 4, |v| {
        assert_eq!(
            v.source_kind().chain_identifier(),
            v.lookup_key().chain_identifier()
        );
    });
    sample_n!(arb_base_fee_estimate(), 4, |v| {
        assert_ne!(v.exec_gas_limit(), 0);
    });
    sample_n!(arb_chain_pq_vector_resource_estimate(), 4, |v| {
        assert_ne!(v.exec_gas(), 0);
    });
    sample_n!(arb_sponsorship_allowance_evaluation(), 4, |v| {
        assert_ne!(v.requested_cost_units(), 0);
    });
    sample_n!(arb_chain_resource_estimate(), 4, |v| {
        assert_eq!(
            v.metering().chain_identifier(),
            v.settlement_reference().chain_identifier()
        );
    });
    sample_n!(
        arb_settlement_header_roots_for_chain(ChainIdentifier::ChainPq),
        4,
        |v| {
            assert_eq!(v.chain_identifier(), ChainIdentifier::ChainPq);
        }
    );
    sample_n!(
        arb_settlement_reference_for_chain(ChainIdentifier::ChainPq),
        4,
        |v| {
            assert_eq!(v.chain_identifier(), ChainIdentifier::ChainPq);
        }
    );
    sample_n!(
        arb_attempt_context_for_chain(ChainIdentifier::ChainPq),
        4,
        |v| {
            assert_eq!(
                v.settlement_reference().chain_identifier(),
                ChainIdentifier::ChainPq
            );
        }
    );
    sample_n!(arb_chain_read_observation_context(), 4, |v| {
        assert_ne!(v.observed_at_unix_millis(), 0);
    });
} // deterministic_seeded_proptest_strategies_emit_valid_multi_sample_identifiers_and_views
