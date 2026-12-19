//! Coverage-guided `libfuzzer-sys` fuzz target for `chain_port::declaration` untrusted boundary intakes (`LC-01`, `LC-03`, `LC-04`, `LC-05`, `LC-06`, `LC-07`, `LC-08`, `LC-10`, `LC-11`, `FF-04`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S23`, `S43`, `X33`).

#![no_main]

mod declaration_witnesses;

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::declaration::{
    BaseServiceCapabilities, BaseServiceCapabilitiesConstructorParamsOverrides,
    CHAIN_OPERATION_DECLARATIONS, CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, ChainAccessScope,
    ChainAccessScopeChainNarrowing, ChainAccessScopeConstructorParams, ChainContractTargetScope,
    ChainCrashRepetitionPolicy, ChainCrossSlotRelation, ChainDeclarationDomain,
    ChainDeclaredEffect, ChainEffectPosture, ChainFinalityMode, ChainInputSlot,
    ChainMemberDeclaration, ChainMemberDeclarationConstructorParamsOverrides,
    ChainNamespaceTargetScope, ChainOperation, ChainOutputSlot, ChainPqBFreezeContinuitySummary,
    ChainPqServiceCapabilities, ChainPqServiceCapabilitiesConstructorParamsOverrides,
    ChainServiceCapabilities, ChainStagePlanParams, ChainStagePlanParamsConstructorParamsOverrides,
    EVM_BLOCK_HASH_BYTES, ImportedHardBFreezeSnapshot,
    ImportedHardBFreezeSnapshotConstructorParams, MAX_ALIAS_NAMESPACE_BYTES,
    MAX_SCOPE_ALLOWED_NAMESPACES, MIN_ALIAS_NAMESPACE_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT, PricedSettlementTier, VerifiedAliasNamespaceAllowlist,
    VerifiedAliasNamespaceAllowlistConstructorParams, arb_chain_access_scope,
    arb_chain_member_declaration, arb_chain_stage_plan_params, build_base_service_capabilities,
    build_base_service_capabilities_constructor_params, build_chain_access_scope,
    build_chain_member_declaration_constructor_params, build_chain_pq_service_capabilities,
    build_chain_pq_service_capabilities_constructor_params,
    build_chain_stage_plan_params_constructor_params, build_imported_hard_b_freeze_snapshot,
};
use chain_port::ledger_views::{
    BaseCatalogPricingPolicy, ChainIdentifier, MAX_CT_PROOF_PACKET_BYTES, PqPairingPrecompileMode,
    PqStarkVerifierPosture, PqUtilityPrecompilePosture,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProductKeyedDigestParamsOverrides,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
    build_product_keyed_digest_params,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    MAX_INTENT_CALL_PAYLOAD_BYTES, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn copy_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = data.get(offset.saturating_add(idx)).copied().unwrap_or(0);
    }
    out
}

fn select_all<T: Copy, const N: usize>(all: &[T; N], selector: u8) -> T {
    let idx = usize::from(selector).checked_rem(N).unwrap_or(0);
    all.get(idx).copied().unwrap_or(all[0])
}

fn opt_select_all<T: Copy, const N: usize>(all: &[T; N], flag: bool, selector: u8) -> Option<T> {
    flag.then(|| select_all(all, selector))
}

fn select_subset<T: Copy + Ord>(all: &[T], mask: u16) -> BTreeSet<T> {
    let mut out = BTreeSet::new();
    for (idx, &item) in all.iter().enumerate() {
        if let Ok(shift) = u32::try_from(idx)
            && shift < 16
            && ((mask >> shift) & 1) == 1
        {
            out.insert(item);
        }
    }
    out
}

fn build_evm_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        })),
    })
}

fn build_pq_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    })
}

fn build_fuzzed_caip2(namespace_bit: bool, id_byte: u8) -> Caip2ChainId {
    let namespace = if namespace_bit {
        Caip2ChainNamespace::ChainPq
    } else {
        Caip2ChainNamespace::Eip155
    };
    let chain_id = u64::from(id_byte).max(1);
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(namespace),
        chain_id: Some(chain_id),
    })
}

macro_rules! exercise_all_closed_identifiers {
    ($data:expr, [ $($ty:ident),* $(,)? ]) => {
        for &b in $data.iter().take(16) {
            $(
                if let Ok(v) = $ty::try_from_wire_code(b) {
                    assert_eq!(v.wire_code(), b);
                    assert_eq!($ty::try_from(b), Ok(v));
                    assert_eq!($ty::try_from_name(v.name()), Ok(v));
                }
            )*
        }
        if let Ok(text) = std::str::from_utf8($data) {
            $(
                if let Ok(v) = $ty::try_from_name(text) {
                    assert_eq!(v.name(), text);
                    assert_eq!($ty::try_from(text), Ok(v));
                    assert_eq!($ty::try_from_wire_code(v.wire_code()), Ok(v));
                }
            )*
        }
    };
}

fn exercise_closed_identifiers(data: &[u8]) {
    exercise_all_closed_identifiers!(
        data,
        [
            ChainDeclarationDomain,
            ChainOperation,
            ChainInputSlot,
            ChainOutputSlot,
            ChainCrossSlotRelation,
            ChainEffectPosture,
            ChainFinalityMode,
            ChainCrashRepetitionPolicy,
            PricedSettlementTier,
        ]
    );
}

fn candidate_namespaces_from_bytes(data: &[u8]) -> BTreeSet<String> {
    let mut namespaces = BTreeSet::new();
    if let Ok(text) = std::str::from_utf8(data) {
        for piece in text.split('\n').take(8) {
            namespaces.insert(piece.to_owned());
        }
    }
    namespaces
}

fn exercise_alias_allowlist_and_scope(data: &[u8]) -> Option<ChainAccessScope> {
    let candidate_namespaces = candidate_namespaces_from_bytes(data);
    if let Ok(allowlist) =
        VerifiedAliasNamespaceAllowlist::try_new(VerifiedAliasNamespaceAllowlistConstructorParams {
            namespaces: candidate_namespaces.clone(),
        })
    {
        assert!(!allowlist.namespaces().is_empty());
        assert!(allowlist.namespaces().len() <= MAX_SCOPE_ALLOWED_NAMESPACES);
        for ns in allowlist.namespaces() {
            assert!((MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES).contains(&ns.len()));
            assert!(ns.bytes().all(|b| b.is_ascii_graphic()));
        }
    }

    let [b0, b1, b2, b3] = copy_array(data, 0);
    let chain = select_all(&ChainIdentifier::ALL, b0);
    let op_mask = u16::from_le_bytes([b1, b2]);
    let allowed_operations = select_subset(&ChainOperation::ALL, op_mask);
    let contract_scope =
        match b3 & 0x03 {
            0 => ChainContractTargetScope::RegistryBoundDefaultsOnly,
            1 => ChainContractTargetScope::AllowlistedPrincipals(BTreeSet::new()),
            2 => ChainContractTargetScope::AllowlistedPrincipals(BTreeSet::from([
                build_evm_principal(b0.max(1)),
            ])),
            _ => ChainContractTargetScope::AllowlistedPrincipals(BTreeSet::from([
                build_pq_principal(b0.max(1)),
            ])),
        };
    let namespace_scope = if (b3 & 0x04) == 0 {
        ChainNamespaceTargetScope::NoAliasNamespaceReads
    } else {
        ChainNamespaceTargetScope::AllowlistedNamespaces(candidate_namespaces)
    };
    let params = ChainAccessScopeConstructorParams {
        chain_identifier: chain,
        caip2_chain_id: build_fuzzed_caip2((b3 & 0x08) != 0, b0),
        allowed_operations,
        contract_scope,
        namespace_scope,
        permits_archive_history_reads: (b3 & 0x10) != 0,
    };
    if let Ok(scope) = ChainAccessScope::try_new(params) {
        assert!(!scope.allowed_operations().is_empty());
        assert!(scope.contains_subscope(&scope));
        if !scope.permits_archive_history_reads() {
            assert!(!scope.admits_operation(ChainOperation::RecoverArchiveEnvelope));
        }
        match scope.clone().into_chain_narrowing() {
            ChainAccessScopeChainNarrowing::Base(base) => {
                assert_eq!(
                    base.as_access_scope().chain_identifier(),
                    ChainIdentifier::Base
                );
                assert_eq!(base.into_access_scope(), scope);
            }
            ChainAccessScopeChainNarrowing::ChainPq(pq) => {
                assert_eq!(
                    pq.as_access_scope().chain_identifier(),
                    ChainIdentifier::ChainPq
                );
                assert_eq!(pq.into_access_scope(), scope);
            }
        }
        return Some(scope);
    }
    None
}

fn exercise_base_capabilities(data: &[u8]) -> Option<BaseServiceCapabilities> {
    let [b0, b1, b2, b3] = copy_array(data, 4);
    let reg_fill = b0.max(1);
    let adapter_fill = if (b1 & 0x01) != 0 {
        reg_fill
    } else {
        b0.wrapping_add(1).max(1)
    };
    let pricing_policies = select_subset(&BaseCatalogPricingPolicy::ALL, u16::from(b1 >> 1));
    let reg = if (b1 & 0x10) != 0 {
        build_pq_principal(reg_fill)
    } else {
        build_evm_principal(reg_fill)
    };
    let params = build_base_service_capabilities_constructor_params(
        BaseServiceCapabilitiesConstructorParamsOverrides {
            caip2_chain_id: Some(build_fuzzed_caip2((b1 & 0x08) != 0, b0)),
            registry_contract: Some(reg),
            adapter_registry_contract: Some(build_evm_principal(adapter_fill)),
            admitted_pricing_policies: Some(pricing_policies),
            confidential_paid_catalogs_disabled: Some((b1 & 0x20) == 0),
            requires_mandatory_content_terms: Some((b1 & 0x40) == 0),
            requires_day_one_pq_key_commitment: Some((b1 & 0x80) == 0),
            admitted_verifier_forms: (b2 == 0xFF).then(BTreeSet::new),
            tls_profile_form: Some(select_all(&TlsProfileDescriptorFormDescriptor::ALL, b2)),
            quorum_endpoint_count: Some(b3),
            ..Default::default()
        },
    );
    let caps = BaseServiceCapabilities::try_new(params).ok()?;
    assert!(caps.quorum_endpoint_count() >= MIN_QUORUM_ENDPOINT_COUNT);
    assert_ne!(caps.registry_contract(), caps.adapter_registry_contract());
    assert!(
        caps.admitted_pricing_policies()
            .contains(&BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
    );
    Some(caps)
}

fn exercise_b_freeze_snapshot(data: &[u8]) -> Option<ImportedHardBFreezeSnapshot> {
    let height_bytes: [u8; 8] = copy_array(data, 8);
    let block_hash: [u8; EVM_BLOCK_HASH_BYTES] = copy_array(data, 16);
    let state_root: [u8; EVM_BLOCK_HASH_BYTES] = copy_array(data, 48);
    let [flags, root_byte, anchor_byte, refund_byte] = copy_array(data, 80);
    let scheme = if (flags & 0x01) == 0 {
        CommitmentSchemeId::CtMerkle512_4kV1
    } else {
        CommitmentSchemeId::Blake3Bao1k
    };
    let params = ImportedHardBFreezeSnapshotConstructorParams {
        base_freeze_block_height: u64::from_le_bytes(height_bytes),
        base_freeze_block_hash: block_hash,
        base_freeze_state_root: state_root,
        imported_genesis_state_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(scheme),
            bytes: Some([root_byte.max(1); MERKLE_ROOT_BYTE_LENGTH]),
        }),
        verified_mldsa87_anchor_records: u64::from(anchor_byte),
        auto_refunded_undelivered_locks: u64::from(refund_byte),
        secp256k1_migration_authority_admitted: (flags & 0x02) != 0,
        swarm_ciphertext_reencryption_required: (flags & 0x04) != 0,
    };
    let snap = ImportedHardBFreezeSnapshot::try_new(params).ok()?;
    assert!(snap.base_freeze_block_height() >= 1);
    assert_ne!(snap.base_freeze_block_hash(), &[0_u8; EVM_BLOCK_HASH_BYTES]);
    assert_ne!(snap.base_freeze_state_root(), &[0_u8; EVM_BLOCK_HASH_BYTES]);
    assert!(!snap.secp256k1_migration_authority_admitted());
    assert!(!snap.swarm_ciphertext_reencryption_required());
    Some(snap)
}

fn exercise_pq_capabilities(
    data: &[u8],
    fuzzed_snapshot: Option<ImportedHardBFreezeSnapshot>,
) -> Option<ChainPqServiceCapabilities> {
    let [b0, b1, b2, b3] = copy_array(data, 84);
    let pairing_mode = select_all(&PqPairingPrecompileMode::ALL, b0);
    let verifier_mask = u16::from_le_bytes([b1, b2]);
    let admitted_verifier_forms = select_subset(&VerifierForm::ALL, verifier_mask);
    let proof_ceiling = usize::from(u16::from_le_bytes([b2, b3]));
    let tx_max = MAX_INTENT_CALL_PAYLOAD_BYTES
        .saturating_sub(usize::from(b0 & 0x07))
        .saturating_add(usize::from(b1 & 0x0F));
    let code_max = CHAIN_PQ_MAX_CONTRACT_CODE_BYTES
        .saturating_sub(usize::from(b2 & 0x07))
        .saturating_add(usize::from(b3 & 0x0F));
    let continuity = match fuzzed_snapshot {
        Some(snap) => ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snap),
        None if (b0 & 0x04) == 0 => ChainPqBFreezeContinuitySummary::PreCutoverBaseLive,
        None => ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(
            build_imported_hard_b_freeze_snapshot(Default::default()),
        ),
    };
    let params = build_chain_pq_service_capabilities_constructor_params(
        ChainPqServiceCapabilitiesConstructorParamsOverrides {
            caip2_chain_id: Some(build_fuzzed_caip2((b0 & 0x08) == 0, b0)),
            native_mldsa87_0x03_and_cshake256_512_enabled: Some((b0 & 0x10) == 0),
            legacy_0x01_ecrecover_disabled_from_genesis: Some((b0 & 0x20) == 0),
            pairing_precompile_mode: Some(pairing_mode),
            utility_precompile_posture: Some(select_all(&PqUtilityPrecompilePosture::ALL, b1)),
            stark_verifier_posture: Some(select_all(&PqStarkVerifierPosture::ALL, b2)),
            ct_jmt_512_proof_ceiling_bytes: Some(proof_ceiling),
            tx_max_size_bytes: Some(tx_max),
            max_contract_code_bytes: Some(code_max),
            poa_validator_operator_count: Some(u16::from(b3)),
            single_operator_power_below_one_third: Some((b0 & 0x40) == 0),
            b_freeze_continuity: Some(continuity),
            admitted_verifier_forms: Some(admitted_verifier_forms),
            quorum_endpoint_count: Some(b3 & 0x0F),
            ..Default::default()
        },
    );
    if let Ok(caps) = ChainPqServiceCapabilities::try_new(params) {
        assert!(caps.quorum_endpoint_count() >= MIN_QUORUM_ENDPOINT_COUNT);
        assert!(caps.poa_validator_operator_count() >= MIN_POA_VALIDATOR_OPERATOR_COUNT);
        assert!((1..=MAX_CT_PROOF_PACKET_BYTES).contains(&caps.ct_jmt_512_proof_ceiling_bytes()));
        assert!(caps.tx_max_size_bytes() >= MAX_INTENT_CALL_PAYLOAD_BYTES);
        assert!(caps.max_contract_code_bytes() >= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES);
        assert!(
            caps.admitted_verifier_forms()
                .iter()
                .all(|v| v.uses_lattice_verifier())
        );
        return Some(caps);
    }
    None
}

fn check_declaration_fingerprint(decl: &ChainMemberDeclaration, key: &[u8], ctx: &[u8]) {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let digest_params =
        build_product_keyed_digest_params(&secret, key, ctx, ProductKeyedDigestParamsOverrides);
    let first = decl.fingerprint_declaration(digest_params);
    if ctx.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        assert!(first.is_err());
    } else {
        assert_eq!(first, decl.fingerprint_declaration(digest_params));
        assert!(first.is_ok());
    }
}

fn exercise_member_declaration_and_fingerprint(
    data: &[u8],
    fuzzed_scope: Option<ChainAccessScope>,
    fuzzed_base: Option<BaseServiceCapabilities>,
    fuzzed_pq: Option<ChainPqServiceCapabilities>,
) {
    let [b0, b1, b2] = copy_array(data, 88);
    let identifier = select_all(&ChainIdentifier::ALL, b0);
    let expected_chain_forms = select_all(&ChainFormsIdentifier::ALL, b0.rotate_right(1));
    let scope = fuzzed_scope.unwrap_or_else(|| build_chain_access_scope(Default::default()));
    let service_capabilities = match (identifier, fuzzed_base, fuzzed_pq) {
        (ChainIdentifier::Base, Some(b), _) => ChainServiceCapabilities::Base(b),
        (ChainIdentifier::ChainPq, _, Some(p)) => ChainServiceCapabilities::ChainPq(p),
        (ChainIdentifier::Base, None, _) => {
            ChainServiceCapabilities::Base(build_base_service_capabilities(Default::default()))
        }
        (ChainIdentifier::ChainPq, _, None) => ChainServiceCapabilities::ChainPq(
            build_chain_pq_service_capabilities(Default::default()),
        ),
    };
    let env_mask = u16::from_le_bytes([b1, b2]);
    let admitted_archive_envelope_forms =
        select_subset(&EnvelopeProductFormDescriptor::ALL, env_mask);
    let declared_effect = if (b0 & 0x04) == 0 {
        ChainDeclaredEffect::ReadOnlyExternalView
    } else {
        ChainDeclaredEffect::IrreversibleMutation {
            finality_mode: select_all(&ChainFinalityMode::ALL, b1),
            refusal_can_follow_own_effect: (b0 & 0x08) != 0,
        }
    };
    let crash_policy = select_all(&ChainCrashRepetitionPolicy::ALL, b0.rotate_right(4));
    let op_table = if (b0 & 0x20) == 0 {
        &CHAIN_OPERATION_DECLARATIONS[..]
    } else {
        &CHAIN_OPERATION_DECLARATIONS[..1]
    };
    let params = build_chain_member_declaration_constructor_params(
        ChainMemberDeclarationConstructorParamsOverrides {
            identifier: Some(identifier),
            access_scope: Some(scope),
            service_capabilities: Some(service_capabilities),
            expected_chain_forms: Some(expected_chain_forms),
            deployment_id_allocation_form: Some(select_all(&DeploymentIdFormDescriptor::ALL, b2)),
            admitted_archive_envelope_forms: Some(admitted_archive_envelope_forms),
            operation_declarations: Some(op_table),
            declared_effect: Some(declared_effect),
            crash_repetition_policy: Some(crash_policy),
            can_raise_post_admission_refusal: Some((b0 & 0x40) == 0),
        },
    );
    if let Ok(decl) = ChainMemberDeclaration::try_new(params) {
        assert!(!decl.performs_irreversible_effect());
        assert_eq!(decl.finality_mode(), None);
        assert!(!decl.refusal_can_follow_own_effect());
        assert_eq!(
            decl.expected_chain_forms(),
            decl.identifier().chain_forms_identifier()
        );
        check_declaration_fingerprint(&decl, b"chain-port-declaration-fuzz", data);
    }
}

fn exercise_stage_plan_params(data: &[u8], fuzzed_scope: Option<ChainAccessScope>) {
    let [b0, b1, b2, b3] = copy_array(data, 91);
    let obs = opt_select_all(
        &ExecutionIdempotencyScopeKind::ALL,
        (b3 & 0x10) != 0,
        b3.rotate_right(5),
    );
    let hash_card = opt_select_all(
        &DeploymentHashCardFormDescriptor::ALL,
        (b2 & 0x01) != 0,
        b2.rotate_right(1),
    );
    let verifier = opt_select_all(&VerifierForm::ALL, (b2 & 0x08) != 0, b2.rotate_right(4));
    let archive_env = opt_select_all(
        &EnvelopeProductFormDescriptor::ALL,
        (b3 & 0x01) != 0,
        b3.rotate_right(1),
    );
    let params = build_chain_stage_plan_params_constructor_params(
        ChainStagePlanParamsConstructorParamsOverrides {
            operation: Some(select_all(&ChainOperation::ALL, b1)),
            expected_chain: Some(select_all(&ChainIdentifier::ALL, b0)),
            expected_chain_forms: Some(select_all(&ChainFormsIdentifier::ALL, b0.rotate_right(1))),
            required_access_scope: fuzzed_scope,
            release_compatibility_form: Some(select_all(
                &ReleaseCompatibilitySetFormDescriptor::ALL,
                b0.rotate_right(2),
            )),
            minimum_settlement_tier: Some(select_all(
                &SettlementTierIdentifier::ALL,
                b0.rotate_right(3),
            )),
            is_priced_deployment: Some((b0 & 0x10) != 0),
            observation_correlation_scope: Some(obs),
            expected_hash_card_form: Some(hash_card),
            expected_content_terms_form: Some(Some(select_all(
                &ContentTermsFormDescriptor::ALL,
                b1.rotate_right(4),
            ))),
            expected_verifier_form: Some(verifier),
            expected_payment_asset_form: Some(Some(select_all(
                &PaymentAssetIdFormDescriptor::ALL,
                b1.rotate_right(6),
            ))),
            expected_archive_envelope_form: Some(archive_env),
        },
    );
    if let Ok(plan) = ChainStagePlanParams::try_new(params) {
        assert_eq!(
            plan.expected_chain_forms(),
            plan.expected_chain().chain_forms_identifier()
        );
        assert!(
            plan.required_access_scope()
                .admits_operation(plan.operation())
        );
        if plan.is_priced_deployment() {
            assert_ne!(
                plan.minimum_settlement_tier(),
                SettlementTierIdentifier::Included
            );
        }
        if plan.expected_chain() == ChainIdentifier::Base {
            assert_ne!(
                plan.release_compatibility_form(),
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
            );
        }
    }
}

fn exercise_seeded_strategies(data: &[u8], seed: &[u8; 32]) {
    let config = Config {
        cases: 1,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, seed));
    if let Ok(tree) = arb_chain_access_scope().new_tree(&mut runner) {
        let scope = tree.current();
        assert!(scope.contains_subscope(&scope));
    }
    if let Ok(tree) = arb_chain_member_declaration().new_tree(&mut runner) {
        let decl = tree.current();
        assert!(!decl.performs_irreversible_effect());
        let bounded_ctx = data.get(..64).unwrap_or(data);
        check_declaration_fingerprint(&decl, b"chain-port-declaration-seeded", bounded_ctx);
    }
    if let Ok(tree) = arb_chain_stage_plan_params().new_tree(&mut runner) {
        let plan = tree.current();
        assert!(
            plan.required_access_scope()
                .admits_operation(plan.operation())
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_closed_identifiers(data);
    let fuzzed_scope = exercise_alias_allowlist_and_scope(data);
    let fuzzed_base = exercise_base_capabilities(data);
    let fuzzed_snapshot = exercise_b_freeze_snapshot(data);
    let fuzzed_pq = exercise_pq_capabilities(data, fuzzed_snapshot);
    declaration_witnesses::exercise_boundary_witnesses(
        data,
        fuzzed_scope.as_ref(),
        fuzzed_base.as_ref(),
        fuzzed_pq.as_ref(),
    );
    exercise_member_declaration_and_fingerprint(data, fuzzed_scope.clone(), fuzzed_base, fuzzed_pq);
    exercise_stage_plan_params(data, fuzzed_scope);
    exercise_seeded_strategies(data, &seed);
});
