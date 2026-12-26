//! Unit tests proving [`super::run_kem_consumer_contract`] sources genuine member-emitted cryptographic artifacts across positive lifecycle and byte-bound extreme checks.

use std::sync::{Arc, Mutex};

use protocol_products::capsule_and_key_forms::CapsuleProduct;
use protocol_products::credential_forms::{CredentialProduct, ParameterSetProduct};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{KemIdentifier, KemOperation};
use crate::error::{KemError, KemUnconsumedInput, SampleKemMemberError};
use crate::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
    KemIssueInputOverrides, KemIssueParams, KemIssueParamsOverrides, KemIssuePayload,
    KemIssuePayloadOverrides, KemReissueCallFuture, KemReissueParams, KemReissuePayload,
    KemSetupCallFuture, KemSetupParams, KemSetupPayload, build_kem_issue_input,
    build_kem_issue_params, build_kem_issue_payload,
};

use super::test::poll_ready;
use super::{
    DeterministicTestKemMember, KemConsumerContractDepsOverrides,
    KemConsumerContractParamsOverrides, KemConsumerContractPayloadOverrides,
    KemConsumerContractSuccessReturnOverrides, KemContractCaseKind,
    KemContractRegressionCaseOverrides, KemPortMember, build_kem_consumer_contract_deps,
    build_kem_consumer_contract_params, build_kem_consumer_contract_payload,
    build_kem_consumer_contract_success_return, build_kem_contract_regression_case,
    run_kem_consumer_contract,
};

#[derive(Default)]
struct ProvenanceLedger {
    parameter_sets: Vec<ParameterSetProduct>,
    issuance_secret_bytes: Vec<Vec<u8>>,
    credentials: Vec<CredentialProduct>,
    capsules: Vec<CapsuleProduct>,
}

struct StrictProvenanceKemMember {
    inner: DeterministicTestKemMember,
    ledger: Mutex<ProvenanceLedger>,
}

impl StrictProvenanceKemMember {
    fn new(identifier: KemIdentifier) -> Self {
        Self {
            inner: DeterministicTestKemMember::new(identifier),
            ledger: Mutex::new(ProvenanceLedger::default()),
        }
    }
}

impl IKemPort for StrictProvenanceKemMember {
    fn setup<'a>(
        &'a self,
        params: KemSetupParams,
        payload: KemSetupPayload,
    ) -> KemSetupCallFuture<'a> {
        Box::pin(async move {
            let output = self.inner.setup(params, payload).await?;
            let mut guard = self.ledger.lock().expect("ledger mutex not poisoned");
            guard.parameter_sets.push(output.parameter_set.clone());
            if let Ok(bytes) = output.issuance_secret.expose_for_custody() {
                guard.issuance_secret_bytes.push(bytes.to_vec());
            }
            Ok(output)
        })
    }

    fn issue<'a>(
        &'a self,
        params: KemIssueParams,
        payload: KemIssuePayload,
    ) -> KemIssueCallFuture<'a> {
        Box::pin(async move {
            let admitted = {
                let guard = self.ledger.lock().expect("ledger mutex not poisoned");
                guard.parameter_sets.contains(&payload.input.parameter_set)
                    && payload
                        .input
                        .issuance_secret
                        .expose_for_custody()
                        .is_ok_and(|bytes| {
                            guard
                                .issuance_secret_bytes
                                .iter()
                                .any(|recorded| recorded.as_slice() == bytes)
                        })
            };
            if !admitted {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    Some(KemUnconsumedInput::IssuanceSecret(
                        payload.input.issuance_secret,
                    )),
                ));
            }
            let output = self.inner.issue(params, payload).await?;
            let mut guard = self.ledger.lock().expect("ledger mutex not poisoned");
            if let Ok(bytes) = output.retained_issuance_secret.expose_for_custody() {
                guard.issuance_secret_bytes.push(bytes.to_vec());
            }
            guard.credentials.push(output.issued_credential.clone());
            Ok(output)
        })
    }

    fn reissue<'a>(
        &'a self,
        params: KemReissueParams,
        payload: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        Box::pin(async move {
            let admitted = {
                let guard = self.ledger.lock().expect("ledger mutex not poisoned");
                guard.parameter_sets.contains(&payload.input.parameter_set)
                    && guard.credentials.iter().any(|cred| {
                        cred.clone().into_single_use().ok().as_ref()
                            == Some(&payload.input.source_credential)
                    })
            };
            if !admitted {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    Some(KemUnconsumedInput::Credential(
                        payload.input.source_credential,
                    )),
                ));
            }
            let output = self.inner.reissue(params, payload).await?;
            let mut guard = self.ledger.lock().expect("ledger mutex not poisoned");
            guard.credentials.push(output.reissued_credential.clone());
            Ok(output)
        })
    }

    fn encapsulate<'a>(
        &'a self,
        params: KemEncapsulateParams,
        payload: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        Box::pin(async move {
            let admitted = {
                let guard = self.ledger.lock().expect("ledger mutex not poisoned");
                guard.parameter_sets.contains(&payload.input.parameter_set)
            };
            if !admitted {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    None,
                ));
            }
            let output = self.inner.encapsulate(params, payload).await?;
            let mut guard = self.ledger.lock().expect("ledger mutex not poisoned");
            guard.capsules.push(output.capsule.clone());
            Ok(output)
        })
    }

    fn decapsulate<'a>(
        &'a self,
        params: KemDecapsulateParams,
        payload: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        Box::pin(async move {
            let admitted = {
                let guard = self.ledger.lock().expect("ledger mutex not poisoned");
                guard.parameter_sets.contains(&payload.input.parameter_set)
                    && guard.credentials.contains(&payload.input.credential)
                    && guard.capsules.contains(&payload.input.capsule)
            };
            if !admitted {
                return Err(KemError::from_value_refusal_member(
                    SampleKemMemberError::AlgebraicInvariantRefused,
                    None,
                ));
            }
            self.inner.decapsulate(params, payload).await
        })
    }
}

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_kem_consumer_contract passes against strict cryptographic IKemPort members that refuse all synthetic unissued products, sourcing genuine member-emitted artifacts across positive lifecycle and byte-bound extreme checks.
/// Arrange: StrictProvenanceKemMember instances for C12MpCat5 (Asset-only), Bb1Bn254Arkworks (Asset + Entitlement), and DualC12Bls12_381 (Entitlement-only), a synthetic KemIssueInput refusal probe, and persisted regressions covering every admitted (operation, scope, delivery_purpose) plus both SingleUseWrapperByteBoundExtreme operations.
/// Act: probe synthetic Issue refusal directly on StrictProvenanceKemMember, then execute run_kem_consumer_contract across all three members.
/// Assert: synthetic Issue is refused as ValueRefusal AlgebraicInvariantRefused recovering the unconsumed IssuanceSecret, and run_kem_consumer_contract resolves to Ok(KemConsumerContractSuccessReturn) with non-empty setup, credential, and capsule provenance ledgers.
#[test]
fn consumer_contract_runner_sources_valid_artifacts_for_strict_cryptographic_members() {
    // Arrange
    let probe_member = StrictProvenanceKemMember::new(KemIdentifier::C12MpCat5);
    let probe_params = build_kem_issue_params(KemIssueParamsOverrides::default());
    let probe_payload = build_kem_issue_payload(KemIssuePayloadOverrides::default());
    let expected_unconsumed_eq =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;
    let expected_unconsumed_extract =
        build_kem_issue_input(KemIssueInputOverrides::default()).issuance_secret;

    // Act
    let synthetic_err = poll_ready(probe_member.issue(probe_params, probe_payload))
        .expect_err("strict provenance member must refuse synthetic unissued inputs");

    let target_members = [
        KemIdentifier::C12MpCat5,
        KemIdentifier::Bb1Bn254Arkworks,
        KemIdentifier::DualC12Bls12_381,
    ];
    let mut outcomes = Vec::with_capacity(target_members.len());
    for id in target_members {
        let decl = id.canonical_declaration().expect("canonical declaration");
        let strict = Arc::new(StrictProvenanceKemMember::new(id));
        let strict_handle = Arc::clone(&strict);
        let member: KemPortMember = strict_handle;
        let mut regressions = Vec::new();
        for &scope in decl.supported_scopes().as_slice() {
            let mut plans = vec![
                (KemOperation::Setup, None),
                (KemOperation::Issue, Some(DeliveryPurpose::Mint)),
                (KemOperation::Issue, Some(DeliveryPurpose::Replacement)),
                (KemOperation::Reissue, Some(DeliveryPurpose::Resale)),
                (KemOperation::Encapsulate, None),
                (KemOperation::Decapsulate, None),
            ];
            if scope.admits_holder_assisted_grant() {
                plans.push((KemOperation::Reissue, Some(DeliveryPurpose::Grant)));
            }
            for (operation, delivery_purpose) in plans {
                regressions.push(build_kem_contract_regression_case(
                    KemContractRegressionCaseOverrides {
                        case_kind: Some(KemContractCaseKind::ValidLifecycleAndRelatedTuples),
                        operation: Some(operation),
                        identity_scope: Some(scope),
                        delivery_purpose: Some(delivery_purpose),
                        ..KemContractRegressionCaseOverrides::default()
                    },
                ));
            }
            for (operation, delivery_purpose) in [
                (KemOperation::Issue, Some(DeliveryPurpose::Mint)),
                (KemOperation::Reissue, Some(DeliveryPurpose::Resale)),
            ] {
                regressions.push(build_kem_contract_regression_case(
                    KemContractRegressionCaseOverrides {
                        case_kind: Some(KemContractCaseKind::SingleUseWrapperByteBoundExtreme),
                        operation: Some(operation),
                        identity_scope: Some(scope),
                        delivery_purpose: Some(delivery_purpose),
                        ..KemContractRegressionCaseOverrides::default()
                    },
                ));
            }
        }
        let reg_count = u32::try_from(regressions.len()).expect("regression count fits u32");
        let deps = build_kem_consumer_contract_deps(KemConsumerContractDepsOverrides {
            member: Some(member),
        });
        let params = build_kem_consumer_contract_params(KemConsumerContractParamsOverrides {
            declaration: Some(decl),
            cases_per_check: Some(3),
            deterministic_seed: Some(0x3141_5926_u64),
        });
        let payload = build_kem_consumer_contract_payload(KemConsumerContractPayloadOverrides {
            persisted_regressions: Some(regressions),
        });
        let outcome = poll_ready(run_kem_consumer_contract(&deps, params, payload))
            .expect("strict provenance member must pass consumer contract");
        let ledger = strict.ledger.lock().expect("ledger mutex not poisoned");
        outcomes.push((
            id,
            reg_count,
            outcome,
            ledger.parameter_sets.len(),
            ledger.credentials.len(),
            ledger.capsules.len(),
        ));
    }

    // Assert
    assert_eq!(
        synthetic_err.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert_eq!(
        synthetic_err,
        KemError::from_value_refusal_member(
            SampleKemMemberError::AlgebraicInvariantRefused,
            Some(KemUnconsumedInput::IssuanceSecret(expected_unconsumed_eq)),
        )
    );
    assert_eq!(
        synthetic_err.into_unconsumed_single_use(),
        Some(KemUnconsumedInput::IssuanceSecret(
            expected_unconsumed_extract
        ))
    );
    for (id, reg_count, outcome, ps_count, cred_count, cap_count) in outcomes {
        assert_eq!(
            outcome,
            build_kem_consumer_contract_success_return(KemConsumerContractSuccessReturnOverrides {
                identifier: Some(id),
                replayed_regressions: Some(reg_count),
                executed_cases: Some(reg_count.checked_add(15).expect("no overflow")),
            })
        );
        assert!(ps_count > 0);
        assert!(cred_count > 0);
        assert!(cap_count > 0);
    }
} // consumer_contract_runner_sources_valid_artifacts_for_strict_cryptographic_members
