//! Reusable `custody-port` producer, consumer, and port contract runner verification against [`super::KeyringCustodyAdapter`] wired with inner `port_substitute`s and real declared inner concretes (`concrete-kdf-{kmac256,blake3-keyed}` and `concrete-signature-{ml-dsa-87,ml-dsa-65,p256,secp256k1}`).

use std::collections::BTreeMap;
use std::sync::Arc;

use custody_port::call::{
    CustodyCallDeps, CustodyCallMember, CustodyConsumerContractDeps, CustodyConsumerContractParams,
    CustodyConsumerContractPayload, CustodyProducerContractDeps, CustodyProducerContractParams,
    CustodyProducerContractPayload, run_custody_consumer_contract, run_custody_producer_contract,
};
use custody_port::port_substitute::{
    CustodyPortContractDeps, CustodyPortContractParams, CustodyPortContractPayload,
    ICustodyPortContractSubjectFactory, PrepareCustodyPortContractSubjectParams,
    PrepareCustodyPortContractSubjectPayload, PrepareCustodyPortContractSubjectReturn,
    PreparedCustodyPortContractSubject, run_custody_port_contract,
};

use crate::declaration::KEYRING_CUSTODY_IDENTIFIER;

use super::test::build_wired_test_deps;
use super::{
    KeyringCustodyAdapter, KeyringCustodyAdapterParamsOverrides, StubBackupExportPresenceMode,
    StubBackupExportPresenceVerifier, build_keyring_custody_adapter_params,
};

struct KeyringCustodyContractSubjectFactory;

impl ICustodyPortContractSubjectFactory for KeyringCustodyContractSubjectFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PrepareCustodyPortContractSubjectParams,
        _payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn {
        let presence = Arc::new(StubBackupExportPresenceVerifier::new(
            StubBackupExportPresenceMode::Approve,
        ));
        let (deps, _) = build_wired_test_deps(presence);
        let params = build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides {
            settings: Some(crate::settings::build_keyring_custody_settings(
                crate::settings::KeyringCustodySettingsOverrides {
                    allow_root_publisher_seed: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let adapter = match KeyringCustodyAdapter::try_new(deps, params) {
            Ok(a) => a,
            Err(e) => panic!("contract subject factory adapter build failed: {e}"),
        };
        let declaration = adapter.declaration().clone();
        Ok(PreparedCustodyPortContractSubject {
            member: CustodyCallMember {
                declaration,
                port: Arc::new(adapter),
            },
            fault_controller: None,
        })
    }
}

// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-05@v3, CR-07@v4, SI-05@v3, PR-04@v3, XA-03@v3, BRANCH-INVOKE-REFUSE-PRE-DECODE-ACCEPTANCE-OR-RECEIPT, BRANCH-INVOKE-PROVISION-ROOT-AUTHORITY, BRANCH-INVOKE-PROVISION-DEVICE-AND-ENVELOPE-SECRETS, BRANCH-INVOKE-STORE-ERASED-RZ-ISSUANCE-SECRET, BRANCH-INVOKE-PERSIST-ENTITLEMENT-ENVELOPE-OR-CEILING, BRANCH-INVOKE-VERIFY-UPGRADE-CEILING-IDENTITY-OR-DECRYPTION-REFUSED, BRANCH-INVOKE-VERIFY-AND-STAGE-UPGRADE-SUCCESS, BRANCH-INVOKE-FINALIZE-VERIFIED-UPGRADE-UNVERIFIED-OR-SUCCESS, BRANCH-INVOKE-RECOVER-ROOT-FROM-HOLDER-SEED-SUCCESS, BRANCH-INVOKE-PURGE-REVOKED-DEVICE-CUSTODY, BRANCH-INVOKE-READ-CUSTODIED-MATERIAL-SUCCESS-OR-MISSING
// Contract: KeyringCustodyAdapter passes run_custody_producer_contract, run_custody_consumer_contract, and all ten checks of run_custody_port_contract.
#[test]
fn keyring_adapter_passes_producer_consumer_and_port_contracts() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => panic!("tokio runtime: {e}"),
    };
    rt.block_on(async {
        // Arrange
        let presence = Arc::new(StubBackupExportPresenceVerifier::new(
            StubBackupExportPresenceMode::Approve,
        ));
        let (deps, _) = build_wired_test_deps(presence);
        let adapter = match KeyringCustodyAdapter::try_new(
            deps,
            build_keyring_custody_adapter_params(KeyringCustodyAdapterParamsOverrides::default()),
        ) {
            Ok(a) => a,
            Err(e) => panic!("valid adapter: {e}"),
        };
        let call_deps = CustodyCallDeps {
            members: BTreeMap::from([(
                KEYRING_CUSTODY_IDENTIFIER,
                CustodyCallMember {
                    declaration: adapter.declaration().clone(),
                    port: Arc::new(adapter),
                },
            )]),
        };
        let port_contract_deps = CustodyPortContractDeps {
            subject_factory: Arc::new(KeyringCustodyContractSubjectFactory),
        };

        // Act
        let prod_out = run_custody_producer_contract(
            &CustodyProducerContractDeps {
                call_deps: call_deps.clone(),
            },
            CustodyProducerContractParams {
                identifier: KEYRING_CUSTODY_IDENTIFIER,
                seed: 42_u64,
                sample_count: 1_u32,
            },
            CustodyProducerContractPayload {
                regression_cases: Vec::new(),
                supplemental_valid_cases: Vec::new(),
            },
        )
        .await;
        let cons_out = run_custody_consumer_contract(
            &CustodyConsumerContractDeps { call_deps },
            CustodyConsumerContractParams {
                identifier: KEYRING_CUSTODY_IDENTIFIER,
                seed: 43_u64,
                sample_count: 1_u32,
            },
            CustodyConsumerContractPayload {
                regression_cases: Vec::new(),
                supplemental_cases: Vec::new(),
            },
        )
        .await;
        let port_out = run_custody_port_contract(
            &port_contract_deps,
            CustodyPortContractParams {
                seed: 44_u64,
                sample_count: 1_u32,
                initial_unix_millis: 1_700_000_000_000_u64,
            },
            CustodyPortContractPayload,
        )
        .await;

        // Assert
        let prod_summary = match prod_out {
            Ok(s) => s,
            Err(custody_port::call::CustodyProducerContractError::Call { summary, source }) => {
                panic!(
                    "producer contract failed: {summary:?}, detail={:?}, source={source:?}",
                    source.refusal_detail()
                );
            }
            Err(e) => panic!("producer contract failed: {e:?}"),
        };
        assert!(prod_summary.verified_output_count > 0);
        let cons_summary = match cons_out {
            Ok(s) => s,
            Err(e) => panic!("consumer contract failed: {e:?}"),
        };
        assert!(cons_summary.accepted_case_count > 0);
        let port_report = match port_out {
            Ok(r) => r,
            Err(e) => panic!("port contract failed: {e:?}"),
        };
        assert_eq!(port_report.member_identifier, KEYRING_CUSTODY_IDENTIFIER);
        assert_eq!(port_report.verified_check_count, 10_u16);
        assert!(port_report.verified_case_count > 0);
    });
}
