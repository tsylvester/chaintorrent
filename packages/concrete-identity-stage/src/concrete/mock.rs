//! `test-support` builders for [`super`] collaborator bundles, ceremony outputs, `KdfRecoveryBundleUnsealer`, and [`AccountLifecycleStage`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use chain_port::declaration::ChainMemberDeclarationOverrides;
use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
use chain_port::quorum_view::ReadQuorumViewDeps;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use custody_port::call::{CustodyCallDeps, CustodyCallMember};
use custody_port::declaration::{
    CustodyIdentifier, CustodyMemberDeclarationOverrides, build_custody_member_declaration,
};
use custody_port::port_substitute::{
    CustodyPortSubstituteConstructorParamsOverrides, build_custody_port_substitute,
};
use custody_port::reconcile::CustodyReconcileDeps;
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use envelope_port::call::EnvelopeCallDeps;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use identity_port::call::IdentityCallDeps;
use kdf_port::call::KdfCallDeps;
use pairing_stage_port::call::PairingStageCallDeps;
use signature_port::call::SignatureCallDeps;
use submission_port::reconcile::SubmissionReconcileDeps;
use wallet_port::call::WalletCallDeps;

use crate::backup_policy::{BackupStatus, ProgressiveGateDecision};
use crate::offline_kit::{
    CompanionSheetWithFingerprintParamsOverrides, RenderedCompanionSheet,
    RenderedEncryptedPaperQrKit, build_companion_sheet_with_fingerprint_params,
    render_companion_sheet_with_fingerprint,
};
use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, SealedRecoveryBundleOutput, build_admitted_recovery_bundle,
};
use crate::settings::{
    IdentityStageSettings, IdentityStageSettingsOverrides, build_identity_stage_settings,
};

use super::ceremony_types::{
    AccountLifecycleBackupStatusOutput, AccountLifecycleRecoveryExportOutput,
};
use super::interface::{
    AccountLifecycleConstructorParams, AccountLifecycleDeps, AccountLifecycleRuntimeConfig,
    AccountLifecycleStage, KdfRecoveryBundleUnsealer, OwnedSubmissionMemberMap,
};

pub use super::mock_config::{
    AccountLifecycleResumeDefaultsOverrides, AccountLifecycleRuntimeConfigOverrides,
    build_account_lifecycle_resume_defaults, build_account_lifecycle_runtime_config,
};

/// Optional field overrides for [`build_kdf_recovery_bundle_unsealer`].
#[derive(Clone, Debug, Default)]
pub struct KdfRecoveryBundleUnsealerOverrides {
    /// Optional replacement `kdf-port` call table.
    pub kdf: Option<KdfCallDeps>,
}

/// Builds a [`KdfRecoveryBundleUnsealer`] fixture.
#[must_use]
pub fn build_kdf_recovery_bundle_unsealer(
    overrides: KdfRecoveryBundleUnsealerOverrides,
) -> KdfRecoveryBundleUnsealer {
    KdfRecoveryBundleUnsealer {
        kdf: overrides.kdf.unwrap_or(KdfCallDeps {
            members: BTreeMap::new(),
        }),
    }
}

/// Optional field overrides for [`build_account_lifecycle_deps`].
#[derive(Default)]
pub struct AccountLifecycleDepsOverrides {
    /// Optional replacement `entropy-port` call table.
    pub entropy: Option<EntropyCallDeps>,
    /// Optional replacement `clock-port` call table.
    pub clock: Option<CallClockDeps>,
    /// Optional replacement `idempotency-store-port` call table.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement `at-rest-cipher-port` call table.
    pub at_rest_cipher: Option<AtRestCipherCallDeps>,
    /// Optional replacement `hashing-port` call table.
    pub hashing: Option<HashingCallDeps>,
    /// Optional replacement `kdf-port` call table.
    pub kdf: Option<KdfCallDeps>,
    /// Optional replacement `signature-port` call table.
    pub signature: Option<SignatureCallDeps>,
    /// Optional replacement `chain-forms-port` call table.
    pub chain_forms: Option<ChainFormsCallDeps>,
    /// Optional replacement `envelope-port` call table.
    pub envelope: Option<EnvelopeCallDeps>,
    /// Optional replacement `chain-port/quorum_view` call table.
    pub quorum_view: Option<ReadQuorumViewDeps>,
    /// Optional replacement `custody-port` call table.
    pub custody: Option<CustodyCallDeps>,
    /// Optional replacement `pairing-stage-port` call table.
    pub pairing_stage: Option<PairingStageCallDeps>,
    /// Optional replacement `wallet-port` call table.
    pub wallet: Option<WalletCallDeps>,
    /// Optional replacement `identity-port` call table.
    pub identity: Option<IdentityCallDeps>,
    /// Optional replacement owned submission member map.
    pub submission_members: Option<OwnedSubmissionMemberMap>,
    /// Optional replacement `custody-port/reconcile` collaborator bundle.
    pub custody_reconcile: Option<Option<CustodyReconcileDeps>>,
    /// Optional replacement `submission-port/reconcile` collaborator bundle.
    pub submission_reconcile: Option<Option<SubmissionReconcileDeps>>,
}

fn default_clock_call_deps() -> CallClockDeps {
    let clock_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
    let mut clock_members = BTreeMap::new();
    let _ = clock_members.insert(
        ClockIdentifier::OsClock,
        WiredClockMember {
            declaration: build_clock_declaration(ClockDeclarationOverrides {
                granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                accepted_request_forms: Some(BTreeSet::from([
                    ClockRequestForm::WallClockSample,
                    ClockRequestForm::MonotonicSample,
                ])),
                ..ClockDeclarationOverrides::default()
            }),
            port: Box::new(clock_sub),
        },
    );
    CallClockDeps {
        members: clock_members,
    }
}

fn default_idempotency_store_call_deps() -> IdempotencyStoreCallDeps {
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let mut store_members = BTreeMap::new();
    let _ = store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: build_idempotency_store_declaration(Default::default()),
            port: Arc::new(store_sub),
        },
    );
    IdempotencyStoreCallDeps {
        members: store_members,
    }
}

fn default_quorum_view_deps() -> ReadQuorumViewDeps {
    let chain_sub = build_chain_port_substitute(ChainPortSubstituteOverrides::default());
    let ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
        ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
    })
    .unwrap_or_else(|_| unreachable!());
    let endpoint = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
        endpoint_ordinal: ordinal,
        declaration: chain_port::declaration::build_chain_member_declaration(
            ChainMemberDeclarationOverrides::default(),
        ),
        port: Arc::new(chain_sub),
    })
    .unwrap_or_else(|_| unreachable!());
    let chain = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![endpoint],
    })
    .unwrap_or_else(|_| unreachable!());
    ReadQuorumViewDeps {
        chain_deps: chain,
        clock_deps: default_clock_call_deps(),
    }
}

/// Builds an [`AccountLifecycleDeps`] fixture wired with `port_substitute`s for process-boundary ports.
#[must_use]
pub fn build_account_lifecycle_deps(
    overrides: AccountLifecycleDepsOverrides,
) -> AccountLifecycleDeps {
    let entropy = overrides.entropy.unwrap_or_else(|| {
        let sub = build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides::default(),
        );
        let mut members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
        let _ = members.insert(EntropyIdentifier::Os, Arc::new(sub));
        EntropyCallDeps { members }
    });
    let custody = overrides.custody.unwrap_or_else(|| {
        let sub = build_custody_port_substitute(
            CustodyPortSubstituteConstructorParamsOverrides::default(),
        );
        let mut members = BTreeMap::new();
        let _ = members.insert(
            CustodyIdentifier::Keyring,
            CustodyCallMember {
                declaration: build_custody_member_declaration(
                    CustodyMemberDeclarationOverrides::default(),
                ),
                port: Arc::new(sub),
            },
        );
        CustodyCallDeps { members }
    });
    AccountLifecycleDeps {
        entropy,
        clock: overrides.clock.unwrap_or_else(default_clock_call_deps),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(default_idempotency_store_call_deps),
        at_rest_cipher: overrides.at_rest_cipher.unwrap_or(AtRestCipherCallDeps {
            members: BTreeMap::new(),
        }),
        hashing: overrides.hashing.unwrap_or(HashingCallDeps {
            members: BTreeMap::new(),
        }),
        kdf: overrides.kdf.unwrap_or(KdfCallDeps {
            members: BTreeMap::new(),
        }),
        signature: overrides.signature.unwrap_or(SignatureCallDeps {
            members: BTreeMap::new(),
        }),
        chain_forms: overrides.chain_forms.unwrap_or(ChainFormsCallDeps {
            members: BTreeMap::new(),
        }),
        envelope: overrides.envelope.unwrap_or(EnvelopeCallDeps {
            members: BTreeMap::new(),
        }),
        quorum_view: overrides
            .quorum_view
            .unwrap_or_else(default_quorum_view_deps),
        custody,
        pairing_stage: overrides.pairing_stage.unwrap_or(PairingStageCallDeps {
            members: BTreeMap::new(),
        }),
        wallet: overrides.wallet.unwrap_or(WalletCallDeps {
            members: BTreeMap::new(),
        }),
        identity: overrides.identity.unwrap_or(IdentityCallDeps {
            members: BTreeMap::new(),
        }),
        submission_members: overrides.submission_members.unwrap_or_default(),
        custody_reconcile: overrides.custody_reconcile.unwrap_or(None),
        submission_reconcile: overrides.submission_reconcile.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_account_lifecycle_constructor_params`].
#[derive(Default)]
pub struct AccountLifecycleConstructorParamsOverrides {
    /// Optional replacement validated settings.
    pub settings: Option<IdentityStageSettings>,
    /// Optional replacement runtime configuration.
    pub runtime_config: Option<AccountLifecycleRuntimeConfig>,
    /// Optional replacement collaborator bundle.
    pub deps: Option<AccountLifecycleDeps>,
}

/// Builds a valid [`AccountLifecycleConstructorParams`] fixture.
#[must_use]
pub fn build_account_lifecycle_constructor_params(
    overrides: AccountLifecycleConstructorParamsOverrides,
) -> AccountLifecycleConstructorParams {
    AccountLifecycleConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_identity_stage_settings(IdentityStageSettingsOverrides::default())
        }),
        runtime_config:
            overrides.runtime_config.unwrap_or_else(|| {
                build_account_lifecycle_runtime_config(
                    AccountLifecycleRuntimeConfigOverrides::default(),
                )
            }),
        deps: overrides.deps.unwrap_or_else(|| {
            build_account_lifecycle_deps(AccountLifecycleDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_account_lifecycle_recovery_export_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountLifecycleRecoveryExportOutputOverrides {
    /// Optional replacement sealed recovery bundle output.
    pub sealed_bundle: Option<SealedRecoveryBundleOutput>,
    /// Optional replacement companion sheet output.
    pub companion_sheet: Option<RenderedCompanionSheet>,
    /// Optional replacement encrypted paper QR output.
    pub encrypted_paper_qr: Option<Option<RenderedEncryptedPaperQrKit>>,
}

/// Builds a valid [`AccountLifecycleRecoveryExportOutput`] fixture.
#[must_use]
pub fn build_account_lifecycle_recovery_export_output(
    overrides: AccountLifecycleRecoveryExportOutputOverrides,
) -> AccountLifecycleRecoveryExportOutput {
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let companion_sheet = overrides.companion_sheet.unwrap_or_else(|| {
        let params = build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides::default(),
        );
        render_companion_sheet_with_fingerprint(params).unwrap_or_else(|_| unreachable!())
    });
    let sealed_bundle = overrides.sealed_bundle.unwrap_or_else(|| {
        let canonical_json_bytes = bundle
            .to_canonical_json_bytes()
            .unwrap_or_else(|_| unreachable!());
        SealedRecoveryBundleOutput {
            bundle,
            canonical_json_bytes,
        }
    });
    AccountLifecycleRecoveryExportOutput {
        sealed_bundle,
        companion_sheet,
        encrypted_paper_qr: overrides.encrypted_paper_qr.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_account_lifecycle_backup_status_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountLifecycleBackupStatusOutputOverrides {
    /// Optional replacement derived backup status.
    pub backup_status: Option<BackupStatus>,
    /// Optional replacement progressive gate decision.
    pub gate_decision: Option<ProgressiveGateDecision>,
}

/// Builds a valid [`AccountLifecycleBackupStatusOutput`] fixture.
#[must_use]
pub fn build_account_lifecycle_backup_status_output(
    overrides: AccountLifecycleBackupStatusOutputOverrides,
) -> AccountLifecycleBackupStatusOutput {
    AccountLifecycleBackupStatusOutput {
        backup_status: overrides.backup_status.unwrap_or(BackupStatus::Verified),
        gate_decision: overrides
            .gate_decision
            .unwrap_or(ProgressiveGateDecision::AllowVerified),
    }
}

/// Builds a constructed [`AccountLifecycleStage`] fixture using `build_account_lifecycle_constructor_params`.
#[must_use]
pub fn build_account_lifecycle_stage(
    overrides: AccountLifecycleConstructorParamsOverrides,
) -> AccountLifecycleStage {
    AccountLifecycleStage::try_new(build_account_lifecycle_constructor_params(overrides))
        .unwrap_or_else(|_| unreachable!())
}
