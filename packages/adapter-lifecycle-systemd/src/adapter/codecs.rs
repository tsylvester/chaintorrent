//! Private JSON codecs for persisted single-instance lock records, daemon service metadata records, and staged `ResumeByKey` commands for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, FencingTokenConstructorParams};
use lifecycle_port::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleHostPlatform, LifecycleLockCommandView, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleServiceCommandView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleUnitName,
    LifecycleUnitNameConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, DecodeMerkleRootParams, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, MerkleRoot, MerkleRootConstructorParams, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn decode_byte_array(value: &serde_json::Value) -> Option<Vec<u8>> {
    let arr = value.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(u8::try_from(item.as_u64()?).ok()?);
    }
    Some(out)
}

fn principal_raw_bytes(principal: &PrincipalId) -> Option<Vec<u8>> {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal.form_descriptor(),
        })
        .ok()?;
    match view {
        PrincipalIdView::EvmBytes20(v) => Some(v.bytes.to_vec()),
        PrincipalIdView::ProtocolBytes64(v) => Some(v.bytes.to_vec()),
    }
}

fn principal_from_raw_bytes(form: PrincipalIdFormDescriptor, bytes: &[u8]) -> Option<PrincipalId> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let fixed: [u8; EVM_PRINCIPAL_ID_BYTES] = bytes.try_into().ok()?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: fixed })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let fixed: [u8; BYTES64_IDENTIFIER_BYTES] = bytes.try_into().ok()?;
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: fixed })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .ok()
}

fn suite_raw_bytes(suite: &CompatibilitySuiteId) -> Option<Vec<u8>> {
    let view = suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: suite.form_descriptor(),
        })
        .ok()?;
    Some(view.bytes.to_vec())
}

fn suite_from_raw_bytes(
    form: CompatibilitySuiteIdFormDescriptor,
    bytes: &[u8],
) -> Option<CompatibilitySuiteId> {
    let fixed: [u8; BYTES64_IDENTIFIER_BYTES] = bytes.try_into().ok()?;
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: form,
        view: CompatibilitySuiteIdView { bytes: fixed },
    })
    .ok()
}

/// Persisted single-instance lock record written atomically beneath `ServiceLifecycleStore` via `call_filesystem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PersistedLockRecord {
    pub(super) holder_instance_id: u64,
    pub(super) owner_principal: PrincipalId,
    pub(super) fencing_token: FencingToken,
    pub(super) acquired_at_unix_millis: u64,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) provisional: bool,
}

impl PersistedLockRecord {
    /// Compares two principals' decoded bytes in constant time using `subtle::ConstantTimeEq`.
    pub(super) fn owner_matches(&self, other: &PrincipalId) -> bool {
        if self.owner_principal.form_descriptor() != other.form_descriptor() {
            return false;
        }
        match (
            principal_raw_bytes(&self.owner_principal),
            principal_raw_bytes(other),
        ) {
            (Some(a), Some(b)) => bool::from(a.as_slice().ct_eq(b.as_slice())),
            _ => false,
        }
    }

    pub(super) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let principal_bytes = principal_raw_bytes(&self.owner_principal).unwrap_or_default();
        let obj = serde_json::json!({
            "holder_instance_id": self.holder_instance_id,
            "principal_form": self.owner_principal.form_descriptor().wire_code(),
            "principal_bytes": principal_bytes,
            "fencing_token": self.fencing_token.sequence(),
            "acquired_at_unix_millis": self.acquired_at_unix_millis,
            "lease_expires_at_unix_millis": self.lease_expires_at_unix_millis,
            "provisional": self.provisional,
        });
        Zeroizing::new(obj.to_string().into_bytes())
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let holder_instance_id = val.get("holder_instance_id")?.as_u64()?;
        let form_wire = u8::try_from(val.get("principal_form")?.as_u64()?).ok()?;
        let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(form_wire).ok()?;
        let principal_bytes = decode_byte_array(val.get("principal_bytes")?)?;
        let owner_principal = principal_from_raw_bytes(principal_form, &principal_bytes)?;
        let seq = val.get("fencing_token")?.as_u64()?;
        let fencing_token =
            FencingToken::try_new(FencingTokenConstructorParams { sequence: seq }).ok()?;
        let acquired_at_unix_millis = val.get("acquired_at_unix_millis")?.as_u64()?;
        let lease_expires_at_unix_millis = val.get("lease_expires_at_unix_millis")?.as_u64()?;
        let provisional = val.get("provisional")?.as_bool()?;
        Some(Self {
            holder_instance_id,
            owner_principal,
            fencing_token,
            acquired_at_unix_millis,
            lease_expires_at_unix_millis,
            provisional,
        })
    }
}

/// Persisted daemon service metadata record stored alongside the hardened unit file beneath `ServiceLifecycleStore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PersistedServiceRecord {
    pub(super) owner_principal: PrincipalId,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) runtime_state: LifecycleServiceRuntimeState,
    pub(super) restart_policy: LifecycleRestartPolicy,
    pub(super) active_binary_root: Option<CtMerkle512Root>,
    pub(super) observed_fencing_token: FencingToken,
    pub(super) updated_at_unix_millis: u64,
}

impl PersistedServiceRecord {
    pub(super) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let principal_bytes = principal_raw_bytes(&self.owner_principal).unwrap_or_default();
        let suite_bytes = suite_raw_bytes(&self.compatibility_suite_id).unwrap_or_default();
        let root_arr: Option<Vec<u8>> = self
            .active_binary_root
            .map(|root| root.into_merkle_root().as_bytes().to_vec());
        let obj = serde_json::json!({
            "principal_form": self.owner_principal.form_descriptor().wire_code(),
            "principal_bytes": principal_bytes,
            "suite_form": self.compatibility_suite_id.form_descriptor().wire_code(),
            "suite_bytes": suite_bytes,
            "registration_state": self.registration_state.wire_code(),
            "runtime_state": self.runtime_state.wire_code(),
            "restart_policy": self.restart_policy.wire_code(),
            "active_binary_root": root_arr,
            "observed_fencing_token": self.observed_fencing_token.sequence(),
            "updated_at_unix_millis": self.updated_at_unix_millis,
        });
        Zeroizing::new(obj.to_string().into_bytes())
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(
            u8::try_from(val.get("principal_form")?.as_u64()?).ok()?,
        )
        .ok()?;
        let owner_principal = principal_from_raw_bytes(
            principal_form,
            &decode_byte_array(val.get("principal_bytes")?)?,
        )?;
        let suite_form = CompatibilitySuiteIdFormDescriptor::try_from_wire_code(
            u8::try_from(val.get("suite_form")?.as_u64()?).ok()?,
        )
        .ok()?;
        let compatibility_suite_id =
            suite_from_raw_bytes(suite_form, &decode_byte_array(val.get("suite_bytes")?)?)?;
        let registration_state = LifecycleServiceRegistrationState::try_from_wire_code(
            u8::try_from(val.get("registration_state")?.as_u64()?).ok()?,
        )
        .ok()?;
        let runtime_state = LifecycleServiceRuntimeState::try_from_wire_code(
            u8::try_from(val.get("runtime_state")?.as_u64()?).ok()?,
        )
        .ok()?;
        let restart_policy = LifecycleRestartPolicy::try_from_wire_code(
            u8::try_from(val.get("restart_policy")?.as_u64()?).ok()?,
        )
        .ok()?;
        let active_binary_root = match val.get("active_binary_root") {
            Some(serde_json::Value::Null) | None => None,
            Some(arr_val) => {
                let raw = decode_byte_array(arr_val)?;
                let fixed: [u8; MERKLE_ROOT_BYTE_LENGTH] = raw.try_into().ok()?;
                let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: fixed,
                })
                .ok()?;
                match root.into_narrowing() {
                    MerkleRootNarrowing::CtMerkle512_4kV1(ct) => Some(ct),
                    MerkleRootNarrowing::Blake3Bao1k(_) => return None,
                }
            }
        };
        let observed_fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
            sequence: val.get("observed_fencing_token")?.as_u64()?,
        })
        .ok()?;
        let updated_at_unix_millis = val.get("updated_at_unix_millis")?.as_u64()?;
        Some(Self {
            owner_principal,
            compatibility_suite_id,
            registration_state,
            runtime_state,
            restart_policy,
            active_binary_root,
            observed_fencing_token,
            updated_at_unix_millis,
        })
    }
}

/// Encodes a decoded [`LifecycleCommandView`] into JSON bytes for durable `ResumeByKey` staging.
pub(super) fn encode_staged_command_view(view: &LifecycleCommandView) -> Zeroizing<Vec<u8>> {
    let val = match view {
        LifecycleCommandView::SingleInstanceLock(lock) => {
            serde_json::json!({
                "kind": "lock",
                "operation": lock.operation.wire_code(),
                "host_platform": lock.host_platform.wire_code(),
                "privilege_scope": lock.privilege_scope.wire_code(),
                "lock_scope": lock.lock_scope.wire_code(),
                "principal_form": lock.owner_principal.form_descriptor().wire_code(),
                "principal_bytes": principal_raw_bytes(&lock.owner_principal).unwrap_or_default(),
                "service_unit_id": lock.service_unit_id.as_str(),
                "fencing_token": lock.fencing_token.sequence(),
                "lease_ttl_millis": lock.lease_ttl_millis,
            })
        }
        LifecycleCommandView::DaemonService(svc) => {
            let codec = svc.binary_commitment.form().codec_kind();
            let root_bytes = svc
                .binary_commitment
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: MerkleRootForm::PlaintextPublic { codec_kind: codec },
                })
                .ok()
                .and_then(|d| match d.view {
                    MerkleRootView::PlaintextPublic { root } => Some(root.as_bytes().to_vec()),
                    MerkleRootView::PlaintextKeyed { .. }
                    | MerkleRootView::PlaintextAbsent
                    | MerkleRootView::Ciphertext { .. }
                    | MerkleRootView::Sidecar { .. }
                    | MerkleRootView::ClaimSet { .. } => None,
                })
                .unwrap_or_default();
            serde_json::json!({
                "kind": "service",
                "operation": svc.operation.wire_code(),
                "host_platform": svc.host_platform.wire_code(),
                "privilege_scope": svc.privilege_scope.wire_code(),
                "lock_scope": svc.lock_scope.wire_code(),
                "principal_form": svc.owner_principal.form_descriptor().wire_code(),
                "principal_bytes": principal_raw_bytes(&svc.owner_principal).unwrap_or_default(),
                "service_unit_id": svc.service_unit_id.as_str(),
                "suite_form": svc.compatibility_suite_id.form_descriptor().wire_code(),
                "suite_bytes": suite_raw_bytes(&svc.compatibility_suite_id).unwrap_or_default(),
                "binary_codec": codec.wire_code(),
                "binary_root_bytes": root_bytes,
                "restart_policy": svc.restart_policy.wire_code(),
                "enable_on_boot": svc.enable_on_boot,
                "fencing_token": svc.fencing_token.sequence(),
                "operation_deadline_millis": svc.operation_deadline_millis,
            })
        }
    };
    Zeroizing::new(val.to_string().into_bytes())
}

/// Decodes a staged [`LifecycleCommandView`] from JSON bytes and rebuilds a validated [`LifecycleCommandProduct`].
pub(super) fn decode_staged_command_product(bytes: &[u8]) -> Option<LifecycleCommandProduct> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let kind = val.get("kind")?.as_str()?;
    let operation = LifecycleOperationKind::try_from_wire_code(
        u8::try_from(val.get("operation")?.as_u64()?).ok()?,
    )
    .ok()?;
    let host_platform = LifecycleHostPlatform::try_from_wire_code(
        u8::try_from(val.get("host_platform")?.as_u64()?).ok()?,
    )
    .ok()?;
    let privilege_scope = LifecyclePrivilegeScope::try_from_wire_code(
        u8::try_from(val.get("privilege_scope")?.as_u64()?).ok()?,
    )
    .ok()?;
    let lock_scope = LifecycleLockScope::try_from_wire_code(
        u8::try_from(val.get("lock_scope")?.as_u64()?).ok()?,
    )
    .ok()?;
    let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(
        u8::try_from(val.get("principal_form")?.as_u64()?).ok()?,
    )
    .ok()?;
    let owner_principal = principal_from_raw_bytes(
        principal_form,
        &decode_byte_array(val.get("principal_bytes")?)?,
    )?;
    let service_unit_id = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: val.get("service_unit_id")?.as_str()?.to_owned(),
    })
    .ok()?;
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: val.get("fencing_token")?.as_u64()?,
    })
    .ok()?;

    let view = match kind {
        "lock" => LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
            operation,
            host_platform,
            privilege_scope,
            lock_scope,
            owner_principal,
            service_unit_id,
            fencing_token,
            lease_ttl_millis: val.get("lease_ttl_millis")?.as_u64()?,
        }),
        "service" => {
            let suite_form = CompatibilitySuiteIdFormDescriptor::try_from_wire_code(
                u8::try_from(val.get("suite_form")?.as_u64()?).ok()?,
            )
            .ok()?;
            let compatibility_suite_id =
                suite_from_raw_bytes(suite_form, &decode_byte_array(val.get("suite_bytes")?)?)?;
            let codec = MerkleCodecKind::try_from_wire_code(
                u8::try_from(val.get("binary_codec")?.as_u64()?).ok()?,
            )
            .ok()?;
            let raw_root = decode_byte_array(val.get("binary_root_bytes")?)?;
            let fixed: [u8; MERKLE_ROOT_BYTE_LENGTH] = raw_root.try_into().ok()?;
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                bytes: fixed,
            })
            .ok()?;
            let binary_commitment =
                MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form: MerkleRootForm::PlaintextPublic { codec_kind: codec },
                    view: MerkleRootView::PlaintextPublic { root },
                })
                .ok()?;
            let restart_policy = LifecycleRestartPolicy::try_from_wire_code(
                u8::try_from(val.get("restart_policy")?.as_u64()?).ok()?,
            )
            .ok()?;
            LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
                operation,
                host_platform,
                privilege_scope,
                lock_scope,
                owner_principal,
                service_unit_id,
                compatibility_suite_id,
                binary_commitment,
                restart_policy,
                enable_on_boot: val.get("enable_on_boot")?.as_bool()?,
                fencing_token,
                operation_deadline_millis: val.get("operation_deadline_millis")?.as_u64()?,
            })
        }
        _ => return None,
    };
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .ok()
}
