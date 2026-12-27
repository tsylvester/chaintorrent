//! Private macOS `launchd` XML property-list and single-instance lock record serialization and parsing for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, FencingTokenConstructorParams};
use filesystem_port::port::{ScopedRelativePath, ScopedRelativePathParams};
use lifecycle_port::declaration::{
    LifecycleLockScope, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    LifecycleServiceRegistrationState, LifecycleUnitName,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootNarrowing, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::{
    LaunchdLocalFailureBoundaryParams, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};
use crate::settings::LaunchdLifecycleSettings;

use super::interface::{LAUNCHD_LOCK_FILE_SUFFIX, LAUNCHD_PLIST_FILE_SUFFIX};

const PLIST_SUBDIR: &str = "plists";
const LOCK_SUBDIR: &str = "locks";

pub(super) fn compose_launchd_label(
    settings: &LaunchdLifecycleSettings,
    unit_name: &LifecycleUnitName,
) -> String {
    format!("{}.{}", settings.label_namespace(), unit_name.as_str())
}

pub(super) fn launchd_domain_target_name(privilege_scope: LifecyclePrivilegeScope) -> &'static str {
    match privilege_scope {
        LifecyclePrivilegeScope::SystemElevated => "system",
        LifecyclePrivilegeScope::UserPersistent => "gui",
    }
}

pub(super) fn plist_relative_path(
    settings: &LaunchdLifecycleSettings,
    unit_name: &LifecycleUnitName,
) -> Result<ScopedRelativePath, LaunchdLocalFailureDetail> {
    let raw_relative_path = format!(
        "{PLIST_SUBDIR}/{}{LAUNCHD_PLIST_FILE_SUFFIX}",
        compose_launchd_label(settings, unit_name)
    );
    ScopedRelativePath::try_new(ScopedRelativePathParams { raw_relative_path }).map_err(|_| {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind: LaunchdLocalFailureKind::PlistSerialization,
            phase: LaunchdSupervisorPhase::PlistStaging,
            exit_code: None,
        })
    })
}

pub(super) fn lock_relative_path(
    settings: &LaunchdLifecycleSettings,
    unit_name: &LifecycleUnitName,
) -> Result<ScopedRelativePath, LaunchdLocalFailureDetail> {
    let raw_relative_path = format!(
        "{LOCK_SUBDIR}/{}{LAUNCHD_LOCK_FILE_SUFFIX}",
        compose_launchd_label(settings, unit_name)
    );
    ScopedRelativePath::try_new(ScopedRelativePathParams { raw_relative_path }).map_err(|_| {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind: LaunchdLocalFailureKind::PlistSerialization,
            phase: LaunchdSupervisorPhase::CustodyLease,
            exit_code: None,
        })
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LaunchdLockRecord {
    pub(super) holder_instance_id: u64,
    pub(super) owner_principal: PrincipalId,
    pub(super) fencing_token: FencingToken,
    pub(super) acquired_at_unix_millis: u64,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) provisional: bool,
}

impl LaunchdLockRecord {
    pub(super) fn to_bytes(&self) -> Result<Vec<u8>, LaunchdLocalFailureDetail> {
        let (principal_form, principal_hex) = encode_principal_hex(&self.owner_principal);
        let value = serde_json::json!({
            "version": 1_u64,
            "holder_instance_id": self.holder_instance_id,
            "owner_principal_form": principal_form,
            "owner_principal_hex": principal_hex,
            "fencing_token": self.fencing_token.sequence(),
            "acquired_at_unix_millis": self.acquired_at_unix_millis,
            "lease_expires_at_unix_millis": self.lease_expires_at_unix_millis,
            "provisional": self.provisional,
        });
        serde_json::to_vec(&value).map_err(|_| {
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::CustodyLease,
                exit_code: None,
            })
        })
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self, LaunchdLocalFailureDetail> {
        let err = || {
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::CustodyLease,
                exit_code: None,
            })
        };
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| err())?;
        let obj = value.as_object().ok_or_else(err)?;
        let holder_instance_id = obj
            .get("holder_instance_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(err)?;
        let principal_form = obj
            .get("owner_principal_form")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(err)?;
        let principal_hex = obj
            .get("owner_principal_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(err)?;
        let owner_principal =
            decode_principal_hex(principal_form, principal_hex).map_err(|_| err())?;
        let fencing_seq = obj
            .get("fencing_token")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(err)?;
        let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
            sequence: fencing_seq,
        })
        .map_err(|_| err())?;
        let acquired_at_unix_millis = obj
            .get("acquired_at_unix_millis")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(err)?;
        let lease_expires_at_unix_millis = obj
            .get("lease_expires_at_unix_millis")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(err)?;
        let provisional = obj
            .get("provisional")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(err)?;
        Ok(Self {
            holder_instance_id,
            owner_principal,
            fencing_token,
            acquired_at_unix_millis,
            lease_expires_at_unix_millis,
            provisional,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LaunchdPlistRecord {
    pub(super) label: String,
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) owner_principal: PrincipalId,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) binary_root: CtMerkle512Root,
    pub(super) restart_policy: LifecycleRestartPolicy,
    pub(super) enable_on_boot: bool,
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) fencing_token: FencingToken,
    pub(super) updated_at_unix_millis: u64,
}

impl LaunchdPlistRecord {
    pub(super) fn to_xml_bytes(&self) -> Vec<u8> {
        let (principal_form, principal_hex) = encode_principal_hex(&self.owner_principal);
        let suite_hex = encode_suite_hex(&self.compatibility_suite_id);
        let binary_hex = encode_hex(self.binary_root.as_bytes());
        let keep_alive_xml = match self.restart_policy {
            LifecycleRestartPolicy::Always => "    <true/>",
            LifecycleRestartPolicy::OnFailure => {
                "    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>"
            }
            LifecycleRestartPolicy::Never => "    <false/>",
        };
        let run_at_load_xml = if self.enable_on_boot {
            "<true/>"
        } else {
            "<false/>"
        };
        let domain = launchd_domain_target_name(self.privilege_scope);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>{}</string>\n\
    <key>KeepAlive</key>\n\
{keep_alive_xml}\n\
    <key>RunAtLoad</key>\n\
    {run_at_load_xml}\n\
    <key>ChainTorrentDomain</key>\n\
    <string>{domain}</string>\n\
    <key>ChainTorrentPrivilegeScope</key>\n\
    <string>{}</string>\n\
    <key>ChainTorrentLockScope</key>\n\
    <string>{}</string>\n\
    <key>ChainTorrentPrincipalForm</key>\n\
    <string>{principal_form}</string>\n\
    <key>ChainTorrentPrincipalHex</key>\n\
    <string>{principal_hex}</string>\n\
    <key>ChainTorrentSuiteHex</key>\n\
    <string>{suite_hex}</string>\n\
    <key>ChainTorrentBinaryRootHex</key>\n\
    <string>{binary_hex}</string>\n\
    <key>ChainTorrentRestartPolicy</key>\n\
    <string>{}</string>\n\
    <key>ChainTorrentRegistrationState</key>\n\
    <string>{}</string>\n\
    <key>ChainTorrentFencingToken</key>\n\
    <string>{}</string>\n\
    <key>ChainTorrentUpdatedAtUnixMillis</key>\n\
    <string>{}</string>\n\
</dict>\n\
</plist>\n",
            self.label,
            self.privilege_scope.name(),
            self.lock_scope.name(),
            self.restart_policy.name(),
            self.registration_state.name(),
            self.fencing_token.sequence(),
            self.updated_at_unix_millis,
        );
        xml.into_bytes()
    }

    pub(super) fn from_xml_bytes(bytes: &[u8]) -> Result<Self, LaunchdLocalFailureDetail> {
        let parse_err = |msg: &str| {
            LaunchdLocalFailureDetail::try_new(LaunchdLocalFailureBoundaryParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::PlistStaging,
                exit_code: None,
                diagnostic_summary: Some(msg.to_owned()),
            })
            .unwrap_or_else(|_| {
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::PlistSerialization,
                    phase: LaunchdSupervisorPhase::PlistStaging,
                    exit_code: None,
                })
            })
        };
        let xml = std::str::from_utf8(bytes).map_err(|_| parse_err("plist utf8 invalid"))?;
        let label = extract_plist_string(xml, "Label")
            .ok_or_else(|| parse_err("plist missing Label"))?
            .to_owned();
        let priv_str = extract_plist_string(xml, "ChainTorrentPrivilegeScope")
            .ok_or_else(|| parse_err("plist missing privilege scope"))?;
        let privilege_scope = LifecyclePrivilegeScope::try_from_name(priv_str)
            .map_err(|_| parse_err("plist invalid privilege scope"))?;
        let lock_str = extract_plist_string(xml, "ChainTorrentLockScope")
            .ok_or_else(|| parse_err("plist missing lock scope"))?;
        let lock_scope = LifecycleLockScope::try_from_name(lock_str)
            .map_err(|_| parse_err("plist invalid lock scope"))?;
        let principal_form = extract_plist_string(xml, "ChainTorrentPrincipalForm")
            .ok_or_else(|| parse_err("plist missing principal form"))?;
        let principal_hex = extract_plist_string(xml, "ChainTorrentPrincipalHex")
            .ok_or_else(|| parse_err("plist missing principal hex"))?;
        let owner_principal = decode_principal_hex(principal_form, principal_hex)
            .map_err(|_| parse_err("plist invalid principal"))?;
        let suite_hex = extract_plist_string(xml, "ChainTorrentSuiteHex")
            .ok_or_else(|| parse_err("plist missing suite hex"))?;
        let suite_bytes = decode_hex_array::<BYTES64_IDENTIFIER_BYTES>(suite_hex)
            .ok_or_else(|| parse_err("plist invalid suite hex"))?;
        let compatibility_suite_id =
            CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
                form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                view: CompatibilitySuiteIdView { bytes: suite_bytes },
            })
            .map_err(|_| parse_err("plist invalid suite id"))?;
        let binary_hex = extract_plist_string(xml, "ChainTorrentBinaryRootHex")
            .ok_or_else(|| parse_err("plist missing binary root hex"))?;
        let binary_bytes = decode_hex_array::<MERKLE_ROOT_BYTE_LENGTH>(binary_hex)
            .ok_or_else(|| parse_err("plist invalid binary root hex"))?;
        let merkle_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: binary_bytes,
        })
        .map_err(|_| parse_err("plist invalid binary root"))?;
        let binary_root = match merkle_root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct) => ct,
            MerkleRootNarrowing::Blake3Bao1k(_) => {
                return Err(parse_err("plist unsupported binary root scheme"));
            }
        };
        let restart_str = extract_plist_string(xml, "ChainTorrentRestartPolicy")
            .ok_or_else(|| parse_err("plist missing restart policy"))?;
        let restart_policy = LifecycleRestartPolicy::try_from_name(restart_str)
            .map_err(|_| parse_err("plist invalid restart policy"))?;
        let reg_str = extract_plist_string(xml, "ChainTorrentRegistrationState")
            .ok_or_else(|| parse_err("plist missing registration state"))?;
        let registration_state = LifecycleServiceRegistrationState::try_from_name(reg_str)
            .map_err(|_| parse_err("plist invalid registration state"))?;
        let fencing_str = extract_plist_string(xml, "ChainTorrentFencingToken")
            .ok_or_else(|| parse_err("plist missing fencing token"))?;
        let fencing_seq: u64 = fencing_str
            .parse()
            .map_err(|_| parse_err("plist invalid fencing token"))?;
        let updated_str = extract_plist_string(xml, "ChainTorrentUpdatedAtUnixMillis")
            .ok_or_else(|| parse_err("plist missing updated_at"))?;
        let updated_at_unix_millis: u64 = updated_str
            .parse()
            .map_err(|_| parse_err("plist invalid updated_at"))?;
        let enable_on_boot = xml.contains("<key>RunAtLoad</key>\n    <true/>");

        Ok(Self {
            label,
            privilege_scope,
            lock_scope,
            owner_principal,
            compatibility_suite_id,
            binary_root,
            restart_policy,
            enable_on_boot,
            registration_state,
            fencing_token: FencingToken::try_new(FencingTokenConstructorParams {
                sequence: fencing_seq,
            })
            .map_err(|_| parse_err("plist invalid fencing token"))?,
            updated_at_unix_millis,
        })
    }

    pub(super) fn binary_commitment_product(
        &self,
        codec_kind: MerkleCodecKind,
    ) -> Result<MerkleRootProduct, LaunchdLocalFailureDetail> {
        MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: MerkleRootForm::PlaintextPublic { codec_kind },
            view: MerkleRootView::PlaintextPublic {
                root: self.binary_root.into_merkle_root(),
            },
        })
        .map_err(|_| {
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::PlistSerialization,
                phase: LaunchdSupervisorPhase::PlistStaging,
                exit_code: None,
            })
        })
    }
}

fn extract_plist_string<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    let key_tag = format!("<key>{key}</key>");
    let after_key = xml.split_once(&key_tag)?.1;
    let after_open = after_key.split_once("<string>")?.1;
    let value = after_open.split_once("</string>")?.0;
    Some(value)
}

fn encode_suite_hex(suite: &CompatibilitySuiteId) -> String {
    match suite.decode_receipt(CompatibilitySuiteIdReceiptParams {
        accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
    }) {
        Ok(view) => encode_hex(&view.bytes),
        Err(_) => String::new(),
    }
}

fn encode_principal_hex(principal: &PrincipalId) -> (&'static str, String) {
    let form = principal.form_descriptor();
    let hex = match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: form,
    }) {
        Ok(PrincipalIdView::EvmBytes20(view)) => encode_hex(&view.bytes),
        Ok(PrincipalIdView::ProtocolBytes64(view)) => encode_hex(&view.bytes),
        Err(_) => String::new(),
    };
    (form.name(), hex)
}

fn decode_principal_hex(form_name: &str, hex: &str) -> Result<PrincipalId, ()> {
    let form = PrincipalIdFormDescriptor::try_from_name(form_name).map_err(|_| ())?;
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let bytes = decode_hex_array::<EVM_PRINCIPAL_ID_BYTES>(hex).ok_or(())?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
            })
            .map_err(|_| ())
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes = decode_hex_array::<BYTES64_IDENTIFIER_BYTES>(hex).ok_or(())?;
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
            })
            .map_err(|_| ())
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[char; 16] = &[
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0F)]);
    }
    out
}

fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let raw = hex.as_bytes();
    if raw.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0_u8; N];
    let (chunks, remainder) = raw.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
