//! Closed V1 framing tag encoders/decoders and checked byte-slice readers for [`super::outcome_codec`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::swarm_locators::{
    IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallConsentPolicyNarrowing,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleAppliedStatus, FirewallTransportProtocol,
};
use crate::port::{FirewallConsentTraceDisposition, FirewallPortMappingStatus};

use super::interface::{
    FirewallOutcomeCodecError, FirewallReconcileDomain, InternalOutcomeDecodeReturn,
    MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};

pub(super) const TAG_PROVISIONAL_RULE_APPLIED: u8 = 1_u8;
pub(super) const TAG_COMMITTED_RULE_ACTIVE: u8 = 2_u8;
pub(super) const TAG_COMPENSATED_RULE_REMOVED: u8 = 3_u8;

const fn unknown_v1_tag(wire_code: u8) -> FirewallOutcomeCodecError {
    FirewallOutcomeCodecError::UnknownWireCode {
        domain: FirewallReconcileDomain::OutcomeEncodingVersion,
        wire_code,
    }
}

pub(super) const fn encode_platform(v: FirewallIdentifier) -> u8 {
    match v {
        FirewallIdentifier::Windows => 1_u8,
        FirewallIdentifier::Macos => 2_u8,
        FirewallIdentifier::Linux => 3_u8,
    }
}

pub(super) const fn decode_platform(tag: u8) -> InternalOutcomeDecodeReturn<FirewallIdentifier> {
    match tag {
        1_u8 => Ok(FirewallIdentifier::Windows),
        2_u8 => Ok(FirewallIdentifier::Macos),
        3_u8 => Ok(FirewallIdentifier::Linux),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_protocol(v: FirewallTransportProtocol) -> u8 {
    match v {
        FirewallTransportProtocol::Tcp => 1_u8,
        FirewallTransportProtocol::Udp => 2_u8,
        FirewallTransportProtocol::TcpAndUdp => 3_u8,
    }
}

pub(super) const fn decode_protocol(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallTransportProtocol> {
    match tag {
        1_u8 => Ok(FirewallTransportProtocol::Tcp),
        2_u8 => Ok(FirewallTransportProtocol::Udp),
        3_u8 => Ok(FirewallTransportProtocol::TcpAndUdp),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_port_selection_mode(v: FirewallPortSelectionMode) -> u8 {
    match v {
        FirewallPortSelectionMode::Random => 1_u8,
        FirewallPortSelectionMode::ExplicitPort => 2_u8,
        FirewallPortSelectionMode::ExplicitRange => 3_u8,
    }
}

pub(super) const fn decode_port_selection_mode(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallPortSelectionMode> {
    match tag {
        1_u8 => Ok(FirewallPortSelectionMode::Random),
        2_u8 => Ok(FirewallPortSelectionMode::ExplicitPort),
        3_u8 => Ok(FirewallPortSelectionMode::ExplicitRange),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_interface_scope(v: FirewallInterfaceScope) -> u8 {
    match v {
        FirewallInterfaceScope::All => 1_u8,
        FirewallInterfaceScope::Loopback => 2_u8,
        FirewallInterfaceScope::LocalNetwork => 3_u8,
        FirewallInterfaceScope::GlobalUnicast => 4_u8,
        FirewallInterfaceScope::SpecificEndpoint => 5_u8,
    }
}

pub(super) const fn decode_interface_scope(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallInterfaceScope> {
    match tag {
        1_u8 => Ok(FirewallInterfaceScope::All),
        2_u8 => Ok(FirewallInterfaceScope::Loopback),
        3_u8 => Ok(FirewallInterfaceScope::LocalNetwork),
        4_u8 => Ok(FirewallInterfaceScope::GlobalUnicast),
        5_u8 => Ok(FirewallInterfaceScope::SpecificEndpoint),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_port_mapping_policy(v: FirewallPortMappingPolicy) -> u8 {
    match v {
        FirewallPortMappingPolicy::On => 1_u8,
        FirewallPortMappingPolicy::Off => 2_u8,
    }
}

pub(super) const fn decode_port_mapping_policy(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallPortMappingPolicy> {
    match tag {
        1_u8 => Ok(FirewallPortMappingPolicy::On),
        2_u8 => Ok(FirewallPortMappingPolicy::Off),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_privilege_scope(v: FirewallPrivilegeScope) -> u8 {
    match v {
        FirewallPrivilegeScope::UnprivilegedApplicationPrompt => 1_u8,
        FirewallPrivilegeScope::ElevatedSystemRule => 2_u8,
    }
}

pub(super) const fn decode_privilege_scope(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallPrivilegeScope> {
    match tag {
        1_u8 => Ok(FirewallPrivilegeScope::UnprivilegedApplicationPrompt),
        2_u8 => Ok(FirewallPrivilegeScope::ElevatedSystemRule),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_principal_form(v: PrincipalIdFormDescriptor) -> u8 {
    match v {
        PrincipalIdFormDescriptor::EvmBytes20 => 1_u8,
        PrincipalIdFormDescriptor::ProtocolBytes64 => 2_u8,
    }
}

pub(super) const fn decode_principal_form(
    tag: u8,
) -> InternalOutcomeDecodeReturn<PrincipalIdFormDescriptor> {
    match tag {
        1_u8 => Ok(PrincipalIdFormDescriptor::EvmBytes20),
        2_u8 => Ok(PrincipalIdFormDescriptor::ProtocolBytes64),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_consent_policy(v: FirewallConsentPolicy) -> u8 {
    match v {
        FirewallConsentPolicy::Prompt => 1_u8,
        FirewallConsentPolicy::PreConsented => 2_u8,
        FirewallConsentPolicy::Disabled => 3_u8,
    }
}

pub(super) const fn decode_consent_policy(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallConsentPolicy> {
    match tag {
        1_u8 => Ok(FirewallConsentPolicy::Prompt),
        2_u8 => Ok(FirewallConsentPolicy::PreConsented),
        3_u8 => Ok(FirewallConsentPolicy::Disabled),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_applied_status(v: FirewallRuleAppliedStatus) -> u8 {
    match v {
        FirewallRuleAppliedStatus::Absent => 1_u8,
        FirewallRuleAppliedStatus::Provisional => 2_u8,
        FirewallRuleAppliedStatus::CommittedActive => 3_u8,
        FirewallRuleAppliedStatus::CompensatedRemoved => 4_u8,
    }
}

pub(super) const fn decode_applied_status(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallRuleAppliedStatus> {
    match tag {
        1_u8 => Ok(FirewallRuleAppliedStatus::Absent),
        2_u8 => Ok(FirewallRuleAppliedStatus::Provisional),
        3_u8 => Ok(FirewallRuleAppliedStatus::CommittedActive),
        4_u8 => Ok(FirewallRuleAppliedStatus::CompensatedRemoved),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_port_mapping_status(v: FirewallPortMappingStatus) -> u8 {
    match v {
        FirewallPortMappingStatus::NotRequested => 1_u8,
        FirewallPortMappingStatus::MappedActive => 2_u8,
        FirewallPortMappingStatus::UnavailableFallback => 3_u8,
        FirewallPortMappingStatus::Unmapped => 4_u8,
    }
}

pub(super) const fn decode_port_mapping_status(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallPortMappingStatus> {
    match tag {
        1_u8 => Ok(FirewallPortMappingStatus::NotRequested),
        2_u8 => Ok(FirewallPortMappingStatus::MappedActive),
        3_u8 => Ok(FirewallPortMappingStatus::UnavailableFallback),
        4_u8 => Ok(FirewallPortMappingStatus::Unmapped),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_consent_trace(v: FirewallConsentTraceDisposition) -> u8 {
    match v {
        FirewallConsentTraceDisposition::PromptShownAndApproved => 1_u8,
        FirewallConsentTraceDisposition::PreConsentedApplied => 2_u8,
        FirewallConsentTraceDisposition::ReadOnlyNoPrompt => 3_u8,
        FirewallConsentTraceDisposition::CompensationNoPrompt => 4_u8,
    }
}

pub(super) const fn decode_consent_trace(
    tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallConsentTraceDisposition> {
    match tag {
        1_u8 => Ok(FirewallConsentTraceDisposition::PromptShownAndApproved),
        2_u8 => Ok(FirewallConsentTraceDisposition::PreConsentedApplied),
        3_u8 => Ok(FirewallConsentTraceDisposition::ReadOnlyNoPrompt),
        4_u8 => Ok(FirewallConsentTraceDisposition::CompensationNoPrompt),
        wire_code => Err(unknown_v1_tag(wire_code)),
    }
}

pub(super) const fn encode_operation(v: FirewallOperationKind) -> u8 {
    match v {
        FirewallOperationKind::ApplyRule => 1_u8,
        FirewallOperationKind::QueryRule => 2_u8,
        FirewallOperationKind::CompensateRule => 3_u8,
        FirewallOperationKind::FinalizeRule => 4_u8,
    }
}

pub(super) const fn encode_finality_mode(v: FirewallFinalityMode) -> u8 {
    match v {
        FirewallFinalityMode::Compensable => 1_u8,
        FirewallFinalityMode::Resumable => 2_u8,
    }
}

pub(super) const fn decode_active_consent(
    consent_policy: FirewallConsentPolicy,
    form_tag: u8,
) -> InternalOutcomeDecodeReturn<FirewallActiveConsentPolicy> {
    match consent_policy.into_narrowing() {
        FirewallConsentPolicyNarrowing::Active(active) => Ok(active),
        FirewallConsentPolicyNarrowing::Disabled => Err(unknown_v1_tag(form_tag)),
    }
}

pub(super) fn read_exact_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> InternalOutcomeDecodeReturn<&'a [u8]> {
    let end = cursor.saturating_add(len);
    let Some(slice) = bytes.get(*cursor..end) else {
        return Err(FirewallOutcomeCodecError::EncodedFrameLengthOutOfBounds {
            actual_bytes: bytes.len(),
            min_bytes: end,
            max_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        });
    };
    *cursor = end;
    Ok(slice)
}

pub(super) fn read_byte(bytes: &[u8], cursor: &mut usize) -> InternalOutcomeDecodeReturn<u8> {
    let slice = read_exact_slice(bytes, cursor, 1)?;
    Ok(slice[0])
}

pub(super) fn read_u16_le(bytes: &[u8], cursor: &mut usize) -> InternalOutcomeDecodeReturn<u16> {
    let slice = read_exact_slice(bytes, cursor, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(super) fn read_u64_le(bytes: &[u8], cursor: &mut usize) -> InternalOutcomeDecodeReturn<u64> {
    let slice = read_exact_slice(bytes, cursor, 8)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub(super) fn decode_interface_target(
    bytes: &[u8],
    cursor: &mut usize,
) -> InternalOutcomeDecodeReturn<FirewallInterfaceTarget> {
    let target_tag = read_byte(bytes, cursor)?;
    let kind = match target_tag {
        1_u8 => FirewallInterfaceTargetKind::AllInterfaces,
        2_u8 => FirewallInterfaceTargetKind::LoopbackOnly,
        3_u8 => FirewallInterfaceTargetKind::LocalNetworkOnly,
        4_u8 => FirewallInterfaceTargetKind::GlobalUnicastOnly,
        5_u8 => {
            let octets_slice = read_exact_slice(bytes, cursor, IPV4_OCTET_LENGTH)?;
            let port = read_u16_le(bytes, cursor)?;
            FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                octets: [
                    octets_slice[0],
                    octets_slice[1],
                    octets_slice[2],
                    octets_slice[3],
                ],
                port,
            })
        }
        6_u8 => {
            let octets_slice = read_exact_slice(bytes, cursor, IPV6_OCTET_LENGTH)?;
            let port = read_u16_le(bytes, cursor)?;
            let mut octets = [0_u8; IPV6_OCTET_LENGTH];
            octets.copy_from_slice(octets_slice);
            FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint { octets, port })
        }
        wire_code => return Err(unknown_v1_tag(wire_code)),
    };
    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams { target: kind })
        .map_err(|err| FirewallOutcomeCodecError::Declaration(Box::new(err)))
}

pub(super) fn decode_principal(
    bytes: &[u8],
    cursor: &mut usize,
    principal_form: PrincipalIdFormDescriptor,
) -> InternalOutcomeDecodeReturn<PrincipalId> {
    let view = match principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let slice = read_exact_slice(bytes, cursor, EVM_PRINCIPAL_ID_BYTES)?;
            let mut raw = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            raw.copy_from_slice(slice);
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: raw })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let slice = read_exact_slice(bytes, cursor, BYTES64_IDENTIFIER_BYTES)?;
            let mut raw = [0_u8; BYTES64_IDENTIFIER_BYTES];
            raw.copy_from_slice(slice);
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: raw })
        }
    };
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: principal_form,
        view,
    })
    .map_err(|err| FirewallOutcomeCodecError::DeploymentIdentity(Box::new(err)))?;
    let _ = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .map_err(|err| FirewallOutcomeCodecError::DeploymentIdentity(Box::new(err)))?;
    Ok(principal)
}
