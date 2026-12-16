//! Unit tests for `PrincipalId` canonical `PartialOrd`, `Ord`, and `BTreeSet<PrincipalId>` ordering (`IC-05@v3`, `LC-04@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};

/// Covers: IC-05@v3, LC-04@v2, BRANCH-PRINCIPAL-ID-CANONICAL-ORDER
/// Contract: derived PartialOrd and Ord on PrincipalId order EvmBytes20 strictly before ProtocolBytes64, order same-form principals by big-endian principal bytes, and deduplicate and iterate in canonical ascending order in BTreeSet<PrincipalId> with membership and subset containment.
/// Arrange: direct build_principal_id fixtures for three ascending EvmBytes20 principals ([0x01, 0xFF, ...], [0x02, 0x00, ...], and [0xFF; 20]), a duplicate of the lowest EvmBytes20 principal, two ascending ProtocolBytes64 principals ([0x01; 64] and [0x80; 64]), and an unaccepted ProtocolBytes64 outsider ([0xFE; 64]).
/// Act: evaluate Ord::cmp and PartialOrd::partial_cmp across the canonical sequence and duplicate pair, populate two BTreeSet<PrincipalId> instances from distinct deranged insertion orders, and evaluate contains and is_subset.
/// Assert: Ord::cmp and PartialOrd::partial_cmp are strictly ascending across [evm_low, evm_mid, evm_max, proto_low, proto_high] with reversed pairs returning Ordering::Greater and equal principals returning Ordering::Equal, both deranged BTreeSet insertions deduplicate to the exact 5-element canonical sequence, BTreeSet::contains holds for members and rejects non-members, and BTreeSet::is_subset holds for an admitted subset and returns false for an unaccepted principal.
#[test]
fn principal_id_orders_evm_before_protocol_and_sorts_canonically_in_btreeset() {
    // Arrange
    let evm_low = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([
                    0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                ]),
            }),
        )),
    });
    let evm_low_dup = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([
                    0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                ]),
            }),
        )),
    });
    let evm_mid = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([
                    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ]),
            }),
        )),
    });
    let evm_max = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xFF_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let proto_low = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let proto_high = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x80_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let outsider = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });

    // Act
    let expected_order = vec![
        evm_low.clone(),
        evm_mid.clone(),
        evm_max.clone(),
        proto_low.clone(),
        proto_high.clone(),
    ];
    let first_set = BTreeSet::from([
        proto_high.clone(),
        evm_max.clone(),
        evm_low_dup.clone(),
        proto_low.clone(),
        evm_mid.clone(),
        evm_low.clone(),
    ]);
    let second_set = BTreeSet::from([
        evm_mid,
        proto_low.clone(),
        evm_low.clone(),
        proto_high,
        evm_max,
    ]);
    let subset = BTreeSet::from([evm_low.clone(), proto_low.clone()]);
    let outsider_set = BTreeSet::from([evm_low.clone(), outsider.clone()]);
    let first_ordered: Vec<PrincipalId> = first_set.iter().cloned().collect();
    let second_ordered: Vec<PrincipalId> = second_set.into_iter().collect();

    // Assert
    for pair in expected_order.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
        assert_eq!(pair[1].cmp(&pair[0]), Ordering::Greater);
    }
    assert_eq!(evm_low.cmp(&evm_low_dup), Ordering::Equal);
    assert_eq!(evm_low.partial_cmp(&evm_low_dup), Some(Ordering::Equal));
    assert_eq!(first_ordered, expected_order);
    assert_eq!(second_ordered, expected_order);
    assert!(first_set.contains(&proto_low));
    assert!(!first_set.contains(&outsider));
    assert!(subset.is_subset(&first_set));
    assert!(!outsider_set.is_subset(&first_set));
} // principal_id_orders_evm_before_protocol_and_sorts_canonically_in_btreeset
