use alloy::primitives::{Bytes, U256};
use broadcaster_core::crypto::railgun::{ShareableViewingKey, ViewingKeyData};

#[test]
fn shareable_viewing_key_preserves_address_for_both_spending_key_signs() {
    // Circomlib's BabyJubJub Base8 point and its negation. Their x-coordinate
    // parity disagrees with the packed sign bit, which denotes the upper half
    // of the field: https://github.com/iden3/circomlibjs/blob/main/src/babyjub.js
    let x = U256::from_str_radix(
        "5299619240641551281634865583518297030282874472190772894086521144482721001553",
        10,
    )
    .expect("Base8 x");
    let y = U256::from_str_radix(
        "16950150798460657717958625567821834550301663161624707787222815936182638968203",
        10,
    )
    .expect("Base8 y");
    let modulus = U256::from_str_radix(
        "21888242871839275222246405745257275088548364400416034343698204186575808495617",
        10,
    )
    .expect("field modulus");
    let viewing_private_key = [42; 32];

    for (sign, spending_x) in [(false, x), (true, modulus - x)] {
        let mut packed = y.to_le_bytes::<32>();
        if sign {
            packed[31] |= 0x80;
        }
        let payload = serde_json::json!({
            "vpriv": alloy::hex::encode(viewing_private_key),
            "spub": alloy::hex::encode(packed),
        });
        let bytes = Bytes::from(rmp_serde::to_vec_named(&payload).expect("encode shareable key"));
        let shareable_key = ShareableViewingKey::from(bytes.clone());
        let (decoded, spending) =
            ShareableViewingKey::import_hex(&alloy::hex::encode(&bytes)).expect("import key");
        assert_eq!(spending, [spending_x, y]);
        assert!(!format!("{shareable_key:?}").contains("32613261"));
        assert!(!format!("{decoded:?}").contains("42, 42"));
        let expected =
            ViewingKeyData::from_spending_public_key(viewing_private_key, [spending_x, y]);

        assert_eq!(
            shareable_key.derive_address(None).expect("decoded address"),
            expected.derive_address(None).expect("original address"),
            "packed spending key sign: {sign}",
        );
    }
}

#[test]
fn import_matches_railoxide_sdk_vector_and_discards_decoder_errors() {
    const SDK_VECTOR_ADDRESS: &str = "0zk1qykzjxctynyz4z43pukckpv43jyzhyvy0ehrd5wuc54l5enqf9qfrrv7j6fe3z53la7enqphqvxys9aqyp9xx0km95ehqslx8apmu8l7anc7emau4tvsultrkvd";
    const SDK_VECTOR_SHAREABLE_VIEWING_KEY: &str = "82a57670726976d94032643030623234396632646337313236303565336263653364373665376631313931373933363436393365333931666566643963323764303161396262336433a473707562d94030633661376436386331663437303262613764666134613361353236323035303765386637366632393139326363666637653861366231303637393062316165";
    let (keys, _) =
        ShareableViewingKey::import_hex(SDK_VECTOR_SHAREABLE_VIEWING_KEY).expect("SDK key");
    assert_eq!(
        keys.derive_address(None).expect("address").as_ref(),
        SDK_VECTOR_ADDRESS
    );

    let malformed =
        rmp_serde::to_vec_named(&serde_json::json!({"vpriv": "recognizable-secret", "spub": ""}))
            .expect("encode");
    for input in [
        "recognizable-secret",
        &alloy::hex::encode(malformed),
        &format!("{SDK_VECTOR_SHAREABLE_VIEWING_KEY}00"),
    ] {
        let err = ShareableViewingKey::import_hex(input).unwrap_err();
        assert_eq!(err.to_string(), "Invalid RAILGUN viewing key");
        assert!(std::error::Error::source(&err).is_none());
        assert!(!format!("{err:?}").contains("recognizable-secret"));
    }
}
