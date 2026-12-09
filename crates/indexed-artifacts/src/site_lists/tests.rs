use ed25519_dalek::Signer;

use super::*;

#[test]
fn snapshot_round_trips() {
    let snapshot = sample_snapshot();

    let encoded = encode_phishing_hosts_snapshot(&snapshot).expect("encode snapshot");

    assert_eq!(
        decode_phishing_hosts_snapshot(&encoded.bytes).expect("decode snapshot"),
        snapshot
    );
}

#[test]
fn encoding_is_byte_identical_whatever_the_input_order_or_duplicates() {
    let snapshot = sample_snapshot();
    let mut reordered = snapshot.clone();
    reordered.blocked.reverse();
    reordered.blocked.push(snapshot.blocked[0].clone());
    reordered.allowed.extend(snapshot.allowed.clone());
    assert_ne!(reordered, snapshot);

    let expected = encode_phishing_hosts_snapshot(&snapshot).expect("encode snapshot");

    assert_eq!(
        encode_phishing_hosts_snapshot(&snapshot).expect("encode again"),
        expected
    );
    assert_eq!(
        encode_phishing_hosts_snapshot(&reordered).expect("encode reordered"),
        expected
    );
}

#[test]
fn decode_rejects_unknown_encoding_version() {
    let bytes = compress_bytes(
        br#"{"encoding_version":2,"blocked":"a future layout"}"#,
        CompressionAlgorithm::Zstd,
    )
    .expect("compress");

    assert!(matches!(
        decode_phishing_hosts_snapshot(&bytes),
        Err(SiteListsError::UnsupportedEncodingVersion(2))
    ));
}

#[test]
fn decode_stops_at_decoded_limit() {
    let oversized = vec![0_u8; 2 * SITE_LIST_MAX_DECODED_BYTES as usize];
    let bytes = compress_bytes(&oversized, CompressionAlgorithm::Zstd).expect("compress");
    assert!(bytes.len() as u64 <= SITE_LIST_MAX_COMPRESSED_BYTES);

    let error = decode_phishing_hosts_snapshot(&bytes).expect_err("decoded size over limit");

    assert!(matches!(
        error,
        SiteListsError::DecodedTooLarge { actual, maximum }
            if actual == SITE_LIST_MAX_DECODED_BYTES + 1
                && maximum == SITE_LIST_MAX_DECODED_BYTES
    ));
}

#[test]
fn blocked_host_is_listed() {
    assert!(matcher(&["evil.example"], &[]).lists("evil.example"));
}

#[test]
fn subdomain_of_blocked_host_is_listed() {
    assert!(matcher(&["evil.example"], &[]).lists("app.evil.example"));
}

#[test]
fn host_ending_in_blocked_text_without_label_boundary_is_not_listed() {
    assert!(!matcher(&["evil.example"], &[]).lists("notevil.example"));
}

#[test]
fn parent_and_sibling_of_blocked_host_are_not_listed() {
    let matcher = matcher(&["scam.pages.dev"], &[]);

    assert!(!matcher.lists("pages.dev"));
    assert!(!matcher.lists("other.pages.dev"));
}

#[test]
fn host_is_compared_in_lowercase() {
    assert!(matcher(&["evil.example"], &[]).lists("Evil.Example"));
}

#[test]
fn internationalised_host_is_compared_in_punycode() {
    assert!(matcher(&["xn--bcher-kva.example"], &[]).lists("bücher.example"));
}

#[test]
fn trailing_dot_is_ignored() {
    assert!(matcher(&["evil.example"], &[]).lists("evil.example."));
}

#[test]
fn allowed_entry_overrides_blocked_entry_of_the_same_list() {
    assert!(!matcher(&["evil.example"], &["evil.example"]).lists("evil.example"));
    assert!(!matcher(&["app.good.example"], &["good.example"]).lists("app.good.example"));
}

#[test]
fn allowed_entry_does_not_affect_another_list() {
    let allowing = matcher(&[], &["evil.example"]);
    let blocking = matcher(&["evil.example"], &[]);

    assert!(!allowing.lists("evil.example"));
    assert!(blocking.lists("evil.example"));
}

#[test]
fn single_page_entry_is_never_applied() {
    let matcher = matcher(&["sites.google.com/view/example"], &[]);

    assert!(!matcher.lists("sites.google.com"));
    assert!(!matcher.lists("example.sites.google.com"));
}

#[test]
fn ipv4_entry_matches_that_address() {
    assert!(matcher(&["192.0.2.1"], &[]).lists("192.0.2.1"));
}

#[test]
fn host_longer_than_dns_allows_is_matched_by_its_parent_domains() {
    let matcher = matcher(&["evil.example"], &[]);
    let labels = "a.".repeat(200);

    assert!(matcher.lists(&format!("{labels}evil.example")));
    assert!(!matcher.lists(&format!("{labels}other.example")));
}

#[test]
fn signing_fixture_manifest_reproduces_fixture() {
    let signed = SiteListsManifestEnvelope::sign(&fixture_manifest(), &fixture_signing_key())
        .expect("sign manifest");

    assert_eq!(
        signed,
        fixture_envelope(),
        "regenerated fixture:\n{}",
        serde_json::to_string_pretty(&signed).expect("encode envelope")
    );
}

#[test]
fn fixture_verifies_as_committed_and_reencoded_around_its_unchanged_body() {
    let envelope = fixture_envelope();
    let reencoded = format!(
        "{{ \"signature\" : {},\n\t\"publisher\": {} , \"body\":{} }}",
        serde_json::to_string(&envelope.signature).expect("encode signature"),
        serde_json::to_string_pretty(&envelope.publisher).expect("encode publisher"),
        serde_json::to_string(&envelope.body).expect("encode body"),
    );

    let committed = envelope
        .verify_trusted(&fixture_publisher_key())
        .expect("committed fixture verifies");
    let reencoded = SiteListsManifestEnvelope::from_json_slice(reencoded.as_bytes())
        .expect("parse envelope")
        .verify_trusted(&fixture_publisher_key())
        .expect("re-encoded envelope verifies");

    assert_eq!(committed, fixture_manifest());
    assert_eq!(reencoded, committed);
}

#[test]
fn altered_body_is_rejected() {
    let mut envelope = fixture_envelope();
    envelope.body = envelope
        .body
        .replacen("\"sequence\":42", "\"sequence\":43", 1);

    assert!(matches!(
        envelope.verify_trusted(&fixture_publisher_key()),
        Err(SiteListsError::Signature(_))
    ));
}

#[test]
fn manifest_from_another_key_is_rejected() {
    let other_key = SigningKey::from_bytes(&[8; 32]);
    assert!(matches!(
        fixture_envelope().verify_trusted(&other_key.verifying_key().to_bytes()),
        Err(SiteListsError::PublisherKeyMismatch { .. })
    ));

    let mut forged = SiteListsManifestEnvelope::sign(&fixture_manifest(), &other_key)
        .expect("sign with other key");
    forged.publisher = fixture_envelope().publisher;
    assert!(matches!(
        forged.verify_trusted(&fixture_publisher_key()),
        Err(SiteListsError::Signature(_))
    ));
}

#[test]
fn body_verifies_as_received_with_unknown_fields() {
    let publisher = PublisherIdentity::ed25519(FixedBytes::from(fixture_publisher_key()));
    // Re-serialising this body would reorder keys, drop whitespace and drop the
    // unknown fields, so it only verifies over the bytes as received.
    let body = format!(
        r#"{{ "sequence": 7, "format_version": 1, "added_later": {{ "x": 1 }},
            "lists": [{{ "kind": "phishing-hosts", "id": "new-list", "name": "New",
                "upstream": {{ "repository": "https://example.com/new", "path": "hosts.json",
                    "commit": "abc" }},
                "license": {{ "id": "MIT", "url": "https://example.com/new/LICENSE" }},
                "snapshot": {{ "cid": "bafkreinewlist", "sha256": "0x{sha256}", "byte_size": 1,
                    "encoding_version": 1, "compression": "zstd" }},
                "added_later": [1, 2] }}],
            "publisher": {publisher}, "issued_at_ms": 5 }}"#,
        sha256 = "55".repeat(32),
        publisher = serde_json::to_string(&publisher).expect("encode publisher"),
    );
    let signature = FixedBytes::from(fixture_signing_key().sign(body.as_bytes()).to_bytes());
    let envelope = SiteListsManifestEnvelope {
        body,
        publisher: publisher.clone(),
        signature,
    };

    let manifest = envelope
        .verify_trusted(&fixture_publisher_key())
        .expect("body verifies as received");

    assert_eq!(
        manifest,
        SiteListsManifest {
            format_version: SITE_LISTS_MANIFEST_FORMAT_VERSION,
            issued_at_ms: 5,
            sequence: 7,
            publisher,
            lists: vec![SiteListEntry {
                id: "new-list".to_owned(),
                name: "New".to_owned(),
                kind: SITE_LIST_KIND_PHISHING_HOSTS.to_owned(),
                upstream: SiteListUpstream {
                    repository: "https://example.com/new".to_owned(),
                    path: "hosts.json".to_owned(),
                    commit: "abc".to_owned(),
                },
                license: SiteListLicense {
                    id: "MIT".to_owned(),
                    url: "https://example.com/new/LICENSE".to_owned(),
                },
                snapshot: SiteListSnapshotDescriptor {
                    cid: "bafkreinewlist".to_owned(),
                    sha256: FixedBytes::from([0x55; 32]),
                    byte_size: 1,
                    encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
                    compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
                },
            }],
        }
    );
}

#[test]
fn verification_rejects_more_entries_than_the_maximum() {
    let mut manifest = fixture_manifest();
    let template = manifest.lists[0].clone();
    manifest.lists = (0..=SITE_LISTS_MAX_ENTRIES)
        .map(|index| SiteListEntry {
            id: format!("list-{index}"),
            ..template.clone()
        })
        .collect();

    assert!(matches!(
        sign_and_verify(&manifest),
        Err(SiteListsError::TooManyEntries { actual, maximum })
            if actual == SITE_LISTS_MAX_ENTRIES + 1 && maximum == SITE_LISTS_MAX_ENTRIES
    ));
}

#[test]
fn verification_rejects_a_duplicate_provider_id() {
    let mut manifest = fixture_manifest();
    manifest.lists.push(manifest.lists[0].clone());

    assert!(matches!(
        sign_and_verify(&manifest),
        Err(SiteListsError::DuplicateProviderId(id)) if id == "metamask-eth-phishing-detect"
    ));
}

#[test]
fn verification_rejects_an_invalid_provider_id() {
    let too_long = "a".repeat(SITE_LIST_PROVIDER_ID_MAX_BYTES + 1);
    for id in ["", too_long.as_str(), "MetaMask", "meta mask", "bücher"] {
        let mut manifest = fixture_manifest();
        manifest.lists[0].id = id.to_owned();

        assert!(
            matches!(
                sign_and_verify(&manifest),
                Err(SiteListsError::InvalidProviderId(invalid)) if invalid == id
            ),
            "{id:?}"
        );
    }

    let mut manifest = fixture_manifest();
    manifest.lists[0].id = "a".repeat(SITE_LIST_PROVIDER_ID_MAX_BYTES);
    sign_and_verify(&manifest).expect("64-byte id is accepted");
}

fn sample_snapshot() -> PhishingHostsSnapshot {
    PhishingHostsSnapshot {
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        blocked: vec![
            "evil.example".to_owned(),
            "scam.pages.dev".to_owned(),
            "sites.google.com/view/example".to_owned(),
        ],
        allowed: vec!["good.evil.example".to_owned()],
    }
}

fn matcher(blocked: &[&str], allowed: &[&str]) -> PhishingHostsMatcher {
    PhishingHostsMatcher::new(&PhishingHostsSnapshot {
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        blocked: blocked.iter().copied().map(str::to_owned).collect(),
        allowed: allowed.iter().copied().map(str::to_owned).collect(),
    })
}

fn sign_and_verify(manifest: &SiteListsManifest) -> Result<SiteListsManifest, SiteListsError> {
    SiteListsManifestEnvelope::sign(manifest, &fixture_signing_key())
        .expect("sign manifest")
        .verify_trusted(&fixture_publisher_key())
}

fn fixture_signing_key() -> SigningKey {
    SigningKey::from_bytes(&SITE_LISTS_FIXTURE_SIGNING_KEY_SEED)
}

fn fixture_publisher_key() -> [u8; 32] {
    fixture_signing_key().verifying_key().to_bytes()
}

fn fixture_envelope() -> SiteListsManifestEnvelope {
    SiteListsManifestEnvelope::from_json_slice(SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE.as_bytes())
        .expect("parse fixture envelope")
}

fn fixture_manifest() -> SiteListsManifest {
    SiteListsManifest {
        format_version: SITE_LISTS_MANIFEST_FORMAT_VERSION,
        issued_at_ms: 1_700_000_000_000,
        sequence: 42,
        publisher: PublisherIdentity::ed25519(FixedBytes::from(fixture_publisher_key())),
        lists: vec![
            SiteListEntry {
                id: "metamask-eth-phishing-detect".to_owned(),
                name: "MetaMask".to_owned(),
                kind: SITE_LIST_KIND_PHISHING_HOSTS.to_owned(),
                upstream: SiteListUpstream {
                    repository: "https://github.com/MetaMask/eth-phishing-detect".to_owned(),
                    path: "src/config.json".to_owned(),
                    commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                },
                license: SiteListLicense {
                    id: "DBAD-1.2".to_owned(),
                    url: "https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE"
                        .to_owned(),
                },
                snapshot: zstd_descriptor("bafkreimetamaskphishinghosts", 0x22, 1234),
            },
            SiteListEntry {
                id: "example-phishing-list".to_owned(),
                name: "Example".to_owned(),
                kind: SITE_LIST_KIND_PHISHING_HOSTS.to_owned(),
                upstream: SiteListUpstream {
                    repository: "https://example.com/phishing-list".to_owned(),
                    path: "hosts.json".to_owned(),
                    commit: "89abcdef0123456789abcdef0123456789abcdef".to_owned(),
                },
                license: SiteListLicense {
                    id: "CC0-1.0".to_owned(),
                    url: "https://example.com/phishing-list/LICENSE".to_owned(),
                },
                snapshot: zstd_descriptor("bafkreiexamplephishinghosts", 0x33, 5678),
            },
            SiteListEntry {
                id: "future-kind-list".to_owned(),
                name: "Future".to_owned(),
                kind: "x-future-kind".to_owned(),
                upstream: SiteListUpstream {
                    repository: "https://example.com/future-list".to_owned(),
                    path: "list.bin".to_owned(),
                    commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
                },
                license: SiteListLicense {
                    id: "CC0-1.0".to_owned(),
                    url: "https://example.com/future-list/LICENSE".to_owned(),
                },
                snapshot: SiteListSnapshotDescriptor {
                    cid: "bafkreifuturekindlist".to_owned(),
                    sha256: FixedBytes::from([0x44; 32]),
                    byte_size: 910,
                    encoding_version: 7,
                    compression: SiteListCompression::Unknown("x-future-compression".to_owned()),
                },
            },
        ],
    }
}

fn zstd_descriptor(cid: &str, sha256_byte: u8, byte_size: u64) -> SiteListSnapshotDescriptor {
    SiteListSnapshotDescriptor {
        cid: cid.to_owned(),
        sha256: FixedBytes::from([sha256_byte; 32]),
        byte_size,
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
    }
}
