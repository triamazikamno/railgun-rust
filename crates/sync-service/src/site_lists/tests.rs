use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use alloy::primitives::FixedBytes;
use ed25519_dalek::SigningKey;
use local_db::DbConfig;
use railgun_indexed_artifacts::{
    PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION, PhishingHostsSnapshot, PublisherIdentity,
    SITE_LIST_KIND_PHISHING_HOSTS, SITE_LIST_MAX_COMPRESSED_BYTES,
    SITE_LISTS_FIXTURE_SIGNING_KEY_SEED, SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE,
    SITE_LISTS_MANIFEST_FORMAT_VERSION, SITE_LISTS_MAX_ENTRIES, SiteListCompression,
    SiteListLicense, SiteListUpstream, SiteListsManifest, SiteListsManifestEnvelope,
    encode_phishing_hosts_snapshot,
};
use sha2::{Digest, Sha256};
use url::Url;

use super::store::StoredSiteLists;
use super::*;
use crate::indexed_artifacts::CompressionAlgorithm;
use crate::indexed_artifacts::tests::{
    ManifestGateway, car_bytes, config, ipns_name, ipns_record, raw_cid, test_ipns_keypair,
    yield_until,
};
use crate::manager::SyncManager;
use crate::types::GlobalPoiPolicy;

const ISSUED_AT_MS: u64 = 1_700_000_000_000;

static TEMP_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn manifest_from_an_untrusted_key_is_rejected() {
    let alpha = snapshot_bytes("alpha.example");
    let untrusted = SigningKey::from_bytes(&[8; 32]);
    let gateway = SiteListsGateway::spawn(
        envelope_bytes(&untrusted, 1, vec![entry("alpha", &alpha)]),
        &[&alpha],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&gateway, &db);

    let error = refresh.refresh().await.expect_err("untrusted manifest");

    assert!(matches!(
        error,
        SiteListsRefreshError::SiteLists(SiteListsError::PublisherKeyMismatch { .. })
    ));
    assert_eq!(gateway.snapshot_requests(), [] as [String; 0]);
    assert!(refresh.published.borrow().is_empty());
    drop(refresh);
    remove_db(db, root_dir);
}

#[tokio::test]
async fn entries_failing_their_descriptor_checks_are_not_accepted() {
    let alpha = snapshot_bytes("alpha.example");
    let beta = snapshot_bytes("beta.example");
    let mut mismatched = entry("alpha", &alpha);
    mismatched.snapshot.sha256 = FixedBytes::from([0x22; 32]);
    let mut oversized = entry("beta", &beta);
    oversized.snapshot.byte_size = SITE_LIST_MAX_COMPRESSED_BYTES + 1;
    let gateway = SiteListsGateway::spawn(
        envelope_bytes(&signing_key(), 1, vec![mismatched, oversized]),
        &[&alpha, &beta],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&gateway, &db);

    refresh
        .refresh()
        .await
        .expect("a failed entry does not fail the refresh");

    assert_eq!(
        gateway.snapshot_requests(),
        [snapshot_path(&alpha)],
        "an oversized snapshot is not fetched"
    );
    assert!(refresh.published.borrow().is_empty());
    drop(refresh);
    remove_db(db, root_dir);
}

#[tokio::test]
async fn entry_of_another_kind_is_skipped_while_a_phishing_hosts_entry_is_used() {
    let alpha = snapshot_bytes("alpha.example");
    let future = b"a list of a future kind".to_vec();
    let mut future_entry = entry("future-kind-list", &future);
    future_entry.kind = "x-future-kind".to_owned();
    future_entry.snapshot.encoding_version = 7;
    future_entry.snapshot.compression =
        SiteListCompression::Unknown("x-future-compression".to_owned());
    let gateway = SiteListsGateway::spawn(
        envelope_bytes(
            &signing_key(),
            1,
            vec![future_entry, entry("alpha", &alpha)],
        ),
        &[&alpha, &future],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&gateway, &db);

    refresh.refresh().await.expect("refresh");

    assert_eq!(gateway.snapshot_requests(), [snapshot_path(&alpha)]);
    assert_eq!(refresh.listing("alpha.example"), ["alpha"]);
    drop(refresh);
    remove_db(db, root_dir);
}

#[tokio::test]
async fn each_provider_keeps_or_replaces_its_list_on_its_own() {
    let [alpha1, alpha2, beta1, beta2, gamma1, gamma2, delta] = [
        "alpha1", "alpha2", "beta1", "beta2", "gamma1", "gamma2", "delta",
    ]
    .map(|name| snapshot_bytes(&format!("{name}.example")));
    let first = SiteListsGateway::spawn(
        envelope_bytes(
            &signing_key(),
            1,
            vec![
                entry("alpha", &alpha1),
                entry("beta", &beta1),
                entry("gamma", &gamma1),
            ],
        ),
        &[&alpha1, &beta1, &gamma1],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&first, &db);
    refresh.refresh().await.expect("first refresh");

    let mut alpha_mismatched = entry("alpha", &alpha2);
    alpha_mismatched.snapshot.sha256 = FixedBytes::from([0x22; 32]);
    let mut gamma_unsupported = entry("gamma", &gamma2);
    gamma_unsupported.snapshot.encoding_version = PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION + 1;
    let second = SiteListsGateway::spawn(
        envelope_bytes(
            &signing_key(),
            2,
            vec![
                alpha_mismatched,
                entry("beta", &beta2),
                gamma_unsupported,
                entry("delta", &delta),
            ],
        ),
        &[&alpha2, &beta2, &gamma2, &delta],
    );
    refresh.use_gateway(&second);
    refresh
        .refresh()
        .await
        .expect("a failed entry does not fail the refresh");

    assert_eq!(
        second.snapshot_requests(),
        [
            snapshot_path(&alpha2),
            snapshot_path(&beta2),
            snapshot_path(&delta)
        ],
        "an unsupported encoding is not fetched"
    );
    // Alpha and gamma keep their held lists, beta's is replaced, and delta, a provider never seen
    // before, is used.
    for (host, provider) in [
        ("alpha1.example", Some("alpha")),
        ("alpha2.example", None),
        ("beta1.example", None),
        ("beta2.example", Some("beta")),
        ("gamma1.example", Some("gamma")),
        ("gamma2.example", None),
        ("delta.example", Some("delta")),
    ] {
        assert_eq!(refresh.listing(host), provider.as_slice(), "{host}");
    }
    drop(refresh);
    remove_db(db, root_dir);
}

#[tokio::test]
async fn manifest_with_a_duplicate_id_or_too_many_entries_changes_nothing() {
    let alpha = snapshot_bytes("alpha.example");
    let accepted = SiteListsGateway::spawn(
        envelope_bytes(&signing_key(), 1, vec![entry("alpha", &alpha)]),
        &[&alpha],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&accepted, &db);
    refresh.refresh().await.expect("first refresh");
    let other = snapshot_bytes("other.example");
    let duplicate_id = vec![entry("other", &other), entry("other", &other)];
    let too_many = (0..=SITE_LISTS_MAX_ENTRIES)
        .map(|index| entry(&format!("other-{index}"), &other))
        .collect();

    for lists in [duplicate_id, too_many] {
        let rejected = SiteListsGateway::spawn(envelope_bytes(&signing_key(), 2, lists), &[&other]);
        refresh.use_gateway(&rejected);
        let error = refresh.refresh().await.expect_err("invalid manifest");
        assert!(
            matches!(
                error,
                SiteListsRefreshError::SiteLists(
                    SiteListsError::DuplicateProviderId(_) | SiteListsError::TooManyEntries { .. }
                )
            ),
            "{error:?}"
        );
        assert_eq!(rejected.snapshot_requests(), [] as [String; 0]);
    }

    assert_eq!(refresh.listing("alpha.example"), ["alpha"]);
    assert_eq!(refresh.listing("other.example"), [] as [String; 0]);
    let stored = load_site_lists(&db, &refresh.client.source().identity())
        .expect("load")
        .expect("stored lists");
    assert_eq!(stored.sequence, 1);
    assert_eq!(ids(&stored), ["alpha"]);
    drop(refresh);
    remove_db(db, root_dir);
}

#[test]
fn shared_fixture_verifies_and_yields_its_two_phishing_hosts_lists() {
    let trusted = SigningKey::from_bytes(&SITE_LISTS_FIXTURE_SIGNING_KEY_SEED)
        .verifying_key()
        .to_bytes();
    let manifest =
        SiteListsManifestEnvelope::from_json_slice(SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE.as_bytes())
            .expect("fixture envelope")
            .verify_trusted(&trusted)
            .expect("fixture verifies");

    let uses: Vec<EntryUse> = manifest.lists.iter().map(entry_use).collect();
    assert_eq!(
        uses,
        [
            EntryUse::PhishingHosts,
            EntryUse::PhishingHosts,
            EntryUse::OtherKind
        ]
    );
}

#[tokio::test]
async fn stored_lists_are_published_after_restart_before_a_fetch_completes() {
    let stalled = ManifestGateway::spawn(HashMap::new(), usize::MAX);
    let source = source_for(&stalled);
    let alpha = snapshot_bytes("alpha.example");
    let root_dir = temp_db_root();
    let earlier_session = open_db(&root_dir);
    let lists = [
        stored(&source.identity(), "alpha", &alpha),
        stored(&source.identity(), "broken", b"not a snapshot"),
    ];
    assert!(
        update_site_lists(
            &earlier_session,
            &state(&source.identity(), 3),
            &["alpha", "broken"],
            &lists,
        )
        .expect("store lists")
    );
    drop(earlier_session);

    let db = Arc::new(open_db(&root_dir));
    let (published, held) = watch::channel(Arc::default());
    let refresh = SiteListsRefresh::new(
        SiteListsClient::new(source, reqwest::Client::new()),
        Arc::clone(&db),
        published,
        None,
    );
    let cancel = CancellationToken::new();
    let task = tokio::spawn(refresh.run(cancel.clone()));
    // The refresh publishes the stored lists before it sends its first request.
    stalled.wait_for_requests(1).await;

    assert_eq!(listed_ids(&held.borrow(), "alpha.example"), ["alpha"]);
    assert_eq!(
        held.borrow().lists.len(),
        1,
        "a stored list that no longer decodes is not used"
    );
    assert_eq!(field_names(&db, "state"), ["sequence", "source"]);
    assert_eq!(
        field_names(&db, "list/alpha"),
        [
            "cid",
            "encoding_version",
            "id",
            "name",
            "sha256",
            "snapshot",
            "source"
        ]
    );

    cancel.cancel();
    task.await.expect("refresh stops on cancel");
    drop(db);
    std::fs::remove_dir_all(root_dir).expect("remove temp db");
}

#[test]
fn stored_lists_are_not_replaced_by_a_lower_sequence() {
    let root_dir = temp_db_root();
    let db = open_db(&root_dir);
    let source = identity([7; 32]);

    assert!(
        update_site_lists(
            &db,
            &state(&source, 5),
            &["alpha"],
            &[stored(&source, "alpha", b"newer")],
        )
        .expect("store newer")
    );
    assert!(
        !update_site_lists(
            &db,
            &state(&source, 4),
            &["beta"],
            &[stored(&source, "beta", b"older")],
        )
        .expect("refuse older")
    );

    let kept = load_site_lists(&db, &source)
        .expect("load")
        .expect("newer lists kept");
    assert_eq!(kept.sequence, 5);
    assert_eq!(ids(&kept), ["alpha"]);
    assert_eq!(kept.lists[0].snapshot.to_vec(), b"newer");
    drop(db);
    std::fs::remove_dir_all(root_dir).expect("remove temp db");
}

#[tokio::test]
async fn public_cache_reset_deletes_stored_lists_and_their_sequence() {
    let root_dir = temp_db_root();
    let db = open_db(&root_dir);
    let source = identity([7; 32]);
    update_site_lists(
        &db,
        &state(&source, 5),
        &["alpha", "beta"],
        &[
            stored(&source, "alpha", b"a"),
            stored(&source, "beta", b"b"),
        ],
    )
    .expect("store lists");

    let report = crate::public_cache::reset_persisted_public_sync_caches(&db)
        .await
        .expect("reset public caches");

    assert_eq!(report.site_list_entries_removed, 3);
    assert!(load_site_lists(&db, &source).expect("load").is_none());
    drop(db);
    std::fs::remove_dir_all(root_dir).expect("remove temp db");
}

#[test]
fn lists_from_another_source_are_discarded() {
    let root_dir = temp_db_root();
    let db = open_db(&root_dir);
    let previous = identity([7; 32]);
    let renamed = SiteListSourceIdentity {
        ipns_name: "another-ipns-name".to_owned(),
        ..previous
    };

    for rotated in [identity([8; 32]), renamed] {
        assert!(
            update_site_lists(
                &db,
                &state(&previous, 9),
                &["alpha"],
                &[stored(&previous, "alpha", b"previous")],
            )
            .expect("store previous source")
        );
        assert!(load_site_lists(&db, &rotated).expect("load").is_none());
        assert!(
            load_site_lists(&db, &previous).expect("load").is_none(),
            "the discarded lists do not come back"
        );
        assert!(
            update_site_lists(
                &db,
                &state(&rotated, 1),
                &["alpha"],
                &[stored(&rotated, "alpha", b"rotated")],
            )
            .expect("store new source"),
            "the previous source's sequence is no floor for the new one"
        );
    }
    drop(db);
    std::fs::remove_dir_all(root_dir).expect("remove temp db");
}

#[tokio::test]
async fn provider_the_manifest_no_longer_lists_is_deleted() {
    let alpha = snapshot_bytes("alpha.example");
    let beta = snapshot_bytes("beta.example");
    let both = SiteListsGateway::spawn(
        envelope_bytes(
            &signing_key(),
            1,
            vec![entry("alpha", &alpha), entry("beta", &beta)],
        ),
        &[&alpha, &beta],
    );
    let (db, root_dir) = temp_db();
    let mut refresh = refresh_for(&both, &db);
    refresh.refresh().await.expect("first refresh");
    assert_eq!(refresh.listing("beta.example"), ["beta"]);

    let alpha_only = SiteListsGateway::spawn(
        envelope_bytes(&signing_key(), 2, vec![entry("alpha", &alpha)]),
        &[&alpha],
    );
    refresh.use_gateway(&alpha_only);
    refresh.refresh().await.expect("second refresh");

    assert_eq!(refresh.listing("beta.example"), [] as [String; 0]);
    assert_eq!(refresh.listing("alpha.example"), ["alpha"]);
    assert!(
        alpha_only.snapshot_requests().is_empty(),
        "the held snapshot is not downloaded again"
    );
    let stored = load_site_lists(&db, &refresh.client.source().identity())
        .expect("load")
        .expect("stored lists");
    assert_eq!(stored.sequence, 2);
    assert_eq!(ids(&stored), ["alpha"]);
    drop(refresh);
    remove_db(db, root_dir);
}

#[tokio::test(start_paused = true)]
async fn manager_refresh_fetches_at_start_then_hourly_and_signals_only_changes() {
    let alpha = snapshot_bytes("alpha.example");
    let beta = snapshot_bytes("beta.example");
    let gateway = SiteListsGateway::spawn(
        envelope_bytes(
            &signing_key(),
            1,
            vec![entry("alpha", &alpha), entry("beta", &beta)],
        ),
        &[&alpha, &beta],
    );
    let (db, root_dir) = temp_db();
    let manager =
        SyncManager::new(Arc::clone(&db), proxy_policy()).expect("acquire manager ownership");
    let mut held = manager.site_lists();
    manager.start_site_list_refresh(Some(gateway.source.clone()), reqwest::Client::new());

    yield_until("the first refresh publishes the accepted lists", || {
        held.has_changed().unwrap_or(false)
    })
    .await;
    assert_eq!(
        listed_ids(&held.borrow_and_update(), "beta.example"),
        ["beta"]
    );
    assert_eq!(gateway.server.request_count(), 4);

    tokio::time::advance(SITE_LISTS_REFRESH_INTERVAL.saturating_sub(Duration::from_secs(1))).await;
    yield_many().await;
    assert_eq!(
        gateway.server.request_count(),
        4,
        "no refresh before the hour"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_until("the first hourly refresh resolves the manifest", || {
        gateway.server.request_count() == 6
    })
    .await;
    yield_many().await;
    // The tick schedule does not depend on when a refresh ends, and refreshes run one at a time,
    // so the next manifest request also means this refresh has finished.
    tokio::time::advance(SITE_LISTS_REFRESH_INTERVAL).await;
    yield_until("the second hourly refresh resolves the manifest", || {
        gateway.server.request_count() == 8
    })
    .await;
    yield_many().await;

    let ipns = ipns_path();
    let (alpha_path, beta_path) = (snapshot_path(&alpha), snapshot_path(&beta));
    let (ipns, manifest) = (ipns.as_str(), gateway.manifest_path.as_str());
    assert_eq!(
        gateway.server.request_paths(),
        [
            ipns,
            manifest,
            alpha_path.as_str(),
            beta_path.as_str(),
            ipns,
            manifest,
            ipns,
            manifest
        ],
        "an hourly refresh does not download a held snapshot again"
    );
    assert!(
        !held.has_changed().expect("the manager keeps the sender"),
        "a refresh that changes nothing publishes nothing"
    );
    manager.shutdown().await;
    drop(manager);
    remove_db(db, root_dir);
}

/// Serves one manifest through IPNS, and snapshots by CID, from a recording gateway.
struct SiteListsGateway {
    server: ManifestGateway,
    source: SiteListSource,
    manifest_path: String,
}

impl SiteListsGateway {
    fn spawn(envelope: Vec<u8>, snapshots: &[&[u8]]) -> Self {
        let manifest_cid = raw_cid(&envelope);
        let manifest_path = format!("/ipfs/{manifest_cid}?format=raw");
        let mut routes = HashMap::from([
            (
                ipns_path(),
                ipns_record(&test_ipns_keypair(), format!("/ipfs/{manifest_cid}"), 1),
            ),
            (manifest_path.clone(), envelope),
        ]);
        for snapshot in snapshots {
            let cid = raw_cid(snapshot);
            routes.insert(
                snapshot_path(snapshot),
                car_bytes(cid, &[(cid, snapshot.to_vec())]),
            );
        }
        let server = ManifestGateway::spawn(routes, 0);
        Self {
            source: source_for(&server),
            server,
            manifest_path,
        }
    }

    fn snapshot_requests(&self) -> Vec<String> {
        self.server
            .request_paths()
            .into_iter()
            .filter(|path| path.contains("format=car"))
            .collect()
    }
}

impl SiteListsRefresh {
    /// Points the refresh at another gateway that serves the same source.
    fn use_gateway(&mut self, gateway: &SiteListsGateway) {
        self.client = SiteListsClient::new(gateway.source.clone(), reqwest::Client::new());
    }

    fn listing(&self, host: &str) -> Vec<String> {
        listed_ids(&self.published.borrow(), host)
    }
}

fn listed_ids(lists: &HeldSiteLists, host: &str) -> Vec<String> {
    lists
        .providers_listing(host)
        .into_iter()
        .map(|provider| provider.id)
        .collect()
}

fn refresh_for(gateway: &SiteListsGateway, db: &Arc<DbStore>) -> SiteListsRefresh {
    SiteListsRefresh::new(
        SiteListsClient::new(gateway.source.clone(), reqwest::Client::new()),
        Arc::clone(db),
        watch::Sender::default(),
        None,
    )
}

fn source_for(gateway: &ManifestGateway) -> SiteListSource {
    let mut artifacts = config(signing_key().verifying_key().to_bytes(), None);
    artifacts.gateway_urls = vec![gateway.url.clone()];
    SiteListSource {
        ipns_name: ipns_name(&test_ipns_keypair()),
        artifacts,
    }
}

fn ipns_path() -> String {
    format!(
        "/ipns/{}?format=ipns-record",
        ipns_name(&test_ipns_keypair())
    )
}

fn snapshot_path(snapshot: &[u8]) -> String {
    format!("/ipfs/{}?format=car&dag-scope=entity", raw_cid(snapshot))
}

fn proxy_policy() -> GlobalPoiPolicy {
    GlobalPoiPolicy::PoiProxy {
        rpc_url: Url::parse("http://127.0.0.1:1").expect("proxy URL").into(),
    }
}

/// Lets in-flight work run without letting paused time advance.
async fn yield_many() {
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn snapshot_bytes(blocked_host: &str) -> Vec<u8> {
    encode_phishing_hosts_snapshot(&PhishingHostsSnapshot {
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        blocked: vec![blocked_host.to_owned()],
        allowed: Vec::new(),
    })
    .expect("encode snapshot")
    .bytes
}

/// A phishing-hosts entry for provider `id` whose descriptor matches `bytes`.
fn entry(id: &str, bytes: &[u8]) -> SiteListEntry {
    SiteListEntry {
        id: id.to_owned(),
        name: format!("{id} list"),
        kind: SITE_LIST_KIND_PHISHING_HOSTS.to_owned(),
        upstream: SiteListUpstream {
            repository: "https://example.com/phishing-list".to_owned(),
            path: "hosts.json".to_owned(),
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        },
        license: SiteListLicense {
            id: "CC0-1.0".to_owned(),
            url: "https://example.com/phishing-list/LICENSE".to_owned(),
        },
        snapshot: SiteListSnapshotDescriptor {
            cid: raw_cid(bytes).to_string(),
            sha256: FixedBytes::from_slice(&Sha256::digest(bytes)),
            byte_size: bytes.len() as u64,
            encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
            compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
        },
    }
}

fn envelope_bytes(signing_key: &SigningKey, sequence: u64, lists: Vec<SiteListEntry>) -> Vec<u8> {
    let manifest = SiteListsManifest {
        format_version: SITE_LISTS_MANIFEST_FORMAT_VERSION,
        issued_at_ms: ISSUED_AT_MS,
        sequence,
        publisher: PublisherIdentity::ed25519(FixedBytes::ZERO),
        lists,
    };
    let envelope = SiteListsManifestEnvelope::sign(&manifest, signing_key).expect("sign manifest");
    serde_json::to_vec(&envelope).expect("envelope JSON")
}

fn identity(publisher_key: [u8; 32]) -> SiteListSourceIdentity {
    SiteListSourceIdentity {
        ipns_name: ipns_name(&test_ipns_keypair()),
        publisher_key: FixedBytes::from(publisher_key),
    }
}

fn state(source: &SiteListSourceIdentity, sequence: u64) -> StoredSiteListsState {
    StoredSiteListsState {
        source: source.clone(),
        sequence,
    }
}

fn stored(source: &SiteListSourceIdentity, id: &str, snapshot: &[u8]) -> StoredSiteList {
    StoredSiteList {
        source: source.clone(),
        id: id.to_owned(),
        name: format!("{id} list"),
        encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
        cid: raw_cid(snapshot).to_string(),
        sha256: FixedBytes::from_slice(&Sha256::digest(snapshot)),
        snapshot: snapshot.to_vec().into(),
    }
}

fn ids(stored: &StoredSiteLists) -> Vec<&str> {
    stored.lists.iter().map(|list| list.id.as_str()).collect()
}

/// The field names of the stored row at `key`; only the keys matter, so the values are skipped.
#[allow(clippy::zero_sized_map_values)]
fn field_names(db: &DbStore, key: &str) -> Vec<String> {
    let row = db
        .read_app_tables(|tables| tables.get(SITE_LISTS_TABLE, key))
        .expect("read stored row")
        .expect("stored row");
    rmp_serde::from_slice::<BTreeMap<String, serde::de::IgnoredAny>>(&row)
        .expect("stored record map")
        .into_keys()
        .collect()
}

fn temp_db() -> (Arc<DbStore>, PathBuf) {
    let root_dir = temp_db_root();
    (Arc::new(open_db(&root_dir)), root_dir)
}

fn remove_db(db: Arc<DbStore>, root_dir: PathBuf) {
    drop(db);
    std::fs::remove_dir_all(root_dir).expect("remove temp db");
}

fn open_db(root_dir: &Path) -> DbStore {
    DbStore::open(DbConfig {
        root_dir: root_dir.to_path_buf(),
    })
    .expect("open db")
}

fn temp_db_root() -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let counter = TEMP_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "sync-service-site-lists-{}-{unique}-{counter}",
        std::process::id()
    ))
}
