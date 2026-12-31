use super::super::early_unshield::{EarlyUnshieldState, early_unshield_input};
use super::poi_status::{test_artifact_poi_runtime, test_public_data_plane_with_poi_service};
use super::scan::sender_scan_output;
use super::*;
use crate::poi_submission::test_support::{RecordingRoutes, seeded_scheduler};

/// Seeds the local PPOI corpus with one event, enough for proofs to be read from it.
async fn seed_ready_poi_corpus(public_data_plane: &ChainPublicDataPlane, chain_id: u64) {
    let list_key = default_active_poi_list_keys()[0];
    let corpus = public_data_plane
        .ensure_poi_corpus(PublicPoiCorpusKey::wallet_default(chain_id))
        .await
        .expect("POI corpus");
    let mut cache = PoiCache::new(PoiCacheIdentity::new(
        EVM_CHAIN_TYPE,
        chain_id,
        DEFAULT_TXID_VERSION,
        list_key,
    ));
    cache
        .apply_verified_artifact_events(&[SnapshotEvent {
            event_index: 0,
            blinded_commitment: [1; 32],
            signature: [0; 64],
            event_type: PoiEventType::Transact,
        }])
        .expect("seed POI event");
    cache.accept_current_roots();
    corpus.local_caches().write().await.insert(list_key, cache);
}

/// Sends an overlay update that shows `spends`, then waits until the wallet shows them.
async fn publish_spends(
    handle: &WalletHandle,
    early_unshields_above: Option<u64>,
    spends: &[(&WalletUtxo, UtxoSource)],
) {
    let nullifying_key = wallet_config().scan_keys.nullifying_key;
    let nullifiers = spends
        .iter()
        .map(|(note, source)| SpentNullifier {
            tree: note.utxo.tree,
            nullifier: note.utxo.nullifier(nullifying_key),
            source: source.clone(),
        })
        .collect();
    let delta = WalletLogDelta {
        nullifiers,
        ..empty_delta()
    };
    let expected = spends
        .iter()
        .map(|(note, source)| WalletPendingSpent::from_source(&note.utxo, source))
        .collect::<Vec<_>>();
    assert!(
        handle
            .request_pending_overlay_rows(
                pending_overlay_rows_from_delta(996, 1_002, delta),
                early_unshields_above,
                0,
                995,
            )
            .await
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while handle
            .pending_overlay()
            .expect("current view")
            .pending_spent
            != expected
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pending overlay applied");
}

/// Runs a forced maintenance pass to its end.
async fn run_forced_maintenance(handle: &WalletHandle) {
    let mut refreshing = handle.poi_refreshing_rx.clone();
    refreshing.mark_unchanged();
    assert!(handle.refresh_poi_statuses().await);
    tokio::time::timeout(Duration::from_secs(5), async {
        // The pass can end before this task sees it start, so wait for any change first.
        refreshing.changed().await.expect("maintenance starts");
        refreshing
            .wait_for(|refreshing| !refreshing)
            .await
            .expect("maintenance ends");
    })
    .await
    .expect("forced maintenance completes");
}

#[test]
fn early_input_takes_only_transactions_above_the_safe_head() {
    let mut cfg = wallet_config();
    cfg.scan_keys =
        ViewingKeyData::from_spending_public_key([7; 32], [U256::from(11), U256::from(12)]);
    let notes = [7, 8, 9, 10].map(|position| test_wallet_utxo(900, position));
    let spends = [
        source(1_000, 0xaa),
        source(1_001, 0xab),
        source(1_002, 0xac),
    ];
    let overlay = WalletPendingOverlay {
        pending_spent: notes
            .iter()
            .zip(&spends)
            .map(|(note, source)| WalletPendingSpent::from_source(&note.utxo, source))
            .collect(),
        ..WalletPendingOverlay::default()
    };
    let snapshot = WalletCurrentSnapshot::new(995, 0, 0, notes.to_vec(), overlay);
    let output = sender_scan_output(&cfg.scan_keys, spends[1].clone());
    let commitment = FixedBytes::from(output.commitment.to_be_bytes::<32>());
    let expected_output = (output.tree, output.position, commitment, true);

    let early = early_unshield_input(
        &cfg,
        &test_artifact_poi_runtime(),
        Some(1_000),
        &snapshot,
        vec![output],
    );
    assert_eq!(
        early
            .wallet_utxos
            .iter()
            .map(|copy| (copy.utxo.position, copy.spent.clone()))
            .collect::<Vec<_>>(),
        vec![(8, Some(spends[1].clone())), (9, Some(spends[2].clone()))]
    );
    assert_eq!(
        early
            .candidates
            .iter()
            .map(|candidate| {
                let positions = candidate
                    .wallet_spends
                    .iter()
                    .map(|spend| spend.position)
                    .collect::<Vec<_>>();
                (candidate.source.clone(), positions)
            })
            .collect::<Vec<_>>(),
        vec![(spends[1].clone(), vec![8]), (spends[2].clone(), vec![9])]
    );

    // A partial unshield qualifies only with its private outputs and their notes.
    assert_eq!(
        early
            .candidates
            .iter()
            .map(|candidate| {
                candidate
                    .outputs
                    .iter()
                    .map(|output| {
                        let decrypted = output.note.is_some();
                        (output.tree, output.position, output.commitment, decrypted)
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>(),
        vec![vec![expected_output], Vec::new()]
    );

    let proxied = early_unshield_input(
        &cfg,
        &test_wallet_poi_runtime(),
        Some(1_000),
        &snapshot,
        Vec::new(),
    );
    assert!(
        proxied.wallet_utxos.is_empty() && proxied.candidates.is_empty(),
        "PPOI proxy mode has no local corpus to prove from"
    );
}

#[test]
fn early_jobs_run_one_at_a_time_and_30_seconds_apart() {
    let mut state = EarlyUnshieldState::new();
    let start = Instant::now();
    assert!(state.try_start(start));
    assert!(!state.try_start(start + Duration::from_mins(1)));
    state.clear();
    assert!(
        !state.try_start(start + Duration::from_mins(1)),
        "clearing the attempts does not end the running job"
    );

    state.finished(start);
    assert!(!state.try_start(start + Duration::from_secs(29)));
    assert!(state.try_start(start + Duration::from_secs(30)));
}

#[tokio::test]
async fn pending_spend_above_the_safe_head_starts_one_early_job_beside_maintenance() {
    check_early_job(true).await;
    check_early_job(false).await;
}

async fn check_early_job(proof_maintenance: bool) {
    let root_dir = temp_db_root("wallet-early-unshield-job");
    let db = Arc::new(
        DbStore::open(DbConfig {
            root_dir: root_dir.clone(),
        })
        .expect("open db"),
    );
    let mut cfg = wallet_config();
    cfg.proof_maintenance = proof_maintenance;
    // A TXID cache refresh needs a source, though here it never gets as far as reading it.
    cfg.quick_sync_endpoint = Some(Url::parse("http://127.0.0.1:1").expect("quick sync URL"));
    let public_data_plane = test_public_data_plane_with_poi_service(&db);
    seed_ready_poi_corpus(&public_data_plane, cfg.chain.chain_id).await;
    let notes = [test_wallet_utxo(900, 7), test_wallet_utxo(900, 8)];
    let forest = Arc::new(RwLock::new(MerkleForest::new()));
    let routes = RecordingRoutes::new();
    routes.set_open_gate(false);

    let (_live_tx, live_rx) = broadcast::channel(8);
    let (backfill_tx, backfill_rx) = mpsc::channel(8);
    let (backfill_request_tx, _backfill_request_rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let handle = spawn_wallet_worker(
        WalletWorkerServices {
            db: Arc::clone(&db),
            http_client: None,
            indexed_artifact_source: None,
            poi_runtime: test_artifact_poi_runtime(),
            forest: Arc::clone(&forest),
            backfill_tx: backfill_request_tx,
            backfill_sender: backfill_tx.clone(),
            public_data_plane,
            poi_submitter: ChainPoiSubmitterHandle::detached_with_routing_for_test(
                routes.routing(seeded_scheduler(0)),
            ),
        },
        cfg,
        1,
        live_rx,
        backfill_rx,
        cancel.clone(),
        notes.to_vec(),
        995,
    )
    .await
    .expect("spawn wallet worker");
    assert_eq!(
        send_target_token(&backfill_tx, 995, handle.mint_sync_token(0)).await,
        WalletBackfillFinishResult::Ready { committed_to: 995 }
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        handle
            .poi_refreshing_rx
            .clone()
            .wait_for(|refreshing| !refreshing),
    )
    .await
    .expect("startup maintenance ends")
    .expect("wallet worker runs");
    check_overlay_jobs(&handle, &forest, &routes, &notes, proof_maintenance).await;
    cancel.cancel();
    drop(db);
    fs::remove_dir_all(root_dir).expect("remove temp db dir");
}

async fn check_overlay_jobs(
    handle: &WalletHandle,
    forest: &Arc<RwLock<MerkleForest>>,
    routes: &RecordingRoutes,
    notes: &[WalletUtxo],
    proof_maintenance: bool,
) {
    let workflow_status = *handle.observation().ppoi_workflow_status();
    // This test and the actor hold the forest, and so does each running maintenance or early job.
    let running_jobs = || Arc::strong_count(forest) - 2;
    assert_eq!(running_jobs(), 0);

    publish_spends(handle, None, &[(&notes[0], source(1_001, 0xaa))]).await;
    assert_eq!(running_jobs(), 0, "early unshields are off");

    // The job refreshes the TXID cache over a route of its own, which the closed gate holds.
    publish_spends(handle, Some(1_000), &[(&notes[0], source(1_001, 0xab))]).await;
    if !proof_maintenance {
        run_forced_maintenance(handle).await;
        assert_eq!(running_jobs(), 0);
        assert_eq!(routes.opens(), 0);
        return;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while routes.opens() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the job uses the chain's isolated routes");
    assert_eq!(running_jobs(), 1);

    run_forced_maintenance(handle).await;
    assert_eq!(running_jobs(), 1, "maintenance ran beside the early job");
    assert_eq!(
        *handle.observation().ppoi_workflow_status(),
        workflow_status
    );
    publish_spends(
        handle,
        Some(1_000),
        &[
            (&notes[0], source(1_001, 0xab)),
            (&notes[1], source(1_002, 0xac)),
        ],
    )
    .await;
    assert_eq!(running_jobs(), 1, "one early job at a time");
    assert_eq!(routes.opens(), 1);
}
