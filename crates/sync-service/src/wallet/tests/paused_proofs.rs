use super::*;
use crate::types::{WalletBackfillFinishResult, WalletBackfillStartResult};
use crate::wallet::{WalletWorkerServices, WalletWorkerStart, prepare_wallet_worker};
use saved_poi_migration_tests::{
    migration_group, seed_migration_group, seed_migration_source_block,
};
use tokio::sync::broadcast;

/// Start a fresh actor over the saved wallet, finish catch-up, and wait for its automatic pass.
/// Also exercise a forced retry while paused. Join the worker before another actor opens the rows.
async fn run_worker(
    db: &Arc<DbStore>,
    cfg: &WalletConfig,
    plane: &ChainPublicDataPlane,
    poi_runtime: WalletPoiRuntime,
    initial_utxos: Vec<WalletUtxo>,
    poi_submitter: &ChainPoiSubmitterHandle,
) -> (WalletPpoiWorkflowStatus, WalletPpoiWorkflowStatus) {
    let (_live_tx, live_rx) = broadcast::channel(8);
    let (backfill_sender, backfill_rx) = mpsc::channel(8);
    let (backfill_tx, _requests) = mpsc::channel(8);
    let cancel = CancellationToken::new();
    let mut prepared = prepare_wallet_worker(
        WalletWorkerServices {
            db: Arc::clone(db),
            http_client: None,
            indexed_artifact_source: None,
            poi_runtime,
            forest: Arc::new(RwLock::new(MerkleForest::new())),
            backfill_tx,
            backfill_sender: backfill_sender.clone(),
            public_data_plane: plane.clone(),
            poi_submitter: poi_submitter.clone(),
        },
        cfg.clone(),
        WalletWorkerStart {
            actor_id: 1,
            live_rx,
            backfill_rx,
            cancel: cancel.clone(),
            initial_utxos,
            initial_last_scanned: 900,
        },
    )
    .await
    .expect("restore worker");
    let worker = prepared.take_worker();
    let handle = prepared.activate().expect("activate worker");
    let initial = *handle.observation().ppoi_workflow_status();
    finish_and_refresh(&handle, &backfill_sender, cfg).await;
    let after = *handle.observation().ppoi_workflow_status();
    cancel.cancel();
    worker.await.expect("join worker");
    (initial, after)
}

async fn finish_and_refresh(
    handle: &WalletHandle,
    backfill_sender: &mpsc::Sender<crate::types::BackfillEvent>,
    cfg: &WalletConfig,
) {
    let mut refreshing = handle.poi_refreshing_rx.clone();
    let progress = handle.schedulable_progress().expect("initial view");
    let key = cfg.cache_key.as_str();
    let WalletBackfillStartResult::Accepted { grant, .. } = handle
        .start_backfill(key, backfill_sender, progress, 900)
        .await
    else {
        panic!("backfill rejected");
    };
    assert_eq!(
        grant.activate().finish(key, 900).await,
        WalletBackfillFinishResult::Ready { committed_to: 900 }
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        refreshing
            .wait_for(|busy| !busy)
            .await
            .expect("automatic pass");
        if !cfg.proof_maintenance {
            refreshing.mark_unchanged();
            assert!(handle.refresh_poi_statuses().await);
            refreshing.changed().await.expect("forced refresh starts");
            refreshing
                .wait_for(|busy| !busy)
                .await
                .expect("forced refresh");
        }
        // The actor clears its busy flag before it publishes the final report.
        handle
            .clear_all_local_pending_spent()
            .await
            .expect("actor barrier");
    })
    .await
    .expect("POI maintenance completed");
}

fn open_store() -> (PathBuf, Arc<DbStore>, ChainPublicDataPlane) {
    let root_dir = temp_db_root();
    let db = Arc::new(
        DbStore::open(DbConfig {
            root_dir: root_dir.clone(),
        })
        .expect("open db"),
    );
    let plane = test_public_data_plane_with_poi_service(&db);
    (root_dir, db, plane)
}

async fn seed_saved_proofs(
    db: &DbStore,
    plane: &ChainPublicDataPlane,
    list: FixedBytes<32>,
) -> (
    saved_poi_migration_tests::MigrationGroup,
    PendingOutputPoiContextRecord,
) {
    let mut group = migration_group("ppoi_3x3_external_previous.json", "paused-upgrade");
    let obsolete = &mut group.pending[0];
    let proofs = obsolete
        .pre_transaction_pois_per_txid_leaf_per_list
        .remove(&group.list_key)
        .expect("previous proof");
    obsolete
        .pre_transaction_pois_per_txid_leaf_per_list
        .insert(list, proofs);
    obsolete.required_poi_list_keys = vec![list];
    seed_migration_group(db, &group);
    seed_migration_source_block(plane, &group, 43).await;
    let current =
        external_pending_output_record(&group.cfg, 0x72, list, PendingOutputPoiRole::Recipient);
    db.put_pending_output_poi_context(&current)
        .expect("current proof");
    (group, current)
}

fn pending(db: &DbStore, record: &PendingOutputPoiContextRecord) -> PendingOutputPoiContextRecord {
    db.get_pending_output_poi_context(
        record.chain_id,
        &record.wallet_id,
        &record.output_commitment,
    )
    .expect("load pending")
    .expect("pending proof retained")
}

fn assert_unchecked(status: WalletPpoiWorkflowStatus, unchecked: u64, validation_revision: u64) {
    assert_eq!(
        status,
        WalletPpoiWorkflowStatus {
            unchecked,
            validation_revision,
            ..WalletPpoiWorkflowStatus::default()
        }
    );
}

#[tokio::test]
async fn paused_worker_defers_saved_proof_handoff_and_incompatible_proof_replay_until_opt_in() {
    let (root_dir, db, plane) = open_store();
    let list = default_active_poi_list_keys()[0];
    let (mut group, current) = seed_saved_proofs(&db, &plane, list).await;
    let transport = Arc::new(RecordingPoiTransport::default());
    let cancel = CancellationToken::new();
    let (submitter, driver) = ChainPoiSubmitterHandle::spawn_for_test(
        group.cfg.chain.chain_id,
        transport.clone(),
        cancel.clone(),
    );
    let candidates = || {
        db.list_sender_transaction_candidates(group.cfg.chain.chain_id, &group.cfg.cache_key)
            .expect("read sender candidates")
    };
    group.cfg.proof_maintenance = false;
    let (initial, after) = run_worker(
        &db,
        &group.cfg,
        &plane,
        test_artifact_poi_runtime(),
        vec![group.input.clone()],
        &submitter,
    )
    .await;
    assert_unchecked(initial, 2, 0);
    assert_eq!(after, initial);
    assert!(
        candidates().is_empty(),
        "previous proof replay started while paused"
    );
    for record in [&current, &group.pending[0]] {
        assert_eq!(
            pending(&db, record).submitted_poi_list_keys,
            [] as [FixedBytes<32>; 0]
        );
    }
    assert_eq!(submitter.pending_count(), 0);
    assert_eq!(transport.sends().len(), 0);

    group.cfg.proof_maintenance = true;
    let (resumed, _) = run_worker(
        &db,
        &group.cfg,
        &plane,
        test_artifact_poi_runtime(),
        vec![group.input],
        &submitter,
    )
    .await;
    assert_eq!(resumed.awaiting_recovery, 1);
    assert_eq!(resumed.awaiting_submission, 1);
    assert_eq!(candidates()[0].semantic_id(), group.candidate.semantic_id());
    assert_eq!(
        pending(&db, &group.pending[0]).submitted_poi_list_keys,
        [] as [FixedBytes<32>; 0]
    );
    assert_eq!(pending(&db, &current).submitted_poi_list_keys, vec![list]);
    assert_eq!(submitter.pending_count(), 1);
    cancel.cancel();
    driver.await.expect("join submitter");
    drop(plane);
    drop(db);
    fs::remove_dir_all(root_dir).expect("remove temp db");
}

fn seed_submitted(db: &DbStore, cfg: &WalletConfig, mut record: PendingOutputPoiContextRecord) {
    record
        .submitted_poi_list_keys
        .clone_from(&record.required_poi_list_keys);
    let mut recovery = output_poi_recovery_record(
        cfg.chain.chain_id,
        &cfg.cache_key,
        record.output_commitment,
        OutputPoiRecoveryStatus::Recoverable,
        None,
    );
    recovery.source_tx_hash = record.observation.as_ref().expect("observed").tx_hash;
    recovery.apply_action(
        OutputPoiRecoveryAction::Submitted {
            retry_after: PENDING_OUTPUT_POI_SUBMITTED_RETRY_AFTER,
        },
        now_epoch_secs(),
    );
    db.put_pending_output_poi_context(&record)
        .expect("pending receipt");
    db.put_output_poi_recovery(&recovery)
        .expect("submission time");
}

fn seed_unresolved_unshield(db: &DbStore, cfg: &WalletConfig) -> WalletUtxo {
    let mut input = test_wallet_utxo(8);
    let spent = source(0xae);
    input.spent = Some(spent.clone());
    let candidate = sender_candidate_for_spent_input(cfg.cache_key.clone(), &input, spent)
        .with_unshield(Some(SenderTransactionCandidateUnshield {
            railgun_txids: vec![FixedBytes::from([0xac; 32])],
            outputs_handed_off: true,
        }))
        .expect("unresolved unshield");
    db.put_opaque_wallet_private_row(
        &candidate.namespace(),
        WalletPrivateRecordKind::SenderTransactionCandidate,
        &OpaqueWalletPrivateRow {
            row_id: candidate.row_identity(),
            payload: candidate.encode().expect("encode candidate"),
        },
    )
    .expect("persist unshield");
    input
}

fn assert_owned_read_only(
    requests: &std_mpsc::Receiver<serde_json::Value>,
    blinded: FixedBytes<32>,
) {
    let requests = requests.try_iter().collect::<Vec<_>>();
    assert_eq!(
        requests.len(),
        1,
        "no dedicated verification or proof request"
    );
    let queried = requests[0]["params"]["blindedCommitmentDatas"]
        .as_array()
        .expect("queried statuses");
    assert_eq!(queried.len(), 1);
    assert_eq!(
        queried[0]["blindedCommitment"],
        hex::encode_prefixed(blinded)
    );
}

fn assert_reconciled(
    db: &DbStore,
    cfg: &WalletConfig,
    owned: FixedBytes<32>,
    external: &PendingOutputPoiContextRecord,
) {
    let chain = cfg.chain.chain_id;
    assert!(
        db.get_pending_output_poi_context(chain, &cfg.cache_key, &owned)
            .expect("owned context")
            .is_none()
    );
    assert_eq!(
        db.get_output_poi_recovery(chain, &cfg.cache_key, &owned)
            .expect("owned recovery")
            .expect("owned evidence")
            .status,
        OutputPoiRecoveryStatus::Valid
    );
    assert_eq!(
        pending(db, external).submitted_poi_list_keys,
        external.required_poi_list_keys
    );
    let recovery = db
        .get_output_poi_recovery(chain, &cfg.cache_key, &external.output_commitment)
        .expect("external recovery")
        .expect("receipt retained");
    assert_eq!(recovery.status, OutputPoiRecoveryStatus::Submitted);
    assert_eq!(recovery.attempt_count, 1);
}

#[tokio::test]
async fn paused_restart_reconciles_only_owned_valid_and_preserves_external_and_unshield_evidence() {
    let (root_dir, db, plane) = open_store();
    let mut cfg = wallet_config(U256::ZERO);
    let list = default_active_poi_list_keys()[0];
    let owned = test_wallet_utxo(14);
    let blinded = owned.utxo.poi.blinded_commitment;
    let owned_commitment = owned.utxo.poi.commitment;
    let external =
        external_pending_output_record(&cfg, 0x7f, list, PendingOutputPoiRole::Recipient);
    seed_submitted(
        &db,
        &cfg,
        matching_pending_output_record(&cfg, &owned, list),
    );
    seed_submitted(&db, &cfg, external.clone());
    let spent = seed_unresolved_unshield(&db, &cfg);
    let result = serde_json::json!({hex::encode_prefixed(blinded): {hex::encode(list): "Valid"}});
    let mock = spawn_poi_rpc_sequence(vec![result; 4]).await;
    let runtime = WalletPoiRuntime::PoiProxy {
        client: PoiRpcClient::new(mock.url),
    };
    cfg.proof_maintenance = false;
    let submitter = ChainPoiSubmitterHandle::detached_for_test();
    let (initial, after) = run_worker(
        &db,
        &cfg,
        &plane,
        runtime,
        vec![owned, spent.clone()],
        &submitter,
    )
    .await;
    assert_unchecked(initial, 3, 0);
    assert_unchecked(after, 2, 1);
    assert_owned_read_only(&mock.requests, blinded);
    assert_reconciled(&db, &cfg, owned_commitment, &external);

    cfg.proof_maintenance = true;
    let (resumed, _) = run_worker(
        &db,
        &cfg,
        &plane,
        test_artifact_poi_runtime(),
        vec![spent],
        &submitter,
    )
    .await;
    assert_eq!(
        resumed,
        WalletPpoiWorkflowStatus {
            awaiting_validation: 1,
            awaiting_recovery: 1,
            ..WalletPpoiWorkflowStatus::default()
        }
    );
    drop(plane);
    drop(db);
    fs::remove_dir_all(root_dir).expect("remove temp db");
}
