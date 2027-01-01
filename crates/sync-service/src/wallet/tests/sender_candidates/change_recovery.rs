use super::*;
use saved_poi_migration_tests::MigrationGroup;

fn payment_with_change() -> (MigrationGroup, WalletUtxo) {
    let mut group = saved_poi_migration_tests::migration_group(
        "ppoi_3x3_external_previous.json",
        "paused-change",
    );
    let recipient = &group.outputs[0];
    let change = WalletUtxo::new(Utxo::new(
        Note::new_change(
            group.cfg.scan_keys.master_public_key,
            group.input.utxo.token_address(),
            U256::from(10),
            [0x73; 16],
        ),
        recipient.tree,
        recipient.position + 1,
        recipient.source.clone(),
        UtxoCommitmentKind::Transact,
    ));
    let input = &mut group.input.utxo;
    input.note.value = recipient.note.value + change.utxo.note.value;
    *input = Utxo::new(
        input.note.clone(),
        input.tree,
        input.position,
        input.source.clone(),
        UtxoCommitmentKind::Transact,
    );
    group.candidate.wallet_spends[0].commitment = input.poi.commitment;
    group.outputs.push(change.utxo.clone());
    group
        .candidate
        .outputs
        .push(SenderTransactionCandidateOutput {
            tree: change.utxo.tree,
            position: change.utxo.position,
            commitment: change.utxo.poi.commitment,
            note: Some(change.utxo.note.clone()),
        });
    (group, change)
}

fn input_forest(group: &MigrationGroup) -> (MerkleForest, U256) {
    let mut forest = MerkleForest::new();
    forest
        .insert_leaf(MerkleTreeUpdate {
            tree_number: group.input.utxo.tree,
            tree_position: group.input.utxo.position,
            hash: group.input.utxo.note.commitment(),
        })
        .expect("spent input");
    let root = forest
        .prove_with_leaf_count(group.input.utxo.tree, group.input.utxo.position, 1)
        .expect("input proof")
        .root;
    (forest, root)
}

async fn recipient_valid_plane(db: &Arc<DbStore>, group: &MigrationGroup) -> ChainPublicDataPlane {
    let plane = test_public_data_plane_with_poi_service(db);
    let valid = [
        group.input.utxo.poi.blinded_commitment,
        group.outputs[0].poi.blinded_commitment,
    ];
    let chain_id = group.cfg.chain.chain_id;
    for key in default_active_poi_list_keys() {
        let cache = unshield_submission::ready_poi_cache(chain_id, key, &valid);
        seed_data_plane_poi_cache(&plane, chain_id, key, cache).await;
    }
    plane
}

async fn materialize_retained_sender(
    request: OutputPoiRecoveryRequest<'_>,
) -> crate::wallet::SenderCandidateRecoveryReport {
    let cfg = request.cfg;
    let candidates = request
        .cache_store
        .list_sender_transaction_candidates(cfg.chain.chain_id, &cfg.cache_key)
        .unwrap();
    assert_eq!(candidates.len(), 1, "recipient note lost during pause");
    let replay =
        crate::wallet::saved_poi_compatibility::reconstruct_incompatible_sender_candidates(
            &request,
        )
        .await
        .unwrap();
    assert_eq!(replay.awaiting_public_txid_data, 0);
    assert_eq!(replay.retrying, 0);
    let report = materialize_sender_transaction_candidates(SenderCandidateRecoveryRequest {
        replacement_outputs: replay.replacement_outputs,
        output_recovery: request,
        candidates,
        unshield_attempts: &SenderUnshieldAttempts::default(),
    })
    .await;
    assert_eq!(report.retired_locally_valid, 0);
    report
}

async fn recover_change(
    db: &Arc<DbStore>,
    plane: &ChainPublicDataPlane,
    group: &MigrationGroup,
    change: &WalletUtxo,
    forest: MerkleForest,
    wallet: Vec<WalletUtxo>,
) -> crate::wallet::SenderCandidateRecoveryReport {
    let lists = default_active_poi_list_keys();
    let runtime = test_artifact_poi_runtime();
    let cfg = &group.cfg;
    let mut handle = test_wallet_handle(wallet.clone());
    handle.cache_key = cfg.cache_key.clone();
    let cancel = CancellationToken::new();
    let authority = WalletPrivateMutationAuthority::new(&handle, 0, &cancel);
    let private = WalletPrivatePoiClients::for_submit(
        authority.remote_authority(),
        Arc::new(RecordingPendingOutputPoiSubmitter::default()),
    );
    let forest = Arc::new(forest);
    let request = || OutputPoiRecoveryRequest {
        authority: &authority,
        db,
        cache_store: db.as_ref(),
        cfg,
        public_data_plane: plane,
        http_client: None,
        indexed_artifact_source: None,
        forest: Arc::clone(&forest),
        poi_client: runtime.public_client(),
        private_poi: &private,
        poi_runtime: &runtime,
        active_list_keys: &lists,
        wallet_utxos: &wallet,
        force_retry: false,
    };
    let report = materialize_retained_sender(request()).await;
    let recovered =
        build_output_poi_recovery_chunk_from_public_cache(PublicTxidRecoveryBuildRequest {
            request: &request(),
            candidate: change,
            source_tx_hash: change.utxo.source.tx_hash,
            output_commitment: change.utxo.poi.commitment,
            wallet_nullifiers: &WalletNullifierIndex::new(&wallet, &cfg.scan_keys),
            required_poi_list_keys: &lists,
            spending_public_key: cfg.spending_public_key.unwrap(),
            candidate_started: Instant::now(),
        })
        .await
        .expect("reconstruct without calldata or source block");
    assert_eq!(
        recovered.chunk.outputs[0].commitment(),
        group.outputs[0].note.commitment()
    );
    report
}

#[tokio::test]
async fn paused_payment_preserves_recipient_note_for_change_recovery_after_restart() {
    let root_dir = temp_db_root();
    let open = || {
        Arc::new(
            DbStore::open(DbConfig {
                root_dir: root_dir.clone(),
            })
            .expect("open db"),
        )
    };
    let (mut group, change) = payment_with_change();
    let (forest, root) = input_forest(&group);
    let wallet = vec![group.input.clone(), change.clone()];
    let lists = default_active_poi_list_keys();
    let runtime = test_artifact_poi_runtime();
    group.cfg.proof_maintenance = false;
    {
        let db = open();
        let plane = recipient_valid_plane(&db, &group).await;
        saved_poi_migration_tests::seed_migration_public_rows(
            &plane,
            &group,
            "ppoi_3x3_external_previous.json",
            root,
            false,
        )
        .await;
        save_candidate(&db, &group.candidate);
        let mut handle = test_wallet_handle(wallet.clone());
        handle.cache_key = group.cfg.cache_key.clone();
        check_passive_senders(
            &db,
            &group.cfg,
            &handle,
            &plane,
            &lists,
            &runtime,
            BeforeRetirement::Unchanged,
        )
        .await;
        plane.shutdown().await;
    }

    group.cfg.proof_maintenance = true;
    let db = open();
    let plane = recipient_valid_plane(&db, &group).await;
    let status = wallet_ppoi_workflow_status_for_test(&db, &group.cfg, &lists, 0);
    assert_eq!(
        status.awaiting_recovery, 0,
        "valid recipient counted again after restart"
    );
    recover_change(&db, &plane, &group, &change, forest, wallet).await;
    plane.shutdown().await;
    drop((plane, db));
    fs::remove_dir_all(root_dir).expect("remove temp db dir");
}

fn save_candidate(db: &DbStore, candidate: &SenderTransactionCandidate) {
    db.put_opaque_wallet_private_row(
        &candidate.namespace(),
        WalletPrivateRecordKind::SenderTransactionCandidate,
        &OpaqueWalletPrivateRow {
            row_id: candidate.row_identity(),
            payload: candidate.encode().unwrap(),
        },
    )
    .expect("save scanned candidate");
}

/// Persist the state after the fee was handed off and the separate unshield submitted.
/// Only the fee has a pending context. Its sibling change has no saved proof or calldata.
async fn seed_handed_off_fee(
    db: &DbStore,
    group: &mut MigrationGroup,
    root: U256,
    obsolete_proof: bool,
) -> (WalletUtxo, FixedBytes<32>) {
    let source = &group.candidate.source;
    let keys = &group.cfg.scan_keys;
    let token = Address::from([0x92; 20]);
    let amount = U256::from(20);
    let mut spend = WalletUtxo::new(Utxo::new(
        Note::new_change(keys.master_public_key, token, amount, [0x94; 16]),
        1,
        1,
        super::source(1),
        UtxoCommitmentKind::Transact,
    ));
    spend.spent = Some(source.clone());
    group
        .candidate
        .wallet_spends
        .push(SenderTransactionCandidateSpend {
            tree: spend.utxo.tree,
            position: spend.utxo.position,
            commitment: spend.utxo.poi.commitment,
        });
    let fee = IndexedRailgunTransaction {
        id: "fee".into(),
        block_number: U64::from(source.block_number),
        block_timestamp: U64::from(source.block_timestamp),
        transaction_hash: source.tx_hash,
        merkle_root: FixedBytes::from(root.to_be_bytes::<32>()),
        nullifiers: vec![group.input.utxo.nullifier(keys.nullifying_key)],
        commitments: group
            .outputs
            .iter()
            .map(|output| output.note.commitment())
            .collect(),
        bound_params_hash: U256::from(1),
        has_unshield: false,
        unshield_token: None,
        unshield_to_address: None,
        unshield_value: None,
        utxo_tree_in: U64::from(group.input.utxo.tree),
        utxo_tree_out: U64::from(group.outputs[0].tree),
        utxo_batch_start_position_out: U64::from(group.outputs[0].position),
    };
    let unshield = IndexedRailgunTransaction {
        id: "unshield".into(),
        has_unshield: true,
        utxo_tree_in: U64::from(spend.utxo.tree),
        nullifiers: vec![spend.utxo.nullifier(keys.nullifying_key)],
        commitments: vec![
            Note::new_unshield(Address::from([0x93; 20]), token, amount).commitment(),
        ],
        utxo_batch_start_position_out: U64::from(group.outputs[1].position + 1),
        ..fee.clone()
    };
    let txid = FixedBytes::from(unshield.railgun_txid().to_be_bytes::<32>());
    group.candidate.unshield = Some(SenderTransactionCandidateUnshield {
        railgun_txids: vec![txid],
        outputs_handed_off: true,
    });
    save_candidate(db, &group.candidate);
    save_fee_context(db, group, &fee, obsolete_proof);
    seed_txid_artifact(db, &group.cfg, vec![fee, unshield]).await;
    (spend, txid)
}

fn save_fee_context(
    db: &DbStore,
    group: &MigrationGroup,
    fee: &IndexedRailgunTransaction,
    obsolete_proof: bool,
) {
    let mut pending = group.pending[0].clone();
    pending.required_poi_list_keys = default_active_poi_list_keys();
    pending.railgun_txid = fee.railgun_txid();
    // A stand-in for the saved fee proof. This exercises note reconstruction,
    // not proof verification or submission.
    pending.pre_transaction_pois_per_txid_leaf_per_list = BTreeMap::from([(
        pending.required_poi_list_keys[0],
        BTreeMap::from([(
            FixedBytes::from(fee.txid_leaf_hash().to_be_bytes::<32>()),
            current_poi_fixture("ppoi_3x3_two_outputs").pre_tx_poi,
        )]),
    )]);
    if obsolete_proof {
        pending = previous_key_pending_context(&pending);
    }
    db.put_pending_output_poi_context(&pending).unwrap();
}

async fn validate_fee_batch(plane: &ChainPublicDataPlane, cfg: &WalletConfig) {
    plane
        .sync_txid_public_cache(PublicTxidSyncRequest {
            key: DataPlanePublicTxidCacheKey::new(
                ChainScope {
                    chain_type: ChainType::Evm,
                    chain_id: cfg.chain.chain_id,
                    railgun_contract: cfg.chain.contract,
                },
                DEFAULT_TXID_VERSION,
            ),
            endpoint: None,
            http_client: None,
            latest: DataPlanePublicTxidLatestValidated {
                txid_index: 1,
                merkleroot: None,
            },
            indexed_artifact_source: None,
        })
        .await
        .expect("validate cached fee and unshield rows");
}

async fn fee_batch_plane(
    db: &Arc<DbStore>,
    cfg: &WalletConfig,
    txid: FixedBytes<32>,
    valid: &[FixedBytes<32>],
) -> ChainPublicDataPlane {
    let plane = test_public_data_plane_with_poi_service(db);
    let chain_id = cfg.chain.chain_id;
    validate_fee_batch(&plane, cfg).await;
    for key in default_active_poi_list_keys() {
        let mut cache = unshield_submission::ready_poi_cache(chain_id, key, valid);
        cache
            .apply_verified_artifact_events(&[poi::artifacts::SnapshotEvent {
                event_index: cache.progress().next_event_index,
                blinded_commitment: txid.0,
                signature: [0; 64],
                event_type: PoiEventType::Unshield,
            }])
            .unwrap();
        cache.accept_current_roots();
        seed_data_plane_poi_cache(&plane, chain_id, key, cache).await;
    }
    plane
}

#[tokio::test]
async fn paused_handed_off_fee_preserves_change_after_unshield_validation() {
    check_fee_recovery_after_restart(false).await;
}

#[tokio::test]
async fn paused_valid_change_preserves_fee_for_proof_replacement_after_restart() {
    check_fee_recovery_after_restart(true).await;
}

async fn check_fee_recovery_after_restart(change_valid: bool) {
    let root_dir = temp_db_root();
    let open = || {
        Arc::new(
            DbStore::open(DbConfig {
                root_dir: root_dir.clone(),
            })
            .unwrap(),
        )
    };
    let (mut group, change) = payment_with_change();
    let (forest, root) = input_forest(&group);
    let (spend, txid) = seed_handed_off_fee(&open(), &mut group, root, change_valid).await;
    group.cfg.proof_maintenance = false;
    let db = open();
    let lists = default_active_poi_list_keys();
    let mut valid = vec![
        group.input.utxo.poi.blinded_commitment,
        spend.utxo.poi.blinded_commitment,
    ];
    if change_valid {
        valid.push(change.utxo.poi.blinded_commitment);
    }
    let plane = fee_batch_plane(&db, &group.cfg, txid, &valid).await;
    let wallet = vec![group.input.clone(), spend, change.clone()];
    let mut handle = test_wallet_handle(wallet.clone());
    handle.cache_key = group.cfg.cache_key.clone();
    check_passive_senders(
        &db,
        &group.cfg,
        &handle,
        &plane,
        &lists,
        &test_artifact_poi_runtime(),
        BeforeRetirement::Unchanged,
    )
    .await;
    assert_eq!(
        handle.observation().ppoi_workflow_status().unchecked,
        1,
        "only the fee is pending"
    );
    plane.shutdown().await;
    drop((plane, db));

    group.cfg.proof_maintenance = true;
    let db = open();
    let plane = fee_batch_plane(&db, &group.cfg, txid, &valid).await;
    let report = recover_change(&db, &plane, &group, &change, forest, wallet).await;
    if change_valid {
        // With no prover configured, only the replacement fee proof should retry.
        assert_eq!(report.retrying, 1);
        assert_eq!(report.covered_by_pending_contexts, 0);
    } else {
        assert_eq!(
            report.covered_by_pending_contexts, 1,
            "reuse the saved fee proof"
        );
    }
    plane.shutdown().await;
    drop((plane, db));
    fs::remove_dir_all(root_dir).unwrap();
}
