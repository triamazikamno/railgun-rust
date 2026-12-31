use super::*;

/// Seeds a verified TXID artifact bound containing only `txid_transactions`.
async fn seed_txid_artifact(
    db: &DbStore,
    cfg: &WalletConfig,
    txid_transactions: Vec<IndexedRailgunTransaction>,
) {
    let artifact_leaves = txid_transactions
        .iter()
        .map(IndexedRailgunTransaction::txid_leaf_hash)
        .collect::<Vec<_>>();
    let artifact_root = FixedBytes::from(
        DenseMerkleTree::from_ordered_leaves(artifact_leaves, txid_transactions.len() as u64)
            .root()
            .to_be_bytes::<32>(),
    );
    seed_verified_artifact_bound_for_test(
        db,
        TxidPublicCacheKey {
            chain_type: 0,
            chain_id: cfg.chain.chain_id,
            railgun_contract: cfg.chain.contract,
            txid_version: DEFAULT_TXID_VERSION,
        },
        txid_transactions,
        artifact_root,
    )
    .await
    .expect("persist verified sender artifact bound");
}

mod candidate_retirement;
mod change_recovery;
mod public_cache_txid;
mod reorged_rows;
mod unshield_submission;

#[derive(Clone, Copy)]
enum BeforeRetirement {
    Unchanged,
    AdvanceCorpus,
    ChangeTxidCoverage,
}

/// Run passive reconciliation with the same actor checks as the worker and optionally
/// change public data after the job's final read, before the actor accepts the retirement.
async fn check_passive_senders(
    db: &DbStore,
    cfg: &WalletConfig,
    handle: &WalletHandle,
    plane: &ChainPublicDataPlane,
    active_list_keys: &[FixedBytes<32>],
    runtime: &WalletPoiRuntime,
    before: BeforeRetirement,
) {
    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel(1);
    let client = WalletPrivateApplyClient::new(tx);
    let authority =
        WalletPrivateMutationAuthority::new(handle, 0, &cancel).with_apply_client(&client);
    let status = Arc::new(RecordingPoiStatusClient::default());
    let submitter = Arc::new(RecordingPendingOutputPoiSubmitter::default());
    let private_poi = WalletPrivatePoiClients::for_test(
        authority.remote_authority(),
        status.clone(),
        submitter.clone(),
    );
    let run = OutputPoiRecoveryRun {
        authority: &authority,
        db,
        cache_store: db,
        cfg,
        public_data_plane: plane,
        http_client: None,
        indexed_artifact_source: None,
        poi_runtime: runtime,
        forest: &Arc::new(RwLock::new(MerkleForest::new())),
        utxos: &handle.utxos,
        client: runtime.public_client(),
        private_poi: &private_poi,
        active_list_keys,
        force_retry: true,
        unshield_attempts: &SenderUnshieldAttempts::default(),
    };
    let mut stale_skipped = false;
    let actor = async {
        let mut next = before;
        while let Some(request) = rx.recv().await {
            stale_skipped = apply_passive_retirement(&run, handle, &cancel, request, next).await;
            next = BeforeRetirement::Unchanged;
        }
    };
    tokio::select! {
        result = run.retire_locally_valid_senders() => result.expect("check local evidence"),
        () = actor => unreachable!("apply client is still open"),
    }
    assert_eq!(
        stale_skipped,
        matches!(before, BeforeRetirement::AdvanceCorpus)
    );
    assert_eq!(
        status.calls(),
        [] as [(Vec<FixedBytes<32>>, Vec<BlindedCommitmentData>); 0]
    );
    assert_eq!(submitter.calls(), [] as [(FixedBytes<32>, u64, u64); 0]);
}

async fn apply_passive_retirement(
    run: &OutputPoiRecoveryRun<'_>,
    handle: &WalletHandle,
    cancel: &CancellationToken,
    request: WalletPrivateApplyRequest,
    before: BeforeRetirement,
) -> bool {
    if matches!(before, BeforeRetirement::ChangeTxidCoverage) {
        crate::txid_cache::change_txid_coverage_for_test(
            run.db,
            TxidPublicCacheKey {
                chain_type: 0,
                chain_id: run.cfg.chain.chain_id,
                railgun_contract: run.cfg.chain.contract,
                txid_version: DEFAULT_TXID_VERSION,
            },
        )
        .await;
        crate::txid_cache::TRACKED_PAGE_READS
            .lock()
            .expect("page counters")
            .insert(run.db.root_dir().to_owned(), 0);
    }
    if matches!(before, BeforeRetirement::AdvanceCorpus) {
        let corpus = run
            .public_data_plane
            .ensure_poi_corpus(PublicPoiCorpusKey::wallet_default(run.cfg.chain.chain_id))
            .await
            .expect("local corpus");
        let caches = corpus.local_caches();
        let _guard = caches.revision_write_fence().await;
        caches.publish_committed_revision(false);
    }
    let result = apply_owned_poi_private_delta_on_actor_with_active_lists(
        handle,
        cancel,
        request.reset_generation,
        run.db,
        run.cache_store,
        run.cfg,
        run.active_list_keys,
        request.delta,
    )
    .await;
    let stale = matches!(
        result,
        Ok(PoiPrivateApplyOutcome::SkippedStaleCorpusRevision)
    );
    request.reply.send(result).expect("reply to passive check");
    stale
}
