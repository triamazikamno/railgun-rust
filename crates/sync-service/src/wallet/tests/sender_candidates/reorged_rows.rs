use super::unshield_submission::ready_poi_cache;
use super::*;

#[tokio::test]
async fn forced_scan_refreshes_rows_moved_by_a_reorg_once_per_scan() {
    let sends = reorged_sends().await;
    let validated = serde_json::json!({
        "validatedTxidIndex": 2,
        "validatedMerkleroot": hex::encode_prefixed(sends.corrected_root),
    });
    // One response per expected request and a spare one, so the mock can record too many requests.
    let node = spawn_poi_rpc_sequence(vec![validated; 3]).await;
    let refreshes = || {
        std::iter::from_fn(|| node.requests.try_recv().ok())
            .map(|request| request["method"].clone())
            .collect::<Vec<_>>()
    };
    let unreachable_node = Url::parse("http://127.0.0.1:1").expect("unreachable node URL");
    let both = &sends.candidates[..];
    let full_unshield = &sends.candidates[1..];

    // Only the partial unshield contradicts its row.
    let report = sends.scan(both, &node.url, false).await;
    assert_eq!(report.needs_attention, 1, "normal scan: {report:?}");
    assert_eq!(refreshes(), [] as [serde_json::Value; 0]);

    let report = sends.scan(both, &unreachable_node, true).await;
    assert_eq!(report.needs_attention, 1, "failed refresh: {report:?}");

    // The full unshield refreshes although its old row shows no mismatch.
    sends.scan(full_unshield, &node.url, true).await;
    assert_eq!(refreshes(), ["ppoi_validated_txid"]);
    assert_eq!(sends.cached_rows(0), [(1, 5)]);
    assert_eq!(sends.cached_rows(1), [(2, 7)]);

    let report = sends.scan(both, &node.url, true).await;
    assert_eq!(report.needs_attention, 0, "forced scan: {report:?}");
    assert_eq!(refreshes(), ["ppoi_validated_txid"]);

    let ReorgedSends { root_dir, db, .. } = sends;
    drop(db);
    fs::remove_dir_all(root_dir).expect("remove temp db dir");
}

/// Two sent transactions whose cached public TXID rows are out of date, because a reorg inserted
/// another transaction before them. The candidates have the new output positions, and the Squid
/// endpoint in `cfg` serves the corrected rows.
struct ReorgedSends {
    root_dir: PathBuf,
    db: Arc<DbStore>,
    cfg: WalletConfig,
    list_key: FixedBytes<32>,
    cache_key: DataPlanePublicTxidCacheKey,
    public_data_plane: ChainPublicDataPlane,
    handle: TestWalletHandle,
    wallet_utxos: Vec<WalletUtxo>,
    /// A partial unshield with one private output, then a full unshield.
    candidates: Vec<SenderTransactionCandidate>,
    /// The TXID root of the three corrected rows.
    corrected_root: FixedBytes<32>,
}

impl ReorgedSends {
    /// Scan `candidates` with the PPOI node at `node_url`. They are not in `db` and there is no
    /// prover, so a qualified candidate changes nothing.
    async fn scan(
        &self,
        candidates: &[SenderTransactionCandidate],
        node_url: &Url,
        force_retry: bool,
    ) -> crate::wallet::SenderCandidateRecoveryReport {
        let cancel = CancellationToken::new();
        let authority = WalletPrivateMutationAuthority::new(&self.handle, 0, &cancel);
        let private_poi = WalletPrivatePoiClients::for_status(
            authority.remote_authority(),
            Arc::new(RecordingPoiStatusClient::default()),
        );
        let runtime = test_artifact_poi_runtime_with_fallback(node_url.clone());
        Box::pin(materialize_sender_transaction_candidates(
            SenderCandidateRecoveryRequest {
                replacement_outputs: BTreeSet::new(),
                output_recovery: OutputPoiRecoveryRequest {
                    authority: &authority,
                    db: self.db.as_ref(),
                    cache_store: self.db.as_ref(),
                    cfg: &self.cfg,
                    public_data_plane: &self.public_data_plane,
                    http_client: None,
                    indexed_artifact_source: None,
                    forest: Arc::new(MerkleForest::new()),
                    poi_client: runtime.public_client(),
                    private_poi: &private_poi,
                    poi_runtime: &runtime,
                    active_list_keys: &[self.list_key],
                    wallet_utxos: &self.wallet_utxos,
                    force_retry,
                },
                candidates: candidates.to_vec(),
                unshield_attempts: &SenderUnshieldAttempts::default(),
            },
        ))
        .await
    }

    /// The TXID index and output start position of each cached row of a candidate.
    fn cached_rows(&self, candidate: usize) -> Vec<(u64, u64)> {
        let (rows, _) = self
            .public_data_plane
            .txid_transactions_for_outer_hash_with_authority(
                &self.cache_key,
                self.candidates[candidate].source.tx_hash,
            )
            .expect("load cached TXID rows");
        rows.iter()
            .map(|row| {
                (
                    row.txid_index,
                    row.transaction.utxo_batch_start_position_out,
                )
            })
            .collect()
    }
}

async fn reorged_sends() -> ReorgedSends {
    let mut cfg = wallet_config(U256::ZERO);
    let spent_input = |position: u64, spend: u8| WalletUtxo {
        spent: Some(source(spend)),
        ..test_wallet_utxo(position)
    };
    let wallet_utxos = vec![spent_input(1, 0x42), spent_input(2, 0x43)];
    let candidates = candidates_after_reorg(&cfg.cache_key, &wallet_utxos);
    let private_output = U256::from_be_bytes(candidates[0].outputs[0].commitment.0);
    let (stale_rows, corrected_rows) = rows_around_reorg(&wallet_utxos, private_output);
    let leaves = corrected_rows
        .iter()
        .map(IndexedRailgunTransaction::txid_leaf_hash);
    let corrected_root = FixedBytes::from(
        DenseMerkleTree::from_ordered_leaves(leaves, corrected_rows.len() as u64)
            .root()
            .to_be_bytes::<32>(),
    );
    cfg.quick_sync_endpoint = Some(spawn_squid(&corrected_rows).await);

    let root_dir = temp_db_root();
    let db = Arc::new(
        DbStore::open(DbConfig {
            root_dir: root_dir.clone(),
        })
        .expect("open db"),
    );
    let list_key = FixedBytes::from([0x41; 32]);
    let public_data_plane = test_public_data_plane_with_poi_service(&db);
    let unrelated = FixedBytes::from([0x99; 32]);
    let poi_cache = ready_poi_cache(cfg.chain.chain_id, list_key, &[unrelated]);
    seed_data_plane_poi_cache(&public_data_plane, cfg.chain.chain_id, list_key, poi_cache).await;
    let stale_endpoint = spawn_squid(&stale_rows).await;
    let cache_key = DataPlanePublicTxidCacheKey::new(
        ChainScope {
            chain_type: ChainType::Evm,
            chain_id: cfg.chain.chain_id,
            railgun_contract: cfg.chain.contract,
        },
        DEFAULT_TXID_VERSION,
    );
    public_data_plane
        .sync_txid_public_cache(PublicTxidSyncRequest {
            key: cache_key.clone(),
            endpoint: Some(&stale_endpoint),
            http_client: None,
            latest: DataPlanePublicTxidLatestValidated {
                txid_index: 1,
                merkleroot: None,
            },
            indexed_artifact_source: None,
        })
        .await
        .expect("seed the TXID rows from before the reorg");

    let mut handle = test_wallet_handle(wallet_utxos.clone());
    handle.cache_key = cfg.cache_key.clone();
    ReorgedSends {
        root_dir,
        db,
        cfg,
        list_key,
        cache_key,
        public_data_plane,
        handle,
        wallet_utxos,
        candidates,
        corrected_root,
    }
}

/// The candidates of the partial and the full unshield, at their output positions after the reorg.
fn candidates_after_reorg(
    wallet_id: &WalletCacheKey,
    wallet_utxos: &[WalletUtxo],
) -> Vec<SenderTransactionCandidate> {
    let mut candidates = wallet_utxos
        .iter()
        .map(|input| {
            let spend = input.spent.clone().expect("spent input");
            sender_candidate_for_spent_input(wallet_id.clone(), input, spend)
        })
        .collect::<Vec<_>>();
    candidates[0].outputs[0].position = 5;
    candidates[1].outputs.clear();
    candidates
}

/// The TXID rows from before and after the reorg. The inserted transaction takes output position 4
/// and moves the partial unshield to 5 and the full unshield to 7.
fn rows_around_reorg(
    wallet_utxos: &[WalletUtxo],
    private_output: U256,
) -> (
    [IndexedRailgunTransaction; 2],
    [IndexedRailgunTransaction; 3],
) {
    let unshield = U256::from(5);
    let partial = |output_start| {
        unshield_row(
            &wallet_utxos[0],
            vec![private_output, unshield],
            output_start,
        )
    };
    let full = |output_start| unshield_row(&wallet_utxos[1], vec![unshield], output_start);
    let inserted = IndexedRailgunTransaction {
        transaction_hash: FixedBytes::from([0x99; 32]),
        nullifiers: vec![U256::from(0xaa)],
        commitments: vec![U256::from(0xbb)],
        has_unshield: false,
        ..partial(4)
    };
    ([partial(4), full(6)], [inserted, partial(5), full(7)])
}

/// The public TXID row of the transaction that spent `input`. Its last commitment is an unshield.
fn unshield_row(
    input: &WalletUtxo,
    commitments: Vec<U256>,
    output_start: u64,
) -> IndexedRailgunTransaction {
    let spend = input.spent.as_ref().expect("spent input");
    IndexedRailgunTransaction {
        id: hex::encode_prefixed(spend.tx_hash),
        block_number: U64::from(spend.block_number),
        block_timestamp: U64::from(spend.block_timestamp),
        transaction_hash: spend.tx_hash,
        merkle_root: FixedBytes::from([0x22; 32]),
        nullifiers: vec![input.utxo.nullifier(U256::ZERO)],
        commitments,
        bound_params_hash: U256::from(2),
        has_unshield: true,
        unshield_token: None,
        unshield_to_address: None,
        unshield_value: None,
        utxo_tree_in: U64::from(input.utxo.tree),
        utxo_tree_out: U64::from(3),
        utxo_batch_start_position_out: U64::from(output_start),
    }
}

/// A mock Squid that answers every request with `rows`.
async fn spawn_squid(rows: &[IndexedRailgunTransaction]) -> Url {
    let body = serde_json::json!({ "data": { "transactions": rows } }).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock Squid");
    let url = Url::parse(&format!(
        "http://{}",
        listener.local_addr().expect("local addr")
    ))
    .expect("mock Squid URL");
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.expect("accept request");
            let mut bytes = Vec::new();
            while http_body_bounds(&bytes).is_none() {
                let read = socket.read_buf(&mut bytes).await.expect("read request");
                assert!(read > 0, "mock Squid connection closed before request body");
            }
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        }
    });
    url
}
