use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

use alloy_primitives::{Address, FixedBytes, hex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod amount_statistics;
mod signed_manifest;
mod site_lists;

pub use amount_statistics::*;
pub use site_lists::*;

pub const INDEXED_ARTIFACT_MANIFEST_FORMAT_VERSION: u16 = 1;
pub const INDEXED_ARTIFACT_CATALOG_FORMAT_VERSION: u16 = 1;
pub const INDEXED_ARTIFACT_CHUNK_FORMAT_VERSION: u16 = 2;
pub const INDEXED_ARTIFACT_MAX_COMPRESSED_CHUNK_BYTES: u64 = 32 * 1024 * 1024;
pub const INDEXED_ARTIFACT_MAX_DECODED_ENVELOPE_BYTES: u64 = 64 * 1024 * 1024;
pub const INDEXED_ARTIFACT_WALLET_SCAN_MAX_DECODED_ENVELOPE_BYTES: u64 = 64 * 1024 * 1024;
pub const INDEXED_ARTIFACT_PUBLIC_TXID_MAX_DECODED_ENVELOPE_BYTES: u64 = 32 * 1024 * 1024;
pub const INDEXED_ARTIFACT_COMMITMENTS_MAX_DECODED_ENVELOPE_BYTES: u64 = 8 * 1024 * 1024;
pub const INDEXED_ARTIFACT_MERKLE_CHECKPOINT_MAX_DECODED_ENVELOPE_BYTES: u64 = 4 * 1024 * 1024;

pub const CHUNK_FORMAT_VERSION: u16 = INDEXED_ARTIFACT_CHUNK_FORMAT_VERSION;
pub const TARGET_COMPRESSED_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
pub const SOFT_MIN_COMPRESSED_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const SOFT_MAX_COMPRESSED_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_COMPRESSED_CHUNK_BYTES: u64 = INDEXED_ARTIFACT_MAX_COMPRESSED_CHUNK_BYTES;

pub const INDEXED_ARTIFACT_CHUNK_MAGIC: &[u8; 8] = b"RGIDXCH\0";
const ZSTD_LEVEL: i32 = 3;
const ZSTD_WINDOW_LOG_MAX: u32 = 25;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArtifactManifest {
    pub format_version: u16,
    pub issued_at_ms: u64,
    pub sequence: u64,
    pub publisher: PublisherIdentity,
    pub chains: Vec<IndexedArtifactChainEntry>,
    pub publisher_signature: Option<FixedBytes<64>>,
}

impl IndexedArtifactManifest {
    #[must_use]
    pub const fn new(
        issued_at_ms: u64,
        sequence: u64,
        publisher: PublisherIdentity,
        chains: Vec<IndexedArtifactChainEntry>,
    ) -> Self {
        Self {
            format_version: INDEXED_ARTIFACT_MANIFEST_FORMAT_VERSION,
            issued_at_ms,
            sequence,
            publisher,
            chains,
            publisher_signature: None,
        }
    }

    pub fn deterministic_body_bytes(&self) -> Result<Vec<u8>, IndexedArtifactError> {
        let mut chains = self.chains.clone();
        for chain in &mut chains {
            chain.latest_indexed.sort_by(cmp_latest_indexed_height);
            chain.catalogs.sort_by(cmp_descriptor);
        }
        chains.sort_by(cmp_chain_entry);

        let body = IndexedArtifactManifestBody {
            format_version: self.format_version,
            issued_at_ms: self.issued_at_ms,
            sequence: self.sequence,
            publisher: &self.publisher,
            chains,
        };
        serde_json::to_vec(&body).map_err(IndexedArtifactError::Json)
    }

    pub fn sign_manifest(&mut self, signing_key: &SigningKey) -> Result<(), IndexedArtifactError> {
        self.publisher =
            PublisherIdentity::ed25519(FixedBytes::from(signing_key.verifying_key().to_bytes()));
        let body_bytes = self.deterministic_body_bytes()?;
        self.publisher_signature = Some(FixedBytes::from(signing_key.sign(&body_bytes).to_bytes()));
        Ok(())
    }

    pub fn verify_signature(&self) -> Result<(), IndexedArtifactError> {
        match self.publisher.key_algorithm {
            PublisherKeyAlgorithm::Ed25519 => {
                self.verify_signature_with_key(&self.publisher.public_key.0)
            }
        }
    }

    pub fn verify_trusted_signature(
        &self,
        trusted_publisher_pubkey: &[u8; 32],
    ) -> Result<(), IndexedArtifactError> {
        if self.publisher.public_key.as_slice() != trusted_publisher_pubkey.as_slice() {
            return Err(IndexedArtifactError::PublisherKeyMismatch {
                expected: hex::encode_prefixed(trusted_publisher_pubkey),
                actual: hex::encode_prefixed(self.publisher.public_key.as_slice()),
            });
        }

        self.verify_signature_with_key(trusted_publisher_pubkey)
    }

    fn verify_signature_with_key(
        &self,
        pubkey_bytes: &[u8; 32],
    ) -> Result<(), IndexedArtifactError> {
        let signature_bytes = self
            .publisher_signature
            .as_ref()
            .ok_or(IndexedArtifactError::MissingPublisherSignature)?;
        let verifying_key =
            VerifyingKey::from_bytes(pubkey_bytes).map_err(IndexedArtifactError::PublicKey)?;
        let signature = Signature::from_bytes(&signature_bytes.0);
        verifying_key
            .verify(&self.deterministic_body_bytes()?, &signature)
            .map_err(IndexedArtifactError::Signature)
    }
}

#[derive(Serialize)]
struct IndexedArtifactManifestBody<'a> {
    format_version: u16,
    issued_at_ms: u64,
    sequence: u64,
    publisher: &'a PublisherIdentity,
    chains: Vec<IndexedArtifactChainEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherIdentity {
    pub key_algorithm: PublisherKeyAlgorithm,
    pub public_key: FixedBytes<32>,
}

impl PublisherIdentity {
    #[must_use]
    pub const fn ed25519(public_key: FixedBytes<32>) -> Self {
        Self {
            key_algorithm: PublisherKeyAlgorithm::Ed25519,
            public_key,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublisherKeyAlgorithm {
    Ed25519,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArtifactChainEntry {
    pub scope: ChainScope,
    pub latest_indexed: Vec<LatestIndexedHeight>,
    pub catalogs: Vec<IndexedArtifactDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainScope {
    pub chain_type: ChainType,
    pub chain_id: u64,
    pub railgun_contract: Address,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainType {
    Evm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestIndexedHeight {
    pub dataset_kind: IndexedDatasetKind,
    pub block_number: u64,
    pub block_hash: FixedBytes<32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedDatasetKind {
    WalletScan,
    Commitments,
    MerkleCheckpoint,
    PublicTxid,
}

impl IndexedDatasetKind {
    #[must_use]
    pub const fn decoded_envelope_byte_limit(self) -> u64 {
        match self {
            Self::WalletScan => INDEXED_ARTIFACT_WALLET_SCAN_MAX_DECODED_ENVELOPE_BYTES,
            Self::PublicTxid => INDEXED_ARTIFACT_PUBLIC_TXID_MAX_DECODED_ENVELOPE_BYTES,
            Self::Commitments => INDEXED_ARTIFACT_COMMITMENTS_MAX_DECODED_ENVELOPE_BYTES,
            Self::MerkleCheckpoint => INDEXED_ARTIFACT_MERKLE_CHECKPOINT_MAX_DECODED_ENVELOPE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArtifactDescriptor {
    pub dataset_kind: IndexedDatasetKind,
    pub scope: ChainScope,
    pub range: IndexedArtifactRange,
    pub row_count: u64,
    pub cid: String,
    pub sha256: FixedBytes<32>,
    pub byte_size: u64,
    pub encoding_version: u16,
    pub compression: CompressionAlgorithm,
    pub metadata: DatasetDescriptorMetadata,
}

impl IndexedArtifactDescriptor {
    #[must_use]
    pub fn matches(
        &self,
        dataset_kind: IndexedDatasetKind,
        scope: &ChainScope,
        range_kind: IndexedArtifactRangeKind,
    ) -> bool {
        self.dataset_kind == dataset_kind && self.scope == *scope && self.range.kind == range_kind
    }

    #[must_use]
    pub fn matches_range(
        &self,
        dataset_kind: IndexedDatasetKind,
        scope: &ChainScope,
        range_kind: IndexedArtifactRangeKind,
        start: u64,
        end: u64,
    ) -> bool {
        self.matches(dataset_kind, scope, range_kind) && self.range.intersects(start, end)
    }

    #[must_use]
    pub const fn with_inherited_catalog_generation(mut self, catalog: &Self) -> Self {
        self.metadata.catalog_generation = catalog.metadata.catalog_generation;
        self
    }

    #[must_use]
    pub const fn with_decoded_envelope_byte_size(mut self, byte_size: u64) -> Self {
        self.metadata.decoded_envelope_byte_size = Some(byte_size);
        self
    }

    pub fn decoded_envelope_byte_size_charge(&self) -> Result<u64, ChunkError> {
        let maximum = self
            .dataset_kind
            .decoded_envelope_byte_limit()
            .min(INDEXED_ARTIFACT_MAX_DECODED_ENVELOPE_BYTES);
        match self.metadata.decoded_envelope_byte_size {
            Some(actual) if actual > maximum => {
                Err(ChunkError::DecodedEnvelopeTooLarge { actual, maximum })
            }
            Some(actual) => Ok(actual),
            None => Ok(maximum),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArtifactCatalog {
    pub format_version: u16,
    pub dataset_kind: IndexedDatasetKind,
    pub scope: ChainScope,
    pub chunks: Vec<IndexedArtifactDescriptor>,
}

impl IndexedArtifactCatalog {
    #[must_use]
    pub const fn new(
        dataset_kind: IndexedDatasetKind,
        scope: ChainScope,
        chunks: Vec<IndexedArtifactDescriptor>,
    ) -> Self {
        Self {
            format_version: INDEXED_ARTIFACT_CATALOG_FORMAT_VERSION,
            dataset_kind,
            scope,
            chunks,
        }
    }

    pub fn deterministic_body_bytes(&self) -> Result<Vec<u8>, IndexedArtifactError> {
        let mut chunks = self.chunks.clone();
        chunks.sort_by(cmp_descriptor);
        let body = IndexedArtifactCatalogBody {
            format_version: self.format_version,
            dataset_kind: self.dataset_kind,
            scope: &self.scope,
            chunks,
        };
        serde_json::to_vec(&body).map_err(IndexedArtifactError::Json)
    }
}

#[derive(Serialize)]
struct IndexedArtifactCatalogBody<'a> {
    format_version: u16,
    dataset_kind: IndexedDatasetKind,
    scope: &'a ChainScope,
    chunks: Vec<IndexedArtifactDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedArtifactRange {
    pub kind: IndexedArtifactRangeKind,
    pub start: u64,
    pub end: u64,
}

impl IndexedArtifactRange {
    #[must_use]
    pub const fn intersects(&self, start: u64, end: u64) -> bool {
        self.start <= self.end && start <= end && self.start <= end && start <= self.end
    }

    const fn ends_before(&self, next_start: u64) -> bool {
        self.end < next_start
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedArtifactRangeKind {
    Block,
    TxidIndex,
    TreePosition,
    PoiEventIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionAlgorithm {
    None,
    Zstd,
}

impl CompressionAlgorithm {
    const fn sort_key(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Zstd => 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetDescriptorMetadata {
    pub root: Option<FixedBytes<32>>,
    pub checkpoint_block: Option<u64>,
    pub tree_number: Option<u16>,
    pub leaf_count: Option<u64>,
    pub start_block: Option<u64>,
    pub end_block: Option<u64>,
    pub last_indexed_block: Option<u64>,
    #[serde(skip)]
    pub catalog_generation: Option<u64>,
    #[serde(skip)]
    pub stream_partition: Option<String>,
    #[serde(skip)]
    pub stream_complete: bool,
    #[serde(skip)]
    pub chunk_sealed: bool,
    #[serde(skip)]
    pub decoded_envelope_byte_size: Option<u64>,
}

impl DatasetDescriptorMetadata {
    fn cmp_for_descriptor(&self, other: &Self) -> Ordering {
        self.root
            .as_ref()
            .map(FixedBytes::as_slice)
            .cmp(&other.root.as_ref().map(FixedBytes::as_slice))
            .then_with(|| self.checkpoint_block.cmp(&other.checkpoint_block))
            .then_with(|| self.tree_number.cmp(&other.tree_number))
            .then_with(|| self.leaf_count.cmp(&other.leaf_count))
            .then_with(|| self.start_block.cmp(&other.start_block))
            .then_with(|| self.end_block.cmp(&other.end_block))
            .then_with(|| self.last_indexed_block.cmp(&other.last_indexed_block))
            .then_with(|| self.catalog_generation.cmp(&other.catalog_generation))
            .then_with(|| self.stream_partition.cmp(&other.stream_partition))
            .then_with(|| self.stream_complete.cmp(&other.stream_complete))
            .then_with(|| self.chunk_sealed.cmp(&other.chunk_sealed))
            .then_with(|| {
                self.decoded_envelope_byte_size
                    .cmp(&other.decoded_envelope_byte_size)
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexedArtifactStreamPartitionPolicy {
    Ignore,
    Exact(String),
    Unpartitioned,
}

impl IndexedArtifactStreamPartitionPolicy {
    fn matches_descriptor(&self, descriptor: &IndexedArtifactDescriptor) -> bool {
        self.matches_partition(descriptor.stream_partition_for_identity())
    }

    fn matches_partition(&self, partition: Option<&str>) -> bool {
        match self {
            Self::Ignore => true,
            Self::Exact(expected) => partition == Some(expected.as_str()),
            Self::Unpartitioned => partition.is_none(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactStreamPlanRequest {
    pub dataset_kind: IndexedDatasetKind,
    pub scope: ChainScope,
    pub range_kind: IndexedArtifactRangeKind,
    pub start: u64,
    pub end: u64,
    pub partition_policy: IndexedArtifactStreamPartitionPolicy,
}

impl IndexedArtifactStreamPlanRequest {
    #[must_use]
    pub const fn new(
        dataset_kind: IndexedDatasetKind,
        scope: ChainScope,
        range_kind: IndexedArtifactRangeKind,
        start: u64,
        end: u64,
        partition_policy: IndexedArtifactStreamPartitionPolicy,
    ) -> Self {
        Self {
            dataset_kind,
            scope,
            range_kind,
            start,
            end,
            partition_policy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactStreamCatalog {
    pub descriptor: IndexedArtifactDescriptor,
    pub chunks: Vec<IndexedArtifactDescriptor>,
}

impl IndexedArtifactStreamCatalog {
    #[must_use]
    pub const fn new(
        descriptor: IndexedArtifactDescriptor,
        chunks: Vec<IndexedArtifactDescriptor>,
    ) -> Self {
        Self { descriptor, chunks }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactStreamCoverage {
    pub dataset_kind: IndexedDatasetKind,
    pub scope: ChainScope,
    pub range: IndexedArtifactRange,
    pub checkpoint_block: Option<u64>,
    pub catalog_generation: Option<u64>,
    pub stream_partition: Option<String>,
    pub stream_complete: bool,
}

impl From<&IndexedArtifactDescriptor> for IndexedArtifactStreamCoverage {
    fn from(descriptor: &IndexedArtifactDescriptor) -> Self {
        Self {
            dataset_kind: descriptor.dataset_kind,
            scope: descriptor.scope.clone(),
            range: descriptor.range.clone(),
            checkpoint_block: descriptor.metadata.checkpoint_block,
            catalog_generation: descriptor.metadata.catalog_generation,
            stream_partition: descriptor.metadata.stream_partition.clone(),
            stream_complete: descriptor.metadata.stream_complete,
        }
    }
}

impl IndexedArtifactStreamCoverage {
    fn with_range(&self, start: u64, end: u64) -> Option<Self> {
        if start > end {
            return None;
        }
        let checkpoint_block = match self.checkpoint_block {
            Some(checkpoint_block) if checkpoint_block < start => return None,
            Some(checkpoint_block) => Some(checkpoint_block.min(end)),
            None => None,
        };
        let mut coverage = self.clone();
        coverage.range.start = start;
        coverage.range.end = end;
        coverage.checkpoint_block = checkpoint_block;
        Some(coverage)
    }

    fn split_around(&self, start: u64, end: u64) -> Vec<Self> {
        let mut entries = Vec::new();
        if self.range.start < start
            && let Some(left) = self.with_range(self.range.start, start.saturating_sub(1))
        {
            entries.push(left);
        }
        if end < self.range.end
            && let Some(right) = self.with_range(end.saturating_add(1), self.range.end)
        {
            entries.push(right);
        }
        entries
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexedArtifactStreamPlan {
    pub required_current_chunks: Vec<IndexedArtifactPlannedChunk>,
    pub required_current_coverage: Vec<IndexedArtifactStreamCoverage>,
    pub optional_prior_tail_retention: Vec<IndexedArtifactPlannedChunk>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexedArtifactPlannedChunkPlacement {
    CurrentStable,
    CurrentTransient,
    OptionalPriorTail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactPlannedChunk {
    pub descriptor: IndexedArtifactDescriptor,
    pub stream: IndexedArtifactStreamIdentity,
    pub placement: IndexedArtifactPlannedChunkPlacement,
}

impl IndexedArtifactPlannedChunk {
    #[must_use]
    pub const fn descriptor(&self) -> &IndexedArtifactDescriptor {
        &self.descriptor
    }

    #[must_use]
    pub const fn is_stable_current(&self) -> bool {
        matches!(
            self.placement,
            IndexedArtifactPlannedChunkPlacement::CurrentStable
        )
    }
}

impl IndexedArtifactStreamPlan {
    pub fn plan(
        catalogs: &[IndexedArtifactStreamCatalog],
        request: &IndexedArtifactStreamPlanRequest,
    ) -> Result<Self, IndexedArtifactStreamPlanError> {
        Self::plan_with_catalog_descriptor_context(catalogs, &[], request)
    }

    pub fn plan_with_catalog_descriptor_context(
        catalogs: &[IndexedArtifactStreamCatalog],
        catalog_descriptors: &[IndexedArtifactDescriptor],
        request: &IndexedArtifactStreamPlanRequest,
    ) -> Result<Self, IndexedArtifactStreamPlanError> {
        if request.start > request.end {
            return Err(IndexedArtifactStreamPlanError::InvalidRequestRange {
                start: request.start,
                end: request.end,
            });
        }

        let mut streams: BTreeMap<ArtifactStreamKey, StreamPlanInput> = BTreeMap::new();
        for catalog in catalogs.iter().filter(|catalog| {
            catalog
                .descriptor
                .matches(request.dataset_kind, &request.scope, request.range_kind)
        }) {
            let descriptor = &catalog.descriptor;
            if descriptor.range.start > descriptor.range.end {
                return Err(IndexedArtifactStreamPlanError::InvalidDescriptorRange {
                    cid: descriptor.cid.clone(),
                    start: descriptor.range.start,
                    end: descriptor.range.end,
                });
            }
            let generation = descriptor.metadata.catalog_generation.unwrap_or_default();
            if request.partition_policy.matches_descriptor(descriptor) {
                let catalog_stream_key = ArtifactStreamKey::from(descriptor);
                streams
                    .entry(catalog_stream_key.clone())
                    .or_default()
                    .coverage
                    .push(StreamCoverageEntry::new(
                        descriptor,
                        generation,
                        catalog_stream_key,
                        catalog.chunks.is_empty(),
                    ));
            }
            for chunk in catalog.chunks.iter().filter(|chunk| {
                chunk.matches(request.dataset_kind, &request.scope, request.range_kind)
                    && request.partition_policy.matches_descriptor(chunk)
            }) {
                if chunk.range.start > chunk.range.end {
                    return Err(IndexedArtifactStreamPlanError::InvalidDescriptorRange {
                        cid: chunk.cid.clone(),
                        start: chunk.range.start,
                        end: chunk.range.end,
                    });
                }
                let stream_key = ArtifactStreamKey::from(chunk);
                streams
                    .entry(stream_key.clone())
                    .or_default()
                    .entries
                    .push(StreamPlanEntry::new(
                        chunk.clone().with_inherited_catalog_generation(descriptor),
                        generation,
                        stream_key,
                    ));
            }
        }
        for descriptor in catalog_descriptors.iter().filter(|descriptor| {
            descriptor.matches(request.dataset_kind, &request.scope, request.range_kind)
                && request.partition_policy.matches_descriptor(descriptor)
        }) {
            if descriptor.range.start > descriptor.range.end {
                return Err(IndexedArtifactStreamPlanError::InvalidDescriptorRange {
                    cid: descriptor.cid.clone(),
                    start: descriptor.range.start,
                    end: descriptor.range.end,
                });
            }
            let generation = descriptor.metadata.catalog_generation.unwrap_or_default();
            let stream_key = ArtifactStreamKey::from(descriptor);
            streams
                .entry(stream_key)
                .or_default()
                .catalog_boundaries
                .push(StreamCatalogBoundary {
                    generation,
                    start: descriptor.range.start,
                });
        }

        let mut required_current_chunks = Vec::new();
        let mut required_current_coverage = Vec::new();
        let mut optional_prior_tail_retention = Vec::new();
        for (stream_key, input) in streams {
            let stream_plan = ArtifactStreamPlanner::plan(stream_key, input, request)?;
            required_current_chunks.extend(stream_plan.required_current_chunks);
            required_current_coverage.extend(stream_plan.required_current_coverage);
            optional_prior_tail_retention.extend(stream_plan.optional_prior_tail_retention);
        }

        required_current_chunks
            .sort_by(|left, right| cmp_descriptor(&left.descriptor, &right.descriptor));
        required_current_coverage.sort_by(cmp_stream_coverage);
        optional_prior_tail_retention
            .sort_by(|left, right| cmp_descriptor(&left.descriptor, &right.descriptor));
        Ok(Self {
            required_current_chunks,
            required_current_coverage,
            optional_prior_tail_retention,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactStreamIdentity {
    pub dataset_kind: IndexedDatasetKind,
    pub chain_type: ChainType,
    pub chain_id: u64,
    pub railgun_contract: Address,
    pub range_kind: IndexedArtifactRangeKind,
    pub partition: Option<String>,
}

impl From<&IndexedArtifactDescriptor> for IndexedArtifactStreamIdentity {
    fn from(descriptor: &IndexedArtifactDescriptor) -> Self {
        Self {
            dataset_kind: descriptor.dataset_kind,
            chain_type: descriptor.scope.chain_type,
            chain_id: descriptor.scope.chain_id,
            railgun_contract: descriptor.scope.railgun_contract,
            range_kind: descriptor.range.kind,
            partition: descriptor
                .stream_partition_for_identity()
                .map(str::to_string),
        }
    }
}

impl IndexedArtifactStreamIdentity {
    fn validate_generation_ranges(
        &self,
        generation: u64,
        entries: &[StreamPlanEntry],
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        for window in entries.windows(2) {
            let left = &window[0].descriptor;
            let right = &window[1].descriptor;
            if left.range.intersects(right.range.start, right.range.end) {
                return Err(IndexedArtifactStreamPlanError::SameGenerationOverlap {
                    generation,
                    partition: self.partition.clone(),
                    left_start: left.range.start,
                    left_end: left.range.end,
                    right_start: right.range.start,
                    right_end: right.range.end,
                });
            }
        }
        Ok(())
    }

    fn validate_generation_coverage_ranges(
        &self,
        generation: u64,
        entries: &[StreamCoverageEntry],
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        for window in entries.windows(2) {
            let left = &window[0].coverage;
            let right = &window[1].coverage;
            if left.range.intersects(right.range.start, right.range.end) {
                return Err(IndexedArtifactStreamPlanError::SameGenerationOverlap {
                    generation,
                    partition: self.partition.clone(),
                    left_start: left.range.start,
                    left_end: left.range.end,
                    right_start: right.range.start,
                    right_end: right.range.end,
                });
            }
        }
        Ok(())
    }
}

impl Ord for IndexedArtifactStreamIdentity {
    fn cmp(&self, other: &Self) -> Ordering {
        dataset_kind_order(self.dataset_kind)
            .cmp(&dataset_kind_order(other.dataset_kind))
            .then_with(|| {
                chain_type_order(self.chain_type).cmp(&chain_type_order(other.chain_type))
            })
            .then_with(|| self.chain_id.cmp(&other.chain_id))
            .then_with(|| {
                self.railgun_contract
                    .as_slice()
                    .cmp(other.railgun_contract.as_slice())
            })
            .then_with(|| {
                range_kind_order(self.range_kind).cmp(&range_kind_order(other.range_kind))
            })
            .then_with(|| self.partition.cmp(&other.partition))
    }
}

impl PartialOrd for IndexedArtifactStreamIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

type ArtifactStreamKey = IndexedArtifactStreamIdentity;

#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamPlanEntry {
    descriptor: IndexedArtifactDescriptor,
    generation: u64,
    stream_key: ArtifactStreamKey,
    final_in_generation: bool,
}

impl StreamPlanEntry {
    const fn new(
        descriptor: IndexedArtifactDescriptor,
        generation: u64,
        stream_key: ArtifactStreamKey,
    ) -> Self {
        Self {
            descriptor,
            generation,
            stream_key,
            final_in_generation: false,
        }
    }

    fn mark_final(entries: &mut [Self], catalog_boundaries: &[StreamCatalogBoundary]) {
        if let Some(final_entry) = entries.last_mut()
            && !catalog_boundaries
                .iter()
                .any(|boundary| final_entry.descriptor.range.ends_before(boundary.start))
        {
            final_entry.final_in_generation = true;
        }
    }

    fn cmp_for_plan(left: &Self, right: &Self) -> Ordering {
        left.stream_key
            .cmp(&right.stream_key)
            .then_with(|| cmp_range(&left.descriptor.range, &right.descriptor.range))
            .then_with(|| left.generation.cmp(&right.generation))
            .then_with(|| left.descriptor.cid.cmp(&right.descriptor.cid))
    }

    const fn is_replaceable_final(&self) -> bool {
        self.final_in_generation
            && !self.descriptor.metadata.chunk_sealed
            && !self.descriptor.metadata.stream_complete
    }

    const fn is_complete_tail(&self) -> bool {
        self.final_in_generation && self.descriptor.metadata.stream_complete
    }

    const fn is_explicitly_stable(&self) -> bool {
        !self.final_in_generation
            || self.descriptor.metadata.chunk_sealed
            || self.descriptor.metadata.stream_complete
    }

    fn is_currently_replaceable(&self, current: &[Self]) -> bool {
        self.is_replaceable_final() && !self.is_followed_by_current_chunk(current)
    }

    fn is_currently_stable(&self, current: &[Self]) -> bool {
        self.is_explicitly_stable() || self.is_followed_by_current_chunk(current)
    }

    fn is_followed_by_current_chunk(&self, current: &[Self]) -> bool {
        current.iter().any(|other| {
            other.stream_key == self.stream_key
                && self
                    .descriptor
                    .range
                    .ends_before(other.descriptor.range.start)
        })
    }

    fn requested_overlap(
        &self,
        request: &IndexedArtifactStreamPlanRequest,
    ) -> Option<SupersededRequestedRange> {
        if self.descriptor.range.intersects(request.start, request.end) {
            Some(SupersededRequestedRange {
                stream_key: self.stream_key.clone(),
                generation: self.generation,
                start: self.descriptor.range.start.max(request.start),
                end: self.descriptor.range.end.min(request.end),
            })
        } else {
            None
        }
    }

    fn is_retainable_prior_tail(&self, current: &[Self]) -> bool {
        self.is_explicitly_stable()
            || current.iter().any(|other| {
                other.stream_key == self.stream_key
                    && other.generation > self.generation
                    && self
                        .descriptor
                        .range
                        .ends_before(other.descriptor.range.start)
            })
    }

    fn into_planned(
        self,
        placement: IndexedArtifactPlannedChunkPlacement,
    ) -> IndexedArtifactPlannedChunk {
        IndexedArtifactPlannedChunk {
            descriptor: self.descriptor,
            stream: self.stream_key,
            placement,
        }
    }
}

#[derive(Default)]
struct StreamPlanInput {
    entries: Vec<StreamPlanEntry>,
    coverage: Vec<StreamCoverageEntry>,
    catalog_boundaries: Vec<StreamCatalogBoundary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamCatalogBoundary {
    generation: u64,
    start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamCoverageEntry {
    coverage: IndexedArtifactStreamCoverage,
    generation: u64,
    stream_key: ArtifactStreamKey,
    empty_catalog: bool,
}

impl StreamCoverageEntry {
    fn new(
        descriptor: &IndexedArtifactDescriptor,
        generation: u64,
        stream_key: ArtifactStreamKey,
        empty_catalog: bool,
    ) -> Self {
        Self {
            coverage: IndexedArtifactStreamCoverage::from(descriptor),
            generation,
            stream_key,
            empty_catalog,
        }
    }

    fn cmp_for_plan(left: &Self, right: &Self) -> Ordering {
        left.stream_key
            .cmp(&right.stream_key)
            .then_with(|| cmp_range(&left.coverage.range, &right.coverage.range))
            .then_with(|| left.generation.cmp(&right.generation))
            .then_with(|| left.empty_catalog.cmp(&right.empty_catalog))
    }

    fn split_around(&self, start: u64, end: u64) -> Vec<Self> {
        self.coverage
            .split_around(start, end)
            .into_iter()
            .map(|coverage| Self {
                coverage,
                generation: self.generation,
                stream_key: self.stream_key.clone(),
                empty_catalog: self.empty_catalog,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SupersededRequestedRange {
    stream_key: ArtifactStreamKey,
    generation: u64,
    start: u64,
    end: u64,
}

impl SupersededRequestedRange {
    fn is_covered_by(&self, entries: &[StreamPlanEntry], coverage: &[StreamCoverageEntry]) -> bool {
        let mut ranges = entries
            .iter()
            .filter(|entry| entry.stream_key == self.stream_key)
            .map(|entry| (entry.descriptor.range.start, entry.descriptor.range.end))
            .chain(
                coverage
                    .iter()
                    .filter(|entry| {
                        entry.stream_key == self.stream_key && entry.generation > self.generation
                    })
                    .map(|entry| (entry.coverage.range.start, entry.coverage.range.end)),
            )
            .filter(|(start, end)| *start <= self.end && self.start <= *end)
            .collect::<Vec<_>>();
        ranges.sort_unstable();

        let mut cursor = self.start;
        for (start, end) in ranges {
            if start > cursor {
                return false;
            }
            if end >= self.end {
                return true;
            }
            cursor = end.saturating_add(1);
        }
        false
    }
}

struct ArtifactStreamPlanner<'a> {
    request: &'a IndexedArtifactStreamPlanRequest,
    stream_key: ArtifactStreamKey,
    current: Vec<StreamPlanEntry>,
    current_coverage: Vec<StreamCoverageEntry>,
    complete_tail_end: Option<u64>,
    complete_coverage_ranges: Vec<(u64, u64)>,
    superseded_requested_ranges: Vec<SupersededRequestedRange>,
}

impl<'a> ArtifactStreamPlanner<'a> {
    fn plan(
        stream_key: ArtifactStreamKey,
        input: StreamPlanInput,
        request: &'a IndexedArtifactStreamPlanRequest,
    ) -> Result<IndexedArtifactStreamPlan, IndexedArtifactStreamPlanError> {
        let mut planner = Self {
            request,
            stream_key,
            current: Vec::new(),
            current_coverage: Vec::new(),
            complete_tail_end: None,
            complete_coverage_ranges: Vec::new(),
            superseded_requested_ranges: Vec::new(),
        };

        let mut by_generation: BTreeMap<u64, Vec<StreamPlanEntry>> = BTreeMap::new();
        for entry in input.entries {
            by_generation
                .entry(entry.generation)
                .or_default()
                .push(entry);
        }
        let mut coverage_by_generation: BTreeMap<u64, Vec<StreamCoverageEntry>> = BTreeMap::new();
        for coverage in input.coverage {
            coverage_by_generation
                .entry(coverage.generation)
                .or_default()
                .push(coverage);
        }
        for generation in coverage_by_generation.keys() {
            by_generation.entry(*generation).or_default();
        }
        let mut boundaries_by_generation: BTreeMap<u64, Vec<StreamCatalogBoundary>> =
            BTreeMap::new();
        for boundary in input.catalog_boundaries {
            boundaries_by_generation
                .entry(boundary.generation)
                .or_default()
                .push(boundary);
        }

        for (generation, mut generation_entries) in by_generation {
            let mut generation_coverage = coverage_by_generation
                .remove(&generation)
                .unwrap_or_default();
            generation_entries
                .sort_by(|left, right| cmp_descriptor(&left.descriptor, &right.descriptor));
            generation_coverage.sort_by(StreamCoverageEntry::cmp_for_plan);
            planner
                .stream_key
                .validate_generation_ranges(generation, &generation_entries)?;
            planner
                .stream_key
                .validate_generation_coverage_ranges(generation, &generation_coverage)?;
            let generation_boundaries = boundaries_by_generation
                .get(&generation)
                .map_or(&[][..], Vec::as_slice);
            StreamPlanEntry::mark_final(&mut generation_entries, generation_boundaries);

            for entry in generation_entries {
                planner.apply_entry(entry)?;
            }
            for coverage in generation_coverage {
                planner.apply_coverage(coverage)?;
            }
        }

        planner.finish()
    }

    fn apply_coverage(
        &mut self,
        coverage: StreamCoverageEntry,
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        self.reject_if_extends_complete_tail(coverage.coverage.range.end)?;
        if let Some(complete_tail) = self
            .current
            .iter()
            .find(|current| current.is_complete_tail())
            && coverage.coverage.range.end > complete_tail.descriptor.range.end
        {
            return Err(IndexedArtifactStreamPlanError::StreamCompleteExtended {
                complete_end: complete_tail.descriptor.range.end,
                attempted_end: coverage.coverage.range.end,
            });
        }

        let mut remove_indexes = Vec::new();
        for (index, existing) in self.current.iter().enumerate() {
            if !existing
                .descriptor
                .range
                .intersects(coverage.coverage.range.start, coverage.coverage.range.end)
            {
                continue;
            }

            if existing.is_currently_replaceable(&self.current)
                && coverage.generation > existing.generation
            {
                if let Some(superseded) = existing.requested_overlap(self.request) {
                    self.superseded_requested_ranges.push(superseded);
                }
                remove_indexes.push(index);
            }
        }

        for index in remove_indexes.into_iter().rev() {
            self.current.remove(index);
        }

        let mut retained_coverage = Vec::with_capacity(self.current_coverage.len());
        for existing in self.current_coverage.drain(..) {
            if !existing
                .coverage
                .range
                .intersects(coverage.coverage.range.start, coverage.coverage.range.end)
                || existing.generation >= coverage.generation
            {
                retained_coverage.push(existing);
            } else {
                retained_coverage.extend(
                    existing
                        .split_around(coverage.coverage.range.start, coverage.coverage.range.end),
                );
            }
        }
        self.current_coverage = retained_coverage;
        if self.current_coverage.iter().all(|existing| {
            existing.generation != coverage.generation
                || !existing
                    .coverage
                    .range
                    .intersects(coverage.coverage.range.start, coverage.coverage.range.end)
        }) {
            if coverage.empty_catalog && coverage.coverage.stream_complete {
                self.mark_complete_tail(coverage.coverage.range.end);
                self.complete_coverage_ranges
                    .push((coverage.coverage.range.start, coverage.coverage.range.end));
            }
            self.current_coverage.push(coverage);
        }
        Ok(())
    }

    fn apply_entry(
        &mut self,
        entry: StreamPlanEntry,
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        self.reject_if_extends_complete_tail(entry.descriptor.range.end)?;
        self.reject_if_intersects_complete_coverage(
            entry.descriptor.range.start,
            entry.descriptor.range.end,
        )?;
        if let Some(complete_tail) = self
            .current
            .iter()
            .find(|current| current.is_complete_tail())
            && entry.descriptor.range.end > complete_tail.descriptor.range.end
        {
            return Err(IndexedArtifactStreamPlanError::StreamCompleteExtended {
                complete_end: complete_tail.descriptor.range.end,
                attempted_end: entry.descriptor.range.end,
            });
        }

        let mut remove_indexes = Vec::new();
        let mut skip_entry = false;
        for (index, existing) in self.current.iter().enumerate() {
            if !existing
                .descriptor
                .range
                .intersects(entry.descriptor.range.start, entry.descriptor.range.end)
            {
                continue;
            }

            if existing.is_currently_replaceable(&self.current)
                && entry.generation > existing.generation
            {
                if let Some(superseded) = existing.requested_overlap(self.request) {
                    self.superseded_requested_ranges.push(superseded);
                }
                remove_indexes.push(index);
                continue;
            }

            if existing.is_currently_stable(&self.current)
                && existing
                    .descriptor
                    .has_same_stream_content(&entry.descriptor)
            {
                skip_entry = true;
                break;
            }

            return Err(IndexedArtifactStreamPlanError::StableChunkConflict {
                existing_start: existing.descriptor.range.start,
                existing_end: existing.descriptor.range.end,
                attempted_start: entry.descriptor.range.start,
                attempted_end: entry.descriptor.range.end,
            });
        }

        for index in remove_indexes.into_iter().rev() {
            self.current.remove(index);
        }
        if !skip_entry {
            if entry.descriptor.metadata.stream_complete {
                self.mark_complete_tail(entry.descriptor.range.end);
            }
            self.current.push(entry);
        }
        Ok(())
    }

    const fn reject_if_extends_complete_tail(
        &self,
        attempted_end: u64,
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        if let Some(complete_end) = self.complete_tail_end
            && attempted_end > complete_end
        {
            return Err(IndexedArtifactStreamPlanError::StreamCompleteExtended {
                complete_end,
                attempted_end,
            });
        }
        Ok(())
    }

    fn mark_complete_tail(&mut self, complete_end: u64) {
        self.complete_tail_end = Some(
            self.complete_tail_end
                .map_or(complete_end, |existing| existing.min(complete_end)),
        );
    }

    fn reject_if_intersects_complete_coverage(
        &self,
        start: u64,
        end: u64,
    ) -> Result<(), IndexedArtifactStreamPlanError> {
        if let Some((existing_start, existing_end)) = self
            .complete_coverage_ranges
            .iter()
            .copied()
            .find(|(existing_start, existing_end)| *existing_start <= end && start <= *existing_end)
        {
            return Err(IndexedArtifactStreamPlanError::StableChunkConflict {
                existing_start,
                existing_end,
                attempted_start: start,
                attempted_end: end,
            });
        }
        Ok(())
    }

    fn finish(mut self) -> Result<IndexedArtifactStreamPlan, IndexedArtifactStreamPlanError> {
        self.current.sort_by(StreamPlanEntry::cmp_for_plan);
        self.current_coverage
            .sort_by(StreamCoverageEntry::cmp_for_plan);
        for superseded in self.superseded_requested_ranges {
            if !superseded.is_covered_by(&self.current, &self.current_coverage) {
                return Err(
                    IndexedArtifactStreamPlanError::SupersededRequestedRangeGap {
                        start: superseded.start,
                        end: superseded.end,
                    },
                );
            }
        }

        let mut required_current_chunks = Vec::new();
        let mut required_current_coverage = Vec::new();
        let mut optional_prior_tail_retention = Vec::new();
        for entry in &self.current {
            if entry
                .descriptor
                .range
                .intersects(self.request.start, self.request.end)
            {
                let placement = if entry.is_currently_stable(&self.current) {
                    IndexedArtifactPlannedChunkPlacement::CurrentStable
                } else {
                    IndexedArtifactPlannedChunkPlacement::CurrentTransient
                };
                required_current_chunks.push(entry.clone().into_planned(placement));
                required_current_coverage
                    .push(IndexedArtifactStreamCoverage::from(&entry.descriptor));
            } else if entry.descriptor.range.ends_before(self.request.start)
                && entry.is_retainable_prior_tail(&self.current)
            {
                optional_prior_tail_retention.push(
                    entry
                        .clone()
                        .into_planned(IndexedArtifactPlannedChunkPlacement::OptionalPriorTail),
                );
            }
        }
        required_current_coverage.extend(
            self.current_coverage
                .into_iter()
                .filter(|entry| {
                    entry
                        .coverage
                        .range
                        .intersects(self.request.start, self.request.end)
                })
                .map(|entry| entry.coverage),
        );

        Ok(IndexedArtifactStreamPlan {
            required_current_chunks,
            required_current_coverage,
            optional_prior_tail_retention,
        })
    }
}

impl IndexedArtifactDescriptor {
    fn stream_partition_for_identity(&self) -> Option<&str> {
        if self.dataset_kind == IndexedDatasetKind::WalletScan
            && self.range.kind == IndexedArtifactRangeKind::Block
        {
            None
        } else {
            self.metadata.stream_partition.as_deref()
        }
    }

    fn has_same_stream_content(&self, other: &Self) -> bool {
        self.dataset_kind == other.dataset_kind
            && self.scope == other.scope
            && self.range == other.range
            && self.row_count == other.row_count
            && self.cid == other.cid
            && self.sha256 == other.sha256
            && self.byte_size == other.byte_size
            && self.encoding_version == other.encoding_version
            && self.compression == other.compression
            && self.metadata.root == other.metadata.root
            && self.metadata.checkpoint_block == other.metadata.checkpoint_block
            && self.metadata.tree_number == other.metadata.tree_number
            && self.metadata.leaf_count == other.metadata.leaf_count
            && self.metadata.start_block == other.metadata.start_block
            && self.metadata.end_block == other.metadata.end_block
            && self.metadata.last_indexed_block == other.metadata.last_indexed_block
            && self.stream_partition_for_identity() == other.stream_partition_for_identity()
            && self.metadata.stream_complete == other.metadata.stream_complete
            && self.metadata.chunk_sealed == other.metadata.chunk_sealed
            && match (
                self.metadata.decoded_envelope_byte_size,
                other.metadata.decoded_envelope_byte_size,
            ) {
                (Some(left), Some(right)) => left == right,
                (None, _) | (_, None) => true,
            }
    }
}

#[derive(Debug, Clone)]
pub struct ChunkEnvelope {
    pub header: ChunkEnvelopeHeader,
    decoded_bytes: Vec<u8>,
    payload_offset: usize,
}

impl ChunkEnvelope {
    #[must_use]
    pub const fn new(header: ChunkEnvelopeHeader, payload: Vec<u8>) -> Self {
        Self {
            header,
            decoded_bytes: payload,
            payload_offset: 0,
        }
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.decoded_bytes[self.payload_offset..]
    }

    pub fn section_payload(&self, section_id: u16) -> Result<&[u8], ChunkError> {
        let section = self
            .header
            .sections
            .iter()
            .find(|section| section.section_id == section_id)
            .ok_or(ChunkError::SectionMissing { section_id })?;
        let start =
            usize::try_from(section.offset).map_err(|_| ChunkError::SectionOutOfBounds {
                section_id,
                offset: section.offset,
                byte_length: section.byte_length,
                payload_len: u64::try_from(self.payload().len()).unwrap_or(u64::MAX),
            })?;
        let length =
            usize::try_from(section.byte_length).map_err(|_| ChunkError::SectionOutOfBounds {
                section_id,
                offset: section.offset,
                byte_length: section.byte_length,
                payload_len: u64::try_from(self.payload().len()).unwrap_or(u64::MAX),
            })?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| ChunkError::SectionOutOfBounds {
                section_id,
                offset: section.offset,
                byte_length: section.byte_length,
                payload_len: u64::try_from(self.payload().len()).unwrap_or(u64::MAX),
            })?;
        self.payload()
            .get(start..end)
            .ok_or_else(|| ChunkError::SectionOutOfBounds {
                section_id,
                offset: section.offset,
                byte_length: section.byte_length,
                payload_len: u64::try_from(self.payload().len()).unwrap_or(u64::MAX),
            })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ChunkError> {
        self.header.validate_for_payload(self.payload())?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(INDEXED_ARTIFACT_CHUNK_MAGIC);
        write_u16(&mut bytes, self.header.format_version);
        bytes.push(dataset_kind_id(self.header.dataset_kind));
        bytes.push(chain_type_id(self.header.scope.chain_type));
        write_u64(&mut bytes, self.header.scope.chain_id);
        write_string(
            &mut bytes,
            "railgun_contract",
            &hex::encode_prefixed(self.header.scope.railgun_contract.as_slice()),
        )?;
        bytes.push(range_kind_id(self.header.range.kind));
        write_u64(&mut bytes, self.header.range.start);
        write_u64(&mut bytes, self.header.range.end);
        write_u64(&mut bytes, self.header.row_count);
        write_u64(&mut bytes, self.header.uncompressed_length);
        write_u16(
            &mut bytes,
            u16::try_from(self.header.sections.len()).map_err(|_| ChunkError::TooManySections {
                count: self.header.sections.len(),
            })?,
        );
        for section in &self.header.sections {
            write_u16(&mut bytes, section.section_id);
            write_u64(&mut bytes, section.offset);
            write_u64(&mut bytes, section.byte_length);
        }
        bytes.extend_from_slice(self.payload());
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ChunkError> {
        validate_decoded_envelope_size(bytes.len(), INDEXED_ARTIFACT_MAX_DECODED_ENVELOPE_BYTES)?;
        let (header, payload_offset) = Self::decode_header(bytes)?;
        header.validate_for_payload(&bytes[payload_offset..])?;
        Ok(Self {
            header,
            decoded_bytes: bytes.to_vec(),
            payload_offset,
        })
    }

    fn decode_owned(decoded_bytes: Vec<u8>) -> Result<Self, ChunkError> {
        validate_decoded_envelope_size(
            decoded_bytes.len(),
            INDEXED_ARTIFACT_MAX_DECODED_ENVELOPE_BYTES,
        )?;
        let (header, payload_offset) = Self::decode_header(&decoded_bytes)?;
        header.validate_for_payload(&decoded_bytes[payload_offset..])?;

        Ok(Self {
            header,
            decoded_bytes,
            payload_offset,
        })
    }

    fn decode_header(bytes: &[u8]) -> Result<(ChunkEnvelopeHeader, usize), ChunkError> {
        let mut cursor = Cursor::new(bytes);
        let magic = cursor.read_exact(INDEXED_ARTIFACT_CHUNK_MAGIC.len(), "magic")?;
        if magic != INDEXED_ARTIFACT_CHUNK_MAGIC {
            return Err(ChunkError::WrongMagic);
        }

        let format_version = cursor.read_u16("format_version")?;
        if format_version != CHUNK_FORMAT_VERSION {
            return Err(ChunkError::UnsupportedFormatVersion(format_version));
        }
        let dataset_kind = parse_dataset_kind(cursor.read_u8("dataset_kind")?)?;
        validate_decoded_envelope_size(bytes.len(), dataset_kind.decoded_envelope_byte_limit())?;
        let chain_type = parse_chain_type(cursor.read_u8("chain_type")?)?;
        let chain_id = cursor.read_u64("chain_id")?;
        let railgun_contract = cursor
            .read_string("railgun_contract")?
            .parse::<Address>()
            .map_err(|err| ChunkError::Hex(err.to_string()))?;
        let range = IndexedArtifactRange {
            kind: parse_range_kind(cursor.read_u8("range_kind")?)?,
            start: cursor.read_u64("range_start")?,
            end: cursor.read_u64("range_end")?,
        };
        let row_count = cursor.read_u64("row_count")?;
        let uncompressed_length = cursor.read_u64("uncompressed_length")?;
        let section_count = cursor.read_u16("section_count")?;
        let mut sections = Vec::with_capacity(section_count as usize);
        for _ in 0..section_count {
            sections.push(ChunkSection {
                section_id: cursor.read_u16("section_id")?,
                offset: cursor.read_u64("section_offset")?,
                byte_length: cursor.read_u64("section_byte_length")?,
            });
        }
        let header = ChunkEnvelopeHeader {
            format_version,
            dataset_kind,
            scope: ChainScope {
                chain_type,
                chain_id,
                railgun_contract,
            },
            range,
            row_count,
            uncompressed_length,
            sections,
        };
        Ok((header, cursor.position))
    }
}

impl PartialEq for ChunkEnvelope {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header && self.payload() == other.payload()
    }
}

impl Eq for ChunkEnvelope {}

pub type IndexedArtifactChunkEnvelope = ChunkEnvelope;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEnvelopeHeader {
    pub format_version: u16,
    pub dataset_kind: IndexedDatasetKind,
    pub scope: ChainScope,
    pub range: IndexedArtifactRange,
    pub row_count: u64,
    pub uncompressed_length: u64,
    pub sections: Vec<ChunkSection>,
}

impl ChunkEnvelopeHeader {
    #[must_use]
    pub const fn new(
        dataset_kind: IndexedDatasetKind,
        scope: ChainScope,
        range: IndexedArtifactRange,
        row_count: u64,
        uncompressed_length: u64,
        sections: Vec<ChunkSection>,
    ) -> Self {
        Self {
            format_version: CHUNK_FORMAT_VERSION,
            dataset_kind,
            scope,
            range,
            row_count,
            uncompressed_length,
            sections,
        }
    }

    fn validate_for_payload(&self, payload: &[u8]) -> Result<(), ChunkError> {
        let payload_len = u64::try_from(payload.len()).map_err(|_| ChunkError::PayloadTooLarge)?;
        let mut section_ids = BTreeSet::new();
        let mut section_ranges = Vec::with_capacity(self.sections.len());
        if self.uncompressed_length != payload_len {
            return Err(ChunkError::UncompressedLengthMismatch {
                expected: self.uncompressed_length,
                actual: payload_len,
            });
        }
        for section in &self.sections {
            if !section_ids.insert(section.section_id) {
                return Err(ChunkError::DuplicateSection {
                    section_id: section.section_id,
                });
            }
            let end = section.offset.checked_add(section.byte_length).ok_or(
                ChunkError::SectionRangeOverflow {
                    section_id: section.section_id,
                },
            )?;
            if end > payload_len {
                return Err(ChunkError::SectionOutOfBounds {
                    section_id: section.section_id,
                    offset: section.offset,
                    byte_length: section.byte_length,
                    payload_len,
                });
            }
            if section.byte_length > 0 {
                section_ranges.push((section.offset, end, section.section_id));
            }
        }
        section_ranges.sort_unstable_by_key(|range| (range.0, range.1, range.2));
        for window in section_ranges.windows(2) {
            let previous = window[0];
            let current = window[1];
            if current.0 < previous.1 {
                return Err(ChunkError::OverlappingSections {
                    first_section_id: previous.2,
                    first_start: previous.0,
                    first_end: previous.1,
                    second_section_id: current.2,
                    second_start: current.0,
                    second_end: current.1,
                });
            }
        }
        Ok(())
    }
}

pub type IndexedArtifactChunkEnvelopeHeader = ChunkEnvelopeHeader;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkSection {
    pub section_id: u16,
    pub offset: u64,
    pub byte_length: u64,
}

pub type IndexedArtifactChunkSection = ChunkSection;

pub fn encode_chunk_bytes(
    envelope: &ChunkEnvelope,
    compression: CompressionAlgorithm,
) -> Result<Vec<u8>, ChunkError> {
    compress_bytes(&envelope.encode()?, compression)
}

pub fn decode_chunk_bytes(
    descriptor: &IndexedArtifactDescriptor,
    bytes: &[u8],
) -> Result<ChunkEnvelope, ChunkError> {
    let decoded_limit = descriptor.decoded_envelope_byte_size_charge()?;
    decode_chunk_bytes_with_limit(descriptor, bytes, decoded_limit)
}

fn decode_chunk_bytes_with_limit(
    descriptor: &IndexedArtifactDescriptor,
    bytes: &[u8],
    decoded_limit: u64,
) -> Result<ChunkEnvelope, ChunkError> {
    if descriptor.byte_size > MAX_COMPRESSED_CHUNK_BYTES {
        return Err(ChunkError::ChunkTooLarge {
            actual: descriptor.byte_size,
            maximum: MAX_COMPRESSED_CHUNK_BYTES,
        });
    }
    let actual = u64::try_from(bytes.len()).map_err(|_| ChunkError::PayloadTooLarge)?;
    if actual > MAX_COMPRESSED_CHUNK_BYTES {
        return Err(ChunkError::ChunkTooLarge {
            actual,
            maximum: MAX_COMPRESSED_CHUNK_BYTES,
        });
    }
    if actual != descriptor.byte_size {
        return Err(ChunkError::DescriptorByteSizeMismatch {
            expected: descriptor.byte_size,
            actual,
        });
    }
    let decoded_bytes = decompress_bytes_with_limit(bytes, descriptor.compression, decoded_limit)?;
    let actual_decoded_size =
        u64::try_from(decoded_bytes.len()).map_err(|_| ChunkError::PayloadTooLarge)?;
    if let Some(expected) = descriptor.metadata.decoded_envelope_byte_size
        && expected != actual_decoded_size
    {
        return Err(ChunkError::DescriptorDecodedEnvelopeByteSizeMismatch {
            expected,
            actual: actual_decoded_size,
        });
    }
    let envelope = ChunkEnvelope::decode_owned(decoded_bytes)?;
    validate_descriptor_matches_header(descriptor, &envelope.header)?;
    Ok(envelope)
}

pub fn compress_bytes(
    bytes: &[u8],
    compression: CompressionAlgorithm,
) -> Result<Vec<u8>, ChunkError> {
    match compression {
        CompressionAlgorithm::None => Ok(bytes.to_vec()),
        CompressionAlgorithm::Zstd => {
            zstd::stream::encode_all(std::io::Cursor::new(bytes), ZSTD_LEVEL)
                .map_err(ChunkError::Compression)
        }
    }
}

pub fn decompress_bytes(
    bytes: &[u8],
    compression: CompressionAlgorithm,
) -> Result<Vec<u8>, ChunkError> {
    decompress_bytes_with_limit(
        bytes,
        compression,
        INDEXED_ARTIFACT_MAX_DECODED_ENVELOPE_BYTES,
    )
}

fn validate_decoded_envelope_size(actual: usize, maximum: u64) -> Result<(), ChunkError> {
    let actual = u64::try_from(actual).map_err(|_| ChunkError::PayloadTooLarge)?;
    if actual > maximum {
        return Err(ChunkError::DecodedEnvelopeTooLarge { actual, maximum });
    }
    Ok(())
}

pub(crate) fn decompress_bytes_with_limit(
    bytes: &[u8],
    compression: CompressionAlgorithm,
    maximum_decoded_bytes: u64,
) -> Result<Vec<u8>, ChunkError> {
    match compression {
        CompressionAlgorithm::None => {
            validate_decoded_envelope_size(bytes.len(), maximum_decoded_bytes)?;
            Ok(bytes.to_vec())
        }
        CompressionAlgorithm::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(bytes))
                .map_err(ChunkError::Compression)?;
            decoder
                .window_log_max(ZSTD_WINDOW_LOG_MAX)
                .map_err(ChunkError::Compression)?;
            let mut decoded = Vec::new();
            decoder
                .take(maximum_decoded_bytes.saturating_add(1))
                .read_to_end(&mut decoded)
                .map_err(ChunkError::Compression)?;
            validate_decoded_envelope_size(decoded.len(), maximum_decoded_bytes)?;
            Ok(decoded)
        }
    }
}

pub fn plan_chunks(
    items: &[ChunkPlanItem],
    config: ChunkPlanningConfig,
) -> Result<Vec<PlannedChunk>, ChunkError> {
    config.validate()?;
    let mut planner = ChunkPlanner::new(config);
    for item in items {
        planner.push(item)?;
    }
    Ok(planner.finish())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkPlanningConfig {
    pub target_compressed_bytes: u64,
    pub soft_min_compressed_bytes: u64,
    pub soft_max_compressed_bytes: u64,
    pub hard_max_compressed_bytes: u64,
}

impl Default for ChunkPlanningConfig {
    fn default() -> Self {
        Self {
            target_compressed_bytes: TARGET_COMPRESSED_CHUNK_BYTES,
            soft_min_compressed_bytes: SOFT_MIN_COMPRESSED_CHUNK_BYTES,
            soft_max_compressed_bytes: SOFT_MAX_COMPRESSED_CHUNK_BYTES,
            hard_max_compressed_bytes: MAX_COMPRESSED_CHUNK_BYTES,
        }
    }
}

impl ChunkPlanningConfig {
    const fn validate(self) -> Result<(), ChunkError> {
        if self.soft_min_compressed_bytes > self.target_compressed_bytes
            || self.target_compressed_bytes > self.soft_max_compressed_bytes
            || self.soft_max_compressed_bytes > self.hard_max_compressed_bytes
        {
            return Err(ChunkError::InvalidChunkPlanningConfig {
                soft_min: self.soft_min_compressed_bytes,
                target: self.target_compressed_bytes,
                soft_max: self.soft_max_compressed_bytes,
                hard_max: self.hard_max_compressed_bytes,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkPlanItem {
    pub range: IndexedArtifactRange,
    pub row_count: u64,
    pub compressed_byte_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedChunk {
    pub range: IndexedArtifactRange,
    pub row_count: u64,
    pub compressed_byte_size: u64,
    pub item_count: usize,
}

struct ChunkPlanner {
    config: ChunkPlanningConfig,
    current: Option<PlannedChunk>,
    planned: Vec<PlannedChunk>,
}

impl ChunkPlanner {
    const fn new(config: ChunkPlanningConfig) -> Self {
        Self {
            config,
            current: None,
            planned: Vec::new(),
        }
    }

    fn push(&mut self, item: &ChunkPlanItem) -> Result<(), ChunkError> {
        if item.range.start > item.range.end {
            return Err(ChunkError::InvalidChunkPlanRange {
                start: item.range.start,
                end: item.range.end,
            });
        }
        if item.compressed_byte_size > self.config.hard_max_compressed_bytes {
            return Err(ChunkError::ChunkPlanItemTooLarge {
                actual: item.compressed_byte_size,
                maximum: self.config.hard_max_compressed_bytes,
            });
        }

        if self.should_flush_before(item)? {
            self.flush_current();
        }

        match &mut self.current {
            Some(current) => {
                if current.range.kind != item.range.kind {
                    self.flush_current();
                    self.current = Some(PlannedChunk::from_item(item));
                    return Ok(());
                }
                current.range.end = current.range.end.max(item.range.end);
                current.row_count = current
                    .row_count
                    .checked_add(item.row_count)
                    .ok_or(ChunkError::ChunkPlanningOverflow)?;
                current.compressed_byte_size = current
                    .compressed_byte_size
                    .checked_add(item.compressed_byte_size)
                    .ok_or(ChunkError::ChunkPlanningOverflow)?;
                current.item_count = current
                    .item_count
                    .checked_add(1)
                    .ok_or(ChunkError::ChunkPlanningOverflow)?;
            }
            None => self.current = Some(PlannedChunk::from_item(item)),
        }
        Ok(())
    }

    fn should_flush_before(&self, item: &ChunkPlanItem) -> Result<bool, ChunkError> {
        let Some(current) = &self.current else {
            return Ok(false);
        };
        if current.range.kind != item.range.kind {
            return Ok(true);
        }
        let next_size = current
            .compressed_byte_size
            .checked_add(item.compressed_byte_size)
            .ok_or(ChunkError::ChunkPlanningOverflow)?;
        Ok(next_size > self.config.hard_max_compressed_bytes
            || next_size > self.config.soft_max_compressed_bytes
            || (current.compressed_byte_size >= self.config.target_compressed_bytes
                && next_size > self.config.target_compressed_bytes))
    }

    fn flush_current(&mut self) {
        if let Some(current) = self.current.take() {
            self.planned.push(current);
        }
    }

    fn finish(mut self) -> Vec<PlannedChunk> {
        self.flush_current();
        self.planned
    }
}

impl PlannedChunk {
    fn from_item(item: &ChunkPlanItem) -> Self {
        Self {
            range: item.range.clone(),
            row_count: item.row_count,
            compressed_byte_size: item.compressed_byte_size,
            item_count: 1,
        }
    }
}

#[derive(Debug, Error)]
pub enum IndexedArtifactStreamPlanError {
    #[error("artifact stream plan request range start {start} exceeds end {end}")]
    InvalidRequestRange { start: u64, end: u64 },
    #[error("artifact stream descriptor {cid} range start {start} exceeds end {end}")]
    InvalidDescriptorRange { cid: String, start: u64, end: u64 },
    #[error(
        "artifact stream generation {generation} has overlapping chunks for partition {partition:?}: {left_start}-{left_end} overlaps {right_start}-{right_end}"
    )]
    SameGenerationOverlap {
        generation: u64,
        partition: Option<String>,
        left_start: u64,
        left_end: u64,
        right_start: u64,
        right_end: u64,
    },
    #[error(
        "artifact stream stable chunk {existing_start}-{existing_end} conflicts with attempted chunk {attempted_start}-{attempted_end}"
    )]
    StableChunkConflict {
        existing_start: u64,
        existing_end: u64,
        attempted_start: u64,
        attempted_end: u64,
    },
    #[error(
        "artifact stream complete tail ending at {complete_end} was extended to {attempted_end}"
    )]
    StreamCompleteExtended {
        complete_end: u64,
        attempted_end: u64,
    },
    #[error("artifact stream superseded requested range {start}-{end} is not covered")]
    SupersededRequestedRangeGap { start: u64, end: u64 },
}

#[derive(Debug, Error)]
pub enum IndexedArtifactError {
    #[error("indexed artifact JSON encoding failed")]
    Json(#[from] serde_json::Error),
    #[error("indexed artifact publisher public key mismatch: expected {expected}, got {actual}")]
    PublisherKeyMismatch { expected: String, actual: String },
    #[error("indexed artifact manifest publisher signature is missing")]
    MissingPublisherSignature,
    #[error("invalid indexed artifact publisher public key")]
    PublicKey(#[source] ed25519_dalek::SignatureError),
    #[error("indexed artifact manifest signature verification failed")]
    Signature(#[source] ed25519_dalek::SignatureError),
    #[error("invalid indexed artifact hex: {0}")]
    Hex(String),
}

#[derive(Debug, Error)]
pub enum ChunkError {
    #[error("chunk has wrong magic bytes")]
    WrongMagic,
    #[error("unsupported chunk format version {0}")]
    UnsupportedFormatVersion(u16),
    #[error("unknown dataset kind id {0}")]
    UnknownDatasetKind(u8),
    #[error("unknown chain type id {0}")]
    UnknownChainType(u8),
    #[error("unknown range kind id {0}")]
    UnknownRangeKind(u8),
    #[error("chunk ended while reading {field}")]
    UnexpectedEof { field: &'static str },
    #[error("invalid chunk hex: {0}")]
    Hex(String),
    #[error("string field {field} length {length} exceeds u16")]
    StringTooLong { field: &'static str, length: usize },
    #[error("string field {field} is not utf8")]
    InvalidUtf8 {
        field: &'static str,
        #[source]
        source: std::str::Utf8Error,
    },
    #[error("chunk payload length overflows u64")]
    PayloadTooLarge,
    #[error("chunk byte size {actual} exceeds maximum {maximum}")]
    ChunkTooLarge { actual: u64, maximum: u64 },
    #[error("decoded chunk envelope byte size {actual} exceeds maximum {maximum}")]
    DecodedEnvelopeTooLarge { actual: u64, maximum: u64 },
    #[error(
        "invalid chunk planning config: soft_min={soft_min}, target={target}, soft_max={soft_max}, hard_max={hard_max}"
    )]
    InvalidChunkPlanningConfig {
        soft_min: u64,
        target: u64,
        soft_max: u64,
        hard_max: u64,
    },
    #[error("chunk plan item range start {start} exceeds end {end}")]
    InvalidChunkPlanRange { start: u64, end: u64 },
    #[error("chunk plan item compressed byte size {actual} exceeds maximum {maximum}")]
    ChunkPlanItemTooLarge { actual: u64, maximum: u64 },
    #[error("chunk planning byte count overflowed")]
    ChunkPlanningOverflow,
    #[error("chunk descriptor byte size mismatch: expected {expected}, got {actual}")]
    DescriptorByteSizeMismatch { expected: u64, actual: u64 },
    #[error(
        "chunk descriptor decoded envelope byte size mismatch: expected {expected}, got {actual}"
    )]
    DescriptorDecodedEnvelopeByteSizeMismatch { expected: u64, actual: u64 },
    #[error("chunk descriptor encoding version mismatch: expected {expected}, got {actual}")]
    DescriptorEncodingVersionMismatch { expected: u16, actual: u16 },
    #[error("chunk descriptor dataset mismatch: expected {expected:?}, got {actual:?}")]
    DescriptorDatasetKindMismatch {
        expected: IndexedDatasetKind,
        actual: IndexedDatasetKind,
    },
    #[error("chunk descriptor scope mismatch: expected {expected}, got {actual}")]
    DescriptorScopeMismatch { expected: String, actual: String },
    #[error(
        "chunk descriptor range mismatch: expected {expected_start}-{expected_end}, got {actual_start}-{actual_end}"
    )]
    DescriptorRangeMismatch {
        expected_start: u64,
        expected_end: u64,
        actual_start: u64,
        actual_end: u64,
    },
    #[error("chunk descriptor row count mismatch: expected {expected}, got {actual}")]
    DescriptorRowCountMismatch { expected: u64, actual: u64 },
    #[error("chunk compression failed")]
    Compression(#[source] std::io::Error),
    #[error("chunk has {count} sections, exceeding u16")]
    TooManySections { count: usize },
    #[error("chunk section {section_id} appears more than once")]
    DuplicateSection { section_id: u16 },
    #[error(
        "chunk section {second_section_id} byte range [{second_start}, {second_end}) overlaps section {first_section_id} byte range [{first_start}, {first_end})"
    )]
    OverlappingSections {
        first_section_id: u16,
        first_start: u64,
        first_end: u64,
        second_section_id: u16,
        second_start: u64,
        second_end: u64,
    },
    #[error("chunk uncompressed length mismatch: expected {expected}, got {actual}")]
    UncompressedLengthMismatch { expected: u64, actual: u64 },
    #[error("chunk section {section_id} range overflows u64")]
    SectionRangeOverflow { section_id: u16 },
    #[error(
        "chunk section {section_id} is out of bounds: offset {offset}, length {byte_length}, payload length {payload_len}"
    )]
    SectionOutOfBounds {
        section_id: u16,
        offset: u64,
        byte_length: u64,
        payload_len: u64,
    },
    #[error("chunk section {section_id} is missing")]
    SectionMissing { section_id: u16 },
}

fn validate_descriptor_matches_header(
    descriptor: &IndexedArtifactDescriptor,
    header: &ChunkEnvelopeHeader,
) -> Result<(), ChunkError> {
    if descriptor.encoding_version != header.format_version {
        return Err(ChunkError::DescriptorEncodingVersionMismatch {
            expected: descriptor.encoding_version,
            actual: header.format_version,
        });
    }
    if descriptor.dataset_kind != header.dataset_kind {
        return Err(ChunkError::DescriptorDatasetKindMismatch {
            expected: descriptor.dataset_kind,
            actual: header.dataset_kind,
        });
    }
    if descriptor.scope != header.scope {
        return Err(ChunkError::DescriptorScopeMismatch {
            expected: format_scope(&descriptor.scope),
            actual: format_scope(&header.scope),
        });
    }
    if descriptor.range != header.range {
        return Err(ChunkError::DescriptorRangeMismatch {
            expected_start: descriptor.range.start,
            expected_end: descriptor.range.end,
            actual_start: header.range.start,
            actual_end: header.range.end,
        });
    }
    if descriptor.row_count != header.row_count {
        return Err(ChunkError::DescriptorRowCountMismatch {
            expected: descriptor.row_count,
            actual: header.row_count,
        });
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_exact(&mut self, length: usize, field: &'static str) -> Result<&'a [u8], ChunkError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ChunkError::UnexpectedEof { field })?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(ChunkError::UnexpectedEof { field })?;
        self.position = end;
        Ok(value)
    }

    fn read_u8(&mut self, field: &'static str) -> Result<u8, ChunkError> {
        Ok(self.read_exact(1, field)?[0])
    }

    fn read_u16(&mut self, field: &'static str) -> Result<u16, ChunkError> {
        let bytes = self.read_exact(2, field)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u64(&mut self, field: &'static str) -> Result<u64, ChunkError> {
        let bytes = self.read_exact(8, field)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_string(&mut self, field: &'static str) -> Result<String, ChunkError> {
        let length = self.read_u16(field)? as usize;
        let bytes = self.read_exact(length, field)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|source| ChunkError::InvalidUtf8 { field, source })
    }
}

fn write_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn write_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn write_string(bytes: &mut Vec<u8>, field: &'static str, value: &str) -> Result<(), ChunkError> {
    write_u16(
        bytes,
        u16::try_from(value.len()).map_err(|_| ChunkError::StringTooLong {
            field,
            length: value.len(),
        })?,
    );
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

const fn dataset_kind_id(value: IndexedDatasetKind) -> u8 {
    match value {
        IndexedDatasetKind::WalletScan => 0,
        IndexedDatasetKind::Commitments => 1,
        IndexedDatasetKind::MerkleCheckpoint => 2,
        IndexedDatasetKind::PublicTxid => 3,
    }
}

const fn parse_dataset_kind(value: u8) -> Result<IndexedDatasetKind, ChunkError> {
    match value {
        0 => Ok(IndexedDatasetKind::WalletScan),
        1 => Ok(IndexedDatasetKind::Commitments),
        2 => Ok(IndexedDatasetKind::MerkleCheckpoint),
        3 => Ok(IndexedDatasetKind::PublicTxid),
        other => Err(ChunkError::UnknownDatasetKind(other)),
    }
}

const fn chain_type_id(value: ChainType) -> u8 {
    match value {
        ChainType::Evm => 0,
    }
}

const fn parse_chain_type(value: u8) -> Result<ChainType, ChunkError> {
    match value {
        0 => Ok(ChainType::Evm),
        other => Err(ChunkError::UnknownChainType(other)),
    }
}

const fn range_kind_id(value: IndexedArtifactRangeKind) -> u8 {
    match value {
        IndexedArtifactRangeKind::Block => 0,
        IndexedArtifactRangeKind::TxidIndex => 1,
        IndexedArtifactRangeKind::TreePosition => 2,
        IndexedArtifactRangeKind::PoiEventIndex => 3,
    }
}

const fn parse_range_kind(value: u8) -> Result<IndexedArtifactRangeKind, ChunkError> {
    match value {
        0 => Ok(IndexedArtifactRangeKind::Block),
        1 => Ok(IndexedArtifactRangeKind::TxidIndex),
        2 => Ok(IndexedArtifactRangeKind::TreePosition),
        3 => Ok(IndexedArtifactRangeKind::PoiEventIndex),
        other => Err(ChunkError::UnknownRangeKind(other)),
    }
}

fn cmp_chain_entry(
    left: &IndexedArtifactChainEntry,
    right: &IndexedArtifactChainEntry,
) -> Ordering {
    cmp_chain_scope(&left.scope, &right.scope)
}

fn cmp_chain_scope(left: &ChainScope, right: &ChainScope) -> Ordering {
    chain_type_order(left.chain_type)
        .cmp(&chain_type_order(right.chain_type))
        .then_with(|| left.chain_id.cmp(&right.chain_id))
        .then_with(|| {
            left.railgun_contract
                .as_slice()
                .cmp(right.railgun_contract.as_slice())
        })
}

fn cmp_latest_indexed_height(left: &LatestIndexedHeight, right: &LatestIndexedHeight) -> Ordering {
    dataset_kind_order(left.dataset_kind)
        .cmp(&dataset_kind_order(right.dataset_kind))
        .then_with(|| left.block_number.cmp(&right.block_number))
        .then_with(|| left.block_hash.as_slice().cmp(right.block_hash.as_slice()))
}

fn cmp_descriptor(left: &IndexedArtifactDescriptor, right: &IndexedArtifactDescriptor) -> Ordering {
    cmp_descriptor_parts(
        left.dataset_kind,
        &left.scope,
        &left.range,
        left.row_count,
        &left.cid,
        right.dataset_kind,
        &right.scope,
        &right.range,
        right.row_count,
        &right.cid,
    )
    .then_with(|| left.metadata.cmp_for_descriptor(&right.metadata))
    .then_with(|| left.sha256.as_slice().cmp(right.sha256.as_slice()))
    .then_with(|| left.byte_size.cmp(&right.byte_size))
    .then_with(|| left.encoding_version.cmp(&right.encoding_version))
    .then_with(|| {
        left.compression
            .sort_key()
            .cmp(&right.compression.sort_key())
    })
}

fn cmp_stream_coverage(
    left: &IndexedArtifactStreamCoverage,
    right: &IndexedArtifactStreamCoverage,
) -> Ordering {
    dataset_kind_order(left.dataset_kind)
        .cmp(&dataset_kind_order(right.dataset_kind))
        .then_with(|| cmp_chain_scope(&left.scope, &right.scope))
        .then_with(|| cmp_range(&left.range, &right.range))
        .then_with(|| left.catalog_generation.cmp(&right.catalog_generation))
        .then_with(|| left.stream_partition.cmp(&right.stream_partition))
        .then_with(|| left.stream_complete.cmp(&right.stream_complete))
        .then_with(|| left.checkpoint_block.cmp(&right.checkpoint_block))
}

#[allow(clippy::too_many_arguments)]
fn cmp_descriptor_parts(
    left_dataset_kind: IndexedDatasetKind,
    left_scope: &ChainScope,
    left_range: &IndexedArtifactRange,
    left_row_count: u64,
    left_cid: &str,
    right_dataset_kind: IndexedDatasetKind,
    right_scope: &ChainScope,
    right_range: &IndexedArtifactRange,
    right_row_count: u64,
    right_cid: &str,
) -> Ordering {
    dataset_kind_order(left_dataset_kind)
        .cmp(&dataset_kind_order(right_dataset_kind))
        .then_with(|| cmp_chain_scope(left_scope, right_scope))
        .then_with(|| cmp_range(left_range, right_range))
        .then_with(|| left_row_count.cmp(&right_row_count))
        .then_with(|| left_cid.cmp(right_cid))
}

fn cmp_range(left: &IndexedArtifactRange, right: &IndexedArtifactRange) -> Ordering {
    range_kind_order(left.kind)
        .cmp(&range_kind_order(right.kind))
        .then_with(|| left.start.cmp(&right.start))
        .then_with(|| left.end.cmp(&right.end))
}

const fn chain_type_order(value: ChainType) -> u8 {
    match value {
        ChainType::Evm => 0,
    }
}

const fn dataset_kind_order(value: IndexedDatasetKind) -> u8 {
    match value {
        IndexedDatasetKind::WalletScan => 0,
        IndexedDatasetKind::Commitments => 1,
        IndexedDatasetKind::MerkleCheckpoint => 2,
        IndexedDatasetKind::PublicTxid => 3,
    }
}

const fn range_kind_order(value: IndexedArtifactRangeKind) -> u8 {
    match value {
        IndexedArtifactRangeKind::Block => 0,
        IndexedArtifactRangeKind::TxidIndex => 1,
        IndexedArtifactRangeKind::TreePosition => 2,
        IndexedArtifactRangeKind::PoiEventIndex => 3,
    }
}

#[must_use]
pub fn format_scope(scope: &ChainScope) -> String {
    format!(
        "{:?}:{}:{}",
        scope.chain_type,
        scope.chain_id,
        hex::encode_prefixed(scope.railgun_contract.as_slice())
    )
}

#[cfg(test)]
mod tests;
