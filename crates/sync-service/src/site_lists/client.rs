//! Manifest resolution and snapshot download through the shared gateway pool, with every check
//! an entry and its snapshot must pass before they are used.

use std::time::SystemTime;

use alloy::hex;
use alloy::primitives::FixedBytes;
use railgun_indexed_artifacts::{
    PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION, PhishingHostsMatcher, SITE_LIST_KIND_PHISHING_HOSTS,
    SITE_LIST_MAX_COMPRESSED_BYTES, SiteListEntry, SiteListSnapshotDescriptor, SiteListsError,
    SiteListsManifest, SiteListsManifestEnvelope, decode_phishing_hosts_snapshot,
};
use sha2::{Digest, Sha256};
use tracing::debug;
use trustless_artifacts::GatewayPool;

use super::{SiteListSource, SiteListsRefreshError};
use crate::indexed_artifacts::{
    CompressionAlgorithm, validate_manifest_freshness, validate_manifest_sequence,
};
use crate::trustless_artifacts::TrustlessArtifactFetcher;

/// How a refresh treats a manifest entry, decided before anything is downloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryUse {
    /// Another kind of list, which is neither fetched nor held.
    OtherKind,
    /// A phishing-hosts list in a form this version cannot read. It is not fetched, and a held
    /// list from the same provider stays in use.
    Unsupported,
    PhishingHosts,
}

pub(super) fn entry_use(entry: &SiteListEntry) -> EntryUse {
    if entry.kind != SITE_LIST_KIND_PHISHING_HOSTS {
        EntryUse::OtherKind
    } else if is_readable_snapshot(&entry.snapshot) {
        EntryUse::PhishingHosts
    } else {
        EntryUse::Unsupported
    }
}

/// Whether this version can fetch and decode the snapshot within the size limit.
fn is_readable_snapshot(snapshot: &SiteListSnapshotDescriptor) -> bool {
    if snapshot.encoding_version != PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION {
        return false;
    }
    if snapshot.compression.algorithm() != Some(CompressionAlgorithm::Zstd) {
        return false;
    }
    snapshot.byte_size <= SITE_LIST_MAX_COMPRESSED_BYTES
}

pub(crate) struct SiteListsClient {
    source: SiteListSource,
    http_client: reqwest::Client,
    gateway_pool: GatewayPool,
}

impl SiteListsClient {
    pub(crate) fn new(source: SiteListSource, http_client: reqwest::Client) -> Self {
        let gateway_pool = source.artifacts.gateway_pool.clone().unwrap_or_default();
        Self {
            source,
            http_client,
            gateway_pool,
        }
    }

    pub(super) const fn source(&self) -> &SiteListSource {
        &self.source
    }

    fn fetcher(&self) -> TrustlessArtifactFetcher<'_> {
        TrustlessArtifactFetcher::new_with_pool(
            &self.http_client,
            &self.source.artifacts.gateway_urls,
            self.gateway_pool.clone(),
        )
    }

    /// The manifest from the first IPNS candidate, highest IPNS sequence first, that passes every
    /// check.
    pub(super) async fn fetch_manifest(
        &self,
        last_accepted_sequence: Option<u64>,
        now: SystemTime,
    ) -> Result<SiteListsManifest, SiteListsRefreshError> {
        let fetcher = self.fetcher();
        let candidates = fetcher
            .resolve_ipns_manifest_candidates(&self.source.ipns_name, last_accepted_sequence)
            .await?;
        let candidate_count = candidates.len();
        let mut last_error = None;
        for (candidate_index, candidate) in candidates.into_iter().enumerate() {
            let accepted = match fetcher
                .fetch_manifest_cid_with_metadata_from_gateway(
                    &candidate.cid.to_string(),
                    Some(candidate.gateway_index()),
                )
                .await
            {
                Ok(fetched) => self.accept_manifest(fetched.bytes(), last_accepted_sequence, now),
                Err(error) => Err(error.into()),
            };
            match accepted {
                Ok(manifest) => return Ok(manifest),
                Err(error) => {
                    debug!(
                        ?error,
                        ipns_name = %self.source.ipns_name,
                        cid = %candidate.cid,
                        ipns_sequence = candidate.sequence,
                        candidate_index,
                        candidate_count,
                        "site lists IPNS candidate failed manifest acceptance"
                    );
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or(SiteListsRefreshError::NoValidManifest))
    }

    /// Verifies the signature over the envelope's body string before parsing it, then the entry
    /// limits, the rollback floor and freshness.
    fn accept_manifest(
        &self,
        bytes: &[u8],
        last_accepted_sequence: Option<u64>,
        now: SystemTime,
    ) -> Result<SiteListsManifest, SiteListsRefreshError> {
        let manifest = SiteListsManifestEnvelope::from_json_slice(bytes)?
            .verify_trusted(&self.source.artifacts.trusted_publisher_pubkey.0)?;
        validate_manifest_sequence(manifest.sequence, last_accepted_sequence)?;
        validate_manifest_freshness(
            manifest.sequence,
            manifest.issued_at_ms,
            last_accepted_sequence,
            self.source.artifacts.max_manifest_age,
            now,
        )?;
        Ok(manifest)
    }

    /// Downloads the snapshot `descriptor` names, checks it against the descriptor and decodes
    /// it within the size limits.
    pub(super) async fn fetch_snapshot(
        &self,
        descriptor: &SiteListSnapshotDescriptor,
    ) -> Result<(Vec<u8>, PhishingHostsMatcher), SiteListsRefreshError> {
        let bytes = self
            .fetcher()
            .fetch_artifact_cid(&descriptor.cid, descriptor.byte_size)
            .await?;
        verify_descriptor_bytes(descriptor, &bytes)?;
        let matcher = decode_matcher(&bytes)?;
        Ok((bytes, matcher))
    }
}

fn verify_descriptor_bytes(
    descriptor: &SiteListSnapshotDescriptor,
    bytes: &[u8],
) -> Result<(), SiteListsRefreshError> {
    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual != descriptor.byte_size {
        return Err(SiteListsRefreshError::SnapshotByteSizeMismatch {
            expected: descriptor.byte_size,
            actual,
        });
    }
    let actual_hash = FixedBytes::<32>::from_slice(&Sha256::digest(bytes));
    if actual_hash != descriptor.sha256 {
        return Err(SiteListsRefreshError::SnapshotHashMismatch {
            expected: hex::encode_prefixed(descriptor.sha256),
            actual: hex::encode_prefixed(actual_hash),
        });
    }
    Ok(())
}

/// Decodes snapshot bytes within the size limits into the list's matcher.
pub(super) fn decode_matcher(bytes: &[u8]) -> Result<PhishingHostsMatcher, SiteListsError> {
    Ok(PhishingHostsMatcher::new(&decode_phishing_hosts_snapshot(
        bytes,
    )?))
}
