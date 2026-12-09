use std::{collections::HashSet, iter, net::IpAddr};

use alloy_primitives::FixedBytes;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Host;

use crate::{
    ChunkError, CompressionAlgorithm, PublisherIdentity, compress_bytes,
    decompress_bytes_with_limit,
    signed_manifest::{self, SignedManifestBody, SignedManifestError},
};

pub const SITE_LISTS_MANIFEST_FORMAT_VERSION: u16 = 1;
pub const SITE_LISTS_MAX_ENTRIES: usize = 16;
pub const SITE_LIST_PROVIDER_ID_MAX_BYTES: usize = 64;
pub const SITE_LIST_KIND_PHISHING_HOSTS: &str = "phishing-hosts";
pub const PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION: u16 = 1;
pub const SITE_LIST_MAX_COMPRESSED_BYTES: u64 = 4 * 1024 * 1024;
pub const SITE_LIST_MAX_DECODED_BYTES: u64 = 32 * 1024 * 1024;

/// Envelope signed with [`SITE_LISTS_FIXTURE_SIGNING_KEY_SEED`], shared by the
/// indexer's signing test and the wallet's verification test.
pub const SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE: &str =
    include_str!("../fixtures/site_lists_manifest_envelope.json");
pub const SITE_LISTS_FIXTURE_SIGNING_KEY_SEED: [u8; 32] = [9; 32];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListsManifest {
    pub format_version: u16,
    pub issued_at_ms: u64,
    pub sequence: u64,
    pub publisher: PublisherIdentity,
    pub lists: Vec<SiteListEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListEntry {
    pub id: String,
    pub name: String,
    /// Text rather than an enum, so kinds added later still parse.
    pub kind: String,
    pub upstream: SiteListUpstream,
    pub license: SiteListLicense,
    pub snapshot: SiteListSnapshotDescriptor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListUpstream {
    /// URL of the upstream repository.
    pub repository: String,
    pub path: String,
    pub commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListLicense {
    pub id: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListSnapshotDescriptor {
    pub cid: String,
    pub sha256: FixedBytes<32>,
    pub byte_size: u64,
    pub encoding_version: u16,
    pub compression: SiteListCompression,
}

/// An entry whose compression no wallet knows still parses, so it does not
/// reject the whole manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SiteListCompression {
    Known(CompressionAlgorithm),
    Unknown(String),
}

impl SiteListCompression {
    #[must_use]
    pub const fn algorithm(&self) -> Option<CompressionAlgorithm> {
        match self {
            Self::Known(algorithm) => Some(*algorithm),
            Self::Unknown(_) => None,
        }
    }
}

impl SignedManifestBody for SiteListsManifest {
    type Error = SiteListsError;

    const FORMAT_VERSION: u16 = SITE_LISTS_MANIFEST_FORMAT_VERSION;

    fn format_version(&self) -> u16 {
        self.format_version
    }

    fn publisher(&self) -> &PublisherIdentity {
        &self.publisher
    }

    fn set_publisher(&mut self, publisher: PublisherIdentity) {
        self.publisher = publisher;
    }

    fn validate(&self) -> Result<(), SiteListsError> {
        if self.lists.len() > SITE_LISTS_MAX_ENTRIES {
            return Err(SiteListsError::TooManyEntries {
                actual: self.lists.len(),
                maximum: SITE_LISTS_MAX_ENTRIES,
            });
        }
        let mut ids = HashSet::with_capacity(self.lists.len());
        for entry in &self.lists {
            validate_site_list_provider_id(&entry.id)?;
            if !ids.insert(entry.id.as_str()) {
                return Err(SiteListsError::DuplicateProviderId(entry.id.clone()));
            }
        }
        Ok(())
    }
}

/// Provider ids are 1 to 64 bytes of lowercase ASCII letters, digits and hyphens.
pub fn validate_site_list_provider_id(id: &str) -> Result<(), SiteListsError> {
    let valid = (1..=SITE_LIST_PROVIDER_ID_MAX_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if valid {
        Ok(())
    } else {
        Err(SiteListsError::InvalidProviderId(id.to_owned()))
    }
}

/// The signing message is exactly the UTF-8 bytes of `body`. Neither side
/// re-serialises the body, so fields added by a newer publisher keep verifying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteListsManifestEnvelope {
    pub body: String,
    pub publisher: PublisherIdentity,
    pub signature: FixedBytes<64>,
}

impl SiteListsManifestEnvelope {
    pub fn sign(
        manifest: &SiteListsManifest,
        signing_key: &SigningKey,
    ) -> Result<Self, SiteListsError> {
        let (body, publisher, signature) = signed_manifest::sign(manifest, signing_key)?;
        Ok(Self {
            body,
            publisher,
            signature,
        })
    }

    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, SiteListsError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn verify_trusted(
        &self,
        trusted_publisher_pubkey: &[u8; 32],
    ) -> Result<SiteListsManifest, SiteListsError> {
        signed_manifest::verify(
            &self.body,
            &self.publisher,
            &self.signature,
            trusted_publisher_pubkey,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishingHostsSnapshot {
    pub encoding_version: u16,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSiteListSnapshot {
    pub bytes: Vec<u8>,
    pub decoded_byte_size: u64,
}

/// Sorts and deduplicates entries, so equal lists always produce identical bytes
/// and an unchanged snapshot keeps its CID.
pub fn encode_phishing_hosts_snapshot(
    snapshot: &PhishingHostsSnapshot,
) -> Result<EncodedSiteListSnapshot, SiteListsError> {
    ensure_supported_encoding_version(snapshot.encoding_version)?;
    let mut canonical = snapshot.clone();
    for entries in [&mut canonical.blocked, &mut canonical.allowed] {
        entries.sort_unstable();
        entries.dedup();
    }
    let decoded = serde_json::to_vec(&canonical)?;
    let decoded_byte_size = decoded.len() as u64;
    if decoded_byte_size > SITE_LIST_MAX_DECODED_BYTES {
        return Err(SiteListsError::DecodedTooLarge {
            actual: decoded_byte_size,
            maximum: SITE_LIST_MAX_DECODED_BYTES,
        });
    }
    let bytes = compress_bytes(&decoded, CompressionAlgorithm::Zstd)?;
    ensure_compressed_size(&bytes)?;
    Ok(EncodedSiteListSnapshot {
        bytes,
        decoded_byte_size,
    })
}

/// Keeps entries verbatim; [`PhishingHostsMatcher`] decides which ones apply.
pub fn decode_phishing_hosts_snapshot(
    bytes: &[u8],
) -> Result<PhishingHostsSnapshot, SiteListsError> {
    ensure_compressed_size(bytes)?;
    let decoded = decompress_bytes_with_limit(
        bytes,
        CompressionAlgorithm::Zstd,
        SITE_LIST_MAX_DECODED_BYTES,
    )
    .map_err(|error| match error {
        ChunkError::DecodedEnvelopeTooLarge { actual, maximum } => {
            SiteListsError::DecodedTooLarge { actual, maximum }
        }
        other => SiteListsError::Compression(other),
    })?;
    let probe: EncodingVersionProbe = serde_json::from_slice(&decoded)?;
    ensure_supported_encoding_version(probe.encoding_version)?;
    Ok(serde_json::from_slice(&decoded)?)
}

#[derive(Deserialize)]
struct EncodingVersionProbe {
    encoding_version: u16,
}

const fn ensure_supported_encoding_version(version: u16) -> Result<(), SiteListsError> {
    if version == PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION {
        Ok(())
    } else {
        Err(SiteListsError::UnsupportedEncodingVersion(version))
    }
}

const fn ensure_compressed_size(bytes: &[u8]) -> Result<(), SiteListsError> {
    let actual = bytes.len() as u64;
    if actual > SITE_LIST_MAX_COMPRESSED_BYTES {
        return Err(SiteListsError::CompressedTooLarge {
            actual,
            maximum: SITE_LIST_MAX_COMPRESSED_BYTES,
        });
    }
    Ok(())
}

/// Normalises a site's host the way list entries are written: lowercase ASCII,
/// `xn--` labels for internationalised names, no trailing dot, and IPv6 without
/// brackets.
#[must_use]
pub fn site_host_key(host: &str) -> Option<String> {
    // `Host::parse` reads an IPv6 address only inside brackets.
    let parsed = if host.contains(':') && !host.starts_with('[') {
        Host::parse(&format!("[{host}]"))
    } else {
        Host::parse(host)
    };
    let key = match parsed.ok()? {
        Host::Domain(mut domain) => {
            if domain.ends_with('.') {
                domain.pop();
            }
            domain
        }
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    (!key.is_empty()).then_some(key)
}

/// One provider's list. An allowed entry exempts hosts only from the same
/// provider's blocked entries.
#[derive(Debug, Clone)]
pub struct PhishingHostsMatcher {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
    /// Bounds lookup cost, since the URL parser accepts hosts far beyond DNS limits.
    entry_lengths: HashSet<usize>,
}

impl PhishingHostsMatcher {
    #[must_use]
    pub fn new(snapshot: &PhishingHostsSnapshot) -> Self {
        let blocked = applied_entries(&snapshot.blocked);
        let allowed = applied_entries(&snapshot.allowed);
        let entry_lengths = blocked.iter().chain(&allowed).map(String::len).collect();
        Self {
            blocked,
            allowed,
            entry_lengths,
        }
    }

    /// Whether the host or one of its parent domains is blocked while none of
    /// them is allowed.
    #[must_use]
    pub fn lists(&self, host: &str) -> bool {
        let Some(host) = site_host_key(host) else {
            return false;
        };
        let mut blocked = false;
        for suffix in host_suffixes(&host) {
            if !self.entry_lengths.contains(&suffix.len()) {
                continue;
            }
            if self.allowed.contains(suffix) {
                return false;
            }
            blocked |= self.blocked.contains(suffix);
        }
        blocked
    }
}

fn applied_entries(entries: &[String]) -> HashSet<String> {
    entries
        .iter()
        .filter(|entry| is_plain_host(entry))
        .cloned()
        .collect()
}

/// Upstream lists also hold entries such as single pages
/// (`sites.google.com/view/example`); only host names and IP addresses apply.
fn is_plain_host(entry: &str) -> bool {
    entry.parse::<IpAddr>().is_ok()
        || (entry.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        }) && entry.split('.').all(|label| !label.is_empty()))
}

/// The host and each parent at a label boundary; an IP address only as a whole.
fn host_suffixes(host: &str) -> impl Iterator<Item = &str> {
    let is_ip_address = host.parse::<IpAddr>().is_ok();
    iter::successors(Some(host), move |&suffix| {
        if is_ip_address {
            None
        } else {
            suffix.split_once('.').map(|(_, parent)| parent)
        }
    })
}

#[derive(Debug, Error)]
pub enum SiteListsError {
    #[error("site lists JSON could not be encoded or decoded")]
    Json(#[from] serde_json::Error),
    #[error("site list snapshot compressed size {actual} exceeds maximum {maximum}")]
    CompressedTooLarge { actual: u64, maximum: u64 },
    #[error("site list snapshot decoded size {actual} exceeds maximum {maximum}")]
    DecodedTooLarge { actual: u64, maximum: u64 },
    #[error("unsupported site list snapshot encoding version {0}")]
    UnsupportedEncodingVersion(u16),
    #[error("unsupported site lists manifest format version {0}")]
    UnsupportedManifestFormatVersion(u16),
    #[error("site list snapshot compression failed")]
    Compression(#[from] ChunkError),
    #[error("site lists publisher public key mismatch: expected {expected}, got {actual}")]
    PublisherKeyMismatch { expected: String, actual: String },
    #[error("invalid site lists publisher public key")]
    PublicKey(#[source] ed25519_dalek::SignatureError),
    #[error("site lists manifest signature verification failed")]
    Signature(#[source] ed25519_dalek::SignatureError),
    #[error("site lists manifest has {actual} entries, exceeding maximum {maximum}")]
    TooManyEntries { actual: usize, maximum: usize },
    #[error("duplicate site list provider id {0:?}")]
    DuplicateProviderId(String),
    #[error("invalid site list provider id {0:?}")]
    InvalidProviderId(String),
}

impl From<SignedManifestError> for SiteListsError {
    fn from(error: SignedManifestError) -> Self {
        match error {
            SignedManifestError::Json(error) => Self::Json(error),
            SignedManifestError::PublisherKeyMismatch { expected, actual } => {
                Self::PublisherKeyMismatch { expected, actual }
            }
            SignedManifestError::PublicKey(error) => Self::PublicKey(error),
            SignedManifestError::Signature(error) => Self::Signature(error),
            SignedManifestError::UnsupportedFormatVersion(version) => {
                Self::UnsupportedManifestFormatVersion(version)
            }
        }
    }
}

#[cfg(test)]
mod tests;
