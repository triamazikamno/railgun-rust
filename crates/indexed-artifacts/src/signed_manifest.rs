use alloy_primitives::{FixedBytes, hex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Serialize, de::DeserializeOwned};

use crate::PublisherIdentity;

/// A manifest body carried in a signed envelope.
pub(crate) trait SignedManifestBody: Serialize + DeserializeOwned + Clone {
    type Error: From<SignedManifestError>;

    const FORMAT_VERSION: u16;

    fn format_version(&self) -> u16;

    fn publisher(&self) -> &PublisherIdentity;

    fn set_publisher(&mut self, publisher: PublisherIdentity);

    /// Runs only after the signature, format version and publisher have passed.
    fn validate(&self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum SignedManifestError {
    Json(serde_json::Error),
    PublisherKeyMismatch { expected: String, actual: String },
    PublicKey(ed25519_dalek::SignatureError),
    Signature(ed25519_dalek::SignatureError),
    UnsupportedFormatVersion(u16),
}

/// Returns the envelope's body, publisher and signature. The signing message is
/// exactly the UTF-8 bytes of the body.
pub(crate) fn sign<M: SignedManifestBody>(
    manifest: &M,
    signing_key: &SigningKey,
) -> Result<(String, PublisherIdentity, FixedBytes<64>), SignedManifestError> {
    let publisher =
        PublisherIdentity::ed25519(FixedBytes::from(signing_key.verifying_key().to_bytes()));
    let mut manifest = manifest.clone();
    manifest.set_publisher(publisher.clone());
    let body = serde_json::to_string(&manifest).map_err(SignedManifestError::Json)?;
    let signature = FixedBytes::from(signing_key.sign(body.as_bytes()).to_bytes());
    Ok((body, publisher, signature))
}

/// Verifies the body as received and never re-serialises it, so fields added by
/// a newer publisher keep verifying.
pub(crate) fn verify<M: SignedManifestBody>(
    body: &str,
    publisher: &PublisherIdentity,
    signature: &FixedBytes<64>,
    trusted_publisher_pubkey: &[u8; 32],
) -> Result<M, M::Error> {
    if publisher.public_key.as_slice() != trusted_publisher_pubkey.as_slice() {
        return Err(publisher_key_mismatch(trusted_publisher_pubkey, publisher).into());
    }
    let verifying_key = VerifyingKey::from_bytes(trusted_publisher_pubkey)
        .map_err(SignedManifestError::PublicKey)?;
    verifying_key
        .verify(body.as_bytes(), &Signature::from_bytes(&signature.0))
        .map_err(SignedManifestError::Signature)?;

    let manifest: M = serde_json::from_str(body).map_err(SignedManifestError::Json)?;
    if manifest.format_version() != M::FORMAT_VERSION {
        return Err(
            SignedManifestError::UnsupportedFormatVersion(manifest.format_version()).into(),
        );
    }
    if manifest.publisher() != publisher {
        return Err(publisher_key_mismatch(&publisher.public_key.0, manifest.publisher()).into());
    }
    manifest.validate()?;
    Ok(manifest)
}

fn publisher_key_mismatch(expected: &[u8; 32], actual: &PublisherIdentity) -> SignedManifestError {
    SignedManifestError::PublisherKeyMismatch {
        expected: hex::encode_prefixed(expected),
        actual: hex::encode_prefixed(actual.public_key.as_slice()),
    }
}
