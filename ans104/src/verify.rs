//! Verification of ANS-104 data items.
//!
//! Verification is the inverse of signing: parse and structurally validate the
//! bytes, recompute the deep-hash of the signed fields, rebuild the owner's RSA
//! public key from the embedded modulus, and check the RSA-PSS/SHA-256
//! signature. The id is independently recomputed as `SHA-256(signature)`, so a
//! verifier never trusts a supplied id.
//!
//! Only the `arweave` signature type carries a verification scheme here; an
//! item whose type tag names a registered-but-unimplemented scheme parses
//! successfully and then surfaces
//! [`Ans104Error::UnsupportedSignatureType`].
//!
//! # Salt length
//!
//! The signer uses the maximum PSS salt length, but a conforming verifier must
//! accept a signature made with any valid salt length, because the length is
//! recoverable from the encoded message. Verification therefore runs the RSA
//! library's PSS check with no fixed salt length: the library locates the salt
//! from the `0x01` separator of the unmasked data block and then performs the
//! cryptographic comparison.

use rsa::pss::Pss;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PublicKey};
use sha2::{Digest, Sha256};

use crate::data_item::{deep_hash_message, DataItemView};
use crate::error::Ans104Error;
use crate::sig_type::SIGNATURE_TYPE_ARWEAVE;

/// The RSA public exponent every Arweave key uses (`AQAB` in base64url is
/// 65537).
const RSA_PUBLIC_EXPONENT: u64 = 65_537;

/// SHA-256 digest width in bytes.
const SHA256_LEN: usize = 32;

/// Parse and fully verify a serialised data item.
///
/// On success returns the validated [`DataItemView`] (its `id` is the
/// recomputed `SHA-256(signature)`). Returns [`Ans104Error::BadSignature`] when
/// the signature does not verify, [`Ans104Error::UnsupportedSignatureType`]
/// when the item's scheme has no verifier here, or another [`Ans104Error`] when
/// the bytes are structurally invalid.
pub fn verify(bytes: &[u8]) -> Result<DataItemView, Ans104Error> {
    let view = DataItemView::parse(bytes)?;
    verify_view(&view)?;
    Ok(view)
}

/// Verify an already-parsed view: recompute the deep-hash and check the
/// signature against the embedded owner.
pub fn verify_view(view: &DataItemView) -> Result<(), Ans104Error> {
    match view.signature_type {
        SIGNATURE_TYPE_ARWEAVE => verify_arweave(view),
        other => Err(Ans104Error::UnsupportedSignatureType(other)),
    }
}

fn verify_arweave(view: &DataItemView) -> Result<(), Ans104Error> {
    // The owner is the raw RSA modulus; the exponent is the fixed Arweave value.
    let n = BoxedUint::from_be_slice_vartime(&view.owner);
    let e = BoxedUint::from(RSA_PUBLIC_EXPONENT);
    let public_key = PublicKey::new(n, e).map_err(|err| Ans104Error::Rsa(err.to_string()))?;

    // A signature of the wrong width is a framing error, reported as such
    // before any cryptography runs.
    let key_len = public_key.size();
    if view.signature.len() != key_len {
        return Err(Ans104Error::FieldLength {
            field: "signature",
            actual: view.signature.len(),
            expected: key_len,
        });
    }

    let message = deep_hash_message(&view.unsigned())?;
    let digest = Sha256::digest(message);

    // No fixed salt length: any length the encoded message carries is accepted.
    let scheme = Pss {
        blinded: false,
        digest: Sha256::new(),
        salt_len: None,
    };
    public_key
        .verify(scheme, &digest, &view.signature)
        .map_err(|_| Ans104Error::BadSignature)?;

    // Re-derive the id from the signature and confirm it matches the view's id
    // (which parse already computed the same way); this guards a caller that
    // hand-constructs a view with a mismatched id.
    let recomputed: [u8; SHA256_LEN] = Sha256::digest(&view.signature).into();
    if recomputed != view.id {
        return Err(Ans104Error::BadSignature);
    }
    Ok(())
}
