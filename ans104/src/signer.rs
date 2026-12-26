//! Signing of ANS-104 data items.
//!
//! A signer supplies three things to the builder: the signature-type tag, the
//! owner (public-key) bytes that go on the wire, and a signature over the
//! deep-hash message. This module defines the [`Ans104Signer`] trait and the
//! [`ArweaveJwkSigner`], which signs the `arweave` type with 4096-bit RSA-PSS.
//!
//! # Salt length
//!
//! Arweave signatures use the maximum PSS salt length: for a 4096-bit modulus
//! (512 bytes) and a SHA-256 digest (32 bytes) that is `512 - 32 - 2 = 478`
//! bytes. This crate fixes the salt length to that value when signing so the
//! produced signatures match other Arweave tooling. Verification accepts any
//! valid salt length, as the salt length is recoverable from the signature.

use getrandom::SysRng;
use rsa::pss::Pss;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, PrivateKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::base64url;
use crate::error::Ans104Error;
use crate::sig_type::{RSA_4096_LEN, SIGNATURE_TYPE_ARWEAVE};

/// PSS salt length for an Arweave (4096-bit modulus, SHA-256 digest) signature:
/// `modulus_bytes - digest_bytes - 2`.
pub const ARWEAVE_PSS_SALT_LEN: usize = RSA_4096_LEN - 32 - 2;

/// Width in bits of the modulus and of the private exponent's storage.
const MODULUS_BITS: u32 = (RSA_4096_LEN * 8) as u32;

/// Width in bits of each prime factor: half the modulus. A key whose primes
/// are not balanced this way is not an Arweave wallet key.
const PRIME_BITS: u32 = MODULUS_BITS / 2;

/// Width in bits the public exponent is decoded into. Every Arweave key uses
/// 65537; the RSA library itself refuses exponents above `2^33 - 1`.
const PUBLIC_EXPONENT_BITS: u32 = 64;

/// A source of ANS-104 signatures. Implementors declare their signature type
/// and owner bytes and produce a signature over the 48-byte deep-hash message.
pub trait Ans104Signer {
    /// The signature-type tag this signer produces.
    fn signature_type(&self) -> u16;

    /// The owner (public-key) bytes to embed in the item.
    fn owner(&self) -> Vec<u8>;

    /// Sign the deep-hash message, returning signature bytes of the length the
    /// signature type mandates.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Ans104Error>;
}

/// An `arweave`-type signer backed by a 4096-bit RSA private key, parsed from a
/// JSON Web Key.
pub struct ArweaveJwkSigner {
    key: PrivateKey,
    owner: Vec<u8>,
}

/// The subset of an RSA JWK this crate reads. Arweave keys are RSA with a public
/// exponent of `AQAB` (65537); the private primes and CRT parameters are present
/// in a full key.
#[derive(Deserialize)]
struct RsaJwk {
    n: String,
    e: String,
    d: String,
    p: String,
    q: String,
}

impl ArweaveJwkSigner {
    /// Parse an Arweave RSA private key from JWK JSON.
    ///
    /// The owner field is the raw decoded bytes of the modulus `n` (512 bytes
    /// for a 4096-bit key). Returns [`Ans104Error::InvalidJwk`] for malformed
    /// JSON or base64url, or a key whose modulus is not 512 bytes.
    ///
    /// The key is validated on import: the primes must multiply to the modulus,
    /// each must fit in half the modulus width (2048 bits), and the private
    /// exponent must invert the public one. A key that fails any of these is
    /// refused with [`Ans104Error::Rsa`].
    ///
    /// Every owned copy of the private components — the JWK text fields, the
    /// byte buffers decoded from them and the integers built from those — is
    /// held in [`Zeroizing`] so it is wiped on drop; the constructed
    /// [`PrivateKey`] zeroizes its own `d`, primes and CRT state on drop. Only
    /// the public `n`/`e` stay in plain buffers.
    pub fn from_jwk_json(json: &str) -> Result<Self, Ans104Error> {
        let RsaJwk { n, e, d, p, q } = serde_json::from_str(json)
            .map_err(|_| Ans104Error::InvalidJwk("not a valid RSA JWK object"))?;
        let (d, p, q) = (Zeroizing::new(d), Zeroizing::new(p), Zeroizing::new(q));

        let n_bytes = base64url::decode(&n)?;
        if n_bytes.len() != RSA_4096_LEN {
            return Err(Ans104Error::FieldLength {
                field: "owner",
                actual: n_bytes.len(),
                expected: RSA_4096_LEN,
            });
        }

        let d_bytes = Zeroizing::new(base64url::decode(&d)?);
        let p_bytes = Zeroizing::new(base64url::decode(&p)?);
        let q_bytes = Zeroizing::new(base64url::decode(&q)?);

        // Each integer is decoded into a width fixed by the key size, never by
        // the secret's own magnitude, so the arithmetic that follows does not
        // depend on how many leading zero bits a private component has.
        let n = uint_from_be(&n_bytes, MODULUS_BITS, "modulus")?;
        let e = uint_from_be(
            &base64url::decode(&e)?,
            PUBLIC_EXPONENT_BITS,
            "public exponent",
        )?;
        let mut d = Zeroizing::new(uint_from_be(&d_bytes, MODULUS_BITS, "private exponent")?);
        let mut p = Zeroizing::new(uint_from_be(&p_bytes, PRIME_BITS, "first prime")?);
        let mut q = Zeroizing::new(uint_from_be(&q_bytes, PRIME_BITS, "second prime")?);

        // The constructor below takes the private integers by value and checks
        // the modulus before it owns them in a key that wipes itself, so a
        // mismatch has to be refused here, while they still sit in buffers that
        // do. Every later refusal happens inside such a key.
        let modulus_wide_p = Zeroizing::new(uint_from_be(&p_bytes, MODULUS_BITS, "first prime")?);
        let product = Zeroizing::new(modulus_wide_p.wrapping_mul(&*q));
        let modulus_is_odd = n_bytes[RSA_4096_LEN - 1] & 1 == 1;
        if !modulus_is_odd || *product != n {
            return Err(Ans104Error::Rsa(
                "the JWK primes do not multiply to its modulus".to_string(),
            ));
        }
        let take = |secret: &mut BoxedUint| std::mem::replace(secret, BoxedUint::zero());
        let key = PrivateKey::from_components(n, e, take(&mut d), vec![take(&mut p), take(&mut q)])
            .map_err(|err| Ans104Error::Rsa(err.to_string()))?;

        Ok(Self {
            key,
            owner: n_bytes,
        })
    }

    /// Construct directly from an in-memory RSA private key, deriving the owner
    /// from the key's modulus. The key must be 4096-bit.
    pub fn from_private_key(key: PrivateKey) -> Result<Self, Ans104Error> {
        let owner = key.n_bytes().into_vec();
        if owner.len() != RSA_4096_LEN {
            return Err(Ans104Error::FieldLength {
                field: "owner",
                actual: owner.len(),
                expected: RSA_4096_LEN,
            });
        }
        Ok(Self { key, owner })
    }

    /// Generate a fresh 4096-bit Arweave wallet key from the OS CSPRNG and
    /// return it as full private JWK JSON — the write-side counterpart of
    /// [`Self::from_jwk_json`].
    ///
    /// The JWK carries the complete RFC 7518 private parameter set (`n`, `e`,
    /// `d`, `p`, `q`, `dp`, `dq`, `qi`): this crate's parser reads only the
    /// first five, but ecosystem Arweave tooling (wallets, bundler CLIs,
    /// WebCrypto importers) requires the CRT parameters, so a key generated
    /// here is interchangeable with one any standard wallet produced. The JSON
    /// is returned in a zeroizing buffer; the caller is expected to move it
    /// straight into encrypted storage.
    pub fn generate_jwk_json() -> Result<Zeroizing<String>, Ans104Error> {
        let key = PrivateKey::new(&mut SysRng, RSA_4096_LEN * 8)
            .map_err(|err| Ans104Error::Rsa(err.to_string()))?;
        jwk_json_from_private_key(&key)
    }
}

/// Decode a big-endian JWK integer into a fixed-width big integer.
///
/// Leading zero octets are tolerated (RFC 7518 asks for the minimal encoding,
/// but padded keys exist in the wild); a value that does not fit in `bits` is
/// refused rather than truncated.
fn uint_from_be(bytes: &[u8], bits: u32, field: &'static str) -> Result<BoxedUint, Ans104Error> {
    let significant = bytes
        .iter()
        .position(|&b| b != 0)
        .map_or(&[][..], |start| &bytes[start..]);
    BoxedUint::from_be_slice(significant, bits)
        .map_err(|_| Ans104Error::Rsa(format!("the JWK {field} is too large for a 4096-bit key")))
}

/// The minimal-length big-endian bytes of a secret big integer (a single zero
/// octet for zero), wiping the full-width intermediate buffer.
fn minimal_be_secret(value: &BoxedUint) -> Zeroizing<Vec<u8>> {
    let full = Zeroizing::new(value.to_be_bytes());
    let start = full
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(full.len().saturating_sub(1));
    Zeroizing::new(full[start..].to_vec())
}

/// Serialise an RSA private key as full private JWK JSON (base64url, no
/// padding, big-endian, minimal-length — the RFC 7518 encoding).
///
/// The CRT parameters are computed here from the primes (`dp = d mod p-1`,
/// `dq = d mod q-1`, `qi = q^-1 mod p`) rather than read from the key's
/// optional precomputed state, so the export never depends on whether the key
/// was precomputed.
///
/// Every private intermediate this function owns — the CRT big integers, the
/// big-endian byte buffers, the base64url text of each private field, and the
/// assembled JSON itself — is held in [`Zeroizing`] so it is wiped on drop.
/// The JSON is assembled by hand into one pre-sized buffer: a `serde_json`
/// value tree would hold the private fields in ordinary allocations it never
/// wipes, and a growing buffer could strand partially written copies behind a
/// reallocation.
fn jwk_json_from_private_key(key: &PrivateKey) -> Result<Zeroizing<String>, Ans104Error> {
    let [p, q] = key.primes() else {
        // A multi-prime key cannot be expressed in the two-prime JWK fields
        // Arweave tooling reads; standard generation always yields two primes.
        return Err(Ans104Error::Rsa(
            "a JWK export requires a two-prime RSA key".to_string(),
        ));
    };

    /// `d mod (prime - 1)`, wiping the decremented prime.
    fn crt_exponent(d: &BoxedUint, prime: &BoxedUint) -> Result<Zeroizing<BoxedUint>, Ans104Error> {
        let prime_minus_one = prime
            .wrapping_sub(BoxedUint::one())
            .into_nz()
            .into_option()
            .map(Zeroizing::new)
            .ok_or_else(|| Ans104Error::Rsa("computing a CRT exponent failed".to_string()))?;
        Ok(Zeroizing::new(d.rem(&*prime_minus_one)))
    }

    let dp = crt_exponent(key.d(), p)?;
    let dq = crt_exponent(key.d(), q)?;
    let qi = Zeroizing::new(
        key.crt_coefficient()
            .ok_or_else(|| Ans104Error::Rsa("computing the CRT coefficient failed".to_string()))?,
    );

    /// base64url of a secret big integer, wiping the intermediate byte buffer.
    fn base64url_secret(value: &BoxedUint) -> Zeroizing<String> {
        Zeroizing::new(base64url::encode(&minimal_be_secret(value)))
    }

    let n_b64 = base64url::encode(&key.n_bytes());
    let e_b64 = base64url::encode(&key.e_bytes());
    let d_b64 = base64url_secret(key.d());
    let p_b64 = base64url_secret(p);
    let q_b64 = base64url_secret(q);
    let dp_b64 = base64url_secret(&dp);
    let dq_b64 = base64url_secret(&dq);
    let qi_b64 = base64url_secret(&qi);

    // base64url text never needs JSON escaping, so plain quoting is exact.
    let fields: [(&str, &str); 9] = [
        ("kty", "RSA"),
        ("n", &n_b64),
        ("e", &e_b64),
        ("d", &d_b64),
        ("p", &p_b64),
        ("q", &q_b64),
        ("dp", &dp_b64),
        ("dq", &dq_b64),
        ("qi", &qi_b64),
    ];
    let capacity = 2 + fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + 6)
        .sum::<usize>();
    let mut json = Zeroizing::new(String::with_capacity(capacity));
    json.push('{');
    for (i, (name, value)) in fields.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(name);
        json.push_str("\":\"");
        json.push_str(value);
        json.push('"');
    }
    json.push('}');
    debug_assert!(
        json.len() <= capacity,
        "the pre-sized JWK buffer must never reallocate"
    );
    Ok(json)
}

impl Ans104Signer for ArweaveJwkSigner {
    fn signature_type(&self) -> u16 {
        SIGNATURE_TYPE_ARWEAVE
    }

    fn owner(&self) -> Vec<u8> {
        self.owner.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Ans104Error> {
        // The PSS scheme takes the already-computed message hash. Arweave hashes
        // the 48-byte deep-hash message with SHA-256, then applies PSS with the
        // maximum salt length.
        // The OS CSPRNG supplies both the salt and the blinding factor that
        // masks the private-key operation.
        let digest = Sha256::digest(message);
        let scheme = Pss::<Sha256>::new_with_salt(ARWEAVE_PSS_SALT_LEN);
        self.key
            .sign_with_rng(&mut SysRng, scheme, &digest)
            .map_err(|err| Ans104Error::Rsa(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_length_is_the_arweave_maximum() {
        // 512-byte modulus, 32-byte SHA-256 digest.
        assert_eq!(ARWEAVE_PSS_SALT_LEN, 478);
        assert_eq!(ARWEAVE_PSS_SALT_LEN, RSA_4096_LEN - 32 - 2);
    }

    /// A freshly generated JWK parses back through the read path, carries a
    /// 4096-bit modulus, and the resulting signer produces a signature the
    /// public half verifies. This is the proof the write side (generation)
    /// and the read side (parsing/signing) agree on one JWK format.
    #[test]
    fn generated_jwk_round_trips_and_signs() {
        let jwk = ArweaveJwkSigner::generate_jwk_json().expect("generate a 4096-bit key");
        let signer = ArweaveJwkSigner::from_jwk_json(&jwk).expect("the generated JWK parses");
        assert_eq!(signer.owner().len(), RSA_4096_LEN);

        let message = b"deep-hash message stand-in";
        let signature = signer.sign(message).expect("sign");
        let digest = Sha256::digest(message);
        signer
            .key
            .as_public_key()
            .verify(
                Pss::<Sha256>::new_with_salt(ARWEAVE_PSS_SALT_LEN),
                &digest,
                &signature,
            )
            .expect("the public half verifies the signature");
    }

    /// The exported CRT parameters are arithmetically consistent with the
    /// primes: `qi * q ≡ 1 (mod p)`, `dp = d mod p-1`, `dq = d mod q-1`.
    /// Ecosystem tooling (WebCrypto importers in particular) refuses a private
    /// JWK whose CRT fields are absent or wrong, so this pins the export shape.
    #[test]
    fn generated_jwk_crt_parameters_are_consistent() {
        let jwk = ArweaveJwkSigner::generate_jwk_json().expect("generate a 4096-bit key");
        let value: serde_json::Value = serde_json::from_str(&jwk).expect("the JWK is JSON");
        // Every field is decoded at the modulus width so the arithmetic below
        // runs on equally sized integers.
        let field = |name: &str| -> BoxedUint {
            let text = value[name].as_str().expect("field is a string");
            let bytes = base64url::decode(text).expect("field is base64url");
            BoxedUint::from_be_slice(&bytes, MODULUS_BITS).expect("field fits the modulus width")
        };
        let modulus = |value: BoxedUint| value.into_nz().into_option().expect("non-zero");

        let (d, p, q) = (field("d"), field("p"), field("q"));
        let one = BoxedUint::one();
        assert_eq!(field("dp"), d.rem(&modulus(p.wrapping_sub(&one))));
        assert_eq!(field("dq"), d.rem(&modulus(q.wrapping_sub(&one))));
        assert_eq!(field("qi").mul_mod(&q, &modulus(p)), one);
        assert_eq!(value["kty"], "RSA");
        assert_eq!(value["e"], "AQAB");

        // RFC 7518 asks for the minimal octet string: no field may carry a
        // leading zero octet, whatever width the integer is held in.
        for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
            let bytes = base64url::decode(value[name].as_str().expect("field is a string"))
                .expect("field is base64url");
            assert_ne!(bytes.first(), Some(&0), "{name} has a leading zero octet");
            assert!(!bytes.is_empty(), "{name} is empty");
        }
    }

    /// A secret integer held in a wide fixed-width buffer is exported as the
    /// minimal big-endian octet string, so short values (a CRT exponent with
    /// leading zero bits) never gain padding octets other tooling would reject.
    #[test]
    fn secret_integers_export_as_minimal_octet_strings() {
        let wide = |bytes: &[u8]| BoxedUint::from_be_slice(bytes, MODULUS_BITS).expect("fits");
        assert_eq!(*minimal_be_secret(&wide(&[0x01, 0x00])), [0x01, 0x00]);
        assert_eq!(*minimal_be_secret(&wide(&[0xff])), [0xff]);
        assert_eq!(*minimal_be_secret(&wide(&[])), [0x00]);
    }

    /// A JWK integer decodes into the width the key size fixes: leading zero
    /// octets are tolerated, and a value wider than that is refused rather
    /// than truncated.
    #[test]
    fn jwk_integers_decode_into_a_fixed_width() {
        let padded = uint_from_be(&[0x00, 0x00, 0x01, 0x00], 64, "test").expect("padding is fine");
        assert_eq!(padded, BoxedUint::from(256u64));
        assert_eq!(padded.bits_precision(), 64);
        assert!(matches!(
            uint_from_be(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0], 64, "test"),
            Err(Ans104Error::Rsa(_))
        ));
    }
}
