//! Pure-Rust SSD v2.1 Cryptography & Protocol Core (`p2p-crypto`).
//!
//! 100% wire-compatible with `shared/crypto_v21.py`:
//! - RFC 8785 (JCS) deterministic JSON serialization (strict integer-only `*_cents`)
//! - `ROUND_HALF_UP` integer commission arithmetic (zero floating point)
//! - BIP-39 24-word mnemonic -> 64-byte Master Seed -> HKDF-SHA256 Boss key derivation
//! - Ed25519 request, payload, and Node R `relay_sig` signing / verification
//! - X25519 ephemeral ECDH + HKDF-SHA256 + zlib + XChaCha20-Poly1305 (with AAD) envelopes
//! - Zero-knowledge `.p2pbackup` encrypted snapshot export / restore
//! - Offline SVG QR code generation

use std::io::{Read, Write};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use qrcode::{render::svg, EcLevel, QrCode};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

pub const PROTOCOL_VERSION: &str = "2.1";
pub const BIP39_HKDF_SALT: &[u8] = b"P2PServiceApp-v2.1";
pub const BOSS_SIGN_INFO: &[u8] = b"boss-ed25519-sign-v1";
pub const BOSS_ENC_INFO: &[u8] = b"boss-x25519-enc-v1";
pub const BOSS_BACKUP_INFO: &[u8] = b"boss-backup-aead-v1";
pub const ENVELOPE_HKDF_INFO: &[u8] = b"P2PServiceApp-v2.1-envelope";
pub const BACKUP_AAD: &[u8] = b"P2PServiceApp-v2.1-backup";
pub const GENESIS_HASH: &str = "GENESIS";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("Floating-point numbers are forbidden in SSD v2.1 financial payloads; use integer *_cents")]
    FloatForbidden,
    #[error("Invalid hex encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("Invalid base64 encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Envelope decryption or AAD verification failed")]
    DecryptionFailed,
    #[error("Ed25519 signature verification failed")]
    BadSignature,
    #[error("Context mismatch: {0}")]
    BindingMismatch(String),
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// RFC 8785 (JCS) Canonical JSON
// ---------------------------------------------------------------------------

fn jcs_write(val: &Value, out: &mut String) -> Result<(), CryptoError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(CryptoError::FloatForbidden);
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s)?);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                jcs_write(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: sort keys by UTF-16 code unit sequence
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                jcs_write(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn jcs_canonicalize(val: &Value) -> Result<Vec<u8>, CryptoError> {
    let mut out = String::with_capacity(256);
    jcs_write(val, &mut out)?;
    Ok(out.into_bytes())
}

// ---------------------------------------------------------------------------
// Commission Math (Integer Cents, strict ROUND_HALF_UP)
// ---------------------------------------------------------------------------

pub fn calculate_commission_cents(
    price_cents: i64,
    commission_type: &str,
    commission_value: i64,
) -> Result<i64, CryptoError> {
    match commission_type {
        "PERCENTAGE_BPS" => {
            let sign: i128 = if price_cents < 0 { -1 } else { 1 };
            let abs_price = (price_cents as i128).abs();
            let bps = commission_value as i128;
            let rounded = (abs_price * bps + 5_000) / 10_000;
            Ok((sign * rounded) as i64)
        }
        "FIXED_CENTS" => {
            if price_cents < 0 {
                Ok(-commission_value.abs())
            } else {
                Ok(commission_value.abs())
            }
        }
        other => Err(CryptoError::InvalidInput(format!(
            "Unsupported commission_type: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// HKDF-SHA256 & BIP-39 Boss Key Derivation (SSD v2.1 §3.2)
// ---------------------------------------------------------------------------

pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32 bytes is always valid HKDF-SHA256 length");
    okm
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BossDerivedKeys {
    pub mnemonic: String,
    pub sign_sk_hex: String,
    pub verify_pub_hex: String,
    pub encrypt_sk_hex: String,
    pub encrypt_pub_hex: String,
    pub backup_key_hex: String,
}

pub fn generate_boss_mnemonic() -> String {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    Mnemonic::from_entropy_in(Language::English, &entropy)
        .expect("32-byte entropy yields 24 words")
        .to_string()
}

pub fn derive_boss_keys_from_mnemonic(phrase: &str) -> Result<BossDerivedKeys, CryptoError> {
    let normalized: String = phrase
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|_| CryptoError::InvalidInput("Invalid BIP-39 mnemonic phrase".to_string()))?;
    let master_seed = mnemonic.to_seed("");

    let sign_seed = hkdf_sha256_32(&master_seed, BIP39_HKDF_SALT, BOSS_SIGN_INFO);
    let enc_seed = hkdf_sha256_32(&master_seed, BIP39_HKDF_SALT, BOSS_ENC_INFO);
    let backup_key = hkdf_sha256_32(&master_seed, BIP39_HKDF_SALT, BOSS_BACKUP_INFO);

    let sign_sk = SigningKey::from_bytes(&sign_seed);
    let verify_pub = sign_sk.verifying_key();

    let enc_sk = X25519Secret::from(enc_seed);
    let enc_pub = X25519PublicKey::from(&enc_sk);

    Ok(BossDerivedKeys {
        mnemonic: normalized,
        sign_sk_hex: hex::encode(sign_seed),
        verify_pub_hex: hex::encode(verify_pub.to_bytes()),
        encrypt_sk_hex: hex::encode(enc_seed),
        encrypt_pub_hex: hex::encode(enc_pub.to_bytes()),
        backup_key_hex: hex::encode(backup_key),
    })
}

// ---------------------------------------------------------------------------
// Keypair Generation & Ed25519 Helpers
// ---------------------------------------------------------------------------

pub fn generate_ed25519_keypair() -> (String, String) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (hex::encode(sk.to_bytes()), hex::encode(vk.to_bytes()))
}

pub fn generate_x25519_keypair() -> (String, String) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let sk = X25519Secret::from(bytes);
    let pk = X25519PublicKey::from(&sk);
    (hex::encode(bytes), hex::encode(pk.to_bytes()))
}

pub fn validate_ed25519_pub_hex(pub_hex: &str) -> Result<String, CryptoError> {
    let norm = pub_hex.trim().to_ascii_lowercase();
    let bytes = hex::decode(&norm)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("verify_pub_key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| CryptoError::InvalidInput("invalid Ed25519 public key".into()))?;
    Ok(norm)
}

pub fn validate_x25519_pub_hex(pub_hex: &str) -> Result<String, CryptoError> {
    let norm = pub_hex.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Ok(String::new());
    }
    let bytes = hex::decode(&norm)?;
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidInput(
            "encrypt_pub_key must be 32 bytes".into(),
        ));
    }
    Ok(norm)
}

pub fn ed25519_sign_hex(sign_sk_hex: &str, message: &[u8]) -> Result<String, CryptoError> {
    let raw = hex::decode(sign_sk_hex.trim())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("Ed25519 secret key must be 32 bytes".into()))?;
    let sk = SigningKey::from_bytes(&arr);
    let sig = sk.sign(message);
    Ok(hex::encode(sig.to_bytes()))
}

pub fn ed25519_verify_hex(verify_pub_hex: &str, message: &[u8], sig_hex: &str) -> bool {
    let Ok(pub_bytes) = hex::decode(verify_pub_hex.trim()) else {
        return false;
    };
    let Ok(pub_arr): Result<[u8; 32], _> = pub_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// Request Layer Authentication (SSD v2.1 §3.3 & node_r)
// ---------------------------------------------------------------------------

pub fn canonical_request_message(
    method: &str,
    path: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = sha256_hex(body);
    format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        timestamp,
        nonce,
        body_hash
    )
    .into_bytes()
}

pub fn sign_http_request(
    sign_sk_hex: &str,
    method: &str,
    path: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> Result<String, CryptoError> {
    let msg = canonical_request_message(method, path, timestamp, nonce, body);
    ed25519_sign_hex(sign_sk_hex, &msg)
}

// ---------------------------------------------------------------------------
// Node R Relay Receipt Signature (SSD v2.1 §3.4)
// ---------------------------------------------------------------------------

pub fn relay_sig_message(
    client_record_id: &str,
    encrypted_envelope: &[u8],
    relay_received_at: &str,
) -> Vec<u8> {
    format!(
        "{}|{}|{}",
        client_record_id,
        sha256_hex(encrypted_envelope),
        relay_received_at
    )
    .into_bytes()
}

pub fn sign_relay_receipt(
    relay_sk_hex: &str,
    client_record_id: &str,
    encrypted_envelope: &[u8],
    relay_received_at: &str,
) -> Result<String, CryptoError> {
    let msg = relay_sig_message(client_record_id, encrypted_envelope, relay_received_at);
    ed25519_sign_hex(relay_sk_hex, &msg)
}

pub fn verify_relay_receipt(
    relay_verify_pub_hex: &str,
    client_record_id: &str,
    encrypted_envelope: &[u8],
    relay_received_at: &str,
    relay_sig_hex: &str,
) -> bool {
    let msg = relay_sig_message(client_record_id, encrypted_envelope, relay_received_at);
    ed25519_verify_hex(relay_verify_pub_hex, &msg, relay_sig_hex)
}

// ---------------------------------------------------------------------------
// Sign-then-Encrypt Hybrid Envelope (SSD v2.1 §3.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct InnerEnvelope {
    canonical_bytes_b64: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct WireEnvelope {
    protocol_version: String,
    ephemeral_pub_key: String,
    nonce: String,
    ciphertext_with_tag: String,
}

#[derive(Debug, Clone)]
pub struct SealedEnvelope {
    pub canonical_bytes: Vec<u8>,
    pub payload_hash_hex: String,
    pub sender_signature_hex: String,
    pub envelope_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OpenedEnvelope {
    pub payload: Value,
    pub canonical_bytes: Vec<u8>,
    pub payload_hash_hex: String,
    pub sender_signature_hex: String,
}

fn envelope_aad(device_id: &str, item_id: &str) -> Vec<u8> {
    format!("{device_id}|{item_id}|v{PROTOCOL_VERSION}").into_bytes()
}

pub fn seal_envelope(
    payload: &Value,
    sender_sign_sk_hex: &str,
    recipient_encrypt_pub_hex: &str,
    device_id: &str,
    item_id: &str,
) -> Result<SealedEnvelope, CryptoError> {
    let canonical_bytes = jcs_canonicalize(payload)?;
    let payload_hash_hex = sha256_hex(&canonical_bytes);
    let sender_signature_hex = ed25519_sign_hex(sender_sign_sk_hex, &canonical_bytes)?;

    let inner = InnerEnvelope {
        canonical_bytes_b64: B64.encode(&canonical_bytes),
        signature: sender_signature_hex.clone(),
    };
    let inner_json = serde_json::to_vec(&inner)?;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&inner_json)
        .map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| CryptoError::InvalidInput(e.to_string()))?;

    let mut eph_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_bytes);
    let eph_sk = X25519Secret::from(eph_bytes);
    let eph_pub = X25519PublicKey::from(&eph_sk);

    let recip_raw = hex::decode(recipient_encrypt_pub_hex.trim())?;
    let recip_arr: [u8; 32] = recip_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("recipient X25519 pubkey must be 32 bytes".into()))?;
    let recip_pub = X25519PublicKey::from(recip_arr);

    let shared = eph_sk.diffie_hellman(&recip_pub);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub.as_bytes());
    salt[32..].copy_from_slice(recip_pub.as_bytes());
    let sym_key = hkdf_sha256_32(shared.as_bytes(), &salt, ENVELOPE_HKDF_INFO);

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&sym_key));
    let aad = envelope_aad(device_id, item_id);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &compressed,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let wire = WireEnvelope {
        protocol_version: PROTOCOL_VERSION.to_string(),
        ephemeral_pub_key: hex::encode(eph_pub.as_bytes()),
        nonce: hex::encode(nonce_bytes),
        ciphertext_with_tag: B64.encode(ct),
    };
    let envelope_bytes = serde_json::to_vec(&wire)?;

    Ok(SealedEnvelope {
        canonical_bytes,
        payload_hash_hex,
        sender_signature_hex,
        envelope_bytes,
    })
}

pub fn open_envelope(
    envelope_bytes: &[u8],
    recipient_encrypt_sk_hex: &str,
    sender_verify_pub_hex: &str,
    expected_device_id: &str,
    expected_item_id: &str,
    inner_device_field: &str,
    inner_id_field: &str,
) -> Result<OpenedEnvelope, CryptoError> {
    let wire: WireEnvelope = serde_json::from_slice(envelope_bytes)?;
    if wire.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::InvalidInput(format!(
            "Unsupported protocol_version: {}",
            wire.protocol_version
        )));
    }

    let eph_raw = hex::decode(wire.ephemeral_pub_key.trim())?;
    let eph_arr: [u8; 32] = eph_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("invalid ephemeral_pub_key length".into()))?;
    let eph_pub = X25519PublicKey::from(eph_arr);

    let nonce_raw = hex::decode(wire.nonce.trim())?;
    let nonce_arr: [u8; 24] = nonce_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("invalid nonce length".into()))?;
    let ct = B64.decode(wire.ciphertext_with_tag.trim())?;

    let sk_raw = hex::decode(recipient_encrypt_sk_hex.trim())?;
    let sk_arr: [u8; 32] = sk_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("invalid recipient secret key length".into()))?;
    let recip_sk = X25519Secret::from(sk_arr);
    let recip_pub = X25519PublicKey::from(&recip_sk);

    let shared = recip_sk.diffie_hellman(&eph_pub);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph_pub.as_bytes());
    salt[32..].copy_from_slice(recip_pub.as_bytes());
    let sym_key = hkdf_sha256_32(shared.as_bytes(), &salt, ENVELOPE_HKDF_INFO);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&sym_key));
    let aad = envelope_aad(expected_device_id, expected_item_id);
    let compressed = cipher
        .decrypt(
            XNonce::from_slice(&nonce_arr),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut decoder = ZlibDecoder::new(compressed.as_slice());
    let mut inner_raw = Vec::new();
    decoder
        .read_to_end(&mut inner_raw)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let inner: InnerEnvelope = serde_json::from_slice(&inner_raw)?;

    let canonical_bytes = B64.decode(inner.canonical_bytes_b64.trim())?;
    if !ed25519_verify_hex(sender_verify_pub_hex, &canonical_bytes, &inner.signature) {
        return Err(CryptoError::BadSignature);
    }

    let payload: Value = serde_json::from_slice(&canonical_bytes)?;
    let obj = payload
        .as_object()
        .ok_or_else(|| CryptoError::InvalidInput("Payload must be a JSON object".into()))?;

    let inner_dev = obj
        .get(inner_device_field)
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if inner_dev != expected_device_id {
        return Err(CryptoError::BindingMismatch(format!(
            "Device ID mismatch: outer={expected_device_id:?}, inner={inner_dev:?}"
        )));
    }

    let inner_id = obj
        .get(inner_id_field)
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if inner_id != expected_item_id {
        return Err(CryptoError::BindingMismatch(format!(
            "Item ID mismatch: outer={expected_item_id:?}, inner={inner_id:?}"
        )));
    }

    let payload_hash_hex = sha256_hex(&canonical_bytes);
    Ok(OpenedEnvelope {
        payload,
        canonical_bytes,
        payload_hash_hex,
        sender_signature_hex: inner.signature,
    })
}

// ---------------------------------------------------------------------------
// Zero-Knowledge Encrypted Backup Snapshots (SSD v2.1 §1 & §3.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct BackupWrapper {
    format: String,
    nonce: String,
    ciphertext_with_tag: String,
}

pub fn encrypt_backup_snapshot(snapshot: &Value, backup_key_hex: &str) -> Result<Vec<u8>, CryptoError> {
    let key_raw = hex::decode(backup_key_hex.trim())?;
    let key_arr: [u8; 32] = key_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("backup key must be 32 bytes".into()))?;

    let plaintext = serde_json::to_vec(snapshot)?;
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&plaintext)
        .map_err(|e| CryptoError::InvalidInput(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| CryptoError::InvalidInput(e.to_string()))?;

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key_arr));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &compressed,
                aad: BACKUP_AAD,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let wrapper = BackupWrapper {
        format: "P2PServiceApp-Backup-v2.1".to_string(),
        nonce: hex::encode(nonce_bytes),
        ciphertext_with_tag: B64.encode(ct),
    };
    Ok(serde_json::to_vec(&wrapper)?)
}

pub fn decrypt_backup_snapshot(blob: &[u8], backup_key_hex: &str) -> Result<Value, CryptoError> {
    let key_raw = hex::decode(backup_key_hex.trim())?;
    let key_arr: [u8; 32] = key_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("backup key must be 32 bytes".into()))?;

    let wrapper: BackupWrapper = serde_json::from_slice(blob)?;
    if wrapper.format != "P2PServiceApp-Backup-v2.1" {
        return Err(CryptoError::InvalidInput("Unrecognized backup format".into()));
    }
    let nonce_raw = hex::decode(wrapper.nonce.trim())?;
    let nonce_arr: [u8; 24] = nonce_raw
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("invalid backup nonce".into()))?;
    let ct = B64.decode(wrapper.ciphertext_with_tag.trim())?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key_arr));
    let compressed = cipher
        .decrypt(
            XNonce::from_slice(&nonce_arr),
            Payload {
                msg: &ct,
                aad: BACKUP_AAD,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut decoder = ZlibDecoder::new(compressed.as_slice());
    let mut plaintext = Vec::new();
    decoder
        .read_to_end(&mut plaintext)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

// ---------------------------------------------------------------------------
// Boss Access PIN Hashing (PBKDF2-HMAC-SHA256, 100k rounds — Python compatible)
// ---------------------------------------------------------------------------

type HmacSha256 = Hmac<Sha256>;

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
    mac.update(&salt_block);
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..iterations {
        let mut mac_i = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
        mac_i.update(&u);
        u = mac_i.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

pub fn hash_pin(pin: &str) -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let dk = pbkdf2_hmac_sha256_32(pin.as_bytes(), &salt, 100_000);
    format!("pbkdf2_sha256${}${}", hex::encode(salt), hex::encode(dk))
}

pub fn verify_pin(pin: &str, stored: &str) -> bool {
    let mut parts = stored.splitn(3, '$');
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(salt_hex) = parts.next() else {
        return false;
    };
    let Some(hash_hex) = parts.next() else {
        return false;
    };
    if scheme != "pbkdf2_sha256" {
        return false;
    }
    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    let Ok(expected) = hex::decode(hash_hex) else {
        return false;
    };
    let dk = pbkdf2_hmac_sha256_32(pin.as_bytes(), &salt, 100_000);
    expected.len() == 32 && bool::from(dk.ct_eq(&expected))
}

pub fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

// ---------------------------------------------------------------------------
// Offline SVG QR Code Helper
// ---------------------------------------------------------------------------

pub fn generate_pairing_token() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn make_qr_svg(data: &str) -> String {
    match QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M) {
        Ok(code) => code
            .render::<svg::Color<'_>>()
            .min_dimensions(180, 180)
            .quiet_zone(true)
            .dark_color(svg::Color("#0f172a"))
            .light_color(svg::Color("#ffffff"))
            .build(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_jcs_sorting_and_float_rejection() {
        let v = json!({"b": 1, "a": 2, "z": {"d": 4, "c": 3}});
        assert_eq!(
            jcs_canonicalize(&v).unwrap(),
            br#"{"a":2,"b":1,"z":{"c":3,"d":4}}"#
        );
        let bad = json!({"price": 12.5});
        assert!(matches!(jcs_canonicalize(&bad), Err(CryptoError::FloatForbidden)));
    }

    #[test]
    fn test_commission_half_up() {
        assert_eq!(calculate_commission_cents(1235, "PERCENTAGE_BPS", 3333).unwrap(), 412);
        assert_eq!(calculate_commission_cents(100, "PERCENTAGE_BPS", 50).unwrap(), 1);
        assert_eq!(calculate_commission_cents(-100, "PERCENTAGE_BPS", 50).unwrap(), -1);
        assert_eq!(calculate_commission_cents(10000, "FIXED_CENTS", 2500).unwrap(), 2500);
        assert_eq!(calculate_commission_cents(-10000, "FIXED_CENTS", 2500).unwrap(), -2500);
    }

    #[test]
    fn test_bip39_and_backup_roundtrip() {
        let phrase = generate_boss_mnemonic();
        assert_eq!(phrase.split_whitespace().count(), 24);
        let k1 = derive_boss_keys_from_mnemonic(&phrase).unwrap();
        let k2 = derive_boss_keys_from_mnemonic(&phrase).unwrap();
        assert_eq!(k1, k2);

        let snap = json!({"ledger": [1, 2, 3], "shop": "Zen"});
        let blob = encrypt_backup_snapshot(&snap, &k1.backup_key_hex).unwrap();
        assert_eq!(decrypt_backup_snapshot(&blob, &k2.backup_key_hex).unwrap(), snap);

        let other = derive_boss_keys_from_mnemonic(&generate_boss_mnemonic()).unwrap();
        assert!(decrypt_backup_snapshot(&blob, &other.backup_key_hex).is_err());
    }

    #[test]
    fn test_seal_open_envelope_and_aad_binding() {
        let (t_sk, t_pub) = generate_ed25519_keypair();
        let (b_enc_sk, b_enc_pub) = generate_x25519_keypair();
        let payload = json!({"device_id": "T1001", "record_id": "REC-1", "custom_price_cents": 12000});

        let sealed = seal_envelope(&payload, &t_sk, &b_enc_pub, "T1001", "REC-1").unwrap();
        let opened = open_envelope(
            &sealed.envelope_bytes,
            &b_enc_sk,
            &t_pub,
            "T1001",
            "REC-1",
            "device_id",
            "record_id",
        )
        .unwrap();
        assert_eq!(opened.payload["custom_price_cents"], 12000);

        // Wrong outer device_id fails AAD
        assert!(open_envelope(
            &sealed.envelope_bytes,
            &b_enc_sk,
            &t_pub,
            "T9999",
            "REC-1",
            "device_id",
            "record_id",
        )
        .is_err());
    }
}
