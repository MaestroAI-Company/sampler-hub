//webauthn verification and replay state
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm};
use sampler_hub_proto::{PasskeyInfo, PasskeyLockedKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALG_ES256: i32 = -7;
pub const ALG_EDDSA: i32 = -8;
pub const ALG_RS256: i32 = -257;
pub const CLOCK_WINDOW_SECS: u64 = 120;
pub const MAX_PASSKEYS_PER_PROFILE: usize = 32;
const CHALLENGE_TTL: Duration = Duration::from_secs(120);
const NONCE_TTL: Duration = Duration::from_secs(150);
const MAX_NONCES: usize = 4096;
const MAX_CHALLENGES: usize = 1024;
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const ANDROID_ORIGIN_PREFIX: &str = "android:apk-key-hash:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    pub id: String,
    pub profile: String,
    pub label: String,
    pub alg: i32,
    pub public_key: String,
    pub rp_id: String,
    pub origin: String,
    pub sign_count: u32,
    #[serde(default)]
    pub locked: Option<PasskeyLockedKey>,
    pub created_at: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
}

impl StoredPasskey {
    pub fn info(&self) -> PasskeyInfo {
        PasskeyInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            rp_id: self.rp_id.clone(),
            has_prf: self.locked.is_some(),
            created_at: self.created_at,
            last_used: self.last_used,
        }
    }
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

pub fn decode_b64url(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(text))
        .context("invalid base64url")
}

pub fn validate_registration(alg: i32, public_key_b64: &str, rp_id: &str, origin: &str) -> Result<()> {
    if !valid_rp_id(rp_id) {
        bail!("invalid relying party id");
    }
    if !origin_matches_rp(origin, rp_id) {
        bail!("origin does not match relying party id");
    }
    let spki = decode_b64url(public_key_b64)?;
    extract_verify_key(alg, &spki)?;
    Ok(())
}

fn valid_rp_id(rp_id: &str) -> bool {
    !rp_id.is_empty()
        && rp_id.len() <= 253
        && !rp_id.starts_with('.')
        && !rp_id.ends_with('.')
        && !rp_id.starts_with('-')
        && !rp_id.ends_with('-')
        && rp_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

pub fn origin_matches_rp(origin: &str, rp_id: &str) -> bool {
    if let Some(hash) = origin.strip_prefix(ANDROID_ORIGIN_PREFIX) {
        return !hash.is_empty() && decode_b64url(hash).is_ok();
    }
    let host_port = if let Some(rest) = origin.strip_prefix("https://") {
        rest
    } else if rp_id == "localhost" {
        match origin.strip_prefix("http://") {
            Some(rest) => rest,
            None => return false,
        }
    } else {
        return false;
    };
    let host_port = host_port.trim_end_matches('/');
    if host_port.contains('/') || host_port.contains('?') || host_port.contains('#') {
        return false;
    }
    match host_port.split_once(':') {
        Some((host, port)) => {
            let host_ok = host == rp_id
                || (rp_id != "localhost" && host.ends_with(&format!(".{rp_id}")));
            host_ok && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => {
            host_port == rp_id
                || (rp_id != "localhost" && host_port.ends_with(&format!(".{rp_id}")))
        }
    }
}

pub fn verify_assertion(
    stored: &StoredPasskey,
    expected_challenge: &[u8],
    auth_data_b64: &str,
    client_data_b64: &str,
    sig_b64: &str,
) -> Result<u32> {
    let auth_data = decode_b64url(auth_data_b64)?;
    let client_data_bytes = decode_b64url(client_data_b64)?;
    let sig = decode_b64url(sig_b64)?;
    if auth_data.len() < 37 {
        bail!("invalid authenticator data");
    }
    let expected_rp: [u8; 32] = Sha256::digest(stored.rp_id.as_bytes()).into();
    if !eq_bytes(&auth_data[..32], &expected_rp) {
        bail!("relying party mismatch");
    }
    if auth_data[32] & (FLAG_UP | FLAG_UV) != (FLAG_UP | FLAG_UV) {
        bail!("user verification required");
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into()?);
    if stored.sign_count > 0 && sign_count > 0 && sign_count <= stored.sign_count {
        bail!("passkey counter did not advance");
    }
    let client_data: ClientData =
        serde_json::from_slice(&client_data_bytes).context("invalid client data")?;
    if client_data.kind != "webauthn.get" {
        bail!("unexpected webauthn ceremony");
    }
    let got_challenge = decode_b64url(&client_data.challenge)?;
    if !eq_bytes(&got_challenge, expected_challenge) {
        bail!("challenge mismatch");
    }
    if client_data.origin != stored.origin && !origin_matches_rp(&client_data.origin, &stored.rp_id) {
        bail!("origin mismatch");
    }
    let spki = decode_b64url(&stored.public_key)?;
    let (alg, key_bytes) = extract_verify_key(stored.alg, &spki)?;
    let client_hash = Sha256::digest(&client_data_bytes);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);
    UnparsedPublicKey::new(alg, key_bytes)
        .verify(&signed, &sig)
        .map_err(|_| anyhow!("invalid passkey signature"))?;
    Ok(sign_count)
}

fn extract_verify_key(
    alg: i32,
    spki_der: &[u8],
) -> Result<(&'static dyn VerificationAlgorithm, Vec<u8>)> {
    let (tag, body, rest) = read_der_tlv(spki_der)?;
    if tag != 0x30 || !rest.is_empty() {
        bail!("invalid spki sequence");
    }
    let (alg_tag, _alg_body, after_alg) = read_der_tlv(body)?;
    if alg_tag != 0x30 {
        bail!("invalid spki algorithm");
    }
    let (key_tag, key_bits, tail) = read_der_tlv(after_alg)?;
    if key_tag != 0x03 || !tail.is_empty() || key_bits.is_empty() || key_bits[0] != 0 {
        bail!("invalid spki bit string");
    }
    let payload = &key_bits[1..];
    match alg {
        ALG_ES256 => {
            if payload.len() != 65 || payload[0] != 0x04 {
                bail!("invalid es256 public key");
            }
            Ok((&ECDSA_P256_SHA256_ASN1, payload.to_vec()))
        }
        ALG_EDDSA => {
            if payload.len() != 32 {
                bail!("invalid ed25519 public key");
            }
            Ok((&ED25519, payload.to_vec()))
        }
        ALG_RS256 => {
            if payload.first() != Some(&0x30) {
                bail!("invalid rs256 public key");
            }
            Ok((&RSA_PKCS1_2048_8192_SHA256, payload.to_vec()))
        }
        other => bail!("unsupported passkey algorithm {other}"),
    }
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first().ok_or_else(|| anyhow!("truncated der"))?;
    let (&first_len, rest) = rest.split_first().ok_or_else(|| anyhow!("truncated der length"))?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            bail!("invalid der length");
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | b as usize;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        bail!("truncated der body");
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

//constant time byte comparison
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

//replay nonces and fallback challenges
#[derive(Default)]
pub struct PasskeyState {
    nonces: Mutex<HashMap<(String, Vec<u8>), Instant>>,
    challenges: Mutex<HashMap<String, ([u8; 32], Instant)>>,
}

impl PasskeyState {
    pub fn claim_nonce(&self, peer_id: &str, nonce: &[u8]) -> Result<()> {
        let mut nonces = self.nonces.lock().unwrap();
        let now = Instant::now();
        nonces.retain(|_, expiry| *expiry > now);
        if nonces.len() >= MAX_NONCES {
            bail!("too many passkey logins in progress");
        }
        let key = (peer_id.to_string(), nonce.to_vec());
        if nonces.contains_key(&key) {
            bail!("passkey assertion already used");
        }
        nonces.insert(key, now + NONCE_TTL);
        Ok(())
    }

    pub fn issue_challenge(&self, peer_id: &str) -> Result<String> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("no system randomness: {e}"))?;
        let mut challenges = self.challenges.lock().unwrap();
        let now = Instant::now();
        challenges.retain(|_, (_, expiry)| *expiry > now);
        if challenges.len() >= MAX_CHALLENGES && !challenges.contains_key(peer_id) {
            bail!("too many passkey challenges in progress");
        }
        challenges.insert(peer_id.to_string(), (bytes, now + CHALLENGE_TTL));
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn take_challenge(&self, peer_id: &str) -> Option<[u8; 32]> {
        let mut challenges = self.challenges.lock().unwrap();
        let (challenge, expiry) = challenges.remove(peer_id)?;
        (expiry > Instant::now()).then_some(challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xff {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn es256_spki(raw_public: &[u8]) -> Vec<u8> {
        //p256 spki algorithm oids
        let alg_id = der_wrap(
            0x30,
            &[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
                0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ],
        );
        let mut bits = vec![0x00];
        bits.extend_from_slice(raw_public);
        let bit_string = der_wrap(0x03, &bits);
        der_wrap(0x30, &[alg_id, bit_string].concat())
    }

    fn ed25519_spki(raw_public: &[u8]) -> Vec<u8> {
        let alg_id = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let mut bits = vec![0x00];
        bits.extend_from_slice(raw_public);
        let bit_string = der_wrap(0x03, &bits);
        der_wrap(0x30, &[alg_id, bit_string].concat())
    }

    fn build_assertion(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        challenge: &[u8],
        origin: &str,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let client_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin,
        });
        let client_bytes = serde_json::to_vec(&client_json).unwrap();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_bytes));
        (auth_data, client_bytes, signed)
    }

    #[test]
    fn verifies_es256_and_rejects_bad_inputs() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let spki_b64 = URL_SAFE_NO_PAD.encode(es256_spki(kp.public_key().as_ref()));
        let stored = StoredPasskey {
            id: "cred-1".into(),
            profile: "prof-1".into(),
            label: "Test".into(),
            alg: ALG_ES256,
            public_key: spki_b64.clone(),
            rp_id: "chat.maestroai.company".into(),
            origin: "https://chat.maestroai.company".into(),
            sign_count: 5,
            locked: None,
            created_at: 1,
            last_used: None,
        };
        validate_registration(ALG_ES256, &spki_b64, &stored.rp_id, &stored.origin).unwrap();

        let challenge = [42u8; 32];
        let (auth, client, signed) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 6, &challenge, &stored.origin);
        let sig = kp.sign(&rng, &signed).unwrap();
        let count = verify_assertion(
            &stored,
            &challenge,
            &URL_SAFE_NO_PAD.encode(&auth),
            &URL_SAFE_NO_PAD.encode(&client),
            &URL_SAFE_NO_PAD.encode(sig.as_ref()),
        )
        .unwrap();
        assert_eq!(count, 6);

        //synced passkey sign count 0 passes
        let (auth0, client0, signed0) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 0, &challenge, &stored.origin);
        let sig0 = kp.sign(&rng, &signed0).unwrap();
        assert_eq!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth0),
                &URL_SAFE_NO_PAD.encode(&client0),
                &URL_SAFE_NO_PAD.encode(sig0.as_ref()),
            )
            .unwrap(),
            0
        );

        //android origin matches
        let android_origin = format!("android:apk-key-hash:{}", URL_SAFE_NO_PAD.encode([1u8; 32]));
        let (autha, clienta, signeda) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 7, &challenge, &android_origin);
        let siga = kp.sign(&rng, &signeda).unwrap();
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&autha),
                &URL_SAFE_NO_PAD.encode(&clienta),
                &URL_SAFE_NO_PAD.encode(siga.as_ref()),
            )
            .is_ok()
        );

        //wrong challenge fails
        assert!(
            verify_assertion(
                &stored,
                &[9u8; 32],
                &URL_SAFE_NO_PAD.encode(&auth),
                &URL_SAFE_NO_PAD.encode(&client),
                &URL_SAFE_NO_PAD.encode(sig.as_ref()),
            )
            .is_err()
        );

        //wrong rp id fails
        let (auth_rp, client_rp, signed_rp) =
            build_assertion("evil.example", FLAG_UP | FLAG_UV, 6, &challenge, &stored.origin);
        let sig_rp = kp.sign(&rng, &signed_rp).unwrap();
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth_rp),
                &URL_SAFE_NO_PAD.encode(&client_rp),
                &URL_SAFE_NO_PAD.encode(sig_rp.as_ref()),
            )
            .is_err()
        );

        //wrong origin fails
        let (auth_o, client_o, signed_o) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 6, &challenge, "https://evil.example");
        let sig_o = kp.sign(&rng, &signed_o).unwrap();
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth_o),
                &URL_SAFE_NO_PAD.encode(&client_o),
                &URL_SAFE_NO_PAD.encode(sig_o.as_ref()),
            )
            .is_err()
        );

        //missing uv fails
        let (auth_uv, client_uv, signed_uv) =
            build_assertion(&stored.rp_id, FLAG_UP, 6, &challenge, &stored.origin);
        let sig_uv = kp.sign(&rng, &signed_uv).unwrap();
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth_uv),
                &URL_SAFE_NO_PAD.encode(&client_uv),
                &URL_SAFE_NO_PAD.encode(sig_uv.as_ref()),
            )
            .is_err()
        );

        //non increasing sign count fails
        let (auth_sc, client_sc, signed_sc) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 5, &challenge, &stored.origin);
        let sig_sc = kp.sign(&rng, &signed_sc).unwrap();
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth_sc),
                &URL_SAFE_NO_PAD.encode(&client_sc),
                &URL_SAFE_NO_PAD.encode(sig_sc.as_ref()),
            )
            .is_err()
        );
    }

    #[test]
    fn verifies_ed25519_and_replay_guard() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let spki_b64 = URL_SAFE_NO_PAD.encode(ed25519_spki(kp.public_key().as_ref()));
        let stored = StoredPasskey {
            id: "cred-ed".into(),
            profile: "prof-1".into(),
            label: "Ed".into(),
            alg: ALG_EDDSA,
            public_key: spki_b64,
            rp_id: "localhost".into(),
            origin: "http://localhost:8081".into(),
            sign_count: 0,
            locked: None,
            created_at: 1,
            last_used: None,
        };
        let challenge = [3u8; 32];
        let (auth, client, signed) =
            build_assertion(&stored.rp_id, FLAG_UP | FLAG_UV, 0, &challenge, &stored.origin);
        let sig = kp.sign(&signed);
        assert!(
            verify_assertion(
                &stored,
                &challenge,
                &URL_SAFE_NO_PAD.encode(&auth),
                &URL_SAFE_NO_PAD.encode(&client),
                &URL_SAFE_NO_PAD.encode(sig.as_ref()),
            )
            .is_ok()
        );

        let state = PasskeyState::default();
        state.claim_nonce("peer-1", b"nonce-1234567890").unwrap();
        assert!(state.claim_nonce("peer-1", b"nonce-1234567890").is_err());
        let issued = state.issue_challenge("peer-1").unwrap();
        let taken = state.take_challenge("peer-1").unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(taken), issued);
        assert!(state.take_challenge("peer-1").is_none());
    }

    #[test]
    fn origin_matches_rp_allows_https_subdomains() {
        assert!(origin_matches_rp("https://beta.chat.maestroai.company", "chat.maestroai.company"));
        assert!(origin_matches_rp("https://chat.maestroai.company", "chat.maestroai.company"));
        assert!(!origin_matches_rp("https://evilchat.maestroai.company", "chat.maestroai.company"));
        assert!(!origin_matches_rp("http://beta.chat.maestroai.company", "chat.maestroai.company"));
    }
}
