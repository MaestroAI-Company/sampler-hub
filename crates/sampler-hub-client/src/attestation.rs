use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const RSA_ALGO_ID: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(
    not(all(target_family = "wasm", target_os = "unknown")),
    derive(uniffi::Record)
)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyPublicKey {
    pub alg: i32,
    pub public_key: String,
}

#[derive(Debug)]
enum Cbor {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(Cbor, Cbor)>),
    Other,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_byte(&mut self) -> Result<u8> {
        let byte = *self.data.get(self.pos).context("truncated cbor")?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).context("cbor length overflow")?;
        let slice = self.data.get(self.pos..end).context("truncated cbor")?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, info: u8) -> Result<u64> {
        match info {
            0..=23 => Ok(info as u64),
            24 => Ok(self.read_byte()? as u64),
            25 => Ok(u16::from_be_bytes(self.read_bytes(2)?.try_into()?) as u64),
            26 => Ok(u32::from_be_bytes(self.read_bytes(4)?.try_into()?) as u64),
            27 => Ok(u64::from_be_bytes(self.read_bytes(8)?.try_into()?)),
            _ => bail!("unsupported cbor length"),
        }
    }

    fn read_value(&mut self) -> Result<Cbor> {
        let head = self.read_byte()?;
        let major = head >> 5;
        let info = head & 0x1f;
        match major {
            0 => Ok(Cbor::Uint(self.read_arg(info)?)),
            1 => {
                let n = self.read_arg(info)?;
                let value = i64::try_from(n)
                    .map_err(|_| anyhow!("cbor integer overflow"))?
                    .checked_add(1)
                    .map(|v| -v)
                    .context("cbor integer overflow")?;
                Ok(Cbor::Neg(value))
            }
            2 => {
                let len = usize::try_from(self.read_arg(info)?)?;
                Ok(Cbor::Bytes(self.read_bytes(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(info)?)?;
                let text = std::str::from_utf8(self.read_bytes(len)?)?;
                Ok(Cbor::Text(text.to_string()))
            }
            4 => {
                let len = usize::try_from(self.read_arg(info)?)?;
                for _ in 0..len {
                    self.read_value()?;
                }
                Ok(Cbor::Other)
            }
            5 => {
                let len = usize::try_from(self.read_arg(info)?)?;
                let mut entries = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    entries.push((self.read_value()?, self.read_value()?));
                }
                Ok(Cbor::Map(entries))
            }
            6 => {
                self.read_arg(info)?;
                self.read_value()?;
                Ok(Cbor::Other)
            }
            7 => {
                if matches!(info, 24..=27) {
                    self.read_arg(info)?;
                }
                Ok(Cbor::Other)
            }
            _ => bail!("invalid cbor major type"),
        }
    }
}

fn find_int(map: &[(Cbor, Cbor)], key: i64) -> Option<&Cbor> {
    map.iter().find_map(|(k, v)| match k {
        Cbor::Uint(n) if i64::try_from(*n).ok() == Some(key) => Some(v),
        Cbor::Neg(n) if *n == key => Some(v),
        _ => None,
    })
}

fn as_i64(val: &Cbor) -> Option<i64> {
    match val {
        Cbor::Uint(n) => i64::try_from(*n).ok(),
        Cbor::Neg(n) => Some(*n),
        _ => None,
    }
}

fn as_bytes(val: &Cbor) -> Option<&[u8]> {
    match val {
        Cbor::Bytes(bytes) => Some(bytes.as_slice()),
        _ => None,
    }
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let trimmed = &bytes[start..];
    //positive integer needs leading zero byte
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0);
        padded.extend_from_slice(trimmed);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn rsa_spki(n: &[u8], e: &[u8]) -> Result<Vec<u8>> {
    if n.is_empty() || e.is_empty() {
        bail!("invalid rsa key");
    }
    let mut seq = Vec::new();
    seq.extend_from_slice(&der_int(n));
    seq.extend_from_slice(&der_int(e));
    let pkcs1 = der_tlv(0x30, &seq);
    let mut bit_string = Vec::with_capacity(1 + pkcs1.len());
    bit_string.push(0);
    bit_string.extend_from_slice(&pkcs1);
    let mut spki_body = Vec::with_capacity(RSA_ALGO_ID.len() + 4 + bit_string.len());
    spki_body.extend_from_slice(&RSA_ALGO_ID);
    spki_body.extend_from_slice(&der_tlv(0x03, &bit_string));
    Ok(der_tlv(0x30, &spki_body))
}

fn cose_to_spki(cose: &[(Cbor, Cbor)]) -> Result<(i32, Vec<u8>)> {
    let kty = find_int(cose, 1)
        .and_then(as_i64)
        .context("missing cose kty")?;
    let alg = find_int(cose, 3)
        .and_then(as_i64)
        .context("missing cose alg")?;
    match (kty, alg) {
        (2, -7) => {
            let crv = find_int(cose, -1).and_then(as_i64);
            let x = find_int(cose, -2).and_then(as_bytes);
            let y = find_int(cose, -3).and_then(as_bytes);
            if crv != Some(1) {
                bail!("unsupported ec curve");
            }
            let (Some(x), Some(y)) = (x, y) else {
                bail!("missing ec coordinates");
            };
            if x.len() != 32 || y.len() != 32 {
                bail!("invalid p256 coordinate length");
            }
            let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + 64);
            spki.extend_from_slice(&P256_SPKI_PREFIX);
            spki.extend_from_slice(x);
            spki.extend_from_slice(y);
            Ok((-7, spki))
        }
        (1, -8) => {
            let crv = find_int(cose, -1).and_then(as_i64);
            let x = find_int(cose, -2).and_then(as_bytes);
            if crv != Some(6) {
                bail!("unsupported okp curve");
            }
            let x = x.context("missing ed25519 key")?;
            if x.len() != 32 {
                bail!("invalid ed25519 key length");
            }
            let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
            spki.extend_from_slice(&ED25519_SPKI_PREFIX);
            spki.extend_from_slice(x);
            Ok((-8, spki))
        }
        (3, -257) => {
            let n = find_int(cose, -1)
                .and_then(as_bytes)
                .context("missing rsa modulus")?;
            let e = find_int(cose, -2)
                .and_then(as_bytes)
                .context("missing rsa exponent")?;
            Ok((-257, rsa_spki(n, e)?))
        }
        _ => bail!("unsupported passkey algorithm"),
    }
}

pub fn public_key_from_attestation(attestation_b64: &str) -> Result<PasskeyPublicKey> {
    let raw = URL_SAFE_NO_PAD
        .decode(attestation_b64.trim_end_matches('='))
        .context("invalid attestation base64url")?;
    let mut reader = Reader { data: &raw, pos: 0 };
    let Cbor::Map(entries) = reader.read_value()? else {
        bail!("attestation object must be a map");
    };
    let auth_data = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (Cbor::Text(name), Cbor::Bytes(bytes)) if name == "authData" => Some(bytes.as_slice()),
            _ => None,
        })
        .context("missing authData")?;
    //rpIdHash 32, flags 1, signCount 4, aaguid 16, credIdLen 2
    if auth_data.len() < 55 {
        bail!("truncated authData");
    }
    if auth_data[32] & 0x40 == 0 {
        bail!("missing attested credential data");
    }
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cose_start = 55usize
        .checked_add(cred_len)
        .context("credential id overflow")?;
    let cose_bytes = auth_data.get(cose_start..).context("missing cose key")?;
    let mut cose_reader = Reader {
        data: cose_bytes,
        pos: 0,
    };
    let Cbor::Map(cose) = cose_reader.read_value()? else {
        bail!("cose key must be a map");
    };
    let (alg, spki) = cose_to_spki(&cose)?;
    Ok(PasskeyPublicKey {
        alg,
        public_key: URL_SAFE_NO_PAD.encode(spki),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if bytes.len() < 24 {
            out.push(0x40 | bytes.len() as u8);
        } else {
            out.push(0x58);
            out.push(bytes.len() as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    fn cbor_text(text: &str) -> Vec<u8> {
        let mut out = vec![0x60 | text.len() as u8];
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn wrap_attestation(cose: Vec<u8>) -> String {
        let mut auth_data = vec![0u8; 32];
        auth_data.push(0x45);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&2u16.to_be_bytes());
        auth_data.extend_from_slice(&[0xaa, 0xbb]);
        auth_data.extend_from_slice(&cose);
        let mut obj = vec![0xa1];
        obj.extend_from_slice(&cbor_text("authData"));
        obj.extend_from_slice(&cbor_bytes(&auth_data));
        URL_SAFE_NO_PAD.encode(obj)
    }

    #[test]
    fn parses_es256_attestation() {
        let x = [0x11u8; 32];
        let y = [0x22u8; 32];
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cose.extend_from_slice(&cbor_bytes(&x));
        cose.push(0x22);
        cose.extend_from_slice(&cbor_bytes(&y));
        let parsed = public_key_from_attestation(&wrap_attestation(cose)).unwrap();
        assert_eq!(parsed.alg, -7);
        let spki = URL_SAFE_NO_PAD.decode(&parsed.public_key).unwrap();
        assert_eq!(spki.len(), P256_SPKI_PREFIX.len() + 64);
        assert_eq!(&spki[..P256_SPKI_PREFIX.len()], &P256_SPKI_PREFIX);
        assert_eq!(&spki[P256_SPKI_PREFIX.len()..P256_SPKI_PREFIX.len() + 32], &x);
        assert_eq!(&spki[P256_SPKI_PREFIX.len() + 32..], &y);
    }

    #[test]
    fn parses_eddsa_attestation() {
        let x = [0x33u8; 32];
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21];
        cose.extend_from_slice(&cbor_bytes(&x));
        let parsed = public_key_from_attestation(&wrap_attestation(cose)).unwrap();
        assert_eq!(parsed.alg, -8);
        let spki = URL_SAFE_NO_PAD.decode(&parsed.public_key).unwrap();
        assert_eq!(spki.len(), ED25519_SPKI_PREFIX.len() + 32);
        assert_eq!(&spki[ED25519_SPKI_PREFIX.len()..], &x);
    }

    #[test]
    fn parses_rs256_attestation() {
        let n = [0x80u8; 32];
        let e = [0x01, 0x00, 0x01];
        let mut cose = vec![0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20];
        cose.extend_from_slice(&cbor_bytes(&n));
        cose.push(0x21);
        cose.extend_from_slice(&cbor_bytes(&e));
        let parsed = public_key_from_attestation(&wrap_attestation(cose)).unwrap();
        assert_eq!(parsed.alg, -257);
        let spki = URL_SAFE_NO_PAD.decode(&parsed.public_key).unwrap();
        assert_eq!(spki[0], 0x30);
        assert!(spki.windows(RSA_ALGO_ID.len()).any(|w| w == RSA_ALGO_ID));
    }

    #[test]
    fn rejects_invalid_attestation() {
        assert!(public_key_from_attestation("not-cbor").is_err());
        let short = URL_SAFE_NO_PAD.encode([0xa1, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a', 0x41, 0x00]);
        assert!(public_key_from_attestation(&short).is_err());
    }
}
