//! Certificate signer: local ML-DSA-65 (dev) or AWS KMS EXTERNAL_MU (prod).

use engine::canon::{decode_hex_lower, hex_encode};
use engine::cert::{external_mu, pubkey_from_seed, pubkey_from_spki, sign_dev};
use engine::zeroize::Zeroizing;
use serde::Deserialize;
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyKey {
    pub pubkey: String,
    #[serde(default)]
    pub retired_at: Option<i64>,
}

/// Parse `REDEAL_LEGACY_KEYS`. Validates strict `mldsa65:` + 3904 lowercase
/// hex pubkeys and rejects duplicates across current ∪ legacy.
pub fn parse_legacy_keys(env_val: Option<&str>, current: &str) -> Result<Vec<LegacyKey>, String> {
    let raw = match env_val {
        Some(s) if !s.trim().is_empty() => s,
        _ => return Ok(Vec::new()),
    };
    let parsed: Vec<LegacyKey> =
        serde_json::from_str(raw).map_err(|e| format!("legacy keys: {e}"))?;
    let mut seen: Vec<String> = vec![current.to_string()];
    let mut out = Vec::new();
    for k in parsed {
        let ok = k
            .pubkey
            .strip_prefix("mldsa65:")
            .and_then(decode_hex_lower)
            .map(|b| b.len())
            .unwrap_or_default()
            == 1952;
        if !ok {
            return Err("legacy pubkey format".to_string());
        }
        if seen.iter().any(|s| s == &k.pubkey) {
            return Err("duplicate pubkey".to_string());
        }
        seen.push(k.pubkey.clone());
        out.push(k);
    }
    Ok(out)
}

pub enum CertSigner {
    Dev {
        seed: Zeroizing<[u8; 32]>,
        pubkey: Vec<u8>,
    },
    AwsKms {
        kms: aws_sdk_kms::Client,
        key_id: String,
        pubkey: Vec<u8>,
    },
    #[cfg(test)]
    Failing,
    #[cfg(test)]
    Flaky {
        remaining: Arc<AtomicU32>,
        pubkey: Vec<u8>,
    },
}

impl CertSigner {
    pub fn dev(seed: [u8; 32]) -> Self {
        let pubkey = pubkey_from_seed(&seed);
        CertSigner::Dev {
            seed: Zeroizing::new(seed),
            pubkey,
        }
    }

    #[cfg(test)]
    pub fn flaky(remaining: Arc<AtomicU32>) -> Self {
        CertSigner::Flaky {
            remaining,
            pubkey: pubkey_from_seed(&[7u8; 32]),
        }
    }

    pub fn pubkey(&self) -> &[u8] {
        match self {
            CertSigner::Dev { pubkey, .. } | CertSigner::AwsKms { pubkey, .. } => pubkey,
            #[cfg(test)]
            CertSigner::Failing => &[],
            #[cfg(test)]
            CertSigner::Flaky { pubkey, .. } => pubkey,
        }
    }

    pub fn current_pubkey_str(&self) -> String {
        format!("mldsa65:{}", hex_encode(self.pubkey()))
    }

    pub async fn build_prod(key_id: &str) -> Result<Self, String> {
        use aws_sdk_kms::config::retry::RetryConfig;
        use aws_sdk_kms::config::timeout::TimeoutConfig;
        let sdk_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .load()
            .await;
        let timeout = TimeoutConfig::builder()
            .connect_timeout(Duration::from_secs(2))
            .operation_attempt_timeout(Duration::from_secs(2))
            .build();
        let kms = aws_sdk_kms::Client::from_conf(
            aws_sdk_kms::config::Builder::from(&sdk_config)
                .retry_config(RetryConfig::disabled())
                .timeout_config(timeout)
                .build(),
        );
        let resp = kms
            .get_public_key()
            .key_id(key_id)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let der = resp
            .public_key()
            .ok_or_else(|| "missing public key".to_string())?;
        let pubkey = pubkey_from_spki(der.as_ref()).ok_or_else(|| "bad SPKI".to_string())?;
        Ok(CertSigner::AwsKms {
            kms,
            key_id: key_id.to_string(),
            pubkey,
        })
    }

    pub async fn sign(&self, payload_jcs: &[u8]) -> Result<Vec<u8>, ()> {
        match self {
            CertSigner::Dev { seed, .. } => match sign_dev(seed, payload_jcs) {
                Some(sig) if sig.len() == 3309 => Ok(sig),
                _ => Err(()),
            },
            CertSigner::AwsKms {
                kms,
                key_id,
                pubkey,
            } => {
                let mu = external_mu(pubkey, payload_jcs);
                let resp = kms
                    .sign()
                    .key_id(key_id.as_str())
                    .signing_algorithm(aws_sdk_kms::types::SigningAlgorithmSpec::MlDsaShake256)
                    .message_type(aws_sdk_kms::types::MessageType::ExternalMu)
                    .message(aws_sdk_kms::primitives::Blob::new(mu))
                    .send()
                    .await
                    .map_err(|_| ())?;
                let sig = resp.signature().ok_or(())?;
                if sig.as_ref().len() != 3309 {
                    return Err(());
                }
                Ok(sig.as_ref().to_vec())
            }
            #[cfg(test)]
            CertSigner::Failing => Err(()),
            #[cfg(test)]
            CertSigner::Flaky { remaining, .. } => {
                if remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                    .is_ok()
                {
                    Err(())
                } else {
                    match sign_dev(&[7u8; 32], payload_jcs) {
                        Some(sig) if sig.len() == 3309 => Ok(sig),
                        _ => Err(()),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_parse_ok_and_dup() {
        let pk = format!("mldsa65:{}", "ab".repeat(1952));
        let cur = format!("mldsa65:{}", "cd".repeat(1952));
        let env = format!(r#"[{{"pubkey":"{pk}","retired_at":42}}]"#);
        let got = parse_legacy_keys(Some(&env), &cur).expect("parse");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].retired_at, Some(42));
        let dup = format!(r#"[{{"pubkey":"{cur}"}}]"#);
        assert!(parse_legacy_keys(Some(&dup), &cur).is_err());
        assert!(parse_legacy_keys(Some("[]"), &cur).is_ok());
        assert!(parse_legacy_keys(None, &cur).is_ok());
        let bad = r#"[{"pubkey":"mldsa65:zz"}]"#.to_string();
        assert!(parse_legacy_keys(Some(&bad), &cur).is_err());
    }

    #[tokio::test]
    async fn failing_signer_errors() {
        assert!(CertSigner::Failing.sign(b"x").await.is_err());
        let ok = CertSigner::dev([3u8; 32]);
        let sig = ok.sign(b"payload").await.expect("dev signs");
        assert_eq!(sig.len(), 3309);
    }
}
