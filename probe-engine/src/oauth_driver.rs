use crate::config::OAuthConfig;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OAuthBaselineArtifacts {
    pub auth_code: String,
    pub state: String,
    pub code_verifier: String,
    pub code_challenge: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum DriverError {
    InteractiveConsentRequired,
    EndpointUnreachable(String),
    ExchangeFailed(String),
    MissingArtifact(String),
    InvalidConfig(String),
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DriverError::InteractiveConsentRequired => write!(
                f,
                "Target authorize_url returned interactive login HTML page. A pre-authenticated test session cookie or direct code grant is required."
            ),
            DriverError::EndpointUnreachable(msg) => write!(f, "Endpoint unreachable: {}", msg),
            DriverError::ExchangeFailed(msg) => write!(f, "Token exchange failed: {}", msg),
            DriverError::MissingArtifact(msg) => write!(f, "Missing expected OAuth artifact: {}", msg),
            DriverError::InvalidConfig(msg) => write!(f, "Invalid OAuth configuration: {}", msg),
        }
    }
}

impl std::error::Error for DriverError {}

pub struct OAuthFlowDriver;

impl OAuthFlowDriver {
    pub fn generate_pkce() -> (String, String) {
        let raw_verifier = format!("pkce_verifier_{}_{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let mut hasher = Sha256::new();
        hasher.update(raw_verifier.as_bytes());
        let hash = hasher.finalize();
        let challenge = URL_SAFE_NO_PAD.encode(hash);
        (raw_verifier, challenge)
    }

    pub fn obtain_auth_code_and_state(
        client: &reqwest::blocking::Client,
        config: &OAuthConfig,
        code_challenge: &str,
    ) -> Result<(String, String), DriverError> {
        let state = uuid::Uuid::new_v4().to_string();
        let url = format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
            config.authorize_url,
            urlencoding::encode(&config.client_id),
            urlencoding::encode(&config.redirect_uri),
            state,
            code_challenge
        );

        let res = client
            .get(&url)
            .send()
            .map_err(|e| DriverError::EndpointUnreachable(e.to_string()))?;

        let status = res.status();
        let headers = res.headers().clone();

        // Check if server redirected (301, 302, 303, 307, 308)
        if status.is_redirection() {
            if let Some(loc_header) = headers.get(reqwest::header::LOCATION) {
                if let Ok(loc_str) = loc_header.to_str() {
                    if let Some((_, query)) = loc_str.split_once('?') {
                        let mut returned_code = None;
                        let mut returned_state = None;
                        for pair in query.split('&') {
                            if let Some((k, v)) = pair.split_once('=') {
                                if k == "code" {
                                    returned_code = Some(v.to_string());
                                } else if k == "state" {
                                    returned_state = Some(v.to_string());
                                }
                            }
                        }
                        if let (Some(code), Some(st)) = (returned_code, returned_state) {
                            return Ok((code, st));
                        }
                    }
                }
            }
        }

        // If status is 200 with HTML body, user consent/login is required
        let body = res.text().unwrap_or_default();
        if status.is_success() && (body.contains("<html") || body.contains("<form") || body.contains("login")) {
            return Err(DriverError::InteractiveConsentRequired);
        }

        Err(DriverError::MissingArtifact(format!(
            "Authorize URL did not return a redirection with 'code' parameter (Status: {})",
            status
        )))
    }

    pub fn exchange_code_for_tokens(
        client: &reqwest::blocking::Client,
        config: &OAuthConfig,
        code: &str,
        code_verifier: &str,
    ) -> Result<(String, Option<String>, Option<String>), DriverError> {
        let mut form_params = HashMap::new();
        form_params.insert("grant_type", "authorization_code");
        form_params.insert("code", code);
        form_params.insert("redirect_uri", &config.redirect_uri);
        form_params.insert("client_id", &config.client_id);
        form_params.insert("code_verifier", code_verifier);

        let mut req = client.post(&config.token_url).form(&form_params);

        // Inject client_secret if present (confidential client authentication)
        if let Some(secret) = &config.client_secret {
            req = req.basic_auth(&config.client_id, Some(secret));
        }

        let res = req
            .send()
            .map_err(|e| DriverError::EndpointUnreachable(e.to_string()))?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().unwrap_or_default();
            return Err(DriverError::ExchangeFailed(format!(
                "Token exchange returned HTTP {}: {}",
                status, body
            )));
        }

        let json_val: serde_json::Value = res
            .json()
            .map_err(|e| DriverError::ExchangeFailed(format!("Malformed JSON response: {}", e)))?;

        let access_token = json_val
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::MissingArtifact("Response missing access_token".to_string()))?
            .to_string();

        let refresh_token = json_val
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let id_token = json_val
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Ok((access_token, refresh_token, id_token))
    }

    pub fn mint_baseline_artifacts(
        client: &reqwest::blocking::Client,
        config: &OAuthConfig,
    ) -> Result<OAuthBaselineArtifacts, DriverError> {
        let (code_verifier, code_challenge) = Self::generate_pkce();
        let (auth_code, state) = Self::obtain_auth_code_and_state(client, config, &code_challenge)?;
        let (access_token, refresh_token, id_token) =
            Self::exchange_code_for_tokens(client, config, &auth_code, &code_verifier)?;

        Ok(OAuthBaselineArtifacts {
            auth_code,
            state,
            code_verifier,
            code_challenge,
            access_token,
            refresh_token,
            id_token,
        })
    }
}

mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut encoded = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
        encoded
    }
}
