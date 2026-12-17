use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetConfig {
    pub oauth: Option<OAuthConfig>,
    pub api_key: Option<ApiKeyConfig>,
    pub session: Option<SessionConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConfig {
    pub authorize_url: String,
    pub callback_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub unregistered_redirect_uri: String,
    pub id_token_validation_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyConfig {
    pub read_endpoint: String,
    pub write_endpoint: String,
    pub valid_readonly_key: String,
    pub header_name: Option<String>,
    pub rate_limit_test_endpoint: String,
    #[serde(default = "default_rate_limit_count")]
    pub rate_limit_request_count: u32,
    pub error_triggering_request: ErrorTriggeringRequest,
}

fn default_rate_limit_count() -> u32 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorTriggeringRequest {
    pub endpoint: String,
    pub malformed_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    pub login_url: String,
    pub protected_endpoint: String,
    pub csrf_target_endpoint: String,
    pub logout_url: String,
    /// Send the login as an HTML form instead of JSON.
    #[serde(default)]
    pub login_as_form: bool,
    /// A change the test user is allowed to make at `csrf_target_endpoint`.
    #[serde(default = "default_csrf_body")]
    pub csrf_body: String,
    #[serde(default = "default_csrf_content_type")]
    pub csrf_content_type: String,
    pub test_credentials: TestCredentials,
}

fn default_csrf_body() -> String {
    r#"{"email": "iff-sentinel-test@example.com"}"#.to_string()
}

fn default_csrf_content_type() -> String {
    "text/plain".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCredentials {
    pub username: String,
    pub password: String,
}

#[derive(Debug)]
pub enum ConfigError {
    FileNotFound(String),
    ReadError(String),
    ParseError(String),
    MissingSection(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::FileNotFound(path) => write!(f, "Configuration file not found: {}", path),
            ConfigError::ReadError(err) => write!(f, "Failed to read configuration file: {}", err),
            ConfigError::ParseError(err) => write!(f, "Failed to parse target.toml: {}", err),
            ConfigError::MissingSection(section) => {
                write!(f, "Missing required config section: [{}]", section)
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl TargetConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        if !path_ref.exists() {
            return Err(ConfigError::FileNotFound(path_ref.display().to_string()));
        }

        let content = fs::read_to_string(path_ref).map_err(|e| ConfigError::ReadError(e.to_string()))?;

        let config: TargetConfig =
            toml::from_str(&content).map_err(|e| ConfigError::ParseError(e.to_string()))?;

        Ok(config)
    }

    pub fn validate_for_category(&self, category: Option<&str>) -> Result<(), ConfigError> {
        match category {
            Some("oauth") => {
                if self.oauth.is_none() {
                    return Err(ConfigError::MissingSection("oauth".to_string()));
                }
            }
            Some("api_key") => {
                if self.api_key.is_none() {
                    return Err(ConfigError::MissingSection("api_key".to_string()));
                }
            }
            Some("session") => {
                if self.session.is_none() {
                    return Err(ConfigError::MissingSection("session".to_string()));
                }
            }
            None => {
                // If no filter, at least one section must be configured
                if self.oauth.is_none() && self.api_key.is_none() && self.session.is_none() {
                    return Err(ConfigError::ParseError(
                        "target.toml does not define any category sections ([oauth], [api_key], [session])"
                            .to_string(),
                    ));
                }
            }
            Some(unknown) => {
                return Err(ConfigError::ParseError(format!(
                    "Unknown probe category filter: '{}'. Valid categories: oauth, api_key, session",
                    unknown
                )));
            }
        }
        Ok(())
    }

    pub fn has_section(&self, category: &str) -> bool {
        match category {
            "oauth" => self.oauth.is_some(),
            "api_key" => self.api_key.is_some(),
            "session" => self.session.is_some(),
            _ => false,
        }
    }

    /// Every address the checks send requests to.
    pub fn urls(&self) -> Vec<&str> {
        let mut urls = Vec::new();
        if let Some(c) = &self.oauth {
            urls.extend(
                [&c.authorize_url, &c.callback_url, &c.token_url, &c.redirect_uri].map(String::as_str),
            );
            urls.extend(c.id_token_validation_endpoint.as_deref());
        }
        if let Some(c) = &self.api_key {
            urls.extend(
                [&c.read_endpoint, &c.write_endpoint, &c.rate_limit_test_endpoint].map(String::as_str),
            );
            urls.push(&c.error_triggering_request.endpoint);
        }
        if let Some(c) = &self.session {
            let own = [&c.login_url, &c.protected_endpoint, &c.csrf_target_endpoint, &c.logout_url];
            urls.extend(own.map(String::as_str));
        }
        urls
    }

    /// The first address that is not on this computer, or is not a valid http(s) address.
    pub fn first_remote_url(&self) -> Option<&str> {
        self.urls().into_iter().find(|url| !is_local(url))
    }
}

fn is_local(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else { return false };
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let is_loopback = host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    matches!(url.scheme(), "http" | "https") && (host == "localhost" || is_loopback)
}

#[cfg(test)]
mod tests {
    use super::is_local;

    #[test]
    fn knows_what_is_local() {
        for url in ["http://localhost:1/a", "https://127.0.0.1", "http://[::1]:80/"] {
            assert!(is_local(url), "{url}");
        }
        for url in [
            "http://localhost.evil.example/",
            "http://127.0.0.1.evil.example",
            "http://a@evil.example",
            "file:///x",
            "x",
        ] {
            assert!(!is_local(url), "{url}");
        }
    }
}
