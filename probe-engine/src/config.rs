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
    pub third_party_resource_url: String,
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
    pub test_credentials: TestCredentials,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCredentials {
    pub username: String,
    pub password: String,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum ConfigError {
    FileNotFound(String),
    ReadError(String),
    ParseError(String),
    MissingSection(String),
    MissingField { section: String, field: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::FileNotFound(path) => write!(f, "Configuration file not found: {}", path),
            ConfigError::ReadError(err) => write!(f, "Failed to read configuration file: {}", err),
            ConfigError::ParseError(err) => write!(f, "Failed to parse target.toml: {}", err),
            ConfigError::MissingSection(section) => write!(f, "Missing required config section: [{}]", section),
            ConfigError::MissingField { section, field } => write!(f, "Missing required field '{}' in section [{}]", field, section),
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

        let content = fs::read_to_string(path_ref)
            .map_err(|e| ConfigError::ReadError(e.to_string()))?;

        let config: TargetConfig = toml::from_str(&content)
            .map_err(|e| ConfigError::ParseError(e.to_string()))?;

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
                    return Err(ConfigError::ParseError("target.toml does not define any category sections ([oauth], [api_key], [session])".to_string()));
                }
            }
            Some(unknown) => {
                return Err(ConfigError::ParseError(format!("Unknown probe category filter: '{}'. Valid categories: oauth, api_key, session", unknown)));
            }
        }
        Ok(())
    }
}
