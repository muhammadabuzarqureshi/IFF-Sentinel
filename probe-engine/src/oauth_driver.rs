//! The normal OAuth login, used as the starting point of every OAuth check.

use crate::config::OAuthConfig;
use crate::probes::{send, Stop};
use crate::redact;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::LOCATION;
use reqwest::Url;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The result of sending the user to the login server and back.
pub struct Authorization {
    pub code: String,
    pub state: String,
    pub verifier: String,
    /// The full callback address the server redirected to.
    pub location: String,
}

pub struct Tokens {
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
}

pub fn new_verifier() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn authorize_url(c: &OAuthConfig, redirect_uri: &str, state: &str, challenge: &str) -> String {
    let query = [
        ("response_type", "code"),
        ("client_id", &c.client_id),
        ("redirect_uri", redirect_uri),
        ("state", state),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ];
    match Url::parse_with_params(&c.authorize_url, query) {
        Ok(url) => url.to_string(),
        Err(_) => c.authorize_url.clone(),
    }
}

/// Asks for a code the normal way, with the registered redirect address.
pub fn authorize(client: &Client, c: &OAuthConfig) -> Result<Authorization, Stop> {
    let state = Uuid::new_v4().to_string();
    let verifier = new_verifier();
    let url = authorize_url(c, &c.redirect_uri, &state, &challenge(&verifier));
    let reply = send(client.get(&url), "The authorize endpoint")?;
    let status = reply.status();
    let location = reply.headers().get(LOCATION).and_then(|v| v.to_str().ok()).map(String::from);

    let Some(location) = location.filter(|_| status.is_redirection()) else {
        let hint = if status.is_success() {
            ". It shows a page, so it probably wants a person to log in. Use a test client that is approved automatically"
        } else {
            ""
        };
        return Err(Stop::new(
            format!("a normal login request did not give a code (HTTP {}){hint}", status.as_u16()),
            format!("GET {url} returned HTTP {}", status.as_u16()),
        ));
    };
    if !location.starts_with(&c.redirect_uri) {
        return Err(Stop::new(
            "the server redirected to a different address than redirect_uri",
            format!("Location: {location}"),
        ));
    }
    let query: Vec<(String, String)> =
        Url::parse(&location).map(|u| u.query_pairs().into_owned().collect()).unwrap_or_default();
    let field = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    match (field("code"), field("state")) {
        (Some(code), Some(returned)) if returned == state => {
            Ok(Authorization { code, state, verifier, location })
        }
        (Some(_), _) => Err(Stop::new("the server did not send back the same state", "")),
        _ => Err(Stop::new("the redirect did not contain a code", format!("Location: {location}"))),
    }
}

fn token_request(client: &Client, c: &OAuthConfig, fields: &[(&str, &str)]) -> RequestBuilder {
    let request = client.post(&c.token_url).form(fields);
    match &c.client_secret {
        Some(secret) => request.basic_auth(&c.client_id, Some(secret)),
        None => request,
    }
}

/// Exchanges a code for tokens, with or without a PKCE verifier.
pub fn exchange(client: &Client, c: &OAuthConfig, code: &str, verifier: Option<&str>) -> RequestBuilder {
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &c.redirect_uri),
        ("client_id", &c.client_id),
    ];
    fields.extend(verifier.map(|v| ("code_verifier", v)));
    token_request(client, c, &fields)
}

pub fn refresh(client: &Client, c: &OAuthConfig, token: &str) -> RequestBuilder {
    token_request(
        client,
        c,
        &[("grant_type", "refresh_token"), ("refresh_token", token), ("client_id", &c.client_id)],
    )
}

/// The complete normal login, up to the tokens.
pub fn get_tokens(client: &Client, c: &OAuthConfig) -> Result<Tokens, Stop> {
    let auth = authorize(client, c)?;
    let reply = send(exchange(client, c, &auth.code, Some(&auth.verifier)), "The token endpoint")?;
    let status = reply.status();
    let body = reply.text().unwrap_or_default();
    if !status.is_success() {
        return Err(Stop::new(
            format!("a normal code exchange failed (HTTP {})", status.as_u16()),
            redact::body(&body, &[&auth.code]),
        ));
    }
    let json: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| Stop::new("the token endpoint did not return JSON", e.to_string()))?;
    let field = |name: &str| json.get(name).and_then(|v| v.as_str()).map(String::from);
    if field("access_token").is_none() {
        return Err(Stop::new("the token endpoint did not give an access token", redact::body(&body, &[])));
    }
    Ok(Tokens { refresh_token: field("refresh_token"), id_token: field("id_token") })
}
