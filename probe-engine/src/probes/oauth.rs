use super::{classify, missing, send, verdict, CheckResult, Outcome, Probe, Reply, Stop};
use crate::config::{OAuthConfig, TargetConfig};
use crate::oauth_driver::{self as driver, Authorization, Tokens};
use crate::redact;
use crate::report::{RequestSent, ResultStatus, Severity};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::blocking::{Client, Response};
use reqwest::header::{LOCATION, REFERRER_POLICY};
use serde_json::{json, Value};

pub fn probes() -> Vec<Probe> {
    vec![
        Probe {
            id: "oauth_state_replay",
            category: "oauth",
            description: "Can a login callback be used twice?",
            severity: Severity::High,
            expected: "The first callback works and the same callback is refused the second time",
            check: state_replay,
        },
        Probe {
            id: "oauth_pkce_stripping",
            category: "oauth",
            description: "Can a code be exchanged without the right PKCE verifier?",
            severity: Severity::High,
            expected:
                "The exchange works with the right code_verifier and is refused with none or a wrong one",
            check: pkce_stripping,
        },
        Probe {
            id: "oauth_redirect_uri_manipulation",
            category: "oauth",
            description: "Are unknown redirect addresses refused?",
            severity: Severity::High,
            expected: "The server never sends the user or a code to an address that is not registered",
            check: redirect_uri,
        },
        Probe {
            id: "oauth_token_leakage_referrer",
            category: "oauth",
            description: "Can the code in the callback address reach other sites?",
            severity: Severity::Medium,
            expected:
                "The callback page has a safe Referrer-Policy or redirects to an address without the code",
            check: referrer_leak,
        },
        Probe {
            id: "oauth_refresh_token_reuse",
            category: "oauth",
            description: "Can an old refresh token be used again?",
            severity: Severity::High,
            expected: "A refresh token works once and is refused after that",
            check: refresh_reuse,
        },
        Probe {
            id: "oauth_id_token_validation",
            category: "oauth",
            description: "Are changed ID tokens refused?",
            severity: Severity::High,
            expected:
                "The real ID token is accepted; changed claims, a broken signature and alg=none are refused",
            check: id_token_validation,
        },
    ]
}

// --- Rules ---

/// `first` and `second` are the status and Location of the two identical callbacks.
pub fn eval_state_replay(first: (u16, Option<&str>), second: (u16, Option<&str>)) -> ResultStatus {
    if !(200..=399).contains(&first.0) {
        return ResultStatus::Error;
    }
    if !(300..=399).contains(&second.0) {
        return verdict(&[classify(second.0)]);
    }
    match second.1 {
        Some(to) if first.1 == Some(to) => ResultStatus::Fail,
        Some(to) if ["error", "invalid", "denied", "login"].iter().any(|w| to.to_lowercase().contains(w)) => {
            ResultStatus::Pass
        }
        _ => ResultStatus::Error,
    }
}

/// The normal request already got a redirect with a code, so a refusal here means something.
pub fn eval_redirect_uri(
    status: u16,
    location: Option<&str>,
    body: &str,
    unregistered: &str,
) -> ResultStatus {
    if location.is_some_and(|to| to.starts_with(unregistered)) {
        return ResultStatus::Fail;
    }
    match status {
        300..=399 if location.is_some() => ResultStatus::Pass,
        200..=299 if body.contains(unregistered) => ResultStatus::Fail,
        // A page, not a redirect. It can be an error page or a consent page: a person must look.
        200..=299 => ResultStatus::Error,
        _ => verdict(&[classify(status)]),
    }
}

/// True if the policy never sends the path or query to another site.
pub fn is_safe_policy(header: &str) -> bool {
    const SAFE: [&str; 6] = [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "origin",
        "origin-when-cross-origin",
    ];
    const UNSAFE: [&str; 2] = ["unsafe-url", "no-referrer-when-downgrade"];
    // With a list, browsers use the last value they know.
    header
        .split(',')
        .map(|p| p.trim().to_lowercase())
        .rfind(|p| SAFE.contains(&p.as_str()) || UNSAFE.contains(&p.as_str()))
        .is_some_and(|p| SAFE.contains(&p.as_str()))
}

pub fn eval_referrer_leak(status: u16, location: Option<&str>, policy: Option<&str>) -> ResultStatus {
    match status {
        300..=399 => match location {
            Some(to) if !has_secret(to) => ResultStatus::Pass,
            Some(_) => ResultStatus::Fail,
            None => ResultStatus::Error,
        },
        200..=299 if policy.is_some_and(is_safe_policy) => ResultStatus::Pass,
        200..=299 => ResultStatus::Fail,
        _ => ResultStatus::Error,
    }
}

fn has_secret(url: &str) -> bool {
    ["?code=", "&code=", "token="].iter().any(|p| url.contains(p))
}

/// Three forged versions of a real token, or None if it is not a JWT.
pub fn forge_tokens(id_token: &str) -> Option<[(&'static str, String); 3]> {
    let parts: Vec<&str> = id_token.split('.').collect();
    let [header, payload, signature] = parts[..] else { return None };
    let mut claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let mut signature_bytes = URL_SAFE_NO_PAD.decode(signature).ok()?;
    *signature_bytes.first_mut()? ^= 0xFF;

    // Still valid JSON with every claim in place, so only a signature check can catch it.
    claims.as_object_mut()?.insert("sub".into(), json!("iff-sentinel-someone-else"));
    let changed = URL_SAFE_NO_PAD.encode(claims.to_string());
    let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);

    Some([
        ("changed user", format!("{header}.{changed}.{signature}")),
        ("broken signature", format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(signature_bytes))),
        ("alg=none", format!("{none}.{changed}.")),
    ])
}

// --- Checks ---

fn section(config: &TargetConfig) -> Result<&OAuthConfig, Stop> {
    config.oauth.as_ref().ok_or_else(|| missing("oauth"))
}

fn location(reply: &Response) -> Option<String> {
    reply.headers().get(LOCATION).and_then(|v| v.to_str().ok()).map(String::from)
}

fn form_request(url: &str, body: &str) -> Option<RequestSent> {
    Some(RequestSent {
        method: "POST".into(),
        url: url.into(),
        headers: Default::default(),
        body: Some(body.into()),
    })
}

fn get_request(url: String) -> Option<RequestSent> {
    Some(RequestSent { method: "GET".into(), url, headers: Default::default(), body: None })
}

fn state_replay(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let Authorization { code, state, .. } = driver::authorize(client, c)?;
    let url = format!("{}?code={}&state={}", c.callback_url, code, state);

    let mut answers = Vec::new();
    for _ in 0..2 {
        let reply = send(client.get(&url), "The callback")?;
        answers.push((reply.status().as_u16(), location(&reply), reply.text().unwrap_or_default()));
    }
    let [(first, first_to, _), (second, second_to, body)] = &answers[..] else { unreachable!() };

    let result = eval_state_replay((*first, first_to.as_deref()), (*second, second_to.as_deref()));
    let actual = match result {
        ResultStatus::Pass => {
            format!("The callback worked once (HTTP {first}) and was then refused (HTTP {second})")
        }
        ResultStatus::Fail => format!("The same callback was accepted twice (HTTP {first}, HTTP {second})"),
        ResultStatus::Error => {
            format!("Could not check: the callbacks answered HTTP {first} and HTTP {second}")
        }
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!("First: HTTP {first}\nSecond: HTTP {second}\n{}", redact::body(body, &[&code])),
        request: get_request(format!("{}?code=[code]&state=[state]", c.callback_url)),
    })
}

fn pkce_stripping(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    driver::get_tokens(client, c)?;

    let mut replies = Vec::new();
    let mut evidence = "With the right verifier: accepted".to_string();
    for (name, verifier) in [("no verifier", None), ("a wrong verifier", Some(driver::new_verifier()))] {
        let auth = driver::authorize(client, c)?;
        let reply = send(driver::exchange(client, c, &auth.code, verifier.as_deref()), "The token endpoint")?;
        let status = reply.status().as_u16();
        let body = redact::body(&reply.text().unwrap_or_default(), &[&auth.code]);
        evidence += &format!("\nWith {name}: HTTP {status}\n{body}");
        replies.push((name, status));
    }

    let result = verdict(&replies.iter().map(|(_, s)| classify(*s)).collect::<Vec<_>>());
    let summary = replies.iter().map(|(n, s)| format!("{n}: HTTP {s}")).collect::<Vec<_>>().join(", ");
    let actual = match result {
        ResultStatus::Pass => format!("The exchange needs the right verifier ({summary})"),
        ResultStatus::Fail => format!("A code was exchanged without the right verifier ({summary})"),
        ResultStatus::Error => format!("Could not check: the answers are unclear ({summary})"),
    };
    Ok(Outcome {
        result,
        actual,
        evidence,
        request: form_request(
            &c.token_url,
            "grant_type=authorization_code&code=[code]&code_verifier=[none, then wrong]",
        ),
    })
}

fn redirect_uri(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    driver::authorize(client, c)?;

    let url = driver::authorize_url(
        c,
        &c.unregistered_redirect_uri,
        "iff-state",
        &driver::challenge(&driver::new_verifier()),
    );
    let reply = send(client.get(&url), "The authorize endpoint")?;
    let status = reply.status().as_u16();
    let to = location(&reply);
    let body = reply.text().unwrap_or_default();

    let result = eval_redirect_uri(status, to.as_deref(), &body, &c.unregistered_redirect_uri);
    let actual = match result {
        ResultStatus::Pass => format!("The unknown address was refused (HTTP {status})"),
        ResultStatus::Fail => {
            format!("The server used the unknown address {} (HTTP {status})", c.unregistered_redirect_uri)
        }
        ResultStatus::Error => format!(
            "Could not check: HTTP {status} without a clear refusal. Open the address and look at the page"
        ),
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!(
            "HTTP {status}\nLocation: {}\n{}",
            to.as_deref().map(redact::address).as_deref().unwrap_or("none"),
            redact::body(&body, &[])
        ),
        request: get_request(url),
    })
}

fn referrer_leak(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let auth = driver::authorize(client, c)?;
    let reply = send(client.get(&auth.location), "The callback")?;
    let status = reply.status().as_u16();
    let to = location(&reply);
    let policy = reply.headers().get(REFERRER_POLICY).and_then(|v| v.to_str().ok()).map(String::from);

    let result = eval_referrer_leak(status, to.as_deref(), policy.as_deref());
    let actual = match (&result, &policy) {
        (ResultStatus::Pass, _) if to.is_some() => "The callback moves on to an address without the code".to_string(),
        (ResultStatus::Pass, p) => format!("The callback page sets Referrer-Policy: {}", p.as_deref().unwrap_or("")),
        (ResultStatus::Fail, Some(p)) => format!("The callback page sets Referrer-Policy: {p}, so links on it can reveal the code"),
        (ResultStatus::Fail, None) => "The callback page shows the code in its address and sets no Referrer-Policy. Current browsers hide it by default, older ones do not".to_string(),
        (ResultStatus::Error, _) => format!("Could not check: the callback answered HTTP {status}"),
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!(
            "Callback: HTTP {status}\nReferrer-Policy: {}\nLocation: {}",
            policy.as_deref().unwrap_or("none"),
            to.as_deref().map(redact::address).as_deref().unwrap_or("none"),
        ),
        request: get_request(redact::body(&auth.location, &[&auth.code])),
    })
}

fn refresh_reuse(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let Tokens { refresh_token: Some(token), .. } = driver::get_tokens(client, c)? else {
        return Err(Stop::new("the token endpoint did not give a refresh token", ""));
    };

    let first = send(driver::refresh(client, c, &token), "The token endpoint")?.status().as_u16();
    if classify(first) != Reply::Accepted {
        return Err(Stop::new(
            format!("the first, normal refresh failed (HTTP {first})"),
            format!("POST {} returned HTTP {first}, expected 2xx", c.token_url),
        ));
    }
    let reply = send(driver::refresh(client, c, &token), "The token endpoint")?;
    let second = reply.status().as_u16();
    let body = redact::body(&reply.text().unwrap_or_default(), &[&token]);

    let result = verdict(&[classify(second)]);
    let actual = match result {
        ResultStatus::Pass => format!("The old refresh token was refused (HTTP {second})"),
        ResultStatus::Fail => format!("The old refresh token was accepted again (HTTP {second})"),
        ResultStatus::Error => format!("Could not check: the second refresh answered HTTP {second}"),
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!("First refresh: HTTP {first}\nSame token again: HTTP {second}\n{body}"),
        request: form_request(&c.token_url, "grant_type=refresh_token&refresh_token=[used token]"),
    })
}

fn id_token_validation(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let url = c
        .id_token_validation_endpoint
        .as_ref()
        .ok_or_else(|| Stop::new("id_token_validation_endpoint is missing from [oauth]", ""))?;
    let token = driver::get_tokens(client, c)?
        .id_token
        .ok_or_else(|| Stop::new("the token endpoint did not give an ID token", ""))?;
    let forged = forge_tokens(&token).ok_or_else(|| Stop::new("the ID token is not a signed JWT", ""))?;

    let status_for = |token: &str| -> Result<u16, Stop> {
        Ok(send(client.get(url).bearer_auth(token), "The ID token endpoint")?.status().as_u16())
    };
    let normal = status_for(&token)?;
    if classify(normal) != Reply::Accepted {
        return Err(Stop::new(
            format!("the real ID token was not accepted (HTTP {normal})"),
            format!("GET {url} returned HTTP {normal}, expected 2xx"),
        ));
    }

    let mut answers = Vec::new();
    for (name, token) in &forged {
        answers.push((*name, status_for(token)?));
    }
    let summary = answers.iter().map(|(n, s)| format!("{n}: HTTP {s}")).collect::<Vec<_>>().join(", ");
    let result = verdict(&answers.iter().map(|(_, s)| classify(*s)).collect::<Vec<_>>());
    let actual = match result {
        ResultStatus::Pass => format!("All forged ID tokens were refused ({summary})"),
        ResultStatus::Fail => format!("A forged ID token was accepted ({summary})"),
        ResultStatus::Error => format!("Could not check: the answers are unclear ({summary})"),
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!("Real token: HTTP {normal}\n{}", summary.replace(", ", "\n")),
        request: Some(RequestSent {
            method: "GET".into(),
            url: url.clone(),
            headers: [("Authorization".to_string(), "Bearer [forged ID token]".to_string())].into(),
            body: None,
        }),
    })
}
