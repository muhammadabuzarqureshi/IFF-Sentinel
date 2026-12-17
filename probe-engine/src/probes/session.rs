use super::{classify, missing, send, verdict, CheckResult, Outcome, Probe, Reply, Stop};
use crate::config::{SessionConfig, TargetConfig};
use crate::entropy::evaluate_token_entropy;
use crate::http::{cookie_header, set_cookies, Cookie};
use crate::redact;
use crate::report::{RequestSent, ResultStatus, Severity};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, COOKIE, ORIGIN, REFERER};
use reqwest::Url;
use serde_json::json;

pub fn probes() -> Vec<Probe> {
    vec![
        Probe {
            id: "session_fixation",
            category: "session",
            description: "Does login replace the session an attacker may have planted?",
            severity: Severity::High,
            expected: "A session ID from before the login does not give access after it",
            check: fixation,
        },
        Probe {
            id: "session_csrf_missing",
            category: "session",
            description: "Can another website change data for a logged-in user?",
            severity: Severity::High,
            expected: "The server refuses a change that comes from another website",
            check: csrf,
        },
        Probe {
            id: "session_token_entropy",
            category: "session",
            description: "Is the session ID hard to guess?",
            severity: Severity::Medium,
            expected: "Every login gives a new ID with at least 80 bits of estimated randomness",
            check: token_entropy,
        },
        Probe {
            id: "session_logout_invalidation",
            category: "session",
            description: "Does logout really end the session?",
            severity: Severity::High,
            expected: "The old session ID is refused after logout",
            check: logout,
        },
    ]
}

// --- Rules ---

/// How the protected page answered, compared with how it answers someone who is not logged in.
pub fn classify_access(status: u16, anonymous: u16) -> Reply {
    if status == anonymous {
        Reply::Rejected
    } else {
        classify(status)
    }
}

/// `own_site` and `other_site` are the same change, sent from the two kinds of origin.
pub fn eval_csrf(own_site: u16, other_site: u16, other_site_body: &str) -> ResultStatus {
    if (200..=399).contains(&other_site) {
        return ResultStatus::Fail;
    }
    if classify(other_site) != Reply::Rejected {
        return ResultStatus::Error;
    }
    let body = other_site_body.to_lowercase();
    let names_csrf = other_site == 419 || ["csrf", "xsrf", "forgery"].iter().any(|w| body.contains(w));
    if (200..=399).contains(&own_site) || names_csrf {
        ResultStatus::Pass
    } else {
        // Refused from everywhere, for a reason we do not know.
        ResultStatus::Error
    }
}

// --- Logging in ---

struct Login {
    cookies: Vec<Cookie>,
    /// The cookie that carries the session.
    session: Cookie,
    /// Status of the protected page without a session.
    anonymous: u16,
}

fn section(config: &TargetConfig) -> Result<&SessionConfig, Stop> {
    config.session.as_ref().ok_or_else(|| missing("session"))
}

fn protected_status(client: &Client, c: &SessionConfig, cookies: &[Cookie]) -> Result<u16, Stop> {
    let mut request = client.get(&c.protected_endpoint);
    if !cookies.is_empty() {
        request = request.header(COOKIE, cookie_header(cookies));
    }
    Ok(send(request, "The protected page")?.status().as_u16())
}

/// Posts the test user's name and password. Returns the cookies the browser would hold afterwards.
fn post_login(client: &Client, c: &SessionConfig, before: &[Cookie]) -> Result<Vec<Cookie>, Stop> {
    let user = &c.test_credentials;
    let fields = [("username", &user.username), ("password", &user.password)];
    let mut request = client.post(&c.login_url);
    request = if c.login_as_form {
        request.form(&fields)
    } else {
        request.json(&json!({ "username": user.username, "password": user.password }))
    };
    if !before.is_empty() {
        request = request.header(COOKIE, cookie_header(before));
    }
    let reply = send(request, "The login page")?;
    let status = reply.status().as_u16();
    if !(200..=399).contains(&status) {
        return Err(Stop::new(
            format!("login failed (HTTP {status})"),
            format!("POST {} returned HTTP {status}", c.login_url),
        ));
    }

    let mut cookies = before.to_vec();
    for new in set_cookies(reply.headers()) {
        cookies.retain(|old| old.name != new.name);
        if !new.value.is_empty() {
            cookies.push(new);
        }
    }
    Ok(cookies)
}

/// The normal login. It must open the protected page, which must be closed without it.
fn log_in(client: &Client, c: &SessionConfig) -> Result<Login, Stop> {
    let anonymous = protected_status(client, c, &[])?;
    if classify(anonymous) == Reply::Accepted {
        return Err(Stop::new(
            "the protected page opens without a login, so it cannot show who is logged in",
            format!("GET {} without a cookie returned HTTP {anonymous}", c.protected_endpoint),
        ));
    }
    let cookies = post_login(client, c, &[])?;
    let status = protected_status(client, c, &cookies)?;
    if classify(status) != Reply::Accepted {
        return Err(Stop::new(
            format!("the test login does not open the protected page (HTTP {status})"),
            format!("GET {} after login returned HTTP {status}, expected 2xx", c.protected_endpoint),
        ));
    }
    let session = find_session_cookie(client, c, &cookies)?;
    Ok(Login { cookies, session, anonymous })
}

/// The session cookie is the one the protected page cannot do without.
fn find_session_cookie(client: &Client, c: &SessionConfig, cookies: &[Cookie]) -> Result<Cookie, Stop> {
    for candidate in cookies {
        let others: Vec<Cookie> = cookies.iter().filter(|k| k.name != candidate.name).cloned().collect();
        if classify(protected_status(client, c, &others)?) != Reply::Accepted {
            return Ok(candidate.clone());
        }
    }
    Err(Stop::new("no session cookie was found after login", ""))
}

// --- Checks ---

fn fixation(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let normal = log_in(client, c)?;
    let name = &normal.session.name;

    // What an attacker can plant: a session the server hands out, or a made-up one.
    let visit = send(client.get(&c.login_url), "The login page")?;
    let given = set_cookies(visit.headers()).into_iter().find(|k| &k.name == name && !k.value.is_empty());
    let source = if given.is_some() { "given by the server" } else { "made up" };
    let planted =
        given.unwrap_or_else(|| Cookie::new(name, &format!("iffplanted{}", uuid::Uuid::new_v4().simple())));

    let after = post_login(client, c, std::slice::from_ref(&planted))?;
    let victim = protected_status(client, c, &after)?;
    if classify(victim) != Reply::Accepted {
        return Err(Stop::new(format!("login with an existing session failed (HTTP {victim})"), ""));
    }

    // Now the attacker uses the planted session.
    let status = protected_status(client, c, std::slice::from_ref(&planted))?;
    let result = verdict(&[classify_access(status, normal.anonymous)]);
    let actual = match result {
        ResultStatus::Pass => format!("The session from before the login gives no access (HTTP {status})"),
        ResultStatus::Fail => format!("The session from before the login is now logged in (HTTP {status})"),
        ResultStatus::Error => format!("Could not check: the protected page answered HTTP {status}"),
    };
    let new = after.iter().find(|k| &k.name == name).map(|k| redact::mask(&k.value)).unwrap_or_default();
    Ok(Outcome {
        result,
        actual,
        evidence: format!(
            "Cookie: {name}\nBefore login ({source}): {}\nAfter login: {new}\nProtected page with the old one: HTTP {status}",
            redact::mask(&planted.value)
        ),
        request: Some(RequestSent {
            method: "GET".into(),
            url: c.protected_endpoint.clone(),
            headers: [("Cookie".to_string(), format!("{name}=[session from before login]"))].into(),
            body: None,
        }),
    })
}

fn csrf(client: &Client, config: &TargetConfig) -> CheckResult {
    const OTHER_SITE: &str = "https://attacker-controlled-origin.example";
    let c = section(config)?;
    let login = log_in(client, c)?;
    let own_site = Url::parse(&c.csrf_target_endpoint)
        .map_err(|e| Stop::new("csrf_target_endpoint is not a valid address", e.to_string()))?
        .origin()
        .ascii_serialization();

    // text/plain is what a plain HTML form on another website can send without asking.
    let change = |origin: &str| -> Result<(u16, String), Stop> {
        let reply = send(
            client
                .post(&c.csrf_target_endpoint)
                .header(COOKIE, cookie_header(&login.cookies))
                .header(ORIGIN, origin)
                .header(REFERER, format!("{origin}/page"))
                .header(CONTENT_TYPE, &c.csrf_content_type)
                .body(c.csrf_body.clone()),
            "The CSRF endpoint",
        )?;
        Ok((reply.status().as_u16(), reply.text().unwrap_or_default()))
    };
    let (other, body) = change(OTHER_SITE)?;
    let (own, _) = change(&own_site)?;

    let result = eval_csrf(own, other, &body);
    let mut actual = match result {
        ResultStatus::Pass => format!("The change from another website was refused (HTTP {other})"),
        ResultStatus::Fail => format!("The change from another website was accepted (HTTP {other})"),
        ResultStatus::Error => format!("Could not check: the change was refused from every website (HTTP {other}), or the address does not exist. Check csrf_target_endpoint and csrf_body"),
    };
    let same_site = login.session.same_site.as_deref().unwrap_or("not set");
    if result == ResultStatus::Fail && matches!(same_site.to_lowercase().as_str(), "lax" | "strict") {
        actual += &format!(". The cookie is SameSite={same_site}, which stops this in current browsers, but the server does not check");
    }
    Ok(Outcome {
        result,
        actual,
        evidence: format!(
            "From {OTHER_SITE}: HTTP {other}\nFrom {own_site}: HTTP {own}\nSameSite: {same_site}\n{body}"
        ),
        request: Some(RequestSent {
            method: "POST".into(),
            url: c.csrf_target_endpoint.clone(),
            headers: [
                ("Origin".to_string(), OTHER_SITE.to_string()),
                ("Cookie".to_string(), "[session]".to_string()),
            ]
            .into(),
            body: Some(c.csrf_body.clone()),
        }),
    })
}

fn token_entropy(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let first = log_in(client, c)?.session;
    let second = log_in(client, c)?.session;

    let (mut result, bits, mut evidence) = evaluate_token_entropy(&first.value);
    let mut actual = match result {
        ResultStatus::Pass => format!("The session ID has about {bits:.0} bits of randomness"),
        ResultStatus::Fail => format!("The session ID is weak, about {bits:.0} bits"),
        ResultStatus::Error => "Could not check: the session ID is empty".to_string(),
    };
    if first.value == second.value {
        result = ResultStatus::Fail;
        actual = "Two logins got the same session ID".to_string();
    }
    evidence += &format!(
        "\nFirst login: {}\nSecond login: {}",
        redact::mask(&first.value),
        redact::mask(&second.value)
    );
    Ok(Outcome { result, actual, evidence, request: None })
}

fn logout(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let login = log_in(client, c)?;

    let reply =
        send(client.post(&c.logout_url).header(COOKIE, cookie_header(&login.cookies)), "The logout page")?;
    let logout = reply.status().as_u16();
    if !(200..=399).contains(&logout) {
        return Err(Stop::new(
            format!("logout itself failed (HTTP {logout})"),
            format!("POST {} returned HTTP {logout}", c.logout_url),
        ));
    }

    let status = protected_status(client, c, &login.cookies)?;
    let result = verdict(&[classify_access(status, login.anonymous)]);
    let actual = match result {
        ResultStatus::Pass => format!("The old session was refused after logout (HTTP {status})"),
        ResultStatus::Fail => format!("The old session still works after logout (HTTP {status})"),
        ResultStatus::Error => format!("Could not check: the protected page answered HTTP {status}"),
    };
    Ok(Outcome {
        result,
        actual,
        evidence: format!("Logout: HTTP {logout}\nProtected page with the old session: HTTP {status}"),
        request: Some(RequestSent {
            method: "GET".into(),
            url: c.protected_endpoint.clone(),
            headers: [("Cookie".to_string(), "[session from before logout]".to_string())].into(),
            body: None,
        }),
    })
}
