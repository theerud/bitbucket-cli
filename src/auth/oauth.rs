use anyhow::{Context, Result};
use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge, RedirectUrl,
    RefreshToken, Scope, TokenResponse, TokenUrl,
};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

use super::{AuthManager, Credential, CredentialSource};

/// Async HTTP client for OAuth2 token exchange
async fn async_http_client(
    request: oauth2::HttpRequest,
) -> Result<oauth2::HttpResponse, reqwest::Error> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()?;

    let mut request_builder = client
        .request(request.method().clone(), request.uri().to_string())
        .body(request.body().clone());

    for (name, value) in request.headers() {
        request_builder = request_builder.header(name.as_str(), value.as_bytes());
    }

    let response = request_builder.send().await?;

    let status_code = response.status();
    let headers = response.headers().to_owned();
    let body = response.bytes().await?.to_vec();

    let mut builder = oauth2::http::Response::builder().status(status_code);

    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }

    // Build the response - this should never fail with valid HTTP data
    Ok(builder.body(body).expect("Failed to build HTTP response"))
}

const BITBUCKET_AUTH_URL: &str = "https://bitbucket.org/site/oauth2/authorize";
const BITBUCKET_TOKEN_URL: &str = "https://bitbucket.org/site/oauth2/access_token";

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpListener as TokioTcpListener;

/// Strip bracketed-paste escape markers and control characters that some
/// terminals inject when a string is pasted, then trim surrounding whitespace.
fn sanitize_manual_input(raw: &str) -> String {
    raw.replace("\x1b[200~", "")
        .replace("\x1b[201~", "")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse pasted redirect URL, query string, or bare authorization code.
fn parse_manual_callback(input: &str, expected_state: &str) -> Result<AuthorizationCode> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Authorization input cannot be empty");
    }

    let parsed_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        url::Url::parse(trimmed).ok()
    } else if trimmed.contains('?') || trimmed.contains('&') || trimmed.contains('=') {
        let normalized = if trimmed.starts_with('?') || trimmed.starts_with('/') {
            format!("http://localhost{}", trimmed)
        } else {
            format!("http://localhost/?{}", trimmed)
        };
        url::Url::parse(&normalized).ok()
    } else {
        None
    };

    if let Some(url) = parsed_url {
        let params: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        if !params.is_empty() {
            let has_code = params.iter().any(|(k, _)| k == "code");
            let has_error = params.iter().any(|(k, _)| k == "error" || k == "error_description");
            let has_state = params.iter().any(|(k, _)| k == "state");

            if has_code || has_error {
                if has_state {
                    match interpret_callback(&params, expected_state) {
                        CallbackOutcome::Code(code) => return Ok(AuthorizationCode::new(code)),
                        CallbackOutcome::CsrfReject => {
                            anyhow::bail!("CSRF token mismatch. The pasted state does not match this login session.");
                        }
                        CallbackOutcome::Failed(desc) => {
                            anyhow::bail!("Authentication failed: {}", desc);
                        }
                    }
                } else if let Some((_, code)) = params.iter().find(|(k, _)| k == "code") {
                    return Ok(AuthorizationCode::new(code.clone()));
                } else if let Some((_, err)) = params.iter().find(|(k, _)| k == "error_description") {
                    anyhow::bail!("Authentication failed: {}", err);
                } else if let Some((_, err)) = params.iter().find(|(k, _)| k == "error") {
                    anyhow::bail!("Authentication failed: {}", err);
                }
            }
        }
    }

    Ok(AuthorizationCode::new(trimmed.to_string()))
}

/// OAuth 2.0 authentication flow
pub struct OAuthFlow {
    client_id: String,
    client_secret: String,
    no_browser: bool,
    port: Option<u16>,
}

impl OAuthFlow {
    pub fn new(client_id: String, client_secret: String) -> Self {
        Self {
            client_id,
            client_secret,
            no_browser: false,
            port: None,
        }
    }

    pub fn with_no_browser(mut self, no_browser: bool) -> Self {
        self.no_browser = no_browser;
        self
    }

    pub fn with_port(mut self, port: Option<u16>) -> Self {
        self.port = port;
        self
    }

    /// Try to bind to one of the preferred ports or the specified port
    fn resolve_port_and_listener(&self) -> (Option<TokioTcpListener>, u16) {
        if self.no_browser {
            let port = self.port.unwrap_or(8080);
            return (None, port);
        }

        if let Some(port) = self.port {
            match TcpListener::bind(format!("127.0.0.1:{}", port)) {
                Ok(std_listener) => {
                    let _ = std_listener.set_nonblocking(true);
                    match TokioTcpListener::from_std(std_listener) {
                        Ok(tokio_listener) => (Some(tokio_listener), port),
                        Err(_) => (None, port),
                    }
                }
                Err(_) => {
                    println!(
                        "⚠️  Could not bind to port {}. Falling back to manual authorization.",
                        port
                    );
                    (None, port)
                }
            }
        } else {
            const PREFERRED_PORTS: &[u16] = &[8080, 3000, 8888, 9000];
            for &port in PREFERRED_PORTS {
                if let Ok(std_listener) = TcpListener::bind(format!("127.0.0.1:{}", port)) {
                    let _ = std_listener.set_nonblocking(true);
                    if let Ok(tokio_listener) = TokioTcpListener::from_std(std_listener) {
                        return (Some(tokio_listener), port);
                    }
                }
            }
            println!(
                "⚠️  Could not bind callback server to any preferred port ({:?}). Falling back to manual authorization.",
                PREFERRED_PORTS
            );
            (None, 8080)
        }
    }

    /// Run the OAuth 2.0 authentication flow
    pub async fn authenticate(&self, auth_manager: &AuthManager) -> Result<Credential> {
        println!("\n🔐 Bitbucket OAuth Authentication");
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        println!();

        let (listener, port) = self.resolve_port_and_listener();
        let redirect_url = format!("http://127.0.0.1:{}/callback", port);

        if listener.is_some() {
            println!("📡 Callback server listening on port {}", port);
        } else {
            println!("📡 Using callback URL: {}", redirect_url);
        }
        println!("   Make sure your OAuth consumer callback URL is set to:");
        println!("   {}", redirect_url);
        println!();

        // Create OAuth client
        let client = BasicClient::new(ClientId::new(self.client_id.clone()))
            .set_client_secret(ClientSecret::new(self.client_secret.clone()))
            .set_auth_uri(AuthUrl::new(BITBUCKET_AUTH_URL.to_string())?)
            .set_token_uri(TokenUrl::new(BITBUCKET_TOKEN_URL.to_string())?)
            .set_redirect_uri(RedirectUrl::new(redirect_url.clone())?);

        // Generate PKCE challenge
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

        // Generate authorization URL
        let (auth_url, csrf_token) = client
            .authorize_url(CsrfToken::new_random)
            .add_scope(Scope::new("repository".to_string()))
            // Required to upload repository downloads (`repo download upload`).
            // Existing users must re-run `auth login` to consent.
            .add_scope(Scope::new("repository:write".to_string()))
            .add_scope(Scope::new("pullrequest".to_string()))
            .add_scope(Scope::new("issue".to_string()))
            .add_scope(Scope::new("pipeline".to_string()))
            .add_scope(Scope::new("account".to_string()))
            .set_pkce_challenge(pkce_challenge)
            .url();

        let code = if let Some(listener) = listener {
            println!("Opening browser for authentication...");
            println!();

            if open::that(auth_url.as_str()).is_err() {
                println!("Could not open browser automatically.");
                println!("Please open this URL in your browser:");
                println!();
                println!("  {}", auth_url);
                println!();
            }

            println!("Waiting for authorization...");
            println!("(If browser redirect does not reach this terminal, paste the redirect URL or code below)");

            tokio::select! {
                res = Self::wait_for_callback(listener, &csrf_token) => res?,
                res = Self::wait_for_manual_input(&csrf_token) => res?,
            }
        } else {
            println!("Please open this URL in your browser:");
            println!();
            println!("  {}", auth_url);
            println!();
            println!("After authorizing, paste the redirect URL or authorization code below:");

            Self::wait_for_manual_input(&csrf_token).await?
        };

        println!("Authorization received, exchanging for token...");

        // Exchange code for token
        let token_response = client
            .exchange_code(code)
            .set_pkce_verifier(pkce_verifier)
            .request_async(&async_http_client)
            .await
            .context("Failed to exchange authorization code for token")?;

        let access_token = token_response.access_token().secret().to_string();
        let refresh_token = token_response
            .refresh_token()
            .map(|t| t.secret().to_string());
        let expires_at = token_response
            .expires_in()
            .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64);

        let credential = Credential::OAuth {
            access_token,
            refresh_token,
            expires_at,
            client_id: Some(self.client_id.clone()),
            client_secret: Some(self.client_secret.clone()),
        };

        // Store credentials
        auth_manager.store_credentials(&credential)?;

        println!("\n✅ Successfully authenticated via OAuth");

        Ok(credential)
    }

    /// Wait for the OAuth callback and extract the authorization code
    async fn wait_for_callback(
        listener: TokioTcpListener,
        expected_csrf: &CsrfToken,
    ) -> Result<AuthorizationCode> {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = vec![0u8; 4096];
            let n = match stream.read(&mut buf).await {
                Ok(n) if n > 0 => n,
                _ => continue,
            };

            let request = String::from_utf8_lossy(&buf[..n]);
            let Some(first_line) = request.lines().next() else {
                continue;
            };

            let Some(redirect_path) = first_line.split_whitespace().nth(1) else {
                continue;
            };

            let Ok(url) = url::Url::parse(&format!("http://localhost{}", redirect_path)) else {
                continue;
            };

            let params: Vec<(String, String)> = url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();

            match interpret_callback(&params, expected_csrf.secret()) {
                CallbackOutcome::CsrfReject => {
                    let response = "HTTP/1.1 400 Bad Request\r\n\r\nCSRF token mismatch";
                    let _ = stream.write_all(response.as_bytes()).await;
                    continue;
                }
                CallbackOutcome::Code(code) => {
                    let response = r#"HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Bitbucket CLI</title></head>
<body style="font-family: system-ui; text-align: center; padding: 50px;">
<h1>✅ Authentication Successful</h1>
<p>You can close this window and return to the terminal.</p>
</body>
</html>"#;
                    let _ = stream.write_all(response.as_bytes()).await;
                    return Ok(AuthorizationCode::new(code));
                }
                CallbackOutcome::Failed(description) => {
                    let response = r#"HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<head><title>Bitbucket CLI</title></head>
<body style="font-family: system-ui; text-align: center; padding: 50px;">
<h1>❌ Authentication Failed</h1>
<p>You can close this window and return to the terminal.</p>
</body>
</html>"#;
                    let _ = stream.write_all(response.as_bytes()).await;
                    anyhow::bail!("Authentication failed: {}", description);
                }
            }
        }
    }

    /// Read pasted redirect URL or code from stdin
    async fn wait_for_manual_input(expected_csrf: &CsrfToken) -> Result<AuthorizationCode> {
        let mut reader = TokioBufReader::new(tokio::io::stdin());
        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = reader
                .read_line(&mut line)
                .await
                .context("Failed to read authorization code from stdin")?;
            if bytes_read == 0 {
                std::future::pending::<()>().await;
            }
            let sanitized = sanitize_manual_input(&line);
            if sanitized.is_empty() {
                continue;
            }
            match parse_manual_callback(&sanitized, expected_csrf.secret()) {
                Ok(code) => return Ok(code),
                Err(e) => {
                    eprintln!("⚠️  {}. Please try again:", e);
                }
            }
        }
    }

    /// Refresh an expired OAuth token
    pub async fn refresh_token(
        &self,
        auth_manager: &AuthManager,
        refresh_token: &str,
    ) -> Result<Credential> {
        self.refresh_token_in(auth_manager, refresh_token, None)
            .await
    }

    /// Refresh an expired OAuth token, optionally keeping it in the source backend
    pub async fn refresh_token_in(
        &self,
        auth_manager: &AuthManager,
        refresh_token: &str,
        target: Option<CredentialSource>,
    ) -> Result<Credential> {
        let client = BasicClient::new(ClientId::new(self.client_id.clone()))
            .set_client_secret(ClientSecret::new(self.client_secret.clone()))
            .set_auth_uri(AuthUrl::new(BITBUCKET_AUTH_URL.to_string())?)
            .set_token_uri(TokenUrl::new(BITBUCKET_TOKEN_URL.to_string())?);

        let token_response = client
            .exchange_refresh_token(&RefreshToken::new(refresh_token.to_string()))
            .request_async(&async_http_client)
            .await
            .context("Failed to refresh token")?;

        let access_token = token_response.access_token().secret().to_string();
        let new_refresh_token = merged_refresh_token(
            token_response
                .refresh_token()
                .map(|t| t.secret().to_string()),
            refresh_token,
        );
        let expires_at = token_response
            .expires_in()
            .map(|d| chrono::Utc::now().timestamp() + d.as_secs() as i64);

        let credential = Credential::OAuth {
            access_token,
            refresh_token: Some(new_refresh_token),
            expires_at,
            client_id: Some(self.client_id.clone()),
            client_secret: Some(self.client_secret.clone()),
        };

        match target {
            Some(source) => auth_manager.store_credentials_in(&credential, source)?,
            None => auth_manager.store_credentials(&credential)?,
        }

        Ok(credential)
    }
}

/// Use the refresh token from the token response if present, otherwise keep
/// the old one (Bitbucket does not always return a new refresh token).
fn merged_refresh_token(new: Option<String>, old: &str) -> String {
    new.unwrap_or_else(|| old.to_string())
}

/// Result of interpreting the query parameters of an OAuth callback request.
#[derive(Debug, PartialEq, Eq)]
enum CallbackOutcome {
    /// State matched and an authorization code was returned.
    Code(String),
    /// State was missing or did not match the expected CSRF token.
    CsrfReject,
    /// State matched but no authorization code was returned; carries the
    /// failure description.
    Failed(String),
}

/// Decide how to handle an OAuth callback based on its query parameters.
///
/// A callback with a missing state is rejected exactly like a mismatched
/// one. When the state matches but no code is present, the failure
/// description prefers `error_description`, then `error`, then a generic
/// message.
fn interpret_callback(params: &[(String, String)], expected_state: &str) -> CallbackOutcome {
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut error_description = None;

    for (key, value) in params {
        match key.as_str() {
            "code" => code = Some(value.clone()),
            "state" => state = Some(value.clone()),
            "error" => error = Some(value.clone()),
            "error_description" => error_description = Some(value.clone()),
            _ => {}
        }
    }

    match state {
        Some(ref state) if state == expected_state => {}
        _ => return CallbackOutcome::CsrfReject,
    }

    if let Some(code) = code {
        return CallbackOutcome::Code(code);
    }

    CallbackOutcome::Failed(
        error_description
            .or(error)
            .unwrap_or_else(|| "no authorization code returned".to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        CallbackOutcome, interpret_callback, merged_refresh_token, parse_manual_callback,
        sanitize_manual_input,
    };

    #[test]
    fn sanitize_manual_input_cleans_token_and_escapes() {
        assert_eq!(
            sanitize_manual_input("\x1b[200~  https://127.0.0.1:8080/callback?code=abc123xyz  \x1b[201~\n"),
            "https://127.0.0.1:8080/callback?code=abc123xyz"
        );
    }

    #[test]
    fn parse_manual_callback_full_url() {
        let code = parse_manual_callback(
            "http://127.0.0.1:8080/callback?code=auth_code_123&state=expected-state",
            "expected-state",
        )
        .unwrap();
        assert_eq!(code.secret(), "auth_code_123");
    }

    #[test]
    fn parse_manual_callback_full_url_csrf_mismatch() {
        let err = parse_manual_callback(
            "http://127.0.0.1:8080/callback?code=auth_code_123&state=wrong-state",
            "expected-state",
        )
        .unwrap_err();
        assert!(err.to_string().contains("CSRF token mismatch"));
    }

    #[test]
    fn parse_manual_callback_full_url_with_error() {
        let err = parse_manual_callback(
            "http://127.0.0.1:8080/callback?error=access_denied&error_description=User+denied&state=expected-state",
            "expected-state",
        )
        .unwrap_err();
        assert!(err.to_string().contains("User denied"));
    }

    #[test]
    fn parse_manual_callback_query_string() {
        let code = parse_manual_callback(
            "?code=auth_code_456&state=expected-state",
            "expected-state",
        )
        .unwrap();
        assert_eq!(code.secret(), "auth_code_456");
    }

    #[test]
    fn parse_manual_callback_query_without_leading_question_mark() {
        let code = parse_manual_callback("code=auth_code_789", "expected-state").unwrap();
        assert_eq!(code.secret(), "auth_code_789");
    }

    #[test]
    fn parse_manual_callback_bare_code() {
        let code = parse_manual_callback("bare_auth_code_xyz", "expected-state").unwrap();
        assert_eq!(code.secret(), "bare_auth_code_xyz");
    }

    #[test]
    fn parse_manual_callback_empty_fails() {
        assert!(parse_manual_callback("   ", "expected-state").is_err());
    }

    #[test]
    fn new_refresh_token_replaces_old_one() {
        assert_eq!(
            merged_refresh_token(Some("new-token".to_string()), "old-token"),
            "new-token"
        );
    }

    #[test]
    fn old_refresh_token_kept_when_response_has_none() {
        assert_eq!(merged_refresh_token(None, "old-token"), "old-token");
    }

    fn params(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn callback_with_missing_state_is_csrf_rejected() {
        let outcome = interpret_callback(&params(&[("code", "abc123")]), "expected-state");
        assert_eq!(outcome, CallbackOutcome::CsrfReject);
    }

    #[test]
    fn callback_with_wrong_state_is_csrf_rejected() {
        let outcome = interpret_callback(
            &params(&[("code", "abc123"), ("state", "wrong-state")]),
            "expected-state",
        );
        assert_eq!(outcome, CallbackOutcome::CsrfReject);
    }

    #[test]
    fn callback_with_matching_state_and_code_returns_code() {
        let outcome = interpret_callback(
            &params(&[("code", "abc123"), ("state", "expected-state")]),
            "expected-state",
        );
        assert_eq!(outcome, CallbackOutcome::Code("abc123".to_string()));
    }

    #[test]
    fn callback_error_description_used_when_no_code() {
        let outcome = interpret_callback(
            &params(&[
                ("state", "expected-state"),
                ("error", "access_denied"),
                ("error_description", "The user denied access"),
            ]),
            "expected-state",
        );
        assert_eq!(
            outcome,
            CallbackOutcome::Failed("The user denied access".to_string())
        );
    }

    #[test]
    fn callback_error_used_when_no_description() {
        let outcome = interpret_callback(
            &params(&[("state", "expected-state"), ("error", "access_denied")]),
            "expected-state",
        );
        assert_eq!(
            outcome,
            CallbackOutcome::Failed("access_denied".to_string())
        );
    }

    #[test]
    fn callback_without_code_or_error_reports_generic_failure() {
        let outcome = interpret_callback(&params(&[("state", "expected-state")]), "expected-state");
        assert_eq!(
            outcome,
            CallbackOutcome::Failed("no authorization code returned".to_string())
        );
    }
}
