// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Who may use the web UI (M3 decisions 4 and 5).
//!
//! - `syncroh ui` asks the daemon over the owner-only API socket for a login link
//!   ([`UiState::login_url`]): a random 128-bit token, valid [`LOGIN_LIFETIME`] and once.
//! - `GET /login?t=<token>` swaps it for a session: a random 128-bit id in the cookie
//!   [`SESSION_COOKIE`] (HttpOnly, SameSite=Strict, Path=/). Sessions live in memory only, so
//!   a daemon restart signs everyone out, and end after [`SESSION_IDLE`] without a request or
//!   [`SESSION_LIFETIME`] after the login.
//! - Every request must name the UI's own address in `Host` (or `localhost:<port>`), against
//!   DNS rebinding, and another site's `Origin` is refused (our own pages send `null`, under
//!   `Referrer-Policy: no-referrer`). Every page but the login and the
//!   static assets needs a session; every POST carries the form token, HMAC-SHA-384 of the
//!   session id under a key made at start, checked in constant time.
//!
//! Tokens, session ids and form tokens are never logged.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use axum::body::Body;
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use data_encoding::HEXLOWER;
use tracing::warn;

use super::AppState;
use crate::config::UiSettings;
use crate::sync_util::lock;

/// How long a login link works.
pub(super) const LOGIN_LIFETIME: Duration = Duration::from_secs(2 * 60);
/// The session cookie's name.
pub(super) const SESSION_COOKIE: &str = "syncroh_session";
/// The form field that carries the form token.
pub(super) const FORM_TOKEN_FIELD: &str = "form_token";
/// Unused login links kept at once; the oldest goes first.
const MAX_LOGINS: usize = 8;
/// A session ends after this long without a request.
pub(super) const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// A session ends this long after its login, however busy.
pub(super) const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
/// Sessions kept at once; the oldest is signed out first.
const MAX_SESSIONS: usize = 16;
/// The largest POST body read.
const MAX_FORM_BYTES: usize = 64 * 1024;
const SECRET_LEN: usize = 16;

/// The UI's login and session state, which the node owns so the API can hand out links.
pub(crate) struct UiState {
    settings: UiSettings,
    inner: Mutex<Inner>,
}

struct Inner {
    listening: Listening,
    logins: Vec<Login>,
    sessions: Vec<Session>,
}

enum Listening {
    Off,
    At {
        address: SocketAddr,
        form_key: Box<hmac::Key>,
    },
    Failed(String),
}

struct Login {
    token: [u8; SECRET_LEN],
    expires: Instant,
    page: String,
}

/// A signed-in browser, and what its next page shows once.
pub(super) struct Session {
    id: [u8; SECRET_LEN],
    opened: Instant,
    last_used: Instant,
    /// A notice for the next page, after an action redirects.
    pub flash: Option<Flash>,
    /// The invite this session made, listed on `/invite` until it expires.
    pub invite: Option<ShownInvite>,
    /// A words join waiting for the user to compare the root.
    pub join: Option<PendingJoin>,
}

#[derive(Clone, Debug)]
pub(super) struct Flash {
    pub ok: bool,
    pub text: String,
}

/// An open invite without its secret: the link and words are only in the answer that made it.
#[derive(Clone)]
pub(super) struct ShownInvite {
    pub name: String,
    pub folders: Vec<String>,
    pub root: String,
    pub expires_s: u64,
}

#[derive(Clone)]
pub(super) struct PendingJoin {
    pub root: String,
    pub inviter: String,
}

/// The session a request belongs to, put in its extensions by [`guard`].
#[derive(Clone, Copy)]
pub(super) struct SessionId([u8; SECRET_LEN]);

/// A POST body's fields, parsed once by [`guard`] and put in the request's extensions.
#[derive(Clone, Debug, Default)]
pub(super) struct FormFields(pub Vec<(String, String)>);

impl FormFields {
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub(super) fn all(&self, name: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }
}

fn random() -> Result<[u8; SECRET_LEN], String> {
    let mut bytes = [0u8; SECRET_LEN];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| "the system random source failed".to_owned())?;
    Ok(bytes)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    verify_slices_are_equal(a, b).is_ok()
}

impl UiState {
    pub(crate) fn new(settings: UiSettings) -> UiState {
        UiState {
            settings,
            inner: Mutex::new(Inner {
                listening: Listening::Off,
                logins: Vec::new(),
                sessions: Vec::new(),
            }),
        }
    }

    pub(crate) fn settings(&self) -> &UiSettings {
        &self.settings
    }

    /// Records the bound address and makes the form key; sessions start empty.
    pub(super) fn set_listening(&self, address: SocketAddr) -> Result<(), String> {
        let mut key = [0u8; 48];
        aws_lc_rs::rand::fill(&mut key).map_err(|_| "the system random source failed")?;
        let mut inner = lock(&self.inner);
        inner.listening = Listening::At {
            address,
            form_key: Box::new(hmac::Key::new(hmac::HMAC_SHA384, &key)),
        };
        Ok(())
    }

    pub(super) fn set_failed(&self, reason: String) {
        lock(&self.inner).listening = Listening::Failed(reason);
    }

    /// Stops handing out links and drops every session.
    pub(super) fn set_off(&self) {
        let mut inner = lock(&self.inner);
        inner.listening = Listening::Off;
        inner.logins.clear();
        inner.sessions.clear();
    }

    /// Why the UI is not served although it is enabled.
    pub(crate) fn warning(&self) -> Option<String> {
        match &lock(&self.inner).listening {
            Listening::Failed(reason) => Some(reason.clone()),
            _ => None,
        }
    }

    /// A new one-time login link (`Command::UiLogin`) that opens `page` of this UI. The link does
    /// not name the page, so nobody who changes it can send the browser elsewhere. Browsers drop
    /// tabs and line ends from addresses and read `\` as `/`.
    pub(crate) fn login_url(&self, page: &str) -> Result<String, String> {
        let plain = page
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\');
        if !plain || !page.starts_with('/') || page.starts_with("//") {
            return Err(format!("{page:?} is not a page of the web UI"));
        }
        let token = random()?;
        let mut inner = lock(&self.inner);
        let address = match &inner.listening {
            Listening::At { address, .. } => *address,
            Listening::Failed(reason) => return Err(reason.clone()),
            Listening::Off if !self.settings.enable => {
                return Err("the web UI is off: [ui] enable = false in syncroh.toml".to_owned());
            }
            Listening::Off => return Err("the web UI is not running".to_owned()),
        };
        let now = Instant::now();
        inner.logins.retain(|login| login.expires > now);
        if inner.logins.len() >= MAX_LOGINS {
            inner.logins.remove(0);
        }
        inner.logins.push(Login {
            token,
            expires: now + LOGIN_LIFETIME,
            page: page.to_owned(),
        });
        Ok(format!(
            "http://{address}/login?t={}",
            HEXLOWER.encode(&token)
        ))
    }

    /// Uses up a login token and opens a session, for the page the link was made for; `None` for
    /// an unknown, used or expired one.
    pub(super) fn redeem(&self, token: &str) -> Option<(SessionId, String)> {
        let token = decode(token)?;
        let id = match random() {
            Ok(id) => id,
            Err(error) => {
                warn!(%error, "could not open a web UI session");
                return None;
            }
        };
        let mut inner = lock(&self.inner);
        let now = Instant::now();
        inner.logins.retain(|login| login.expires > now);
        // Every entry is compared, so the time taken does not tell which one matched.
        let found = inner
            .logins
            .iter()
            .enumerate()
            .fold(None, |found, (index, login)| {
                if same(&login.token, &token) {
                    Some(index)
                } else {
                    found
                }
            })?;
        let page = inner.logins.remove(found).page;
        if inner.sessions.len() >= MAX_SESSIONS {
            inner.sessions.remove(0);
        }
        inner.sessions.push(Session {
            id,
            opened: now,
            last_used: now,
            flash: None,
            invite: None,
            join: None,
        });
        Some((SessionId(id), page))
    }

    fn session(&self, cookie: &str) -> Option<SessionId> {
        self.session_at(cookie, Instant::now())
    }

    /// The open session `cookie` names at `now`, which counts as a use of it. Ended sessions
    /// are dropped first.
    fn session_at(&self, cookie: &str, now: Instant) -> Option<SessionId> {
        let id = decode(cookie)?;
        let mut inner = lock(&self.inner);
        inner.sessions.retain(|session| {
            now < session.last_used + SESSION_IDLE && now < session.opened + SESSION_LIFETIME
        });
        // Every entry is compared, so the time taken does not tell how far one matched.
        let mut found = false;
        for session in &mut inner.sessions {
            if same(&session.id, &id) {
                session.last_used = now;
                found = true;
            }
        }
        found.then_some(SessionId(id))
    }

    /// Runs `change` on the session, if it is still open.
    pub(super) fn with_session<T>(
        &self,
        id: SessionId,
        change: impl FnOnce(&mut Session) -> T,
    ) -> Option<T> {
        let mut inner = lock(&self.inner);
        inner
            .sessions
            .iter_mut()
            .find(|session| session.id == id.0)
            .map(change)
    }

    /// The form token every POST of this session must carry.
    pub(super) fn form_token(&self, id: SessionId) -> String {
        match &lock(&self.inner).listening {
            Listening::At { form_key, .. } => HEXLOWER.encode(hmac::sign(form_key, &id.0).as_ref()),
            _ => String::new(),
        }
    }

    fn form_token_ok(&self, id: SessionId, given: &str) -> bool {
        let Some(given) = HEXLOWER.decode(given.as_bytes()).ok() else {
            return false;
        };
        match &lock(&self.inner).listening {
            Listening::At { form_key, .. } => hmac::verify(form_key, &id.0, &given).is_ok(),
            _ => false,
        }
    }

    /// Whether `host` names this UI: its address, or `localhost` with its port.
    fn host_ok(&self, host: &str) -> bool {
        match &lock(&self.inner).listening {
            Listening::At { address, .. } => {
                host == address.to_string()
                    || host.eq_ignore_ascii_case(&format!("localhost:{}", address.port()))
            }
            _ => false,
        }
    }
}

fn decode(text: &str) -> Option<[u8; SECRET_LEN]> {
    let bytes = HEXLOWER.decode(text.as_bytes()).ok()?;
    bytes.try_into().ok()
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// The `Set-Cookie` value that opens a session.
pub(super) fn session_cookie(id: SessionId) -> String {
    format!(
        "{SESSION_COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        HEXLOWER.encode(&id.0)
    )
}

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   frame-ancestors 'none'";

/// Adds the headers every answer carries; pages are never cached, assets set their own.
fn secure(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn refuse(status: StatusCode, text: &'static str) -> Response {
    secure((status, super::layout::bare_page(text)).into_response())
}

/// The middleware in front of every route.
pub(super) async fn guard(State(app): State<AppState>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or("");
    if !app.ui.host_ok(host) {
        return refuse(
            StatusCode::MISDIRECTED_REQUEST,
            "This address does not serve the syncroh web UI. Open the link `syncroh ui` gives.",
        );
    }
    // Under `Referrer-Policy: no-referrer` browsers send `Origin: null` on our own form posts,
    // so only another site's origin is refused here; the form token is the real check.
    if let Some(origin) = headers.get(header::ORIGIN)
        && !matches!(origin.to_str(), Ok(origin) if origin == "null" || origin == format!("http://{host}"))
    {
        return refuse(
            StatusCode::FORBIDDEN,
            "Refused: a request from another site.",
        );
    }
    let path = request.uri().path();
    if path == "/login" || path.starts_with("/assets/") {
        return secure(next.run(request).await);
    }
    let session = cookie(headers, SESSION_COOKIE).and_then(|value| app.ui.session(&value));
    let Some(session) = session else {
        return secure(super::layout::signed_out().into_response());
    };
    let mut request = request;
    if request.method() == Method::POST {
        let fields = match form_fields(&mut request).await {
            Some(fields) => fields,
            None => return refuse(StatusCode::BAD_REQUEST, "Refused: not a form."),
        };
        let token_ok = fields
            .get(FORM_TOKEN_FIELD)
            .is_some_and(|given| app.ui.form_token_ok(session, given));
        if !token_ok {
            return refuse(
                StatusCode::FORBIDDEN,
                "Refused: the form token is missing or wrong. Reload the page and try again.",
            );
        }
        request.extensions_mut().insert(fields);
    }
    request.extensions_mut().insert(session);
    secure(next.run(request).await)
}

/// Reads a urlencoded POST body into [`FormFields`]; the request keeps an empty body.
async fn form_fields(request: &mut Request) -> Option<FormFields> {
    let content_type = request.headers().get(header::CONTENT_TYPE)?.clone();
    let body = std::mem::replace(request.body_mut(), Body::empty());
    let bytes = axum::body::to_bytes(body, MAX_FORM_BYTES).await.ok()?;
    let parse = Request::post("/")
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(bytes))
        .ok()?;
    let axum::Form(fields) = axum::Form::<Vec<(String, String)>>::from_request(parse, &())
        .await
        .ok()?;
    Some(FormFields(fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listening() -> UiState {
        let state = UiState::new(UiSettings::default());
        state
            .set_listening("127.0.0.1:7317".parse().unwrap())
            .unwrap();
        state
    }

    fn token_of(url: &str) -> &str {
        url.split_once("?t=").unwrap().1
    }

    #[test]
    fn a_login_token_opens_one_session_once() {
        let state = listening();
        let url = state.login_url("/conflicts").unwrap();
        assert!(url.starts_with("http://127.0.0.1:7317/login?t="), "{url}");
        assert_eq!(token_of(&url).len(), 32);
        let (session, page) = state.redeem(token_of(&url)).expect("first use works");
        assert_eq!(page, "/conflicts");
        assert!(state.redeem(token_of(&url)).is_none(), "second use refused");
        let cookie = HEXLOWER.encode(&session.0);
        assert!(state.session(&cookie).is_some());
        assert!(state.session(&"00".repeat(16)).is_none());
        assert!(state.redeem("zz").is_none());
        for elsewhere in [
            "",
            "conflicts",
            "//example.org",
            "/\\example.org",
            "/\r\nx: y",
        ] {
            assert!(state.login_url(elsewhere).is_err(), "{elsewhere:?}");
        }
    }

    #[test]
    fn an_expired_login_token_is_refused() {
        let state = listening();
        let url = state.login_url("/").unwrap();
        for login in &mut lock(&state.inner).logins {
            login.expires = Instant::now() - Duration::from_secs(1);
        }
        assert!(state.redeem(token_of(&url)).is_none());
    }

    #[test]
    fn sessions_end_when_idle_or_old() {
        let state = listening();
        let cookie = |state: &UiState| {
            let id = state
                .redeem(token_of(&state.login_url("/").unwrap()))
                .unwrap()
                .0;
            HEXLOWER.encode(&id.0)
        };
        let (idle, busy) = (cookie(&state), cookie(&state));
        let start = Instant::now();
        let mut now = start;
        while now + SESSION_IDLE / 2 < start + SESSION_LIFETIME {
            now += SESSION_IDLE / 2;
            assert!(
                state.session_at(&busy, now).is_some(),
                "used within the idle time"
            );
        }
        assert!(state.session_at(&idle, now).is_none(), "idle too long");
        let ended = start + SESSION_LIFETIME;
        assert!(state.session_at(&busy, ended).is_none(), "open too long");
        assert!(
            lock(&state.inner).sessions.is_empty(),
            "ended sessions are dropped"
        );
    }

    #[test]
    fn form_tokens_belong_to_their_session() {
        let state = listening();
        let a = state
            .redeem(token_of(&state.login_url("/").unwrap()))
            .unwrap()
            .0;
        let b = state
            .redeem(token_of(&state.login_url("/").unwrap()))
            .unwrap()
            .0;
        let token = state.form_token(a);
        assert_eq!(token.len(), 96);
        assert!(state.form_token_ok(a, &token));
        assert!(!state.form_token_ok(b, &token));
        assert!(!state.form_token_ok(a, ""));
        assert!(!state.form_token_ok(a, &token[..94]));
    }

    #[test]
    fn hosts_must_name_the_ui() {
        let state = listening();
        assert!(state.host_ok("127.0.0.1:7317"));
        assert!(state.host_ok("localhost:7317"));
        assert!(state.host_ok("LocalHost:7317"));
        for bad in [
            "",
            "127.0.0.1",
            "localhost",
            "evil.example:7317",
            "127.0.0.1:7318",
        ] {
            assert!(!state.host_ok(bad), "{bad}");
        }
    }

    #[test]
    fn links_need_a_listening_ui() {
        let off = UiState::new(UiSettings {
            enable: false,
            ..UiSettings::default()
        });
        assert!(off.login_url("/").unwrap_err().contains("enable = false"));
        let failed = UiState::new(UiSettings::default());
        failed.set_failed("the web UI could not listen on 127.0.0.1:7317: in use".to_owned());
        assert!(failed.login_url("/").unwrap_err().contains("in use"));
        assert_eq!(
            failed.warning().as_deref(),
            Some("the web UI could not listen on 127.0.0.1:7317: in use")
        );
    }
}
