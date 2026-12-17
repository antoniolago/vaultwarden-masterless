//! Automatic SSO entry for the web vault — and the SSO hand-off that the native
//! clients delegate to it.
//!
//! The Bitwarden web vault already supports "short-circuit" SSO: opening
//! `/#/sso?identifier=<identifier>` makes `SsoComponent` submit the SSO form
//! itself (see `sso.component.ts`, `ngOnInit`: "A customer integration has been
//! set up to direct users to the `/sso` route to initiate SSO with an
//! identifier, so we submit automatically.").
//!
//! The same component is the SSO entry point for the **desktop app** and the
//! **browser extension**: both generate their PKCE pair locally and open
//! `<webVault>/#/sso?clientId=<type>&redirectUri=<uri>&state=<state>&codeChallenge=<challenge>`
//! in a browser (`sso-url.service.ts`, `buildSsoUrl`). When the user has not
//! typed an organization identifier, that URL arrives *without* `identifier`.
//!
//! That is why this feature cannot be a server-side redirect on `/`: the hash is
//! never sent to the server, so a `302 /#/sso?identifier=x` from the proxy
//! silently replaces a client's whole SSO request (dropping `clientId`, `state`
//! and `codeChallenge`) and breaks desktop/extension SSO. The decision has to be
//! made in the page, where `location.hash` is readable.
//!
//! So the proxy injects a tiny bootstrap into the web vault document. It:
//!   * leaves `#/sso…` requests alone except to add the missing `identifier`,
//!     which makes a desktop/extension SSO delegate submit itself — no typing;
//!   * sends a plain `/` (no hash) to `#/sso?identifier=x`, the zero-click web
//!     entry, once per browser session.
//!
//! Loop safety: the document that carries the auto-redirect also sets a marker
//! cookie (`VW_ML_SSO_ATTEMPT`), and only a request *without* that marker and
//! without a session cookie starts SSO. A failed IdP therefore lands on the
//! normal login page instead of looping.
//!
//! That marker is what made a reload land on `#/login`: the vault serves the app
//! untouched, and the app — with no session — shows its password form, which
//! `SSO_ONLY` cannot satisfy. The bootstrap therefore also handles `#/login`,
//! guarded by a timestamp in `sessionStorage` (20 s) so a broken IdP bounces back
//! to the form instead of looping.

use actix_web::http::Method;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};

/// Set when a token exchange succeeded. Its only job is to stop auto-SSO from
/// hijacking `/` on every reload of an authenticated session.
pub const SESSION_COOKIE: &str = "VW_ML_SESSION";
/// Set by the document that carries the auto-redirect, so the next entry
/// request is served the app untouched.
pub const ATTEMPT_COOKIE: &str = "VW_ML_SSO_ATTEMPT";

/// Query parameter that opts out (`/?autologin=off`).
pub const BYPASS_PARAM: &str = "autologin";

/// Marks the injected element so a second injection is detectable.
pub const BOOTSTRAP_ID: &str = "vwml-autologin";

/// Where the web vault keeps the device identifier it sends as
/// `deviceIdentifier` (`AppIdService`, global state `applicationId` + key
/// `appId`). The script falls back to the shape of the value if this moves.
pub const APP_ID_STORAGE_KEY: &str = "global_applicationId_appId";

/// Where the web vault reads the pre-SSO account email back after the IdP
/// round-trip (`SsoLoginService.getSsoEmail()`: global state definition
/// `ssoLogin`, key `ssoEmail`, stored as `global_<definition>_<key>`). The route
/// parameter alone does not survive the redirect, so the value is written here
/// before leaving the page — in `sessionStorage`, because on web the `disk`
/// storage location is `window.sessionStorage`.
pub const SSO_EMAIL_STORAGE_KEY: &str = "global_ssoLogin_ssoEmail";

#[derive(Debug, PartialEq, Eq)]
pub enum EntryDecision {
    /// Forward the request to Vaultwarden untouched.
    PassThrough,
    /// Forward it, but append the bootstrap to the HTML document.
    Bootstrap { auto_redirect: bool },
}

/// True for the document navigations that render the web vault shell.
pub fn is_entry_request(method: &Method, path: &str, accept: &str) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    if path != "/" && path != "/index.html" {
        return false;
    }
    // A client asking for JSON (or the connector page assets) must not be
    // touched. Browsers send text/html for the document itself.
    accept.contains("text/html")
}

/// Decide what to do with an entry request.
pub fn decide(
    enabled: bool,
    has_session_cookie: bool,
    has_attempt_cookie: bool,
    query: Option<&str>,
) -> EntryDecision {
    if !enabled {
        return EntryDecision::PassThrough;
    }
    if bypass_requested(query) {
        return EntryDecision::PassThrough;
    }
    // Always start at the IdP, cookies or not.
    //
    // The cookies used to gate this and they lie in the two places that matter:
    // inside an iframe the browser may withhold them (third-party context), and
    // a gateway in front of the service can strip the Cookie header entirely —
    // this deployment's Istio does (see `sso_cookies` in `AppState`). When they
    // are missing, a reload serves the app untouched and the SPA, with no
    // session of its own, parks the user on the password form that SSO_ONLY
    // cannot satisfy.
    //
    // The loop guard lives in the page (a 20 s timestamp in sessionStorage), so
    // a broken IdP still lands on the form instead of bouncing forever.
    let _ = (has_session_cookie, has_attempt_cookie);
    EntryDecision::Bootstrap { auto_redirect: true }
}

/// Escape a value for a double-quoted HTML attribute.
fn attr_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// The bootstrap element. Fixed script body; the configuration travels in data
/// attributes, so no value is ever interpolated into JavaScript.
pub fn bootstrap_snippet(identifier: &str, auto_redirect: bool, hint_path: Option<&str>) -> String {
    format!(
        r##"<script id="{id}" data-identifier="{identifier}" data-redirect="{redirect}" data-hint="{hint}">
(function () {{
  "use strict";
  var el = document.getElementById("{id}");
  if (!el) {{ return; }}
  var identifier = el.getAttribute("data-identifier") || "";
  var auto = el.getAttribute("data-redirect") === "1";
  var hint = el.getAttribute("data-hint") || "";
  var hash = window.location.hash || "";
  if (!identifier) {{ return; }}
  var enc = encodeURIComponent(identifier);
  // The IdP callback must be handled by the app, never redirected.
  if (hash.indexOf("#/sso-callback") === 0) {{ return; }}
  // A client (desktop, browser extension, CLI) delegated SSO to this page.
  // Its PKCE parameters have to survive; only the identifier is ours to add,
  // and adding it makes the SSO form submit itself.
  if (hash === "#/sso" || hash.indexOf("#/sso?") === 0) {{
    if (hash.indexOf("identifier=") === -1) {{
      window.location.hash = hash + (hash.indexOf("?") === -1 ? "?" : "&") + "identifier=" + enc;
    }}
    return;
  }}
  // The password form cannot succeed on a masterless vault (SSO-only), so
  // landing on it means the vault session is gone — a reload, a new tab, an
  // expired token. Send the browser back to the IdP instead of leaving a form
  // that will only fail. The timestamp is a loop guard: if the IdP itself is
  // broken we come straight back here, and the second attempt is refused.
  // Loop guard: a counter with decay, not a time window. A fixed window meant a
  // second reload a few seconds after the first was silently ignored, leaving the
  // user on the login form — which is exactly what a person pressing F5 twice
  // does. Three attempts in a row without reaching the vault means the IdP is
  // broken; after that the form is left alone. Reaching the vault resets it.
  var atKey = "{id}-at";
  var nKey = "{id}-n";
  function readNum(key) {{
    try {{ return parseInt(window.sessionStorage.getItem(key) || "0", 10) || 0; }} catch (e) {{ return 0; }}
  }}
  function writeNum(key, value) {{
    try {{ window.sessionStorage.setItem(key, String(value)); }} catch (e) {{}}
  }}
  // The web vault keys its own "remember this device" token by account email and
  // only looks it up when the login already knows the email — which an SSO login
  // never asks for, so the checkbox does nothing there. Hand over the account
  // this browser belongs to (route parameter + the app's own pre-SSO state key),
  // and the client presents the token it already has. Nothing here can skip a
  // factor: a browser without a token sends nothing and is asked, as before.
  function startSso(email) {{
    var url = "#/sso?identifier=" + enc;
    // The app re-reads the account at the IdP callback, where the route parameter
    // is gone. The web vault keeps `SSO_EMAIL` in the state definition `ssoLogin`
    // whose storage location is "disk" — on web that is `window.sessionStorage`
    // (`OBSERVABLE_DISK_STORAGE`, core.module.ts), and the state layer stores
    // values with JSON.stringify (`WindowStorageService.save`). sessionStorage,
    // not localStorage: the token lookup still starts from the email read there.
    try {{
      if (email) {{
        url += "&email=" + encodeURIComponent(email);
        window.sessionStorage.setItem("{sso_email_key}", JSON.stringify(email));
      }} else {{
        window.sessionStorage.removeItem("{sso_email_key}");
      }}
    }} catch (e) {{}}
    window.location.hash = url;
  }}
  var sso = function () {{
    if (!hint) {{ startSso(""); return; }}
    var appId = "";
    // The state layer stores some values JSON-encoded, so the raw string can be
    // a quoted UUID — unwrap JSON strings and objects with a value field first.
    function unwrap(raw) {{
      var text = String(raw || "").trim();
      if (!text) {{ return ""; }}
      var first = text.charAt(0);
      if (first === "{{" || first === "[") {{
        try {{ var obj = JSON.parse(text); if (obj && obj.value) {{ text = String(obj.value); }} }} catch (e) {{}}
      }}
      if (text.charAt(0) === '"') {{
        try {{ text = String(JSON.parse(text)); }} catch (e) {{ text = text.replace(/^"|"$/g, ""); }}
      }}
      return text.trim();
    }}
    try {{
      appId = unwrap(window.localStorage.getItem("{app_id_key}"));
      if (!appId) {{
        // The storage key carries a namespace prefix that has changed between
        // releases; the value is a UUID, so fall back to its shape.
        for (var i = 0; i < window.localStorage.length; i++) {{
          var key = window.localStorage.key(i) || "";
          if (key.indexOf("appId") === -1) {{ continue; }}
          var candidate = unwrap(window.localStorage.getItem(key));
          if (candidate.length === 36 && candidate.split("-").length === 5) {{ appId = candidate; break; }}
        }}
      }}
    }} catch (e) {{}}
    if (!appId) {{ startSso(""); return; }}
    var settled = false;
    var settle = function (email) {{
      if (settled) {{ return; }}
      settled = true;
      startSso(email || "");
    }};
    // A slow or absent answer must never hold the login back.
    var timer = setTimeout(function () {{ settle(""); }}, 1200);
    try {{
      fetch(hint + "?device=" + encodeURIComponent(appId), {{ credentials: "same-origin" }})
        .then(function (r) {{ return r.ok ? r.json() : null; }})
        .then(function (body) {{ clearTimeout(timer); settle(body && body.email); }})
        .catch(function () {{ clearTimeout(timer); settle(""); }});
    }} catch (e) {{ clearTimeout(timer); settle(""); }}
  }};
  var guard = function (act) {{
    var last = readNum(atKey);
    if (Date.now() - last > 60000) {{ writeNum(nKey, 0); }}
    var attempts = readNum(nKey);
    if (attempts >= 3) {{
      console.warn("[vwml] SSO already attempted " + attempts + " times; leaving the form");
      return false;
    }}
    writeNum(nKey, attempts + 1);
    writeNum(atKey, Date.now());
    act();
    return true;
  }};
  if (hash === "#/login") {{
    console.info("[vwml] at #/login — starting SSO");
    guard(sso);
    return;
  }}
  // The SPA can also take itself to #/login after this script ran — a reload
  // where the server already saw a session cookie is served untouched
  // (data-redirect="0"), and then the app decides it is not authenticated.
  //
  // The web vault routes with the History API (Angular's hash location
  // strategy calls replaceState), and replacing the hash that way does NOT fire
  // `hashchange` — so listening to the event alone misses the case that
  // actually happens on a reload. Wrap pushState/replaceState, keep the event
  // for what still uses it, and check once shortly after load in case the
  // navigation happened before this script ran.
  function atLogin() {{
    return window.location.hash === "#/login";
  }}
  function watch() {{
    if (!atLogin()) {{ return; }}
    console.info("[vwml] the app went to #/login — starting SSO");
    guard(sso);
  }}
  ["pushState", "replaceState"].forEach(function (name) {{
    var original = window.history[name];
    if (typeof original !== "function") {{ return; }}
    window.history[name] = function () {{
      var result = original.apply(this, arguments);
      watch();
      return result;
    }};
  }});
  window.addEventListener("hashchange", watch);
  window.addEventListener("popstate", watch);
  // Authenticated: forget the attempts so a later reload starts clean.
  if (window.location.hash.indexOf("#/vault") === 0) {{ writeNum(nKey, 0); }}
  setTimeout(watch, 1200);
  setTimeout(watch, 4000);
  // Plain entry point: start SSO, once per browser session.
  if (!auto) {{ return; }}
  if (hash !== "" && hash !== "#/") {{ return; }}
  sso();
}})();
</script>"##,
        id = BOOTSTRAP_ID,
        identifier = attr_escape(identifier),
        redirect = if auto_redirect { "1" } else { "0" },
        hint = attr_escape(hint_path.unwrap_or("")),
        app_id_key = APP_ID_STORAGE_KEY,
        sso_email_key = SSO_EMAIL_STORAGE_KEY,
    )
}

/// CSP source expression for the inline bootstrap script: `'sha256-…'`.
///
/// The proxy keeps Vaultwarden's strict Content-Security-Policy and adds this
/// hash to `script-src` only when it injects the bootstrap; without the hash
/// the inline script would be blocked (and without the CSP the web vault loses
/// its main XSS mitigation). Browsers hash the exact text content of the
/// script element, so the same snippet builder is used here.
pub fn bootstrap_script_hash(identifier: &str, auto_redirect: bool, hint_path: Option<&str>) -> String {
    let snippet = bootstrap_snippet(identifier, auto_redirect, hint_path);
    let start = snippet.find('>').map(|i| i + 1).unwrap_or(0);
    let end = snippet.rfind("</script>").unwrap_or(snippet.len());
    let content = &snippet[start..end];
    let digest = Sha256::digest(content.as_bytes());
    format!("'sha256-{}'", B64.encode(digest))
}

/// Append the bootstrap to an HTML document. Returns `None` when there is
/// nothing to do (already injected, or not a document we can place it in).
pub fn inject_bootstrap(
    html: &str,
    identifier: &str,
    auto_redirect: bool,
    hint_path: Option<&str>,
) -> Option<String> {
    if html.contains(BOOTSTRAP_ID) {
        return None;
    }
    let snippet = bootstrap_snippet(identifier, auto_redirect, hint_path);
    let lower = html.to_ascii_lowercase();
    let at = lower
        .rfind("</body>")
        .or_else(|| lower.rfind("</html>"))
        .unwrap_or(html.len());
    let mut out = String::with_capacity(html.len() + snippet.len());
    out.push_str(&html[..at]);
    out.push_str(&snippet);
    out.push_str(&html[at..]);
    Some(out)
}

fn bypass_requested(query: Option<&str>) -> bool {
    let Some(query) = query else { return false };
    url::form_urlencoded::parse(query.as_bytes())
        .any(|(k, v)| k == BYPASS_PARAM && matches!(v.as_ref(), "off" | "0" | "false" | "no"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_form_is_redirected_back_to_the_idp() {
        let snippet = bootstrap_snippet("SINPRO_RS", false, None);
        // Even without the auto-redirect flag, #/login is sent to the IdP: the
        // password form cannot succeed under SSO_ONLY.
        assert!(snippet.contains("hash === \"#/login\""));
        assert!(snippet.contains("vwml-autologin-at"), "loop guard key");
        // The guard is a counter that decays, not a fixed window: a fixed
        // window swallowed the second reload a few seconds later, which is
        // exactly what pressing F5 twice looks like.
        assert!(snippet.contains("vwml-autologin-n"), "attempt counter");
        assert!(snippet.contains("attempts >= 3"), "stop after three tries");
        assert!(snippet.contains("60000"), "the counter decays after a minute");
        // The IdP callback still belongs to the app, never to us.
        assert!(snippet.contains("#/sso-callback"));
        // A reload served with data-redirect="0" lets the SPA route itself to
        // #/login after this script ran; the listener has to cover that.
        // The vault routes with the History API; replacing the hash that way
        // does not fire hashchange, so all three paths have to be covered.
        assert!(snippet.contains("hashchange"), "event path");
        assert!(snippet.contains("replaceState"), "Angular hash strategy path");
        assert!(snippet.contains("pushState"));
        assert!(snippet.contains("setTimeout"), "late check after load");
        assert!(snippet.contains("data-identifier=\"SINPRO_RS\""));
    }

    #[test]
    fn only_html_document_requests_are_entry_points() {
        assert!(is_entry_request(
            &Method::GET,
            "/",
            "text/html,application/xhtml+xml"
        ));
        assert!(is_entry_request(&Method::GET, "/index.html", "text/html"));
        assert!(!is_entry_request(&Method::GET, "/", "application/json"));
        assert!(!is_entry_request(&Method::POST, "/", "text/html"));
        assert!(!is_entry_request(&Method::GET, "/api/sync", "text/html"));
        assert!(!is_entry_request(
            &Method::GET,
            "/sso-connector.html",
            "text/html"
        ));
    }

    #[test]
    fn bootstraps_every_entry_request_when_enabled() {
        // No cookie, session cookie, attempt cookie: the answer is the same, so
        // a stripped/missing cookie can never leave the user on the dead login
        // form. The page guard is what stops a loop.
        for (session, attempt) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                decide(true, session, attempt, None),
                EntryDecision::Bootstrap {
                    auto_redirect: true
                },
                "session={session} attempt={attempt}"
            );
        }
    }

    #[test]
    fn respects_disable_flag_and_bypass_parameter() {
        assert_eq!(
            decide(false, false, false, None),
            EntryDecision::PassThrough
        );
        assert_eq!(
            decide(true, false, false, Some("autologin=off")),
            EntryDecision::PassThrough
        );
        assert_eq!(
            decide(true, false, false, Some("foo=1&autologin=0")),
            EntryDecision::PassThrough
        );
    }

    #[test]
    fn snippet_carries_the_decision_in_attributes_not_in_javascript() {
        let s = bootstrap_snippet("lag0", true, None);
        assert!(s.contains(r#"data-identifier="lag0""#));
        assert!(s.contains(r#"data-redirect="1""#));
        assert!(!s.contains("lag0\" +") && !s.contains("var identifier = \"lag0\""));
        assert!(bootstrap_snippet("lag0", false, None).contains(r#"data-redirect="0""#));
    }

    #[test]
    fn snippet_escapes_a_hostile_identifier() {
        let s = bootstrap_snippet("a\"b<c>", true, None);
        assert!(s.contains(r#"data-identifier="a&quot;b&lt;c&gt;""#));
    }

    #[test]
    fn injection_lands_before_the_closing_body() {
        let html = "<html><body><app-root></app-root></body></html>";
        let out = inject_bootstrap(html, "lag0", true, None).unwrap();
        assert!(out.ends_with("</body></html>"));
        assert!(out.contains(BOOTSTRAP_ID));
        assert!(out.find(BOOTSTRAP_ID) < out.find("</body>"));
    }

    #[test]
    fn injection_is_idempotent_and_falls_back_to_end_of_document() {
        let html = "<html><app-root></app-root></html>";
        let once = inject_bootstrap(html, "lag0", true, None).unwrap();
        assert!(once.ends_with("</html>"));
        assert!(inject_bootstrap(&once, "lag0", true, None).is_none());
    }

    /// The account hint is what makes Vaultwarden's own remember token usable on
    /// an SSO login: the page needs the email to find the token it already holds.
    #[test]
    fn the_account_hint_never_blocks_the_login() {
        let s = bootstrap_snippet("lag0", true, Some("/vwml/remember-hint"));
        assert!(s.contains("data-hint=\"/vwml/remember-hint\""));
        assert!(s.contains("global_applicationId_appId"), "device identifier key");
        assert!(s.contains("&email="), "the email travels as a route parameter");
        assert!(s.contains("1200"), "the lookup has a bounded wait");
        assert!(s.contains("setTimeout"), "and cannot hold the redirect");
        assert!(s.contains("split(\"-\")"), "fallback matches the value shape");
        assert!(s.contains("JSON.parse"), "the state layer may wrap the value in JSON");
        assert!(s.contains("global_ssoLogin_ssoEmail"), "the account email survives the redirect");
        assert!(
            s.contains("sessionStorage.setItem(\"global_ssoLogin_ssoEmail\", JSON.stringify(email))"),
            "the web vault stores this state in sessionStorage and JSON-encodes it"
        );
        // Feature off: the attribute is empty and the script never asks.
        let off = bootstrap_snippet("lag0", true, None);
        assert!(off.contains("data-hint=\"\""), "no path, no attribute value");
        assert!(off.contains("if (!hint)"));
    }

    /// The behaviour that keeps desktop/extension SSO working: the script only
    /// rewrites `#/sso` when the identifier is missing, and never touches the
    /// IdP callback.
    #[test]
    fn script_guards_client_flows() {
        let s = bootstrap_snippet("lag0", true, None);
        assert!(s.contains("#/sso-callback"));
        assert!(s.contains("identifier="));
        assert!(s.contains("data-redirect"));
    }

    #[test]
    fn the_csp_hash_names_the_exact_inline_script_content() {
        let snippet = bootstrap_snippet("lag0", true, Some("/vwml/remember-hint"));
        let start = snippet.find('>').unwrap() + 1;
        let end = snippet.rfind("</script>").unwrap();
        let digest = Sha256::digest(snippet[start..end].as_bytes());
        let expected = format!("'sha256-{}'", B64.encode(digest));
        let actual = bootstrap_script_hash("lag0", true, Some("/vwml/remember-hint"));
        assert_eq!(actual, expected);
        assert!(actual.starts_with("'sha256-") && actual.ends_with("'"));
    }

}
