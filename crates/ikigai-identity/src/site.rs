//! The site a passkey ceremony runs at, and the `Set-Cookie` values that open and end a
//! session there.
//!
//! ★ Copied, not changed, from gonk's `src/identity.rs` at `457bccd6` (ledger #5517). The
//! cookie's name is the host's ([`Host::cookie_name`]: `gonk_session` for gonk); the rest of
//! the cookie is gonk's, byte for byte.

use crate::people::LOCAL_RP_ID;
use crate::Host;

/// The site a passkey ceremony runs at: one per HTTP listener (ledger #4367). The local
/// listener's is `localhost` at `http://localhost:<port>`; the public listener's (behind a TLS
/// proxy) is the origin's full host at that `https://` origin.
///
/// ⚠ An IP address is not a valid RP ID, so the local page must be opened as
/// `http://localhost:<port>` — never `http://127.0.0.1:<port>` — or the browser refuses to
/// create or use a credential at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The WebAuthn relying-party id: `localhost`, or the public origin's whole host (never a
    /// parent domain: `ts.net` is a public suffix).
    pub rp_id: String,
    /// The only origin a ceremony at this site is accepted from.
    pub origin: String,
    /// Whether the session cookie carries `Secure` (the public listener, served over TLS).
    pub secure: bool,
    /// The session cookie's name, [`Host::cookie_name`].
    pub cookie_name: String,
}

impl Site {
    /// The local listener's site: `localhost` at `http://localhost:{port}`, no `Secure`.
    pub fn local(host: &Host, port: u16) -> Site {
        Site {
            rp_id: LOCAL_RP_ID.to_string(),
            origin: format!("http://localhost:{port}"),
            secure: false,
            cookie_name: host.cookie_name.clone(),
        }
    }

    /// The public listener's site at `origin` (`https://<host>`, already validated by the
    /// host): its host is the relying party, and its cookie carries `Secure`.
    ///
    /// ```
    /// # #[path = "../tests/common/mod.rs"] mod common;
    /// use ikigai_identity::site::Site;
    /// let host = common::gonk_host(std::path::Path::new("/nonexistent"));
    /// let site = Site::public(&host, "https://box.tail1.ts.net");
    /// assert_eq!(site.rp_id, "box.tail1.ts.net");
    /// assert!(site.session_cookie("t", 5).contains("; Secure"));
    /// ```
    pub fn public(host: &Host, origin: &str) -> Site {
        let origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
        let rp_id = origin
            .strip_prefix("https://")
            .unwrap_or(&origin)
            .split(':')
            .next()
            .unwrap_or_default()
            .to_string();
        Site {
            rp_id,
            origin,
            secure: true,
            cookie_name: host.cookie_name.clone(),
        }
    }

    /// The `Set-Cookie` value that opens a session at this site: `HttpOnly`,
    /// `SameSite=Strict`, for the whole origin, for `seconds`, plus `Secure` at the public
    /// listener. ⚠ No `Secure` at the local listener: it serves plain `http://localhost`.
    pub fn session_cookie(&self, token: &str, seconds: u64) -> String {
        let cookie = format!(
            "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}",
            self.cookie_name
        );
        if self.secure {
            format!("{cookie}; Secure")
        } else {
            cookie
        }
    }

    /// The `Set-Cookie` value that ends the session at this site.
    pub fn clear_session_cookie(&self) -> String {
        let clear = format!(
            "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
            self.cookie_name
        );
        if self.secure {
            format!("{clear}; Secure")
        } else {
            clear
        }
    }
}
