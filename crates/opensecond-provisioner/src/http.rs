//! The HTTP seam: [`HttpTransport`] carries [`HttpRequest`]s that the provider adapters build, so
//! the crate itself opens no sockets. [`ApiToken`] and [`BaseUrl`] keep credentials out of logs
//! and away from plain-HTTP hosts.

use std::fmt;
use std::future::Future;

use zeroize::Zeroizing;

use crate::error::{TransportError, ValidationError};

/// HTTP methods the provider adapters use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// The method name as sent on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// One HTTP request, fully built. `Debug` hides the `Authorization` header and the body, which
/// carries the cloud-init user data and so any join code.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method.
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// Headers in send order.
    pub headers: Vec<(String, String)>,
    /// JSON body, if any.
    pub body: Option<String>,
}

impl HttpRequest {
    /// The value of the first header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(key, value)| {
                if key.eq_ignore_ascii_case("authorization") {
                    (key.as_str(), "<redacted>")
                } else {
                    (key.as_str(), value.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("body_bytes", &self.body.as_ref().map(String::len))
            .finish()
    }
}

/// One HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Raw body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// A response with a status and a UTF-8 body.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into().into_bytes(),
        }
    }

    /// Whether the status is 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Sends HTTP requests. Implement it over any client (`reqwest`, `hyper`, `ureq` on a thread
/// pool); [`MockTransport`](crate::fake::MockTransport) answers from a script for tests.
///
/// A transport must not follow redirects to another host: the request carries a bearer token.
pub trait HttpTransport: Send + Sync {
    /// Sends `request` and returns the response, whatever its status.
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

/// A provider API token. `Debug` never prints it, and its memory is wiped on drop.
#[derive(Clone)]
pub struct ApiToken(Zeroizing<String>);

impl ApiToken {
    /// Wraps a token of visible ASCII characters (no spaces), 1 to 512 bytes, so it cannot
    /// break out of the `Authorization` header.
    ///
    /// # Errors
    ///
    /// [`ValidationError::Empty`], [`ValidationError::TooLong`], or
    /// [`ValidationError::InvalidCharacter`].
    pub fn new(token: impl Into<String>) -> Result<Self, ValidationError> {
        let token = Zeroizing::new(token.into());
        crate::spec::check_chars("api token", &token, 512, |b| b.is_ascii_graphic())?;
        Ok(Self(token))
    }

    /// `Bearer <token>`, the header value both supported providers expect.
    pub(crate) fn bearer(&self) -> String {
        format!("Bearer {}", self.0.as_str())
    }
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiToken(<redacted>)")
    }
}

/// An API base URL such as `https://api.digitalocean.com`. Plain `http://` is accepted only for
/// loopback hosts (`127.0.0.1`, `[::1]`, `localhost`), so a token is never sent in the clear.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaseUrl(String);

impl BaseUrl {
    /// Checks and normalizes `url` (a trailing `/` is dropped).
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidUrl`] when the URL has no host, carries a query, fragment, or
    /// credentials, holds characters outside the URL set, or is plain HTTP to a non-loopback
    /// host.
    pub fn new(url: &str) -> Result<Self, ValidationError> {
        let invalid = |reason| ValidationError::InvalidUrl { reason };
        if url.len() > 2048 {
            return Err(invalid("longer than 2048 bytes"));
        }
        if !url.bytes().all(is_url_byte) {
            return Err(invalid("holds a character outside the URL set"));
        }
        if url.contains(['?', '#', '@']) {
            return Err(invalid(
                "a base URL may not carry a query, fragment, or credentials",
            ));
        }
        let (rest, secure) = if let Some(rest) = url.strip_prefix("https://") {
            (rest, true)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (rest, false)
        } else {
            return Err(invalid("must start with https://"));
        };
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.is_empty() {
            return Err(invalid("missing host"));
        }
        if !secure {
            let host = authority
                .rsplit_once(':')
                .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
                .map_or(authority, |(host, _)| host);
            if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
                return Err(invalid("plain http:// is only allowed for loopback hosts"));
            }
        }
        Ok(Self(url.trim_end_matches('/').to_owned()))
    }

    /// A built-in default endpoint, known to pass [`BaseUrl::new`] (a unit test checks each).
    pub(crate) fn trusted(url: &'static str) -> Self {
        Self(url.to_owned())
    }

    /// The normalized URL, without a trailing `/`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `base + path`, where `path` starts with `/`.
    pub(crate) fn join(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }
}

/// RFC 3986 unreserved, reserved, and `%` bytes, minus the quote characters that could close a
/// quoted string in a shell or YAML.
pub(crate) fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&b)
}
