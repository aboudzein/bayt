//! [`CloudProvider`]: the four calls the orchestrator needs from a cloud (plus enabling backups),
//! and the [`digitalocean`] and [`hetzner`] adapters that make them over an
//! [`HttpTransport`].

pub mod digitalocean;
pub mod hetzner;

use std::future::Future;
use std::net::Ipv4Addr;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::ProviderError;
use crate::http::{ApiToken, BaseUrl, HttpRequest, HttpResponse, HttpTransport, Method};
use crate::offer::{OfferCatalog, ProviderKind};
use crate::spec::{ProvisionSpec, ServerId};

/// The label (Hetzner) or tag (DigitalOcean) put on every server this crate creates, so an
/// operator can list them all from the provider's console.
pub const MANAGED_BY_TAG: &str = "opensecond-provisioner";

/// Pulls the provider's error code and message out of an error body.
pub(crate) type ErrorReader = fn(&[u8]) -> (Option<String>, Option<String>);

/// Most pages read from one paginated listing, so a misbehaving API cannot loop forever.
pub(crate) const MAX_PAGES: u32 = 20;

/// What to create. Built from a validated [`ProvisionSpec`] and its rendered user data.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CreateServerRequest {
    /// Server name; the spec's hostname.
    pub name: String,
    /// Region id.
    pub region: String,
    /// Size id.
    pub size: String,
    /// Cloud-init user data.
    pub user_data: String,
}

impl CreateServerRequest {
    /// Takes the name, region, and size from `spec`.
    pub fn from_spec(spec: &ProvisionSpec, user_data: String) -> Self {
        Self {
            name: spec.hostname.clone(),
            region: spec.region.clone(),
            size: spec.size.clone(),
            user_data,
        }
    }
}

impl std::fmt::Debug for CreateServerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The user data can carry a join code.
        f.debug_struct("CreateServerRequest")
            .field("name", &self.name)
            .field("region", &self.region)
            .field("size", &self.size)
            .field("user_data_bytes", &self.user_data.len())
            .finish()
    }
}

/// A server's lifecycle state, normalized across providers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerStatus {
    /// Being created or booting (`new`; `initializing`, `starting`).
    Provisioning,
    /// Powered on (`active`; `running`).
    Running,
    /// Powered off or archived (`off`, `archive`; `off`, `stopping`).
    Stopped,
    /// Being deleted (`deleting`).
    Deleting,
    /// A state this crate does not know; carries the provider's text.
    Other(String),
}

impl ServerStatus {
    /// Whether the server will not reach [`ServerStatus::Running`] on its own.
    pub fn is_dead(&self) -> bool {
        matches!(self, Self::Stopped | Self::Deleting)
    }

    /// A short name for progress messages.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Deleting => "deleting",
            Self::Other(other) => other,
        }
    }
}

/// A server as the provider reports it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerInfo {
    /// The provider's id.
    pub id: ServerId,
    /// Lifecycle state.
    pub status: ServerStatus,
    /// Public IPv4 address, once assigned.
    pub ipv4: Option<Ipv4Addr>,
}

/// A cloud the orchestrator can create servers in.
///
/// Every future is `Send`, so a provisioning run can be spawned on a multi-threaded executor.
pub trait CloudProvider: Send + Sync {
    /// Which provider this is.
    fn kind(&self) -> ProviderKind;

    /// Lists the regions and sizes on sale now.
    fn list_offers(&self) -> impl Future<Output = Result<OfferCatalog, ProviderError>> + Send;

    /// Creates a server and returns it as first reported (usually without an address yet).
    fn create_server(
        &self,
        request: &CreateServerRequest,
    ) -> impl Future<Output = Result<ServerInfo, ProviderError>> + Send;

    /// Reads a server's current state.
    fn get_server(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<ServerInfo, ProviderError>> + Send;

    /// Destroys a server. Destroying one that is already gone succeeds, so rollback can retry.
    fn destroy_server(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send;

    /// Turns on the provider's automatic backups for a server.
    fn enable_backups(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send;
}

/// The token, base URL, and transport an adapter shares between its calls.
#[derive(Debug, Clone)]
pub(crate) struct ApiClient<T> {
    pub(crate) transport: T,
    pub(crate) token: ApiToken,
    pub(crate) base: BaseUrl,
}

impl<T: HttpTransport> ApiClient<T> {
    /// Sends one authenticated JSON request and returns the raw response, whatever its status.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<HttpResponse, ProviderError> {
        let mut headers = vec![
            ("Authorization".to_owned(), self.token.bearer()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ];
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        let request = HttpRequest {
            method,
            url: self.base.join(path),
            headers,
            body,
        };
        Ok(self.transport.send(request).await?)
    }

    /// Sends a request and decodes a 2xx JSON body, turning other statuses into
    /// [`ProviderError::Api`] with `read_error` pulling the provider's code and message.
    pub(crate) async fn json<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        what: &'static str,
        read_error: ErrorReader,
    ) -> Result<R, ProviderError> {
        let response = self.send(method, path, body).await?;
        if !response.is_success() {
            return Err(api_error(&response, read_error));
        }
        decode(&response.body, what)
    }
}

/// Decodes a JSON body.
pub(crate) fn decode<R: DeserializeOwned>(
    body: &[u8],
    what: &'static str,
) -> Result<R, ProviderError> {
    serde_json::from_slice(body).map_err(|err| ProviderError::Decode {
        what,
        message: err.to_string(),
    })
}

/// Builds [`ProviderError::Api`] from a non-2xx response.
pub(crate) fn api_error(response: &HttpResponse, read_error: ErrorReader) -> ProviderError {
    let (code, message) = read_error(&response.body);
    ProviderError::Api {
        status: response.status,
        code,
        message: message.unwrap_or_else(|| "no error message in the response".to_owned()),
    }
}

/// Serializes a request body.
pub(crate) fn encode(body: &impl Serialize) -> Result<String, ProviderError> {
    serde_json::to_string(body).map_err(|err| ProviderError::Decode {
        what: "request body",
        message: err.to_string(),
    })
}

/// Parses an unsigned decimal (`"6"`, `"6.0"`, `"3.7900000000"`, `"0.5"`) and returns it times
/// `scale`, rounded half up, without going through floating point.
pub(crate) fn scaled_decimal(text: &str, scale: u64) -> Option<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 18
    {
        return None;
    }
    let whole: u128 = whole.parse().ok()?;
    let denominator = 10u128.pow(u32::try_from(fraction.len()).ok()?);
    let numerator: u128 = if fraction.is_empty() {
        0
    } else {
        fraction.parse().ok()?
    };
    let scale = u128::from(scale);
    let scaled = whole.checked_mul(scale)?
        + (numerator.checked_mul(scale)?.checked_mul(2)? + denominator) / (2 * denominator);
    u64::try_from(scaled).ok()
}

/// Turns a provider id into a [`ServerId`].
pub(crate) fn server_id(id: u64) -> Result<ServerId, ProviderError> {
    ServerId::new(id.to_string()).map_err(|_| ProviderError::InvalidServerId)
}

#[cfg(test)]
mod tests {
    use super::scaled_decimal;

    #[test]
    fn decimals_scale_exactly() {
        assert_eq!(scaled_decimal("6", 100), Some(600));
        assert_eq!(scaled_decimal("6.0", 100), Some(600));
        assert_eq!(scaled_decimal("12.5", 100), Some(1250));
        assert_eq!(scaled_decimal("3.7900000000", 100), Some(379));
        assert_eq!(scaled_decimal("0.005", 100), Some(1));
        assert_eq!(scaled_decimal("0.0049", 100), Some(0));
        assert_eq!(scaled_decimal("0.5", 1024), Some(512));
        assert_eq!(scaled_decimal("16.0", 1024), Some(16_384));
        assert_eq!(scaled_decimal("", 100), None);
        assert_eq!(scaled_decimal(".5", 100), None);
        assert_eq!(scaled_decimal("-1", 100), None);
        assert_eq!(scaled_decimal("1e3", 100), None);
    }
}
