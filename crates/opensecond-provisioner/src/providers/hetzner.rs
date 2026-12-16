//! [`HetznerProvider`]: servers through the Hetzner Cloud `/v1` API with a project API token
//! (`/v1/locations`, `/v1/server_types`, `/v1/servers`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::{
    ApiClient, CloudProvider, CreateServerRequest, MANAGED_BY_TAG, MAX_PAGES, ServerInfo,
    ServerStatus, api_error, decode, encode, scaled_decimal, server_id,
};
use crate::error::{ProviderError, ValidationError};
use crate::http::{ApiToken, BaseUrl, HttpTransport, Method};
use crate::offer::{Architecture, OfferCatalog, ProviderKind, RegionOffer, RegionPrice, SizeOffer};
use crate::spec::ServerId;

/// The public API endpoint.
pub const DEFAULT_BASE_URL: &str = "https://api.hetzner.cloud";
/// The image new servers boot (Ubuntu 24.04 LTS; Hetzner picks the x86 or ARM build).
pub const DEFAULT_IMAGE: &str = "ubuntu-24.04";

/// Creates and manages Hetzner Cloud servers.
///
/// ```
/// use opensecond_provisioner::fake::MockTransport;
/// use opensecond_provisioner::http::ApiToken;
/// use opensecond_provisioner::providers::hetzner::HetznerProvider;
///
/// let provider = HetznerProvider::new(MockTransport::new(), ApiToken::new("hcloud-example")?);
/// assert_eq!(provider.base_url().as_str(), "https://api.hetzner.cloud");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct HetznerProvider<T> {
    client: ApiClient<T>,
    image: String,
}

impl<T: HttpTransport> HetznerProvider<T> {
    /// A provider talking to [`DEFAULT_BASE_URL`] and booting [`DEFAULT_IMAGE`].
    pub fn new(transport: T, token: ApiToken) -> Self {
        Self {
            client: ApiClient {
                transport,
                token,
                base: BaseUrl::trusted(DEFAULT_BASE_URL),
            },
            image: DEFAULT_IMAGE.to_owned(),
        }
    }

    /// Talks to another endpoint (a mock server, a proxy).
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidUrl`], see [`BaseUrl::new`].
    pub fn with_base_url(mut self, url: &str) -> Result<Self, ValidationError> {
        self.client.base = BaseUrl::new(url)?;
        Ok(self)
    }

    /// Boots another image name (`debian-12`). The installer needs systemd.
    ///
    /// # Errors
    ///
    /// [`ValidationError`] when the name is not `[a-z0-9.-]`, at most 64 bytes.
    pub fn with_image(mut self, image: &str) -> Result<Self, ValidationError> {
        crate::spec::check_chars("image", image, 64, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
        })?;
        image.clone_into(&mut self.image);
        Ok(self)
    }

    /// The endpoint in use.
    pub fn base_url(&self) -> &BaseUrl {
        &self.client.base
    }

    /// The transport, for inspecting a [`MockTransport`](crate::fake::MockTransport).
    pub fn transport(&self) -> &T {
        &self.client.transport
    }

    async fn pages<P: for<'de> Deserialize<'de> + Paged>(
        &self,
        path: &str,
        what: &'static str,
    ) -> Result<Vec<P>, ProviderError> {
        let mut pages = Vec::new();
        let mut page = 1;
        for _ in 0..MAX_PAGES {
            let current: P = self
                .client
                .json(
                    Method::Get,
                    &format!("{path}?per_page=50&page={page}"),
                    None,
                    what,
                    read_error,
                )
                .await?;
            let next = current.next_page();
            pages.push(current);
            match next {
                Some(next) if next > page => page = next,
                _ => break,
            }
        }
        Ok(pages)
    }
}

impl<T: HttpTransport> CloudProvider for HetznerProvider<T> {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Hetzner
    }

    async fn list_offers(&self) -> Result<OfferCatalog, ProviderError> {
        let regions = self
            .pages::<LocationsPage>("/v1/locations", "location list")
            .await?
            .into_iter()
            .flat_map(|page| page.locations)
            .map(|location| RegionOffer {
                id: location.name,
                name: location.description,
                available: true,
            })
            .collect();
        let mut sizes = Vec::new();
        for server_type in self
            .pages::<ServerTypesPage>("/v1/server_types", "server type list")
            .await?
            .into_iter()
            .flat_map(|page| page.server_types)
        {
            sizes.push(server_type.into_offer()?);
        }
        Ok(OfferCatalog::new(ProviderKind::Hetzner, regions, sizes))
    }

    async fn create_server(
        &self,
        request: &CreateServerRequest,
    ) -> Result<ServerInfo, ProviderError> {
        let body = encode(&CreateServer {
            name: &request.name,
            server_type: &request.size,
            location: &request.region,
            image: &self.image,
            user_data: &request.user_data,
            labels: BTreeMap::from([("managed-by", MANAGED_BY_TAG)]),
            start_after_create: true,
            public_net: PublicNetRequest {
                enable_ipv4: true,
                enable_ipv6: true,
            },
        })?;
        let created: ServerEnvelope = self
            .client
            .json(
                Method::Post,
                "/v1/servers",
                Some(body),
                "new server",
                read_error,
            )
            .await?;
        created.server.into_info()
    }

    async fn get_server(&self, id: &ServerId) -> Result<ServerInfo, ProviderError> {
        let found: ServerEnvelope = self
            .client
            .json(
                Method::Get,
                &format!("/v1/servers/{id}"),
                None,
                "server",
                read_error,
            )
            .await?;
        found.server.into_info()
    }

    async fn destroy_server(&self, id: &ServerId) -> Result<(), ProviderError> {
        let response = self
            .client
            .send(Method::Delete, &format!("/v1/servers/{id}"), None)
            .await?;
        // 404: already gone, which is what rollback wants.
        if response.is_success() || response.status == 404 {
            Ok(())
        } else {
            Err(api_error(&response, read_error))
        }
    }

    async fn enable_backups(&self, id: &ServerId) -> Result<(), ProviderError> {
        let response = self
            .client
            .send(
                Method::Post,
                &format!("/v1/servers/{id}/actions/enable_backup"),
                Some("{}".to_owned()),
            )
            .await?;
        if response.is_success() {
            Ok(())
        } else {
            Err(api_error(&response, read_error))
        }
    }
}

/// Reads Hetzner's `{"error": {"code": "...", "message": "..."}}` error body.
fn read_error(body: &[u8]) -> (Option<String>, Option<String>) {
    #[derive(Deserialize)]
    struct ErrorBody {
        error: ErrorDetail,
    }
    #[derive(Deserialize)]
    struct ErrorDetail {
        code: Option<String>,
        message: Option<String>,
    }
    decode::<ErrorBody>(body, "error body")
        .map_or((None, None), |e| (e.error.code, e.error.message))
}

trait Paged {
    fn next_page(&self) -> Option<u32>;
}

#[derive(Debug, Default, Deserialize)]
struct Meta {
    #[serde(default)]
    pagination: Option<Pagination>,
}

#[derive(Debug, Default, Deserialize)]
struct Pagination {
    #[serde(default)]
    next_page: Option<u32>,
}

impl Meta {
    fn next_page(&self) -> Option<u32> {
        self.pagination.as_ref().and_then(|p| p.next_page)
    }
}

#[derive(Debug, Deserialize)]
struct LocationsPage {
    locations: Vec<Location>,
    #[serde(default)]
    meta: Meta,
}

impl Paged for LocationsPage {
    fn next_page(&self) -> Option<u32> {
        self.meta.next_page()
    }
}

#[derive(Debug, Deserialize)]
struct Location {
    name: String,
    description: String,
}

#[derive(Debug, Deserialize)]
struct ServerTypesPage {
    server_types: Vec<ServerType>,
    #[serde(default)]
    meta: Meta,
}

impl Paged for ServerTypesPage {
    fn next_page(&self) -> Option<u32> {
        self.meta.next_page()
    }
}

#[derive(Debug, Deserialize)]
struct ServerType {
    name: String,
    description: String,
    cores: u32,
    memory: serde_json::Number,
    disk: u64,
    prices: Vec<Price>,
    #[serde(default)]
    deprecated: Option<bool>,
    #[serde(default)]
    deprecation: Option<serde_json::Value>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Price {
    location: String,
    price_monthly: Amount,
}

#[derive(Debug, Deserialize)]
struct Amount {
    net: String,
}

impl ServerType {
    fn into_offer(self) -> Result<SizeOffer, ProviderError> {
        let unreadable = |field: &str| ProviderError::Decode {
            what: "server type list",
            message: format!("unreadable {field} for {}", self.name),
        };
        let memory_mb =
            scaled_decimal(&self.memory.to_string(), 1024).ok_or_else(|| unreadable("memory"))?;
        let mut region_prices = Vec::with_capacity(self.prices.len());
        for price in &self.prices {
            region_prices.push(RegionPrice {
                region: price.location.clone(),
                monthly_price_cents: scaled_decimal(&price.price_monthly.net, 100)
                    .ok_or_else(|| unreadable("price"))?,
            });
        }
        region_prices.sort_by(|a, b| a.region.cmp(&b.region));
        let lowest = region_prices.iter().map(|p| p.monthly_price_cents).min();
        let deprecated = self.deprecated == Some(true)
            || self.deprecation.as_ref().is_some_and(|d| !d.is_null());
        Ok(SizeOffer {
            id: self.name,
            name: self.description,
            vcpus: self.cores,
            memory_mb,
            disk_gb: self.disk,
            monthly_price_cents: lowest.unwrap_or_default(),
            currency: "EUR".to_owned(),
            architecture: if self.architecture.as_deref() == Some("arm") {
                Architecture::Arm64
            } else {
                Architecture::X86_64
            },
            regions: region_prices.iter().map(|p| p.region.clone()).collect(),
            available: !deprecated && lowest.is_some(),
            region_prices,
        })
    }
}

#[derive(Debug, Serialize)]
struct CreateServer<'a> {
    name: &'a str,
    server_type: &'a str,
    location: &'a str,
    image: &'a str,
    user_data: &'a str,
    labels: BTreeMap<&'a str, &'a str>,
    start_after_create: bool,
    public_net: PublicNetRequest,
}

#[derive(Debug, Serialize)]
struct PublicNetRequest {
    enable_ipv4: bool,
    enable_ipv6: bool,
}

#[derive(Debug, Deserialize)]
struct ServerEnvelope {
    server: Server,
}

#[derive(Debug, Deserialize)]
struct Server {
    id: u64,
    status: String,
    #[serde(default)]
    public_net: PublicNet,
}

#[derive(Debug, Default, Deserialize)]
struct PublicNet {
    #[serde(default)]
    ipv4: Option<Ipv4Net>,
}

#[derive(Debug, Deserialize)]
struct Ipv4Net {
    ip: String,
}

impl Server {
    fn into_info(self) -> Result<ServerInfo, ProviderError> {
        let ipv4 = self
            .public_net
            .ipv4
            .map(|net| {
                net.ip
                    .parse::<Ipv4Addr>()
                    .map_err(|err| ProviderError::Decode {
                        what: "server address",
                        message: err.to_string(),
                    })
            })
            .transpose()?;
        let status = match self.status.as_str() {
            "initializing" | "starting" => ServerStatus::Provisioning,
            "running" => ServerStatus::Running,
            "off" | "stopping" => ServerStatus::Stopped,
            "deleting" => ServerStatus::Deleting,
            other => ServerStatus::Other(other.to_owned()),
        };
        Ok(ServerInfo {
            id: server_id(self.id)?,
            status,
            ipv4,
        })
    }
}
