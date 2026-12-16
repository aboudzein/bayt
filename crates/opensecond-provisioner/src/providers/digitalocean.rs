//! [`DigitalOceanProvider`]: droplets through the DigitalOcean `/v2` API with an OAuth bearer
//! token (`/v2/regions`, `/v2/sizes`, `/v2/droplets`).

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::{
    ApiClient, CloudProvider, CreateServerRequest, MANAGED_BY_TAG, MAX_PAGES, ServerInfo,
    ServerStatus, api_error, decode, encode, scaled_decimal, server_id,
};
use crate::error::{ProviderError, ValidationError};
use crate::http::{ApiToken, BaseUrl, HttpTransport, Method};
use crate::offer::{Architecture, OfferCatalog, ProviderKind, RegionOffer, SizeOffer};
use crate::spec::ServerId;

/// The public API endpoint.
pub const DEFAULT_BASE_URL: &str = "https://api.digitalocean.com";
/// The image new droplets boot (Ubuntu 24.04 LTS).
pub const DEFAULT_IMAGE: &str = "ubuntu-24-04-x64";

/// Creates and manages droplets.
///
/// ```
/// use opensecond_provisioner::fake::MockTransport;
/// use opensecond_provisioner::http::ApiToken;
/// use opensecond_provisioner::providers::digitalocean::DigitalOceanProvider;
///
/// let provider = DigitalOceanProvider::new(MockTransport::new(), ApiToken::new("dop_v1_example")?)
///     .with_base_url("http://127.0.0.1:8080")?;
/// assert_eq!(provider.base_url().as_str(), "http://127.0.0.1:8080");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct DigitalOceanProvider<T> {
    client: ApiClient<T>,
    image: String,
}

impl<T: HttpTransport> DigitalOceanProvider<T> {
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

    /// Boots another image slug (`debian-12-x64`). The installer needs systemd.
    ///
    /// # Errors
    ///
    /// [`ValidationError`] when the slug is not `[a-z0-9-]`, at most 64 bytes.
    pub fn with_image(mut self, image: &str) -> Result<Self, ValidationError> {
        crate::spec::validate_slug("image", image)?;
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
        for page in 1..=MAX_PAGES {
            let current: P = self
                .client
                .json(
                    Method::Get,
                    &format!("{path}?per_page=200&page={page}"),
                    None,
                    what,
                    read_error,
                )
                .await?;
            let more = current.has_next();
            pages.push(current);
            if !more {
                break;
            }
        }
        Ok(pages)
    }
}

impl<T: HttpTransport> CloudProvider for DigitalOceanProvider<T> {
    fn kind(&self) -> ProviderKind {
        ProviderKind::DigitalOcean
    }

    async fn list_offers(&self) -> Result<OfferCatalog, ProviderError> {
        let regions = self
            .pages::<RegionsPage>("/v2/regions", "region list")
            .await?
            .into_iter()
            .flat_map(|page| page.regions)
            .map(|region| RegionOffer {
                id: region.slug,
                name: region.name,
                available: region.available,
            })
            .collect();
        let mut sizes = Vec::new();
        for size in self
            .pages::<SizesPage>("/v2/sizes", "size list")
            .await?
            .into_iter()
            .flat_map(|page| page.sizes)
        {
            let price = scaled_decimal(&size.price_monthly.to_string(), 100).ok_or_else(|| {
                ProviderError::Decode {
                    what: "size list",
                    message: format!("unreadable price for {}", size.slug),
                }
            })?;
            sizes.push(SizeOffer {
                name: size
                    .description
                    .filter(|d| !d.is_empty())
                    .map_or_else(|| size.slug.clone(), |d| format!("{d} ({})", size.slug)),
                id: size.slug,
                vcpus: size.vcpus,
                memory_mb: size.memory,
                disk_gb: size.disk,
                monthly_price_cents: price,
                currency: "USD".to_owned(),
                architecture: Architecture::X86_64,
                regions: size.regions,
                region_prices: Vec::new(),
                available: size.available,
            });
        }
        Ok(OfferCatalog::new(
            ProviderKind::DigitalOcean,
            regions,
            sizes,
        ))
    }

    async fn create_server(
        &self,
        request: &CreateServerRequest,
    ) -> Result<ServerInfo, ProviderError> {
        let body = encode(&CreateDroplet {
            name: &request.name,
            region: &request.region,
            size: &request.size,
            image: &self.image,
            user_data: &request.user_data,
            tags: [MANAGED_BY_TAG],
            ipv6: false,
            monitoring: false,
            backups: false,
        })?;
        let created: DropletEnvelope = self
            .client
            .json(
                Method::Post,
                "/v2/droplets",
                Some(body),
                "new droplet",
                read_error,
            )
            .await?;
        created.droplet.into_info()
    }

    async fn get_server(&self, id: &ServerId) -> Result<ServerInfo, ProviderError> {
        let found: DropletEnvelope = self
            .client
            .json(
                Method::Get,
                &format!("/v2/droplets/{id}"),
                None,
                "droplet",
                read_error,
            )
            .await?;
        found.droplet.into_info()
    }

    async fn destroy_server(&self, id: &ServerId) -> Result<(), ProviderError> {
        let response = self
            .client
            .send(Method::Delete, &format!("/v2/droplets/{id}"), None)
            .await?;
        // 404: already gone, which is what rollback wants.
        if response.is_success() || response.status == 404 {
            Ok(())
        } else {
            Err(api_error(&response, read_error))
        }
    }

    async fn enable_backups(&self, id: &ServerId) -> Result<(), ProviderError> {
        let body = encode(&DropletAction {
            kind: "enable_backups",
        })?;
        let response = self
            .client
            .send(
                Method::Post,
                &format!("/v2/droplets/{id}/actions"),
                Some(body),
            )
            .await?;
        if response.is_success() {
            Ok(())
        } else {
            Err(api_error(&response, read_error))
        }
    }
}

/// Reads DigitalOcean's `{"id": "not_found", "message": "..."}` error body.
fn read_error(body: &[u8]) -> (Option<String>, Option<String>) {
    #[derive(Deserialize)]
    struct ErrorBody {
        id: Option<String>,
        message: Option<String>,
    }
    decode::<ErrorBody>(body, "error body").map_or((None, None), |e| (e.id, e.message))
}

trait Paged {
    fn has_next(&self) -> bool;
}

#[derive(Debug, Default, Deserialize)]
struct Links {
    #[serde(default)]
    pages: Option<PageLinks>,
}

#[derive(Debug, Default, Deserialize)]
struct PageLinks {
    #[serde(default)]
    next: Option<String>,
}

impl Links {
    fn has_next(&self) -> bool {
        self.pages.as_ref().is_some_and(|p| p.next.is_some())
    }
}

#[derive(Debug, Deserialize)]
struct RegionsPage {
    regions: Vec<Region>,
    #[serde(default)]
    links: Links,
}

impl Paged for RegionsPage {
    fn has_next(&self) -> bool {
        self.links.has_next()
    }
}

#[derive(Debug, Deserialize)]
struct Region {
    slug: String,
    name: String,
    available: bool,
}

#[derive(Debug, Deserialize)]
struct SizesPage {
    sizes: Vec<Size>,
    #[serde(default)]
    links: Links,
}

impl Paged for SizesPage {
    fn has_next(&self) -> bool {
        self.links.has_next()
    }
}

#[derive(Debug, Deserialize)]
struct Size {
    slug: String,
    memory: u64,
    vcpus: u32,
    disk: u64,
    price_monthly: serde_json::Number,
    regions: Vec<String>,
    available: bool,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Serialize)]
struct CreateDroplet<'a> {
    name: &'a str,
    region: &'a str,
    size: &'a str,
    image: &'a str,
    user_data: &'a str,
    tags: [&'a str; 1],
    ipv6: bool,
    monitoring: bool,
    backups: bool,
}

#[derive(Debug, Serialize)]
struct DropletAction {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Debug, Deserialize)]
struct DropletEnvelope {
    droplet: Droplet,
}

#[derive(Debug, Deserialize)]
struct Droplet {
    id: u64,
    status: String,
    #[serde(default)]
    networks: Networks,
}

#[derive(Debug, Default, Deserialize)]
struct Networks {
    #[serde(default)]
    v4: Vec<V4Network>,
}

#[derive(Debug, Deserialize)]
struct V4Network {
    ip_address: String,
    #[serde(rename = "type")]
    kind: String,
}

impl Droplet {
    fn into_info(self) -> Result<ServerInfo, ProviderError> {
        let ipv4 = self
            .networks
            .v4
            .iter()
            .find(|net| net.kind == "public")
            .map(|net| {
                net.ip_address
                    .parse::<Ipv4Addr>()
                    .map_err(|err| ProviderError::Decode {
                        what: "droplet address",
                        message: err.to_string(),
                    })
            })
            .transpose()?;
        let status = match self.status.as_str() {
            "new" => ServerStatus::Provisioning,
            "active" => ServerStatus::Running,
            "off" | "archive" => ServerStatus::Stopped,
            other => ServerStatus::Other(other.to_owned()),
        };
        Ok(ServerInfo {
            id: server_id(self.id)?,
            status,
            ipv4,
        })
    }
}
