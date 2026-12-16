//! What a provider sells: [`ProviderKind`], [`RegionOffer`], [`SizeOffer`], and the
//! [`OfferCatalog`] that checks a region and size pair before anything is created.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;

/// Where an OpenSecond server runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// DigitalOcean droplets, driven through the `/v2` API.
    DigitalOcean,
    /// Hetzner Cloud servers, driven through the `/v1` API.
    Hetzner,
    /// Any Linux or macOS machine the operator already has; set up with one pasted command.
    GenericLinux,
}

impl ProviderKind {
    /// Every provider, in a fixed order.
    pub const ALL: [Self; 3] = [Self::DigitalOcean, Self::Hetzner, Self::GenericLinux];

    /// The stable lowercase name (`digital_ocean`, `hetzner`, `generic_linux`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigitalOcean => "digital_ocean",
            Self::Hetzner => "hetzner",
            Self::GenericLinux => "generic_linux",
        }
    }

    /// Whether the provider has an API the orchestrator can drive.
    pub const fn has_api(self) -> bool {
        matches!(self, Self::DigitalOcean | Self::Hetzner)
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a string is not a [`ProviderKind`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown provider `{value}`; expected digital_ocean, hetzner, or generic_linux")]
pub struct ProviderParseError {
    /// The unrecognized string.
    pub value: String,
}

impl FromStr for ProviderKind {
    type Err = ProviderParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| ProviderParseError {
                value: s.to_owned(),
            })
    }
}

/// The CPU architecture a size runs on. The on-host installer picks the matching build itself;
/// this is for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    /// 64-bit x86.
    X86_64,
    /// 64-bit ARM.
    Arm64,
}

/// A region or location where servers can be created.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegionOffer {
    /// The provider's id for it (`nyc3`, `sfo3`, `ash`, `hil`).
    pub id: String,
    /// A human-readable name (`New York 3`, `Ashburn, VA`).
    pub name: String,
    /// Whether new servers can be created there now.
    pub available: bool,
}

/// The monthly price of a size in one region, when prices differ by region.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegionPrice {
    /// Region id.
    pub region: String,
    /// Monthly price before tax, in hundredths of [`SizeOffer::currency`].
    pub monthly_price_cents: u64,
}

/// A server size (plan, server type) a provider sells.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SizeOffer {
    /// The provider's id for it (`s-2vcpu-4gb`, `cpx21`).
    pub id: String,
    /// A human-readable name.
    pub name: String,
    /// Virtual CPU count.
    pub vcpus: u32,
    /// Memory in MiB.
    pub memory_mb: u64,
    /// Root disk in GB.
    pub disk_gb: u64,
    /// The lowest monthly price before tax across [`SizeOffer::regions`], in hundredths of
    /// [`SizeOffer::currency`].
    pub monthly_price_cents: u64,
    /// ISO 4217 currency code (`USD`, `EUR`).
    pub currency: String,
    /// CPU architecture.
    pub architecture: Architecture,
    /// Regions this size is sold in.
    pub regions: Vec<String>,
    /// Per-region prices, when they differ by region; empty when one price holds everywhere.
    pub region_prices: Vec<RegionPrice>,
    /// Whether the size is still sold (not deprecated, not sold out everywhere).
    pub available: bool,
}

impl SizeOffer {
    /// The monthly price in `region`, falling back to [`SizeOffer::monthly_price_cents`] when no
    /// per-region price is listed.
    pub fn monthly_price_cents_in(&self, region: &str) -> u64 {
        self.region_prices
            .iter()
            .find(|price| price.region == region)
            .map_or(self.monthly_price_cents, |price| price.monthly_price_cents)
    }
}

/// Everything a provider sells right now, sorted by id for stable display.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OfferCatalog {
    /// Which provider this catalog describes.
    pub provider: ProviderKind,
    /// Regions, sorted by id.
    pub regions: Vec<RegionOffer>,
    /// Sizes, sorted by price and then id.
    pub sizes: Vec<SizeOffer>,
}

impl OfferCatalog {
    /// Builds a catalog, sorting regions by id and sizes by price and then id.
    pub fn new(
        provider: ProviderKind,
        mut regions: Vec<RegionOffer>,
        mut sizes: Vec<SizeOffer>,
    ) -> Self {
        regions.sort_by(|a, b| a.id.cmp(&b.id));
        sizes.sort_by(|a, b| {
            a.monthly_price_cents
                .cmp(&b.monthly_price_cents)
                .then_with(|| a.id.cmp(&b.id))
        });
        Self {
            provider,
            regions,
            sizes,
        }
    }

    /// The region with this id.
    pub fn region(&self, id: &str) -> Option<&RegionOffer> {
        self.regions.iter().find(|region| region.id == id)
    }

    /// The size with this id.
    pub fn size(&self, id: &str) -> Option<&SizeOffer> {
        self.sizes.iter().find(|size| size.id == id)
    }

    /// Sizes that can be bought in `region` now.
    pub fn sizes_in<'a>(&'a self, region: &'a str) -> impl Iterator<Item = &'a SizeOffer> + 'a {
        self.sizes
            .iter()
            .filter(move |size| size.available && size.regions.iter().any(|r| r == region))
    }

    /// Checks that `size` can be bought in `region` now.
    ///
    /// # Errors
    ///
    /// [`ValidationError::UnknownRegion`] when the region is missing or unavailable,
    /// [`ValidationError::UnknownSize`] when the size is missing or no longer sold, and
    /// [`ValidationError::SizeNotInRegion`] when the size is not sold in that region.
    pub fn check(&self, region: &str, size: &str) -> Result<(), ValidationError> {
        if !self.region(region).is_some_and(|r| r.available) {
            return Err(ValidationError::UnknownRegion {
                region: region.to_owned(),
            });
        }
        let offer = self.size(size).filter(|s| s.available).ok_or_else(|| {
            ValidationError::UnknownSize {
                size: size.to_owned(),
            }
        })?;
        if offer.regions.iter().any(|r| r == region) {
            Ok(())
        } else {
            Err(ValidationError::SizeNotInRegion {
                size: size.to_owned(),
                region: region.to_owned(),
            })
        }
    }
}
