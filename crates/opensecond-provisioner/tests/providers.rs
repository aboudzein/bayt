//! Adapter tests over `MockTransport`: request shapes (method, URL, headers, JSON body),
//! pagination, exact price and memory conversion, status mapping, error decoding, idempotent
//! destroy, base URL rules, and secret redaction.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::net::Ipv4Addr;

use opensecond_provisioner::fake::{MockTransport, block_on};
use opensecond_provisioner::{
    ApiToken, Architecture, BaseUrl, CloudProvider, CreateServerRequest, DigitalOceanProvider,
    HetznerProvider, HttpRequest, Method, ProviderError, ServerId, ServerStatus, ValidationError,
};
use serde_json::{Value, json};

const BASE: &str = "http://127.0.0.1:4010";

fn token() -> ApiToken {
    ApiToken::new("example-token-123").unwrap()
}

fn body_json(request: &HttpRequest) -> Value {
    serde_json::from_str(request.body.as_deref().unwrap()).unwrap()
}

fn create_request() -> CreateServerRequest {
    CreateServerRequest {
        name: "opensecond-1".to_owned(),
        region: "nyc3".to_owned(),
        size: "s-2vcpu-4gb".to_owned(),
        user_data: "#cloud-config\nhostname: \"opensecond-1\"\n".to_owned(),
    }
}

fn do_provider() -> DigitalOceanProvider<MockTransport> {
    DigitalOceanProvider::new(MockTransport::new(), token())
        .with_base_url(BASE)
        .unwrap()
}

fn hz_provider() -> HetznerProvider<MockTransport> {
    HetznerProvider::new(MockTransport::new(), token())
        .with_base_url(BASE)
        .unwrap()
}

#[test]
fn digitalocean_lists_offers_across_pages_with_exact_prices() {
    let provider = do_provider();
    provider
        .transport()
        .on(
            Method::Get,
            "/v2/regions?per_page=200&page=1",
            200,
            &json!({
                "regions": [{"slug": "sfo3", "name": "San Francisco 3", "available": true}],
                "links": {"pages": {"next": "https://api.digitalocean.com/v2/regions?page=2"}}
            })
            .to_string(),
        )
        .on(
            Method::Get,
            "/v2/regions?per_page=200&page=2",
            200,
            &json!({
                "regions": [{"slug": "nyc3", "name": "New York 3", "available": true},
                            {"slug": "tor1", "name": "Toronto 1", "available": false}],
                "links": {}
            })
            .to_string(),
        )
        .on(
            Method::Get,
            "/v2/sizes?per_page=200&page=1",
            200,
            &json!({
                "sizes": [
                    {"slug": "s-2vcpu-4gb", "memory": 4096, "vcpus": 2, "disk": 80,
                     "price_monthly": 24.0, "regions": ["nyc3", "sfo3"], "available": true,
                     "description": "Basic"},
                    {"slug": "s-1vcpu-512mb-10gb", "memory": 512, "vcpus": 1, "disk": 10,
                     "price_monthly": 4, "regions": ["nyc3"], "available": true},
                    {"slug": "c-2", "memory": 4096, "vcpus": 2, "disk": 25,
                     "price_monthly": 42.5, "regions": ["tor1"], "available": false}
                ],
                "links": {"pages": {}}
            })
            .to_string(),
        );
    let catalog = block_on(provider.list_offers()).unwrap();
    let region_ids: Vec<&str> = catalog.regions.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(region_ids, ["nyc3", "sfo3", "tor1"]);
    let sizes: Vec<(&str, u64)> = catalog
        .sizes
        .iter()
        .map(|s| (s.id.as_str(), s.monthly_price_cents))
        .collect();
    assert_eq!(
        sizes,
        [
            ("s-1vcpu-512mb-10gb", 400),
            ("s-2vcpu-4gb", 2400),
            ("c-2", 4250)
        ]
    );
    let basic = catalog.size("s-2vcpu-4gb").unwrap();
    assert_eq!(basic.name, "Basic (s-2vcpu-4gb)");
    assert_eq!(basic.currency, "USD");
    assert_eq!(basic.memory_mb, 4096);
    assert_eq!(basic.architecture, Architecture::X86_64);
    catalog.check("nyc3", "s-2vcpu-4gb").unwrap();
    assert!(matches!(
        catalog.check("tor1", "c-2"),
        Err(ValidationError::UnknownRegion { .. })
    ));
    assert!(matches!(
        catalog.check("sfo3", "s-1vcpu-512mb-10gb"),
        Err(ValidationError::SizeNotInRegion { .. })
    ));
    assert_eq!(catalog.sizes_in("sfo3").count(), 1);

    let requests = provider.transport().requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(request.method, Method::Get);
        assert_eq!(
            request.header("authorization"),
            Some("Bearer example-token-123")
        );
        assert_eq!(request.header("accept"), Some("application/json"));
        assert!(request.body.is_none());
    }
}

#[test]
fn digitalocean_creates_a_tagged_droplet_with_user_data() {
    let provider = do_provider();
    provider.transport().on(
        Method::Post,
        "/v2/droplets",
        202,
        &json!({"droplet": {"id": 3_164_494, "status": "new", "networks": {"v4": [], "v6": []}}})
            .to_string(),
    );
    let created = block_on(provider.create_server(&create_request())).unwrap();
    assert_eq!(created.id.as_str(), "3164494");
    assert_eq!(created.status, ServerStatus::Provisioning);
    assert_eq!(created.ipv4, None);

    let request = &provider.transport().requests()[0];
    assert_eq!(request.url, format!("{BASE}/v2/droplets"));
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        body_json(request),
        json!({
            "name": "opensecond-1",
            "region": "nyc3",
            "size": "s-2vcpu-4gb",
            "image": "ubuntu-24-04-x64",
            "user_data": "#cloud-config\nhostname: \"opensecond-1\"\n",
            "tags": ["opensecond-provisioner"],
            "ipv6": false,
            "monitoring": false,
            "backups": false
        })
    );
}

#[test]
fn digitalocean_reads_the_public_address_and_maps_statuses() {
    let provider = do_provider();
    provider.transport().on(
        Method::Get,
        "/v2/droplets/42",
        200,
        &json!({"droplet": {"id": 42, "status": "active", "networks": {"v4": [
            {"ip_address": "10.0.0.5", "type": "private"},
            {"ip_address": "203.0.113.7", "type": "public"}
        ]}}})
        .to_string(),
    );
    let id = ServerId::new("42").unwrap();
    let info = block_on(provider.get_server(&id)).unwrap();
    assert_eq!(info.status, ServerStatus::Running);
    assert_eq!(info.ipv4, Some(Ipv4Addr::new(203, 0, 113, 7)));

    for (status, expected) in [
        ("new", ServerStatus::Provisioning),
        ("off", ServerStatus::Stopped),
        ("archive", ServerStatus::Stopped),
        ("migrating", ServerStatus::Other("migrating".to_owned())),
    ] {
        let provider = do_provider();
        provider.transport().on(
            Method::Get,
            "/v2/droplets/42",
            200,
            &json!({"droplet": {"id": 42, "status": status}}).to_string(),
        );
        assert_eq!(block_on(provider.get_server(&id)).unwrap().status, expected);
    }
}

#[test]
fn digitalocean_destroy_is_idempotent_and_errors_are_decoded() {
    let id = ServerId::new("42").unwrap();
    let provider = do_provider();
    provider
        .transport()
        .on(Method::Delete, "/v2/droplets/42", 204, "")
        .on(
            Method::Delete,
            "/v2/droplets/42",
            404,
            r#"{"id":"not_found","message":"The resource you were accessing could not be found."}"#,
        );
    block_on(provider.destroy_server(&id)).unwrap();
    block_on(provider.destroy_server(&id)).unwrap();

    let provider = do_provider();
    provider.transport().on(
        Method::Delete,
        "/v2/droplets/42",
        429,
        r#"{"id":"too_many_requests","message":"API rate limit exceeded."}"#,
    );
    let error = block_on(provider.destroy_server(&id)).unwrap_err();
    assert_eq!(
        error,
        ProviderError::Api {
            status: 429,
            code: Some("too_many_requests".to_owned()),
            message: "API rate limit exceeded.".to_owned(),
        }
    );
    assert!(error.is_transient());

    let provider = do_provider();
    provider.transport().on(
        Method::Post,
        "/v2/droplets/42/actions",
        201,
        r#"{"action":{}}"#,
    );
    block_on(provider.enable_backups(&id)).unwrap();
    assert_eq!(
        body_json(&provider.transport().requests()[0]),
        json!({"type": "enable_backups"})
    );
}

#[test]
fn hetzner_lists_offers_with_per_location_prices_in_euros() {
    let provider = hz_provider();
    provider
        .transport()
        .on(
            Method::Get,
            "/v1/locations?per_page=50&page=1",
            200,
            &json!({
                "locations": [
                    {"id": 4, "name": "ash", "description": "Ashburn, VA", "country": "US", "city": "Ashburn, VA"},
                    {"id": 5, "name": "hil", "description": "Hillsboro, OR", "country": "US", "city": "Hillsboro, OR"}
                ],
                "meta": {"pagination": {"page": 1, "next_page": null}}
            })
            .to_string(),
        )
        .on(
            Method::Get,
            "/v1/server_types?per_page=50&page=1",
            200,
            &json!({
                "server_types": [{
                    "id": 22, "name": "cpx21", "description": "CPX 21", "cores": 3, "memory": 4.0,
                    "disk": 80, "architecture": "x86", "deprecation": null,
                    "prices": [
                        {"location": "hil", "price_monthly": {"net": "10.4900000000", "gross": "10.4900000000"}},
                        {"location": "ash", "price_monthly": {"net": "9.9900000000", "gross": "9.9900000000"}}
                    ]
                }],
                "meta": {"pagination": {"page": 1, "next_page": 2}}
            })
            .to_string(),
        )
        .on(
            Method::Get,
            "/v1/server_types?per_page=50&page=2",
            200,
            &json!({
                "server_types": [
                    {"id": 45, "name": "cax11", "description": "CAX 11", "cores": 2, "memory": 4,
                     "disk": 40, "architecture": "arm",
                     "prices": [{"location": "ash", "price_monthly": {"net": "4.5", "gross": "4.5"}}]},
                    {"id": 1, "name": "cx11", "description": "CX 11", "cores": 1, "memory": 0.5,
                     "disk": 20, "deprecation": {"announced": "2024-06-06T00:00:00Z"},
                     "prices": [{"location": "ash", "price_monthly": {"net": "3.29", "gross": "3.29"}}]}
                ],
                "meta": {"pagination": {"page": 2, "next_page": null}}
            })
            .to_string(),
        );
    let catalog = block_on(provider.list_offers()).unwrap();
    assert_eq!(catalog.regions.len(), 2);
    assert_eq!(catalog.region("ash").unwrap().name, "Ashburn, VA");

    let shared = catalog.size("cpx21").unwrap();
    assert_eq!(shared.vcpus, 3);
    assert_eq!(shared.memory_mb, 4096);
    assert_eq!(shared.monthly_price_cents, 999);
    assert_eq!(shared.monthly_price_cents_in("hil"), 1049);
    assert_eq!(shared.currency, "EUR");
    assert_eq!(shared.regions, ["ash", "hil"]);

    let arm = catalog.size("cax11").unwrap();
    assert_eq!(arm.architecture, Architecture::Arm64);
    assert_eq!(arm.monthly_price_cents, 450);

    let retired = catalog.size("cx11").unwrap();
    assert_eq!(retired.memory_mb, 512);
    assert!(!retired.available);
    assert!(matches!(
        catalog.check("ash", "cx11"),
        Err(ValidationError::UnknownSize { .. })
    ));
    catalog.check("hil", "cpx21").unwrap();
}

#[test]
fn hetzner_creates_a_labelled_server_and_reads_its_address() {
    let provider = hz_provider();
    provider
        .transport()
        .on(
            Method::Post,
            "/v1/servers",
            201,
            &json!({
                "server": {"id": 7_001, "status": "initializing",
                           "public_net": {"ipv4": {"ip": "198.51.100.23"}, "ipv6": {"ip": "2001:db8::/64"}}},
                "action": {"id": 1}, "root_password": null
            })
            .to_string(),
        )
        .on(
            Method::Get,
            "/v1/servers/7001",
            200,
            &json!({"server": {"id": 7_001, "status": "running",
                               "public_net": {"ipv4": {"ip": "198.51.100.23"}}}})
            .to_string(),
        );
    let mut request = create_request();
    request.region = "ash".to_owned();
    request.size = "cpx21".to_owned();
    let created = block_on(provider.create_server(&request)).unwrap();
    assert_eq!(created.id.as_str(), "7001");
    assert_eq!(created.status, ServerStatus::Provisioning);
    let info = block_on(provider.get_server(&created.id)).unwrap();
    assert_eq!(info.status, ServerStatus::Running);
    assert_eq!(info.ipv4, Some(Ipv4Addr::new(198, 51, 100, 23)));

    let sent = &provider.transport().requests()[0];
    assert_eq!(sent.method, Method::Post);
    assert_eq!(
        body_json(sent),
        json!({
            "name": "opensecond-1",
            "server_type": "cpx21",
            "location": "ash",
            "image": "ubuntu-24.04",
            "user_data": "#cloud-config\nhostname: \"opensecond-1\"\n",
            "labels": {"managed-by": "opensecond-provisioner"},
            "start_after_create": true,
            "public_net": {"enable_ipv4": true, "enable_ipv6": true}
        })
    );
}

#[test]
fn hetzner_destroy_backups_and_errors() {
    let id = ServerId::new("7001").unwrap();
    let provider = hz_provider();
    provider
        .transport()
        .on(
            Method::Delete,
            "/v1/servers/7001",
            200,
            r#"{"action":{"id":2}}"#,
        )
        .on(
            Method::Delete,
            "/v1/servers/7001",
            404,
            r#"{"error":{"code":"not_found","message":"server not found"}}"#,
        )
        .on(
            Method::Post,
            "/v1/servers/7001/actions/enable_backup",
            201,
            r#"{"action":{"id":3}}"#,
        );
    block_on(provider.destroy_server(&id)).unwrap();
    block_on(provider.destroy_server(&id)).unwrap();
    block_on(provider.enable_backups(&id)).unwrap();

    let provider = hz_provider();
    provider.transport().on(
        Method::Post,
        "/v1/servers",
        422,
        r#"{"error":{"code":"invalid_input","message":"invalid input in field 'location'"}}"#,
    );
    let error = block_on(provider.create_server(&create_request())).unwrap_err();
    assert_eq!(
        error,
        ProviderError::Api {
            status: 422,
            code: Some("invalid_input".to_owned()),
            message: "invalid input in field 'location'".to_owned(),
        }
    );
    assert!(!error.is_transient());

    let provider = hz_provider();
    provider.transport().on(
        Method::Get,
        "/v1/servers/7001",
        502,
        "<html>bad gateway</html>",
    );
    let error = block_on(provider.get_server(&id)).unwrap_err();
    assert!(matches!(
        error,
        ProviderError::Api {
            status: 502,
            code: None,
            ..
        }
    ));
    assert!(error.is_transient());

    let provider = hz_provider();
    provider.transport().on(
        Method::Get,
        "/v1/servers/7001",
        200,
        r#"{"server":{"id":"x"}}"#,
    );
    assert!(matches!(
        block_on(provider.get_server(&id)).unwrap_err(),
        ProviderError::Decode { .. }
    ));

    let provider = hz_provider();
    provider
        .transport()
        .fail(Method::Get, "/v1/servers/7001", "connection reset");
    let error = block_on(provider.get_server(&id)).unwrap_err();
    assert!(matches!(error, ProviderError::Transport(_)));
    assert!(error.is_transient());
}

#[test]
fn base_urls_refuse_plain_http_off_loopback_and_anything_quotable() {
    for good in [
        "https://api.digitalocean.com",
        "https://api.hetzner.cloud/",
        "https://proxy.example.com/cloud",
        "http://127.0.0.1:4010",
        "http://localhost:8080",
        "http://[::1]:9000",
    ] {
        BaseUrl::new(good).unwrap();
    }
    assert_eq!(
        BaseUrl::new("https://api.hetzner.cloud/").unwrap().as_str(),
        "https://api.hetzner.cloud"
    );
    for bad in [
        "http://api.digitalocean.com",
        "http://localhost.example.com",
        "ftp://api.example.com",
        "https://",
        "https://user:pass@api.example.com",
        "https://api.example.com/?x=1",
        "https://api.example.com/'",
        "https://api.example.com/ path",
        "https://api.example.com/\n",
    ] {
        assert!(
            matches!(BaseUrl::new(bad), Err(ValidationError::InvalidUrl { .. })),
            "{bad:?} should be rejected"
        );
    }
    let provider = DigitalOceanProvider::new(MockTransport::new(), token());
    assert_eq!(provider.base_url().as_str(), "https://api.digitalocean.com");
    assert!(provider.with_base_url("http://api.example.com").is_err());
}

#[test]
fn tokens_and_bodies_never_appear_in_debug_output() {
    let secret = "example-token-for-redaction";
    let token = ApiToken::new(secret).unwrap();
    assert_eq!(format!("{token:?}"), "ApiToken(<redacted>)");

    let provider = DigitalOceanProvider::new(MockTransport::new(), token)
        .with_base_url(BASE)
        .unwrap();
    provider
        .transport()
        .on(Method::Post, "/v2/droplets", 500, "{}");
    let mut request = create_request();
    request.user_data = "OPENSECOND_JOIN_PRIMARY='JOIN-secret-code'".to_owned();
    assert!(!format!("{request:?}").contains("JOIN-secret-code"));
    let _ = block_on(provider.create_server(&request));
    let sent = &provider.transport().requests()[0];
    let debug = format!("{sent:?} {provider:?}");
    assert!(!debug.contains(secret), "{debug}");
    assert!(!debug.contains("JOIN-secret-code"), "{debug}");

    for bad in ["", "has space", "line\r\nX-Injected: 1", "tab\there"] {
        assert!(ApiToken::new(bad).is_err(), "{bad:?} should be rejected");
    }
}

#[test]
fn server_ids_are_safe_url_path_segments() {
    ServerId::new("123456").unwrap();
    ServerId::new("abc-DEF_9").unwrap();
    for bad in ["", "../servers", "1/2", "1?x", "1 2", "1%2F"] {
        assert!(ServerId::new(bad).is_err(), "{bad:?} should be rejected");
    }
    assert!(serde_json::from_str::<ServerId>(r#""../x""#).is_err());
}
