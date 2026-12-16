//! Deterministic test doubles: [`MockTransport`] (scripted HTTP), [`FakeProvider`] (scripted
//! cloud), [`ScriptedProbe`], [`FakeClock`] (time moves only when slept), and [`block_on`], a
//! minimal executor so tests and examples need no async runtime.

use std::collections::VecDeque;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use crate::error::{ProbeError, ProviderError, TransportError};
use crate::http::{HttpRequest, HttpResponse, HttpTransport, Method};
use crate::offer::{Architecture, OfferCatalog, ProviderKind, RegionOffer, SizeOffer};
use crate::orchestrator::{Clock, HealthProbe, ProbeStatus, ProbeTarget};
use crate::providers::{CloudProvider, CreateServerRequest, ServerInfo, ServerStatus};
use crate::spec::ServerId;

/// The address [`FakeProvider`] assigns by default (from the RFC 5737 documentation range).
pub const FAKE_IPV4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Pops the next scripted answer, repeating the last one forever.
fn next<T: Clone>(queue: &mut VecDeque<T>) -> Option<T> {
    if queue.len() > 1 {
        queue.pop_front()
    } else {
        queue.front().cloned()
    }
}

/// Runs a future to completion on the current thread.
///
/// ```
/// use opensecond_provisioner::fake::block_on;
///
/// assert_eq!(block_on(async { 40 + 2 }), 42);
/// ```
pub fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

/// A clock that starts at zero and moves only when slept or advanced.
#[derive(Debug, Default)]
pub struct FakeClock {
    now: Mutex<Duration>,
}

impl FakeClock {
    /// A clock at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        let mut now = lock(&self.now);
        *now = now.saturating_add(by);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        *lock(&self.now)
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        self.advance(duration);
        std::future::ready(())
    }
}

#[derive(Debug)]
struct Route {
    method: Method,
    path: String,
    answers: VecDeque<Result<HttpResponse, TransportError>>,
}

/// An [`HttpTransport`] that answers from a script and records every request.
///
/// A route matches on method and path. A route path with `?` must match the query too; one
/// without matches any query. Each route answers its responses in order and then repeats the
/// last; a request no route matches gets a [`TransportError`].
#[derive(Debug, Default)]
pub struct MockTransport {
    routes: Mutex<Vec<Route>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    /// A transport with no routes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a response for `method path`.
    pub fn on(&self, method: Method, path: &str, status: u16, body: &str) -> &Self {
        self.push(method, path, Ok(HttpResponse::new(status, body)))
    }

    /// Makes `method path` fail without an HTTP status (a dropped connection).
    pub fn fail(&self, method: Method, path: &str, message: &str) -> &Self {
        self.push(method, path, Err(TransportError::new(message)))
    }

    fn push(
        &self,
        method: Method,
        path: &str,
        answer: Result<HttpResponse, TransportError>,
    ) -> &Self {
        let mut routes = lock(&self.routes);
        if let Some(route) = routes
            .iter_mut()
            .find(|route| route.method == method && route.path == path)
        {
            route.answers.push_back(answer);
        } else {
            routes.push(Route {
                method,
                path: path.to_owned(),
                answers: VecDeque::from([answer]),
            });
        }
        self
    }

    /// Every request sent so far, in order.
    pub fn requests(&self) -> Vec<HttpRequest> {
        lock(&self.requests).clone()
    }

    fn answer(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let path_and_query = request
            .url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|slash| &rest[slash..]))
            .unwrap_or("/");
        let path = path_and_query.split('?').next().unwrap_or(path_and_query);
        let mut routes = lock(&self.routes);
        routes
            .iter_mut()
            .find(|route| {
                route.method == request.method
                    && if route.path.contains('?') {
                        route.path == path_and_query
                    } else {
                        route.path == path
                    }
            })
            .and_then(|route| next(&mut route.answers))
            .unwrap_or_else(|| {
                Err(TransportError::new(format!(
                    "no mock route for {} {path_and_query}",
                    request.method.as_str()
                )))
            })
    }
}

impl HttpTransport for MockTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let answer = self.answer(&request);
        lock(&self.requests).push(request);
        std::future::ready(answer)
    }
}

/// A call made to a [`FakeProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProviderCall {
    /// `list_offers`.
    ListOffers,
    /// `create_server` with this server name.
    Create(String),
    /// `get_server`.
    Get(ServerId),
    /// `destroy_server`.
    Destroy(ServerId),
    /// `enable_backups`.
    EnableBackups(ServerId),
}

#[derive(Debug)]
struct FakeState {
    catalog: Result<OfferCatalog, ProviderError>,
    create: Result<ServerInfo, ProviderError>,
    get: VecDeque<Result<ServerInfo, ProviderError>>,
    destroy: VecDeque<Result<(), ProviderError>>,
    backups: VecDeque<Result<(), ProviderError>>,
    calls: Vec<ProviderCall>,
    user_data: Vec<String>,
}

/// A scripted [`CloudProvider`] that records every call.
///
/// By default it sells [`sample_catalog`], creates server `1001`, reports it running at
/// [`FAKE_IPV4`], and destroys and enables backups successfully. Each `then_*` call queues an
/// answer; the last queued answer repeats.
#[derive(Debug)]
pub struct FakeProvider {
    kind: ProviderKind,
    state: Mutex<FakeState>,
}

impl FakeProvider {
    /// A provider of `kind` with the default script.
    pub fn new(kind: ProviderKind) -> Self {
        let id = Self::default_id();
        Self {
            kind,
            state: Mutex::new(FakeState {
                catalog: Ok(sample_catalog(kind)),
                create: Ok(ServerInfo {
                    id: id.clone(),
                    status: ServerStatus::Provisioning,
                    ipv4: None,
                }),
                get: VecDeque::from([Ok(ServerInfo {
                    id,
                    status: ServerStatus::Running,
                    ipv4: Some(FAKE_IPV4),
                })]),
                destroy: VecDeque::from([Ok(())]),
                backups: VecDeque::from([Ok(())]),
                calls: Vec::new(),
                user_data: Vec::new(),
            }),
        }
    }

    /// The id the default script creates: `1001`.
    pub fn default_id() -> ServerId {
        ServerId(String::from("1001"))
    }

    /// Replaces the catalog answer.
    #[must_use]
    pub fn with_catalog(self, catalog: Result<OfferCatalog, ProviderError>) -> Self {
        lock(&self.state).catalog = catalog;
        self
    }

    /// Replaces the `create_server` answer.
    #[must_use]
    pub fn with_create(self, create: Result<ServerInfo, ProviderError>) -> Self {
        lock(&self.state).create = create;
        self
    }

    /// Replaces the `get_server` script with these answers, in order.
    #[must_use]
    pub fn with_gets(
        self,
        answers: impl IntoIterator<Item = Result<ServerInfo, ProviderError>>,
    ) -> Self {
        lock(&self.state).get = answers.into_iter().collect();
        self
    }

    /// Replaces the `destroy_server` script with these answers, in order.
    #[must_use]
    pub fn with_destroys(
        self,
        answers: impl IntoIterator<Item = Result<(), ProviderError>>,
    ) -> Self {
        lock(&self.state).destroy = answers.into_iter().collect();
        self
    }

    /// Replaces the `enable_backups` script with these answers, in order.
    #[must_use]
    pub fn with_backups(
        self,
        answers: impl IntoIterator<Item = Result<(), ProviderError>>,
    ) -> Self {
        lock(&self.state).backups = answers.into_iter().collect();
        self
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<ProviderCall> {
        lock(&self.state).calls.clone()
    }

    /// The servers `destroy_server` was called for, in order.
    pub fn destroy_calls(&self) -> Vec<ServerId> {
        lock(&self.state)
            .calls
            .iter()
            .filter_map(|call| match call {
                ProviderCall::Destroy(id) => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// The user data each `create_server` call carried.
    pub fn user_data(&self) -> Vec<String> {
        lock(&self.state).user_data.clone()
    }
}

fn unscripted() -> ProviderError {
    ProviderError::Api {
        status: 500,
        code: None,
        message: "the fake has no scripted answer".to_owned(),
    }
}

impl CloudProvider for FakeProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn list_offers(&self) -> impl Future<Output = Result<OfferCatalog, ProviderError>> + Send {
        let mut state = lock(&self.state);
        state.calls.push(ProviderCall::ListOffers);
        std::future::ready(state.catalog.clone())
    }

    fn create_server(
        &self,
        request: &CreateServerRequest,
    ) -> impl Future<Output = Result<ServerInfo, ProviderError>> + Send {
        let mut state = lock(&self.state);
        state.calls.push(ProviderCall::Create(request.name.clone()));
        state.user_data.push(request.user_data.clone());
        std::future::ready(state.create.clone())
    }

    fn get_server(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<ServerInfo, ProviderError>> + Send {
        let mut state = lock(&self.state);
        state.calls.push(ProviderCall::Get(id.clone()));
        std::future::ready(next(&mut state.get).unwrap_or_else(|| Err(unscripted())))
    }

    fn destroy_server(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send {
        let mut state = lock(&self.state);
        state.calls.push(ProviderCall::Destroy(id.clone()));
        std::future::ready(next(&mut state.destroy).unwrap_or_else(|| Err(unscripted())))
    }

    fn enable_backups(
        &self,
        id: &ServerId,
    ) -> impl Future<Output = Result<(), ProviderError>> + Send {
        let mut state = lock(&self.state);
        state.calls.push(ProviderCall::EnableBackups(id.clone()));
        std::future::ready(next(&mut state.backups).unwrap_or_else(|| Err(unscripted())))
    }
}

/// A [`HealthProbe`] that answers from a script (default: healthy) and counts its calls.
#[derive(Debug)]
pub struct ScriptedProbe {
    answers: Mutex<VecDeque<Result<ProbeStatus, ProbeError>>>,
    calls: Mutex<u32>,
}

impl Default for ScriptedProbe {
    fn default() -> Self {
        Self::new([Ok(ProbeStatus::Healthy)])
    }
}

impl ScriptedProbe {
    /// A probe answering these in order, then repeating the last.
    pub fn new(answers: impl IntoIterator<Item = Result<ProbeStatus, ProbeError>>) -> Self {
        Self {
            answers: Mutex::new(answers.into_iter().collect()),
            calls: Mutex::new(0),
        }
    }

    /// How many times the probe ran.
    pub fn calls(&self) -> u32 {
        *lock(&self.calls)
    }
}

impl HealthProbe for ScriptedProbe {
    fn probe(
        &self,
        _target: &ProbeTarget,
    ) -> impl Future<Output = Result<ProbeStatus, ProbeError>> + Send {
        *lock(&self.calls) += 1;
        let answer = next(&mut lock(&self.answers))
            .unwrap_or_else(|| Err(ProbeError::new("the probe has no scripted answer")));
        std::future::ready(answer)
    }
}

/// A small North American catalog: DigitalOcean `nyc3` and `sfo3` with two droplet sizes, or
/// Hetzner `ash` and `hil` with two server types. Empty for [`ProviderKind::GenericLinux`].
pub fn sample_catalog(kind: ProviderKind) -> OfferCatalog {
    let region = |id: &str, name: &str| RegionOffer {
        id: id.to_owned(),
        name: name.to_owned(),
        available: true,
    };
    let size =
        |id: &str, vcpus, memory_mb, disk_gb, cents, currency: &str, regions: &[&str]| SizeOffer {
            id: id.to_owned(),
            name: id.to_owned(),
            vcpus,
            memory_mb,
            disk_gb,
            monthly_price_cents: cents,
            currency: currency.to_owned(),
            architecture: Architecture::X86_64,
            regions: regions.iter().map(|r| (*r).to_owned()).collect(),
            region_prices: Vec::new(),
            available: true,
        };
    match kind {
        ProviderKind::DigitalOcean => OfferCatalog::new(
            kind,
            vec![
                region("nyc3", "New York 3"),
                region("sfo3", "San Francisco 3"),
            ],
            vec![
                size("s-1vcpu-1gb", 1, 1024, 25, 600, "USD", &["nyc3", "sfo3"]),
                size("s-2vcpu-4gb", 2, 4096, 80, 2400, "USD", &["nyc3", "sfo3"]),
            ],
        ),
        ProviderKind::Hetzner => OfferCatalog::new(
            kind,
            vec![region("ash", "Ashburn, VA"), region("hil", "Hillsboro, OR")],
            vec![
                size("cpx11", 2, 2048, 40, 549, "EUR", &["ash", "hil"]),
                size("cpx21", 3, 4096, 80, 999, "EUR", &["ash", "hil"]),
            ],
        ),
        ProviderKind::GenericLinux => OfferCatalog::new(kind, Vec::new(), Vec::new()),
    }
}
