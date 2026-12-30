use std::future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::ResolveHosts;
use hickory_resolver::proto::rr::RData;

use crate::GeoError;

const DNS_TIMEOUT_MS: u64 = 2000;

/// Boxed future returned by [`HostResolver::resolve`].
pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = Option<IpAddr>> + Send + 'a>>;

/// Resolves a proxy's entry host to a single IP address, or `None` if it cannot be resolved.
pub trait HostResolver: Sync {
    /// Resolves `host` to its first available IP address.
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a>;
}

/// System DNS resolver backed by `hickory-resolver` that honors timeouts and skips `/etc/hosts`.
#[derive(Debug)]
pub struct SystemResolver {
    resolver: TokioResolver,
}

impl SystemResolver {
    /// Builds a resolver from the system DNS configuration with a 2000 ms timeout, one total
    /// query attempt, and `/etc/hosts` disabled.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InitResolver`] when system DNS configuration cannot be loaded or
    /// the resolver cannot be constructed.
    pub fn new() -> Result<Self, GeoError> {
        let mut builder =
            TokioResolver::builder_tokio().map_err(|source| GeoError::InitResolver { source })?;
        let opts = builder.options_mut();
        opts.timeout = Duration::from_millis(DNS_TIMEOUT_MS);
        // Hickory counts retries after the initial query, so 0 matches c-ares `tries: 1`.
        opts.attempts = 0;
        opts.use_hosts_file = ResolveHosts::Never;
        let resolver = builder
            .build()
            .map_err(|source| GeoError::InitResolver { source })?;
        Ok(Self { resolver })
    }

    async fn lookup_v4(&self, host: &str) -> Option<IpAddr> {
        let response = self.resolver.ipv4_lookup(host).await.ok()?;
        response.answers().iter().find_map(|record| {
            if let RData::A(addr) = record.data {
                Some(IpAddr::V4(addr.0))
            } else {
                None
            }
        })
    }

    async fn lookup_v6(&self, host: &str) -> Option<IpAddr> {
        let response = self.resolver.ipv6_lookup(host).await.ok()?;
        response.answers().iter().find_map(|record| {
            if let RData::AAAA(addr) = record.data {
                Some(IpAddr::V6(addr.0))
            } else {
                None
            }
        })
    }

    async fn lookup_first(&self, host: &str) -> Option<IpAddr> {
        let mut v4_fut = Box::pin(self.lookup_v4(host));
        let mut v6_fut = Box::pin(self.lookup_v6(host));
        let mut v4_done = false;
        let mut v6_result: Option<Option<IpAddr>> = None;

        // Query IPv4 and IPv6 concurrently so both families share one DNS timeout window while
        // preserving IPv4 preference when both succeed.
        future::poll_fn(|cx| {
            if !v4_done {
                match v4_fut.as_mut().poll(cx) {
                    Poll::Ready(Some(addr)) => return Poll::Ready(Some(addr)),
                    Poll::Ready(None) => v4_done = true,
                    Poll::Pending => {}
                }
            }

            if v6_result.is_none()
                && let Poll::Ready(result) = v6_fut.as_mut().poll(cx)
            {
                v6_result = Some(result);
            }

            if v4_done && let Some(result) = v6_result {
                return Poll::Ready(result);
            }

            Poll::Pending
        })
        .await
    }
}

impl HostResolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(self.lookup_first(host))
    }
}
