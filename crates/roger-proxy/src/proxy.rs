//! Pingora `ProxyHttp` implementation for Roger routes.

use std::{collections::BTreeSet, net::IpAddr, sync::Arc, time::Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::{
    HeaderValue, StatusCode,
    header::{CONTENT_LENGTH, HOST, LOCATION},
};
use pingora::{
    Error, ErrorType, Result,
    http::{RequestHeader, ResponseHeader},
    proxy::{ProxyHttp, Session},
    upstreams::peer::HttpPeer,
};
use roger_ir::{ListenerProtocol, Route, RouteAction};

use crate::{
    MatchRequest, ProxyRuntime, RuntimeState,
    runtime::{
        ClusterRuntime, ConnectionToken, HeaderDirection, HeaderFilter, ListenerRuntime,
        cluster_protocol, connect_timeout,
    },
};

/// Access-log output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccessLogFormat {
    /// Human-readable key=value log line.
    #[default]
    Text,
    /// Single-line JSON object.
    Json,
}

/// Access-log configuration for [`DynamicProxy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessLogConfig {
    /// Whether per-request access logs are emitted.
    pub enabled: bool,
    /// Output encoding format.
    pub format: AccessLogFormat,
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            format: AccessLogFormat::Text,
        }
    }
}

/// Per-request routing generation, selection state, and retry exclusions.
#[derive(Default)]
pub struct RequestContext {
    runtime: Option<Arc<RuntimeState>>,
    listener: Option<Arc<ListenerRuntime>>,
    route: Option<Arc<Route>>,
    cluster: Option<Arc<ClusterRuntime>>,
    attempted_backends: BTreeSet<String>,
    connection: Option<ConnectionToken>,
    retries: usize,
    started_at: Option<Instant>,
    upstream: Option<String>,
}

impl RequestContext {
    /// Active route ID after `request_filter`, if one matched.
    pub fn route_id(&self) -> Option<&str> {
        self.route.as_ref().map(|route| route.id.as_str())
    }

    /// Listener ID selected for this request.
    pub fn listener_id(&self) -> Option<&str> {
        self.listener.as_ref().map(|listener| listener.id())
    }
}

/// Dynamic Pingora HTTP proxy backed by [`ProxyRuntime`].
#[derive(Debug, Clone)]
pub struct DynamicProxy {
    runtime: ProxyRuntime,
    access_log: AccessLogConfig,
}

impl DynamicProxy {
    /// Creates a proxy that observes the supplied runtime.
    pub fn new(runtime: ProxyRuntime) -> Self {
        Self::with_access_log(runtime, AccessLogConfig::default())
    }

    /// Creates a proxy with explicit access-log configuration.
    pub fn with_access_log(runtime: ProxyRuntime, access_log: AccessLogConfig) -> Self {
        Self {
            runtime,
            access_log,
        }
    }
}

#[async_trait]
impl ProxyHttp for DynamicProxy {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext {
            started_at: Some(Instant::now()),
            ..RequestContext::default()
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let runtime = Arc::clone(&*self.runtime.snapshot());
        let server_addr = session
            .server_addr()
            .and_then(|address| address.as_inet())
            .copied();
        let listener = server_addr
            .as_ref()
            .and_then(|address| runtime.listener_for_server_addr(address))
            .cloned()
            .or_else(|| {
                let mut listeners = runtime.listeners();
                let first = listeners.next()?;
                listeners.next().is_none().then(|| Arc::clone(first))
            });

        let headers = &session.req_header().headers;
        let request = session.req_header();
        let host = request_host(request);
        let matched = listener.as_ref().and_then(|listener| {
            listener.matcher().match_route(&MatchRequest {
                host: host.as_deref().unwrap_or_default(),
                path: request.uri.path(),
                query: request.uri.query(),
                method: &request.method,
                headers,
            })
        });

        let Some(route) = matched else {
            session.respond_error(404).await?;
            return Ok(true);
        };

        ctx.runtime = Some(Arc::clone(&runtime));
        ctx.listener = listener;
        ctx.route = Some(Arc::clone(&route));
        match &route.action {
            RouteAction::Forward { .. } => Ok(false),
            RouteAction::Redirect {
                status_code,
                location,
            } => {
                let status = StatusCode::from_u16(*status_code).map_err(into_proxy_error)?;
                let mut response =
                    ResponseHeader::build(status, Some(1)).map_err(into_proxy_error)?;
                let location = HeaderValue::from_str(location).map_err(|error| {
                    Error::explain(ErrorType::InvalidHTTPHeader, error.to_string())
                })?;
                response
                    .insert_header(LOCATION, location)
                    .map_err(into_proxy_error)?;
                response
                    .insert_header(CONTENT_LENGTH, 0)
                    .map_err(into_proxy_error)?;
                self.apply_response_filters(&runtime, &route, &mut response)?;
                session
                    .write_response_header(Box::new(response), true)
                    .await?;
                Ok(true)
            }
            RouteAction::DirectResponse {
                status_code,
                headers,
                body,
            } => {
                let status = StatusCode::from_u16(*status_code).map_err(into_proxy_error)?;
                let mut response = ResponseHeader::build(status, Some(headers.len() + 1))
                    .map_err(into_proxy_error)?;
                for (name, value) in headers {
                    let name = name.parse::<http::HeaderName>().map_err(|error| {
                        Error::explain(ErrorType::InvalidHTTPHeader, error.to_string())
                    })?;
                    let value = HeaderValue::from_str(value).map_err(|error| {
                        Error::explain(ErrorType::InvalidHTTPHeader, error.to_string())
                    })?;
                    response
                        .insert_header(name, value)
                        .map_err(into_proxy_error)?;
                }
                response
                    .insert_header(CONTENT_LENGTH, body.len())
                    .map_err(into_proxy_error)?;
                self.apply_response_filters(&runtime, &route, &mut response)?;
                let body = body.as_bytes().to_vec();
                if body.is_empty() {
                    session
                        .write_response_header(Box::new(response), true)
                        .await?;
                } else {
                    session
                        .write_response_header(Box::new(response), false)
                        .await?;
                    session
                        .write_response_body(Some(Bytes::from(body)), true)
                        .await?;
                }
                Ok(true)
            }
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx
            .route
            .as_ref()
            .ok_or_else(|| proxy_status(500, "request context has no route"))?;
        let RouteAction::Forward { cluster_id, .. } = &route.action else {
            return Err(proxy_status(
                500,
                "non-forward route reached upstream selection",
            ));
        };
        let runtime = ctx
            .runtime
            .as_ref()
            .ok_or_else(|| proxy_status(500, "request context has no runtime"))?;
        let cluster = runtime
            .cluster(cluster_id)
            .ok_or_else(|| proxy_status(502, "route references a missing cluster"))?;

        if let Some(previous) = ctx.connection.take() {
            previous.release();
        }

        let selection_key = session.req_header().uri.path().as_bytes();
        let (backend, connection) = cluster
            .select(selection_key, &ctx.attempted_backends)
            .ok_or_else(|| proxy_status(503, "no healthy upstream backend is available"))?;
        let address = *backend
            .addr
            .as_inet()
            .ok_or_else(|| proxy_status(502, "selected upstream is not an IP socket"))?;
        ctx.attempted_backends.insert(address.to_string());
        ctx.upstream = Some(address.to_string());
        ctx.connection = connection;
        ctx.cluster = Some(Arc::clone(cluster));

        let mut peer = HttpPeer::new(address, false, String::new());
        peer.options.connection_timeout = connect_timeout(cluster.cluster());
        peer.options.total_connection_timeout = connect_timeout(cluster.cluster());
        peer.options.alpn = cluster_protocol(cluster.cluster().protocol);
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let (Some(runtime), Some(route)) = (&ctx.runtime, &ctx.route) else {
            return Ok(());
        };

        if let RouteAction::Forward {
            rewrite_path: Some(path),
            ..
        } = &route.action
        {
            let uri = match upstream_request.uri.query() {
                Some(query) => format!("{path}?{query}"),
                None => path.clone(),
            };
            let uri = uri.parse().map_err(|error: http::uri::InvalidUri| {
                Error::explain(ErrorType::InvalidHTTPHeader, error.to_string())
            })?;
            upstream_request.set_uri(uri);
        }

        apply_request_header_filters(runtime, route, HeaderDirection::Request, upstream_request)?;
        inject_forwarding_headers(session, ctx, upstream_request)?;
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let (Some(runtime), Some(route)) = (&ctx.runtime, &ctx.route) else {
            return Ok(());
        };
        apply_response_header_filters(runtime, route, HeaderDirection::Response, upstream_response)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if let Some(connection) = ctx.connection.take() {
            connection.release();
        }
        ctx.retries += 1;
        let retryable = session.req_header().method.is_idempotent()
            && !session.as_ref().retry_buffer_truncated()
            && ctx.retries <= 4;
        error.set_retry(retryable);
        error
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        if let Some(connection) = ctx.connection.take() {
            connection.release();
        }
        if !self.access_log.enabled {
            return;
        }
        let record = AccessLogRecord::from_session(session, error, ctx);
        let line = record.format(self.access_log.format);
        log::info!(target: "roger::access", "{line}");
    }
}

impl DynamicProxy {
    fn apply_response_filters(
        &self,
        runtime: &RuntimeState,
        route: &Route,
        response: &mut ResponseHeader,
    ) -> Result<()> {
        apply_response_header_filters(runtime, route, HeaderDirection::Response, response)
    }
}

fn apply_request_header_filters(
    runtime: &RuntimeState,
    route: &Route,
    direction: HeaderDirection,
    headers: &mut RequestHeader,
) -> Result<()> {
    for filter in runtime.filters_for(route) {
        let filter = HeaderFilter::from_ir(filter).map_err(into_proxy_error)?;
        if filter.direction != direction {
            continue;
        }
        match filter.action {
            crate::runtime::HeaderAction::Set => {
                headers
                    .insert_header(
                        filter.name.clone(),
                        filter.value.clone().expect("validated set filter"),
                    )
                    .map_err(into_proxy_error)?;
            }
            crate::runtime::HeaderAction::Add => {
                headers
                    .append_header(
                        filter.name.clone(),
                        filter.value.clone().expect("validated set filter"),
                    )
                    .map_err(into_proxy_error)?;
            }
            crate::runtime::HeaderAction::Remove => {
                headers.remove_header(&filter.name);
            }
        }
    }
    Ok(())
}

fn apply_response_header_filters(
    runtime: &RuntimeState,
    route: &Route,
    direction: HeaderDirection,
    headers: &mut ResponseHeader,
) -> Result<()> {
    for filter in runtime.filters_for(route) {
        let filter = HeaderFilter::from_ir(filter).map_err(into_proxy_error)?;
        if filter.direction != direction {
            continue;
        }
        match filter.action {
            crate::runtime::HeaderAction::Set => headers
                .insert_header(
                    filter.name.clone(),
                    filter.value.clone().expect("validated set filter"),
                )
                .map_err(into_proxy_error)?,
            crate::runtime::HeaderAction::Add => {
                headers
                    .append_header(
                        filter.name.clone(),
                        filter.value.clone().expect("validated set filter"),
                    )
                    .map_err(into_proxy_error)?;
            }
            crate::runtime::HeaderAction::Remove => {
                headers.remove_header(&filter.name);
            }
        }
    }
    Ok(())
}

fn inject_forwarding_headers(
    session: &Session,
    ctx: &RequestContext,
    upstream_request: &mut RequestHeader,
) -> Result<()> {
    let client_ip = session
        .client_addr()
        .and_then(|address| address.as_inet())
        .map(|address| address.ip())
        .or_else(|| peer_ip_from_header(upstream_request));
    if let Some(client_ip) = client_ip {
        append_forwarded_for(upstream_request, client_ip)?;
    }

    let scheme = if ctx
        .listener
        .as_ref()
        .is_some_and(|listener| listener.protocol() == ListenerProtocol::Https)
    {
        "https"
    } else {
        "http"
    };
    upstream_request
        .insert_header("x-forwarded-proto", HeaderValue::from_static(scheme))
        .map_err(into_proxy_error)?;
    Ok(())
}

fn append_forwarded_for(headers: &mut RequestHeader, client_ip: IpAddr) -> Result<()> {
    let client = client_ip.to_string();
    let value = match headers
        .headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        Some(existing) if !existing.is_empty() => format!("{existing}, {client}"),
        _ => client,
    };
    let value = HeaderValue::from_str(&value)
        .map_err(|error| Error::explain(ErrorType::InvalidHTTPHeader, error.to_string()))?;
    headers
        .insert_header("x-forwarded-for", value)
        .map_err(into_proxy_error)?;
    Ok(())
}

fn peer_ip_from_header(request: &RequestHeader) -> Option<IpAddr> {
    request
        .headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

fn request_host(request: &RequestHeader) -> Option<String> {
    request
        .headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(host_without_port)
        .or_else(|| {
            request
                .uri
                .authority()
                .map(|authority| authority.host().to_owned())
        })
}

fn host_without_port(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        return rest.find(']').map(|end| value[1..=end].to_owned());
    }
    let host = value
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|(host, _)| host)
        .unwrap_or(value);
    (!host.is_empty()).then(|| host.to_owned())
}

fn proxy_status(code: u16, message: &str) -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(code), message.to_owned())
}

fn into_proxy_error(error: impl std::fmt::Display) -> Box<Error> {
    Error::explain(ErrorType::InternalError, error.to_string())
}

#[derive(Debug, serde::Serialize)]
struct AccessLogRecord {
    client: String,
    method: String,
    host: String,
    uri: String,
    status: u16,
    bytes: usize,
    latency_ms: u64,
    listener: Option<String>,
    route: Option<String>,
    upstream: Option<String>,
    error: Option<String>,
}

impl AccessLogRecord {
    fn from_session(session: &Session, error: Option<&Error>, ctx: &RequestContext) -> Self {
        let request = session.req_header();
        let client = session
            .client_addr()
            .and_then(|address| address.as_inet())
            .map(|address| address.ip().to_string())
            .unwrap_or_else(|| "-".to_owned());
        let host = request_host(request).unwrap_or_else(|| "-".to_owned());
        let status = session
            .response_written()
            .map(|response| response.status.as_u16())
            .unwrap_or(0);
        let latency_ms = ctx
            .started_at
            .map(|started| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            client,
            method: request.method.as_str().to_owned(),
            host,
            uri: request.uri.to_string(),
            status,
            bytes: session.body_bytes_sent(),
            latency_ms,
            listener: ctx.listener_id().map(str::to_owned),
            route: ctx.route_id().map(str::to_owned),
            upstream: ctx.upstream.clone(),
            error: error.map(ToString::to_string),
        }
    }

    fn format(&self, format: AccessLogFormat) -> String {
        match format {
            AccessLogFormat::Text => {
                let mut line = format!(
                    "client={} method={} host={} uri={} status={} bytes={} latency_ms={} listener={} route={} upstream={}",
                    self.client,
                    self.method,
                    self.host,
                    self.uri,
                    self.status,
                    self.bytes,
                    self.latency_ms,
                    self.listener.as_deref().unwrap_or("-"),
                    self.route.as_deref().unwrap_or("-"),
                    self.upstream.as_deref().unwrap_or("-"),
                );
                if let Some(error) = &self.error {
                    line.push_str(" error=");
                    line.push_str(&serde_json::to_string(error).unwrap_or_else(|_| error.clone()));
                }
                line
            }
            AccessLogFormat::Json => {
                serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessLogFormat, AccessLogRecord};

    fn sample_record() -> AccessLogRecord {
        AccessLogRecord {
            client: "192.168.31.10".to_owned(),
            method: "GET".to_owned(),
            host: "fn.nuc.ac.cn".to_owned(),
            uri: "/api?x=1".to_owned(),
            status: 200,
            bytes: 1024,
            latency_ms: 4,
            listener: Some("web".to_owned()),
            route: Some("to-5666@file".to_owned()),
            upstream: Some("127.0.0.1:5666".to_owned()),
            error: None,
        }
    }

    #[test]
    fn formats_text_and_json_access_logs() {
        let record = sample_record();
        let text = record.format(AccessLogFormat::Text);
        assert!(text.contains("client=192.168.31.10"));
        assert!(text.contains("method=GET"));
        assert!(text.contains("host=fn.nuc.ac.cn"));
        assert!(text.contains("status=200"));
        assert!(text.contains("upstream=127.0.0.1:5666"));

        let json: serde_json::Value =
            serde_json::from_str(&record.format(AccessLogFormat::Json)).unwrap();
        assert_eq!(json["client"], "192.168.31.10");
        assert_eq!(json["status"], 200);
        assert_eq!(json["route"], "to-5666@file");
    }
}
