//! Ordered execution of Roger route match ASTs.

use std::{collections::HashMap, sync::Arc};

use http::{HeaderMap, Method};
use matchit::Router;
use percent_encoding::percent_decode_str;
use roger_ir::{MatchAST, Route};

use crate::BuildError;

/// The HTTP request fields visible to a route matcher.
#[derive(Debug, Clone, Copy)]
pub struct MatchRequest<'a> {
    /// Request host without a port, if available.
    pub host: &'a str,
    /// Request path, excluding the query string.
    pub path: &'a str,
    /// Raw query string without the leading `?`.
    pub query: Option<&'a str>,
    /// Request method.
    pub method: &'a Method,
    /// Request headers.
    pub headers: &'a HeaderMap,
}

#[derive(Clone, Debug)]
struct FastRoute {
    host: String,
    prefix: String,
}

#[derive(Debug)]
enum RouteKind {
    Fast(FastRoute),
    Slow,
}

/// A compiled, ordered listener route table.
///
/// A route made only of one host and one path-prefix expression participates
/// in a per-host `matchit` router. All other expressions are executed in their
/// original order with the generic AST evaluator.
#[derive(Debug)]
pub struct Matcher {
    routes: Vec<Arc<Route>>,
    kinds: Vec<RouteKind>,
    routers: HashMap<String, Router<usize>>,
    slow_routes: Vec<usize>,
}

impl Matcher {
    /// Compiles the routes of one listener.
    pub fn compile(routes: impl IntoIterator<Item = Route>) -> Result<Self, BuildError> {
        let routes: Vec<Arc<Route>> = routes.into_iter().map(Arc::new).collect();
        let mut kinds: Vec<RouteKind> = routes
            .iter()
            .map(|route| fast_match(&route.match_ast).map_or(RouteKind::Slow, RouteKind::Fast))
            .collect();

        // `matchit` resolves overlapping prefixes by priority. Keep at most one
        // non-overlapping fast prefix per host so route order remains exact.
        for index in 0..kinds.len() {
            let Some(candidate) = fast_route(&kinds[index]) else {
                continue;
            };
            let overlaps_earlier = kinds[..index].iter().any(|kind| {
                fast_route(kind).is_some_and(|earlier| {
                    earlier.host == candidate.host
                        && prefixes_overlap(&earlier.prefix, &candidate.prefix)
                })
            });
            if overlaps_earlier {
                kinds[index] = RouteKind::Slow;
            }
        }

        let mut routers = HashMap::<String, Router<usize>>::new();
        let mut slow_routes = Vec::new();
        for (index, kind) in kinds.iter_mut().enumerate() {
            let fast = match kind {
                RouteKind::Fast(fast) => fast.clone(),
                RouteKind::Slow => {
                    slow_routes.push(index);
                    continue;
                }
            };
            let router = routers.entry(fast.host.clone()).or_default();
            if insert_fast_patterns(router, &fast.prefix, index).is_err() {
                slow_routes.push(index);
                *kind = RouteKind::Slow;
                // A partially inserted route is harmless because the candidate
                // is cross-checked against the retained fast metadata below.
                continue;
            }
        }

        Ok(Self {
            routes,
            kinds,
            routers,
            slow_routes,
        })
    }

    /// Returns routes in declaration order for snapshot inspection.
    pub fn routes(&self) -> &[Arc<Route>] {
        &self.routes
    }

    /// Returns the first route matching the request.
    pub fn match_route(&self, request: &MatchRequest<'_>) -> Option<Arc<Route>> {
        let host = normalize_host(request.host);
        let fast_candidate = host
            .as_deref()
            .and_then(|host| self.routers.get(host))
            .and_then(|router| router.at(request.path).ok())
            .map(|matched| *matched.value);

        let end = fast_candidate.map_or(self.routes.len(), |index| index + 1);
        for (index, kind) in self.kinds.iter().enumerate().take(end) {
            let matches = match kind {
                RouteKind::Fast(fast) => {
                    host.as_deref() == Some(fast.host.as_str())
                        && path_prefix_matches(request.path, &fast.prefix)
                }
                RouteKind::Slow => ast_matches(&self.routes[index].match_ast, request),
            };
            if matches {
                return Some(Arc::clone(&self.routes[index]));
            }
        }

        None
    }

    /// Number of routes compiled into the per-host fast router.
    pub fn fast_route_count(&self) -> usize {
        self.kinds
            .iter()
            .filter(|kind| matches!(kind, RouteKind::Fast(_)))
            .count()
    }

    /// Number of routes requiring generic AST evaluation.
    pub fn slow_route_count(&self) -> usize {
        self.slow_routes.len()
    }
}

fn fast_match(expression: &MatchAST) -> Option<FastRoute> {
    let MatchAST::And { expressions } = expression else {
        return None;
    };
    if expressions.len() != 2 {
        return None;
    }

    let mut host = None;
    let mut prefix = None;
    for expression in expressions {
        match expression {
            MatchAST::Host { value } if host.is_none() => {
                host = normalize_host(value);
            }
            MatchAST::PathPrefix { value } if prefix.is_none() => {
                prefix = Some(value.clone());
            }
            _ => return None,
        }
    }
    Some(FastRoute {
        host: host?,
        prefix: prefix?,
    })
}

fn fast_route(kind: &RouteKind) -> Option<&FastRoute> {
    match kind {
        RouteKind::Fast(route) => Some(route),
        RouteKind::Slow => None,
    }
}

fn insert_fast_patterns(
    router: &mut Router<usize>,
    prefix: &str,
    index: usize,
) -> Result<(), matchit::InsertError> {
    router.insert(prefix, index)?;
    let wildcard = if prefix == "/" {
        "/{*roger_path}".to_owned()
    } else if prefix.ends_with('/') {
        format!("{prefix}{{*roger_path}}")
    } else {
        format!("{prefix}/{{*roger_path}}")
    };
    router.insert(&wildcard, index)?;
    Ok(())
}

fn prefixes_overlap(left: &str, right: &str) -> bool {
    path_prefix_matches(left, right) || path_prefix_matches(right, left)
}

fn path_prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
}

fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

fn ast_matches(expression: &MatchAST, request: &MatchRequest<'_>) -> bool {
    match expression {
        MatchAST::Any => true,
        MatchAST::Host { value } => normalize_host(request.host)
            .as_deref()
            .is_some_and(|host| host == normalize_host(value).as_deref().unwrap_or_default()),
        MatchAST::PathExact { value } => request.path == value,
        MatchAST::PathPrefix { value } => path_prefix_matches(request.path, value),
        MatchAST::Method { value } => request.method.as_str().eq_ignore_ascii_case(value),
        MatchAST::Header { name, value } => request
            .headers
            .get(name)
            .is_some_and(|actual| value.as_ref().is_none_or(|expected| actual == expected)),
        MatchAST::Query { name, value } => {
            query_pairs(request.query).any(|(actual_name, actual_value)| {
                actual_name == *name
                    && value
                        .as_ref()
                        .is_none_or(|expected| actual_value == *expected)
            })
        }
        MatchAST::And { expressions } => expressions
            .iter()
            .all(|expression| ast_matches(expression, request)),
        MatchAST::Or { expressions } => expressions
            .iter()
            .any(|expression| ast_matches(expression, request)),
        MatchAST::Not { expression } => !ast_matches(expression, request),
    }
}

fn query_pairs(query: Option<&str>) -> impl Iterator<Item = (String, String)> + '_ {
    query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                percent_decode_str(&name.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned(),
                percent_decode_str(&value.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use roger_ir::{Metadata, RouteAction};

    fn route(id: &str, match_ast: MatchAST) -> Route {
        Route {
            id: id.to_owned(),
            match_ast,
            action: RouteAction::DirectResponse {
                status_code: 200,
                headers: Default::default(),
                body: Default::default(),
            },
            filter_ids: Vec::new(),
            metadata: Metadata::default(),
        }
    }

    fn request<'a>(
        host: &'a str,
        path: &'a str,
        query: Option<&'a str>,
        method: &'a Method,
        headers: &'a HeaderMap,
    ) -> MatchRequest<'a> {
        MatchRequest {
            host,
            path,
            query,
            method,
            headers,
        }
    }

    #[test]
    fn fast_host_and_prefix_match_still_honors_prefix_boundaries() {
        let matcher = Matcher::compile([route(
            "api",
            MatchAST::And {
                expressions: vec![
                    MatchAST::PathPrefix {
                        value: "/api".to_owned(),
                    },
                    MatchAST::Host {
                        value: "Example.COM".to_owned(),
                    },
                ],
            },
        )])
        .unwrap();
        let method = Method::GET;
        let headers = HeaderMap::new();

        assert_eq!(
            matcher
                .match_route(&request("example.com", "/api/v1", None, &method, &headers))
                .unwrap()
                .id,
            "api"
        );
        assert!(
            matcher
                .match_route(&request("example.com", "/apix", None, &method, &headers))
                .is_none()
        );
        assert_eq!(matcher.fast_route_count(), 1);
    }

    #[test]
    fn slow_complex_ast_supports_method_headers_query_and_boolean_logic() {
        let mut headers = HeaderMap::new();
        headers.insert("x-tenant", "blue".parse().unwrap());
        let matcher = Matcher::compile([route(
            "complex",
            MatchAST::And {
                expressions: vec![
                    MatchAST::Method {
                        value: "POST".to_owned(),
                    },
                    MatchAST::Header {
                        name: "x-tenant".to_owned(),
                        value: Some("blue".to_owned()),
                    },
                    MatchAST::Query {
                        name: "debug".to_owned(),
                        value: None,
                    },
                    MatchAST::Not {
                        expression: Box::new(MatchAST::PathExact {
                            value: "/blocked".to_owned(),
                        }),
                    },
                ],
            },
        )])
        .unwrap();
        let method = Method::POST;

        assert_eq!(
            matcher
                .match_route(&request(
                    "example.com",
                    "/work",
                    Some("debug=1&tenant=blue"),
                    &method,
                    &headers,
                ))
                .unwrap()
                .id,
            "complex"
        );
        assert!(
            matcher
                .match_route(&request(
                    "example.com",
                    "/blocked",
                    Some("debug=1"),
                    &method,
                    &headers,
                ))
                .is_none()
        );
    }

    #[test]
    fn route_order_is_preserved_between_fast_and_slow_routes() {
        let matcher = Matcher::compile([
            route(
                "method-first",
                MatchAST::Method {
                    value: "GET".to_owned(),
                },
            ),
            route(
                "fast-second",
                MatchAST::And {
                    expressions: vec![
                        MatchAST::Host {
                            value: "example.com".to_owned(),
                        },
                        MatchAST::PathPrefix {
                            value: "/".to_owned(),
                        },
                    ],
                },
            ),
        ])
        .unwrap();
        let method = Method::GET;
        let headers = HeaderMap::new();

        assert_eq!(
            matcher
                .match_route(&request("example.com", "/", None, &method, &headers))
                .unwrap()
                .id,
            "method-first"
        );
    }
}
