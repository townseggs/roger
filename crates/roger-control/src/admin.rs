use std::sync::Arc;

use axum::{Json, Router, extract::State, routing::get};
use tokio::{net::TcpListener, sync::watch};

use crate::{ControlError, SyncHub, transport::wait_for_true};

/// Builds the lightweight admin HTTP router.
pub fn admin_router(hub: SyncHub) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/metrics", get(metrics))
        .with_state(Arc::new(hub))
}

/// Serves `/status` and `/metrics` until shutdown is requested.
pub async fn serve_admin(
    listener: TcpListener,
    hub: SyncHub,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError> {
    axum::serve(listener, admin_router(hub))
        .with_graceful_shutdown(wait_for_true(shutdown))
        .await?;
    Ok(())
}

async fn status(State(hub): State<Arc<SyncHub>>) -> Json<crate::AdminStatus> {
    Json(hub.status().await)
}

async fn metrics(State(hub): State<Arc<SyncHub>>) -> String {
    hub.metrics().await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use roger_ir::CompiledIR;
    use tokio::sync::watch;
    use tower::ServiceExt;

    use crate::{CompiledSnapshot, SyncHub, admin_router};

    #[tokio::test]
    async fn status_and_metrics_expose_current_global_snapshot() {
        let snapshot = Arc::new(CompiledSnapshot::new(CompiledIR {
            version: "v9".to_owned(),
            ..CompiledIR::default()
        }));
        let (_tx, rx) = watch::channel(Some(snapshot.clone()));
        let hub = SyncHub::new(rx);
        let status = hub.status().await;
        assert_eq!(status.version.as_deref(), Some("v9"));
        assert_eq!(status.hash.as_deref(), Some(snapshot.hash.as_str()));

        let metrics = hub.metrics().await;
        assert!(metrics.contains("roger_sync_snapshot_available 1"));
        assert!(metrics.contains("roger_sync_clients_total 0"));
        assert!(metrics.contains(&snapshot.hash));

        let response = admin_router(hub)
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .body(Body::empty())
                    .expect("status request"),
            )
            .await
            .expect("status response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("status body")
            .to_bytes();
        let status: serde_json::Value = serde_json::from_slice(&body).expect("status JSON");
        assert_eq!(status["version"], "v9");
        assert_eq!(status["hash"], snapshot.hash);
    }
}
