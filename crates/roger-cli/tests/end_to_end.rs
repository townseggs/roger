use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::sleep,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_hot_reloads_file_routes_and_reports_ack() {
    let backend_v1 = spawn_backend("backend-v1").await;
    let backend_v2 = spawn_backend("backend-v2").await;
    let proxy_address = available_address().await;
    let admin_address = available_address().await;
    let temp = tempdir().expect("temporary directory");
    let config_path = temp.path().join("roger.yaml");
    let control_socket = temp.path().join("control.sock");
    write_config(&config_path, "v1", proxy_address, backend_v1.address);

    let mut child = ChildGuard::spawn(
        Command::new(env!("CARGO_BIN_EXE_roger"))
            .arg("standalone")
            .arg("--control-socket")
            .arg(&control_socket)
            .arg("--admin-listen")
            .arg(admin_address.to_string())
            .arg("--listen")
            .arg(proxy_address.to_string())
            .arg("--file-provider")
            .arg(&config_path)
            .arg("--debounce-ms")
            .arg("50")
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit()),
    );

    let first = wait_for_body(proxy_address, "/hello", "backend-v1:/hello").await;
    assert_eq!(first, "backend-v1:/hello");

    let status = wait_for_ack(admin_address, "roger-standalone-proxy").await;
    assert_eq!(status["version"], "file:v1");

    write_config(&config_path, "v2", proxy_address, backend_v2.address);
    let second = wait_for_body(proxy_address, "/hello", "backend-v2:/hello").await;
    assert_eq!(second, "backend-v2:/hello");

    let status = wait_for_ack(admin_address, "roger-standalone-proxy").await;
    assert_eq!(status["version"], "file:v2");

    child.terminate().await;
    assert!(
        !control_socket.exists(),
        "control UDS should be removed on graceful shutdown"
    );
    backend_v1.task.abort();
    backend_v2.task.abort();
}

struct Backend {
    address: SocketAddr,
    task: JoinHandle<()>,
}

async fn spawn_backend(label: &'static str) -> Backend {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let address = listener.local_addr().expect("backend address");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let request = String::from_utf8_lossy(&request);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = format!("{label}:{path}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Backend { address, task }
}

async fn available_address() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("reserve port");
    listener.local_addr().expect("reserved address")
}

fn write_config(path: &Path, version: &str, listener: SocketAddr, backend: SocketAddr) {
    let document = format!(
        r#"
version: {version}
listeners:
  - id: web
    address: {listener}
    protocol: http
    routes:
      - id: hello
        match:
          kind: path_prefix
          value: /
        action:
          kind: forward
          cluster_id: backend
clusters:
  - id: backend
    endpoints:
      - address: {backend}
        weight: 1
"#
    );
    std::fs::write(path, document).expect("write file provider config");
}

async fn wait_for_body(address: SocketAddr, path: &str, expected: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(body) = http_get(address, path).await {
            if body == expected {
                return body;
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for `{expected}` from {address}{path}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_ack(address: SocketAddr, client_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(body) = http_get(address, "/status").await {
            if let Ok(status) = serde_json::from_str::<Value>(&body) {
                let hash = status["hash"].as_str();
                let acknowledged = status["clients"].as_array().is_some_and(|clients| {
                    clients.iter().any(|client| {
                        client["client_id"] == client_id
                            && client["acknowledged_hash"].as_str() == hash
                            && hash.is_some()
                    })
                });
                if acknowledged {
                    return status;
                }
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for ACK from `{client_id}` at {address}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn http_get(address: SocketAddr, path: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    let response = String::from_utf8_lossy(&response);
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP"))?;
    if !headers.starts_with("HTTP/1.1 200") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected response headers: {headers}"),
        ));
    }
    Ok(body.to_owned())
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn spawn(command: &mut Command) -> Self {
        Self(Some(command.spawn().expect("spawn roger standalone")))
    }

    async fn terminate(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
