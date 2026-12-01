//needs network for address lookup
use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sampler_hub::providers::Target;
use sampler_hub_client::{HubClient, HubError, PairedHub};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn random_hex<const N: usize>() -> String {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn new_client() -> Arc<HubClient> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    HubClient::new(key.to_vec()).unwrap()
}

//fake ollama answering with its own name
async fn fake_server(name: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(name))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    base
}

fn start_hub(data_dir: std::path::PathBuf, base: String) -> tokio::sync::oneshot::Sender<()> {
    let targets = vec![Target {
        id: "fake".into(),
        name: "Fake".into(),
        kind: "ollama".into(),
        base,
        probe: "/api/tags".into(),
    }];
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        sampler_hub::hub::run_with_targets(
            &data_dir,
            async {
                let _ = stop_rx.await;
            },
            targets,
        )
        .await
    });
    stop_tx
}

async fn pair(client: &HubClient, data_dir: &std::path::Path) -> PairedHub {
    let link = sampler_hub::hub::pairing_link(data_dir)
        .unwrap()
        .to_string();
    //fresh hubs publish their address slowly
    for _ in 0..10 {
        match client
            .pair(link.clone(), "phone".into(), "phone".into(), None)
            .await
        {
            Err(HubError::Unreachable(_)) => {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await
            }
            result => {
                let paired = result.unwrap();
                join(data_dir, client);
                return paired;
            }
        }
    }
    panic!("hub never became reachable");
}

//binds a device to the first profile
fn join(data_dir: &std::path::Path, client: &HubClient) {
    use base64::Engine;
    let store = sampler_hub::store::Store::new(data_dir);
    let profile = match store.profiles().unwrap().into_iter().next() {
        Some(profile) => profile,
        None => store.create_profile("owner").unwrap(),
    };
    assert!(store.bind_device(&client.device_id(), &profile.id).unwrap());
    let key = base64::engine::general_purpose::STANDARD.encode(&profile.id.as_bytes()[..32]);
    client.set_profile(profile.id.clone(), key).unwrap();
}

async fn http_get(port: u16, path: &str) -> String {
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_follows_the_paired_hub() {
    let first_dir = std::env::temp_dir().join(format!("sampler-hub-e2e-{}", random_hex::<8>()));
    let second_dir = std::env::temp_dir().join(format!("sampler-hub-e2e-{}", random_hex::<8>()));
    let stop_first = start_hub(first_dir.clone(), fake_server("first").await);
    let stop_second = start_hub(second_dir.clone(), fake_server("second").await);

    let phone = new_client();
    let first = pair(&phone, &first_dir).await;
    let proxy = phone.clone().start_proxy(first).await.unwrap();
    let reply = http_get(proxy.port, &format!("/{}/fake/api/tags", proxy.token)).await;
    assert!(reply.contains("\r\nfirst\r\n"), "{reply}");

    //a new pairing must not keep the old hub
    let second = pair(&phone, &second_dir).await;
    let again = phone.clone().start_proxy(second).await.unwrap();
    assert_eq!(again.port, proxy.port);
    let reply = http_get(again.port, &format!("/{}/fake/api/tags", again.token)).await;
    assert!(reply.contains("\r\nsecond\r\n"), "{reply}");

    let _ = stop_first.send(());
    let _ = stop_second.send(());
    let _ = std::fs::remove_dir_all(&first_dir);
    let _ = std::fs::remove_dir_all(&second_dir);
}
