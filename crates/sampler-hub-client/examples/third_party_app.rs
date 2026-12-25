//pair with a hub using pair/2, inspect protocols, and sync isolated app state
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use sampler_hub_client::{HubClient, SyncRecord};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut secret_key = [0u8; 32];
    getrandom::fill(&mut secret_key)?;
    let client = HubClient::new(secret_key.to_vec())?;

    print!("pairing code: ");
    std::io::stdout().flush()?;
    let mut code = String::new();
    std::io::stdin().read_line(&mut code)?;

    let paired = client
        .pair_v2_with_code(
            code.trim().to_string(),
            "Notes Example".into(),
            "client".into(),
            None,
            Some("com.example.notes".into()),
            vec!["providers".into(), "app".into()],
            None,
        )
        .await?;

    println!("paired with {} (granted: {})", paired.hub.name, paired.scopes.join(", "));
    let status = client.status(paired.hub.clone()).await?;
    println!("protocols: {}", status.protocols.join(", "));

    if paired.scopes.iter().any(|s| s == "providers") {
        //pair_approve binds device to approving profile
        println!(
            "device id (bound to approving profile on pair_approve): {}",
            client.device_id()
        );
    }
    if paired.scopes.iter().any(|s| s == "app") {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let record = SyncRecord {
            id: "demo-1".into(),
            updated_at: now,
            deleted: false,
            payload: Some(r#"{"text":"hello from third-party client"}"#.into()),
        };
        //use derive_app_key for app only clients
        println!(
            "ready to push record {} once app key from derive_app_key is set",
            record.id
        );
    }
    Ok(())
}
