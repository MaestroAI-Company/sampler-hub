use sampler_hub_client::{HubClient, HubError, SyncRecord};

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_v2_approval_and_app_scope_sync() {
    let suffix: String = random_bytes::<8>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let data_dir = std::env::temp_dir().join(format!("sampler-hub-pairv2-e2e-{suffix}"));
    let admin_link = sampler_hub::hub::pairing_link(&data_dir)
        .unwrap()
        .to_string();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let hub = tokio::spawn({
        let data_dir = data_dir.clone();
        async move {
            sampler_hub::hub::run(&data_dir, async {
                let _ = stop_rx.await;
            })
            .await
        }
    });

    //pair admin phone over pair/1 to approve pair/2 requests
    let admin = HubClient::new(random_bytes::<32>().to_vec()).unwrap();
    let mut attempts = 0;
    let admin_hub = loop {
        match admin
            .pair(admin_link.clone(), "admin phone".into(), "phone".into(), None)
            .await
        {
            Err(HubError::Unreachable(_)) if attempts < 10 => attempts += 1,
            result => break result.unwrap(),
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    };
    let status = admin.status(admin_hub.clone()).await.unwrap();
    assert!(status.protocols.iter().any(|p| p == "sampler/pair/2"));

    let profile = admin
        .create_profile(admin_hub.clone(), "owner".into(), "correct horse battery staple".into())
        .await
        .unwrap();

    //open a fresh pairing link for a third party client
    let invite = admin.invite(admin_hub.clone()).await.unwrap();
    let app = HubClient::new(random_bytes::<32>().to_vec()).unwrap();
    const TEST_ICON: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    let app_pair = {
        let app = app.clone();
        let link = invite.link.clone();
        tokio::spawn(async move {
            app.pair_v2(
                link,
                "Notes App".into(),
                "client".into(),
                None,
                Some("com.example.notes".into()),
                vec!["providers".into(), "app".into(), "admin".into()],
                Some(TEST_ICON.into()),
            )
            .await
        })
    };

    //admin watches and approves only app scope (admin already stripped)
    let pending = loop {
        if let Some(req) = admin.pair_watch(admin_hub.clone()).await.unwrap() {
            break req;
        }
    };
    assert_eq!(pending.name, "Notes App");
    assert_eq!(pending.kind, "client");
    assert_eq!(pending.app_id.as_deref(), Some("com.example.notes"));
    assert_eq!(pending.scopes, vec!["providers", "app"]);
    assert_eq!(pending.icon.as_deref(), Some(TEST_ICON));
    admin
        .pair_approve(admin_hub.clone(), pending.id, vec!["app".into()])
        .await
        .unwrap();

    let paired = app_pair.await.unwrap().unwrap();
    assert_eq!(paired.scopes, vec!["app"]);

    //pair_approve bound the device to the approving profile automatically
    let saved = sampler_hub::store::Store::new(&data_dir)
        .device(&app.device_id())
        .unwrap()
        .unwrap();
    assert_eq!(saved.profile.as_deref(), Some(profile.profile.id.as_str()));
    let devices = admin.devices(admin_hub.clone()).await.unwrap();
    let app_device = devices.iter().find(|d| d.id == app.device_id()).unwrap();
    assert_eq!(app_device.icon.as_deref(), Some(TEST_ICON));

    let app_key =
        sampler_hub_client::derive_app_key(profile.key.clone(), "com.example.notes".into())
            .unwrap();
    app.set_profile(profile.profile.id.clone(), app_key)
        .unwrap();

    app.push(
        paired.hub.clone(),
        "app:com.example.notes:state".into(),
        vec![SyncRecord {
            id: "note-1".into(),
            updated_at: 1,
            deleted: false,
            payload: Some(r#"{"title":"hello"}"#.into()),
        }],
    )
    .await
    .unwrap();
    let page = app
        .pull(paired.hub.clone(), "app:com.example.notes:state".into(), 0)
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(
        page.records[0].payload.as_deref(),
        Some(r#"{"title":"hello"}"#)
    );

    //app cannot read opera conversations or another app collection
    assert!(
        app.pull(paired.hub.clone(), "conversations".into(), 0)
            .await
            .is_err()
    );
    assert!(
        app.pull(paired.hub.clone(), "app:com.other.app".into(), 0)
            .await
            .is_err()
    );

    //without providers or mcp_use scope, listing providers is refused
    assert!(app.providers(paired.hub.clone()).await.is_err());

    let _ = stop_tx.send(());
    hub.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(data_dir);
}
