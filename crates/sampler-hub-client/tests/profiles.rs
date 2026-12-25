//needs network for address lookup
use std::sync::Arc;
use std::time::Duration;

use sampler_hub_client::{HubClient, HubError, PairedHub, SyncRecord};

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

async fn pair(client: &HubClient, data_dir: &std::path::Path, name: &str) -> PairedHub {
    let link = sampler_hub::hub::pairing_link(data_dir).unwrap().to_string();
    //fresh hubs publish their address slowly
    for _ in 0..10 {
        match client
            .pair(link.clone(), name.into(), "phone".into(), None)
            .await
        {
            Err(HubError::Unreachable(_)) => tokio::time::sleep(Duration::from_secs(2)).await,
            result => return result.unwrap(),
        }
    }
    panic!("hub never became reachable");
}

//a fresh code publishes its address slowly
async fn pair_code(client: &HubClient, code: &str, name: &str) {
    for _ in 0..10 {
        match client
            .pair_with_code(code.into(), name.into(), "desktop".into(), None)
            .await
        {
            Err(HubError::Unreachable(_)) => tokio::time::sleep(Duration::from_secs(2)).await,
            result => return result.map(|_| ()).unwrap(),
        }
    }
    panic!("code never became reachable");
}

fn record(id: &str, payload: &str) -> SyncRecord {
    SyncRecord {
        id: id.into(),
        updated_at: 10,
        deleted: false,
        payload: Some(payload.into()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn profiles_lock_and_link() {
    let data_dir = std::env::temp_dir().join(format!("sampler-hub-profiles-{}", random_hex::<8>()));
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

    //the first profile manages the hub
    let phone = new_client();
    let hub_ref = pair(&phone, &data_dir, "phone").await;
    assert!(phone.profiles(hub_ref.clone()).await.unwrap().is_empty());
    let owner = phone
        .create_profile(hub_ref.clone(), "Charly".into(), "correct horse".into())
        .await
        .unwrap();
    assert_eq!(owner.profile.role, "admin");
    //a cloud backup reopens the key with the password alone
    let lock = phone.locked_key(hub_ref.clone()).await.unwrap();
    let reopened = sampler_hub_client::open_locked_key(lock.clone(), "correct horse".into()).unwrap();
    assert_eq!(reopened, owner.key);
    assert!(sampler_hub_client::open_locked_key(lock, "wrong".into()).is_err());
    phone
        .push(
            hub_ref.clone(),
            "conversations".into(),
            vec![record("conv", r#"{"title":"secret plans"}"#)],
        )
        .await
        .unwrap();

    //the hub keeps no clear payload
    let raw = std::fs::read(data_dir.join("hub.db")).unwrap();
    assert!(!raw.windows(12).any(|w| w == b"secret plans"));

    //a reinstall comes back with the password
    let reinstall = new_client();
    pair(&reinstall, &data_dir, "reinstall").await;
    let wrong = reinstall
        .unlock_profile(hub_ref.clone(), owner.profile.id.clone(), "wrong".into())
        .await;
    assert!(wrong.is_err(), "{wrong:?}");
    let back = reinstall
        .unlock_profile(
            hub_ref.clone(),
            owner.profile.id.clone(),
            "correct horse".into(),
        )
        .await
        .unwrap();
    assert_eq!(back.key, owner.key);
    let page = reinstall
        .pull(hub_ref.clone(), "conversations".into(), 0)
        .await
        .unwrap();
    assert_eq!(page.records[0].id, "conv");
    assert_eq!(
        page.records[0].payload.as_deref(),
        Some(r#"{"title":"secret plans"}"#)
    );

    //a flatmate is a member with its own data
    let flatmate = new_client();
    pair(&flatmate, &data_dir, "flatmate").await;
    let member = flatmate
        .create_profile(hub_ref.clone(), "Ethan".into(), "battery staple".into())
        .await
        .unwrap();
    assert_eq!(member.profile.role, "member");
    let theirs = flatmate
        .pull(hub_ref.clone(), "conversations".into(), 0)
        .await
        .unwrap();
    assert!(theirs.records.is_empty());
    assert!(flatmate.invite(hub_ref.clone()).await.is_err());

    //the card look reaches the other profiles
    let styled = flatmate
        .set_profile_butterfly(hub_ref.clone(), "butterfly3".into())
        .await
        .unwrap();
    assert_eq!(styled.butterfly.as_deref(), Some("butterfly3"));
    let listed = phone.profiles(hub_ref.clone()).await.unwrap();
    let theirs_card = listed.iter().find(|p| p.id == member.profile.id).unwrap();
    assert_eq!(theirs_card.butterfly.as_deref(), Some("butterfly3"));
    assert!(
        flatmate
            .set_profile_butterfly(hub_ref.clone(), "<script>".into())
            .await
            .is_err()
    );

    //members see neither other profiles nor performance
    let seen = flatmate.profiles(hub_ref.clone()).await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].id, member.profile.id);
    assert!(flatmate.status(hub_ref.clone()).await.unwrap().memory.is_none());
    assert_eq!(phone.profiles(hub_ref.clone()).await.unwrap().len(), 2);
    assert!(phone.status(hub_ref.clone()).await.unwrap().memory.is_some());

    //only admins read the hub lines
    assert!(phone.hub_logs(hub_ref.clone(), 50).await.is_ok());
    assert!(matches!(
        flatmate.hub_logs(hub_ref.clone(), 50).await,
        Err(HubError::Unauthorized)
    ));

    //nearby hub signs in without code
    let nearby = sampler_hub_client::NearbyHub {
        id: hub_ref.id.clone(),
        name: hub_ref.name.clone(),
        addrs: Vec::new(),
    };
    let visitor = new_client();
    //a hidden hub only pairs with a code
    let mut settings = phone.hub_settings(hub_ref.clone()).await.unwrap();
    settings.lan_discovery = false;
    phone
        .set_hub_settings(hub_ref.clone(), settings.clone())
        .await
        .unwrap();
    assert!(visitor.nearby_profiles(nearby.clone()).await.is_err());
    settings.lan_discovery = true;
    phone
        .set_hub_settings(hub_ref.clone(), settings)
        .await
        .unwrap();
    assert_eq!(visitor.nearby_profiles(nearby.clone()).await.unwrap().len(), 2);
    let wrong = visitor
        .sign_in(
            nearby.clone(),
            owner.profile.id.clone(),
            "wrong".into(),
            "visitor".into(),
            "phone".into(),
            None,
        )
        .await;
    assert!(wrong.is_err(), "{wrong:?}");
    assert!(matches!(
        visitor.profiles(hub_ref.clone()).await,
        Err(HubError::Unauthorized)
    ));
    let signed = visitor
        .sign_in(
            nearby,
            owner.profile.id.clone(),
            "correct horse".into(),
            "visitor".into(),
            "phone".into(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(signed.profile.key, owner.key);
    let page = visitor
        .pull(signed.hub.clone(), "conversations".into(), 0)
        .await
        .unwrap();
    assert_eq!(page.records[0].id, "conv");

    //too many wrong passwords lock the profile
    let guesser = new_client();
    pair(&guesser, &data_dir, "guesser").await;
    for _ in 0..5 {
        let _ = guesser
            .unlock_profile(hub_ref.clone(), member.profile.id.clone(), "guess".into())
            .await;
    }
    let locked = guesser
        .unlock_profile(
            hub_ref.clone(),
            member.profile.id.clone(),
            "battery staple".into(),
        )
        .await;
    assert!(
        matches!(&locked, Err(HubError::Internal(m)) if m.contains("too many")),
        "{locked:?}"
    );

    //a link code hands the key over
    let invite = phone.link_start(hub_ref.clone()).await.unwrap();
    let laptop = new_client();
    pair_code(&laptop, &invite.code, "laptop").await;
    laptop.link_join(hub_ref.clone()).await.unwrap();
    let joining = loop {
        if let Some(joining) = phone.link_watch(hub_ref.clone()).await.unwrap() {
            break joining;
        }
    };
    assert_eq!(joining.device, "laptop");
    let waiting = laptop.link_fetch(hub_ref.clone()).await.unwrap();
    assert_eq!(waiting.digits.as_deref(), Some(joining.digits.as_str()));
    assert!(waiting.profile.is_none());
    phone.link_approve(hub_ref.clone()).await.unwrap();
    let linked = laptop.link_fetch(hub_ref.clone()).await.unwrap();
    let linked = linked.profile.expect("the key arrived");
    assert_eq!(linked.key, owner.key);
    let page = laptop
        .pull(hub_ref.clone(), "conversations".into(), 0)
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);

    //a refused link unpairs the device
    let invite = phone.link_start(hub_ref.clone()).await.unwrap();
    let intruder = new_client();
    pair_code(&intruder, &invite.code, "intruder").await;
    intruder.link_join(hub_ref.clone()).await.unwrap();
    while phone.link_watch(hub_ref.clone()).await.unwrap().is_none() {}
    phone.link_deny(hub_ref.clone()).await.unwrap();
    let denied = intruder.link_fetch(hub_ref.clone()).await;
    assert!(
        matches!(&denied, Ok(progress) if progress.denied) || denied.is_err(),
        "{denied:?}"
    );
    assert!(matches!(
        intruder.profiles(hub_ref.clone()).await,
        Err(HubError::Unauthorized)
    ));

    //a lost link never opens a new profile
    let invite = phone.link_start(hub_ref.clone()).await.unwrap();
    let stray = new_client();
    pair_code(&stray, &invite.code, "stray").await;
    //a new code drops the old link
    phone.link_start(hub_ref.clone()).await.unwrap();
    let created = stray
        .create_profile(hub_ref.clone(), "Stray".into(), "stray horse".into())
        .await;
    assert!(
        matches!(&created, Err(HubError::Internal(m)) if m.contains("pair this device again")),
        "{created:?}"
    );
    //the stray device is unpaired
    assert!(matches!(
        stray.profiles(hub_ref.clone()).await,
        Err(HubError::Unauthorized)
    ));

    //an expired link code unpairs on join too
    let invite = phone.link_start(hub_ref.clone()).await.unwrap();
    let late = new_client();
    pair_code(&late, &invite.code, "late").await;
    phone.link_start(hub_ref.clone()).await.unwrap();
    let joined = late.link_join(hub_ref.clone()).await;
    assert!(
        matches!(&joined, Err(HubError::Internal(m)) if m.contains("pair this device again")),
        "{joined:?}"
    );
    assert!(matches!(
        late.profiles(hub_ref.clone()).await,
        Err(HubError::Unauthorized)
    ));

    //a new password keeps the same key
    phone
        .change_password(hub_ref.clone(), "correct horse".into(), "new horse".into())
        .await
        .unwrap();
    let again = new_client();
    pair(&again, &data_dir, "again").await;
    let unlocked = again
        .unlock_profile(
            hub_ref.clone(),
            owner.profile.id.clone(),
            "new horse".into(),
        )
        .await
        .unwrap();
    assert_eq!(unlocked.key, owner.key);

    //the last admin stays, a removed member loses access
    assert!(
        phone
            .set_profile_role(hub_ref.clone(), owner.profile.id.clone(), "member".into())
            .await
            .is_err()
    );
    phone
        .remove_profile(hub_ref.clone(), member.profile.id.clone())
        .await
        .unwrap();
    assert!(matches!(
        flatmate
            .pull(hub_ref.clone(), "conversations".into(), 0)
            .await,
        Err(HubError::Unauthorized)
    ));

    stop_tx.send(()).unwrap();
    hub.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_sign_in_and_revocation() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use sampler_hub_client::{NewPasskey, PasskeyAssertion};
    use sha2::{Digest, Sha256};

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            out.push(0x81);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn es256_spki(raw_public: &[u8]) -> Vec<u8> {
        let alg_id = der_wrap(
            0x30,
            &[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
                0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ],
        );
        let mut bits = vec![0x00];
        bits.extend_from_slice(raw_public);
        der_wrap(0x30, &[alg_id, der_wrap(0x03, &bits)].concat())
    }

    struct TestPasskey<'a> {
        kp: &'a EcdsaKeyPair,
        rng: &'a SystemRandom,
        cred_id: &'a str,
        user_handle: &'a str,
        rp_id: &'a str,
        origin: &'a str,
    }

    impl TestPasskey<'_> {
        fn sign(
            &self,
            challenge_b64: &str,
            sign_count: u32,
            timestamp: Option<u64>,
            nonce: Option<String>,
            prf_output: Option<String>,
        ) -> PasskeyAssertion {
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&Sha256::digest(self.rp_id.as_bytes()));
            auth_data.push(0x05);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            let client_bytes = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.get",
                "challenge": challenge_b64,
                "origin": self.origin,
            }))
            .unwrap();
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&Sha256::digest(&client_bytes));
            let sig = self.kp.sign(self.rng, &signed).unwrap();
            PasskeyAssertion {
                credential_id: self.cred_id.into(),
                user_handle: self.user_handle.into(),
                authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
                client_data_json: URL_SAFE_NO_PAD.encode(client_bytes),
                signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
                timestamp,
                nonce,
                prf_output,
            }
        }
    }

    let data_dir = std::env::temp_dir().join(format!("sampler-hub-passkey-{}", random_hex::<8>()));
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

    let phone = new_client();
    let hub_ref = pair(&phone, &data_dir, "phone").await;
    let owner = phone
        .create_profile(hub_ref.clone(), "Alice".into(), "correct horse".into())
        .await
        .unwrap();
    phone
        .push(
            hub_ref.clone(),
            "conversations".into(),
            vec![record("c1", r#"{"title":"passkey works"}"#)],
        )
        .await
        .unwrap();

    //register passkey with prf
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let prep_add = phone.passkey_prepare_add(hub_ref.clone()).unwrap();
    let prf_b64 = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
    let rp_id = "chat.maestroai.company";
    let origin = "https://chat.maestroai.company";
    let cred_id = format!("cred-{}", random_hex::<8>());
    let info = phone
        .passkey_add(
            hub_ref.clone(),
            NewPasskey {
                credential_id: cred_id.clone(),
                label: "Laptop".into(),
                alg: -7,
                public_key: URL_SAFE_NO_PAD.encode(es256_spki(kp.public_key().as_ref())),
                rp_id: rp_id.into(),
                origin: origin.into(),
                prf_output: Some(prf_b64.clone()),
            },
        )
        .await
        .unwrap();
    assert!(info.has_prf);
    assert_eq!(phone.passkeys(hub_ref.clone()).await.unwrap().len(), 1);

    //passkey works without lan discovery
    let mut settings = phone.hub_settings(hub_ref.clone()).await.unwrap();
    settings.lan_discovery = false;
    phone.set_hub_settings(hub_ref.clone(), settings.clone()).await.unwrap();

    //one tap login on new device
    let tk = TestPasskey {
        kp: &kp,
        rng: &rng,
        cred_id: &cred_id,
        user_handle: &prep_add.user_handle,
        rp_id,
        origin,
    };
    let web = new_client();
    let login = web.passkey_prepare_login().unwrap();
    let assertion = tk.sign(
        &login.challenge,
        1,
        Some(login.timestamp),
        Some(login.nonce.clone()),
        Some(prf_b64.clone()),
    );
    let signed = web
        .passkey_sign_in(assertion.clone(), "Opera Web".into(), "web".into(), None, None)
        .await
        .unwrap();
    assert!(signed.retry_challenge.is_none());
    let web_hub = signed.hub.unwrap();
    let web_profile = signed.profile.unwrap();
    assert_eq!(web_profile.key, owner.key);
    let pulled = web
        .pull(web_hub.clone(), "conversations".into(), 0)
        .await
        .unwrap();
    assert_eq!(pulled.records[0].payload.as_deref(), Some(r#"{"title":"passkey works"}"#));

    //replay is rejected
    assert!(
        web.passkey_sign_in(assertion.clone(), "Opera Web".into(), "web".into(), None, None)
            .await
            .is_err()
    );

    //wrong peer fails even signed
    let other = new_client();
    assert!(
        other
            .passkey_sign_in(assertion, "Evil".into(), "web".into(), None, None)
            .await
            .is_err()
    );

    //clock skew triggers hub challenge
    let skewed = tk.sign(
        &login.challenge,
        2,
        Some(login.timestamp.saturating_sub(600)),
        Some(URL_SAFE_NO_PAD.encode([9u8; 24])),
        Some(prf_b64),
    );
    let retry = web
        .passkey_sign_in(skewed, "Opera Web".into(), "web".into(), None, None)
        .await
        .unwrap();
    let challenge = retry.retry_challenge.expect("expected clock skew challenge");
    let retried = tk.sign(&challenge, 2, None, None, None);
    //missing prf falls back to password
    let locked = web
        .passkey_sign_in(retried, "Opera Web".into(), "web".into(), None, None)
        .await
        .unwrap();
    assert!(locked.hub.is_some());
    assert!(locked.profile.is_none());
    assert_eq!(locked.locked_profile.unwrap().id, owner.profile.id);

    //disabling passkey login blocks sign in
    settings.passkey_login = false;
    phone.set_hub_settings(hub_ref.clone(), settings.clone()).await.unwrap();
    let blocked_login = web.passkey_prepare_login().unwrap();
    let blocked = tk.sign(
        &blocked_login.challenge,
        3,
        Some(blocked_login.timestamp),
        Some(blocked_login.nonce),
        None,
    );
    assert!(
        web.passkey_sign_in(blocked, "Opera Web".into(), "web".into(), None, None)
            .await
            .is_err()
    );

    //revoke passkey and verify rejection
    settings.passkey_login = true;
    phone.set_hub_settings(hub_ref.clone(), settings).await.unwrap();
    phone.remove_passkey(hub_ref.clone(), info.id).await.unwrap();
    assert!(phone.passkeys(hub_ref).await.unwrap().is_empty());
    let revoked_login = web.passkey_prepare_login().unwrap();
    let revoked = tk.sign(
        &revoked_login.challenge,
        4,
        Some(revoked_login.timestamp),
        Some(revoked_login.nonce),
        None,
    );
    assert!(
        web.passkey_sign_in(revoked, "Opera Web".into(), "web".into(), None, None)
            .await
            .is_err()
    );

    stop_tx.send(()).unwrap();
    hub.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
}
