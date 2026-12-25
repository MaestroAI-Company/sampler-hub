use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use sampler_hub_proto::{
    MAX_APP_RECORD_BYTES, MAX_APP_TOTAL_BYTES, SCOPE_APP, SCOPE_SYNC, SYNC_COLLECTIONS,
    SyncRequest, SyncResponse, is_app_collection, read_frame, write_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::db::Db;
use crate::protocols::{Access, Peer, Protocol};

const PULL_LIMIT: usize = 500;
//under the client request timeout
const WATCH_TIMEOUT: Duration = Duration::from_secs(15);
//base64 and aead overhead for 1 mib plaintext
const MAX_APP_WIRE_RECORD_BYTES: usize = (MAX_APP_RECORD_BYTES * 4 / 3) + 4096;

//conversations messages blobs and settings
#[derive(Clone)]
pub struct DataSync {
    pub db: Arc<Db>,
}

impl std::fmt::Debug for DataSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataSync")
    }
}

impl Protocol for DataSync {
    const ACCESS: Access = Access::AnyScope(&[SCOPE_SYNC, SCOPE_APP]);

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        while let Some(request) = read_frame(&mut reader).await? {
            let response = match self.handle(&peer, request).await {
                Ok(response) => response,
                Err(e) => SyncResponse::Error {
                    message: format!("{e:#}"),
                },
            };
            write_frame(&mut writer, &response).await?;
        }
        Ok(())
    }
}

impl DataSync {
    async fn handle(&self, peer: &Peer, request: SyncRequest) -> Result<SyncResponse> {
        Ok(match request {
            SyncRequest::Push {
                collection,
                records,
            } => {
                let is_app = check_collection(peer, &collection)?;
                let profile = peer.profile()?;
                if is_app {
                    let app_id = peer
                        .app_id
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("missing app_id"))?;
                    let mut incoming = 0u64;
                    for record in &records {
                        let size = record.payload.as_deref().map_or(0, str::len);
                        if size > MAX_APP_WIRE_RECORD_BYTES {
                            bail!("record exceeds {} byte limit", MAX_APP_WIRE_RECORD_BYTES);
                        }
                        incoming = incoming.saturating_add(size as u64);
                    }
                    if !records.iter().all(|r| r.deleted) {
                        let unique_ids: Vec<&str> = records
                            .iter()
                            .map(|r| r.id.as_str())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let used = self.db.app_storage_bytes(profile, app_id)?;
                        let replaced =
                            self.db
                                .existing_payload_bytes(profile, &collection, &unique_ids)?;
                        if used.saturating_sub(replaced).saturating_add(incoming)
                            > MAX_APP_TOTAL_BYTES
                        {
                            bail!("app storage quota exceeded");
                        }
                    }
                }
                self.db.push(profile, &collection, &peer.id, &records)?;
                SyncResponse::Pushed
            }
            SyncRequest::Pull { collection, since } => {
                check_collection(peer, &collection)?;
                let (records, cursor, more) =
                    self.db
                        .pull(peer.profile()?, &collection, since, PULL_LIMIT)?;
                SyncResponse::Records {
                    records,
                    cursor,
                    more,
                }
            }
            SyncRequest::Watch { since } => {
                let profile = peer.profile()?;
                let mut changes = self.db.subscribe();
                //other profiles wake it too
                let wait = async {
                    while self.db.latest(profile)? <= since {
                        changes.changed().await?;
                    }
                    anyhow::Ok(())
                };
                //a timeout answers anyway so the client loops
                if let Ok(result) = tokio::time::timeout(WATCH_TIMEOUT, wait).await {
                    result?;
                }
                SyncResponse::Changed {
                    cursor: self.db.latest(profile)?,
                }
            }
        })
    }
}

//returns true for isolated app collections
fn check_collection(peer: &Peer, collection: &str) -> Result<bool> {
    if SYNC_COLLECTIONS.contains(&collection) {
        if !peer.has_scope(SCOPE_SYNC) {
            bail!("missing sync scope for {collection}");
        }
        return Ok(false);
    }
    if peer.has_scope(SCOPE_APP)
        && peer
            .app_id
            .as_deref()
            .is_some_and(|app_id| is_app_collection(collection, app_id))
    {
        return Ok(true);
    }
    bail!("forbidden collection {collection}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use sampler_hub_proto::Record;

    fn test_db() -> Db {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).unwrap();
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("sampler-sync-test-{suffix}"));
        Db::open(&dir).unwrap()
    }

    fn peer(scopes: &[&str], app_id: Option<&str>) -> Peer {
        Peer {
            id: "dev1".into(),
            profile: Some("p1".into()),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            app_id: app_id.map(String::from),
        }
    }

    #[tokio::test]
    async fn app_scope_isolates_collections_and_enforces_limits() {
        let sync = DataSync {
            db: Arc::new(test_db()),
        };
        let app = peer(&[SCOPE_APP], Some("com.example.notes"));
        let res = sync
            .handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes:items".into(),
                    records: vec![Record {
                        id: "1".into(),
                        updated_at: 1,
                        deleted: false,
                        payload: Some("hello".into()),
                    }],
                },
            )
            .await
            .unwrap();
        assert!(matches!(res, SyncResponse::Pushed));

        assert!(
            sync.handle(
                &app,
                SyncRequest::Pull {
                    collection: "conversations".into(),
                    since: 0,
                },
            )
            .await
            .is_err()
        );
        assert!(
            sync.handle(
                &app,
                SyncRequest::Pull {
                    collection: "app:com.other.app".into(),
                    since: 0,
                },
            )
            .await
            .is_err()
        );
        let too_big = "x".repeat(MAX_APP_WIRE_RECORD_BYTES + 1);
        assert!(
            sync.handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes".into(),
                    records: vec![Record {
                        id: "big".into(),
                        updated_at: 2,
                        deleted: false,
                        payload: Some(too_big),
                    }],
                },
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn app_wire_record_limit_allows_base64_and_aead_overhead() {
        let sync = DataSync {
            db: Arc::new(test_db()),
        };
        let app = peer(&[SCOPE_APP], Some("com.example.notes"));
        let ok_payload = "x".repeat((MAX_APP_RECORD_BYTES * 4 / 3) + 100);
        let res = sync
            .handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes".into(),
                    records: vec![Record {
                        id: "1".into(),
                        updated_at: 1,
                        deleted: false,
                        payload: Some(ok_payload),
                    }],
                },
            )
            .await
            .unwrap();
        assert!(matches!(res, SyncResponse::Pushed));

        let too_big = "x".repeat(MAX_APP_WIRE_RECORD_BYTES + 1);
        assert!(
            sync.handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes".into(),
                    records: vec![Record {
                        id: "2".into(),
                        updated_at: 1,
                        deleted: false,
                        payload: Some(too_big),
                    }],
                },
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn app_quota_allows_in_place_updates_and_tombstones_near_limit() {
        let sync = DataSync {
            db: Arc::new(test_db()),
        };
        let app = peer(&[SCOPE_APP], Some("com.example.notes"));
        let chunk_size = 1_048_500usize;
        for i in 0..49 {
            sync.handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes".into(),
                    records: vec![Record {
                        id: format!("r{i}"),
                        updated_at: 1,
                        deleted: false,
                        payload: Some("a".repeat(chunk_size)),
                    }],
                },
            )
            .await
            .unwrap();
        }
        //fill right up near 50 mib
        let used = sync
            .db
            .app_storage_bytes("p1", "com.example.notes")
            .unwrap();
        let last_size = (MAX_APP_TOTAL_BYTES - used - 100) as usize;
        sync.handle(
            &app,
            SyncRequest::Push {
                collection: "app:com.example.notes".into(),
                records: vec![Record {
                    id: "r49".into(),
                    updated_at: 1,
                    deleted: false,
                    payload: Some("a".repeat(last_size)),
                }],
            },
        )
        .await
        .unwrap();

        //new record that exceeds remaining room fails
        assert!(
            sync.handle(
                &app,
                SyncRequest::Push {
                    collection: "app:com.example.notes".into(),
                    records: vec![Record {
                        id: "overflow".into(),
                        updated_at: 1,
                        deleted: false,
                        payload: Some("a".repeat(200)),
                    }],
                },
            )
            .await
            .is_err()
        );

        //updating an existing record with same size succeeds
        sync.handle(
            &app,
            SyncRequest::Push {
                collection: "app:com.example.notes".into(),
                records: vec![Record {
                    id: "r0".into(),
                    updated_at: 2,
                    deleted: false,
                    payload: Some("b".repeat(chunk_size)),
                }],
            },
        )
        .await
        .unwrap();

        //pushing a tombstone succeeds even at quota
        sync.handle(
            &app,
            SyncRequest::Push {
                collection: "app:com.example.notes".into(),
                records: vec![Record {
                    id: "r1".into(),
                    updated_at: 2,
                    deleted: true,
                    payload: Some("o1:sealed-tombstone".repeat(20)),
                }],
            },
        )
        .await
        .unwrap();
    }
}
