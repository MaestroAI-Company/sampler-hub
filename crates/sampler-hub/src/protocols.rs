//transport agnostic hub protocols

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::time::Duration;
use std::sync::Arc;

use anyhow::Result;
use anyhow::anyhow;
use sampler_hub_proto::{
    ALL_ALPNS, AdminRequest, AdminResponse, HubRequest, HubResponse, KIND_CLIENT, McpAction,
    PairRejection, PairRequest, PairResponse, PairV2Request, PairV2Response, PendingPairInfo,
    ProfileInfo, ProfileRole, SCOPE_ADMIN, SCOPE_APP, clean_device_name, read_frame, valid_app_id,
    valid_app_icon, write_frame,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, oneshot};
use tracing::{info, warn};

use crate::db::Db;
use crate::profiles::Links;
use crate::store::{Device, PAIRING_TTL, Store, allowed_scopes_for_kind, default_scopes, unix_now};

const MAX_DEVICE_NAME: usize = 64;
const MAX_PENDING_PAIRS: usize = 8;
const PENDING_PAIRS_FILE: &str = "pending_pairs.json";
const PAIR_DECISIONS_FILE: &str = "pair_decisions.json";

//proven by the transport
#[derive(Debug, Clone)]
pub struct Peer {
    pub id: String,
    //read again for every stream
    pub profile: Option<String>,
    pub scopes: Vec<String>,
    pub app_id: Option<String>,
}

impl Peer {
    fn short(&self) -> &str {
        &self.id[..self.id.len().min(10)]
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    //scoped protocols only admit bound devices
    pub fn profile(&self) -> anyhow::Result<&str> {
        self.profile
            .as_deref()
            .ok_or_else(|| anyhow!("this device has no profile"))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Access {
    //no device data so open
    Public,
    Paired,
    Scope(&'static str),
    AnyScope(&'static [&'static str]),
}

pub trait Protocol: Clone + Send + Sync + 'static {
    const ACCESS: Access;

    fn serve<R, W>(
        &self,
        peer: Peer,
        reader: R,
        writer: W,
    ) -> impl Future<Output = Result<()>> + Send
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send;
}

//checked again for every stream, a removed device stops at once
pub fn still_allowed(store: &Store, id: &str, access: Access) -> Result<Option<Peer>> {
    let device = store.device(id)?;
    let allowed = match (access, &device) {
        (Access::Public, _) => true,
        (_, None) => false,
        (Access::Paired, Some(_)) => true,
        (Access::Scope(scope), Some(device)) => {
            let profile = match &device.profile {
                Some(profile) => store.profile(profile)?,
                None => None,
            };
            //admin also needs an admin profile
            device.scopes.iter().any(|s| s == scope)
                && profile.is_some_and(|p| scope != SCOPE_ADMIN || p.role == ProfileRole::Admin)
        }
        (Access::AnyScope(scopes), Some(device)) => {
            let profile = match &device.profile {
                Some(profile) => store.profile(profile)?,
                None => None,
            };
            let matched = scopes.iter().any(|scope| {
                device.scopes.iter().any(|s| s == scope)
                    && (*scope != SCOPE_ADMIN
                        || profile.as_ref().is_some_and(|p| p.role == ProfileRole::Admin))
            });
            matched && profile.is_some()
        }
    };
    Ok(allowed.then(|| Peer {
        id: id.to_string(),
        profile: device.as_ref().and_then(|d| d.profile.clone()),
        scopes: device.as_ref().map(|d| d.scopes.clone()).unwrap_or_default(),
        app_id: device.and_then(|d| d.app_id),
    }))
}

//deny by default before any serve
pub fn admit(store: &Store, id: &str, access: Access) -> Result<Option<Peer>> {
    let peer = still_allowed(store, id, access)?;
    match &peer {
        Some(_) if store.device(id)?.is_some() => store.touch(id)?,
        Some(_) => {}
        None => warn!("refused {} on {access:?}", &id[..id.len().min(10)]),
    }
    Ok(peer)
}

//reachability check
#[derive(Debug, Clone)]
pub struct Ping;

impl Protocol for Ping {
    const ACCESS: Access = Access::Public;

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        info!("ping from {}", peer.short());
        tokio::io::copy(&mut reader, &mut writer).await?;
        Ok(())
    }
}

//allowlists devices with a valid secret
#[derive(Debug, Clone)]
pub struct Pair {
    pub store: Arc<Store>,
    pub name: Arc<crate::name::HubName>,
    pub links: Arc<Links>,
}

impl Protocol for Pair {
    const ACCESS: Access = Access::Public;

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let Some(request) = read_frame::<_, PairRequest>(&mut reader).await? else {
            return Ok(());
        };
        let kind: String = request.kind.chars().take(MAX_DEVICE_NAME).collect();
        let device = Device {
            id: peer.id.clone(),
            name: request.name.chars().take(MAX_DEVICE_NAME).collect(),
            scopes: default_scopes(&kind),
            kind,
            paired_at: unix_now(),
            //qr codes come from the hub owner
            paired_by: None,
            last_seen: Some(unix_now()),
            //only a hash fits
            machine: request
                .machine
                .filter(|tag| tag.len() == 64 && tag.bytes().all(|b| b.is_ascii_hexdigit())),
            profile: None,
            app_id: None,
            icon: None,
            custom_scopes: false,
        };
        let label = format!("{} ({})", device.name, peer.short());
        let name = device.name.clone();
        let response = match self.store.finish_pairing(&request.secret, device)? {
            Ok(link) => {
                if let Some(link) = link {
                    //names the approver instead of the link
                    if let Some(approver) = self.links.attach(&link, &peer.id, &name) {
                        self.store.set_paired_by(&peer.id, &approver)?;
                    }
                }
                info!("paired {label}");
                PairResponse::Paired {
                    hub_name: self.name.get(),
                }
            }
            Err(reason) => {
                warn!("refused pairing from {label}: {reason:?}");
                PairResponse::Rejected { reason }
            }
        };
        write_frame(&mut writer, &response).await
    }
}

#[derive(Debug, Clone)]
pub struct PairApproval {
    pub scopes: Vec<String>,
    pub profile: Option<String>,
    pub approved_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairDecision {
    pub id: String,
    //none denies the request
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

struct PendingPairEntry {
    info: PendingPairInfo,
    answer: oneshot::Sender<Option<PairApproval>>,
}

//shared between admin protocol and cli approval
pub struct PendingPairs {
    data_dir: std::path::PathBuf,
    entries: std::sync::Mutex<VecDeque<PendingPairEntry>>,
    changed: Notify,
}

impl std::fmt::Debug for PendingPairs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingPairs")
    }
}

impl PendingPairs {
    pub fn new(data_dir: std::path::PathBuf) -> Self {
        Self {
            data_dir,
            entries: Default::default(),
            changed: Notify::new(),
        }
    }

    pub fn first_pending(&self) -> Option<PendingPairInfo> {
        self.entries
            .lock()
            .unwrap()
            .front()
            .map(|e| e.info.clone())
    }

    pub async fn wait_next(&self, timeout: Duration) -> Option<PendingPairInfo> {
        if let Some(info) = self.first_pending() {
            return Some(info);
        }
        let notified = self.changed.notified();
        let _ = tokio::time::timeout(timeout, notified).await;
        self.first_pending()
    }

    pub fn resolve(&self, id: &str, approval: Option<PairApproval>) -> bool {
        let entry = {
            let mut entries = self.entries.lock().unwrap();
            entries
                .iter()
                .position(|e| e.info.id == id)
                .and_then(|pos| entries.remove(pos))
        };
        self.flush_file();
        match entry {
            Some(entry) => {
                let _ = entry.answer.send(approval);
                self.changed.notify_waiters();
                true
            }
            None => false,
        }
    }

    fn insert(&self, info: PendingPairInfo) -> Option<oneshot::Receiver<Option<PairApproval>>> {
        let (tx, rx) = oneshot::channel();
        {
            let mut entries = self.entries.lock().unwrap();
            entries.retain(|e| e.info.id != info.id);
            if entries.len() >= MAX_PENDING_PAIRS {
                return None;
            }
            entries.push_back(PendingPairEntry { info, answer: tx });
        }
        self.flush_file();
        self.changed.notify_waiters();
        Some(rx)
    }

    fn remove_silent(&self, id: &str) {
        self.entries.lock().unwrap().retain(|e| e.info.id != id);
        self.flush_file();
        self.changed.notify_waiters();
    }

    fn flush_file(&self) {
        let list: Vec<PendingPairInfo> = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.info.clone())
            .collect();
        let path = self.data_dir.join(PENDING_PAIRS_FILE);
        if list.is_empty() {
            let _ = std::fs::remove_file(path);
            return;
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&list) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }

    //reads decision written by sampler-hub pair cli
    fn take_cli_decision(&self, id: &str) -> Option<Option<PairApproval>> {
        let path = self.data_dir.join(PAIR_DECISIONS_FILE);
        let bytes = std::fs::read(&path).ok()?;
        let mut decisions: Vec<PairDecision> = serde_json::from_slice(&bytes).ok()?;
        let pos = decisions.iter().position(|d| d.id == id)?;
        let decision = decisions.remove(pos);
        if decisions.is_empty() {
            let _ = std::fs::remove_file(&path);
        } else if let Ok(data) = serde_json::to_vec_pretty(&decisions) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, data).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
        Some(decision.scopes.map(|scopes| PairApproval {
            scopes,
            profile: decision.profile,
            approved_by: None,
        }))
    }
}

pub fn read_pending_pairs_file(data_dir: &std::path::Path) -> Vec<PendingPairInfo> {
    let path = data_dir.join(PENDING_PAIRS_FILE);
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn write_pair_decision_file(data_dir: &std::path::Path, decision: PairDecision) -> Result<()> {
    let path = data_dir.join(PAIR_DECISIONS_FILE);
    let mut decisions: Vec<PairDecision> = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    decisions.retain(|d| d.id != decision.id);
    decisions.push(decision);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&decisions)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

//keeps requested scopes inside the kind ceiling
fn filter_requested_scopes(kind: &str, requested: &[String]) -> Vec<String> {
    let allowed = allowed_scopes_for_kind(kind);
    let mut out = Vec::new();
    for scope in requested {
        if allowed.contains(&scope.as_str()) && !out.contains(scope) {
            out.push(scope.clone());
        }
    }
    out
}

//pairing with explicit requested scopes and approval
#[derive(Debug, Clone)]
pub struct PairV2 {
    pub store: Arc<Store>,
    pub name: Arc<crate::name::HubName>,
    pub links: Arc<Links>,
    pub pending: Arc<PendingPairs>,
}

impl Protocol for PairV2 {
    const ACCESS: Access = Access::Public;

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let Some(request) = read_frame::<_, PairV2Request>(&mut reader).await? else {
            return Ok(());
        };
        if let Err(reason) = self.store.validate_pairing_secret(&request.secret)? {
            return write_frame(&mut writer, &PairV2Response::Rejected { reason }).await;
        }
        let kind: String = {
            let trimmed = request.kind.trim();
            if trimmed.is_empty() {
                KIND_CLIENT.into()
            } else {
                trimmed.chars().take(MAX_DEVICE_NAME).collect()
            }
        };
        let requested = filter_requested_scopes(&kind, &request.scopes);
        let app_id = request.app_id.filter(|s| !s.is_empty());
        if requested.iter().any(|s| s == SCOPE_APP)
            && !app_id.as_deref().is_some_and(valid_app_id)
        {
            return write_frame(
                &mut writer,
                &PairV2Response::Rejected {
                    reason: PairRejection::InvalidScope,
                },
            )
            .await;
        }
        let device_name: String = request.name.chars().take(MAX_DEVICE_NAME).collect();
        let icon = request.icon.filter(|s| valid_app_icon(s));
        let req_id = peer.id.clone();
        let info = PendingPairInfo {
            id: req_id.clone(),
            name: device_name.clone(),
            kind: kind.clone(),
            app_id: app_id.clone(),
            scopes: requested.clone(),
            icon: icon.clone(),
        };
        let Some(mut rx) = self.pending.insert(info) else {
            return write_frame(
                &mut writer,
                &PairV2Response::Rejected {
                    reason: PairRejection::Denied,
                },
            )
            .await;
        };
        let deadline = tokio::time::Instant::now() + PAIRING_TTL;
        let decision = loop {
            if let Some(cli) = self.pending.take_cli_decision(&req_id) {
                self.pending.remove_silent(&req_id);
                break Some(cli);
            }
            tokio::select! {
                res = &mut rx => break res.ok(),
                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                    if tokio::time::Instant::now() >= deadline {
                        self.pending.remove_silent(&req_id);
                        break None;
                    }
                }
            }
        };
        let response = match decision {
            None => PairV2Response::Rejected {
                reason: PairRejection::Expired,
            },
            Some(None) => PairV2Response::Rejected {
                reason: PairRejection::Denied,
            },
            Some(Some(approval)) => {
                //approver can only narrow requested scopes
                let granted: Vec<String> = requested
                    .into_iter()
                    .filter(|s| approval.scopes.contains(s))
                    .collect();
                let device = Device {
                    id: peer.id.clone(),
                    name: device_name.clone(),
                    kind,
                    scopes: granted.clone(),
                    paired_at: unix_now(),
                    paired_by: approval.approved_by,
                    last_seen: Some(unix_now()),
                    machine: request
                        .machine
                        .filter(|tag| tag.len() == 64 && tag.bytes().all(|b| b.is_ascii_hexdigit())),
                    profile: approval.profile,
                    app_id,
                    icon,
                    custom_scopes: true,
                };
                let label = format!("{} ({})", device.name, peer.short());
                match self.store.finish_pairing(&request.secret, device)? {
                    Ok(link) => {
                        if let Some(link) = link
                            && let Some(approver) = self.links.attach(&link, &peer.id, &device_name)
                        {
                            self.store.set_paired_by(&peer.id, &approver)?;
                        }
                        info!("paired v2 {label} scopes={}", granted.join(","));
                        PairV2Response::Paired {
                            hub_name: self.name.get(),
                            scopes: granted,
                        }
                    }
                    Err(reason) => {
                        warn!("refused pair v2 from {label}: {reason:?}");
                        PairV2Response::Rejected { reason }
                    }
                }
            }
        };
        write_frame(&mut writer, &response).await
    }
}

//requests open to any paired device
#[derive(Debug, Clone)]
pub struct Session {
    pub store: Arc<Store>,
    pub name: Arc<crate::name::HubName>,
    pub latest: tokio::sync::watch::Receiver<Option<String>>,
    pub usage: Arc<crate::usage::Usage>,
    //every device shows the model options
    pub settings: Arc<crate::settings::Settings>,
    //devices refresh the relays they kept
    pub relays: Arc<[String]>,
}

impl Protocol for Session {
    const ACCESS: Access = Access::Paired;

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        while let Some(request) = read_frame(&mut reader).await? {
            let response = match request {
                HubRequest::Hello => {
                    //performance stays with admins
                    let usage = self.is_admin(&peer)?.then(|| {
                        let load = self.usage.hub();
                        sampler_hub_proto::HubUsage {
                            cpu: load.cpu,
                            memory: load.memory,
                        }
                    });
                    HubResponse::Hello {
                        name: self.name.get(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        update: self.latest.borrow().clone(),
                        usage,
                        model_options: Some(self.settings.get().model_options()),
                        relays: Some(self.relays.to_vec()),
                        protocols: ALL_ALPNS.iter().map(|s| (*s).to_string()).collect(),
                    }
                }
                HubRequest::Devices => HubResponse::Devices {
                    devices: self.visible_devices(&peer)?,
                },
                HubRequest::Rename { name } => match clean_device_name(&name) {
                    Some(name) => {
                        self.store.rename_device(&peer.id, &name)?;
                        HubResponse::Renamed
                    }
                    None => HubResponse::Error {
                        message: "a device needs a name".into(),
                    },
                },
                HubRequest::Unpair => {
                    self.store.remove_device(&peer.id)?;
                    info!("{} unpaired itself", peer.short());
                    write_frame(&mut writer, &HubResponse::Unpaired).await?;
                    return Ok(());
                }
            };
            write_frame(&mut writer, &response).await?;
        }
        Ok(())
    }
}

impl Session {
    //admins see all devices
    fn is_admin(&self, peer: &Peer) -> Result<bool> {
        Ok(match &peer.profile {
            Some(profile) => self
                .store
                .profile(profile)?
                .is_some_and(|p| p.role == ProfileRole::Admin),
            None => false,
        })
    }

    fn visible_devices(&self, peer: &Peer) -> Result<Vec<Device>> {
        let devices = self.store.devices()?;
        let admin = self.is_admin(peer)?;
        Ok(devices
            .into_iter()
            .filter(|device| {
                admin
                    || device.id == peer.id
                    || (peer.profile.is_some() && device.profile == peer.profile)
            })
            .collect())
    }
}

#[derive(Clone)]
pub struct Admin {
    pub store: Arc<Store>,
    pub db: Arc<Db>,
    pub mcp: Arc<crate::mcp::Mcp>,
    pub data_dir: std::path::PathBuf,
    //the open invite of each admin
    pub invites: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<bool>>>>>,
    pub pending_pairs: Arc<PendingPairs>,
    pub settings: Arc<crate::settings::Settings>,
    pub name: Arc<crate::name::HubName>,
    pub http: reqwest::Client,
    pub latest: tokio::sync::watch::Receiver<Option<String>>,
}

impl std::fmt::Debug for Admin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admin")
    }
}

impl Protocol for Admin {
    const ACCESS: Access = Access::Scope(SCOPE_ADMIN);

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        while let Some(request) = read_frame(&mut reader).await? {
            let response = match request {
                AdminRequest::Invite => match crate::invite::open(&self.data_dir).await {
                    Ok(invite) => {
                        info!("{} opened a pairing code", peer.short());
                        let (used, watching) = tokio::sync::watch::channel(None);
                        let done = invite.done;
                        tokio::spawn(async move {
                            let _ = used.send(Some(done.await.unwrap_or(false)));
                        });
                        self.invites.lock().unwrap().insert(peer.id.clone(), watching);
                        AdminResponse::Invite {
                            code: invite.code,
                            link: invite.link.to_string(),
                        }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::InviteWatch => {
                    let watching = self.invites.lock().unwrap().get(&peer.id).cloned();
                    match watching {
                        None => AdminResponse::Error {
                            message: "no invite in progress".into(),
                        },
                        Some(mut watching) => {
                            let wait = watching.wait_for(|used| used.is_some());
                            match tokio::time::timeout(Duration::from_secs(15), wait).await {
                                Err(_) => AdminResponse::Waiting,
                                Ok(Ok(used)) if *used == Some(true) => AdminResponse::InviteUsed,
                                _ => AdminResponse::Error {
                                    message: "the pairing code expired".into(),
                                },
                            }
                        }
                    }
                }
                AdminRequest::Settings => AdminResponse::Settings {
                    settings: self.settings.get(),
                },
                AdminRequest::Update => match self.update().await {
                    Ok(version) => {
                        info!("{} asked for sampler hub {version}", peer.short());
                        write_frame(&mut writer, &AdminResponse::Updating { version }).await?;
                        restart_soon();
                        return Ok(());
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::CheckUpdate => match crate::update::newer_release(&self.http).await {
                    Ok(version) => AdminResponse::UpdateChecked { version },
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::RenameDevice { id, name } => match clean_device_name(&name) {
                    Some(name) if self.store.rename_device(&id, &name)? => {
                        info!("{} renamed a device to {name}", peer.short());
                        AdminResponse::Devices {
                            devices: self.store.devices()?,
                        }
                    }
                    Some(_) => AdminResponse::Error {
                        message: "no such device".into(),
                    },
                    None => AdminResponse::Error {
                        message: "a device needs a name".into(),
                    },
                },
                AdminRequest::RenameHub { name } => {
                    let name = self.name.set(&name)?;
                    info!("{} renamed the hub to {name}", peer.short());
                    AdminResponse::HubRenamed { name }
                }
                AdminRequest::RemoveDevice { id } => {
                    if self.store.remove_device(&id)? {
                        info!(
                            "{} removed device {}",
                            peer.short(),
                            &id[..id.len().min(10)]
                        );
                    }
                    AdminResponse::Devices {
                        devices: self.store.devices()?,
                    }
                }
                AdminRequest::RemoveProfile { id } => match self.remove_profile(&id).await {
                    Ok(profiles) => {
                        info!(
                            "{} removed profile {}",
                            peer.short(),
                            &id[..id.len().min(10)]
                        );
                        AdminResponse::Profiles { profiles }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::SetRole { id, role } => match self.set_role(&id, role) {
                    Ok(profiles) => AdminResponse::Profiles { profiles },
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::McpServers => AdminResponse::McpServers {
                    servers: self.mcp.overview(),
                },
                AdminRequest::ManageMcp { id, action } => {
                    match self.manage_mcp(peer.profile()?, &id, action).await {
                        Ok(()) => {
                            info!("{} {action:?} mcp server {id}", peer.short());
                            AdminResponse::McpServers {
                                servers: self.mcp.overview(),
                            }
                        }
                        Err(e) => AdminResponse::Error {
                            message: format!("{e:#}"),
                        },
                    }
                }
                AdminRequest::SetSettings { settings } => match self.settings.set(settings) {
                    Ok(()) => {
                        info!("{} changed the hub settings", peer.short());
                        AdminResponse::Settings { settings }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::PairWatch => {
                    match self.pending_pairs.wait_next(Duration::from_secs(15)).await {
                        Some(request) => AdminResponse::PairPending { request },
                        None => AdminResponse::Waiting,
                    }
                }
                AdminRequest::PairApprove { id, scopes } => {
                    let approval = PairApproval {
                        scopes,
                        profile: peer.profile.clone(),
                        approved_by: Some(peer.id.clone()),
                    };
                    if self.pending_pairs.resolve(&id, Some(approval)) {
                        AdminResponse::PairResolved
                    } else {
                        AdminResponse::Error {
                            message: "no pending pairing request".into(),
                        }
                    }
                }
                AdminRequest::PairDeny { id } => {
                    if self.pending_pairs.resolve(&id, None) {
                        AdminResponse::PairResolved
                    } else {
                        AdminResponse::Error {
                            message: "no pending pairing request".into(),
                        }
                    }
                }
            };
            write_frame(&mut writer, &response).await?;
        }
        Ok(())
    }
}

impl Session {
    //admins see all devices
    fn is_admin(&self, peer: &Peer) -> Result<bool> {
        Ok(match &peer.profile {
            Some(profile) => self
                .store
                .profile(profile)?
                .is_some_and(|p| p.role == ProfileRole::Admin),
            None => false,
        })
    }

    fn visible_devices(&self, peer: &Peer) -> Result<Vec<Device>> {
        let devices = self.store.devices()?;
        let admin = self.is_admin(peer)?;
        Ok(devices
            .into_iter()
            .filter(|device| {
                admin
                    || device.id == peer.id
                    || (peer.profile.is_some() && device.profile == peer.profile)
            })
            .collect())
    }
}

#[derive(Clone)]
pub struct Admin {
    pub store: Arc<Store>,
    pub db: Arc<Db>,
    pub mcp: Arc<crate::mcp::Mcp>,
    pub data_dir: std::path::PathBuf,
    //the open invite of each admin
    pub invites: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<Option<bool>>>>>,
    pub pending_pairs: Arc<PendingPairs>,
    pub settings: Arc<crate::settings::Settings>,
    pub name: Arc<crate::name::HubName>,
    pub http: reqwest::Client,
    pub latest: tokio::sync::watch::Receiver<Option<String>>,
}

impl std::fmt::Debug for Admin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admin")
    }
}

impl Protocol for Admin {
    const ACCESS: Access = Access::Scope(SCOPE_ADMIN);

    async fn serve<R, W>(&self, peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        while let Some(request) = read_frame(&mut reader).await? {
            let response = match request {
                AdminRequest::Invite => match crate::invite::open(&self.data_dir).await {
                    Ok(invite) => {
                        info!("{} opened a pairing code", peer.short());
                        let (used, watching) = tokio::sync::watch::channel(None);
                        let done = invite.done;
                        tokio::spawn(async move {
                            let _ = used.send(Some(done.await.unwrap_or(false)));
                        });
                        self.invites.lock().unwrap().insert(peer.id.clone(), watching);
                        AdminResponse::Invite {
                            code: invite.code,
                            link: invite.link.to_string(),
                        }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::InviteWatch => {
                    let watching = self.invites.lock().unwrap().get(&peer.id).cloned();
                    match watching {
                        None => AdminResponse::Error {
                            message: "no invite in progress".into(),
                        },
                        Some(mut watching) => {
                            let wait = watching.wait_for(|used| used.is_some());
                            match tokio::time::timeout(Duration::from_secs(15), wait).await {
                                Err(_) => AdminResponse::Waiting,
                                Ok(Ok(used)) if *used == Some(true) => AdminResponse::InviteUsed,
                                _ => AdminResponse::Error {
                                    message: "the pairing code expired".into(),
                                },
                            }
                        }
                    }
                }
                AdminRequest::Settings => AdminResponse::Settings {
                    settings: self.settings.get(),
                },
                AdminRequest::Update => match self.update().await {
                    Ok(version) => {
                        info!("{} asked for sampler hub {version}", peer.short());
                        write_frame(&mut writer, &AdminResponse::Updating { version }).await?;
                        restart_soon();
                        return Ok(());
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::CheckUpdate => match crate::update::newer_release(&self.http).await {
                    Ok(version) => AdminResponse::UpdateChecked { version },
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::RenameDevice { id, name } => match clean_device_name(&name) {
                    Some(name) if self.store.rename_device(&id, &name)? => {
                        info!("{} renamed a device to {name}", peer.short());
                        AdminResponse::Devices {
                            devices: self.store.devices()?,
                        }
                    }
                    Some(_) => AdminResponse::Error {
                        message: "no such device".into(),
                    },
                    None => AdminResponse::Error {
                        message: "a device needs a name".into(),
                    },
                },
                AdminRequest::RenameHub { name } => {
                    let name = self.name.set(&name)?;
                    info!("{} renamed the hub to {name}", peer.short());
                    AdminResponse::HubRenamed { name }
                }
                AdminRequest::RemoveDevice { id } => {
                    if self.store.remove_device(&id)? {
                        info!(
                            "{} removed device {}",
                            peer.short(),
                            &id[..id.len().min(10)]
                        );
                    }
                    AdminResponse::Devices {
                        devices: self.store.devices()?,
                    }
                }
                AdminRequest::RemoveProfile { id } => match self.remove_profile(&id).await {
                    Ok(profiles) => {
                        info!(
                            "{} removed profile {}",
                            peer.short(),
                            &id[..id.len().min(10)]
                        );
                        AdminResponse::Profiles { profiles }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::SetRole { id, role } => match self.set_role(&id, role) {
                    Ok(profiles) => AdminResponse::Profiles { profiles },
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::McpServers => AdminResponse::McpServers {
                    servers: self.mcp.overview(),
                },
                AdminRequest::ManageMcp { id, action } => {
                    match self.manage_mcp(peer.profile()?, &id, action).await {
                        Ok(()) => {
                            info!("{} {action:?} mcp server {id}", peer.short());
                            AdminResponse::McpServers {
                                servers: self.mcp.overview(),
                            }
                        }
                        Err(e) => AdminResponse::Error {
                            message: format!("{e:#}"),
                        },
                    }
                }
                AdminRequest::SetSettings { settings } => match self.settings.set(settings) {
                    Ok(()) => {
                        info!("{} changed the hub settings", peer.short());
                        AdminResponse::Settings { settings }
                    }
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
                AdminRequest::PairWatch => {
                    match self.pending_pairs.wait_next(Duration::from_secs(15)).await {
                        Some(request) => AdminResponse::PairPending { request },
                        None => AdminResponse::Waiting,
                    }
                }
                AdminRequest::PairApprove { id, scopes } => {
                    let approval = PairApproval {
                        scopes,
                        profile: peer.profile.clone(),
                        approved_by: Some(peer.id.clone()),
                    };
                    if self.pending_pairs.resolve(&id, Some(approval)) {
                        AdminResponse::PairResolved
                    } else {
                        AdminResponse::Error {
                            message: "no pending pairing request".into(),
                        }
                    }
                }
                AdminRequest::PairDeny { id } => {
                    if self.pending_pairs.resolve(&id, None) {
                        AdminResponse::PairResolved
                    } else {
                        AdminResponse::Error {
                            message: "no pending pairing request".into(),
                        }
                    }
                }
                AdminRequest::AuthorizeDevice {
                    id,
                    name,
                    kind,
                    app_id,
                    scopes,
                    icon,
                } => match self.authorize_device(&peer, id, name, kind, app_id, scopes, icon) {
                    Ok(granted) => AdminResponse::DeviceAuthorized { scopes: granted },
                    Err(e) => AdminResponse::Error {
                        message: format!("{e:#}"),
                    },
                },
            };
            write_frame(&mut writer, &response).await?;
        }
        Ok(())
    }
}

impl Admin {
    //acts as the owner, servers from before profiles belong to admins
    async fn manage_mcp(&self, admin: &str, id: &str, action: McpAction) -> Result<()> {
        let owner = self.mcp.owner_of(id)?.unwrap_or_else(|| admin.to_string());
        match action {
            McpAction::Start => self.mcp.enable(&owner, id, true),
            McpAction::Stop => self.mcp.enable(&owner, id, false),
            McpAction::Restart => self.mcp.restart(&owner, id),
            McpAction::Remove => self.mcp.remove(&owner, id).await,
        }
    }

    async fn remove_profile(&self, id: &str) -> Result<Vec<ProfileInfo>> {
        let profiles = self.store.profiles()?;
        let left: Vec<_> = profiles.iter().filter(|p| p.id != id).cloned().collect();
        if left.len() == profiles.len() {
            anyhow::bail!("no such profile");
        }
        ensure_admin(&left)?;
        //data first so nothing stays orphaned
        self.mcp.remove_owned(id).await;
        self.db.remove_profile(id)?;
        self.store.remove_profile(id)?;
        self.store.profiles()
    }

    fn set_role(&self, id: &str, role: ProfileRole) -> Result<Vec<ProfileInfo>> {
        let mut profiles = self.store.profiles()?;
        let profile = profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| anyhow!("no such profile"))?;
        profile.role = role;
        ensure_admin(&profiles)?;
        self.store.set_role(id, role)?;
        self.store.profiles()
    }

    async fn update(&self) -> Result<String> {
        //the guard must not live across an await
        let known = self.latest.borrow().clone();
        let version = match known {
            Some(version) => version,
            None => crate::update::newer_release(&self.http)
                .await?
                .ok_or_else(|| anyhow::anyhow!("this hub is up to date"))?,
        };
        crate::update::apply(&self.http, &version).await?;
        Ok(version)
    }
}

//someone must keep managing the hub
fn ensure_admin(profiles: &[ProfileInfo]) -> Result<()> {
    if !profiles.is_empty() && !profiles.iter().any(|p| p.role == ProfileRole::Admin) {
        anyhow::bail!("the hub needs at least one admin profile");
    }
    Ok(())
}

//windows installers restart the hub themselves
fn restart_soon() {
    #[cfg(not(windows))]
    tokio::spawn(async {
        //lets the answer reach the device
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if let Err(e) = crate::update::restart() {
            warn!("restart after update failed: {e:#}");
        }
    });
}

#[cfg(test)]
mod tests {
    use sampler_hub_proto::{KIND_PHONE, KIND_WEB, SCOPE_MCP, SCOPE_SYNC};

    use super::*;

    fn temp_store() -> Store {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).unwrap();
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Store::new(&std::env::temp_dir().join(format!("sampler-hub-admit-{suffix}")))
    }

    fn add_device(store: &Store, id: &str, kind: &str) {
        let secret = store.start_pairing().unwrap();
        let device = Device {
            id: id.into(),
            name: "device".into(),
            kind: kind.into(),
            scopes: default_scopes(kind),
            paired_at: 0,
            paired_by: None,
            last_seen: None,
            machine: None,
            profile: None,
            app_id: None,
            icon: None,
            custom_scopes: false,
        };
        store.finish_pairing(&secret, device).unwrap().unwrap();
    }

    fn allowed(store: &Store, id: &str, access: Access) -> bool {
        admit(store, id, access).unwrap().is_some()
    }

    #[test]
    fn denies_by_default() {
        let store = temp_store();
        add_device(&store, "known", "speaker");
        let owner = store.create_profile("owner").unwrap();
        store.bind_device("known", &owner.id).unwrap();
        assert!(allowed(&store, "unknown", Access::Public));
        assert!(!allowed(&store, "unknown", Access::Paired));
        assert!(!allowed(&store, "unknown", Access::Scope(SCOPE_SYNC)));
        assert!(allowed(&store, "known", Access::Paired));
        //unknown kinds get no scope
        assert!(!allowed(&store, "known", Access::Scope(SCOPE_ADMIN)));
    }

    #[test]
    fn unbound_devices_reach_no_scope() {
        let store = temp_store();
        add_device(&store, "phone", KIND_PHONE);
        assert!(allowed(&store, "phone", Access::Paired));
        assert!(!allowed(&store, "phone", Access::Scope(SCOPE_SYNC)));
        assert!(!allowed(&store, "phone", Access::Scope(SCOPE_ADMIN)));
        let owner = store.create_profile("owner").unwrap();
        store.bind_device("phone", &owner.id).unwrap();
        let peer = admit(&store, "phone", Access::Scope(SCOPE_SYNC)).unwrap();
        assert_eq!(peer.unwrap().profile, Some(owner.id));
        assert!(store.device("phone").unwrap().unwrap().last_seen.is_some());
    }

    #[test]
    fn admin_needs_an_admin_profile() {
        let store = temp_store();
        let owner = store.create_profile("owner").unwrap();
        let flatmate = store.create_profile("flatmate").unwrap();
        for (id, kind, profile) in [
            ("owner phone", KIND_PHONE, &owner),
            ("flatmate phone", KIND_PHONE, &flatmate),
            ("owner browser", KIND_WEB, &owner),
            ("flatmate browser", KIND_WEB, &flatmate),
        ] {
            add_device(&store, id, kind);
            store.bind_device(id, &profile.id).unwrap();
        }
        assert!(allowed(&store, "owner phone", Access::Scope(SCOPE_ADMIN)));
        //a member phone syncs but never manages
        assert!(allowed(&store, "flatmate phone", Access::Scope(SCOPE_SYNC)));
        assert!(!allowed(
            &store,
            "flatmate phone",
            Access::Scope(SCOPE_ADMIN)
        ));
        //an admin browser manages the hub, never its mcp servers
        assert!(allowed(&store, "owner browser", Access::Scope(SCOPE_ADMIN)));
        assert!(!allowed(&store, "owner browser", Access::Scope(SCOPE_MCP)));
        assert!(!allowed(
            &store,
            "flatmate browser",
            Access::Scope(SCOPE_ADMIN)
        ));
        store.set_role(&flatmate.id, ProfileRole::Admin).unwrap();
        assert!(allowed(
            &store,
            "flatmate phone",
            Access::Scope(SCOPE_ADMIN)
        ));
    }

    #[test]
    fn members_list_their_own_devices() {
        let store = Arc::new(temp_store());
        let owner = store.create_profile("owner").unwrap();
        let flatmate = store.create_profile("flatmate").unwrap();
        for (id, profile) in [("a", Some(&owner)), ("b", Some(&flatmate)), ("c", None)] {
            add_device(&store, id, KIND_PHONE);
            if let Some(profile) = profile {
                store.bind_device(id, &profile.id).unwrap();
            }
        }
        let session = Session {
            store: store.clone(),
            name: Arc::new(crate::name::HubName::load(
                &std::env::temp_dir().join("sampler-hub-no-name"),
                None,
            )),
            latest: tokio::sync::watch::channel(None).1,
            usage: Default::default(),
            //no file, the defaults
            settings: Arc::new(
                crate::settings::Settings::load(
                    &std::env::temp_dir().join("sampler-hub-no-settings"),
                )
                .unwrap(),
            ),
            relays: Arc::new([]),
        };
        let ids = |id: &str| -> Vec<String> {
            let peer = still_allowed(&store, id, Access::Paired).unwrap().unwrap();
            let mut ids: Vec<_> = session
                .visible_devices(&peer)
                .unwrap()
                .into_iter()
                .map(|d| d.id)
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(ids("a"), ["a", "b", "c"]);
        assert_eq!(ids("b"), ["b"]);
        assert_eq!(ids("c"), ["c"]);
    }

    #[test]
    fn filter_scopes_blocks_admin_for_clients() {
        let filtered = filter_requested_scopes(
            KIND_CLIENT,
            &[
                "providers".into(),
                "admin".into(),
                "app".into(),
                "providers".into(),
            ],
        );
        assert_eq!(filtered, vec!["providers", "app"]);
    }

    #[tokio::test]
    async fn pair_v2_narrows_or_denies_scopes() {
        let dir = std::env::temp_dir().join(format!(
            "sampler-hub-pairv2-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Arc::new(Store::new(&dir));
        let secret = store.start_pairing().unwrap();
        let name = Arc::new(crate::name::HubName::load(&dir, Some("test".into())));
        let pending = Arc::new(PendingPairs::new(dir.clone()));
        let pair = PairV2 {
            store: store.clone(),
            name,
            links: Arc::new(Links::default()),
            pending: pending.clone(),
        };
        let req = PairV2Request {
            secret,
            name: "Notes".into(),
            kind: KIND_CLIENT.into(),
            machine: None,
            app_id: Some("com.example.notes".into()),
            scopes: vec!["providers".into(), "app".into(), "admin".into()],
            icon: None,
        };
        let (mut cw, mut sr) = tokio::io::duplex(4096);
        let (mut sw, mut cr) = tokio::io::duplex(4096);
        let peer = Peer {
            id: "client-1".into(),
            profile: None,
            scopes: Vec::new(),
            app_id: None,
        };
        let serve = tokio::spawn(async move { pair.serve(peer, &mut sr, &mut sw).await });
        write_frame(&mut cw, &req).await.unwrap();
        let info = pending.wait_next(Duration::from_secs(2)).await.unwrap();
        assert_eq!(info.scopes, vec!["providers", "app"]);
        //attempting escalation to admin fails cleanly
        assert!(pending.resolve(
            &info.id,
            Some(PairApproval {
                scopes: vec!["providers".into(), "admin".into()],
                profile: Some("p1".into()),
                approved_by: Some("admin-1".into()),
            }),
        ));
        let resp: PairV2Response = read_frame(&mut cr).await.unwrap().unwrap();
        serve.await.unwrap().unwrap();
        match resp {
            PairV2Response::Paired { scopes, .. } => assert_eq!(scopes, vec!["providers"]),
            _ => panic!("expected paired"),
        }
        let saved = store.device("client-1").unwrap().unwrap();
        assert!(saved.custom_scopes);
        assert_eq!(saved.scopes, vec!["providers"]);
        assert_eq!(saved.profile.as_deref(), Some("p1"));
        assert_eq!(saved.paired_by.as_deref(), Some("admin-1"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pending_pairs_enforces_cap_and_allows_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "sampler-hub-pending-cap-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pending = PendingPairs::new(dir.clone());
        let make = |id: &str| PendingPairInfo {
            id: id.into(),
            name: format!("dev-{id}"),
            kind: KIND_CLIENT.into(),
            app_id: None,
            scopes: vec!["providers".into()],
            icon: None,
        };
        for i in 0..MAX_PENDING_PAIRS {
            assert!(pending.insert(make(&format!("id-{i}"))).is_some());
        }
        //ninth distinct entry is rejected
        assert!(pending.insert(make("id-overflow")).is_none());
        //replacing an existing entry still succeeds
        let mut updated = make("id-0");
        updated.name = "updated".into();
        assert!(pending.insert(updated).is_some());
        assert_eq!(pending.first_pending().unwrap().id, "id-1");
        let _ = std::fs::remove_dir_all(dir);
    }

}
