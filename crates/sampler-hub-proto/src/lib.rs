pub mod invite;

use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointAddr, EndpointId, RelayUrl};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

pub const PING_ALPN: &[u8] = b"sampler/ping/0";
pub const PAIR_ALPN: &[u8] = b"sampler/pair/1";
pub const PAIR_V2_ALPN: &[u8] = b"sampler/pair/2";
pub const HUB_ALPN: &[u8] = b"sampler/hub/1";
pub const ADMIN_ALPN: &[u8] = b"sampler/admin/1";
pub const SECRETS_ALPN: &[u8] = b"sampler/secrets/2";
pub const PROVIDERS_ALPN: &[u8] = b"sampler/providers/1";
pub const SYNC_ALPN: &[u8] = b"sampler/sync/2";
pub const MODELS_ALPN: &[u8] = b"sampler/models/1";
pub const MCP_ALPN: &[u8] = b"sampler/mcp/1";
//recent hub lines, admins only
pub const LOGS_ALPN: &[u8] = b"sampler/logs/1";
pub const PROFILES_ALPN: &[u8] = b"sampler/profiles/1";
//unpaired devices sign into a profile
pub const LOGIN_ALPN: &[u8] = b"sampler/login/1";

pub const ALL_ALPNS: &[&str] = &[
    "sampler/ping/0",
    "sampler/pair/1",
    "sampler/pair/2",
    "sampler/hub/1",
    "sampler/admin/1",
    "sampler/secrets/2",
    "sampler/providers/1",
    "sampler/sync/2",
    "sampler/models/1",
    "sampler/mcp/1",
    "sampler/logs/1",
    "sampler/profiles/1",
    "sampler/login/1",
];

//provider configs with their keys and tokens
pub const COLLECTION_PROVIDERS: &str = "providers";
pub const SECRET_COLLECTIONS: [&str; 1] = [COLLECTION_PROVIDERS];
//everyday data under the sync scope
pub const SYNC_COLLECTIONS: [&str; 4] = ["conversations", "messages", "blobs", "settings"];

//the raw id never leaves the device, and differs per hub
pub fn machine_tag(hub: &EndpointId, raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"sampler-hub-machine-1");
    hash.update(hub.as_bytes());
    hash.update(raw.as_bytes());
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

//device names shown in every list
pub const MAX_DEVICE_NAME: usize = 64;

//trimmed and bounded, none when empty
pub fn clean_device_name(name: &str) -> Option<String> {
    let name: String = name.trim().chars().take(MAX_DEVICE_NAME).collect();
    (!name.is_empty()).then_some(name)
}

//mdns service hubs announce on the local network
pub const LAN_SERVICE: &str = "_sampler-hub._udp.local.";

//close code for unknown devices or missing scopes
pub const UNAUTHORIZED: u32 = 401;

//plain strings so new scopes need no migration
pub const SCOPE_SYNC: &str = "sync";
pub const SCOPE_SECRETS: &str = "secrets";
pub const SCOPE_PROVIDERS: &str = "providers";
pub const SCOPE_MCP_USE: &str = "mcp_use";
pub const SCOPE_APP: &str = "app";
pub const SCOPE_ADMIN: &str = "admin";
//own mcp servers, phones and desktops only
pub const SCOPE_MCP: &str = "mcp";

pub const KIND_PHONE: &str = "phone";
pub const KIND_DESKTOP: &str = "desktop";
pub const KIND_WEB: &str = "web";
pub const KIND_CLIENT: &str = "client";

pub const MAX_APP_ID_LEN: usize = 128;
pub const MAX_APP_RECORD_BYTES: usize = 1024 * 1024;
pub const MAX_APP_TOTAL_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_APP_ICON_BYTES: usize = 16 * 1024;

//allows inline png or webp up to 16 kib
pub fn valid_app_icon(icon: &str) -> bool {
    let Some((is_png, b64)) = icon
        .strip_prefix("data:image/png;base64,")
        .map(|rest| (true, rest))
        .or_else(|| {
            icon.strip_prefix("data:image/webp;base64,")
                .map(|rest| (false, rest))
        })
    else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    if bytes.is_empty() || bytes.len() > MAX_APP_ICON_BYTES {
        return false;
    }
    if is_png {
        bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
    } else {
        bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP"
    }
}

pub fn valid_app_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_APP_ID_LEN || id.contains("..") {
        return false;
    }
    let mut bytes = id.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

//matches app:<app_id> or app:<app_id>:<suffix>
pub fn is_app_collection(collection: &str, app_id: &str) -> bool {
    if !valid_app_id(app_id) {
        return false;
    }
    let prefix = format!("app:{app_id}");
    if collection == prefix {
        return true;
    }
    let Some(suffix) = collection
        .strip_prefix(&prefix)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

//images travel as blob records
const MAX_FRAME_BYTES: u32 = 32 * 1024 * 1024;
const LINK_PREFIX: &str = "opera://hub/pair";

#[derive(Debug, Serialize, Deserialize)]
pub struct PairRequest {
    pub secret: String,
    pub name: String,
    pub kind: String,
    //same machine pairing again replaces its old entry
    #[serde(default)]
    pub machine: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum PairResponse {
    Paired { hub_name: String },
    Rejected { reason: PairRejection },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRejection {
    Invalid,
    Expired,
    Denied,
    InvalidScope,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PairV2Request {
    pub secret: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum PairV2Response {
    Paired {
        hub_name: String,
        scopes: Vec<String>,
    },
    Rejected {
        reason: PairRejection,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPairInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubRequest {
    Hello,
    Unpair,
    //any paired device may read the list
    Devices,
    //a device may rename itself
    Rename { name: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubResponse {
    Hello {
        name: String,
        version: String,
        //a newer release the hub can install
        update: Option<String>,
        //the hub with everything it runs
        #[serde(default)]
        usage: Option<HubUsage>,
        #[serde(default)]
        model_options: Option<ModelOptions>,
        //none on older hubs and empty for n0
        #[serde(default)]
        relays: Option<Vec<String>>,
        //supported alpn strings, empty on older hubs
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        protocols: Vec<String>,
    },
    Unpaired,
    Devices {
        devices: Vec<DeviceInfo>,
    },
    Renamed,
    Error {
        message: String,
    },
}

//managing the hub needs the admin scope
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminRequest {
    //a pairing code and link for a new device
    Invite,
    //until the code is used or the wait ends
    InviteWatch,
    Settings,
    SetSettings { settings: HubSettings },
    //install the newest release and restart
    Update,
    //ask github now
    CheckUpdate,
    RenameDevice { id: String, name: String },
    //empty resets to config or hostname
    RenameHub { name: String },
    //its open connections close at once
    RemoveDevice { id: String },
    //with its data, devices and servers
    RemoveProfile { id: String },
    SetRole { id: String, role: ProfileRole },
    //every profile's mcp servers, no values
    McpServers,
    //settings and secrets stay with their owner
    ManageMcp { id: String, action: McpAction },
    //wait for a pending pair/2 scope prompt
    PairWatch,
    PairApprove { id: String, scopes: Vec<String> },
    PairDeny { id: String },
    //authorize a third-party client directly without a code
    AuthorizeDevice {
        id: String,
        name: String,
        kind: String,
        #[serde(default)]
        app_id: Option<String>,
        scopes: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
    },
}

//cpu share of the machine, memory in bytes
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HubUsage {
    pub cpu: f32,
    pub memory: u64,
}

//hub wide toggles, admins change them
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubSettings {
    //visible to devices on the same network
    pub lan_discovery: bool,
    //paired devices may use this machine's providers
    pub share_providers: bool,
    //off stops every profile's mcp servers
    pub mcp_servers: bool,
    //off stops llama.cpp
    pub models: bool,
    //follows the newest llama.cpp nightly
    pub models_nightly: bool,
    //admin allowed hugging face lookups
    pub models_huggingface: bool,
    //llama.cpp context in tokens, 0 takes the model's own
    pub ctx_size: u32,
    //idle seconds before a model unloads, 0 keeps it loaded
    pub keep_alive: u32,
    //requests served at once, 0 lets llama.cpp pick
    pub parallel: u32,
    //off stops update checks
    pub update_checks: bool,
    //follows prerelease builds too
    pub beta_channel: bool,
    //off disables webauthn passkey login
    pub passkey_login: bool,
}

impl HubSettings {
    pub fn model_options(&self) -> ModelOptions {
        ModelOptions {
            ctx_size: self.ctx_size,
            keep_alive: self.keep_alive,
            parallel: self.parallel,
        }
    }
}

//what every device shows of the llama.cpp options
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelOptions {
    pub ctx_size: u32,
    pub keep_alive: u32,
    pub parallel: u32,
}

impl Default for HubSettings {
    fn default() -> Self {
        Self {
            lan_discovery: true,
            share_providers: true,
            mcp_servers: true,
            models: true,
            models_nightly: false,
            models_huggingface: false,
            ctx_size: 0,
            keep_alive: 300,
            parallel: 0,
            update_checks: true,
            beta_channel: false,
            passkey_login: true,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminResponse {
    Invite { code: String, link: String },
    InviteUsed,
    //nothing new before the timeout
    Waiting,
    Settings { settings: HubSettings },
    Updating { version: String },
    //none when up to date
    UpdateChecked { version: Option<String> },
    Devices { devices: Vec<DeviceInfo> },
    //the name devices see now
    HubRenamed { name: String },
    Profiles { profiles: Vec<ProfileInfo> },
    McpServers { servers: Vec<McpServerSummary> },
    PairPending { request: PendingPairInfo },
    PairResolved,
    DeviceAuthorized { scopes: Vec<String> },
    Error { message: String },
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub scopes: Vec<String>,
    pub paired_at: u64,
    //none when paired from the hub itself
    pub paired_by: Option<String>,
    pub last_seen: Option<u64>,
    //hashed per hub, survives reinstalls
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    //none until a profile is unlocked
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    //prevents restart from resetting approved scopes
    #[serde(default, skip_serializing_if = "is_false")]
    pub custom_scopes: bool,
}

//one person on the hub
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub role: ProfileRole,
    pub created_at: u64,
    //maestro look shown on the card
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub butterfly: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRole {
    Admin,
    Member,
}

//profile key the hub cannot open
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedKey {
    //argon2id inputs
    pub salt: String,
    pub memory_kib: u32,
    pub passes: u32,
    //key sealed by the password
    pub wrapped: String,
}

//webauthn passkey registered for a profile
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyInfo {
    pub id: String,
    pub label: String,
    pub rp_id: String,
    pub has_prf: bool,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<u64>,
}

//profile key wrapped by prf
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyLockedKey {
    pub salt: String,
    pub wrapped: String,
}

//paired devices pick, create or link a profile
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProfileRequest {
    List,
    //what the password needs before unlocking
    Cost {
        profile: String,
    },
    Create {
        name: String,
        locked: LockedKey,
        auth_hash: String,
    },
    Unlock {
        profile: String,
        auth_key: String,
    },
    ChangePassword {
        auth_key: String,
        locked: LockedKey,
        auth_hash: String,
    },
    Rename {
        name: String,
    },
    SetButterfly {
        butterfly: String,
    },
    //for the cloud backup header
    LockedKey,
    //a device of the profile shows a code
    LinkStart {
        commitment: String,
    },
    LinkWatch,
    LinkReveal {
        public: String,
    },
    LinkApprove {
        sealed: String,
    },
    LinkDeny,
    //the device that typed the code
    LinkJoin {
        public: String,
    },
    LinkFetch,
    AddPasskey {
        credential_id: String,
        label: String,
        alg: i32,
        public_key: String,
        rp_id: String,
        origin: String,
        #[serde(default)]
        locked: Option<PasskeyLockedKey>,
    },
    Passkeys,
    RemovePasskey {
        id: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProfileResponse {
    Profiles {
        profiles: Vec<ProfileInfo>,
    },
    Cost {
        salt: String,
        memory_kib: u32,
        passes: u32,
    },
    Profile {
        profile: ProfileInfo,
    },
    Unlocked {
        profile: ProfileInfo,
        locked: LockedKey,
    },
    LockedKey {
        locked: LockedKey,
    },
    Done,
    Code {
        code: String,
        link: String,
    },
    //nothing new before the timeout
    Waiting,
    Joining {
        device: String,
        public: String,
    },
    Joined {
        commitment: String,
    },
    Link {
        public: Option<String>,
        sealed: Option<String>,
        //sent with the sealed key
        profile: Option<ProfileInfo>,
        denied: bool,
    },
    Passkey {
        passkey: PasskeyInfo,
    },
    Passkeys {
        passkeys: Vec<PasskeyInfo>,
    },
    Error {
        message: String,
    },
}

//pairs and unlocks in one step
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoginRequest {
    List,
    Cost {
        profile: String,
    },
    Login {
        profile: String,
        auth_key: String,
        name: String,
        kind: String,
        #[serde(default)]
        machine: Option<String>,
    },
    PasskeyChallenge,
    PasskeySignIn {
        credential_id: String,
        authenticator_data: String,
        client_data_json: String,
        signature: String,
        #[serde(default)]
        timestamp: Option<u64>,
        #[serde(default)]
        nonce: Option<String>,
        name: String,
        kind: String,
        #[serde(default)]
        machine: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoginResponse {
    Profiles {
        profiles: Vec<ProfileInfo>,
    },
    Cost {
        salt: String,
        memory_kib: u32,
        passes: u32,
    },
    Unlocked {
        hub_name: String,
        profile: ProfileInfo,
        locked: LockedKey,
    },
    Challenge {
        challenge: String,
    },
    ClockSkew {
        challenge: String,
    },
    PasskeyUnlocked {
        hub_name: String,
        profile: ProfileInfo,
        #[serde(default)]
        passkey_locked: Option<PasskeyLockedKey>,
        locked: LockedKey,
        #[serde(default)]
        relays: Vec<String>,
    },
    Error {
        message: String,
    },
}

pub const PASSKEY_USER_HANDLE_VERSION: u8 = 1;
const MAX_USER_HANDLE_BYTES: usize = 64;
const MAX_USER_HANDLE_RELAY_BYTES: usize = MAX_USER_HANDLE_BYTES - 33;

//fixed salt for webauthn prf evaluation
pub fn passkey_prf_salt() -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(b"sampler-passkey-prf-1").into()
}

//binds assertion to device and time
pub fn passkey_login_challenge(peer: &EndpointId, timestamp: u64, nonce: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"sampler-passkey-login-1");
    hash.update(peer.as_bytes());
    hash.update(timestamp.to_be_bytes());
    hash.update(nonce);
    hash.finalize().into()
}

//packs hub id and short relay
pub fn encode_passkey_user_handle(hub: &EndpointId, relays: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_USER_HANDLE_BYTES);
    out.push(PASSKEY_USER_HANDLE_VERSION);
    out.extend_from_slice(hub.as_bytes());
    if let Some(first) = relays.first()
        && let Ok(url) = Url::parse(first)
        && url.scheme() == "https"
        && let Some(host) = url.host_str()
    {
        let relay = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if relay.len() <= MAX_USER_HANDLE_RELAY_BYTES {
            out.extend_from_slice(relay.as_bytes());
        }
    }
    out
}

pub fn decode_passkey_user_handle(bytes: &[u8]) -> Result<(EndpointId, Vec<String>)> {
    if bytes.len() < 33 || bytes.len() > MAX_USER_HANDLE_BYTES {
        bail!("invalid passkey user handle length");
    }
    if bytes[0] != PASSKEY_USER_HANDLE_VERSION {
        bail!("unsupported passkey user handle version");
    }
    let key: [u8; 32] = bytes[1..33].try_into()?;
    let hub = EndpointId::from_bytes(&key).context("invalid hub id in passkey")?;
    let relays = if bytes.len() > 33 {
        let host = std::str::from_utf8(&bytes[33..]).context("invalid relay host in passkey")?;
        if host.is_empty()
            || host.contains('/')
            || host.contains(char::is_whitespace)
            || host.contains('@')
        {
            bail!("invalid relay host in passkey");
        }
        let url = format!("https://{host}/");
        RelayUrl::from_str(&url).context("invalid relay url in passkey")?;
        vec![url]
    } else {
        Vec::new()
    };
    Ok((hub, relays))
}

//hub keeps only this hash
pub fn auth_hash(auth_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"opera-profile-auth-1");
    hash.update(auth_key.as_bytes());
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

//last writer wins on updated_at then device
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    //unix millis set by the writing device
    pub updated_at: u64,
    pub deleted: bool,
    //json text or none when deleted
    pub payload: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecretsRequest {
    Push {
        collection: String,
        records: Vec<Record>,
    },
    Pull {
        collection: String,
        since: u64,
    },
    //one device of the profile refreshes a token at a time
    Lease {
        name: String,
    },
    Release {
        name: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecretsResponse {
    Pushed,
    Records {
        records: Vec<Record>,
        cursor: u64,
        more: bool,
    },
    Lease {
        granted: bool,
    },
    Released,
    Error {
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SyncRequest {
    Push {
        collection: String,
        records: Vec<Record>,
    },
    Pull {
        collection: String,
        since: u64,
    },
    //answers once anything newer than since lands
    Watch {
        since: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SyncResponse {
    Pushed,
    Records {
        records: Vec<Record>,
        cursor: u64,
        more: bool,
    },
    Changed {
        cursor: u64,
    },
    Error {
        message: String,
    },
}

//where a hosted mcp server comes from, exact versions only
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpSource {
    Mcpb { url: String, sha256: String },
    Npm { package: String, version: String },
    Pypi { package: String, version: String },
}

//one value the user fills in
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpField {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    //text, number, boolean, folder or file
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    pub default: Option<String>,
}

//a command line part, fixed or taken from a field
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpArgument {
    pub flag: Option<String>,
    pub value: Option<String>,
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpEnv {
    pub name: String,
    pub value: Option<String>,
    pub field: Option<String>,
}

//a server the hub can install
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpListing {
    //registry name, or a selection id
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    pub publisher: String,
    pub repository: Option<String>,
    pub license: Option<String>,
    pub source: McpSource,
    #[serde(default)]
    pub fields: Vec<McpField>,
    #[serde(default)]
    pub arguments: Vec<McpArgument>,
    #[serde(default)]
    pub env: Vec<McpEnv>,
    //runs with no internet
    #[serde(default)]
    pub offline: bool,
    //none for the selection and manual installs
    pub registry: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServer {
    pub id: String,
    pub listing: McpListing,
    pub enabled: bool,
    //starting, running, failed or stopped
    pub state: String,
    pub message: Option<String>,
    //secret values never leave the hub
    pub values: std::collections::BTreeMap<String, String>,
    pub secrets_set: Vec<String>,
    pub tools: Vec<String>,
    pub update: Option<String>,
    //the server with its child processes
    #[serde(default)]
    pub usage: Option<HubUsage>,
}

//any profile's server as an admin sees it, no values
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerSummary {
    pub id: String,
    //none for servers from before profiles
    pub owner: Option<String>,
    pub title: String,
    pub repository: Option<String>,
    pub enabled: bool,
    pub state: String,
    pub tools: u32,
    pub usage: Option<HubUsage>,
}

//what an admin does to any profile's server
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAction {
    Start,
    Stop,
    Restart,
    Remove,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpRequest {
    Catalog,
    Search {
        query: String,
    },
    //fills the fields an mcpb manifest declares
    Prepare {
        listing: McpListing,
    },
    Install {
        listing: McpListing,
        values: std::collections::BTreeMap<String, String>,
    },
    //missing keys stay, empty values clear
    Configure {
        id: String,
        values: std::collections::BTreeMap<String, String>,
    },
    Enable {
        id: String,
        on: bool,
    },
    Restart {
        id: String,
    },
    Update {
        id: String,
    },
    Remove {
        id: String,
    },
    Status,
    Logs {
        id: String,
    },
    //folders on the hub machine, home and below
    Folders {
        path: Option<String>,
    },
    Registries,
    SetRegistries {
        urls: Vec<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpResponse {
    Listings {
        listings: Vec<McpListing>,
    },
    Listing {
        listing: Box<McpListing>,
    },
    Status {
        //full or partial
        isolation: String,
        servers: Vec<McpServer>,
    },
    Installed {
        id: String,
    },
    Logs {
        lines: Vec<String>,
    },
    Folders {
        path: String,
        parent: Option<String>,
        folders: Vec<String>,
    },
    Registries {
        urls: Vec<String>,
    },
    Done,
    Error {
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LogsRequest {
    Recent { limit: u32 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LogsResponse {
    Lines { lines: Vec<String> },
}

//llama.cpp models on the hub, admins manage them
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ModelsRequest {
    //refresh ignores automatic checks
    Catalog {
        #[serde(default)]
        refresh: bool,
    },
    Search { query: String },
    Files { repo: String },
    Download { repo: String, file: String },
    Cancel { file: String },
    Delete { file: String },
    Status,
    //fetch the newest build now
    UpdateLlama,
    //look up the newest build, no restart
    CheckLlama,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ModelsResponse {
    Catalog { models: Vec<CatalogModel> },
    Repos { repos: Vec<ModelRepo> },
    Files { files: Vec<ModelFile> },
    Status { status: Box<LlamaStatus> },
    Error { message: String },
}

//hugging face or static fallback models
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogModel {
    pub repo: String,
    pub file: String,
    pub name: String,
    pub size: u64,
    //at most half the hub memory
    #[serde(default)]
    pub fits: bool,
    //the one the hub suggests
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRepo {
    pub repo: String,
    pub downloads: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelFile {
    pub file: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelDownload {
    pub repo: String,
    pub file: String,
    pub received: u64,
    pub total: u64,
    //set when it stopped early
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaStatus {
    //idle, installing, running or failed
    pub state: String,
    //cpu, vulkan, cuda or metal
    pub backend: Option<String>,
    //installed llama.cpp build
    #[serde(default)]
    pub build: Option<String>,
    //newest build on the channel
    #[serde(default)]
    pub latest: Option<String>,
    //stable or nightly
    #[serde(default)]
    pub channel: Option<String>,
    //shipped by the app, never updated
    #[serde(default)]
    pub bundled: bool,
    pub message: Option<String>,
    pub installed: Vec<InstalledModel>,
    pub downloads: Vec<ModelDownload>,
    //llama-server with its model processes
    #[serde(default)]
    pub usage: Option<HubUsage>,
    //none when unknown
    #[serde(default)]
    pub total_memory: Option<u64>,
    //room left for downloads
    #[serde(default)]
    pub disk_room: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledModel {
    pub file: String,
    pub size: u64,
    //unknown for files copied by hand
    pub repo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    //ollama or openai protocol
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardHead {
    pub provider: String,
    pub method: String,
    //path below the provider base url
    pub path: String,
    pub headers: Vec<(String, String)>,
}

//raw body follows until stream end
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProvidersRequest {
    List,
    Forward { head: ForwardHead },
}

//raw body follows until stream end
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProvidersResponse {
    Providers {
        providers: Vec<ProviderInfo>,
    },
    Response {
        status: u16,
        headers: Vec<(String, String)>,
    },
    Error {
        message: String,
    },
}

//length prefixed json for any stream
pub async fn write_frame<W, T>(writer: &mut W, message: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(message)?;
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|len| *len <= MAX_FRAME_BYTES);
    let len = len.ok_or_else(|| anyhow!("message too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

//none on a clean end of stream
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME_BYTES {
        bail!("message too large");
    }
    //grows with the data actually received
    let mut bytes = Vec::new();
    (&mut *reader).take(len as u64).read_to_end(&mut bytes).await?;
    if bytes.len() != len as usize {
        bail!("stream ended inside a message");
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

pub async fn request<R, W, Req, Resp>(reader: &mut R, writer: &mut W, request: &Req) -> Result<Resp>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    Req: Serialize,
    Resp: DeserializeOwned,
{
    write_frame(writer, request).await?;
    read_frame(reader)
        .await?
        .ok_or_else(|| anyhow!("stream ended before the answer"))
}

pub fn hub_addr(hub: EndpointId, relays: &[RelayUrl]) -> EndpointAddr {
    relays.iter().fold(EndpointAddr::new(hub), |addr, url| {
        addr.with_relay_url(url.clone())
    })
}

//qr code shown by the hub
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingLink {
    pub hub: EndpointId,
    pub relays: Vec<RelayUrl>,
    pub secret: String,
}

//hub key then one relay per line
fn pack_hub(hub: &EndpointId, relays: &[RelayUrl]) -> String {
    let mut bytes = hub.as_bytes().to_vec();
    for relay in relays {
        bytes.push(b'\n');
        bytes.extend_from_slice(relay.as_str().as_bytes());
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unpack_hub(packed: &str) -> Result<(EndpointId, Vec<RelayUrl>)> {
    let bytes = URL_SAFE_NO_PAD.decode(packed).context("invalid hub")?;
    if bytes.len() < 32 {
        bail!("invalid hub");
    }
    let (key, rest) = bytes.split_at(32);
    let hub = EndpointId::from_bytes(key.try_into().expect("32 bytes")).context("invalid hub id")?;
    let relays = std::str::from_utf8(rest)
        .context("invalid relay url")?
        .split('\n')
        .filter(|relay| !relay.is_empty())
        .map(|relay| relay.parse().context("invalid relay url"))
        .collect::<Result<_>>()?;
    Ok((hub, relays))
}

//secret in the fragment like share links
impl fmt::Display for PairingLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{LINK_PREFIX}?h={}#{}",
            pack_hub(&self.hub, &self.relays),
            self.secret
        )
    }
}

impl FromStr for PairingLink {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let url = Url::parse(s.trim()).context("not a link")?;
        if !url.as_str().starts_with(LINK_PREFIX) {
            bail!("not an sampler hub pairing link");
        }
        let (mut hub, mut secret, mut relays) = (None, None, Vec::new());
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "h" => {
                    let (id, packed) = unpack_hub(&value)?;
                    hub = Some(id);
                    relays.extend(packed);
                }
                //links from older hubs
                "id" => hub = Some(value.parse().context("invalid hub id")?),
                "secret" => secret = Some(value.into_owned()),
                "relay" => relays.push(value.parse().context("invalid relay url")?),
                _ => {}
            }
        }
        if let Some(fragment) = url.fragment().filter(|f| !f.is_empty()) {
            secret = Some(fragment.to_owned());
        }
        Ok(Self {
            hub: hub.ok_or_else(|| anyhow!("missing hub id"))?,
            relays,
            secret: secret.ok_or_else(|| anyhow!("missing secret"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_round_trip() {
        let link = PairingLink {
            hub: iroh::SecretKey::generate().public(),
            relays: vec!["https://relay.example.com/".parse().unwrap()],
            secret: "00112233445566778899aabbccddeeff".into(),
        };
        let text = link.to_string();
        assert!(!text.contains("relay.example.com"), "{text}");
        let parsed: PairingLink = text.parse().unwrap();
        assert_eq!(parsed, link);
        let bare = PairingLink {
            relays: vec![],
            ..link
        };
        assert_eq!(bare.to_string().parse::<PairingLink>().unwrap(), bare);
    }

    #[test]
    fn old_links_still_parse() {
        let hub = iroh::SecretKey::generate().public();
        let old = format!(
            "{LINK_PREFIX}?id={hub}&secret=00112233445566778899aabbccddeeff&relay=https%3A%2F%2Frelay.example.com%2F"
        );
        let parsed: PairingLink = old.parse().unwrap();
        assert_eq!(parsed.hub, hub);
        assert_eq!(parsed.secret, "00112233445566778899aabbccddeeff");
        assert_eq!(parsed.relays.len(), 1);
    }

    #[test]
    fn settings_without_the_nightly_toggle_load() {
        let settings: HubSettings = serde_json::from_str(
            r#"{"lan_discovery":true,"share_providers":true,"mcp_servers":true,"models":true,"ctx_size":0,"keep_alive":0,"parallel":0}"#,
        )
        .unwrap();
        assert!(!settings.models_nightly);
        assert!(!settings.models_huggingface);
        assert!(settings.update_checks);
        assert!(!settings.beta_channel);
        assert!(settings.passkey_login);
    }

    #[test]
    fn passkey_user_handle_round_trip() {
        let hub = iroh::SecretKey::generate().public();
        let encoded = encode_passkey_user_handle(&hub, &[]);
        assert_eq!(encoded.len(), 33);
        let (decoded_hub, relays) = decode_passkey_user_handle(&encoded).unwrap();
        assert_eq!(decoded_hub, hub);
        assert!(relays.is_empty());

        let short_relay = vec!["https://relay.example.com/".to_string()];
        let encoded = encode_passkey_user_handle(&hub, &short_relay);
        assert!(encoded.len() <= 64);
        let (decoded_hub, relays) = decode_passkey_user_handle(&encoded).unwrap();
        assert_eq!(decoded_hub, hub);
        assert_eq!(relays, short_relay);

        let long_relay = vec!["https://very-long-relay-subdomain.example.com/".to_string()];
        let encoded = encode_passkey_user_handle(&hub, &long_relay);
        assert_eq!(encoded.len(), 33);
        let (_, relays) = decode_passkey_user_handle(&encoded).unwrap();
        assert!(relays.is_empty());

        assert!(decode_passkey_user_handle(&[]).is_err());
        let mut bad_ver = encoded.clone();
        bad_ver[0] = 2;
        assert!(decode_passkey_user_handle(&bad_ver).is_err());
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_frame(&mut a, &HubRequest::Hello).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame(&mut b).await.unwrap(),
            Some(HubRequest::Hello)
        ));
        assert!(read_frame::<_, HubRequest>(&mut b).await.unwrap().is_none());
    }

    #[test]
    fn rejects_other_links() {
        assert!(
            "https://example.com/?id=x&secret=y"
                .parse::<PairingLink>()
                .is_err()
        );
        assert!("opera://hub/pair?secret=y".parse::<PairingLink>().is_err());
    }

    #[test]
    fn app_id_and_collection_validation() {
        assert!(valid_app_id("com.example.notes"));
        assert!(valid_app_id("my-app_1"));
        assert!(!valid_app_id(""));
        assert!(!valid_app_id(".hidden"));
        assert!(!valid_app_id("com..example"));
        assert!(!valid_app_id("bad/id"));
        assert!(!valid_app_id("bad id"));
        assert!(!valid_app_id(&"a".repeat(MAX_APP_ID_LEN + 1)));

        assert!(is_app_collection("app:com.example.notes", "com.example.notes"));
        assert!(is_app_collection("app:com.example.notes:prefs", "com.example.notes"));
        assert!(is_app_collection("app:com.example.notes:v1:state", "com.example.notes"));
        assert!(!is_app_collection("app:com.example.notes:", "com.example.notes"));
        assert!(!is_app_collection("app:com.other.app", "com.example.notes"));
        assert!(!is_app_collection("app:com.example.notes2", "com.example.notes"));
        assert!(!is_app_collection("conversations", "com.example.notes"));
    }

    #[test]
    fn hello_backwards_compat_and_pair_v2_round_trip() {
        let old: HubResponse = serde_json::from_str(
            r#"{"type":"hello","name":"home","version":"0.19.0","update":null}"#,
        )
        .unwrap();
        match old {
            HubResponse::Hello { protocols, .. } => assert!(protocols.is_empty()),
            _ => panic!("expected hello"),
        }

        let req = PairV2Request {
            secret: "abc".into(),
            name: "Notes CLI".into(),
            kind: KIND_CLIENT.into(),
            machine: None,
            app_id: Some("com.example.notes".into()),
            scopes: vec![SCOPE_PROVIDERS.into(), SCOPE_APP.into()],
            icon: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: PairV2Request = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.app_id.as_deref(), Some("com.example.notes"));
        assert_eq!(parsed.scopes, vec!["providers", "app"]);

        let resp = PairV2Response::Paired {
            hub_name: "home".into(),
            scopes: vec![SCOPE_PROVIDERS.into()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains(r#""result":"paired""#));
        let denied = PairV2Response::Rejected {
            reason: PairRejection::Denied,
        };
        let json = serde_json::to_string(&denied).unwrap();
        assert!(json.contains(r#""reason":"denied""#));
    }

    #[tokio::test]
    async fn spec_test_vectors_match() {
        let hub = EndpointId::from_bytes(&[0x11u8; 32]).unwrap();
        assert_eq!(
            machine_tag(&hub, "device-123"),
            "e7043dbd374828c4f4798b611dba90d864a1ae915940c3ec743b18eb8f1fe995"
        );
        let mut buf = Vec::new();
        write_frame(&mut buf, &HubRequest::Hello).await.unwrap();
        let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "000000107b2274797065223a2268656c6c6f227d");
    }

    #[test]
    fn app_icon_validation() {
        use base64::engine::general_purpose::STANDARD;

        let png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        assert!(valid_app_icon(png));

        let mut webp_bytes = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
        webp_bytes.extend_from_slice(b"VP8 ");
        let webp = format!("data:image/webp;base64,{}", STANDARD.encode(&webp_bytes));
        assert!(valid_app_icon(&webp));

        let svg = format!(
            "data:image/svg+xml;base64,{}",
            STANDARD.encode(b"<svg xmlns='http://www.w3.org/2000/svg'/>")
        );
        assert!(!valid_app_icon(&svg));
        assert!(!valid_app_icon("https://example.com/icon.png"));

        let fake_png = format!("data:image/png;base64,{}", STANDARD.encode(b"not-a-png"));
        assert!(!valid_app_icon(&fake_png));

        let mut oversized = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        oversized.resize(MAX_APP_ICON_BYTES + 1, 0);
        let oversized_uri = format!("data:image/png;base64,{}", STANDARD.encode(&oversized));
        assert!(!valid_app_icon(&oversized_uri));
    }
}
