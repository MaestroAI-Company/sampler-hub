//llama.cpp on the hub, one llama-server in router mode
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::StreamExt;
use sampler_hub_proto::{
    CatalogModel, HubSettings, HubUsage, InstalledModel, LlamaStatus, ModelDownload, ModelFile,
    ModelOptions, ModelRepo, ModelsRequest, ModelsResponse, SCOPE_ADMIN, read_frame, write_frame,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::protocols::{Access, Peer, Protocol};

pub const PROVIDER_ID: &str = "llamacpp";
const RELEASES_API: &str = "https://api.github.com/repos/ggml-org/llama.cpp/releases";
const HF: &str = "https://huggingface.co";
//one model in memory, the router swaps on demand
const MODELS_MAX: &str = "1";
//companion files are not chat models
const COMPANIONS: [&str; 5] = ["mmproj-", "mtp-", "dflash-", "eagle3-", "draft-"];
//models needing mmproj, no reasoning
const MULTIMODAL_REPOS: [&str; 2] = ["LiquidAI/LFM3-Audio-2B-GGUF", "LiquidAI/LFM3-Omni-2B-GGUF"];
//first build with realtime
const REALTIME_BUILD: u64 = 11960;
const SEARCH_LIMIT: &str = "20";
const START_TIMEOUT: Duration = Duration::from_secs(60);
const START_POLL: Duration = Duration::from_millis(300);
const DEFAULT_CTX_SIZE: u32 = 8192;
//spare github calls between restarts
const RESOLVE_TTL: Duration = Duration::from_secs(30 * 60);
//a day between two catalog lookups
const CATALOG_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const CATALOG_LISTED: &str = "100";
const CATALOG_MAX: usize = 24;
const FAMILY_MAX: usize = 3;
//tiny files are test artifacts
const MIN_MODEL_BYTES: u64 = 50_000_000;
//room kept free beside a download
const DISK_HEADROOM: u64 = 1_000_000_000;
//deepseek matches before qwen
const FAMILIES: [&str; 12] = [
    "deepseek", "gemma", "qwen", "smollm", "phi-", "phi3", "phi4", "lfm", "llama", "ministral",
    "mistral", "granite",
];
//makers and the quantizers they trust
const AUTHORS: [&str; 12] = [
    "ggml-org",
    "unsloth",
    "bartowski",
    "lmstudio-community",
    "Qwen",
    "google",
    "microsoft",
    "mistralai",
    "ibm-granite",
    "LiquidAI",
    "HuggingFaceTB",
    "deepseek-ai",
];
//not chat models or odd builds
const SKIPPED_NAMES: [&str; 6] = ["embed", "rerank", "mtp", "tts", "asr", "image"];

//official builds from the model makers, smallest first
const CATALOG: [(&str, &str, &str, u64); 11] = [
    (
        "ggml-org/Qwen3.5-0.8B-GGUF",
        "Qwen3.5-0.8B-Q4_0.gguf",
        "Qwen3.5 0.8B",
        563_036_064,
    ),
    (
        "LiquidAI/LFM2.5-1.2B-Instruct-GGUF",
        "LFM2.5-1.2B-Instruct-Q4_K_M.gguf",
        "LFM2.5 1.2B",
        730_895_168,
    ),
    (
        "mistralai/Ministral-3-3B-Instruct-2512-GGUF",
        "Ministral-3-3B-Instruct-2512-Q4_K_M.gguf",
        "Ministral 3 3B",
        2_147_023_008,
    ),
    (
        "ggml-org/gemma-4-E2B-it-GGUF",
        "gemma-4-E2B-it-Q4_0.gguf",
        "Gemma 4 E2B",
        2_840_000_000,
    ),
    (
        "ggml-org/gemma-4-E4B-it-GGUF",
        "gemma-4-E4B-it-Q4_0.gguf",
        "Gemma 4 E4B",
        4_590_000_000,
    ),
    (
        "mistralai/Ministral-3-8B-Instruct-2512-GGUF",
        "Ministral-3-8B-Instruct-2512-Q4_K_M.gguf",
        "Ministral 3 8B",
        5_198_911_904,
    ),
    (
        "ibm-granite/granite-4.2-8b-GGUF",
        "granite-4.2-8b-Q4_K_M.gguf",
        "Granite 4.2 8B",
        5_347_917_952,
    ),
    (
        "ggml-org/gemma-4-12B-it-GGUF",
        "gemma-4-12B-it-Q4_0.gguf",
        "Gemma 4 12B",
        7_220_000_000,
    ),
    (
        "mistralai/Ministral-3-14B-Instruct-2512-GGUF",
        "Ministral-3-14B-Instruct-2512-Q4_K_M.gguf",
        "Ministral 3 14B",
        8_239_593_024,
    ),
    (
        "ggml-org/gemma-4-26B-A4B-it-GGUF",
        "gemma-4-26B-A4B-it-Q4_0.gguf",
        "Gemma 4 26B A4B",
        14_620_000_000,
    ),
    (
        "ggml-org/Qwen3.8-27B-GGUF",
        "Qwen3.8-27B-Q4_K_M.gguf",
        "Qwen3.8 27B",
        18_970_000_000,
    ),
];

//starter models picked by hand
fn static_catalog() -> Vec<CatalogModel> {
    CATALOG
        .iter()
        .map(|(repo, file, name, size)| CatalogModel {
            repo: repo.to_string(),
            file: file.to_string(),
            name: name.to_string(),
            size: *size,
            fits: false,
            recommended: false,
        })
        .collect()
}

//smallest first, flags follow machine memory
fn flag_models(mut models: Vec<CatalogModel>, total_memory: u64) -> Vec<CatalogModel> {
    models.sort_by_key(|m| m.size);
    //zero is unknown, nothing ruled out
    let (half, quarter) = match total_memory {
        0 => (u64::MAX, 0),
        total => (total / 2, total / 4),
    };
    for model in &mut models {
        model.fits = model.size <= half;
        model.recommended = false;
    }
    let pick = models.iter().rposition(|m| m.size <= quarter).unwrap_or(0);
    if let Some(model) = models.get_mut(pick) {
        model.recommended = true;
    }
    models
}

fn host_memory() -> u64 {
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    system.total_memory()
}

//free space of the path volume
fn free_disk(path: &Path) -> Option<u64> {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|disk| path.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())
        .map(|disk| disk.available_space())
}

//what a new download may take
fn disk_room(free: u64, reserved: u64) -> u64 {
    free.saturating_sub(DISK_HEADROOM).saturating_sub(reserved)
}

//repo name without prefix and suffix
fn repo_name(repo: &str) -> String {
    let name = repo.rsplit('/').next().unwrap_or(repo);
    let name = match name.len().checked_sub(5) {
        Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case("-gguf") => {
            &name[..at]
        }
        _ => name,
    };
    //some quantizers prefix the maker
    match name.split_once('_') {
        Some((maker, rest)) if rest.to_lowercase().starts_with(&maker.to_lowercase()) => rest,
        _ => name,
    }
    .to_string()
}

//mirrors of one model share a key
fn model_key(repo: &str) -> String {
    repo_name(repo).to_lowercase()
}

fn family_of(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();
    FAMILIES.into_iter().find(|family| name.contains(family))
}

//trusted known chat models
fn well_known(model: &HfModel) -> bool {
    let Some((author, _)) = model.id.split_once('/') else {
        return false;
    };
    let name = model_key(&model.id);
    model.gated == serde_json::Value::Bool(false)
        && AUTHORS.contains(&author)
        && matches!(
            model.pipeline_tag.as_deref(),
            None | Some("text-generation") | Some("image-text-to-text")
        )
        && family_of(&name).is_some()
        && !SKIPPED_NAMES.iter().any(|skipped| name.contains(skipped))
}

//q4 keeps quality at quarter size
fn pick_quant(files: &[ModelFile]) -> Option<&ModelFile> {
    let big = || files.iter().filter(|f| f.size >= MIN_MODEL_BYTES);
    big()
        .find(|f| f.file.to_lowercase().contains("q4_k_m"))
        .or_else(|| big().find(|f| f.file.to_lowercase().contains("q4")))
}

//hand picked list stays base
fn merge(base: Vec<CatalogModel>, extra: Vec<CatalogModel>) -> Vec<CatalogModel> {
    let mut merged = base;
    for model in extra {
        let key = model_key(&model.repo);
        let known = merged
            .iter()
            .any(|m| m.file == model.file || model_key(&m.repo) == key);
        if !known {
            merged.push(model);
        }
    }
    merged
}

async fn tree(http: &reqwest::Client, repo: &str) -> Result<Vec<HfEntry>> {
    Ok(http
        .get(format!("{HF}/api/models/{repo}/tree/main?recursive=true"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Installing,
    Running,
    Failed,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Idle => "idle",
            State::Installing => "installing",
            State::Running => "running",
            State::Failed => "failed",
        }
    }
}

struct Download {
    repo: String,
    received: u64,
    total: u64,
    error: Option<String>,
    task: Option<JoinHandle<()>>,
}

struct ServerProcess {
    child: Child,
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
}

impl ServerProcess {
    fn spawn(command: &mut Command) -> Result<Self> {
        let child = command.spawn()?;
        #[cfg(windows)]
        let job = assign_job(&child);
        Ok(Self {
            child,
            #[cfg(windows)]
            job,
        })
    }

    fn id(&self) -> Option<u32> {
        self.child.id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(mut self) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            use windows_sys::Win32::System::Threading::WaitForSingleObject;

            if let Some(job) = self.job.take() {
                unsafe { TerminateJobObject(job.as_raw_handle() as HANDLE, 1) };
                drop(job);
            }
            let _ = self.child.start_kill();
            if let Some(raw) = self.child.raw_handle() {
                unsafe { WaitForSingleObject(raw as HANDLE, 5000) };
            }
        }
        #[cfg(not(windows))]
        {
            let _ = self.child.start_kill();
        }
    }
}

#[cfg(windows)]
//job object kills child workers together
fn assign_job(child: &Child) -> Option<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    let raw_proc = child.raw_handle()?;
    let raw_job = unsafe { CreateJobObjectW(null(), null()) };
    if raw_job.is_null() {
        return None;
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw_job as _) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let set = unsafe {
        SetInformationJobObject(
            raw_job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set == 0 {
        return None;
    }
    let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle() as HANDLE, raw_proc as HANDLE) };
    if assigned == 0 {
        return None;
    }
    Some(job)
}

struct Inner {
    state: State,
    backend: Option<String>,
    build: Option<String>,
    latest: Option<String>,
    message: Option<String>,
    port: Option<u16>,
    child: Option<ServerProcess>,
    running: Option<(ModelOptions, bool)>,
    running_models: Option<Vec<(String, u64, Option<String>)>>,
    downloads: HashMap<String, Download>,
    resolved: Option<Resolved>,
}

fn model_snapshot(models: &[InstalledModel]) -> Vec<(String, u64, Option<String>)> {
    models
        .iter()
        .map(|m| (m.file.clone(), m.size, m.repo.clone()))
        .collect()
}

//build tag with its check time
struct Resolved {
    at: Instant,
    nightly: bool,
    tag: String,
}

//one downloaded llama-server build
struct Build {
    exe: PathBuf,
    tag: String,
}

//a llama-server shipped by the embedding app
#[derive(Debug, Clone)]
pub struct Bundled {
    pub exe: PathBuf,
    pub build: String,
}

pub struct Llama {
    dir: PathBuf,
    http: reqwest::Client,
    inner: Mutex<Inner>,
    //one restart at a time
    restarting: tokio::sync::Mutex<()>,
    //the hub wide models setting
    hub_enabled: AtomicBool,
    //local desktop provider demand
    desktop_enabled: AtomicBool,
    //release pointer or newest nightly
    nightly: AtomicBool,
    //allowed to query hugging face
    huggingface: AtomicBool,
    //next lookup ignores the switch
    forced: AtomicBool,
    //zero means none
    attached: AtomicU16,
    bundled: std::sync::OnceLock<Bundled>,
    usage: crate::usage::Usage,
    hub_options: Mutex<ModelOptions>,
    desktop_ctx_size: AtomicU32,
    //one catalog refresh at a time
    catalog_refresh: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Llama {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Llama")
    }
}

impl Llama {
    fn catalog_path(&self) -> PathBuf {
        self.dir.join("catalog.json")
    }

    //no lookup before agreement
    fn lookup_allowed(&self, explicit: bool) -> bool {
        self.huggingface.load(Ordering::SeqCst) && (explicit || !crate::update::checks_disabled())
    }

    fn catalog_fresh(&self) -> bool {
        std::fs::metadata(self.catalog_path())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age < CATALOG_TTL)
    }

    fn cached_catalog(&self) -> Vec<CatalogModel> {
        let cached: Vec<CatalogModel> = std::fs::read(self.catalog_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        flag_models(merge(static_catalog(), cached), host_memory())
    }

    //cache first, refresh behind
    pub fn catalog(self: &Arc<Self>) -> Vec<CatalogModel> {
        if self.lookup_allowed(false) && !self.catalog_fresh() {
            let llama = self.clone();
            tokio::spawn(async move {
                if let Err(e) = llama.refresh_catalog().await {
                    warn!("could not refresh the model catalog: {e:#}");
                }
            });
        }
        self.cached_catalog()
    }

    //refresh first on open
    pub async fn open_catalog(self: &Arc<Self>) -> Vec<CatalogModel> {
        if self.lookup_allowed(true)
            && !self.catalog_fresh()
            && let Err(e) = self.refresh_catalog().await
        {
            warn!("could not refresh the model catalog: {e:#}");
        }
        self.cached_catalog()
    }

    //popular models, one file each
    async fn refresh_catalog(&self) -> Result<()> {
        let Ok(_running) = self.catalog_refresh.try_lock() else {
            return Ok(());
        };
        let url = reqwest::Url::parse_with_params(
            &format!("{HF}/api/models"),
            &[
                ("filter", "gguf"),
                ("sort", "downloads"),
                ("direction", "-1"),
                ("limit", CATALOG_LISTED),
                ("expand[]", "downloads"),
                ("expand[]", "gated"),
                ("expand[]", "pipeline_tag"),
            ],
        )?;
        let listed: Vec<HfModel> = self
            .http
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        //top mirror wins per family
        //base list takes no slot
        let mut keys: std::collections::HashSet<String> =
            static_catalog().iter().map(|m| model_key(&m.repo)).collect();
        let mut per_family: HashMap<&str, usize> = HashMap::new();
        let mut repos = Vec::new();
        for model in listed.iter().filter(|m| well_known(m)) {
            let name = model_key(&model.id);
            let family = family_of(&name).unwrap_or_default();
            let count = per_family.entry(family).or_default();
            if *count >= FAMILY_MAX || !keys.insert(name) {
                continue;
            }
            *count += 1;
            repos.push(model.id.clone());
            if repos.len() == CATALOG_MAX {
                break;
            }
        }

        let found: Vec<Option<CatalogModel>> = futures_util::stream::iter(repos)
            .map(|repo| async move {
                let files = self.files(&repo).await.ok()?;
                let picked = pick_quant(&files)?;
                Some(CatalogModel {
                    name: repo_name(&repo),
                    repo,
                    file: picked.file.clone(),
                    size: picked.size,
                    fits: false,
                    recommended: false,
                })
            })
            .buffer_unordered(4)
            .collect()
            .await;
        let models: Vec<CatalogModel> = found.into_iter().flatten().collect();
        //empty answer keeps old cache
        ensure!(!models.is_empty(), "no usable model found");
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.catalog_path(), serde_json::to_vec(&models)?)?;
        info!("model catalog refreshed with {} models", models.len());
        Ok(())
    }

    //room left for downloads
    fn disk_room(&self, except: Option<&str>) -> Option<u64> {
        let free = free_disk(&self.dir)?;
        let reserved = self
            .inner
            .lock()
            .unwrap()
            .downloads
            .iter()
            .filter(|(file, d)| d.error.is_none() && Some(file.as_str()) != except)
            .map(|(_, d)| d.total.saturating_sub(d.received))
            .sum();
        Some(disk_room(free, reserved))
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    //sha256:hex from github
    digest: Option<String>,
}

#[derive(Deserialize)]
struct HfModel {
    id: String,
    #[serde(default)]
    downloads: u64,
    //false or gate kind
    #[serde(default)]
    gated: serde_json::Value,
    #[serde(default)]
    pipeline_tag: Option<String>,
}

#[derive(Deserialize)]
struct HfEntry {
    #[serde(rename = "type")]
    kind: String,
    path: String,
    #[serde(default)]
    size: u64,
}

//a build of llama-server for one accelerator
struct Flavor {
    backend: &'static str,
    archive: &'static str,
    //cuda builds ship the runtime apart
    runtime: Option<&'static str>,
}

impl Llama {
    pub fn new(data_dir: &Path, http: reqwest::Client) -> Arc<Self> {
        Arc::new(Self {
            dir: data_dir.join("llama"),
            http,
            inner: Mutex::new(Inner {
                state: State::Idle,
                backend: None,
                build: None,
                latest: None,
                message: None,
                port: None,
                child: None,
                running: None,
                running_models: None,
                downloads: HashMap::new(),
                resolved: None,
            }),
            restarting: tokio::sync::Mutex::new(()),
            hub_enabled: AtomicBool::new(false),
            desktop_enabled: AtomicBool::new(false),
            nightly: AtomicBool::new(false),
            huggingface: AtomicBool::new(false),
            forced: AtomicBool::new(false),
            attached: AtomicU16::new(0),
            bundled: std::sync::OnceLock::new(),
            usage: Default::default(),
            hub_options: Mutex::new(HubSettings::default().model_options()),
            desktop_ctx_size: AtomicU32::new(DEFAULT_CTX_SIZE),
            catalog_refresh: tokio::sync::Mutex::new(()),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.hub_enabled.load(Ordering::SeqCst) || self.desktop_enabled.load(Ordering::SeqCst)
    }

    fn effective_ctx_size(&self) -> u32 {
        let hub_ctx = if self.hub_enabled.load(Ordering::SeqCst) {
            self.hub_options.lock().unwrap().ctx_size
        } else {
            0
        };
        let ctx = if hub_ctx > 0 {
            hub_ctx
        } else {
            self.desktop_ctx_size.load(Ordering::SeqCst)
        };
        if ctx > 0 { ctx } else { DEFAULT_CTX_SIZE }
    }

    fn effective_options(&self) -> ModelOptions {
        let mut opts = *self.hub_options.lock().unwrap();
        opts.ctx_size = self.effective_ctx_size();
        opts
    }

    fn needs_restart(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let current = (self.effective_options(), self.nightly.load(Ordering::SeqCst));
        let inner = self.inner.lock().unwrap();
        match inner.state {
            State::Running | State::Installing => inner.running.as_ref() != Some(&current),
            State::Failed => true,
            State::Idle => false,
        }
    }

    //child matches current config and models
    fn server_matches(&self, installed: &[InstalledModel]) -> bool {
        let current = (self.effective_options(), self.nightly.load(Ordering::SeqCst));
        let snapshot = model_snapshot(installed);
        let mut inner = self.inner.lock().unwrap();
        let matches = inner.state == State::Running
            && inner.port.is_some()
            && inner.running.as_ref() == Some(&current)
            && inner.running_models.as_ref() == Some(&snapshot);
        matches && inner.child.as_mut().is_some_and(ServerProcess::is_alive)
    }

    //off stops when all consumers disable
    pub fn set_enabled(self: &Arc<Self>, on: bool) {
        self.set_hub_enabled(on);
    }

    pub fn set_hub_enabled(self: &Arc<Self>, on: bool) {
        let was_enabled = self.is_enabled();
        self.hub_enabled.store(on, Ordering::SeqCst);
        let now_enabled = self.is_enabled();
        if was_enabled != now_enabled || self.needs_restart() {
            self.refresh();
        }
    }

    pub fn set_desktop_enabled(self: &Arc<Self>, on: bool) {
        let was_enabled = self.is_enabled();
        self.desktop_enabled.store(on, Ordering::SeqCst);
        let now_enabled = self.is_enabled();
        if was_enabled != now_enabled || self.needs_restart() {
            self.refresh();
        }
    }

    //read at the next start
    pub fn set_desktop_ctx_size(&self, ctx_size: u32) {
        self.desktop_ctx_size.store(ctx_size, Ordering::SeqCst);
    }

    //refresh only on effective state changes
    pub fn configure_desktop(self: &Arc<Self>, enabled: bool, ctx_size: u32) {
        let before = (self.is_enabled(), self.effective_ctx_size());
        self.desktop_enabled.store(enabled, Ordering::SeqCst);
        self.desktop_ctx_size.store(ctx_size, Ordering::SeqCst);
        let after = (self.is_enabled(), self.effective_ctx_size());
        if before != after {
            self.refresh();
        }
    }

    pub fn total_memory(&self) -> Option<u64> {
        Some(host_memory()).filter(|total| *total > 0)
    }

    //read at the next start
    pub fn set_options(&self, options: ModelOptions) {
        *self.hub_options.lock().unwrap() = options;
    }

    //read at the next restart
    pub fn set_nightly(&self, on: bool) {
        self.nightly.store(on, Ordering::SeqCst);
    }

    pub fn set_huggingface(&self, on: bool) {
        self.huggingface.store(on, Ordering::SeqCst);
    }

    fn models_dir(&self) -> PathBuf {
        self.dir.join("models")
    }

    //repo each downloaded file came from
    fn sources_path(&self) -> PathBuf {
        self.dir.join("sources.json")
    }

    fn sources(&self) -> HashMap<String, String> {
        std::fs::read(self.sources_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn set_source(&self, file: &str, repo: Option<&str>) -> Result<()> {
        //the inner lock serializes writers
        let _inner = self.inner.lock().unwrap();
        let mut sources = self.sources();
        match repo {
            Some(repo) => sources.insert(file.to_string(), repo.to_string()),
            None => sources.remove(file),
        };
        std::fs::write(self.sources_path(), serde_json::to_vec(&sources)?)?;
        Ok(())
    }

    //the openai endpoint once a model can answer
    pub fn base_url(&self) -> Option<String> {
        match self.attached.load(Ordering::SeqCst) {
            0 => {}
            port => return Some(format!("http://127.0.0.1:{port}/v1")),
        }
        let inner = self.inner.lock().unwrap();
        match (inner.state, inner.port) {
            (State::Running, Some(port)) => Some(format!("http://127.0.0.1:{port}/v1")),
            _ => None,
        }
    }

    //never downloaded nor updated
    pub fn use_bundled(&self, bundled: Bundled) {
        self.inner.lock().unwrap().build = Some(bundled.build.clone());
        let _ = self.bundled.set(bundled);
    }

    pub fn is_bundled(&self) -> bool {
        self.bundled.get().is_some()
    }

    //serve from a llama-server started elsewhere
    #[doc(hidden)]
    pub fn attach(&self, port: u16) {
        self.attached.store(port, Ordering::SeqCst);
    }

    pub fn installed(&self) -> Vec<InstalledModel> {
        let Ok(entries) = std::fs::read_dir(self.models_dir()) else {
            return Vec::new();
        };
        let mut sources = self.sources();
        let mut models: Vec<InstalledModel> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                let (file, size) = if entry.path().is_dir() {
                    //router wants projector beside model
                    let file = format!("{name}.gguf");
                    let size = multimodal_size(&entry.path(), &file)
                        .or_else(|| split_size(&entry.path(), &file))?;
                    (file, size)
                } else {
                    (name, entry.metadata().ok()?.len())
                };
                let repo = sources.remove(&file);
                file.ends_with(".gguf")
                    .then_some(InstalledModel { file, size, repo })
            })
            .collect();
        models.sort_by(|a, b| a.file.cmp(&b.file));
        models
    }

    //folders needing a preset
    #[cfg(test)]
    fn multimodal_names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.models_dir()) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                multimodal_size(&entry.path(), &format!("{name}.gguf")).map(|_| name)
            })
            .collect()
    }

    //older builds lack the websocket
    pub fn supports_realtime(&self) -> bool {
        self.attached.load(Ordering::SeqCst) != 0
            || self
                .inner
                .lock()
                .unwrap()
                .build
                .as_deref()
                .and_then(build_number)
                .is_some_and(|number| number >= REALTIME_BUILD)
    }

    pub fn status(&self) -> LlamaStatus {
        let installed = self.installed();
        let nightly = self.nightly.load(Ordering::SeqCst);
        let bundled = self.is_bundled();
        let inner = self.inner.lock().unwrap();
        let mut downloads: Vec<ModelDownload> = inner
            .downloads
            .iter()
            .map(|(file, d)| ModelDownload {
                repo: d.repo.clone(),
                file: file.clone(),
                received: d.received,
                total: d.total,
                error: d.error.clone(),
            })
            .collect();
        downloads.sort_by(|a, b| a.file.cmp(&b.file));
        let pid = inner.child.as_ref().and_then(|child| child.id());
        let status = LlamaStatus {
            state: inner.state.as_str().into(),
            backend: inner.backend.clone(),
            build: inner.build.clone(),
            latest: inner.latest.clone(),
            channel: (!bundled).then(|| if nightly { "nightly" } else { "stable" }.into()),
            bundled,
            message: inner.message.clone(),
            installed,
            downloads,
            usage: None,
            total_memory: None,
            disk_room: None,
        };
        drop(inner);
        LlamaStatus {
            total_memory: self.total_memory(),
            disk_room: self.disk_room(None),
            usage: pid
                .and_then(|pid| self.usage.measure(&[pid]).into_iter().next())
                .map(|load| HubUsage {
                    cpu: load.cpu,
                    memory: load.memory,
                }),
            ..status
        }
    }

    fn set_state(&self, state: State, message: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        inner.state = state;
        inner.message = message;
    }

    //manual update skips cache
    pub fn update_now(self: &Arc<Self>) {
        if self.is_bundled() {
            return;
        }
        self.forced.store(true, Ordering::SeqCst);
        self.inner.lock().unwrap().resolved = None;
        //the answer already reads installing
        self.set_state(State::Installing, None);
        self.refresh();
    }

    //newest build ignoring the cache
    pub async fn latest_build(&self) -> Result<String> {
        self.inner.lock().unwrap().resolved = None;
        let tag = self.resolve_tag().await?;
        self.inner.lock().unwrap().latest = Some(tag.clone());
        Ok(tag)
    }

    pub fn installed_tags(&self) -> Vec<String> {
        self.installed_builds(None)
            .into_iter()
            .map(|b| b.0)
            .collect()
    }

    //restarts the server so it sees the models on disk
    pub fn refresh(self: &Arc<Self>) {
        let llama = self.clone();
        tokio::spawn(async move {
            let _one = llama.restarting.lock().await;
            let enabled = llama.is_enabled();
            //explicit install needs no model
            let wanted = llama.forced.load(Ordering::SeqCst);
            let installed = llama.installed();
            if !enabled || (installed.is_empty() && !wanted) {
                llama.stop_server();
                llama.set_state(State::Idle, None);
                return;
            }
            //keep healthy server matching current options
            if !wanted && llama.server_matches(&installed) {
                return;
            }
            llama.stop_server();
            if let Err(e) = llama.install_and_start().await {
                warn!("llama.cpp did not start: {e:#}");
                llama.set_state(State::Failed, Some(format!("{e:#}")));
            }
        });
    }

    //ensure local inference server is running
    pub async fn ensure_ready(self: &Arc<Self>) -> Result<String> {
        self.desktop_enabled.store(true, Ordering::SeqCst);
        if self.attached.load(Ordering::SeqCst) != 0
            && let Some(url) = self.base_url()
        {
            return Ok(url);
        }
        let _one = self.restarting.lock().await;
        let installed = self.installed();
        ensure!(!installed.is_empty(), "no models installed");
        if self.server_matches(&installed)
            && let Some(url) = self.base_url()
        {
            return Ok(url);
        }
        self.stop_server();
        if let Err(e) = self.install_and_start().await {
            let message = format!("{e:#}");
            warn!("llama.cpp did not start: {message}");
            self.set_state(State::Failed, Some(message.clone()));
            bail!("{message}");
        }
        self.base_url()
            .ok_or_else(|| anyhow!("llama-server did not report a local port"))
    }

    pub fn stop_server(&self) {
        let proc = {
            let mut inner = self.inner.lock().unwrap();
            inner.port = None;
            inner.running = None;
            inner.running_models = None;
            if inner.state == State::Running {
                inner.state = State::Idle;
            }
            inner.child.take()
        };
        if let Some(proc) = proc {
            proc.stop();
        }
    }

    async fn install_and_start(&self) -> Result<()> {
        self.set_state(State::Installing, None);
        if let Some(bundled) = self.bundled.get() {
            return self.start_bundled(bundled).await;
        }
        //skip lookup when updates are off
        let forced = self.forced.swap(false, Ordering::SeqCst);
        let lookup = if !forced
            && crate::update::checks_disabled()
            && !self.installed_builds(None).is_empty()
        {
            Err(anyhow!("update checks are turned off"))
        } else {
            self.resolve_tag().await
        };
        //keep installed builds when lookup fails
        match lookup {
            Ok(tag) => {
                self.inner.lock().unwrap().latest = Some(tag.clone());
                match self.start_build(&tag).await {
                    Ok(()) => {
                        self.prune(&tag);
                        Ok(())
                    }
                    Err(e) => self.start_older(e, Some(&tag)).await,
                }
            }
            Err(e) => self.start_older(e, None).await,
        }
    }

    //the app updates it with no lookup
    async fn start_bundled(&self, bundled: &Bundled) -> Result<()> {
        let port = self
            .start(&bundled.exe)
            .await
            .with_context(|| format!("bundled llama-server at {}", bundled.exe.display()))?;
        let mut inner = self.inner.lock().unwrap();
        inner.backend = Some(flavors().first().map_or("cpu", |f| f.backend).into());
        inner.port = Some(port);
        inner.build = Some(bundled.build.clone());
        inner.state = State::Running;
        inner.message = None;
        info!("llama.cpp {} runs bundled at port {port}", bundled.build);
        Ok(())
    }

    //fall back to builds on disk
    async fn start_older(&self, failed: anyhow::Error, skipped: Option<&str>) -> Result<()> {
        for (older, backend, exe) in self.installed_builds(skipped) {
            match self.start(&exe).await {
                Ok(port) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.backend = Some(backend.clone());
                    inner.port = Some(port);
                    inner.build = Some(older.clone());
                    inner.state = State::Running;
                    inner.message = Some(match skipped {
                        Some(tag) => format!("{tag} did not start, running {older}"),
                        None if crate::update::checks_disabled() => {
                            format!("update checks are off, running {older}")
                        }
                        None => format!("build lookup failed, running {older}"),
                    });
                    info!("llama.cpp runs on {backend} at port {port} with {older}");
                    drop(inner);
                    self.prune(&older);
                    return Ok(());
                }
                Err(e) => warn!("llama.cpp {older} build failed to start: {e:#}"),
            }
        }
        Err(failed)
    }

    //start the tag on the best backend
    async fn start_build(&self, tag: &str) -> Result<()> {
        let mut last = anyhow!("no llama.cpp build for this computer");
        for flavor in &flavors() {
            let build = match self.install(flavor, tag).await {
                Ok(build) => build,
                Err(e) => {
                    warn!("llama.cpp {} build unavailable: {e:#}", flavor.backend);
                    last = e;
                    continue;
                }
            };
            //a gpu build without a working driver falls back
            match self.start(&build.exe).await {
                Ok(port) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.backend = Some(flavor.backend.into());
                    inner.port = Some(port);
                    inner.build = Some(build.tag);
                    inner.state = State::Running;
                    inner.message = None;
                    info!("llama.cpp runs on {} at port {port}", flavor.backend);
                    return Ok(());
                }
                Err(e) => {
                    warn!("llama.cpp {} build failed to start: {e:#}", flavor.backend);
                    last = e;
                }
            }
        }
        Err(last)
    }

    //resolve the tag for the channel
    async fn resolve_tag(&self) -> Result<String> {
        let nightly = self.nightly.load(Ordering::SeqCst);
        if let Some(tag) = self.cached_tag(nightly) {
            return Ok(tag);
        }
        let tag = if nightly {
            self.newest_nightly().await?
        } else {
            self.release_tag().await?
        };
        self.inner.lock().unwrap().resolved = Some(Resolved {
            at: Instant::now(),
            nightly,
            tag: tag.clone(),
        });
        Ok(tag)
    }

    fn cached_tag(&self, nightly: bool) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        let resolved = inner.resolved.as_ref()?;
        (resolved.nightly == nightly && resolved.at.elapsed() < RESOLVE_TTL)
            .then(|| resolved.tag.clone())
    }

    //the stable release names the build to use
    async fn release_tag(&self) -> Result<String> {
        let stable: Release = self.github(&format!("{RELEASES_API}/latest")).await?;
        let pointer = stable
            .assets
            .iter()
            .find(|a| a.name == "nightly-tag.txt")
            .context("the llama.cpp release names no build")?;
        let tag = String::from_utf8(self.download_verified(pointer).await?)?
            .trim()
            .to_string();
        ensure!(
            tag.bytes().all(|b| b.is_ascii_alphanumeric()),
            "unexpected llama.cpp build {tag}"
        );
        Ok(tag)
    }

    //newest nightly from the release list
    async fn newest_nightly(&self) -> Result<String> {
        let releases: Vec<Release> = self.github(&format!("{RELEASES_API}?per_page=10")).await?;
        pick_nightly(releases.iter().map(|r| r.tag_name.as_str()))
            .map(str::to_string)
            .context("github lists no llama.cpp nightly")
    }

    async fn install(&self, flavor: &Flavor, tag: &str) -> Result<Build> {
        let target = self
            .dir
            .join("server")
            .join(format!("{tag}-{}", flavor.backend));
        if let Some(exe) = find_server(&target) {
            if flavor.runtime.is_some() {
                colocate_runtime(&target, &exe)?;
            }
            return Ok(Build {
                exe,
                tag: tag.to_string(),
            });
        }

        let release: Release = self.github(&format!("{RELEASES_API}/tags/{tag}")).await?;
        let pick = |prefix: &str, suffix: &str| {
            release
                .assets
                .iter()
                .find(|a| a.name.starts_with(prefix) && a.name.ends_with(suffix))
        };
        let archive = pick("llama-", flavor.archive)
            .with_context(|| format!("{} has no {} build", release.tag_name, flavor.backend))?;
        let staging = target.with_extension("partial");
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging)?;
        info!("installing llama.cpp {tag} for {}", flavor.backend);
        extract(
            &archive.name,
            &self.download_verified(archive).await?,
            &staging,
        )?;
        if let Some(runtime) = flavor.runtime {
            let runtime = pick("cudart-", runtime).context("the cuda runtime is missing")?;
            extract(
                &runtime.name,
                &self.download_verified(runtime).await?,
                &staging,
            )?;
        }
        let _ = std::fs::remove_dir_all(&target);
        std::fs::rename(&staging, &target)?;
        let exe = find_server(&target).context("the llama.cpp build has no llama-server")?;
        if flavor.runtime.is_some() {
            colocate_runtime(&target, &exe)?;
        }
        Ok(Build {
            exe,
            tag: tag.to_string(),
        })
    }

    //builds on disk sorted newest first
    fn installed_builds(&self, skip: Option<&str>) -> Vec<(String, String, PathBuf)> {
        let mut builds = Vec::new();
        let Ok(entries) = std::fs::read_dir(self.dir.join("server")) else {
            return builds;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            //interrupted extractions never start
            if name.ends_with(".partial") {
                continue;
            }
            let Some((tag, backend)) = name.split_once('-') else {
                continue;
            };
            if Some(tag) == skip {
                continue;
            }
            if let Some(exe) = find_server(&entry.path()) {
                builds.push((tag.to_string(), backend.to_string(), exe));
            }
        }
        builds.sort_by_key(|b| std::cmp::Reverse(build_number(&b.0)));
        builds
    }

    //keep the running and previous build
    fn prune(&self, current: &str) {
        let Ok(entries) = std::fs::read_dir(self.dir.join("server")) else {
            return;
        };
        let names: Vec<String> = entries
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        for name in stale_builds(names, current) {
            let _ = std::fs::remove_dir_all(self.dir.join("server").join(name));
        }
    }

    async fn github<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        Ok(self
            .http
            .get(url)
            .header("user-agent", "sampler-hub")
            .header("accept", "application/vnd.github+json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    //github publishes a sha256 for every asset
    async fn download_verified(&self, asset: &Asset) -> Result<Vec<u8>> {
        let expected = asset
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .with_context(|| format!("{} has no checksum", asset.name))?
            .to_ascii_lowercase();
        let bytes = self
            .http
            .get(&asset.browser_download_url)
            .header("user-agent", "sampler-hub")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        ensure!(
            hex_sha256(&bytes) == expected,
            "checksum mismatch for {}",
            asset.name
        );
        Ok(bytes.to_vec())
    }

    async fn start(&self, exe: &Path) -> Result<u16> {
        ensure!(self.is_enabled(), "llama.cpp disabled");
        let models = self.models_dir();
        std::fs::create_dir_all(&models)?;
        let port = free_port()?;
        let log = std::fs::File::create(self.dir.join("llama-server.log"))?;
        let presets = self.dir.join("presets.ini");
        let installed = self.installed();
        std::fs::write(&presets, presets_ini(&installed))?;
        let options = self.effective_options();
        let nightly = self.nightly.load(Ordering::SeqCst);
        let mut command = Command::new(exe);
        command
            .arg("--models-dir")
            .arg(&models)
            .arg("--models-preset")
            .arg(&presets)
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .args(["--no-webui", "--models-max", MODELS_MAX])
            .args(option_args(options))
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000);
        let mut child = ServerProcess::spawn(&mut command)?;

        let url = format!("http://127.0.0.1:{port}/v1/models");
        let deadline = tokio::time::Instant::now() + START_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                bail!("llama-server exited with {status}, see llama-server.log");
            }
            let ready = self.http.get(&url).send().await;
            if ready.is_ok_and(|r| r.status().is_success()) {
                break;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "llama-server did not answer"
            );
            tokio::time::sleep(START_POLL).await;
        }
        if !self.is_enabled() {
            child.stop();
            bail!("llama-server stopped while starting");
        }
        let mut inner = self.inner.lock().unwrap();
        inner.child = Some(child);
        inner.running = Some((options, nightly));
        inner.running_models = Some(model_snapshot(&installed));
        Ok(port)
    }

    pub async fn search(&self, query: &str) -> Result<Vec<ModelRepo>> {
        let url = reqwest::Url::parse_with_params(
            &format!("{HF}/api/models"),
            &[
                ("search", query),
                ("filter", "gguf"),
                ("sort", "downloads"),
                ("limit", SEARCH_LIMIT),
            ],
        )?;
        let models: Vec<HfModel> = self
            .http
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(models
            .into_iter()
            .map(|m| ModelRepo {
                repo: m.id,
                downloads: m.downloads,
            })
            .collect())
    }

    //chat models only, shards count as one
    pub async fn files(&self, repo: &str) -> Result<Vec<ModelFile>> {
        check_repo(repo)?;
        let entries = tree(&self.http, repo).await?;
        Ok(repo_models(entries)
            .into_iter()
            .map(|m| ModelFile {
                file: m.name,
                size: m.size,
            })
            .collect())
    }

    pub fn download(self: &Arc<Self>, repo: String, file: String) -> Result<()> {
        check_repo(&repo)?;
        check_file(&file)?;
        self.start_download(repo, file.clone(), file, None)
    }

    pub fn download_for_desktop(
        self: &Arc<Self>,
        repo: String,
        remote_file: String,
        mmproj_remote: Option<String>,
    ) -> Result<()> {
        check_repo(&repo)?;
        let local_file = check_remote_file(&remote_file)?;
        if let Some(ref mmproj) = mmproj_remote {
            check_remote_file(mmproj)?;
        }
        self.start_download(repo, remote_file, local_file, mmproj_remote)
    }

    fn start_download(
        self: &Arc<Self>,
        repo: String,
        remote_file: String,
        local_file: String,
        mmproj_remote: Option<String>,
    ) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .downloads
            .get(&local_file)
            .is_some_and(|d| d.error.is_none())
        {
            return Ok(());
        }
        let llama = self.clone();
        let task = tokio::spawn({
            let (repo, local_file) = (repo.clone(), local_file.clone());
            async move {
                match llama
                    .fetch(&repo, &remote_file, &local_file, mmproj_remote.as_deref())
                    .await
                {
                    Ok(()) => {
                        llama.inner.lock().unwrap().downloads.remove(&local_file);
                        info!("downloaded {local_file}");
                        llama.refresh();
                    }
                    Err(e) => {
                        warn!("download of {local_file} failed: {e:#}");
                        if let Some(d) = llama.inner.lock().unwrap().downloads.get_mut(&local_file) {
                            d.error = Some(format!("{e:#}"));
                        }
                    }
                }
            }
        });
        inner.downloads.insert(
            local_file,
            Download {
                repo,
                received: 0,
                total: 0,
                error: None,
                task: Some(task),
            },
        );
        Ok(())
    }

    //resumes a partial file left by a restart
    async fn fetch(
        &self,
        repo: &str,
        remote_file: &str,
        local_file: &str,
        mmproj_remote: Option<&str>,
    ) -> Result<()> {
        let entries = tree(&self.http, repo).await.unwrap_or_default();
        let plan = plan_download(
            &self.models_dir(),
            repo,
            remote_file,
            local_file,
            mmproj_remote,
            entries,
        );
        let mut done = 0u64;
        //projector first so install stays incomplete
        if let Some((proj_remote, proj_local, proj_size)) = &plan.projector {
            if !plan.dir.join(proj_local).exists() {
                let fetched = self
                    .fetch_into(FetchPiece {
                        repo,
                        remote: proj_remote,
                        dir: &plan.dir,
                        dest: proj_local,
                        key: local_file,
                        done,
                        overall: plan.overall,
                        is_model: false,
                    })
                    .await?;
                done += if plan.overall > 0 { *proj_size } else { fetched };
            } else if plan.overall > 0 {
                done += *proj_size;
            }
        }
        let last_idx = plan.paths.len() - 1;
        for (idx, (path, size)) in plan.paths.iter().enumerate() {
            let dest = if plan.sharded {
                path.rsplit('/').next().unwrap_or(path)
            } else {
                local_file
            };
            let is_last = idx == last_idx;
            //a restart keeps the finished shards
            if !plan.dir.join(dest).exists() {
                let fetched = self
                    .fetch_into(FetchPiece {
                        repo,
                        remote: path,
                        dir: &plan.dir,
                        dest,
                        key: local_file,
                        done,
                        overall: plan.overall,
                        is_model: is_last,
                    })
                    .await?;
                done += if plan.overall > 0 { *size } else { fetched };
            } else {
                if is_last {
                    self.set_source(local_file, Some(repo))?;
                }
                if plan.overall > 0 {
                    done += *size;
                }
            }
        }
        Ok(())
    }

    //key tracks progress in downloads
    async fn fetch_into(&self, piece: FetchPiece<'_>) -> Result<u64> {
        let FetchPiece {
            repo,
            remote,
            dir,
            dest,
            key,
            done,
            overall,
            is_model,
        } = piece;
        std::fs::create_dir_all(dir)?;
        let part = dir.join(format!("{dest}.part"));
        let mut have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        let mut request = self.http.get(format!("{HF}/{repo}/resolve/main/{remote}"));
        if have > 0 {
            request = request.header("range", format!("bytes={have}-"));
        }
        let mut response = request.send().await?.error_for_status()?;
        if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            have = 0;
        }
        let total = have + response.content_length().unwrap_or(0);
        //refused before any byte is written
        let needed = total.saturating_sub(have);
        if let Some(room) = self.disk_room(Some(key)) {
            ensure!(
                needed <= room,
                "not enough disk space on the hub, {:.1} GB needed",
                needed as f64 / 1e9
            );
        }
        let mut out = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(have > 0)
            .truncate(have == 0)
            .open(&part)
            .await?;
        let shown = overall.max(done + total);
        let mut received = have;
        self.progress(key, done + received, shown);
        while let Some(chunk) = response.chunk().await? {
            out.write_all(&chunk).await?;
            received += chunk.len() as u64;
            self.progress(key, done + received, shown);
        }
        out.flush().await?;
        drop(out);
        ensure!(total == 0 || received == total, "the download ended early");
        if is_model {
            self.set_source(key, Some(repo))?;
        }
        std::fs::rename(&part, dir.join(dest))?;
        Ok(if total > 0 { total } else { received })
    }

    fn progress(&self, file: &str, received: u64, total: u64) {
        if let Some(d) = self.inner.lock().unwrap().downloads.get_mut(file) {
            d.received = received;
            d.total = total;
        }
    }

    pub fn cancel(&self, file: &str) -> Result<()> {
        check_file(file)?;
        if let Some(d) = self.inner.lock().unwrap().downloads.remove(file)
            && let Some(task) = d.task
        {
            task.abort();
        }
        let _ = remove_file_retry(&self.models_dir().join(format!("{file}.part")));
        //drop half downloaded folder
        let dir = self.models_dir().join(file.trim_end_matches(".gguf"));
        if dir.is_dir() && multimodal_size(&dir, file).is_none() && split_size(&dir, file).is_none()
        {
            let _ = remove_dir_all_retry(&dir);
        }
        Ok(())
    }

    pub fn delete(self: &Arc<Self>, file: &str) -> Result<()> {
        check_file(file)?;
        //windows keeps a loaded model locked
        self.stop_server();
        let folder = self.models_dir().join(file.trim_end_matches(".gguf"));
        if folder.is_dir() {
            remove_dir_all_retry(&folder)
        } else {
            remove_file_retry(&self.models_dir().join(file))
        }
        .with_context(|| format!("cannot delete {file}"))?;
        self.set_source(file, None)?;
        self.refresh();
        Ok(())
    }
}

struct FetchPiece<'a> {
    repo: &'a str,
    remote: &'a str,
    dir: &'a Path,
    dest: &'a str,
    key: &'a str,
    done: u64,
    overall: u64,
    is_model: bool,
}

struct DownloadPlan {
    dir: PathBuf,
    sharded: bool,
    projector: Option<(String, String, u64)>,
    paths: Vec<(String, u64)>,
    overall: u64,
}

fn plan_download(
    models_dir: &Path,
    repo: &str,
    remote_file: &str,
    local_file: &str,
    mmproj_remote: Option<&str>,
    entries: Vec<HfEntry>,
) -> DownloadPlan {
    let mut proj_remote = mmproj_remote
        .map(str::to_string)
        .or_else(|| companion(repo, local_file));
    let mut proj_size = 0u64;
    if let Some(ref target) = proj_remote
        && let Some(entry) = entries
            .iter()
            .find(|e| e.kind == "file" && e.path == *target)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.kind == "file" && e.path.rsplit('/').next() == Some(target.as_str()))
            })
    {
        proj_remote = Some(entry.path.clone());
        proj_size = entry.size;
    }
    let mut models = repo_models(entries);
    let found = models
        .iter()
        .position(|m| m.paths.iter().any(|(p, _)| p == remote_file))
        .or_else(|| models.iter().position(|m| m.name == local_file));
    let paths = found.map_or_else(
        || vec![(remote_file.to_string(), 0)],
        |idx| models.swap_remove(idx).paths,
    );
    let sharded = paths.len() > 1;
    let projector = proj_remote.map(|remote| (remote, format!("mmproj-{local_file}"), proj_size));
    //router groups projector and shards
    let dir = if sharded || projector.is_some() {
        models_dir.join(local_file.trim_end_matches(".gguf"))
    } else {
        models_dir.to_path_buf()
    };
    let overall = proj_size + paths.iter().map(|(_, size)| *size).sum::<u64>();
    DownloadPlan {
        dir,
        sharded,
        projector,
        paths,
        overall,
    }
}

fn remove_file_retry(path: &Path) -> std::io::Result<()> {
    let mut attempts = 0;
    loop {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e)
                if cfg!(windows)
                    && attempts < 10
                    && e.kind() != std::io::ErrorKind::NotFound =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
                if !path.exists() {
                    return Ok(());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

fn remove_dir_all_retry(path: &Path) -> std::io::Result<()> {
    let mut attempts = 0;
    loop {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e)
                if cfg!(windows)
                    && attempts < 10
                    && e.kind() != std::io::ErrorKind::NotFound =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
                if !path.exists() {
                    return Ok(());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

//projector beside its model
fn companion(repo: &str, file: &str) -> Option<String> {
    MULTIMODAL_REPOS
        .contains(&repo)
        .then(|| format!("mmproj-{file}"))
}

//none unless both files exist
fn multimodal_size(dir: &Path, file: &str) -> Option<u64> {
    let model = std::fs::metadata(dir.join(file))
        .ok()
        .map(|m| m.len())
        .or_else(|| split_size(dir, file))?;
    let projector = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .find(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("mmproj-") && name.ends_with(".gguf")
        })?
        .metadata()
        .ok()?
        .len();
    Some(model + projector)
}

//stem, index and count
fn shard_of(name: &str) -> Option<(String, u32, u32)> {
    let (rest, total) = name.strip_suffix(".gguf")?.rsplit_once("-of-")?;
    let (stem, index) = rest.rsplit_once('-')?;
    let number = |s: &str| -> Option<u32> {
        if s.len() == 5 && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    Some((format!("{stem}.gguf"), number(index)?, number(total)?))
}

//none unless every shard exists
fn split_size(dir: &Path, file: &str) -> Option<u64> {
    let mut size = 0;
    let mut shards = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((joined, _, total)) = shard_of(&name)
            && joined == file
        {
            size += entry.metadata().ok()?.len();
            shards.push(total);
        }
    }
    let total = *shards.first()?;
    (shards.len() == total as usize && shards.iter().all(|t| *t == total)).then_some(size)
}

//one path per shard
struct RepoModel {
    name: String,
    size: u64,
    paths: Vec<(String, u64)>,
}

//quants may be nested or split
fn repo_models(entries: Vec<HfEntry>) -> Vec<RepoModel> {
    let mut models = Vec::new();
    let mut split: BTreeMap<String, Vec<(u32, u32, String, u64)>> = BTreeMap::new();
    for entry in entries.into_iter().filter(|e| e.kind == "file") {
        let name = entry.path.rsplit('/').next().unwrap_or(&entry.path);
        if !name.ends_with(".gguf")
            || COMPANIONS.iter().any(|p| name.starts_with(p))
            //some repos suffix the vision projector
            || name.contains("-mmproj")
        {
            continue;
        }
        if let Some((joined, index, total)) = shard_of(name) {
            split
                .entry(joined)
                .or_default()
                .push((index, total, entry.path, entry.size));
        } else if check_file(name).is_ok() {
            models.push(RepoModel {
                name: name.to_string(),
                size: entry.size,
                paths: vec![(entry.path, entry.size)],
            });
        }
    }
    for (name, mut shards) in split {
        shards.sort();
        let total = shards[0].1;
        let complete = shards.len() == total as usize
            && shards
                .iter()
                .enumerate()
                .all(|(i, s)| s.1 == total && s.0 as usize == i + 1);
        if complete && check_file(&name).is_ok() {
            models.push(RepoModel {
                name,
                size: shards.iter().map(|s| s.3).sum(),
                paths: shards.into_iter().map(|s| (s.2, s.3)).collect(),
            });
        }
    }
    models
}

//disable reasoning only on listed repos
fn presets_ini(models: &[InstalledModel]) -> String {
    models
        .iter()
        .filter(|m| {
            m.repo
                .as_deref()
                .is_some_and(|repo| MULTIMODAL_REPOS.contains(&repo))
        })
        .map(|m| format!("[{}]\nreasoning = off\n", m.file.trim_end_matches(".gguf")))
        .collect::<Vec<_>>()
        .join("\n")
}

//best accelerator first, the cpu build always works
fn flavors() -> Vec<Flavor> {
    let mut list = Vec::new();
    let flavor = |backend, archive, runtime| Flavor {
        backend,
        archive,
        runtime,
    };
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => {
            if Path::new(r"C:\Windows\System32\nvcuda.dll").exists() {
                list.push(flavor(
                    "cuda",
                    "-bin-win-cuda-12.4-x64.zip",
                    Some("-bin-win-cuda-12.4-x64.zip"),
                ));
            }
            if Path::new(r"C:\Windows\System32\vulkan-1.dll").exists() {
                list.push(flavor("vulkan", "-bin-win-vulkan-x64.zip", None));
            }
            list.push(flavor("cpu", "-bin-win-cpu-x64.zip", None));
        }
        ("linux", "x86_64") => {
            if Path::new("/proc/driver/nvidia/version").exists() {
                list.push(flavor(
                    "cuda",
                    "-bin-ubuntu-cuda-12.8-x64.tar.gz",
                    Some("-bin-ubuntu-cuda-12.8-x64.tar.gz"),
                ));
            }
            if has_vulkan_linux() {
                list.push(flavor("vulkan", "-bin-ubuntu-vulkan-x64.tar.gz", None));
            }
            list.push(flavor("cpu", "-bin-ubuntu-x64.tar.gz", None));
        }
        ("linux", "aarch64") => {
            if has_vulkan_linux() {
                list.push(flavor("vulkan", "-bin-ubuntu-vulkan-arm64.tar.gz", None));
            }
            list.push(flavor("cpu", "-bin-ubuntu-arm64.tar.gz", None));
        }
        ("macos", "aarch64") => list.push(flavor("metal", "-bin-macos-arm64.tar.gz", None)),
        ("macos", "x86_64") => list.push(flavor("cpu", "-bin-macos-x64.tar.gz", None)),
        _ => {}
    }
    list
}

fn has_vulkan_linux() -> bool {
    //skip vulkan without a drm device
    Path::new("/dev/dri").exists()
        && [
            "/usr/lib64/libvulkan.so.1",
            "/usr/lib/x86_64-linux-gnu/libvulkan.so.1",
            "/usr/lib/aarch64-linux-gnu/libvulkan.so.1",
            "/usr/lib/libvulkan.so.1",
        ]
        .iter()
        .any(|path| Path::new(path).exists())
}

pub(crate) fn extract(name: &str, bytes: &[u8], into: &Path) -> Result<()> {
    if name.ends_with(".zip") {
        zip::ZipArchive::new(std::io::Cursor::new(bytes))?.extract(into)?;
    } else {
        tar::Archive::new(flate2::read::GzDecoder::new(bytes)).unpack(into)?;
    }
    Ok(())
}

//cuda runtime unpacks in its own folder
fn colocate_runtime(dir: &Path, exe: &Path) -> Result<()> {
    let Some(bin) = exe.parent() else {
        return Ok(());
    };
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next)?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path != bin {
                    stack.push(path);
                }
            } else if path
                .file_name()
                .and_then(|f| f.to_str())
                .is_some_and(|f| f.starts_with("libcu"))
            {
                let moved = bin.join(entry.file_name());
                if !moved.exists() {
                    std::fs::rename(&path, moved)?;
                }
            }
        }
    }
    Ok(())
}

//archives may nest the binaries in a folder
fn find_server(dir: &Path) -> Option<PathBuf> {
    let name = server_name();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|f| f == name) {
                return Some(path);
            }
        }
    }
    None
}

//nightly builds are named b11669
fn build_number(name: &str) -> Option<u64> {
    name.strip_prefix('b')?.parse().ok()
}

//the server binary inside a build
fn server_name() -> &'static str {
    if cfg!(windows) {
        "llama-server.exe"
    } else {
        "llama-server"
    }
}

//highest nightly among release names
fn pick_nightly<'a>(tags: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    tags.into_iter()
        .filter_map(|name| Some((build_number(name)?, name)))
        .max_by_key(|(number, _)| *number)
        .map(|(_, name)| name)
}

//stale build folders to delete
fn stale_builds(names: Vec<String>, current: &str) -> Vec<String> {
    let mut newest: Option<(u64, String)> = None;
    for name in &names {
        let Some((tag, _)) = name.split_once('-') else {
            continue;
        };
        if tag == current {
            continue;
        }
        let Some(number) = build_number(tag) else {
            continue;
        };
        if newest.as_ref().is_none_or(|(kept, _)| number > *kept) {
            newest = Some((number, tag.to_string()));
        }
    }
    let keep = newest.map(|(_, tag)| tag);
    names
        .into_iter()
        .filter(|name| {
            let tag = name.split_once('-').map_or(name.as_str(), |(tag, _)| tag);
            tag != current && keep.as_deref() != Some(tag)
        })
        .collect()
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

//owner/name from hugging face, nothing else
fn check_repo(repo: &str) -> Result<()> {
    let ok_part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match repo.split_once('/') {
        Some((owner, name)) if ok_part(owner) && ok_part(name) => Ok(()),
        _ => Err(anyhow!("invalid model repository {repo}")),
    }
}

//a plain gguf file name, never a path
fn check_file(file: &str) -> Result<()> {
    let plain = !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if plain && file.ends_with(".gguf") {
        Ok(())
    } else {
        Err(anyhow!("invalid model file {file}"))
    }
}

//safe relative hugging face gguf path
fn check_remote_file(remote: &str) -> Result<String> {
    ensure!(
        !remote.is_empty() && !remote.starts_with('/') && !remote.contains('\\'),
        "invalid model file {remote}"
    );
    let mut last = "";
    for segment in remote.split('/') {
        ensure!(
            !segment.is_empty()
                && !segment.starts_with('.')
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "invalid model file {remote}"
        );
        last = segment;
    }
    check_file(last)?;
    //sharded downloads map to joined name
    let local = shard_of(last).map_or_else(|| last.to_string(), |(joined, _, _)| joined);
    check_file(&local)?;
    Ok(local)
}

//admins manage the models from their devices
#[derive(Clone)]
pub struct Models {
    pub llama: Arc<Llama>,
}

impl std::fmt::Debug for Models {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Models")
    }
}

impl Protocol for Models {
    const ACCESS: Access = Access::Scope(SCOPE_ADMIN);

    async fn serve<R, W>(&self, _peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        while let Some(request) = read_frame(&mut reader).await? {
            let response = match self.handle(request).await {
                Ok(response) => response,
                Err(e) => ModelsResponse::Error {
                    message: format!("{e:#}"),
                },
            };
            write_frame(&mut writer, &response).await?;
        }
        Ok(())
    }
}

impl Models {
    async fn handle(&self, request: ModelsRequest) -> Result<ModelsResponse> {
        let status = |llama: &Llama| ModelsResponse::Status {
            status: Box::new(llama.status()),
        };
        Ok(match request {
            ModelsRequest::Catalog { refresh } => ModelsResponse::Catalog {
                models: if refresh {
                    self.llama.open_catalog().await
                } else {
                    self.llama.catalog()
                },
            },
            ModelsRequest::Search { query } => ModelsResponse::Repos {
                repos: self.llama.search(&query).await?,
            },
            ModelsRequest::Files { repo } => ModelsResponse::Files {
                files: self.llama.files(&repo).await?,
            },
            ModelsRequest::Download { repo, file } => {
                self.llama.download(repo, file)?;
                status(&self.llama)
            }
            ModelsRequest::Cancel { file } => {
                self.llama.cancel(&file)?;
                status(&self.llama)
            }
            ModelsRequest::Delete { file } => {
                self.llama.delete(&file)?;
                status(&self.llama)
            }
            ModelsRequest::Status => status(&self.llama),
            ModelsRequest::UpdateLlama => {
                ensure!(
                    !self.llama.is_bundled(),
                    "llama.cpp comes with the app and updates with it"
                );
                self.llama.update_now();
                status(&self.llama)
            }
            ModelsRequest::CheckLlama => {
                ensure!(
                    !self.llama.is_bundled(),
                    "llama.cpp comes with the app and updates with it"
                );
                self.llama.latest_build().await?;
                status(&self.llama)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_shards_make_one_model() {
        let entry = |path: &str, size| HfEntry {
            kind: "file".into(),
            path: path.into(),
            size,
        };
        let models = repo_models(vec![
            entry("mmproj-F16.gguf", 1),
            entry("Q8_0/m-Q8_0.gguf", 8),
            entry("UD-Q4/m-UD-Q4-00002-of-00002.gguf", 3),
            entry("UD-Q4/m-UD-Q4-00001-of-00002.gguf", 5),
            entry("UD-Q2/m-UD-Q2-00001-of-00002.gguf", 2),
            entry("MTP/mtp-m.gguf", 1),
        ]);
        let found: Vec<_> = models.iter().map(|m| (m.name.as_str(), m.size)).collect();
        //incomplete shards are left out
        assert_eq!(found, [("m-Q8_0.gguf", 8), ("m-UD-Q4.gguf", 8)]);
        assert_eq!(models[1].paths[0].0, "UD-Q4/m-UD-Q4-00001-of-00002.gguf");
    }

    #[test]
    fn names_stay_inside_the_models_dir() {
        assert!(check_file("Qwen3.5-0.8B-Q4_0.gguf").is_ok());
        assert!(check_file("../evil.gguf").is_err());
        assert!(check_file("dir/model.gguf").is_err());
        assert!(check_file("model.bin").is_err());
        assert!(check_repo("ggml-org/gemma-4-E2B-it-GGUF").is_ok());
        assert!(check_repo("ggml-org/../x").is_err());
        assert!(check_repo("noslash").is_err());
    }

    fn sized(sizes: &[u64]) -> Vec<CatalogModel> {
        sizes
            .iter()
            .map(|&size| CatalogModel {
                repo: "a/b".into(),
                file: "b.gguf".into(),
                name: "b".into(),
                size,
                fits: false,
                recommended: false,
            })
            .collect()
    }

    #[test]
    fn catalog_flags_follow_the_memory() {
        //16 gb fits 8, recommends 4
        let gb = 1_000_000_000;
        let models = flag_models(sized(&[20 * gb, 3 * gb, 8 * gb, 5 * gb]), 16 * gb);
        let sizes: Vec<u64> = models.iter().map(|m| m.size / gb).collect();
        assert_eq!(sizes, [3, 5, 8, 20]);
        let fits: Vec<bool> = models.iter().map(|m| m.fits).collect();
        assert_eq!(fits, [true, true, true, false]);
        let picked: Vec<bool> = models.iter().map(|m| m.recommended).collect();
        assert_eq!(picked, [true, false, false, false]);
        //tiny machine still gets the smallest
        let models = flag_models(sized(&[3 * gb, 5 * gb]), gb);
        assert!(models[0].recommended && !models[1].recommended && !models[0].fits);
        //big machine, largest under a quarter
        let models = flag_models(sized(&[3 * gb, 5 * gb, 8 * gb, 20 * gb]), 64 * gb);
        assert_eq!(models.iter().filter(|m| m.recommended).count(), 1);
        assert!(models[2].recommended && models[2].fits && models[3].fits);
        //unknown memory rules nothing out
        let models = flag_models(sized(&[3 * gb, 50 * gb]), 0);
        assert!(models.iter().all(|m| m.fits) && models[0].recommended);
        assert!(flag_models(Vec::new(), gb).is_empty());
    }

    #[test]
    fn catalog_files_are_valid() {
        for model in static_catalog() {
            assert!(check_repo(&model.repo).is_ok(), "{}", model.repo);
            assert!(check_file(&model.file).is_ok(), "{}", model.file);
        }
    }

    #[test]
    fn nightly_picks_the_highest_build() {
        assert_eq!(pick_nightly(["v0.7.0", "b11818", "b11819"]), Some("b11819"));
        assert_eq!(pick_nightly(["v0.7.0"]), None);
        assert_eq!(build_number("b11669"), Some(11669));
        assert_eq!(build_number("v0.7.0"), None);
    }

    #[test]
    fn prune_keeps_the_running_build_and_the_one_before() {
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect();
        assert!(stale_builds(names(&["b11669-vulkan", "b11819-vulkan"]), "b11819").is_empty());
        assert_eq!(
            stale_builds(
                names(&["b11600-vulkan", "b11669-vulkan", "b11819-vulkan"]),
                "b11819"
            ),
            ["b11600-vulkan"]
        );
    }

    #[tokio::test]
    async fn older_builds_come_after_the_newest() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-builds-{}", std::process::id()));
        let server = dir.join("llama").join("server");
        for name in ["b11669-vulkan", "b11819-vulkan", "b11600-cpu"] {
            let build = server.join(name);
            std::fs::create_dir_all(&build).unwrap();
            std::fs::write(build.join(server_name()), b"").unwrap();
        }
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        let names = |skip| {
            llama
                .installed_builds(skip)
                .into_iter()
                .map(|(tag, backend, _)| format!("{tag}-{backend}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(Some("b11819")), ["b11669-vulkan", "b11600-cpu"]);
        assert_eq!(names(None)[0], "b11819-vulkan");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lfm3_models_come_with_their_projector() {
        assert_eq!(
            companion("LiquidAI/LFM3-Audio-2B-GGUF", "LFM3-Audio-2B-Q4_K_M.gguf"),
            Some("mmproj-LFM3-Audio-2B-Q4_K_M.gguf".into())
        );
        assert_eq!(companion("ggml-org/gemma-4-E2B-it-GGUF", "a.gguf"), None);
        let model = |file: &str, repo: Option<&str>| InstalledModel {
            file: file.into(),
            size: 1,
            repo: repo.map(Into::into),
        };
        assert_eq!(
            presets_ini(&[
                model("LFM3-Audio-2B-Q4_K_M.gguf", Some("LiquidAI/LFM3-Audio-2B-GGUF")),
                model("gemma-4-E2B-it-Q4_0.gguf", Some("ggml-org/gemma-4-E2B-it-GGUF")),
                model("Qwen3.5-9B-Q4_K_M.gguf", Some("unsloth/Qwen3.5-9B-GGUF")),
                model("custom-mm.gguf", None),
                model("LFM3-Omni-2B-Q4_K_M.gguf", Some("LiquidAI/LFM3-Omni-2B-GGUF")),
            ]),
            "[LFM3-Audio-2B-Q4_K_M]
reasoning = off

[LFM3-Omni-2B-Q4_K_M]
reasoning = off
"
        );
    }

    #[test]
    fn remote_paths_validate_segments_and_basename() {
        assert_eq!(check_remote_file("model.gguf").unwrap(), "model.gguf");
        assert_eq!(
            check_remote_file("Q4_K_M/model-Q4_K_M.gguf").unwrap(),
            "model-Q4_K_M.gguf"
        );
        assert_eq!(
            check_remote_file("a/b/mmproj-F16.gguf").unwrap(),
            "mmproj-F16.gguf"
        );
        assert_eq!(
            check_remote_file("UD-Q4/model-00001-of-00002.gguf").unwrap(),
            "model.gguf"
        );
        assert!(check_remote_file("-00001-of-00002.gguf").is_err());
        assert!(check_remote_file("").is_err());
        assert!(check_remote_file("/abs/model.gguf").is_err());
        assert!(check_remote_file("dir\\model.gguf").is_err());
        assert!(check_remote_file("../evil.gguf").is_err());
        assert!(check_remote_file("dir/../evil.gguf").is_err());
        assert!(check_remote_file("dir//model.gguf").is_err());
        assert!(check_remote_file("dir/.hidden.gguf").is_err());
        assert!(check_remote_file("dir/model.bin").is_err());
    }

    #[test]
    fn download_plan_handles_nested_and_sharded_mmproj() {
        let models_dir = Path::new("models");
        let entry = |path: &str, size| HfEntry {
            kind: "file".into(),
            path: path.into(),
            size,
        };
        let nested = plan_download(
            models_dir,
            "unsloth/gemma-4-E2B-it-GGUF",
            "UD-Q4_K_XL/gemma-4-E2B-it-UD-Q4_K_XL.gguf",
            "gemma-4-E2B-it-UD-Q4_K_XL.gguf",
            Some("vision/mmproj-F16.gguf"),
            vec![
                entry("UD-Q4_K_XL/gemma-4-E2B-it-UD-Q4_K_XL.gguf", 2000),
                entry("vision/mmproj-F16.gguf", 500),
            ],
        );
        assert!(!nested.sharded);
        assert_eq!(nested.dir, models_dir.join("gemma-4-E2B-it-UD-Q4_K_XL"));
        assert_eq!(
            nested.projector,
            Some((
                "vision/mmproj-F16.gguf".into(),
                "mmproj-gemma-4-E2B-it-UD-Q4_K_XL.gguf".into(),
                500
            ))
        );
        assert_eq!(
            nested.paths,
            [("UD-Q4_K_XL/gemma-4-E2B-it-UD-Q4_K_XL.gguf".into(), 2000)]
        );
        assert_eq!(nested.overall, 2500);

        let sharded = plan_download(
            models_dir,
            "unsloth/Qwen3.5-27B-GGUF",
            "m-UD-Q4.gguf",
            "m-UD-Q4.gguf",
            Some("mmproj-BF16.gguf"),
            vec![
                entry("UD-Q4/m-UD-Q4-00001-of-00002.gguf", 1000),
                entry("UD-Q4/m-UD-Q4-00002-of-00002.gguf", 800),
                entry("mmproj-BF16.gguf", 400),
            ],
        );
        assert!(sharded.sharded);
        assert_eq!(sharded.dir, models_dir.join("m-UD-Q4"));
        assert_eq!(
            sharded.projector,
            Some(("mmproj-BF16.gguf".into(), "mmproj-m-UD-Q4.gguf".into(), 400))
        );
        assert_eq!(sharded.paths.len(), 2);
        assert_eq!(sharded.overall, 2200);

        //keep nested path when lookup fails
        let fallback = plan_download(
            models_dir,
            "a/b",
            "Q4_K_M/m.gguf",
            "m.gguf",
            None,
            Vec::new(),
        );
        assert_eq!(fallback.dir, models_dir);
        assert_eq!(fallback.paths, [("Q4_K_M/m.gguf".into(), 0)]);
    }

    #[tokio::test]
    async fn installed_reads_sharded_multimodal_folder() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-sharded-mm-{}", std::process::id()));
        let folder = dir.join("llama").join("models").join("Qwen-VL-Q4");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("Qwen-VL-Q4-00001-of-00002.gguf"), [0u8; 6]).unwrap();
        std::fs::write(folder.join("Qwen-VL-Q4-00002-of-00002.gguf"), [0u8; 4]).unwrap();
        std::fs::write(folder.join("mmproj-Qwen-VL-Q4.gguf"), [0u8; 5]).unwrap();
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        let installed = llama.installed();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].file, "Qwen-VL-Q4.gguf");
        assert_eq!(installed[0].size, 15);
        assert_eq!(llama.multimodal_names(), ["Qwen-VL-Q4"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn installed_reads_the_multimodal_folder() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-mm-{}", std::process::id()));
        let models = dir.join("llama").join("models");
        let folder = models.join("LFM3-Omni-2B-Q4_K_M");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("LFM3-Omni-2B-Q4_K_M.gguf"), [0u8; 10]).unwrap();
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        //no projector means not installed
        assert!(llama.installed().is_empty());
        std::fs::write(folder.join("mmproj-LFM3-Omni-2B-Q4_K_M.gguf"), [0u8; 4]).unwrap();
        let installed = llama.installed();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].file, "LFM3-Omni-2B-Q4_K_M.gguf");
        assert_eq!(installed[0].size, 14);
        assert_eq!(llama.multimodal_names(), ["LFM3-Omni-2B-Q4_K_M"]);
        llama.delete("LFM3-Omni-2B-Q4_K_M.gguf").unwrap();
        assert!(!folder.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bundled_server_is_never_downloaded() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-bundled-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        llama.use_bundled(Bundled {
            exe: dir.join("missing-llama-server"),
            build: "b12000".into(),
        });
        let error = llama.install_and_start().await.unwrap_err();
        //a lookup or download would fail differently
        assert!(format!("{error:#}").contains("bundled llama-server"));
        let status = llama.status();
        assert!(status.bundled);
        assert!(status.channel.is_none() && status.latest.is_none());
        assert_eq!(status.build.as_deref(), Some("b12000"));
        let models = Models { llama };
        let refused = models.handle(ModelsRequest::UpdateLlama).await;
        assert!(refused.is_err());
        let refused = models.handle(ModelsRequest::CheckLlama).await;
        assert!(refused.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_names_the_channel() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-status-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        assert_eq!(llama.status().channel.as_deref(), Some("stable"));
        llama.set_nightly(true);
        let status = llama.status();
        assert_eq!(status.channel.as_deref(), Some("nightly"));
        assert!(status.build.is_none());
        assert!(status.total_memory.is_some());
        assert!(status.disk_room.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hf(id: &str, gated: serde_json::Value, pipeline: Option<&str>) -> HfModel {
        HfModel {
            id: id.into(),
            downloads: 0,
            gated,
            pipeline_tag: pipeline.map(Into::into),
        }
    }

    #[test]
    fn well_known_families_only() {
        let open = || serde_json::Value::Bool(false);
        assert!(well_known(&hf("unsloth/Qwen3-8B-GGUF", open(), None)));
        assert!(well_known(&hf("ggml-org/gemma-4-E2B-it-GGUF", open(), Some("image-text-to-text"))));
        //each rejected kind must fail
        assert!(!well_known(&hf("someone/Qwen3-8B-GGUF", open(), None)));
        assert!(!well_known(&hf("unsloth/Qwen3-8B-GGUF", "auto".into(), None)));
        assert!(!well_known(&hf("unsloth/Qwen3-8B-GGUF", open(), Some("text-to-speech"))));
        assert!(!well_known(&hf("unsloth/Hermes-3-GGUF", open(), None)));
        assert!(!well_known(&hf("unsloth/Qwen3-Embedding-8B-GGUF", open(), None)));
    }

    #[test]
    fn mirrors_share_a_key() {
        assert_eq!(model_key("bartowski/Qwen_Qwen3-8B-GGUF"), "qwen3-8b");
        assert_eq!(model_key("unsloth/Qwen3-8B-GGUF"), "qwen3-8b");
        assert_eq!(repo_name("unsloth/Qwen3-8B-GGUF"), "Qwen3-8B");
        assert_eq!(repo_name("ggml-org/gemma-4-E2B-it-GGUF"), "gemma-4-E2B-it");
    }

    #[test]
    fn quant_prefers_q4_k_m() {
        let file = |name: &str, size: u64| ModelFile {
            file: name.into(),
            size,
        };
        let gb = 1_000_000_000;
        let files = [
            file("m-Q8_0.gguf", 8 * gb),
            file("m-Q4_0.gguf", 4 * gb),
            file("m-Q4_K_M.gguf", 5 * gb),
        ];
        assert_eq!(pick_quant(&files).unwrap().file, "m-Q4_K_M.gguf");
        assert_eq!(pick_quant(&files[..2]).unwrap().file, "m-Q4_0.gguf");
        assert!(pick_quant(&files[..1]).is_none());
        //tiny test files are skipped
        assert!(pick_quant(&[file("m-Q4_K_M.gguf", 1000)]).is_none());
    }

    #[test]
    fn static_catalog_is_the_base() {
        let base = static_catalog();
        assert_eq!(merge(base.clone(), Vec::new()).len(), base.len());
        let first = base[0].clone();
        let mirror = CatalogModel {
            repo: format!("mirror/{}", first.repo.rsplit('/').next().unwrap()),
            file: "other.gguf".into(),
            ..first.clone()
        };
        let fresh = CatalogModel {
            repo: "unsloth/Qwen3-8B-GGUF".into(),
            file: "Qwen3-8B-Q4_K_M.gguf".into(),
            ..first
        };
        let merged = merge(base.clone(), vec![mirror, fresh]);
        assert_eq!(merged.len(), base.len() + 1);
    }

    #[tokio::test]
    async fn cached_catalog_is_served() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-catalog-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        let cached = CatalogModel {
            repo: "unsloth/Qwen3-8B-GGUF".into(),
            file: "Qwen3-8B-Q4_K_M.gguf".into(),
            name: "Qwen3-8B".into(),
            size: 5_000_000_000,
            fits: false,
            recommended: false,
        };
        std::fs::create_dir_all(llama.catalog_path().parent().unwrap()).unwrap();
        std::fs::write(llama.catalog_path(), serde_json::to_vec(&[&cached]).unwrap()).unwrap();
        let models = llama.catalog();
        assert!(models.iter().any(|m| m.file == cached.file));
        assert_eq!(models.len(), static_catalog().len() + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lookups_wait_for_the_agreement() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-consent-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        assert!(!llama.lookup_allowed(true));
        llama.set_huggingface(true);
        assert!(llama.lookup_allowed(true));
        //explicit ignores automatic checks
        crate::update::set_automatic(false);
        assert!(!llama.lookup_allowed(false));
        assert!(llama.lookup_allowed(true));
        crate::update::set_automatic(true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_room_keeps_headroom() {
        let gb = 1_000_000_000;
        assert_eq!(disk_room(10 * gb, 3 * gb), 6 * gb);
        assert_eq!(disk_room(gb / 2, 0), 0);
        assert!(free_disk(&std::env::temp_dir()).is_some());
    }

    #[tokio::test]
    async fn split_enablement_and_ctx_precedence() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-split-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        assert!(!llama.is_enabled());
        assert_eq!(llama.effective_ctx_size(), DEFAULT_CTX_SIZE);
        assert!(llama.total_memory().is_some());

        llama.set_desktop_ctx_size(16384);
        assert_eq!(llama.effective_ctx_size(), 16384);

        //hub options keep desktop ctx intact
        llama.set_options(ModelOptions {
            ctx_size: 4096,
            keep_alive: 120,
            parallel: 2,
        });
        assert_eq!(llama.effective_ctx_size(), 16384);

        llama.set_hub_enabled(true);
        assert!(llama.is_enabled());
        assert_eq!(llama.effective_ctx_size(), 4096);

        //zero hub ctx falls back cleanly
        llama.set_options(ModelOptions {
            ctx_size: 0,
            keep_alive: 120,
            parallel: 2,
        });
        assert_eq!(llama.effective_ctx_size(), 16384);

        llama.set_desktop_enabled(true);
        llama.set_hub_enabled(false);
        assert!(llama.is_enabled());
        llama.set_desktop_ctx_size(0);
        assert_eq!(llama.effective_ctx_size(), DEFAULT_CTX_SIZE);
        llama.set_desktop_enabled(false);
        assert!(!llama.is_enabled());

        llama.set_enabled(true);
        assert!(llama.is_enabled());
        llama.set_hub_enabled(false);
        assert!(!llama.is_enabled());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn configure_desktop_refreshes_only_when_effective_state_changes() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-cfg-{}", std::process::id()));
        let models = dir.join("llama").join("models");
        std::fs::create_dir_all(&models).unwrap();
        std::fs::write(models.join("test.gguf"), [0u8; 8]).unwrap();

        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        llama.use_bundled(Bundled {
            exe: dir.join("missing-llama-server"),
            build: "b12000".into(),
        });

        //disabled stays idle
        llama.configure_desktop(false, 8192);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(llama.inner.lock().unwrap().state, State::Idle);

        //enabling refreshes against bundled binary
        llama.configure_desktop(true, 8192);
        for _ in 0..40 {
            if llama.inner.lock().unwrap().state == State::Failed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(llama.inner.lock().unwrap().state, State::Failed);

        //unchanged desktop config skips refresh
        llama.set_state(State::Idle, None);
        llama.configure_desktop(true, 8192);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(llama.inner.lock().unwrap().state, State::Idle);

        //overridden desktop ctx change skips refresh
        llama.set_options(ModelOptions {
            ctx_size: 4096,
            keep_alive: 300,
            parallel: 0,
        });
        llama.set_hub_enabled(true);
        llama.set_state(State::Idle, None);
        llama.configure_desktop(true, 32768);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(llama.inner.lock().unwrap().state, State::Idle);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ensure_ready_reports_missing_models_and_failures() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-ready-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        let err = llama.ensure_ready().await.unwrap_err();
        assert!(format!("{err:#}").contains("no models installed"));

        let models = dir.join("llama").join("models");
        std::fs::create_dir_all(&models).unwrap();
        std::fs::write(models.join("test.gguf"), [0u8; 8]).unwrap();
        llama.use_bundled(Bundled {
            exe: dir.join("missing-llama-server"),
            build: "b12000".into(),
        });
        let err = llama.ensure_ready().await.unwrap_err();
        assert!(format!("{err:#}").contains("bundled llama-server"));
        assert_eq!(llama.inner.lock().unwrap().state, State::Failed);

        llama.attach(45678);
        assert_eq!(
            llama.ensure_ready().await.unwrap(),
            "http://127.0.0.1:45678/v1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn desktop_download_tracks_nested_key_under_basename() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-dl-key-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        assert!(
            llama
                .download_for_desktop("a/b".into(), "../evil.gguf".into(), None)
                .is_err()
        );
        llama
            .download_for_desktop(
                "a/b".into(),
                "Q4_K_M/model.gguf".into(),
                Some("vision/mmproj-F16.gguf".into()),
            )
            .unwrap();
        let status = llama.status();
        assert_eq!(status.downloads.len(), 1);
        assert_eq!(status.downloads[0].file, "model.gguf");
        assert_eq!(status.downloads[0].repo, "a/b");
        llama.cancel("model.gguf").unwrap();
        assert!(llama.status().downloads.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn compile_fake_server(dir: &Path) -> PathBuf {
        let src = dir.join("fake_llama.rs");
        let exe = dir.join(server_name());
        std::fs::write(
            &src,
            r###"
use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args
        .windows(2)
        .find(|w| w[0] == "--port")
        .and_then(|w| w[1].parse().ok())
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    for stream in listener.incoming().flatten() {
        let mut stream = stream;
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let body = r#"{"data":[{"id":"test.gguf"}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}
"###,
        )
        .unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let status = std::process::Command::new(rustc)
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap();
        assert!(status.success());
        exe
    }

    #[tokio::test]
    async fn configure_desktop_followed_by_ensure_ready_preserves_server() {
        let dir = std::env::temp_dir().join(format!("sampler-hub-race-{}", std::process::id()));
        let models = dir.join("llama").join("models");
        std::fs::create_dir_all(&models).unwrap();
        std::fs::write(models.join("test.gguf"), [0u8; 8]).unwrap();
        let exe = compile_fake_server(&dir);

        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        llama.use_bundled(Bundled {
            exe,
            build: "b13000".into(),
        });

        llama.configure_desktop(true, 4096);
        let url = llama.ensure_ready().await.unwrap();
        let pid = llama
            .inner
            .lock()
            .unwrap()
            .child
            .as_ref()
            .and_then(ServerProcess::id)
            .unwrap();

        //queued refresh keeps running server
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(llama.status().state, "running");
        assert_eq!(llama.base_url().as_deref(), Some(url.as_str()));
        assert_eq!(
            llama
                .inner
                .lock()
                .unwrap()
                .child
                .as_ref()
                .and_then(ServerProcess::id),
            Some(pid)
        );

        //new ctx triggers clean restart
        llama.configure_desktop(true, 16384);
        for _ in 0..50 {
            let changed = llama
                .inner
                .lock()
                .unwrap()
                .child
                .as_ref()
                .and_then(ServerProcess::id)
                .is_some_and(|next| next != pid);
            if changed && llama.status().state == "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(llama.status().state, "running");
        assert_ne!(llama.base_url().as_deref(), Some(url.as_str()));

        llama.stop_server();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn desktop_download_normalizes_sharded_filename_to_match_installed() {
        let dir =
            std::env::temp_dir().join(format!("sampler-hub-shard-key-{}", std::process::id()));
        let llama = Llama::new(&dir, crate::secrets::http_client().unwrap());
        let remote = "UD-Q4/model-00001-of-00002.gguf";
        llama
            .download_for_desktop("a/b".into(), remote.into(), None)
            .unwrap();
        let status = llama.status();
        assert_eq!(status.downloads.len(), 1);
        assert_eq!(status.downloads[0].file, "model.gguf");
        assert_eq!(status.downloads[0].repo, "a/b");
        llama.cancel("model.gguf").unwrap();
        assert!(llama.status().downloads.is_empty());

        let local = check_remote_file(remote).unwrap();
        assert_eq!(local, "model.gguf");
        let entry = |path: &str, size| HfEntry {
            kind: "file".into(),
            path: path.into(),
            size,
        };
        let plan = plan_download(
            &llama.models_dir(),
            "a/b",
            remote,
            &local,
            None,
            vec![
                entry("UD-Q4/model-00001-of-00002.gguf", 6),
                entry("UD-Q4/model-00002-of-00002.gguf", 4),
            ],
        );
        assert!(plan.sharded);
        assert_eq!(plan.dir, llama.models_dir().join("model"));
        std::fs::create_dir_all(&plan.dir).unwrap();
        for (path, size) in &plan.paths {
            let name = path.rsplit('/').next().unwrap_or(path);
            std::fs::write(plan.dir.join(name), vec![0u8; *size as usize]).unwrap();
        }
        llama.set_source(&local, Some("a/b")).unwrap();
        let installed = llama.installed();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].file, "model.gguf");
        assert_eq!(installed[0].repo.as_deref(), Some("a/b"));
        assert_eq!(installed[0].size, 10);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_plan_prefers_exact_remote_path_over_basename() {
        let entry = |path: &str, size| HfEntry {
            kind: "file".into(),
            path: path.into(),
            size,
        };
        let plan = plan_download(
            Path::new("models"),
            "a/b",
            "v2/model.gguf",
            "model.gguf",
            None,
            vec![entry("v1/model.gguf", 100), entry("v2/model.gguf", 200)],
        );
        assert_eq!(plan.paths, [("v2/model.gguf".into(), 200)]);
        assert_eq!(plan.overall, 200);
    }
}

//router flags, the model processes inherit them
fn option_args(options: ModelOptions) -> Vec<String> {
    let mut args = Vec::new();
    if options.ctx_size > 0 {
        args.extend(["--ctx-size".into(), options.ctx_size.to_string()]);
    }
    if options.keep_alive > 0 {
        args.extend([
            "--sleep-idle-seconds".into(),
            options.keep_alive.to_string(),
        ]);
    }
    if options.parallel > 0 {
        args.extend(["--parallel".into(), options.parallel.to_string()]);
    }
    args
}

#[cfg(test)]
mod option_tests {
    use super::*;

    #[test]
    fn zero_options_keep_llama_defaults() {
        assert!(
            option_args(ModelOptions {
                ctx_size: 0,
                keep_alive: 0,
                parallel: 0,
            })
            .is_empty()
        );
        let args = option_args(ModelOptions {
            ctx_size: 8192,
            keep_alive: 300,
            parallel: 2,
        });
        assert_eq!(
            args,
            [
                "--ctx-size",
                "8192",
                "--sleep-idle-seconds",
                "300",
                "--parallel",
                "2"
            ]
        );
    }
}
