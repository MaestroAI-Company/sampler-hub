use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use iroh_tickets::endpoint::EndpointTicket;
use sampler_hub::cli_path;
use sampler_hub::db::Db;
use sampler_hub::service::{self, Launch, Status};
use sampler_hub::store::{self, Store};
use sampler_hub::{config, hub, invite};
use sampler_hub_proto::{ProfileInfo, ProfileRole};

#[derive(Parser)]
#[command(
    name = "sampler-hub",
    version,
    about = "Sampler-Hub, the sync server for Opera devices"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Hub data directory, defaults to the OS data directory"
    )]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Run the hub in the foreground")]
    Run,
    #[command(about = "Show a one-time QR code and code to pair a device")]
    Pair,
    #[command(about = "List or remove paired devices")]
    Devices {
        #[command(subcommand)]
        action: Option<DevicesAction>,
    },
    #[command(about = "List, remove or promote profiles")]
    Profiles {
        #[command(subcommand)]
        action: Option<ProfilesAction>,
    },
    #[command(about = "Show or change the name devices see")]
    Name {
        #[arg(conflicts_with = "reset", help = "New name, shown to devices")]
        name: Option<String>,
        #[arg(long, help = "Go back to config.toml or the machine hostname")]
        reset: bool,
    },
    #[command(about = "Print the hub ticket and its QR code, for ping")]
    Ticket,
    #[command(about = "Check that a hub is reachable")]
    Ping {
        ticket: EndpointTicket,
        #[arg(short, long, default_value_t = 5)]
        count: u32,
    },
    #[command(about = "Check GitHub for a newer release, even when update checks are off")]
    Update,
    #[command(about = "Check GitHub for a newer llama.cpp build, even when update checks are off")]
    Llama,
    #[command(about = "Manage the hub background service")]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand)]
enum DevicesAction {
    List,
    #[command(about = "Unpair a device by id or id prefix")]
    Remove {
        id: String,
    },
}

#[derive(Subcommand)]
enum ProfilesAction {
    List,
    #[command(about = "Remove a profile, its data and its devices")]
    Remove {
        id: String,
    },
    #[command(about = "Let a profile manage the hub")]
    Promote {
        id: String,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = match cli.data_dir {
        Some(dir) => dir,
        None => config::default_data_dir()?,
    };

    match cli.command {
        Command::Run => {
            hub::init_logging(&data_dir, false)?;
            runtime()?.block_on(hub::run(&data_dir, shutdown_signal()))
        }
        Command::Pair => {
            hub::init_logging(&data_dir, false)?;
            runtime()?.block_on(async {
                let invite = invite::open(&data_dir).await?;
                let link = invite.link.to_string();
                qr2term::print_qr(&link)?;
                println!("{link}");
                println!("code: {}", invite.code);
                println!(
                    "scan the QR code or type the code in Opera within {} minutes, the hub must be running",
                    store::PAIRING_TTL.as_secs() / 60
                );
                //poll pair v2 prompts too
                let mut seen = std::collections::HashSet::new();
                let mut done = invite.done;
                let mut poll = tokio::time::interval(std::time::Duration::from_millis(250));
                loop {
                    tokio::select! {
                        used = &mut done => {
                            if used.unwrap_or(false) {
                                println!("code used, waiting for approval or completion...");
                                //wait briefly for pair v2 approval
                                let grace = tokio::time::sleep(std::time::Duration::from_secs(120));
                                tokio::pin!(grace);
                                loop {
                                    tokio::select! {
                                        _ = &mut grace => {
                                            println!("done");
                                            break;
                                        }
                                        _ = poll.tick() => {
                                            handle_pending_pairs(&data_dir, &mut seen);
                                            if !seen.is_empty() && sampler_hub::protocols::read_pending_pairs_file(&data_dir).is_empty() {
                                                break;
                                            }
                                        }
                                        _ = shutdown_signal() => break,
                                    }
                                }
                            } else {
                                println!("the code expired");
                            }
                            break;
                        }
                        _ = poll.tick() => {
                            handle_pending_pairs(&data_dir, &mut seen);
                        }
                        _ = shutdown_signal() => break,
                    }
                }
                Ok(())
            })
        }
        Command::Devices { action } => devices(&data_dir, action.unwrap_or(DevicesAction::List)),
        Command::Profiles { action } => profiles(&data_dir, action.unwrap_or(ProfilesAction::List)),
        Command::Name { name, reset } => rename(&data_dir, name, reset),
        Command::Ticket => {
            let ticket = hub::ticket(&data_dir)?.to_string();
            qr2term::print_qr(&ticket)?;
            println!("{ticket}");
            Ok(())
        }
        Command::Update => runtime()?.block_on(async {
            let http = sampler_hub::secrets::http_client()?;
            match sampler_hub::update::newer_release(&http).await? {
                Some(version) => println!(
                    "sampler-hub {version} is available, you have {}, download it from https://github.com/MaestroAI-Company/sampler-hub/releases/latest",
                    sampler_hub::update::VERSION
                ),
                None => println!("sampler-hub {} is up to date", sampler_hub::update::VERSION),
            }
            Ok(())
        }),
        Command::Llama => runtime()?.block_on(async {
            let llama = sampler_hub::llama::Llama::new(&data_dir, sampler_hub::secrets::http_client()?);
            let latest = llama.latest_build().await?;
            let installed = llama.installed_tags();
            if installed.contains(&latest) {
                println!("llama.cpp {latest} is installed and up to date");
            } else {
                println!(
                    "llama.cpp {latest} is available, installed: {}, the hub fetches it when it starts the models server",
                    if installed.is_empty() { "none".into() } else { installed.join(", ") }
                );
            }
            Ok(())
        }),
        Command::Ping { ticket, count } => {
            hub::init_logging(&data_dir, false)?;
            runtime()?.block_on(hub::ping(&data_dir, ticket, count))
        }
        Command::Service { action } => match action {
            ServiceAction::Install => {
                service::install(&launch(&data_dir)?)?;
                println!("installed, the hub starts with your session and runs now");
                match cli_path::add_self() {
                    Ok(()) => println!("open a new terminal to type sampler-hub directly"),
                    Err(e) => eprintln!("cannot add sampler-hub to your PATH: {e:#}"),
                }
                if cfg!(target_os = "linux") {
                    println!(
                        "to start it at boot without a login session, run: loginctl enable-linger $USER"
                    );
                }
                Ok(())
            }
            ServiceAction::Uninstall => {
                service::uninstall()?;
                //cleanup failure is not worth an error
                let _ = cli_path::remove_self();
                println!("uninstalled");
                Ok(())
            }
            ServiceAction::Start => service::start(&launch(&data_dir)?),
            ServiceAction::Stop => service::stop(),
            ServiceAction::Status => {
                let status = match service::status()? {
                    Status::NotInstalled => "not installed",
                    Status::Running => "running",
                    Status::Stopped => "stopped",
                };
                println!("{status}");
                Ok(())
            }
        },
    }
}

fn devices(data_dir: &Path, action: DevicesAction) -> Result<()> {
    let store = Store::new(data_dir);
    match action {
        DevicesAction::List => {
            let devices = store.devices()?;
            if devices.is_empty() {
                println!("no paired device, run: sampler-hub pair");
            }
            for device in devices {
                println!(
                    "{}  {} ({}) {}  profile {}",
                    device.id,
                    device.name,
                    device.kind,
                    device.scopes.join(","),
                    device.profile.as_deref().unwrap_or("none")
                );
            }
        }
        DevicesAction::Remove { id } => {
            let matches: Vec<_> = store
                .devices()?
                .into_iter()
                .filter(|d| d.id.starts_with(&id))
                .collect();
            match matches.as_slice() {
                [device] => {
                    store.remove_device(&device.id)?;
                    println!("removed {}", device.name);
                }
                [] => bail!("no paired device matches {id}"),
                _ => bail!("{id} matches several devices, use a longer prefix"),
            }
        }
    }
    Ok(())
}

fn profiles(data_dir: &Path, action: ProfilesAction) -> Result<()> {
    let store = Store::new(data_dir);
    //ids are long so prefixes work
    let find = |id: &str| -> Result<ProfileInfo> {
        let matches: Vec<_> = store
            .profiles()?
            .into_iter()
            .filter(|p| p.id.starts_with(id))
            .collect();
        match <[ProfileInfo; 1]>::try_from(matches) {
            Ok([profile]) => Ok(profile),
            Err(matches) if matches.is_empty() => bail!("no profile matches {id}"),
            Err(_) => bail!("{id} matches several profiles, use a longer prefix"),
        }
    };
    match action {
        ProfilesAction::List => {
            let profiles = store.profiles()?;
            if profiles.is_empty() {
                println!("no profile yet, a paired device creates the first one");
            }
            let devices = store.devices()?;
            for profile in profiles {
                let count = devices
                    .iter()
                    .filter(|d| d.profile.as_deref() == Some(profile.id.as_str()))
                    .count();
                let role = match profile.role {
                    ProfileRole::Admin => "admin",
                    ProfileRole::Member => "member",
                };
                println!(
                    "{}  {} ({role}) {count} device(s)",
                    profile.id, profile.name
                );
            }
        }
        ProfilesAction::Remove { id } => {
            let profile = find(&id)?;
            //data first so nothing stays orphaned
            Db::open(data_dir)?.remove_profile(&profile.id)?;
            store.remove_profile(&profile.id)?;
            println!("removed {} with its data and devices", profile.name);
        }
        ProfilesAction::Promote { id } => {
            let profile = find(&id)?;
            store.set_role(&profile.id, ProfileRole::Admin)?;
            println!("{} now manages the hub", profile.name);
        }
    }
    Ok(())
}

//the binaries next to this one
fn launch(data_dir: &Path) -> Result<Launch> {
    Launch::next_to(&std::env::current_exe()?, data_dir)
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Runtime::new()?)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        //systemd and launchd stop with sigterm
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("sigterm handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn rename(data_dir: &Path, name: Option<String>, reset: bool) -> Result<()> {
    let hub_name = sampler_hub::name::HubName::load(data_dir, config::Config::load(data_dir)?.name);
    if name.is_none() && !reset {
        let (name, source) = hub_name.resolve();
        println!("{name} ({source})");
        return Ok(());
    }
    //an empty name resets
    let name = hub_name.set(&name.unwrap_or_default())?;
    if reset {
        println!("hub name reset to {name}");
    } else {
        println!("hub renamed to {name}");
    }
    if hub::is_running(data_dir) {
        println!("devices see it within a minute");
    }
    Ok(())
}

fn handle_pending_pairs(data_dir: &Path, seen: &mut std::collections::HashSet<String>) {
    use std::io::Write;
    let pending = sampler_hub::protocols::read_pending_pairs_file(data_dir);
    for req in pending {
        if !seen.insert(req.id.clone()) {
            continue;
        }
        println!();
        println!("pairing request: {} ({})", req.name, req.kind);
        if let Some(app_id) = &req.app_id {
            println!("app id: {app_id}");
        }
        println!("requested scopes: {}", req.scopes.join(", "));
        print!("approve? [y/N or comma-separated scopes]: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            continue;
        }
        let input = line.trim();
        let scopes = if input.eq_ignore_ascii_case("y") || input.eq_ignore_ascii_case("yes") {
            Some(req.scopes.clone())
        } else if input.is_empty() || input.eq_ignore_ascii_case("n") || input.eq_ignore_ascii_case("no") {
            None
        } else {
            let chosen: Vec<String> = input
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && req.scopes.iter().any(|r| r == s))
                .map(String::from)
                .collect();
            if chosen.is_empty() { None } else { Some(chosen) }
        };
        let profiles = Store::new(data_dir).profiles().unwrap_or_default();
        let target_profile = scopes.as_ref().and_then(|_| {
            profiles
                .iter()
                .find(|p| p.role == ProfileRole::Admin)
                .or_else(|| profiles.first())
        });
        let profile = target_profile.map(|p| p.id.clone());
        let label = if let Some(ref s) = scopes {
            let profile_name = target_profile.map(|p| p.name.as_str()).unwrap_or("none");
            format!("approved ({}) profile={profile_name}", s.join(", "))
        } else {
            "denied".into()
        };
        if let Err(e) = sampler_hub::protocols::write_pair_decision_file(
            data_dir,
            sampler_hub::protocols::PairDecision {
                id: req.id,
                scopes,
                profile,
            },
        ) {
            eprintln!("failed to write pairing decision: {e:#}");
        } else {
            println!("{label}");
        }
    }
}
