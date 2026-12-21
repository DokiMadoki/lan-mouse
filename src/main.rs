#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use env_logger::Env;
use input_capture::InputCaptureError;
use input_emulation::InputEmulationError;
use lan_mouse::{
    capture_test,
    config::{self, Command, Config, ConfigError},
    emulation_test,
    service::{Service, ServiceError},
};
use lan_mouse_cli::CliError;
#[cfg(all(not(feature = "gui"), feature = "gtk"))]
use lan_mouse_gtk::GtkError;
#[cfg(feature = "gui")]
use lan_mouse_gui::{GuiError, GuiOptions, LogBuffer};
use lan_mouse_ipc::{IpcError, IpcListenerCreationError};
use std::{
    future::Future,
    io,
    process::{self},
    sync::OnceLock,
    thread,
};
use thiserror::Error;
use tokio::task::LocalSet;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Error)]
enum LanMouseError {
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    IpcError(#[from] IpcError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Capture(#[from] InputCaptureError),
    #[error(transparent)]
    Emulation(#[from] InputEmulationError),
    #[cfg(all(not(feature = "gui"), feature = "gtk"))]
    #[error(transparent)]
    Gtk(#[from] GtkError),
    #[cfg(feature = "gui")]
    #[error(transparent)]
    Gui(#[from] GuiError),
    #[error(transparent)]
    Cli(#[from] CliError),
}

#[cfg(feature = "gui")]
static LOG_BUFFER: OnceLock<LogBuffer> = OnceLock::new();

#[cfg(feature = "gui")]
struct DualLogger {
    inner: env_logger::Logger,
    buffer: LogBuffer,
}

#[cfg(feature = "gui")]
impl log::Log for DualLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        self.inner.enabled(metadata) || metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if self.inner.enabled(record.metadata()) {
            self.inner.log(record);
        }
        if record.level() <= log::Level::Debug
            || record.target().starts_with("lan_mouse")
            || record.target().starts_with("input_")
        {
            self.buffer.push(
                record.level(),
                record.target(),
                format!("{}", record.args()),
            );
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

fn init_logging() {
    let env = Env::default().filter_or("LAN_MOUSE_LOG_LEVEL", "info");
    #[cfg(feature = "gui")]
    {
        let inner = env_logger::Builder::from_env(env).build();
        let max_level = inner.filter().max(log::LevelFilter::Info);
        let buffer = LOG_BUFFER.get_or_init(LogBuffer::new).clone();
        let logger = DualLogger { inner, buffer };
        if log::set_boxed_logger(Box::new(logger)).is_ok() {
            log::set_max_level(max_level);
        }
    }
    #[cfg(not(feature = "gui"))]
    {
        env_logger::init_from_env(env);
    }
}

#[cfg(windows)]
fn attach_parent_console_if_cli() {
    // Only attach to parent console when invoked with non-GUI subcommands/flags
    let has_cli_args = std::env::args().skip(1).any(|a| a != "--minimized");
    if has_cli_args {
        unsafe {
            let _ = windows::Win32::System::Console::AttachConsole(
                windows::Win32::System::Console::ATTACH_PARENT_PROCESS,
            );
        }
    }
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_cli();

    init_logging();

    if let Err(e) = run() {
        log::error!("{e}");
        process::exit(1);
    }
}

fn run() -> Result<(), LanMouseError> {
    let config = config::Config::new()?;
    match config.command() {
        Some(command) => match command {
            Command::TestEmulation(args) => run_async(emulation_test::run(config, args))?,
            Command::TestCapture(args) => run_async(capture_test::run(config, args))?,
            Command::Cli(cli_args) => run_async(lan_mouse_cli::run(cli_args))?,
            Command::Daemon => {
                // if daemon is specified we run the service
                match run_async(run_service(config, CancellationToken::new())) {
                    Err(LanMouseError::Service(ServiceError::IpcListen(
                        IpcListenerCreationError::AlreadyRunning,
                    ))) => log::info!("service already running!"),
                    r => r?,
                }
            }
        },
        None => {
            #[cfg(feature = "gui")]
            {
                let gui_opts = GuiOptions {
                    local_commit: config::local_commit(),
                    start_minimized: config.start_minimized(),
                    close_to_tray: config.close_to_tray(),
                    initial_screen_lock: config.screen_lock_enabled(),
                    initial_hotkey: config.screen_lock_hotkey(),
                    initial_theme: config.theme(),
                    log_buffer: LOG_BUFFER.get_or_init(LogBuffer::new).clone(),
                };

                let shutdown = CancellationToken::new();
                let service_thread = if lan_mouse_ipc::is_service_running() {
                    #[cfg(windows)]
                    if !config.minimized_flag() && lan_mouse_gui::signal_existing_instance() {
                        log::info!("existing lan-mouse instance brought to foreground");
                        return Ok(());
                    }
                    log::info!("daemon already running, connecting to existing instance");
                    drop(config);
                    None
                } else {
                    let token = shutdown.clone();
                    Some(
                        thread::Builder::new()
                            .name("lan-mouse-service".into())
                            .spawn(move || {
                                if let Err(e) = run_async(run_service(config, token)) {
                                    log::error!("service thread exited with error: {e}");
                                }
                            })?,
                    )
                };

                let res = lan_mouse_gui::run(gui_opts);
                shutdown.cancel();
                if let Some(handle) = service_thread {
                    let _ = handle.join();
                }
                res?;
            }
            #[cfg(all(not(feature = "gui"), feature = "gtk"))]
            {
                // Only spawn a new daemon if one isn't already running
                let mut service = if lan_mouse_ipc::is_service_running() {
                    log::info!("daemon already running, connecting to existing instance");
                    None
                } else {
                    Some(start_service()?)
                };
                let res = lan_mouse_gtk::run(config::local_commit());
                if let Some(ref mut service) = service {
                    #[cfg(unix)]
                    {
                        // on unix we give the service a chance to terminate gracefully
                        let pid = service.id() as libc::pid_t;
                        unsafe {
                            libc::kill(pid, libc::SIGINT);
                        }
                        service.wait()?;
                    }
                    service.kill()?;
                }
                res?;
            }
            #[cfg(all(not(feature = "gui"), not(feature = "gtk")))]
            {
                // run daemon if no GUI is enabled
                match run_async(run_service(config, CancellationToken::new())) {
                    Err(LanMouseError::Service(ServiceError::IpcListen(
                        IpcListenerCreationError::AlreadyRunning,
                    ))) => log::info!("service already running!"),
                    r => r?,
                }
            }
        }
    }

    Ok(())
}

fn run_async<F, E>(f: F) -> Result<(), LanMouseError>
where
    F: Future<Output = Result<(), E>>,
    LanMouseError: From<E>,
{
    // create single threaded tokio runtime
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;

    // run async event loop
    Ok(runtime.block_on(LocalSet::new().run_until(f))?)
}

#[cfg(all(not(feature = "gui"), feature = "gtk"))]
fn start_service() -> Result<process::Child, io::Error> {
    let child = process::Command::new(std::env::current_exe()?)
        .args(std::env::args().skip(1))
        .arg("daemon")
        .spawn()?;
    Ok(child)
}

async fn run_service(config: Config, shutdown: CancellationToken) -> Result<(), ServiceError> {
    let release_bind = config.release_bind();
    let config_path = config.config_path().to_owned();
    let mut service = Service::new(config).await?;
    log::info!("using config: {config_path:?}");
    log::info!("Press {release_bind:?} to release the mouse");
    service.run_with_shutdown(shutdown).await?;
    log::info!("service exited!");
    Ok(())
}
