//! The gateway application binary.
//!
//! One process that boots the whole base plane: it loads its configuration, runs
//! the engine migrations, assembles the supervised job runtime with every
//! handler and schedule registered, and runs until a termination signal asks it
//! to stop. The runtime's loops are supervised together, so a single failing
//! loop brings the whole process down with a non-zero exit rather than silently
//! degrading.
//!
//! When an `[http]` section is configured the binary also serves the data-plane
//! API ([`gateway_core::api::router`]) beside the background plane: the HTTP
//! server and the runtime are driven together so a shutdown signal stops both and
//! a failure in either brings the process down. Without `[http]` it runs the
//! background plane alone.
//!
//! The binary also carries four non-serving subcommands. `keyring …` creates and
//! edits the age-encrypted operator keyring (generate or import keys, inspect,
//! remove, change the passphrase) without touching the database. `operator
//! bootstrap` provisions the control plane from an empty database (one operator,
//! its root credential, the reference adjustment kind). `storage bootstrap`
//! registers one service-scoped funding source for a backend, so a single-key
//! deployment reaches a working upload without grant choreography. `admin …` is a
//! thin, blocking HTTP client of the control plane the operator drives day to
//! day. The admin and keyring paths run synchronously outside any async runtime;
//! the serving and bootstrap paths build a multi-threaded runtime explicitly and
//! block on it.
//!
//! `--help`/`-h`/`help` prints the top-level usage and `--version`/`-V` prints the
//! version, both to stdout with a zero exit. Serving is the NO-argument behavior
//! only: an unrecognized leading argument prints the usage to stderr and exits
//! nonzero rather than falling through to serve (which would otherwise die on a
//! missing config file, masking the typo).

use std::path::PathBuf;

use anyhow::{Context, Result};
use gateway::assembly;
use gateway::config::GatewayConfig;
use gateway_core::chain::egress::ProviderEgress;
use gateway_core::chain::gateway::ProviderKind;

/// Environment variable pointing at the TOML configuration file. Defaults to
/// `gateway.toml` in the working directory.
const CONFIG_PATH_ENV: &str = "GATEWAY_CONFIG";

/// The default config file path when [`CONFIG_PATH_ENV`] is unset.
const DEFAULT_CONFIG_PATH: &str = "gateway.toml";

/// Subcommand dispatch.
///
/// `main` is intentionally NOT `#[tokio::main]`: the `admin` subcommand drives a
/// blocking `reqwest` client, and a blocking client cannot be constructed inside a
/// running tokio runtime (it builds its own). So the admin path runs fully
/// synchronously, outside any runtime, and the serve / bootstrap paths build a
/// multi-threaded runtime explicitly and block on their async work.
///
/// The leading-argument routing is a pure [`classify`] decision, so it is
/// unit-tested without a database, a config file, or a runtime; `main` only
/// performs the side effects each [`Command`] names. With no subcommand the binary
/// serves; `--help`/`--version` short-circuit; an unrecognized argument is
/// rejected rather than served.
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match classify(&args) {
        // The admin CLI installs no tracing subscriber (it prints results to
        // stdout) and connects over HTTP, so it needs neither the config file nor
        // the database. It runs synchronously, outside any tokio runtime, so its
        // blocking HTTP client can build its own.
        Command::Admin => gateway::admin::run(&args[1..]),
        Command::OperatorBootstrap => {
            let _sentry_guard = init_tracing()?;
            async_runtime()?.block_on(run_bootstrap(&args[2..]))
        }
        Command::OperatorResetRoot => {
            let _sentry_guard = init_tracing()?;
            async_runtime()?.block_on(run_reset_root(&args[2..]))
        }
        Command::StorageBootstrap => {
            let _sentry_guard = init_tracing()?;
            async_runtime()?.block_on(run_storage_bootstrap(&args[2..]))
        }
        // The keyring CLI is file-local: no database, no HTTP, and no tracing
        // subscriber (it prints results to stdout and must never route key material
        // through a logger). It runs synchronously, like `admin`.
        Command::Keyring => gateway::keyring::run(&args[1..]),
        // No subcommand: serve the background runtime plus, when configured, the
        // HTTP planes.
        Command::Serve => {
            let _sentry_guard = init_tracing()?;
            run_to_the_end(async_runtime()?, serve())
        }
        Command::Help => {
            println!("{}", usage());
            Ok(())
        }
        Command::Version => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        // An unrecognized invocation must never fall through to serve — that would
        // die on a missing config file and mask the typo. Print the usage to stderr
        // and exit nonzero.
        Command::Unknown(message) => {
            eprintln!("{}", usage());
            anyhow::bail!("{message}")
        }
    }
}

/// The top-level command an argument list selects.
///
/// The variants that touch a runtime or the filesystem carry no data (`main` reads
/// the remaining arguments itself); `Unknown` carries the message that names what
/// was wrong so the reject path can surface it.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// `admin …` — the blocking HTTP client of the control plane.
    Admin,
    /// `operator bootstrap` — provision the control plane from an empty database.
    OperatorBootstrap,
    /// `operator reset-root` — give an operator without a root credential a new one.
    OperatorResetRoot,
    /// `storage bootstrap` — register one service-scoped storage funding source.
    StorageBootstrap,
    /// `keyring …` — create and edit the age-encrypted operator keyring.
    Keyring,
    /// No subcommand — serve the background plane plus the HTTP planes.
    Serve,
    /// `--help`/`-h`/`help` — print the usage block to stdout, exit zero.
    Help,
    /// `--version`/`-V` — print the name and version to stdout, exit zero.
    Version,
    /// An unrecognized invocation: the message names what was wrong. `main` prints
    /// the usage block to stderr and exits nonzero.
    Unknown(String),
}

/// Decide which top-level command an argument list selects, as a pure function so
/// the dispatch is unit-testable without a database, a config file, or a runtime.
///
/// The FIRST argument selects the command; `keyring` and `admin` own their own
/// sub-parsing downstream, so only their presence is decided here. A wrong or missing
/// second word of `operator` and `storage` is rejected here rather than silently served. With NO argument the
/// binary serves; `--help`/`-h`/`help` and `--version`/`-V` short-circuit before
/// the serve path; any other leading argument is unknown — never silently served.
fn classify(args: &[String]) -> Command {
    match args.first().map(String::as_str) {
        None => Command::Serve,
        Some("admin") => Command::Admin,
        Some("keyring") => Command::Keyring,
        Some("operator") => match args.get(1).map(String::as_str) {
            Some("bootstrap") => Command::OperatorBootstrap,
            Some("reset-root") => Command::OperatorResetRoot,
            _ => Command::Unknown(
                "unknown operator subcommand; there are 'operator bootstrap' and 'operator \
                 reset-root'"
                    .to_string(),
            ),
        },
        Some("storage") => match args.get(1).map(String::as_str) {
            Some("bootstrap") => Command::StorageBootstrap,
            _ => Command::Unknown(
                "unknown storage subcommand; the only one is 'storage bootstrap'".to_string(),
            ),
        },
        Some("--help" | "-h" | "help") => Command::Help,
        Some("--version" | "-V") => Command::Version,
        Some(other) => Command::Unknown(format!("unknown command: {other}")),
    }
}

/// The top-level usage block: every subcommand plus the no-argument = serve
/// behavior. Returned as a string so `--help` can print it to stdout and an
/// unknown-command error can print the identical block to stderr.
fn usage() -> String {
    format!(
        "{name} {version} — Label 309 Proof-of-Existence gateway.

usage: gateway [<command>] [args]

With no command the binary SERVES: the background plane plus, when an [http]
section is configured, the data and control HTTP planes.

commands:
  (none)                serve the gateway (background plane + HTTP planes)
  operator bootstrap    provision the control plane from an empty database
  operator reset-root   mint a new root credential and revoke the ones before it
  storage bootstrap     register one service-scoped storage funding source
  keyring <action>      create and edit the age-encrypted operator keyring
  admin <group> <action>
                        drive the control plane over HTTP (accounts, keys, wallets, …)
  --help, -h, help      print this usage and exit
  --version, -V         print the version and exit

Run `gateway keyring` or `gateway admin` with no valid action to see that
command's own detailed usage.",
        name = env!("CARGO_PKG_NAME"),
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Build the multi-threaded tokio runtime the async serve / bootstrap paths run on.
///
/// Built explicitly (rather than via `#[tokio::main]`) so the synchronous `admin`
/// path can run with no runtime present at all.
fn async_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the async runtime")
}

/// Run `serve` and leave behind what still runs when it has returned. Dropping the runtime
/// would wait for a blocking call for as long as that takes.
fn run_to_the_end(
    runtime: tokio::runtime::Runtime,
    serve: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let result = runtime.block_on(serve);
    runtime.shutdown_timeout(LAST_STEP_BUDGET);
    result
}

/// Serve the gateway: load config, connect, migrate, assemble the supervised
/// runtime, and run the background plane (plus the HTTP planes when configured)
/// until a termination signal asks it to stop.
async fn serve() -> Result<()> {
    let config = load_config()?;

    tracing::info!(
        network = config.wallet.network.as_str(),
        worker_id = %config.worker_id,
        "gateway starting"
    );

    // Decrypt the operator keyring exactly once, before any database work: the
    // scrypt derivation is deliberately expensive, and a bad passphrase should
    // fail the boot before Postgres is even contacted. Every builder below
    // shares this one unlocked keyring.
    let keyring = std::sync::Arc::new(
        assembly::unlock_keyring(&config).context("unlocking the operator keyring")?,
    );
    tracing::info!("operator keyring unlocked");

    let pool = connect_pool(&config.database_url, "background", POOL_CONNECTIONS)
        .await
        .context("connecting to Postgres")?;

    // Apply the engine migrations into its own `cw_core` schema before any loop
    // claims work. The migrator is idempotent: an already-migrated database is a
    // no-op.
    gateway_core::MIGRATOR
        .run(&pool)
        .await
        .context("running engine migrations")?;
    tracing::info!("migrations applied");

    let chain_egress = assembly::build_chain_egress(&pool, &config);
    let runtime = std::sync::Arc::new(
        assembly::build_runtime(pool.clone(), &config, keyring.clone(), &chain_egress)
            .await
            .context("assembling the runtime")?,
    );
    tracing::info!("runtime assembled; starting background plane");

    // Translate the first termination signal into a graceful shutdown: the
    // runtime stops claiming new work, finishes in-flight jobs, and returns.
    spawn_signal_shutdown(runtime.clone());

    let koios_egress = chain_egress.provider(ProviderKind::Koios);
    let result = run_planes(runtime.clone(), &config, keyring, koios_egress).await;
    // Closing waits for every connection that is in use.
    let _ = tokio::time::timeout(LAST_STEP_BUDGET, pool.close()).await;

    match result {
        Ok(()) => {
            tracing::info!("gateway stopped cleanly");
            Ok(())
        }
        Err(e) => {
            tracing::error!(error = %e, "gateway runtime exited with an error");
            Err(e)
        }
    }
}

/// Load the configuration file that the environment names.
fn load_config() -> Result<GatewayConfig> {
    let path = std::env::var_os(CONFIG_PATH_ENV)
        .map_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH), PathBuf::from);
    GatewayConfig::load(&path)
        .with_context(|| format!("loading configuration from {}", path.display()))
}

/// What a command that works on the database needs: the configuration and a pool on the
/// migrated database.
async fn open_database() -> Result<(GatewayConfig, sqlx::PgPool)> {
    let config = load_config()?;
    let pool = connect_pool(&config.database_url, "command", FEW_CONNECTIONS)
        .await
        .context("connecting to Postgres")?;
    gateway_core::MIGRATOR
        .run(&pool)
        .await
        .context("running engine migrations")?;
    Ok((config, pool))
}

/// Run the `operator bootstrap` subcommand: load config, connect, migrate, and
/// provision the operator + root credential.
///
/// Accepts an optional `--label <name>` for the operator's display name
/// (defaulting to `operator`) and an optional `--allow-additional` flag that opts
/// into provisioning a second operator against an already-bootstrapped database.
/// Without it, a re-run refuses rather than minting an unexpected root credential.
/// The root secret is printed once to stdout by the bootstrap module; nothing
/// sensitive is logged.
async fn run_bootstrap(args: &[String]) -> Result<()> {
    let label = parse_label_flag(args).unwrap_or_else(|| "operator".to_string());
    let mode = if args.iter().any(|a| a == "--allow-additional") {
        gateway::bootstrap::Provisioning::AllowAdditional
    } else {
        gateway::bootstrap::Provisioning::FreshOnly
    };

    let (config, pool) = open_database().await?;

    let result = gateway::bootstrap::run(&pool, &config, &label, mode).await;
    pool.close().await;
    result
}

/// Run the `operator reset-root` subcommand. `--operator-id <uuid>` names the operator when
/// there is more than one, and `--label <name>` the new credential.
async fn run_reset_root(args: &[String]) -> Result<()> {
    let label = parse_label_flag(args);
    let operator_id = parse_operator_id_flag(args)?;
    let (config, pool) = open_database().await?;
    let result =
        gateway::bootstrap::reset_root(&pool, &config, operator_id, label.as_deref()).await;
    pool.close().await;
    result
}

/// Parse an optional `--operator-id <uuid>` flag out of an argument list.
fn parse_operator_id_flag(args: &[String]) -> Result<Option<uuid::Uuid>> {
    parse_flag_value(args, "--operator-id")
        .map(|raw| {
            raw.parse()
                .with_context(|| format!("--operator-id {raw:?} is not a valid UUID"))
        })
        .transpose()
}

/// Parse an optional `--label <name>` flag out of an argument list.
fn parse_label_flag(args: &[String]) -> Option<String> {
    parse_flag_value(args, "--label")
}

/// Run the `storage bootstrap` subcommand: load config, connect, migrate, and
/// register one service-scoped funding source so a single-key deployment reaches a
/// working upload with no grant choreography.
///
/// `--backend <name>` is required (the storage backend the source draws from).
/// `--label <name>` names the source row (defaulting to `primary`). `--key-address
/// <addr>` selects which Arweave key to register when the keyring holds more than
/// one; with a single key it is inferred. `--operator-id <uuid>` selects the owning
/// operator when more than one exists; with a single operator it is inferred. The
/// resolved source + grant ids are printed to stdout by the storage-bootstrap
/// module; nothing sensitive is logged.
async fn run_storage_bootstrap(args: &[String]) -> Result<()> {
    let backend = parse_flag_value(args, "--backend").context(
        "storage bootstrap requires --backend <turbo|direct-arweave|arlocal> to choose the \
         backend the funding source draws from",
    )?;
    let label = parse_flag_value(args, "--label").unwrap_or_else(|| "primary".to_string());
    let key_address = parse_flag_value(args, "--key-address");
    let operator_id = parse_operator_id_flag(args)?;

    let (config, pool) = open_database().await?;

    let result = gateway::storage_bootstrap::run(
        &pool,
        &config,
        &backend,
        &label,
        key_address.as_deref(),
        operator_id,
    )
    .await;
    pool.close().await;
    result
}

/// Parse an optional `--flag <value>` out of an argument list, returning the value
/// that follows the flag's first occurrence.
fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
    }
    None
}

/// Run the background plane and, when configured, the HTTP data plane together
/// under one supervised set.
///
/// The two planes share the runtime's shutdown signal: the HTTP server's
/// graceful-shutdown future resolves when the runtime is asked to stop, and the
/// signal handler that stops the runtime therefore stops the server too. If
/// either plane returns (cleanly or with an error) the other is asked to stop, so
/// a failed HTTP bind or a failed runtime loop brings the whole process down
/// rather than leaving a half-running gateway.
///
/// The keyring is the one unlocked keyring `serve` decrypted at boot; every
/// HTTP-plane seam built here derives from it rather than re-running the
/// expensive scrypt unlock.
async fn run_planes(
    runtime: std::sync::Arc<gateway_core::runtime::Runtime>,
    config: &GatewayConfig,
    keyring: std::sync::Arc<gateway_core::wallet::keyring::UnlockedKeyring>,
    koios_egress: std::sync::Arc<ProviderEgress>,
) -> Result<()> {
    let mut planes = tokio::task::JoinSet::new();
    let background = runtime.clone();
    let Some(http) = config.http.clone() else {
        planes.spawn(async move { background.run().await.map_err(Into::into) });
        return supervise(&runtime, planes).await;
    };
    let pool = connect_pool(&config.database_url, "data", POOL_CONNECTIONS)
        .await
        .context("connecting to Postgres for the data plane")?;
    // The operator gets through however busy the accounts are.
    let control_pool = connect_pool(&config.database_url, "control", FEW_CONNECTIONS)
        .await
        .context("connecting to Postgres for the control plane")?;

    let pricing = assembly::build_pricing(pool.clone(), config, &http, &keyring)
        .context("building the pricing seam")?;

    let request_timeout = std::time::Duration::from_secs(http.request_timeout_secs);
    let mut api_config = gateway_core::api::ApiConfig {
        problem_type_base: http.problem_type_base.clone(),
        network: config.wallet.network.to_params_network(),
        request_timeout,
        anon_rate_limit_per_min: http.anon_rate_limit_per_min,
        sse_limits: gateway_core::api::SseLimits {
            max_streams: http.sse_max_streams,
            max_streams_per_account: http.sse_max_streams_per_account,
            ..gateway_core::api::SseLimits::default()
        },
        version: env!("CARGO_PKG_VERSION"),
        ..Default::default()
    };
    // What governs uploads is a property of `[storage]`. A hash-only deployment serves
    // none, so the defaults are harmless there.
    if let Some(storage) = config.storage.as_ref() {
        api_config.free_storage_bytes = storage.free_storage_bytes;
        api_config.upload_session_limits = storage.session_limits;
        api_config.upload_idle_timeout = storage.upload_idle_timeout;
        // A file larger than an account's whole share of the disk could never be sent,
        // so it is refused for its size and not as one upload too many.
        let largest = &mut api_config.upload_limits.max_file_bytes;
        *largest = (*largest).min(storage.staging_limits.max_bytes_per_account);
    }

    // Wire the storage seam (the upload backend plus the funding knobs and the
    // upload-signing seam) when the deployment configures `[storage]`. A hash-only
    // deployment leaves it `None`: the uploads route reports content storage
    // unavailable and the quote route skips the storage-affordability branch.
    let storage_state = match config.storage.as_ref() {
        Some(storage_cfg) => Some(
            assembly::build_storage(pool.clone(), config, storage_cfg, keyring.clone())
                .context("building the data-plane storage seam")?,
        ),
        None => None,
    };

    let mut app_state =
        gateway_core::api::AppState::new(pool.clone(), api_config).with_pricing(pricing);
    let streams = app_state.sse.clone();
    if let Some(storage_state) = storage_state {
        app_state = app_state.with_storage(storage_state);
    }

    // The webhook seam (the secret-wrap data key plus the registration URL-safety
    // knobs) is shared by both planes: the account-scoped subscription routes on the
    // data plane and the operator firehose routes on the control plane both seal a
    // minted secret under the SAME instance data key, so a stored secret opens the
    // same way regardless of which plane registered it. `None` for a keyring with no
    // webhook wrap key, in which case both planes report the feature unavailable.
    let webhook_state = assembly::build_webhook(config, &keyring);
    if let Some(webhook) = &webhook_state {
        app_state = app_state.with_webhook(webhook.clone());
    }

    // The verified Cardano wallet keys the instance physically holds, so the control
    // plane's wallet-register route can confirm possession before writing an
    // operator_wallet row the submit path could never sign. Empty for a hash-only or
    // storage-only keyring (a wallet register then has no signer to back and is
    // refused).
    let control_wallet_keys = assembly::wallet_keys(&keyring, config.wallet.network);

    // The verified Arweave funding keys the instance physically holds, so the
    // control plane's source-register route can confirm possession before writing a
    // funding-source row a signer could never back. Empty for a hash-only or
    // wallet-only keyring (a source register then has no key to back and is refused).
    let control_funding_keys = assembly::funding_keys(&keyring);

    // The control plane is a separate router mounted beside the data plane. Its
    // operator-configured knobs (secret prefix, token TTLs, adjustment cap) come
    // from the resolved `[control]` config. The operator firehose routes carry the
    // same webhook seam the data plane does, so both arms seal under one data key.
    let mut control_state = gateway_core::api::ControlState::with_keys(
        control_pool,
        gateway_core::api::ControlConfig {
            problem_type_base: http.problem_type_base.clone(),
            request_timeout,
            secret_prefix: config.control.secret_prefix.clone(),
            operator_token_ttl: chrono::Duration::seconds(config.control.operator_token_ttl_secs),
            account_token_ttl: chrono::Duration::seconds(config.control.account_token_ttl_secs),
            adjustment_cap_usd_micros: config.control.adjustment_cap_usd_micros,
            admin_ui_enabled: config.control.admin_ui_enabled,
            // Validated at config load, so this parse always succeeds.
            default_wallet_scope: gateway_core::api::DefaultWalletScope::parse(
                &config.control.default_wallet_scope,
            )
            .unwrap_or(gateway_core::api::DefaultWalletScope::Service),
            // Validated at config load, so this parse always succeeds.
            default_storage_scope: gateway_core::api::DefaultStorageScope::parse(
                &config.control.default_storage_scope,
            )
            .unwrap_or(gateway_core::api::DefaultStorageScope::Service),
            // The same operator-default markup the live pricing seam resolves against
            // (`[http].margin_pct`), surfaced on the FX-snapshot console.
            operator_default_margin_pct: http.margin_pct,
            // The same freshness ceiling the live pricing seam refuses a stale snapshot
            // past, so the console flags staleness on the threshold the quote path
            // enforces. Defaults to the engine default when `[fx]` is not configured.
            fx_freshness_ceiling_seconds: match &config.rates {
                Some(gateway::config::RatesSettings::Live(fx)) => fx.max_fx_snapshot_age_seconds,
                _ => 3_600,
            },
            fixed_rates: match &config.rates {
                Some(gateway::config::RatesSettings::Static(rates)) => Some(rates.snapshot()),
                _ => None,
            },
        },
        control_wallet_keys,
        control_funding_keys,
    );
    if let Some(webhook) = webhook_state {
        control_state = control_state.with_webhook(webhook);
    }

    // The storage funding console (live AR/winc balances + the AR -> credit
    // top-up) rides the control plane whenever the deployment serves uploads; a
    // hash-only deployment leaves it off and the routes report storage not
    // configured.
    if let Some(storage_cfg) = config.storage.as_ref() {
        control_state =
            control_state.with_storage(assembly::build_control_storage(storage_cfg, keyring));
    }

    // The chain seam the wallet-balance console reads live on-chain ADA balances
    // through. Every Cardano deployment configures Koios (the chain provider), so
    // this is always wired; it carries the same base-URL override, optional API key
    // and request budget the engine's other Koios clients use.
    control_state = control_state.with_chain(gateway_core::api::ControlChain {
        koios: config.koios.clone(),
        egress: koios_egress,
        balance_read_budget: request_timeout * 2 / 3,
    });

    let mut router = gateway_core::api::router(app_state)
        .merge(gateway_core::api::control_router(control_state));

    // Serve the bundled static admin UI when enabled. It is a thin HTTP client of
    // the control plane (the operator pastes a token in the page); a deployment
    // that does not want it sets `admin_ui_enabled = false`.
    if config.control.admin_ui_enabled {
        router = gateway::mount_admin_ui(router);
    }

    let listener = tokio::net::TcpListener::bind(&http.bind)
        .await
        .with_context(|| format!("binding the HTTP data plane to {}", http.bind))?;
    tracing::info!(bind = %http.bind, "HTTP data plane listening");

    planes.spawn(async move { background.run().await.map_err(Into::into) });
    let stopping = runtime.clone();
    // Connect-info stamps each request with its socket peer address — the
    // trusted client identity the anonymous rate limiter meters on (never a
    // forgeable header).
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        stopping.wait_for_shutdown().await;
        streams.stop();
    });
    planes.spawn(async move {
        server
            .await
            .map_err(|e| anyhow::anyhow!("HTTP server error: {e}"))
    });
    supervise(&runtime, planes).await
}

/// Wait for the planes to end.
///
/// One that does, whatever the reason, ends the others, as a signal does. Each then goes its
/// own graceful way: the HTTP server answers the requests it has, and the background plane
/// lets every job in flight finish (or cleanly checkpoint) without claiming new ones. What
/// takes longer than [`DRAIN_BUDGET`] is left behind.
async fn supervise(
    runtime: &gateway_core::runtime::Runtime,
    mut planes: tokio::task::JoinSet<Result<()>>,
) -> Result<()> {
    let overrun = async {
        runtime.wait_for_shutdown().await;
        tokio::time::sleep(DRAIN_BUDGET).await;
    };
    let mut overrun = std::pin::pin!(overrun);
    let mut outcome = Ok(());
    loop {
        tokio::select! {
            ended = planes.join_next() => {
                let Some(ended) = ended else { return outcome };
                runtime.shutdown();
                // The first failure is the one that made the rest stop.
                outcome = outcome.and(ended.unwrap_or_else(|e| Err(e.into())));
            }
            () = &mut overrun => {
                tracing::warn!(
                    timeout_secs = DRAIN_BUDGET.as_secs(),
                    "not everything ended within the shutdown budget; leaving the rest to the \
                     exit of the process"
                );
                return outcome;
            }
        }
    }
}

/// How long the planes get to end after a shutdown is signalled. Generous
/// enough for an in-flight publish/upload to finish or checkpoint, bounded so a
/// wedged job or connection can never block shutdown forever.
const DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// How long each of the two steps after that may take: closing the connections, and ending
/// the threads.
const LAST_STEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Install the formatting tracing subscriber and, when configured, error
/// monitoring.
///
/// The filter comes from `RUST_LOG` (falling back to `info`), and the format is
/// JSON so a log aggregator can parse the structured fields the library emits.
///
/// Error monitoring is initialised first, before the subscriber and before the
/// config file is parsed, so a panic or an `error!` during config load, keyring
/// unlock, or migration is still captured. When a DSN is configured the returned
/// guard is `Some` and the monitoring layers are added to the subscriber so
/// ERROR events become issues; when it is absent the subscriber is exactly the
/// JSON log layer it has always been and no telemetry leaves the process. The
/// caller must hold the returned guard for the lifetime of the run — dropping it
/// flushes pending events.
fn init_tracing() -> Result<Option<sentry::ClientInitGuard>> {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};

    let guard = gateway::observability::init().context("initialising error monitoring")?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let base = tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().json());
    if guard.is_some() {
        base.with(gateway::observability::tracing_layers()).init();
    } else {
        base.init();
    }
    Ok(guard)
}

/// The most connections of the background plane, and of the data plane. Every plane has a
/// pool of its own, so none can use up what another needs.
const POOL_CONNECTIONS: u32 = 16;

/// The most connections of what one operator uses: the control plane, or a command.
const FEW_CONNECTIONS: u32 = 4;

/// Open a connection pool. `plane` names its connections in `pg_stat_activity`.
async fn connect_pool(url: &str, plane: &str, connections: u32) -> Result<sqlx::PgPool> {
    let options: sqlx::postgres::PgConnectOptions = url.parse()?;
    Ok(sqlx::postgres::PgPoolOptions::new()
        .max_connections(connections)
        .connect_with(options.application_name(&format!("gateway {plane}")))
        .await?)
}

/// Spawn a task that signals the runtime to shut down on the first SIGTERM or
/// SIGINT (Ctrl-C where there are no signals), and exits on the second one: an
/// operator who sends it twice wants the process gone immediately.
///
/// The runtime is shared as an `Arc` so the signal task can call its
/// `shutdown` (a cheap watch-channel send) while the main task drives `run`.
fn spawn_signal_shutdown(runtime: std::sync::Arc<gateway_core::runtime::Runtime>) {
    #[cfg(unix)]
    let mut next = {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        async move || {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        }
    };
    #[cfg(not(unix))]
    let mut next = async || {
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::spawn(async move {
        next().await;
        tracing::info!("termination signal received; requesting graceful shutdown");
        runtime.shutdown();
        next().await;
        tracing::warn!("another termination signal received; exiting at once");
        std::process::exit(1);
    });
}

#[cfg(test)]
mod tests {
    use super::{classify, usage, Command};

    /// A blocking call cannot be cancelled. The process does not wait for one that hangs.
    #[test]
    fn a_blocking_call_does_not_hold_up_the_exit() {
        let (done, hang) = std::sync::mpsc::channel::<()>();
        let (enters, entered) = tokio::sync::oneshot::channel();
        let start = std::time::Instant::now();
        super::run_to_the_end(super::async_runtime().expect("runtime"), async {
            tokio::task::spawn_blocking(move || {
                let _ = enters.send(());
                hang.recv()
            });
            entered.await.expect("the call has begun");
            Ok(())
        })
        .expect("the outcome of the gateway");
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
        drop(done);
    }

    /// Build an owned argument vector from string slices, the shape `classify`
    /// receives from `std::env::args`.
    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn classify_routes_each_top_level_command() {
        assert_eq!(classify(&args(&[])), Command::Serve);
        assert_eq!(
            classify(&args(&["admin", "account", "list"])),
            Command::Admin
        );
        assert_eq!(classify(&args(&["keyring", "inspect"])), Command::Keyring);
        assert_eq!(
            classify(&args(&["operator", "bootstrap"])),
            Command::OperatorBootstrap
        );
        assert_eq!(
            classify(&args(&["operator", "reset-root"])),
            Command::OperatorResetRoot
        );
        assert_eq!(
            classify(&args(&["storage", "bootstrap"])),
            Command::StorageBootstrap
        );
    }

    #[test]
    fn classify_short_circuits_help_and_version_before_serve() {
        for help in [&["--help"], &["-h"], &["help"]] {
            assert_eq!(classify(&args(help)), Command::Help, "{help:?}");
        }
        for version in [&["--version"], &["-V"]] {
            assert_eq!(classify(&args(version)), Command::Version, "{version:?}");
        }
    }

    #[test]
    fn classify_rejects_an_unknown_leading_argument_rather_than_serving() {
        // The no-args case serves; a typo'd command must NOT silently serve (which
        // would then die on a missing config file, masking the typo). Only the
        // empty argument list resolves to Serve.
        match classify(&args(&["srve"])) {
            Command::Unknown(message) => assert!(
                message.contains("srve"),
                "the reject message names the bad argument: {message}"
            ),
            other => panic!("an unknown command must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn classify_rejects_a_missing_or_wrong_operator_or_storage_subcommand() {
        // A missing or wrong second word is rejected here, never served.
        for wrong in [
            &["operator"][..],
            &["operator", "nope"][..],
            &["storage"][..],
            &["storage", "nope"][..],
        ] {
            assert!(
                matches!(classify(&args(wrong)), Command::Unknown(_)),
                "{wrong:?} must be rejected"
            );
        }
    }

    #[test]
    fn usage_names_every_command_and_the_serve_default() {
        let usage = usage();
        for token in [
            "operator bootstrap",
            "operator reset-root",
            "storage bootstrap",
            "keyring",
            "admin",
            "--help",
            "--version",
            "SERVES",
            env!("CARGO_PKG_VERSION"),
        ] {
            assert!(usage.contains(token), "usage must mention {token:?}");
        }
    }
}
