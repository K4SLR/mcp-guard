#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use mcp_guard::audit::{self, AuditLogger};
use mcp_guard::transport::http::{HttpConfig, check_bind, serve};
use mcp_guard::transport::{GuardPipeline, stdio::run_stdio};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "mcp-guard", version, about = "Security proxy for MCP servers")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args)]
struct Common {
    /// TOML policy file (fail-closed: unusable file blocks guarded calls).
    /// Without it the built-in hardened policy and breaker apply.
    #[arg(long, conflicts_with = "no_policy")]
    policy: Option<PathBuf>,
    /// Pure pass-through: no policy, no circuit breaker
    #[arg(long)]
    no_policy: bool,
    /// SQLite audit log path
    #[arg(long)]
    audit_db: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Proxy an MCP server over stdio
    Stdio {
        #[command(flatten)]
        common: Common,
        /// Extra env var to pass to the child (repeatable)
        #[arg(long = "allow-env", value_name = "KEY")]
        allow_env: Vec<String>,
        #[arg(required = true)]
        command: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Local proxy for a Streamable HTTP or legacy HTTP+SSE MCP server
    Http {
        #[command(flatten)]
        common: Common,
        /// Address to listen on (loopback only unless --allow-non-loopback)
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        /// Upstream MCP endpoint (http:// only): the /mcp URL, or the SSE URL for legacy servers
        #[arg(long)]
        upstream: String,
        /// Allow binding a non-loopback address
        #[arg(long)]
        allow_non_loopback: bool,
    },
}

fn build_pipeline(common: &Common) -> Result<(GuardPipeline, Option<AuditLogger>), String> {
    let mut pipeline = match (&common.policy, common.no_policy) {
        (Some(p), _) => GuardPipeline::new().with_policy_file(p),
        (None, true) => {
            tracing::warn!("--no-policy: pure pass-through, nothing is checked");
            GuardPipeline::passthrough()
        }
        (None, false) => GuardPipeline::hardened(),
    };
    let mut logger = None;
    if let Some(path) = &common.audit_db {
        let (l, sink) = audit::open(path, pipeline.secrets())
            .map_err(|err| format!("cannot open audit db: {err}"))?;
        logger = Some(l);
        pipeline = pipeline.with_audit(sink);
    }
    Ok((pipeline, logger))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let exit_code = match cli.command {
        Commands::Stdio {
            common,
            allow_env,
            command,
            args,
        } => {
            let (pipeline, logger) = match build_pipeline(&common) {
                Ok(v) => v,
                Err(err) => {
                    tracing::error!(error = %err);
                    std::process::exit(1);
                }
            };
            let result = run_stdio(&command, &args, pipeline.with_allow_env(allow_env)).await;
            // pipeline (and its sink) is dropped by now: join flushes the queue
            if let Some(l) = logger {
                l.finish();
            }
            match result {
                Ok(Some(code)) => code,
                Ok(None) => 0,
                Err(err) => {
                    tracing::error!(error = %err, "stdio proxy exited with error");
                    1
                }
            }
        }
        Commands::Http {
            common,
            listen,
            upstream,
            allow_non_loopback,
        } => run_http(common, listen, &upstream, allow_non_loopback).await,
    };

    std::process::exit(exit_code);
}

async fn run_http(common: Common, listen: SocketAddr, upstream: &str, allow_non_loopback: bool) -> i32 {
    if let Err(err) = check_bind(listen, allow_non_loopback) {
        tracing::error!(error = %err);
        return 2;
    }
    let cfg = match HttpConfig::new(upstream, listen) {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err);
            return 2;
        }
    };
    let (pipeline, logger) = match build_pipeline(&common) {
        Ok(v) => v,
        Err(err) => {
            tracing::error!(error = %err);
            return 1;
        }
    };
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, "cannot bind {listen}");
            return 1;
        }
    };
    tracing::info!(%listen, "mcp-guard http proxy ready");

    let result = {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = serve(listener, cfg, pipeline, async {
            let _ = stop_rx.await;
        });
        tokio::pin!(server);
        tokio::select! {
            r = &mut server => r,
            _ = tokio::signal::ctrl_c() => {
                let _ = stop_tx.send(());
                // open SSE streams never end on their own: bound the drain
                match tokio::time::timeout(Duration::from_secs(3), &mut server).await {
                    Ok(r) => r,
                    Err(_) => Ok(()),
                }
            }
        }
    };
    if let Some(l) = logger {
        // streams still holding the sink would block the join forever: bound it
        let join = tokio::task::spawn_blocking(move || l.finish());
        if tokio::time::timeout(Duration::from_secs(3), join).await.is_err() {
            tracing::warn!("audit flush timed out");
        }
    }
    match result {
        Ok(()) => 0,
        Err(err) => {
            tracing::error!(error = %err, "http proxy exited with error");
            1
        }
    }
}
