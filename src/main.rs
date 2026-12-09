#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;

use mcp_guard::audit;
use mcp_guard::transport::{GuardPipeline, stdio::run_stdio};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "mcp-guard", version, about = "Security proxy for MCP servers")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Proxy an MCP server over stdio
    Stdio {
        /// TOML policy file (fail-closed: unusable file blocks guarded calls)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// SQLite audit log path
        #[arg(long)]
        audit_db: Option<PathBuf>,
        /// Extra env var to pass to the child (repeatable)
        #[arg(long = "allow-env", value_name = "KEY")]
        allow_env: Vec<String>,
        #[arg(required = true)]
        command: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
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
            policy,
            audit_db,
            allow_env,
            command,
            args,
        } => {
            let mut pipeline = GuardPipeline::new().with_allow_env(allow_env);
            if let Some(p) = &policy {
                pipeline = pipeline.with_policy_file(p);
            }
            let mut logger = None;
            if let Some(path) = &audit_db {
                match audit::open(path, pipeline.secrets()) {
                    Ok((l, sink)) => {
                        logger = Some(l);
                        pipeline = pipeline.with_audit(sink);
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "cannot open audit db");
                        std::process::exit(1);
                    }
                }
            }
            let result = run_stdio(&command, &args, pipeline).await;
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
    };

    std::process::exit(exit_code);
}
