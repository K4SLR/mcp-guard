#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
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
        Commands::Stdio { command, args } => {
            match run_stdio(&command, &args, GuardPipeline::new()).await {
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
