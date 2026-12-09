use std::fmt;
use std::process::Stdio;
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::mcp::{
    ERR_INVALID_REQUEST, ERR_PARSE_ERROR, JsonRpcMessage, JsonRpcResponse, MAX_FRAME_BYTES,
    McpError, parse_frame, read_frame, write_frame,
};
use crate::transport::{GuardAction, GuardPipeline};

pub const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "COMSPEC",
    "PATHEXT",
    "SystemDrive",
];

#[derive(Debug)]
pub enum TransportError {
    Spawn(std::io::Error),
    Mcp(McpError),
    Wait(std::io::Error),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "failed to spawn MCP child process: {err}"),
            Self::Mcp(err) => write!(f, "MCP transport error: {err}"),
            Self::Wait(err) => write!(f, "failed waiting for MCP child process: {err}"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(err) | Self::Wait(err) => Some(err),
            Self::Mcp(err) => Some(err),
        }
    }
}

impl From<McpError> for TransportError {
    fn from(err: McpError) -> Self {
        Self::Mcp(err)
    }
}

fn is_env_allowed(key: &std::ffi::OsStr, extra: &[String]) -> bool {
    let Some(key_str) = key.to_str() else {
        return false;
    };
    let extra = extra.iter().map(String::as_str);
    ENV_ALLOWLIST.iter().copied().chain(extra).any(|allowed| {
        #[cfg(windows)]
        {
            key_str.eq_ignore_ascii_case(allowed)
        }
        #[cfg(not(windows))]
        {
            key_str == allowed
        }
    })
}

pub fn build_sanitized_command(program: &str, args: &[String], extra_env: &[String]) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for (key, val) in std::env::vars_os() {
        if is_env_allowed(&key, extra_env) {
            cmd.env(key, val);
        }
    }
    cmd.args(args);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());
    cmd.kill_on_drop(true);
    cmd
}

async fn write_client_response<W: AsyncWrite + Unpin>(
    client_out: &Arc<Mutex<W>>,
    resp: JsonRpcResponse,
) -> Result<(), TransportError> {
    let mut out = client_out.lock().await;
    write_frame(&mut *out, &JsonRpcMessage::Response(resp)).await?;
    Ok(())
}

pub async fn run_stdio_with_io<R, W>(
    program: &str,
    args: &[String],
    client_in: R,
    client_out: W,
    pipeline: GuardPipeline,
) -> Result<Option<i32>, TransportError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut cmd = build_sanitized_command(program, args, pipeline.allow_env());
    let mut child = cmd.spawn().map_err(TransportError::Spawn)?;

    let mut child_stdin = child
        .stdin
        .take()
        .expect("child stdin must be piped");
    let child_stdout = child
        .stdout
        .take()
        .expect("child stdout must be piped");

    let client_out = Arc::new(Mutex::new(client_out));
    let client_out_c2s = Arc::clone(&client_out);
    let client_out_s2c = Arc::clone(&client_out);

    let c2s = async {
        let mut reader = BufReader::new(client_in);
        loop {
            match read_frame(&mut reader, MAX_FRAME_BYTES).await {
                Ok(Some(line)) => match parse_frame(&line) {
                    Ok(messages) => {
                        if let Some(resp) = pipeline.inspect_raw_client_frame(&line) {
                            write_client_response(&client_out_c2s, resp).await?;
                            continue;
                        }
                        for msg in messages {
                            match pipeline.inspect_client_to_server(msg) {
                                GuardAction::Forward(m) => {
                                    write_frame(&mut child_stdin, &m).await?;
                                }
                                GuardAction::Block(resp) => {
                                    write_client_response(&client_out_c2s, resp).await?;
                                }
                                GuardAction::Drop => {
                                    tracing::debug!("dropped client-to-server message");
                                }
                            }
                        }
                    }
                    Err(McpError::InvalidJson(err)) => {
                        tracing::warn!(error = %err, "malformed JSON from client");
                        let resp = JsonRpcResponse::error(
                            Value::Null,
                            ERR_PARSE_ERROR,
                            format!("Parse error: {err}"),
                            None,
                        );
                        write_client_response(&client_out_c2s, resp).await?;
                    }
                    Err(McpError::InvalidMessage(msg)) => {
                        tracing::warn!(error = %msg, "invalid JSON-RPC message from client");
                        let resp = JsonRpcResponse::error(
                            Value::Null,
                            ERR_INVALID_REQUEST,
                            format!("Invalid Request: {msg}"),
                            None,
                        );
                        write_client_response(&client_out_c2s, resp).await?;
                    }
                    Err(err) => return Err(TransportError::Mcp(err)),
                },
                Ok(None) => {
                    tracing::debug!("client stdin reached EOF");
                    drop(child_stdin);
                    return Ok::<(), TransportError>(());
                }
                Err(McpError::FrameTooLarge { limit }) => {
                    tracing::warn!(limit, "client frame exceeded maximum size");
                    let resp = JsonRpcResponse::guard_blocked(
                        Value::Null,
                        format!("Frame exceeds maximum size of {limit} bytes"),
                        None,
                    );
                    let _ = write_client_response(&client_out_c2s, resp).await;
                    drop(child_stdin);
                    return Err(TransportError::Mcp(McpError::FrameTooLarge { limit }));
                }
                Err(err) => return Err(TransportError::Mcp(err)),
            }
        }
    };

    let s2c = async {
        let mut reader = BufReader::new(child_stdout);
        loop {
            match read_frame(&mut reader, MAX_FRAME_BYTES).await {
                Ok(Some(line)) => match parse_frame(&line) {
                    Ok(messages) => {
                        for msg in messages {
                            match pipeline.inspect_server_to_client(msg) {
                                GuardAction::Forward(m) => {
                                    let mut out = client_out_s2c.lock().await;
                                    write_frame(&mut *out, &m).await?;
                                }
                                GuardAction::Block(resp) => {
                                    write_client_response(&client_out_s2c, resp).await?;
                                }
                                GuardAction::Drop => {
                                    tracing::debug!("dropped server-to-client message");
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "skipping invalid JSON-RPC frame from server");
                    }
                },
                Ok(None) => {
                    tracing::debug!("child stdout reached EOF");
                    return Ok::<(), TransportError>(());
                }
                Err(McpError::FrameTooLarge { limit }) => {
                    tracing::error!(limit, "server frame exceeded maximum size");
                    return Err(TransportError::Mcp(McpError::FrameTooLarge { limit }));
                }
                Err(err) => return Err(TransportError::Mcp(err)),
            }
        }
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);

    let outcome = tokio::select! {
        c2s_res = &mut c2s => {
            match c2s_res {
                Ok(()) => s2c.await,
                Err(err) => {
                    drop(child);
                    return Err(err);
                }
            }
        }
        s2c_res = &mut s2c => {
            match s2c_res {
                Ok(()) => Ok(()),
                Err(err) => {
                    drop(child);
                    return Err(err);
                }
            }
        }
    };

    outcome?;
    let status = child.wait().await.map_err(TransportError::Wait)?;
    Ok(status.code())
}

pub async fn run_stdio(
    program: &str,
    args: &[String],
    pipeline: GuardPipeline,
) -> Result<Option<i32>, TransportError> {
    run_stdio_with_io(
        program,
        args,
        tokio::io::stdin(),
        tokio::io::stdout(),
        pipeline,
    )
    .await
}
