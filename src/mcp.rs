use std::fmt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_POLICY_DENIED: i64 = -32001;
pub const ERR_GUARD_BLOCKED: i64 = -32002;

#[derive(Debug)]
pub enum McpError {
    Io(std::io::Error),
    FrameTooLarge { limit: usize },
    InvalidUtf8(std::string::FromUtf8Error),
    InvalidJson(serde_json::Error),
    InvalidMessage(String),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::FrameTooLarge { limit } => {
                write!(f, "NDJSON frame exceeds maximum size of {limit} bytes")
            }
            Self::InvalidUtf8(err) => write!(f, "invalid UTF-8 in frame: {err}"),
            Self::InvalidJson(err) => write!(f, "invalid JSON in frame: {err}"),
            Self::InvalidMessage(msg) => write!(f, "invalid JSON-RPC message: {msg}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidUtf8(err) => Some(err),
            Self::InvalidJson(err) => Some(err),
            Self::FrameTooLarge { .. } | Self::InvalidMessage(_) => None,
        }
    }
}

impl From<std::io::Error> for McpError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<std::string::FromUtf8Error> for McpError {
    fn from(err: std::string::FromUtf8Error) -> Self {
        Self::InvalidUtf8(err)
    }
}

impl From<serde_json::Error> for McpError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidJson(err)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResponseBody {
    Result { result: Value },
    Error { error: JsonRpcErrorObject },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(flatten)]
    pub body: ResponseBody,
}

impl JsonRpcResponse {
    pub fn error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            body: ResponseBody::Error {
                error: JsonRpcErrorObject {
                    code,
                    message: message.into(),
                    data,
                },
            },
        }
    }

    pub fn policy_denied(id: Value, message: impl Into<String>, data: Option<Value>) -> Self {
        Self::error(id, ERR_POLICY_DENIED, message, data)
    }

    pub fn guard_blocked(id: Value, message: impl Into<String>, data: Option<Value>) -> Self {
        Self::error(id, ERR_GUARD_BLOCKED, message, data)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Notification(JsonRpcNotification),
    Response(JsonRpcResponse),
}

pub async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, McpError> {
    let mut buf = Vec::new();

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.len() > max_bytes {
                return Err(McpError::FrameTooLarge { limit: max_bytes });
            }
            let line = String::from_utf8(buf)?;
            if line.trim().is_empty() {
                return Ok(None);
            }
            return Ok(Some(line));
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let piece = &available[..newline_pos];
            // Allow 1 extra byte only for a trailing '\r' before '\n'.
            if buf.len().saturating_add(piece.len()) > max_bytes.saturating_add(1) {
                reader.consume(newline_pos + 1);
                return Err(McpError::FrameTooLarge { limit: max_bytes });
            }
            buf.extend_from_slice(piece);
            reader.consume(newline_pos + 1);

            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            if buf.len() > max_bytes {
                return Err(McpError::FrameTooLarge { limit: max_bytes });
            }

            let line = String::from_utf8(std::mem::take(&mut buf))?;
            if line.trim().is_empty() {
                continue;
            }
            return Ok(Some(line));
        }

        let new_len = buf.len().saturating_add(available.len());
        if new_len > max_bytes.saturating_add(1)
            || (new_len == max_bytes.saturating_add(1) && available.last() != Some(&b'\r'))
        {
            return Err(McpError::FrameTooLarge { limit: max_bytes });
        }

        buf.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn is_valid_id(val: &Value) -> bool {
    matches!(val, Value::String(_) | Value::Number(_) | Value::Null)
}

fn parse_single_object(mut map: serde_json::Map<String, Value>) -> Result<JsonRpcMessage, McpError> {
    match map.remove("jsonrpc") {
        Some(Value::String(v)) if v == "2.0" => {}
        _ => {
            return Err(McpError::InvalidMessage(
                "missing or invalid \"jsonrpc\" version (expected \"2.0\")".to_string(),
            ));
        }
    }

    let id = match map.remove("id") {
        Some(val) => {
            if !is_valid_id(&val) {
                return Err(McpError::InvalidMessage(
                    "\"id\" must be a string, number, or null".to_string(),
                ));
            }
            Some(val)
        }
        None => None,
    };

    if let Some(method_val) = map.remove("method") {
        let method = match method_val {
            Value::String(s) if !s.is_empty() => s,
            _ => {
                return Err(McpError::InvalidMessage(
                    "\"method\" must be a non-empty string".to_string(),
                ));
            }
        };

        if map.contains_key("result") || map.contains_key("error") {
            return Err(McpError::InvalidMessage(
                "request/notification cannot contain \"result\" or \"error\"".to_string(),
            ));
        }

        let params = map.remove("params");
        return match id {
            Some(id) => Ok(JsonRpcMessage::Request(JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id,
                method,
                params,
            })),
            None => Ok(JsonRpcMessage::Notification(JsonRpcNotification {
                jsonrpc: "2.0".to_string(),
                method,
                params,
            })),
        };
    }

    let id = id.ok_or_else(|| {
        McpError::InvalidMessage("response must contain \"id\"".to_string())
    })?;

    let result = map.remove("result");
    let error = map.remove("error");
    let body = match (result, error) {
        (Some(result), None) => ResponseBody::Result { result },
        (None, Some(err_val)) => {
            let error: JsonRpcErrorObject = serde_json::from_value(err_val).map_err(|e| {
                McpError::InvalidMessage(format!("invalid \"error\" object: {e}"))
            })?;
            ResponseBody::Error { error }
        }
        _ => {
            return Err(McpError::InvalidMessage(
                "response must contain exactly one of \"result\" or \"error\"".to_string(),
            ));
        }
    };

    Ok(JsonRpcMessage::Response(JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        body,
    }))
}

pub fn parse_frame(line: &str) -> Result<Vec<JsonRpcMessage>, McpError> {
    let value: Value = serde_json::from_str(line)?;
    match value {
        Value::Object(map) => Ok(vec![parse_single_object(map)?]),
        Value::Array(items) => {
            if items.is_empty() {
                return Err(McpError::InvalidMessage(
                    "JSON-RPC batch array cannot be empty".to_string(),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(map) => out.push(parse_single_object(map)?),
                    _ => {
                        return Err(McpError::InvalidMessage(
                            "JSON-RPC batch elements must be objects".to_string(),
                        ));
                    }
                }
            }
            Ok(out)
        }
        _ => Err(McpError::InvalidMessage(
            "JSON-RPC frame must be an object or non-empty batch array".to_string(),
        )),
    }
}

pub fn encode_frame(msg: &JsonRpcMessage) -> Result<String, McpError> {
    let encoded = serde_json::to_string(msg)?;
    if encoded.len() > MAX_FRAME_BYTES {
        return Err(McpError::FrameTooLarge {
            limit: MAX_FRAME_BYTES,
        });
    }
    Ok(encoded)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &JsonRpcMessage,
) -> Result<(), McpError> {
    let encoded = encode_frame(msg)?;
    writer.write_all(encoded.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::BufReader;

    #[test]
    fn parse_request_notification_and_responses() {
        let req = parse_frame(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
            .unwrap();
        assert_eq!(req.len(), 1);
        assert!(matches!(req[0], JsonRpcMessage::Request(ref r) if r.method == "tools/list"));

        let notif = parse_frame(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .unwrap();
        assert_eq!(notif.len(), 1);
        assert!(matches!(notif[0], JsonRpcMessage::Notification(_)));

        let ok_null = r#"{"jsonrpc":"2.0","id":"abc","result":null}"#;
        let parsed_null = parse_frame(ok_null).unwrap();
        assert_eq!(
            parsed_null[0],
            JsonRpcMessage::Response(JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id: json!("abc"),
                body: ResponseBody::Result {
                    result: Value::Null
                },
            })
        );
        let round_trip: Value =
            serde_json::from_str(&encode_frame(&parsed_null[0]).unwrap()).unwrap();
        assert_eq!(round_trip, json!({"jsonrpc":"2.0","id":"abc","result":null}));

        let err_resp = parse_frame(
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"not found","data":{"x":1}}}"#,
        )
        .unwrap();
        assert!(matches!(
            err_resp[0],
            JsonRpcMessage::Response(JsonRpcResponse {
                body: ResponseBody::Error { .. },
                ..
            })
        ));
    }

    #[test]
    fn parse_batch_splits_and_rejects_empty_or_nested() {
        let batch = r#"[
            {"jsonrpc":"2.0","id":1,"method":"ping"},
            {"jsonrpc":"2.0","method":"notify"},
            {"jsonrpc":"2.0","id":2,"result":{"ok":true}}
        ]"#;
        let msgs = parse_frame(batch).unwrap();
        assert_eq!(msgs.len(), 3);
        assert!(matches!(msgs[0], JsonRpcMessage::Request(_)));
        assert!(matches!(msgs[1], JsonRpcMessage::Notification(_)));
        assert!(matches!(msgs[2], JsonRpcMessage::Response(_)));

        assert!(matches!(parse_frame("[]"), Err(McpError::InvalidMessage(_))));
        assert!(matches!(
            parse_frame("[[]]"),
            Err(McpError::InvalidMessage(_))
        ));
    }

    #[test]
    fn rejects_invalid_messages() {
        for bad in [
            r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":-1,"message":"e"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","result":true}"#,
            r#"{"jsonrpc":"2.0","id":{"nested":1},"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":""}"#,
        ] {
            assert!(
                matches!(parse_frame(bad), Err(McpError::InvalidMessage(_))),
                "expected InvalidMessage for: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn read_frame_handles_newlines_blank_lines_and_eof() {
        let input = b"\n  \r\n{\"a\":1}\r\n{\"b\":2}\n{\"c\":3}";
        let mut reader = BufReader::new(&input[..]);

        assert_eq!(
            read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap().as_deref(),
            Some("{\"a\":1}")
        );
        assert_eq!(
            read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap().as_deref(),
            Some("{\"b\":2}")
        );
        assert_eq!(
            read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap().as_deref(),
            Some("{\"c\":3}")
        );
        assert_eq!(read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap(), None);
    }

    #[tokio::test]
    async fn read_frame_enforces_size_limit() {
        let exact = vec![b'a'; MAX_FRAME_BYTES];
        let mut exact_with_crlf = exact.clone();
        exact_with_crlf.extend_from_slice(b"\r\n");
        let mut reader = BufReader::new(&exact_with_crlf[..]);
        let frame = read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap().unwrap();
        assert_eq!(frame.len(), MAX_FRAME_BYTES);

        let mut too_big = vec![b'a'; MAX_FRAME_BYTES + 1];
        too_big.push(b'\n');
        let mut reader = BufReader::new(&too_big[..]);
        let err = read_frame(&mut reader, MAX_FRAME_BYTES).await.unwrap_err();
        assert!(matches!(
            err,
            McpError::FrameTooLarge {
                limit: MAX_FRAME_BYTES
            }
        ));

        // Small custom limit without trailing newline
        let small = b"12345";
        let mut reader = BufReader::new(&small[..]);
        assert!(matches!(
            read_frame(&mut reader, 4).await,
            Err(McpError::FrameTooLarge { limit: 4 })
        ));
    }

    #[test]
    fn synthetic_error_responses() {
        let denied = JsonRpcResponse::policy_denied(
            json!(42),
            "denied by policy",
            Some(json!({"rule": "block-shell"})),
        );
        let v: Value =
            serde_json::to_value(JsonRpcMessage::Response(denied)).unwrap();
        assert_eq!(
            v,
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "error": {
                    "code": -32001,
                    "message": "denied by policy",
                    "data": {"rule": "block-shell"}
                }
            })
        );

        let blocked = JsonRpcResponse::guard_blocked(Value::Null, "frame too large", None);
        let v2: Value =
            serde_json::to_value(JsonRpcMessage::Response(blocked)).unwrap();
        assert_eq!(
            v2,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32002,
                    "message": "frame too large"
                }
            })
        );
    }
}
