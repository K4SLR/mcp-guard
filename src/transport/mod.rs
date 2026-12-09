pub mod stdio;

use crate::mcp::{JsonRpcMessage, JsonRpcResponse};

#[derive(Debug, Clone, PartialEq)]
pub enum GuardAction {
    Forward(JsonRpcMessage),
    Block(JsonRpcResponse),
    Drop,
}

#[derive(Debug, Default, Clone)]
pub struct GuardPipeline;

impl GuardPipeline {
    pub fn new() -> Self {
        Self
    }

    pub fn inspect_client_to_server(&self, msg: JsonRpcMessage) -> GuardAction {
        GuardAction::Forward(msg)
    }

    pub fn inspect_server_to_client(&self, msg: JsonRpcMessage) -> GuardAction {
        GuardAction::Forward(msg)
    }
}
