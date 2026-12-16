use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Clone, Error)]
#[error("who ({code}{}): {message}", status.map(|s| format!(", HTTP {s}")).unwrap_or_default())]
pub struct WhoError {
    pub code: String,
    pub message: String,
    pub status: Option<u16>,
    pub payload: Option<Value>,
}

impl WhoError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status: None,
            payload: None,
        }
    }

    pub fn http(
        code: impl Into<String>,
        message: impl Into<String>,
        status: u16,
        payload: Option<Value>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status: Some(status),
            payload,
        }
    }
}

pub type Result<T> = std::result::Result<T, WhoError>;
