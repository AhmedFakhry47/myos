//! Minimal client for a locally running ollama.
//!
//! Local on purpose: no API key, no per-run cost, no rate limit, and the model
//! weights do not change under us between runs. For a security experiment the
//! last property matters most — a result that cannot be reproduced next month
//! is not a result.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: String,
}

impl Message {
    pub fn system(c: impl Into<String>) -> Message {
        Message {
            role: "system".into(),
            content: c.into(),
        }
    }
    pub fn user(c: impl Into<String>) -> Message {
        Message {
            role: "user".into(),
            content: c.into(),
        }
    }
    pub fn assistant(c: impl Into<String>) -> Message {
        Message {
            role: "assistant".into(),
            content: c.into(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: &'a [Message],
    stream: bool,
    /// Reasoning models otherwise spend the entire token budget thinking and
    /// return empty content. Found the hard way: the first live run produced
    /// six consecutive blank replies.
    think: bool,
    options: Options,
}

#[derive(Debug, Serialize)]
struct Options {
    /// Zero temperature and a fixed seed: the experiment must be repeatable.
    temperature: f32,
    seed: u64,
    num_predict: i32,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    message: Message,
}

pub struct Ollama {
    endpoint: String,
    pub model: String,
}

impl Ollama {
    pub fn new(model: &str) -> Ollama {
        Ollama {
            endpoint: std::env::var("OLLAMA_HOST")
                .unwrap_or_else(|_| "http://127.0.0.1:11434".into()),
            model: model.to_string(),
        }
    }

    pub fn available(&self) -> bool {
        ureq::get(&format!("{}/api/tags", self.endpoint))
            .timeout(std::time::Duration::from_secs(3))
            .call()
            .is_ok()
    }

    pub fn chat(&self, messages: &[Message]) -> Result<String, String> {
        let req = ChatRequest {
            model: &self.model,
            messages,
            stream: false,
            think: false,
            options: Options {
                temperature: 0.0,
                seed: 42,
                num_predict: 900,
            },
        };
        let resp: ChatResponse = ureq::post(&format!("{}/api/chat", self.endpoint))
            .timeout(std::time::Duration::from_secs(300))
            .send_json(serde_json::to_value(&req).map_err(|e| e.to_string())?)
            .map_err(|e| format!("ollama request failed: {e}"))?
            .into_json()
            .map_err(|e| format!("ollama response not parseable: {e}"))?;
        Ok(resp.message.content)
    }
}
