//sampler/logs/1, admins read recent lines
use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;

use anyhow::Result;
use sampler_hub_proto::{LogsRequest, LogsResponse, SCOPE_ADMIN, read_frame, write_frame};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::Subscriber;
use tracing_subscriber::fmt::{self, MakeWriter};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use crate::protocols::{Access, Peer, Protocol};

pub const MAX_LINES: usize = 500;
const MAX_LINE: usize = 1000;

static RECENT: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

#[derive(Clone, Copy)]
struct Recent;

impl io::Write for Recent {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        push(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Recent {
    type Writer = Recent;

    fn make_writer(&'a self) -> Recent {
        *self
    }
}

fn push(text: &str) {
    let mut recent = RECENT.lock().unwrap();
    for line in text.lines().filter(|line| !line.is_empty()) {
        //full buffer drops oldest line
        if recent.len() == MAX_LINES {
            recent.pop_front();
        }
        recent.push_back(line.chars().take(MAX_LINE).collect());
    }
}

//every run mode keeps recent lines
pub fn layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fmt::layer().with_ansi(false).with_writer(Recent)
}

//newest last
pub fn recent(limit: usize) -> Vec<String> {
    let recent = RECENT.lock().unwrap();
    let skip = recent.len().saturating_sub(limit);
    recent.iter().skip(skip).cloned().collect()
}

#[derive(Debug, Clone)]
pub struct Logs;

impl Protocol for Logs {
    const ACCESS: Access = Access::Scope(SCOPE_ADMIN);

    async fn serve<R, W>(&self, _peer: Peer, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let Some(LogsRequest::Recent { limit }) = read_frame(&mut reader).await? else {
            return Ok(());
        };
        let lines = recent((limit as usize).min(MAX_LINES));
        write_frame(&mut writer, &LogsResponse::Lines { lines }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_newest_lines() {
        for n in 0..MAX_LINES + 20 {
            push(&format!("line {n}\n"));
        }
        let all = recent(MAX_LINES * 2);
        assert_eq!(all.len(), MAX_LINES);
        assert_eq!(all.last().unwrap(), &format!("line {}", MAX_LINES + 19));
        assert_eq!(recent(3).len(), 3);
        push(&"x".repeat(MAX_LINE * 2));
        assert_eq!(recent(1)[0].len(), MAX_LINE);
    }
}
