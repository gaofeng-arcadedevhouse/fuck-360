use crate::paths::AppPaths;
use anyhow::Result;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_ROTATED_FILES: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum InterceptLayer {
    Cert,
    Ifeo,
    Acl,
    Etw,
    Purge,
    System,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParentInfo {
    pub pid: u32,
    pub name: Option<String>,
    pub path: Option<String>,
    pub command_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptEvent {
    pub timestamp: DateTime<Local>,
    pub layer: InterceptLayer,
    pub action: String,
    pub target_path: String,
    pub target_pid: Option<u32>,
    pub sha256: Option<String>,
    pub signer: Option<String>,
    pub cert_sha1: Option<String>,
    pub pe_product: Option<String>,
    pub reason: String,
    pub parent: Option<ParentInfo>,
}

impl InterceptEvent {
    pub fn format_human(&self) -> String {
        let ts = self.timestamp.format("%Y-%m-%d %H:%M:%S");
        let parent_desc = match &self.parent {
            Some(p) => format!(
                "parent={}({}) path={}",
                p.name.as_deref().unwrap_or("unknown"),
                p.pid,
                p.path.as_deref().unwrap_or("-")
            ),
            None => "parent=-".to_string(),
        };
        let signer_desc = self.signer.as_deref().unwrap_or("-");
        format!(
            "[{}] [{:?}] [{}] target={} | reason={} | signer={} | {}",
            ts, self.layer, self.action, self.target_path, self.reason, signer_desc, parent_desc
        )
    }
}

/// 写入结构化 JSONL 与人类可读文本日志，超过 5MB 自动轮转
pub fn record_event(paths: &AppPaths, event: &InterceptEvent) -> Result<()> {
    paths.ensure_data_dirs()?;
    rotate_if_needed(&paths.jsonl_log)?;
    rotate_if_needed(&paths.text_log)?;

    let json_line = serde_json::to_string(event)?;
    let mut jf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.jsonl_log)?;
    writeln!(jf, "{json_line}")?;

    let mut tf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.text_log)?;
    writeln!(tf, "{}", event.format_human())?;

    Ok(())
}

fn rotate_if_needed(path: &Path) -> Result<()> {
    let Ok(meta) = fs::metadata(path) else {
        return Ok(());
    };
    if meta.len() < MAX_LOG_BYTES {
        return Ok(());
    }

    for idx in (1..MAX_ROTATED_FILES).rev() {
        let src = rotated_path(path, idx);
        let dst = rotated_path(path, idx + 1);
        if src.exists() {
            let _ = fs::rename(src, dst);
        }
    }
    let first = rotated_path(path, 1);
    let _ = fs::rename(path, first);
    Ok(())
}

fn rotated_path(path: &Path, idx: usize) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".{idx}"));
    s.into()
}

pub fn read_recent_events(paths: &AppPaths, limit: usize) -> Result<Vec<InterceptEvent>> {
    if !paths.jsonl_log.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(&paths.jsonl_log)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for line in reader.lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<InterceptEvent>(&line) {
            events.push(ev);
        }
    }

    if events.len() > limit {
        Ok(events.split_off(events.len() - limit))
    } else {
        Ok(events)
    }
}

#[derive(Debug, Default)]
pub struct LogStats {
    pub total: usize,
    pub by_layer: BTreeMap<String, usize>,
    pub top_parents: BTreeMap<String, usize>,
}

pub fn compute_stats(events: &[InterceptEvent]) -> LogStats {
    let mut stats = LogStats {
        total: events.len(),
        ..Default::default()
    };
    for ev in events {
        let layer_key = format!("{:?}", ev.layer);
        *stats.by_layer.entry(layer_key).or_insert(0) += 1;
        if let Some(parent) = &ev.parent {
            let pkey = parent
                .path
                .clone()
                .or_else(|| parent.name.clone())
                .unwrap_or_else(|| format!("pid:{}", parent.pid));
            *stats.top_parents.entry(pkey).or_insert(0) += 1;
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn record_and_read_events_roundtrip() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_roots(dir.path().join("bin"), dir.path().join("data"));
        let ev = InterceptEvent {
            timestamp: Local::now(),
            layer: InterceptLayer::Etw,
            action: "TERMINATED".to_string(),
            target_path: r"C:\Temp\360setup.exe".to_string(),
            target_pid: Some(4321),
            sha256: Some("deadbeef".to_string()),
            signer: Some("Beijing Qihu Technology Co., Ltd.".to_string()),
            cert_sha1: None,
            pe_product: Some("360安全卫士".to_string()),
            reason: "signature_subject".to_string(),
            parent: Some(ParentInfo {
                pid: 1234,
                name: Some("downloader.exe".to_string()),
                path: Some(r"C:\Downloads\downloader.exe".to_string()),
                command_line: None,
            }),
        };

        record_event(&paths, &ev).unwrap();
        let list = read_recent_events(&paths, 10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].target_path, r"C:\Temp\360setup.exe");

        let stats = compute_stats(&list);
        assert_eq!(stats.total, 1);
        assert_eq!(stats.by_layer.get("Etw"), Some(&1));
    }
}
