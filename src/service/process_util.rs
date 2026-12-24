use crate::logger::ParentInfo;
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
}

/// 将可疑安装包移入隔离区并追加 .quarantined 后缀，阻断下载器死循环重试
pub fn quarantine_file(target: &Path, quarantine_dir: &Path) -> Option<PathBuf> {
    if !target.exists() {
        return None;
    }
    let _ = fs::create_dir_all(quarantine_dir);
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown.bin");
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let dst = quarantine_dir.join(format!("{ts}_{fname}.quarantined"));

    if fs::rename(target, &dst).is_ok() {
        return Some(dst);
    }
    // 跨盘符回退为复制后删除
    if fs::copy(target, &dst).is_ok() {
        let _ = fs::remove_file(target);
        return Some(dst);
    }
    None
}

/// 根据快照和 PID 构建进程树（包含根进程及其全部子孙进程，子进程在前）
pub fn collect_process_tree_order(entries: &[ProcessEntry], root_pid: u32) -> Vec<u32> {
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for e in entries {
        children_map.entry(e.parent_pid).or_default().push(e.pid);
    }

    let mut visited = HashSet::new();
    let mut order = Vec::new();
    fn dfs(pid: u32, map: &HashMap<u32, Vec<u32>>, visited: &mut HashSet<u32>, out: &mut Vec<u32>) {
        if !visited.insert(pid) {
            return;
        }
        if let Some(kids) = map.get(&pid) {
            for &kid in kids {
                dfs(kid, map, visited, out);
            }
        }
        out.push(pid);
    }

    dfs(root_pid, &children_map, &mut visited, &mut order);
    order
}

#[cfg(windows)]
pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }

    if ok && size > 0 {
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..size as usize],
        )))
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn query_process_image_path(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(windows)]
pub fn list_running_processes() -> Vec<ProcessEntry> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut result = Vec::new();
    unsafe {
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                let pid = entry.th32ProcessID;
                let path = query_process_image_path(pid);
                result.push(ProcessEntry {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                    path,
                });

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    result
}

#[cfg(not(windows))]
pub fn list_running_processes() -> Vec<ProcessEntry> {
    Vec::new()
}

/// 给定子进程 PID，查询其父进程的基本溯源信息
pub fn get_parent_process_info(child_pid: u32) -> Option<ParentInfo> {
    let procs = list_running_processes();
    let child = procs.iter().find(|p| p.pid == child_pid)?;
    let parent_pid = child.parent_pid;
    let parent = procs.iter().find(|p| p.pid == parent_pid);

    Some(ParentInfo {
        pid: parent_pid,
        name: parent.map(|p| p.name.clone()),
        path: parent
            .and_then(|p| p.path.as_ref())
            .map(|p| p.to_string_lossy().to_string()),
        command_line: None,
    })
}

/// 给定已知父进程 PID，直接组装 ParentInfo
pub fn build_parent_info_by_pid(parent_pid: u32) -> ParentInfo {
    let path = query_process_image_path(parent_pid);
    let name = path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.to_string());

    ParentInfo {
        pid: parent_pid,
        name,
        path: path.map(|p| p.to_string_lossy().to_string()),
        command_line: None,
    }
}

#[cfg(windows)]
pub fn terminate_pid(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    if pid <= 4 || pid == std::process::id() {
        return false;
    }
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }) else {
        return false;
    };
    let ok = unsafe { TerminateProcess(handle, 1) }.is_ok();
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok
}

#[cfg(not(windows))]
pub fn terminate_pid(_pid: u32) -> bool {
    false
}

/// 终止目标进程及其全部子进程，返回成功终止数量
pub fn terminate_process_tree(root_pid: u32) -> usize {
    let procs = list_running_processes();
    let order = collect_process_tree_order(&procs, root_pid);
    let mut killed = 0usize;
    for pid in order {
        if terminate_pid(pid) {
            killed += 1;
        }
    }
    killed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_tree_kills_children_before_parent() {
        let entries = vec![
            ProcessEntry {
                pid: 100,
                parent_pid: 1,
                name: "setup.exe".into(),
                path: None,
            },
            ProcessEntry {
                pid: 200,
                parent_pid: 100,
                name: "child.exe".into(),
                path: None,
            },
            ProcessEntry {
                pid: 300,
                parent_pid: 200,
                name: "grandchild.exe".into(),
                path: None,
            },
        ];
        let order = collect_process_tree_order(&entries, 100);
        assert_eq!(order, vec![300, 200, 100]);
    }
}
