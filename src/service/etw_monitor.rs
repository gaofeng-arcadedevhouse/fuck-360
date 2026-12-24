use crate::detector::inspect_binary;
use crate::detector::pe_meta::compute_file_sha256;
use crate::detector::rules::RulesConfig;
use crate::logger::{record_event, InterceptEvent, InterceptLayer};
use crate::paths::{is_windows_core_binary, AppPaths};
use crate::service::process_util::{
    build_parent_info_by_pid, quarantine_file, query_process_image_path, terminate_process_tree,
};
use crate::shield::cert_block::block_cert_der;
use crate::state::ShieldState;
use anyhow::Result;
use chrono::Local;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

pub const ETW_SESSION_NAME: &str = "Fuck360ProcessGuard";

#[derive(Debug, Clone, Copy)]
struct ProcessStartMsg {
    pid: u32,
    ppid: u32,
}

static ETW_SENDER: OnceLock<mpsc::SyncSender<ProcessStartMsg>> = OnceLock::new();

/// 启动 ETW 内核进程事件监听（事件驱动，无新进程时 0% CPU）
#[cfg(windows)]
pub fn run_etw_monitor(
    paths: AppPaths,
    rules: RulesConfig,
    stop_flag: Arc<AtomicBool>,
) -> Result<()> {
    use anyhow::anyhow;
    use std::thread;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };

    // 先清理可能残留的同名会话
    stop_etw_session();

    let (tx, rx) = mpsc::sync_channel::<ProcessStartMsg>(512);
    let _ = ETW_SENDER.set(tx);

    // 异步判定与处决工作线程，绝不阻塞 ETW 内核推送回调
    let worker_stop = Arc::clone(&stop_flag);
    let worker = thread::spawn(move || {
        run_detection_worker(paths, rules, rx, worker_stop);
    });

    let mut session_name_w: Vec<u16> = ETW_SESSION_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + session_name_w.len() * 2 + 64;
    let mut prop_buf = vec![0u8; prop_size];

    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = prop_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC 高精度时钟
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

    let mut session_handle = CONTROLTRACE_HANDLE::default();
    let start_err =
        unsafe { StartTraceW(&mut session_handle, PCWSTR(session_name_w.as_ptr()), props) };
    if start_err != ERROR_SUCCESS {
        stop_flag.store(true, Ordering::SeqCst);
        let _ = worker.join();
        return Err(anyhow!("启动 ETW 会话失败，错误码: {:?}", start_err));
    }

    // Microsoft-Windows-Kernel-Process: {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
    let kernel_process_guid = GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716);
    const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;

    let enable_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &kernel_process_guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
    };
    if enable_err != ERROR_SUCCESS {
        stop_etw_session();
        stop_flag.store(true, Ordering::SeqCst);
        let _ = worker.join();
        return Err(anyhow!(
            "启用 Kernel-Process ETW 提供程序失败: {:?}",
            enable_err
        ));
    }

    unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        let rec = &*record;
        // Event ID 1 = ProcessStart
        if rec.EventHeader.EventDescriptor.Id != 1 {
            return;
        }
        if rec.UserData.is_null() || rec.UserDataLength < 16 {
            return;
        }
        let data =
            std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
        let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        // Microsoft-Windows-Kernel-Process Event 1 中，EventHeader.ProcessId 跨版本稳定指向父进程 PID
        let ppid = rec.EventHeader.ProcessId;
        if let Some(sender) = ETW_SENDER.get() {
            let _ = sender.try_send(ProcessStartMsg { pid, ppid });
        }
    }

    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(session_name_w.as_mut_ptr()),
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(event_callback);

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        stop_etw_session();
        stop_flag.store(true, Ordering::SeqCst);
        let _ = worker.join();
        return Err(anyhow!("打开 ETW 实时消费句柄失败"));
    }

    // ProcessTrace 将阻塞，直到外部调用 stop_etw_session() 停止会话
    let handles = [trace_handle];
    unsafe {
        let _ = ProcessTrace(&handles, None, None);
        let _ = CloseTrace(trace_handle);
    }

    stop_flag.store(true, Ordering::SeqCst);
    let _ = worker.join();
    Ok(())
}

/// 停止实时 ETW 会话，使阻塞中的 ProcessTrace 立即优雅退出
#[cfg(windows)]
pub fn stop_etw_session() {
    use windows::core::PCWSTR;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
    };

    let session_name_w: Vec<u16> = ETW_SESSION_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + session_name_w.len() * 2 + 64;
    let mut prop_buf = vec![0u8; prop_size];
    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = prop_size as u32;
    props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

#[cfg(not(windows))]
pub fn run_etw_monitor(
    _paths: AppPaths,
    _rules: RulesConfig,
    stop_flag: Arc<AtomicBool>,
) -> Result<()> {
    while !stop_flag.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn stop_etw_session() {}

fn run_detection_worker(
    paths: AppPaths,
    rules: RulesConfig,
    rx: mpsc::Receiver<ProcessStartMsg>,
    stop_flag: Arc<AtomicBool>,
) {
    let self_pid = std::process::id();
    // 同一路径短时间触发防抖计数，高频重试超过阈值则自动隔离安装包
    let mut hit_tracker: HashMap<String, (u32, Instant)> = HashMap::new();

    while !stop_flag.load(Ordering::SeqCst) {
        let msg = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(m) => m,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        if msg.pid <= 4 || msg.pid == self_pid {
            continue;
        }
        let Some(img_path) = query_process_image_path(msg.pid) else {
            continue;
        };
        if is_windows_core_binary(&img_path) {
            continue;
        }

        let detection = inspect_binary(&img_path, &rules);
        if !detection.is_target {
            continue;
        }

        let killed = terminate_process_tree(msg.pid);
        let parent = if msg.ppid > 4 && msg.ppid != msg.pid {
            build_parent_info_by_pid(msg.ppid)
        } else {
            crate::service::process_util::get_parent_process_info(msg.pid)
                .unwrap_or_else(|| build_parent_info_by_pid(msg.ppid))
        };
        let path_key = img_path.to_string_lossy().to_ascii_lowercase();

        // 动态捕获新签名证书并自动拉黑至本机 Disallowed 证书库
        if let Some(ref sig) = detection.signature {
            if !sig.cert_der.is_empty() && !sig.sha1_thumbprint.is_empty() {
                if let Ok(mut st) = ShieldState::load(&paths.state_file) {
                    if !st.blocked_cert_sha1.contains(&sig.sha1_thumbprint)
                        && block_cert_der(&sig.cert_der, &sig.sha1_thumbprint, &mut st).is_ok()
                    {
                        let _ = st.save(&paths.state_file);
                    }
                }
            }
        }

        // 60 秒内同一安装包连续拉起 >= 2 次时自动移入隔离区，防止牛氓下载器死循环
        let now = Instant::now();
        let count = match hit_tracker.get_mut(&path_key) {
            Some((cnt, last)) if now.duration_since(*last) < Duration::from_secs(60) => {
                *cnt += 1;
                *last = now;
                *cnt
            }
            _ => {
                hit_tracker.insert(path_key.clone(), (1, now));
                1
            }
        };

        let mut action = format!("TERMINATED(procs={killed})");
        if count >= 2 {
            if let Some(qpath) = quarantine_file(&img_path, &paths.quarantine_dir) {
                action.push_str(&format!("+QUARANTINED({})", qpath.display()));
            }
        }

        let event = InterceptEvent {
            timestamp: Local::now(),
            layer: InterceptLayer::Etw,
            action,
            target_path: img_path.to_string_lossy().to_string(),
            target_pid: Some(msg.pid),
            sha256: compute_file_sha256(&img_path).ok(),
            signer: detection
                .signature
                .as_ref()
                .map(|s| s.searchable_identity()),
            cert_sha1: detection
                .signature
                .as_ref()
                .map(|s| s.sha1_thumbprint.clone()),
            pe_product: detection
                .pe_meta
                .as_ref()
                .and_then(|m| m.product_name.clone()),
            reason: detection.reasons.join(", "),
            parent: Some(parent),
        };
        let _ = record_event(&paths, &event);
    }
}
