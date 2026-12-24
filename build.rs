fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");

    // 仅在 Windows 宿主机为 Windows 目标编译时嵌入原生 .ico 图标与版本信息资源
    if cfg!(windows) && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/app.ico");
        res.set("ProductName", "fuck-360");
        res.set("FileDescription", "Windows Guard & SafeBoot Purger (Rust)");
        res.set("OriginalFilename", "fuck-360.exe");
        res.set(
            "LegalCopyright",
            "Copyright (c) 2026 fuck-360 Contributors (MITNC-1.0)",
        );
        res.compile().expect("嵌入 Windows 图标资源失败");
    }
}
