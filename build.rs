fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");

    // 仅在 Windows 宿主机为 Windows 目标编译时嵌入原生 .ico 图标、版本信息与 PerMonitorV2 高分屏清单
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
        // 声明 PerMonitorV2 DPI 感知，彻底根治高分屏 / 远程桌面缩放模糊
        res.set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>"#,
        );
        res.compile().expect("嵌入 Windows 图标与 DPI 清单资源失败");
    }
}
