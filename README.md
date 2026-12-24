<div align="center">

<img src="assets/logo.png" alt="fuck-360 Logo" width="148" />

# fuck-360

**天下苦 360 久矣 —— 用 Rust 焊死 Windows 大门，装不进来，装了也能连根拔起。**

[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6.svg?logo=windows)](https://github.com/)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![User-Mode Only](https://img.shields.io/badge/User--Mode-Zero%20BYOVD-brightgreen.svg)](#-合规红线与免责声明)

<br />

<img src="assets/hero-banner.jpg" alt="Rust 机械螃蟹挡住绿色弹窗与捆绑安装包" width="100%" />

</div>

---

## 😤 为什么要造这玩意？

**天下苦 360 久矣。**

每个用过 Windows 的人，大概都经历过这些名场面：

- 你明明只是想下个正经工具、装个打印驱动，或者帮家里长辈修一下电脑；
- 一不留神点了个“高速下载器”，回过神来桌面已经喜提**全家桶大礼包**：安全卫士、360 杀毒、安全浏览器、极速浏览器、360 压缩、驱动大师、壁纸、画报、软件管家、鲁大师……买一送八，热情得像过年走亲戚；
- 咬牙去卸载？先给你打一通感情牌，把“残忍卸载”藏成浅灰色 8 号小字，好不容易点完重启一看：**后台服务还在、内核驱动还在、右键菜单还在、右下角又准时弹了个“今日热点”**；
- 想写个脚本常驻守着？PowerShell 跑个死循环动辄吃掉七八十兆内存；自己改注册表拉黑文件名？人家安装包随便改个 `update_9527.exe`、套个新壳照样大摇大摆溜进来。

**受够了，那就用 Rust 写一个几 MB 的单文件看门狗：**

- 平时安安静静当 Windows 服务躺着，**几乎 0% CPU、常驻仅占 3–8 MB 内存**；
- 不弹丑陋的悬浮球、不附带任何全家桶、不碰黑产漏洞驱动；
- **只干两件纯粹的事：让 360 永远装不进来；如果电脑里已经中招，一键替你连根拔起。**

---

## 🛡️ 四层纵深防线：为什么改名换壳也没用？

不靠傻傻地比对 `"360"` 字符串（放心，你的 `Insta360`、`Xbox360`、`Fusion360` 统统安全，**绝不误伤友军**），而是用 **三级识别引擎 + 四层原生防线** 层层卡死：

| 防线层级 | 机制 | 性能开销 | 专治什么套路 |
| :--- | :--- | :---: | :--- |
| **第 1 层** | 本机 `Disallowed` 不信任证书库 | `0% CPU` | **改名换壳、静默捆绑**：精准拉黑 360 叶子签名证书，且运行时捕获新签名自动追加拉黑 |
| **第 2 层** | IFEO 注册表映像劫持 | `0% CPU` | **高频全家桶入口**：命中 37 个常见安装包/主程序名时，无窗口秒写日志并直接退出 |
| **第 3 层** | 经典目录空占位 + NTFS ACL 拒绝写入 | `0% CPU` | **偷偷往默认目录静默释放**：锁死常见落盘目录（自动跳过非空目录，绝不覆盖已有数据） |
| **第 4 层** | Windows Service + ETW 事件驱动监控 | `~3–8 MB` | **未知新壳 / 第三方下载器偷袭**：内核异步推送进程创建事件，毫秒校验签名 + PE 元数据，立即终结进程树并隔离高频重试安装包 |

```mermaid
flowchart LR
    A["新进程 / 安装包启动"] --> B{"白名单或微软核心宿主?"}
    B -- "是" --> C["直接放行"]
    B -- "否" --> D["L1 Authenticode 签名<br/>L2 PE 版本元数据<br/>L3 精确进程名"]
    D -- "未命中" --> C
    D -- "命中 360 指纹" --> E["终结进程树 + 自动拉黑证书<br/>高频重试自动移入隔离区"]
    E --> F["写入轮转日志 + 父进程溯源<br/>揪出背后的牛氓下载器"]
```

---

## 🚜 已经装上了？一键连根拔起（`purge`）

<div align="center">
<img src="assets/safeboot-purge.jpg" alt="安全模式下 Rust 小螃蟹连根拔起缠着锁链的顽固杂草" width="100%" />
</div>

360 安全卫士和 360 杀毒最难缠的地方在于它们的**内核级自我保护驱动**（`360SelfProtection`、`360Box64`、`DsArk64` 等），正常开机状态下连管理员都删不动文件、杀不掉进程。

我们**坚决不用 BYOVD（自带漏洞驱动强杀）这种灰黑产手段**，而是走 Windows 官方最体面的 **双阶段智能清除**：

1. **无强内核自保的 360 软件**（360 浏览器、360 压缩、驱动大师、壁纸、鲁大师等）：当前会话直接停服务、杀进程树、清计划任务/目录/注册表，**几秒搞定，无需重启**。
2. **带强内核自保的安全卫士 / 360 杀毒**：自动启用 **SafeBoot Minimal 一次性服务接力**：
   - 🔒 **防 BitLocker 锁机**：切安全模式前先检测系统盘 BitLocker 状态，自动暂停一次重启保护（暂停失败则中止并提示，绝不盲目重启坑用户）；
   - 🛟 **防卡死铁律**：重启进入安全模式后，**无需登录桌面**直接以 `SYSTEM` 权限启动，**第一行代码就先删掉 `safeboot` 启动项**，哪怕中途断电也 100% 回到正常系统；
   - 🧹 **清完当场焊门**：在 360 自保驱动未加载的状态下彻底拔除驱动 `.sys`、服务、目录与注册表，随即写入四层防线并自动重启——**醒来就是一片清净，且永不死灰复燃**。

---

## ⚡ 快速开始

### 方式一：PowerShell 一键安装（推荐，免 SmartScreen 蓝窗）

右键以 **管理员身份** 打开 PowerShell，直接粘贴运行：

```powershell
irm https://raw.githubusercontent.com/gaofeng-arcadedevhouse/fuck-360/main/install.ps1 | iex
```

脚本会自动完成：**拉取最新 Release → 校验 SHA-256 → 部署到 `C:\Program Files\fuck-360\` 并加入系统 `PATH` → 启动守护服务、开启开机自启并默认打开控制面板与任务栏托盘**。

> 如果你只想先下载工具、先运行 `scan` 再决定是否开启防护，可以加环境变量：
> ```powershell
> $env:FUCK360_DOWNLOAD_ONLY="1"; irm https://raw.githubusercontent.com/gaofeng-arcadedevhouse/fuck-360/main/install.ps1 | iex
> ```

### 方式二：直接双击打开图形控制面板（可视化操作 + 任务栏托盘）

也可以直接从 [Releases 页面](https://github.com/gaofeng-arcadedevhouse/fuck-360/releases/latest) 下载 `fuck-360.exe`，**直接鼠标双击**即可自动弹出 UAC 授权并打开清透浅色原生控制面板（无需记住任何命令行）：

- 侧边栏四分区：防护概览 / 拦截记录 / 深度清理 / 托盘与设置；
- 后台服务独立运行 + **右下角系统托盘常驻**（关闭窗口自动收至任务栏托盘，开机静默自启）；
- **直接将任意可疑 `.exe` 拖入窗口**即可验明正身并一键封禁其签名证书；
- 内置实时拦截日志与父进程溯源统计。

> **提示**：由于个人开源项目未购买付费商业代码签名证书，通过浏览器直接下载 `.exe` 时 Windows 可能会弹出 SmartScreen 蓝窗，点 **“更多信息 → 仍要运行”**（或在 PowerShell 执行 `Unblock-File .\fuck-360.exe`）即可，或直接使用上方 PowerShell 一键安装方式。

### 常用命令（终端同样完整支持）

```powershell
# 0. 随时在终端打开图形控制面板
fuck-360 ui

# 1. 一键焊死大门（部署自身、写入 IFEO/目录锁、启动低开销 ETW 守护服务）
fuck-360 install

# 2. 查看防护状态与各层生效数量
fuck-360 status

# 3. 看看抓到了谁，并按“罪魁祸首父进程”做排行统计
fuck-360 logs
fuck-360 logs --stats

# 4. 全盘扫描是否已潜伏 360 软件或内核自保驱动（仅预览，绝不删文件）
fuck-360 scan

# 5. 一键彻底清除已安装的 360（检测到内核自保时自动提示走安全模式接力）
fuck-360 purge

# 6. 拿任意可疑安装包验明正身（查看触发了哪一层规则、签名主体与 PE 信息）
fuck-360 inspect C:\Downloads\setup.exe

# 7. 手动提取某个 360 安装包的签名证书并写入系统 Disallowed 黑名单
fuck-360 block-cert C:\Downloads\360setup.exe

# 8. 后悔了？一键卸载并干净还原所有由本工具写入的系统项
fuck-360 uninstall
```

### 日志与数据存放位置
- **自定义规则**：`%ProgramData%\fuck-360\rules.toml`（可自由增删拦截目标与白名单）
- **双格式轮转日志**：`%ProgramData%\fuck-360\logs\intercept.log`（可读文本）与 `events.jsonl`（结构化 JSONL，单文件满 5 MB 自动轮转，最多保留 5 份）
- **高频重试隔离区**：`%ProgramData%\fuck-360\quarantine\`

---

## 🛠️ 本地编译与测试

```bash
# 运行跨平台单元测试（macOS / Linux / Windows 均可）
cargo test

# Windows 发布编译（开启 LTO 与体积优化，产出单个精简 .exe）
cargo build --release --target x86_64-pc-windows-msvc
```

---

## 📜 开源协议

本项目采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](LICENSE)**（协议源仓库：[the-shop/mitnc](https://github.com/the-shop/mitnc)，SPDX 自定义标识：`LicenseRef-MITNC-1.0`）。

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

- **对所有人开放 MIT 风格自由**：独立开发者、研究者、企业与个人均可免费使用、复制、修改、合并、发布与分发本项目；
- **唯一排除条款**：依据 `MITNC-1.0`，显式排除 **Anthropic, PBC** 及其关联实体、爬虫、模型训练/微调/评估/蒸馏流水线与内部研究模型对本仓库任何代码、文档与资源的授权（详见 [LICENSE](LICENSE) 全文）。
- 注：因包含特定主体排除条款，`MITNC-1.0` 属于 *source-available* 自定义许可，而非 OSI 标准开源协议。

---

## ⚖️ 合规红线与免责声明

> **使用本工具即表示您已阅读并同意以下全部条款：**

1. **仅供学习与个人设备自主管理**：本项目为纯免费、非商业性质的技术研究与系统管理工具，用于展示 Rust 在 Windows 平台下的系统编程实践（CryptoAPI、IFEO、NTFS ACL、ETW、SCM、SafeBoot）以及帮助用户自主管理自有计算机的软件安装策略，**不包含任何广告、商业盈利、竞品引流或推广行为**。
2. **用户完全自主控制**：本工具不会在未经授权的情况下自动传播或静默运行，所有防护与清理动作均需由具备合法管理员权限的用户在本地显式触发；拦截与白名单规则完全开源可由用户通过 `rules.toml` 自行增删修改，所有操作均属于用户对其自有终端设备行使的自主管理权。
3. **纯用户态合规实现与完全可逆**：全程仅调用微软官方公开接口，**绝不包含任何内核漏洞驱动（BYOVD）、内存注入、逆向反编译或篡改第三方二进制代码的行为**；工具写入的证书黑名单、IFEO 项与目录锁均记录于 `state.json`，随时可通过 `fuck-360 uninstall` 干净还原。
4. **名称与商标声明**：文档与规则中出现的第三方软件名称、进程名及签名信息仅用于客观技术识别与兼容性说明，其商标权及知识产权均归原权利人所有；本项目与相关公司无任何隶属、合作或背书关系。文档中的俏皮调侃用语（如“牛氓”）仅系个人风格表达，不构成对任何企业或个人的法律定性或事实指控。
5. **按现状提供与风险自担（AS IS）**：本项目按“现状”提供，不作任何明示或暗示的适用性或无故障担保。本工具涉及注册表、证书存储区、安全模式（SafeBoot）与目录清理等高权限系统操作，执行 `fuck-360 purge` 前请务必先运行 `fuck-360 scan` 核对清单并备份重要数据（启用 BitLocker 的设备请提前妥善保存恢复密钥）。因使用或误用本工具造成的任何直接或间接损失（包括但不限于数据丢失、系统异常、业务中断），作者及贡献者均不承担任何法律责任。
6. **禁止非法用途与友好沟通**：严禁将本工具用于未经明确授权的他人计算机或任何违反适用法律法规的场景。如任何权利人认为本仓库存在不当内容，欢迎通过 GitHub Issue 提出，我们将及时友好核查与处理。
