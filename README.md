# LanIpTool · 局域网设备 IP 修改工具

Windows 局域网运维小工具：**扫全网段 → 识别设备类型和厂商 → 直接改它的 IP**。
面向门店收银、办公网这类「换了设备就要改 IP」的场景，单文件 exe，不需要装运行环境。

![platform](https://img.shields.io/badge/platform-Windows%207%2B-blue)
![dotnet](https://img.shields.io/badge/.NET%20Framework-4.0%2B-512BD4)
![license](https://img.shields.io/badge/license-MIT-green)

## 功能

- **全网段扫描**：支持 `192.168.0.1` – `192.168.255.255` 整段扫描（65535 个地址），多线程 ICMP，速度约 1–3 分钟；也可只扫当前网段
- **设备识别**：ARP 取 MAC、TCP 探端口、SNMP 读型号、HTTP 读服务头，三重判定出**设备类型 + 厂商**
- **打印机改 IP**：HP JetDirect FTP 配置 / PJL 9100 / 自定义 UDP·TCP 报文（适配芯烨、佳博、映美等国产打印板私有协议）
- **摄像头改 IP**：海康 ISAPI、大华 CGI、ONVIF（WS-Security 摘要认证），需要设备账号密码
- **跨网段配置**：一键给本机网卡追加旧网段临时 IP，改完可直接删
- **改完自动验证**：下发后持续 ping 新地址，日志直接给成功/失败结论
- **辅助**：推荐同网段空闲 IP、一键打开设备 Web 管理页、命令行扫描模式

## 设备类型与厂商识别规则

| 依据 | 说明 |
| --- | --- |
| 端口特征 | 摄像头 `554 / 8000 / 37777 / 34567 / 8001`；打印机 `9100 / 515 / 631`；电脑 `445 / 3389 / 135`；NAS `5000 / 2049` |
| MAC 厂商前缀 | 内置 50+ OUI：海康威视、大华、华为、爱普生、兄弟、佳能、惠普、京瓷、富士施乐、理光、TP-Link、小米等 |
| SNMP / HTTP 服务头 | `sysDescr` 读到 Hikvision、Dahua、HP、Epson 直接定品牌；`App-webs`→海康、`webs`→大华、`GoAhead`→通用方案 |

## 使用

1. 下载或自行编译 `LanIpTool.exe`，右键「以管理员身份运行」（加临时 IP 需要）
2. 填起始/结束 IP → **开始扫描**
3. 点中目标设备（列表已给出类型、厂商、开放端口）
4. 填新 IP，点 **推荐空闲IP** 自动找同网段空位
5. 摄像头先填**用户名/密码**，可点 **测试账号** 校验；打印机保持默认通道即可
6. 点 **执行修改**，等日志出结论

跨网段（老设备在新网段够不着）时，先点 **加临时IP(跨网段)**。

### 命令行模式

```bat
LanIpTool.exe --scan 192.168.1.1 192.168.1.254    :: 扫描并把结果写入 scan.log
LanIpTool.exe --selftest                          :: 环境自检
```

## 编译

无需 Visual Studio，Windows 自带的 .NET Framework 编译器即可：

```bat
build.bat
```

等价命令：

```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe ^
  /target:winexe /out:LanIpTool.exe /platform:anycpu /optimize+ ^
  /win32manifest:app.manifest ^
  /r:System.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
  src\*.cs
```

产物是单个 `LanIpTool.exe`（约 50 KB），复制到任意 Windows 机器双击即可运行。

## 项目结构

```
LanIpTool/
├─ src/
│  ├─ Program.cs          入口 + 自检 + 命令行扫描
│  ├─ NetTools.cs         网络工具：ping/端口/ARP/SNMP/厂商识别/报文下发
│  ├─ CameraClient.cs     摄像头改 IP：海康 ISAPI、大华 CGI、ONVIF
│  ├─ MainForm.cs         主窗体与界面构建
│  ├─ MainForm.Ui.cs      界面辅助方法
│  └─ MainForm.Logic.cs   扫描、识别、改 IP 业务流程
├─ app.manifest           应用清单（highestAvailable）
└─ build.bat              一键编译
```

## 说明与边界

- 改 IP 走的是设备自身开放的标准接口，**不破解、不绕权**；摄像头必须知道设备账号密码
- 部分厂商（尤其国产小票打印板、部分 IPC）使用封闭私有协议，程序提供「自定义数据包」通道，把原厂工具发出的报文填进去即可复用
- 扫描会向目标网段发送 ICMP 与少量 TCP SYN，请只在**自己有权限管理的网络**内使用
- 未在任何设备上做破坏性测试，改 IP 前请先确认新地址空闲、并记好旧地址

## License

MIT，见 [LICENSE](LICENSE)。
