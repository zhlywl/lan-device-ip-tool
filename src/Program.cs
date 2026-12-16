// 局域网设备 IP 修改工具  v1.0
// 功能：全网段扫描(支持 192.168.0.1-192.168.255.255)、ARP/MAC/端口/SNMP型号识别、
//       单台设备网络参数下发(多通道)、本机临时辅助IP、Web管理页跳转
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LanIpTool
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--selftest")
            {
                SelfTest.Run();
                return;
            }
            if (args.Length >= 3 && args[0] == "--scan")
            {
                CliScan.Run(args);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    // ---------------- 自检（无界面，用于验证环境） ----------------
    static class SelfTest
    {
        public static void Run()
        {
            StringBuilder sb = new StringBuilder();
            try
            {
                sb.AppendLine("=== 环境自检 ===");
                sb.AppendLine("OS: " + Environment.OSVersion.VersionString);
                sb.AppendLine("CLR: " + Environment.Version.ToString());
                sb.AppendLine();
                sb.AppendLine("--- 网卡 ---");
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation u in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        sb.AppendLine(ni.Name + " | " + u.Address + "/" + u.PrefixLength + " | MAC=" + ni.GetPhysicalAddress());
                    }
                }
                sb.AppendLine();
                sb.AppendLine("--- ping 127.0.0.1 ---");
                Ping p = new Ping();
                PingReply r = p.Send("127.0.0.1", 500);
                sb.AppendLine(r.Status.ToString() + " " + r.RoundtripTime + "ms");
                sb.AppendLine();
                sb.AppendLine("--- ARP 表 ---");
                sb.AppendLine(NetTools.RunCmd("arp", "-a"));
                sb.AppendLine();
                sb.AppendLine("--- 本机 SNMP 探测(预期失败) ---");
                sb.AppendLine(NetTools.SnmpString("127.0.0.1", "sysDescr.0", 300) ?? "(无响应，正常)");
            }
            catch (Exception ex)
            {
                sb.AppendLine("EXCEPTION: " + ex.ToString());
            }
            string path = Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "selftest.log");
            File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
            Console.WriteLine(sb.ToString());
        }
    }

    // ---------------- 命令行扫描（无界面验证 / 批量导出） ----------------
    static class CliScan
    {
        public static void Run(string[] args)
        {
            StringBuilder sb = new StringBuilder();
            try
            {
                long a = NetTools.IpToLong(args[1]);
                long b = NetTools.IpToLong(args[2]);
                if (a < 0 || b < 0 || b < a) { sb.AppendLine("ERR 范围不合法"); }
                else
                {
                    List<string> alive = new List<string>();
                    object gate = new object();
                    ParallelOptions po = new ParallelOptions();
                    po.MaxDegreeOfParallelism = 200;
                    Parallel.For(0, b - a + 1, po, delegate(long i)
                    {
                        string ip = NetTools.LongToIp(a + i);
                        if (NetTools.PingHost(ip, 220)) { lock (gate) { alive.Add(ip); } }
                    });
                    Dictionary<string, string> arp = NetTools.ReadArpTable();
                    sb.AppendLine("扫描 " + args[1] + " - " + args[2] + "，存活 " + alive.Count + " 台");
                    int[] ps = new int[] { 21, 23, 80, 161, 443, 515, 554, 631, 8000, 34567, 37777, 9100, 9101, 4000 };
                    foreach (string ip in alive)
                    {
                        StringBuilder ports = new StringBuilder();
                        foreach (int pt in ps)
                        {
                            if (NetTools.PortOpen(ip, pt, 150))
                            {
                                if (ports.Length > 0) ports.Append(",");
                                ports.Append(pt);
                            }
                        }
                        string mac = arp.ContainsKey(ip) ? arp[ip] : "-";
                        string snmp = ports.ToString().IndexOf("161") >= 0 ? (NetTools.SnmpString(ip, "sysDescr.0", 600) ?? "") : "";
                        string server = ports.ToString().IndexOf("80") >= 0 ? NetTools.HttpServerHeader(ip, 700) : "";
                        string type = NetTools.GuessType(ports.ToString(), snmp, server);
                        string vendor = NetTools.GuessVendor(mac, snmp, server, ports.ToString());
                        string info = snmp.Length > 0 ? snmp : server;
                        if (info.Length > 70) info = info.Substring(0, 70);
                        sb.AppendLine(ip + " | " + mac + " | " + type + " | " + vendor + " | " + ports + " | " + info);
                    }
                }
            }
            catch (Exception ex) { sb.AppendLine("ERR " + ex.Message); }
            File.WriteAllText(Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "scan.log"), sb.ToString(), Encoding.UTF8);
        }
    }
}
