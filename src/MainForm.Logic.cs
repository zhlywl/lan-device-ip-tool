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
    public partial class MainForm
    {
        // ---------- 扫描 ----------
        void StartScan()
        {
            long a = NetTools.IpToLong(txtStart.Text.Trim());
            long b = NetTools.IpToLong(txtEnd.Text.Trim());
            if (a < 0 || b < 0) { Log("IP 范围格式不正确，请填 x.x.x.x"); return; }
            if (b < a) { long t = a; a = b; b = t; }
            if (b - a + 1 > 70000) { Log("范围过大：最多 7 万个地址（192.168.0.1-192.168.255.255 = 65535 个）"); return; }

            lv.Items.Clear();
            bar.Value = 0;
            btnScan.Enabled = false;
            btnStop.Enabled = true;
            _stop = false;

            long a1 = a, b1 = b;
            bool quick = chkQuick.Checked;
            Thread th = new Thread(delegate () { DoScan(a1, b1, quick); });
            th.IsBackground = true;
            th.Start();
        }

        void DoScan(long a, long b, bool quick)
        {
            try
            {
                long total = b - a + 1;
                long done = 0;
                List<string> alive = new List<string>();
                object gate = new object();
                int timeout = quick ? 160 : 220;

                Log("开始扫描 " + NetTools.LongToIp(a) + " ~ " + NetTools.LongToIp(b) + "，共 " + total + " 个地址");
                SetStatus("扫描中… 0/" + total);

                ParallelOptions po = new ParallelOptions();
                po.MaxDegreeOfParallelism = 220;
                Parallel.For(0, total, po, delegate (long i)
                {
                    if (_stop) return;
                    string ip = NetTools.LongToIp(a + i);
                    if (NetTools.PingHost(ip, timeout))
                    {
                        lock (gate) { alive.Add(ip); }
                    }
                    long d = Interlocked.Increment(ref done);
                    if ((d & 255) == 0)
                    {
                        int cnt;
                        lock (gate) { cnt = alive.Count; }
                        SetBar((int)(d * 100 / total));
                        SetStatus("扫描中… " + d + "/" + total + "  已发现 " + cnt);
                    }
                });

                SetBar(100);
                int aliveCount;
                lock (gate) { aliveCount = alive.Count; }
                Log("扫描结束，存活 " + aliveCount + " 台，正在补充 MAC / 端口 / 型号信息…");
                SetStatus("补充设备信息中…");

                _arp = NetTools.ReadArpTable();

                ParallelOptions po2 = new ParallelOptions();
                po2.MaxDegreeOfParallelism = 24;
                Parallel.ForEach(alive, po2, delegate (string ip) { Enrich(ip); });

                SetStatus("完成，共 " + aliveCount + " 台设备");
                Log("完成。可在列表中选择设备后修改 IP。");
            }
            catch (Exception ex)
            {
                Log("扫描异常: " + ex.Message);
            }
            finally
            {
                if (!IsDisposed) BeginInvoke((MethodInvoker)delegate
                {
                    btnScan.Enabled = true;
                    btnStop.Enabled = false;
                    SetStatus("就绪");
                });
            }
        }

        void Enrich(string ip)
        {
            int[] ports = new int[] { 21, 23, 80, 161, 443, 515, 554, 631, 8000, 34567, 37777, 9100, 9101, 4000 };
            StringBuilder sb = new StringBuilder();
            bool has161 = false, has80 = false;
            foreach (int p in ports)
            {
                if (NetTools.PortOpen(ip, p, 150))
                {
                    if (sb.Length > 0) sb.Append(",");
                    sb.Append(p);
                    if (p == 161) has161 = true;
                    if (p == 80) has80 = true;
                }
            }
            string portStr = sb.ToString();

            string mac = "-";
            if (_arp.ContainsKey(ip)) mac = _arp[ip];
            else
            {
                Dictionary<string, string> t = NetTools.ReadArpTable();
                if (t.ContainsKey(ip)) mac = t[ip];
                _arp = t;
            }

            string snmp = has161 ? (NetTools.SnmpString(ip, "sysDescr.0", 500) ?? "") : "";
            string server = has80 ? NetTools.HttpServerHeader(ip, 700) : "";

            string type = NetTools.GuessType(portStr, snmp, server);
            string vendor = NetTools.GuessVendor(mac, snmp, server, portStr);

            string info = snmp;
            if (info.Length == 0) info = server;
            if (info.Length > 80) info = info.Substring(0, 80) + "…";

            AddRow(ip, mac, type, vendor, portStr, info);
        }

        void AddRow(string ip, string mac, string type, string vendor, string ports, string info)
        {
            if (IsDisposed) return;
            BeginInvoke((MethodInvoker)delegate
            {
                ListViewItem it = new ListViewItem(ip);
                it.SubItems.Add(mac);
                it.SubItems.Add(type);
                it.SubItems.Add(vendor);
                it.SubItems.Add(ports);
                it.SubItems.Add(info);
                it.SubItems.Add("在线");
                lv.Items.Add(it);
            });
        }

        // ---------- 选中设备联动 ----------
        void OnSelectDevice()
        {
            if (lv.SelectedItems.Count == 0) return;
            ListViewItem it = lv.SelectedItems[0];
            string ip = it.Text;
            string mask = txtMask.Text.Trim();
            if (mask.Length == 0) mask = "255.255.255.0";
            string[] seg = ip.Split('.');
            if (seg.Length == 4)
            {
                txtGateway.Text = seg[0] + "." + seg[1] + "." + seg[2] + ".1";
            }

            string type = it.SubItems.Count > 2 ? it.SubItems[2].Text : "";
            if (type.IndexOf("摄像头") >= 0)
            {
                cmbMethod.SelectedIndex = 0;
                lblType.Text = "已识别为摄像头，请填写设备账号密码后执行修改";
                lblType.ForeColor = Color.FromArgb(200, 60, 0);
                if (txtPass.Text.Length == 0) txtPass.Focus();
            }
            else if (type.IndexOf("打印机") >= 0)
            {
                if (cmbMethod.SelectedIndex == 0) cmbMethod.SelectedIndex = 1;
                lblType.Text = "已识别为打印机，走 FTP/PJL 或自定义报文通道";
                lblType.ForeColor = Color.FromArgb(0, 110, 60);
            }
            else
            {
                lblType.Text = "设备类型：" + (type.Length > 0 ? type : "未知");
                lblType.ForeColor = Color.FromArgb(90, 90, 90);
            }
        }

        void TestCamera()
        {
            if (lv.SelectedItems.Count == 0) { Log("请先选中一台设备"); return; }
            string ip = lv.SelectedItems[0].Text;
            string u = txtUser.Text.Trim();
            string p = txtPass.Text;
            Thread th = new Thread(delegate ()
            {
                Log("—— 探测 " + ip + " 的厂商与账号有效性（账号 " + u + "）");
                string r = CameraClient.Probe(ip, u, p, 3000);
                string[] lines = r.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string line in lines) Log("   " + line.Trim());
                Log("   若上面出现 HTTP 200 且含设备型号，说明账号密码正确，可直接执行修改");
            });
            th.IsBackground = true;
            th.Start();
        }

        void SuggestIp()
        {
            int idx = cmbNic.SelectedIndex;
            string baseSeg = null;
            int port = 80;
            int.TryParse(txtPort.Text.Trim(), out port);

            if (lv.SelectedItems.Count > 0)
            {
                string[] s = lv.SelectedItems[0].Text.Split('.');
                if (s.Length == 4) baseSeg = s[0] + "." + s[1] + "." + s[2];
            }
            if (baseSeg == null && idx >= 0 && idx < _nicIps.Count)
            {
                byte[] b = _nicIps[idx].Address.GetAddressBytes();
                baseSeg = b[0] + "." + b[1] + "." + b[2];
            }
            if (baseSeg == null) { Log("无法确定网段"); return; }

            for (int i = 100; i <= 250; i++)
            {
                string test = baseSeg + "." + i;
                if (!NetTools.PingHost(test, 200))
                {
                    txtNewIp.Text = test;
                    Log("推荐空闲 IP: " + test + "（同网段首选）");
                    return;
                }
            }
            txtNewIp.Text = baseSeg + ".251";
            Log("网段内未找到明显空闲地址，已填 " + baseSeg + ".251，请自行确认");
        }

        // ---------- 加临时 IP（跨网段） ----------
        void AddAuxIp()
        {
            int idx = cmbNic.SelectedIndex;
            if (idx < 0) { Log("请先选择本机网卡"); return; }
            if (lv.SelectedItems.Count == 0) { Log("请先在列表中选中目标设备"); return; }

            string devIp = lv.SelectedItems[0].Text;
            string[] seg = devIp.Split('.');
            if (seg.Length != 4) { Log("设备 IP 解析失败"); return; }

            string baseSeg = seg[0] + "." + seg[1] + "." + seg[2];
            string auxIp = null;
            for (int i = 250; i >= 2; i--)
            {
                string test = baseSeg + "." + i;
                if (!NetTools.PingHost(test, 200)) { auxIp = test; break; }
            }
            if (auxIp == null) { Log("目标网段没有空闲地址可加"); return; }

            string nicName = _nics[idx].Name;
            string outp = NetTools.RunCmd("netsh", "interface ip add address \"" + nicName + "\" " + auxIp + " 255.255.255.0");
            Log("为网卡 [" + nicName + "] 添加临时 IP " + auxIp + " ：" + outp.Trim());
            if (!NetTools.IsAdmin()) Log("提示：若失败请点右上角“以管理员重启”");
            Thread.Sleep(800);
            LoadNics();
            Log("之后可直接对 " + devIp + " 下发新 IP；改完记得移除临时 IP(netsh interface ip delete address)");
        }

        // ---------- 打开 Web ----------
        void OpenWeb()
        {
            if (lv.SelectedItems.Count == 0) { Log("请先选中设备"); return; }
            string ip = lv.SelectedItems[0].Text;
            try
            {
                Process.Start("http://" + ip + "/");
                Log("已打开 http://" + ip + "/");
            }
            catch (Exception ex) { Log("打开失败: " + ex.Message); }
        }

        // ---------- 执行修改 ----------
        void ApplyIp()
        {
            if (lv.SelectedItems.Count == 0) { Log("请先在列表中选择要修改的设备"); return; }
            string oldIp = lv.SelectedItems[0].Text;
            string newIp = txtNewIp.Text.Trim();
            string mask = txtMask.Text.Trim();
            string gw = txtGateway.Text.Trim();
            if (NetTools.IpToLong(newIp) < 0) { Log("新 IP 格式不正确"); return; }
            if (NetTools.IpToLong(mask) < 0) mask = "255.255.255.0";
            if (gw.Length > 0 && NetTools.IpToLong(gw) < 0) { Log("网关格式不正确"); return; }

            int port = 9100;
            int.TryParse(txtPort.Text.Trim(), out port);
            string method = cmbMethod.SelectedItem == null ? "自动 (FTP 后 PJL)" : cmbMethod.SelectedItem.ToString();
            string packet = txtPacket.Text;
            string m = method, o = oldIp, n = newIp, mk = mask, g = gw, pk = packet;
            int pt = port;
            string u = txtUser.Text.Trim();
            string pw = txtPass.Text;
            string vd = cmbVendor.SelectedItem == null ? "自动识别" : cmbVendor.SelectedItem.ToString();
            string type = lv.SelectedItems[0].SubItems.Count > 2 ? lv.SelectedItems[0].SubItems[2].Text : "";

            bool isCamera = m.StartsWith("摄像头") || type.IndexOf("摄像头") >= 0;
            if (isCamera && pw.Length == 0)
            {
                Log("该设备是摄像头，改 IP 必须填设备账号密码（常见 admin / 空、admin / admin12345、admin / 设备背面密码）");
                txtPass.Focus();
                return;
            }

            btnApply.Enabled = false;
            Thread th = new Thread(delegate () { DoApply(o, n, mk, g, m, pt, pk, u, pw, vd, isCamera); });
            th.IsBackground = true;
            th.Start();
        }

        static bool LooksOk(string r)
        {
            if (string.IsNullOrEmpty(r)) return false;
            if (r.IndexOf("HTTP 200") >= 0) return true;
            if (r.Trim().EndsWith("OK")) return true;
            if (r.IndexOf("Success", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (r.IndexOf("ResponseStatus") >= 0 && r.IndexOf("NotAuthorized", StringComparison.OrdinalIgnoreCase) < 0 &&
                r.IndexOf("Unauthorized", StringComparison.OrdinalIgnoreCase) < 0) return true;
            return false;
        }

        void DoApply(string oldIp, string newIp, string mask, string gw, string method, int port, string packet,
                     string user, string pass, string vendor, bool isCamera)
        {
            try
            {
                Log("—— 开始下发：设备 " + oldIp + " → 新 IP " + newIp + "  方式 " + method +
                    (isCamera ? "  账号 " + user : ""));

                string[] a = oldIp.Split('.');
                string[] b = newIp.Split('.');
                bool same = (a.Length == 4 && b.Length == 4 && a[0] == b[0] && a[1] == b[1] && a[2] == b[2]);
                if (!same)
                {
                    Log("注意：新旧 IP 不在同一网段，若下发失败请先点“加临时IP(跨网段)”");
                }
                if (!NetTools.PingHost(oldIp, 600)) Log("警告：设备当前 ping 不通，可能已离线或被防火墙拦截");

                if (isCamera)
                {
                    string r;
                    if (vendor == "海康 ISAPI")
                    {
                        r = CameraClient.Hikvision(oldIp, user, pass, newIp, mask, gw, 8000); Log(r);
                    }
                    else if (vendor == "大华 CGI")
                    {
                        r = CameraClient.Dahua(oldIp, user, pass, newIp, mask, gw, 8000); Log(r);
                    }
                    else if (vendor == "ONVIF")
                    {
                        r = CameraClient.Onvif(oldIp, user, pass, newIp, mask, gw, 8000); Log(r);
                    }
                    else
                    {
                        r = CameraClient.Hikvision(oldIp, user, pass, newIp, mask, gw, 6000); Log(r);
                        if (!LooksOk(r))
                        {
                            r = CameraClient.Dahua(oldIp, user, pass, newIp, mask, gw, 6000); Log(r);
                        }
                        if (!LooksOk(r))
                        {
                            string r3 = CameraClient.Onvif(oldIp, user, pass, newIp, mask, gw, 10000); Log(r3);
                        }
                    }
                }
                else if (method.StartsWith("自动"))
                {
                    Log(NetTools.FtpConfig(oldIp, newIp, mask, gw, 4000).TrimEnd());
                    Log(NetTools.PjlConfig(oldIp, newIp, mask, gw, 4000));
                }
                else if (method.StartsWith("HP JetDirect"))
                {
                    Log(NetTools.FtpConfig(oldIp, newIp, mask, gw, 6000).TrimEnd());
                }
                else if (method.StartsWith("PJL"))
                {
                    Log(NetTools.PjlConfig(oldIp, newIp, mask, gw, 6000));
                }
                else if (method.StartsWith("自定义数据包 (UDP)"))
                {
                    byte[] data = NetTools.BuildPayload(packet, newIp, mask, gw, oldIp);
                    Log("自定义UDP报文(" + data.Length + "字节): " + BitConverter.ToString(data));
                    Log(NetTools.SendUdp(oldIp, port, data, 1500));
                }
                else if (method.StartsWith("自定义数据包 (TCP)"))
                {
                    byte[] data = NetTools.BuildPayload(packet, newIp, mask, gw, oldIp);
                    Log("自定义TCP报文(" + data.Length + "字节): " + BitConverter.ToString(data));
                    Log(NetTools.SendTcp(oldIp, port, data, 2000));
                }

                int waitSec = isCamera ? 50 : 15;
                Log("等待设备重启应用配置（摄像头一般 20-60 秒）…");
                bool ok = false;
                for (int i = 0; i < waitSec; i++)
                {
                    Thread.Sleep(1000);
                    if (NetTools.PingHost(newIp, 500)) { ok = true; break; }
                }

                if (ok)
                {
                    Log("✔ 新 IP " + newIp + " 已可 ping 通，修改成功");
                    SetRowStatus(oldIp, "已改→" + newIp);
                }
                else
                {
                    Log("✘ 新 IP 暂不可达：设备可能需重启、可能需要厂商专用协议通道，或报文格式不匹配。");
                    Log("  可改用“自定义数据包”方式，把原厂工具发出的配置报文填入后重发。");
                    SetRowStatus(oldIp, "未确认");
                }
            }
            catch (Exception ex)
            {
                Log("下发异常: " + ex.Message);
            }
            finally
            {
                if (!IsDisposed) BeginInvoke((MethodInvoker)delegate { btnApply.Enabled = true; });
            }
        }

        void SetRowStatus(string ip, string status)
        {
            if (IsDisposed) return;
            BeginInvoke((MethodInvoker)delegate
            {
                foreach (ListViewItem it in lv.Items)
                {
                    if (it.Text == ip) { it.SubItems[6].Text = status; break; }
                }
            });
        }

        void RestartAsAdmin()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                Application.Exit();
            }
            catch (Exception ex) { Log("提权失败: " + ex.Message); }
        }
    }
}
