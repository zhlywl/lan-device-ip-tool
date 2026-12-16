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
    static class NetTools
    {
        [ThreadStatic]
        static Ping _ping;

        public static long IpToLong(string ip)
        {
            IPAddress a;
            if (!IPAddress.TryParse(ip, out a)) return -1;
            byte[] b = a.GetAddressBytes();
            if (b.Length != 4) return -1;
            return ((long)b[0] << 24) | ((long)b[1] << 16) | ((long)b[2] << 8) | (long)b[3];
        }

        public static string LongToIp(long v)
        {
            return ((v >> 24) & 255) + "." + ((v >> 16) & 255) + "." + ((v >> 8) & 255) + "." + (v & 255);
        }

        public static bool PingHost(string ip, int timeout)
        {
            try
            {
                if (_ping == null) _ping = new Ping();
                PingReply r = _ping.Send(ip, timeout);
                return r != null && r.Status == IPStatus.Success;
            }
            catch
            {
                try { if (_ping != null) _ping.Dispose(); } catch { }
                _ping = null;
                return false;
            }
        }

        public static string RunCmd(string file, string args)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                psi.StandardOutputEncoding = Encoding.Default;
                Process p = Process.Start(psi);
                string outp = p.StandardOutput.ReadToEnd();
                p.WaitForExit(5000);
                return outp;
            }
            catch (Exception ex) { return "ERR:" + ex.Message; }
        }

        public static Dictionary<string, string> ReadArpTable()
        {
            Dictionary<string, string> d = new Dictionary<string, string>();
            string outp = RunCmd("arp", "-a");
            string[] lines = outp.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string[] parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                string ip = parts[0];
                if (IpToLong(ip) < 0) continue;
                for (int i = 1; i < parts.Length; i++)
                {
                    string t = parts[i].Trim();
                    if (t.Length == 17 && (t.IndexOf('-') > 0 || t.IndexOf(':') > 0))
                    {
                        d[ip] = t.ToUpperInvariant();
                        break;
                    }
                }
            }
            return d;
        }

        public static bool PortOpen(string ip, int port, int timeout)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                bool ok = ar.AsyncWaitHandle.WaitOne(timeout, false);
                if (!ok) return false;
                if (!c.Connected) return false;
                c.EndConnect(ar);
                return true;
            }
            catch { return false; }
            finally { try { if (c != null) c.Close(); } catch { } }
        }

        // ---- 端口特征识别设备类型 ----
        public static string GuessType(string ports, string snmp, string server)
        {
            string p = "," + (ports ?? "") + ",";
            Func<int, bool> H = delegate (int port) { return p.Contains("," + port + ","); };

            // 摄像头：RTSP 554 / 海康 SDK 8000 / 大华 37777 / 雄迈 34567 / 部分 88
            if (H(554) || H(8000) || H(37777) || H(34567) || H(8001)) return "摄像头";
            // 打印机
            if (H(9100) || H(515) || H(631)) return "打印机";
            // 电脑
            if (H(3389) || H(445) || H(135)) return "电脑";
            // NAS / 存储
            if (H(5000) || H(5001) || H(2049)) return "NAS";
            // 网络设备
            if (H(22) || H(23) || H(161)) return "网络设备";

            string s = (server ?? "").ToLowerInvariant();
            if (s.Contains("webs") || s.Contains("dnvrs") || s.Contains("hikvision") || s.Contains("dahua") ||
                s.Contains("ipcam") || s.Contains("ip camera") || s.Contains("goahead")) return "摄像头";
            string n = (snmp ?? "").ToLowerInvariant();
            if (n.Contains("printer") || n.Contains("jetdirect") || n.Contains("officejet") || n.Contains("laserjet")) return "打印机";

            if (H(80) || H(443) || H(8080) || H(8008)) return "Web设备";
            return "未知";
        }

        public static string HttpServerHeader(string ip, int timeout)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create("http://" + ip + "/");
                req.Method = "GET";
                req.Timeout = timeout;
                req.ReadWriteTimeout = timeout;
                req.KeepAlive = false;
                req.AllowAutoRedirect = false;
                req.UserAgent = "Mozilla/5.0";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    return resp.Headers["Server"] ?? "";
                }
            }
            catch (WebException we)
            {
                try
                {
                    if (we.Response != null) return ((HttpWebResponse)we.Response).Headers["Server"] ?? "";
                }
                catch { }
                return "";
            }
            catch { return ""; }
        }

        public static int MaskToPrefix(string mask)
        {
            try
            {
                byte[] b = IPAddress.Parse(mask).GetAddressBytes();
                int n = 0;
                foreach (byte x in b)
                {
                    for (int i = 7; i >= 0; i--)
                    {
                        if (((x >> i) & 1) == 1) n++;
                        else return n;
                    }
                }
                return n;
            }
            catch { return 24; }
        }

        // ---- 厂商识别：MAC 前缀 + SNMP 型号 + HTTP 服务头 ----
        static readonly string[,] Oui = new string[,] {
            {"44-19-B6","海康威视"},{"4C-BD-8F","海康威视"},{"C0-56-E3","海康威视"},{"BC-AD-28","海康威视"},
            {"18-68-CB","海康威视"},{"28-57-BE","海康威视"},{"44-47-CC","海康威视"},{"D4-E8-53","海康威视"},
            {"3C-EF-8C","大华"},{"4C-11-BF","大华"},{"E0-50-8B","大华"},{"90-02-A9","大华"},
            {"38-AF-29","大华"},{"9C-14-63","大华"},{"08-ED-ED","大华"},
            {"00-12-12","华为"},{"48-46-FB","华为"},{"00-18-82","华为"},{"70-54-F5","华为"},
            {"00-1B-A9","兄弟 Brother"},{"00-80-77","兄弟 Brother"},{"3C-2A-F4","兄弟 Brother"},
            {"00-00-48","爱普生 Epson"},{"00-26-AB","爱普生 Epson"},{"64-EB-8C","爱普生 Epson"},{"A4-5D-36","爱普生 Epson"},
            {"00-1E-8F","佳能 Canon"},{"2C-9E-FC","佳能 Canon"},{"88-87-17","佳能 Canon"},
            {"3C-2A-F4","兄弟 Brother"},{"00-17-C8","京瓷 Kyocera"},{"00-00-AA","施乐 Xerox"},
            {"00-1B-78","兄弟 Brother"},{"00-15-99","三星 Samsung"},{"3C-97-0E","惠普 HP"},
            {"9C-B6-54","惠普 HP"},{"00-1F-29","惠普 HP"},{"6C-3B-6B","惠普 HP"},{"B0-5A-DA","惠普 HP"},
            {"00-0C-29","VMware虚拟机"},{"00-50-56","VMware虚拟机"},{"00-1C-42","Parallels虚拟机"},
            {"B8-27-EB","树莓派"},{"DC-A6-32","树莓派"},
            {"00-1D-0F","TP-Link"},{"50-C7-BF","TP-Link"},{"A4-2B-B0","TP-Link"},
            {"00-0C-43","小米"},{"64-09-80","小米"},{"8C-BE-BE","小米"},
            {"50-0B-26","网关/路由器"},{"0C-CD-D0","网络设备"},
            {"08-00-37","富士施乐 FujiXerox"},{"00-00-74","Ricoh 理光"},{"00-26-73","Ricoh 理光"}
        };

        public static string GuessVendor(string mac, string snmp, string server, string ports)
        {
            string s = (snmp ?? "").ToLowerInvariant();
            string w = (server ?? "").ToLowerInvariant();
            string p = "," + (ports ?? "") + ",";

            // 1) 型号/服务头优先，最准
            if (s.Contains("hikvision") || w.Contains("app-webs") || w.Contains("dnvrs")) return "海康威视";
            if (s.Contains("dahua") || w.Contains("webs") || p.Contains(",37777,")) return "大华";
            if (s.Contains("xprinter")) return "芯烨 Xprinter";
            if (s.Contains("gprinter") || s.Contains("gaincha")) return "佳博 Gprinter";
            if (s.Contains("rongta")) return "容大 Rongta";
            if (s.Contains("snbc")) return "映美 SNBC";
            if (s.Contains("zebra")) return "斑马 Zebra";
            if (s.Contains("brother")) return "兄弟 Brother";
            if (s.Contains("epson") || s.Contains("seiko")) return "爱普生 Epson";
            if (s.Contains("canon")) return "佳能 Canon";
            if (s.Contains("hp ") || s.Contains("hewlett") || s.Contains("jetdirect")) return "惠普 HP";
            if (s.Contains("xerox")) return "富士施乐 FujiXerox";
            if (s.Contains("kyocera")) return "京瓷 Kyocera";
            if (s.Contains("ricoh")) return "理光 Ricoh";
            if (s.Contains("huawei")) return "华为";
            if (s.Contains("tp-link") || s.Contains("tplink")) return "TP-Link";
            if (s.Contains("synology")) return "群晖 Synology";
            if (w.Contains("goahead") || w.Contains("uc-httpd") || w.Contains("ipcam")) return "通用方案摄像头";
            if (p.Contains(",34567,")) return "雄迈方案摄像头";

            // 2) MAC 厂商前缀
            if (mac != null && mac.Length >= 8)
            {
                string pre = mac.Substring(0, 8).ToUpperInvariant();
                for (int i = 0; i < Oui.GetLength(0); i++)
                {
                    if (Oui[i, 0] == pre) return Oui[i, 1];
                }
            }

            // 3) 端口兜底
            if (p.Contains(",8000,") || p.Contains(",554,")) return "摄像头(厂商待定)";
            if (p.Contains(",9100,") || p.Contains(",515,") || p.Contains(",631,")) return "打印设备(厂商待定)";
            return "-";
        }

        // ---- 最小 SNMP v1 GET 实现，用于识别设备型号 ----
        static byte[] BerLen(int n)
        {
            if (n < 128) return new byte[] { (byte)n };
            List<byte> tmp = new List<byte>();
            long v = n;
            while (v > 0) { tmp.Add((byte)(v & 0xFF)); v >>= 8; }
            List<byte> res = new List<byte>();
            res.Add((byte)(0x80 | tmp.Count));
            for (int i = tmp.Count - 1; i >= 0; i--) res.Add(tmp[i]);
            return res.ToArray();
        }

        static byte[] Tlv(byte tag, byte[] content)
        {
            byte[] l = BerLen(content.Length);
            byte[] r = new byte[1 + l.Length + content.Length];
            r[0] = tag;
            Array.Copy(l, 0, r, 1, l.Length);
            Array.Copy(content, 0, r, 1 + l.Length, content.Length);
            return r;
        }

        static byte[] Cat(params byte[][] arrs)
        {
            int len = 0;
            foreach (byte[] a in arrs) len += a.Length;
            byte[] r = new byte[len];
            int off = 0;
            foreach (byte[] a in arrs) { Array.Copy(a, 0, r, off, a.Length); off += a.Length; }
            return r;
        }

        static byte[] IntVal(int v)
        {
            if (v < 128) return new byte[] { (byte)v };
            if (v < 256) return new byte[] { 0, (byte)v };
            return new byte[] { 0, (byte)((v >> 8) & 0xFF), (byte)(v & 0xFF) };
        }

        static byte[] EncodeOid(string oid)
        {
            string[] ps = oid.Split('.');
            List<byte> outp = new List<byte>();
            outp.Add((byte)(int.Parse(ps[0]) * 40 + int.Parse(ps[1])));
            for (int i = 2; i < ps.Length; i++)
            {
                long v = long.Parse(ps[i]);
                List<byte> stack = new List<byte>();
                stack.Add((byte)(v & 0x7F));
                v >>= 7;
                while (v > 0) { stack.Add((byte)((v & 0x7F) | 0x80)); v >>= 7; }
                for (int k = stack.Count - 1; k >= 0; k--) outp.Add(stack[k]);
            }
            return outp.ToArray();
        }

        static bool ReadTlv(byte[] buf, ref int pos, out byte tag, out int len, out int valPos)
        {
            tag = 0; len = 0; valPos = 0;
            if (pos + 2 > buf.Length) return false;
            tag = buf[pos++];
            int l = buf[pos++];
            if ((l & 0x80) != 0)
            {
                int n = l & 0x7F;
                l = 0;
                for (int i = 0; i < n; i++) { if (pos >= buf.Length) return false; l = (l << 8) | buf[pos++]; }
            }
            len = l; valPos = pos;
            if (valPos + len > buf.Length) return false;
            pos += len;
            return true;
        }

        public static string SnmpString(string ip, string oidName, int timeout)
        {
            try
            {
                string oid = "1.3.6.1.2.1.1.1.0";
                if (oidName == "sysName.0") oid = "1.3.6.1.2.1.1.5.0";
                int reqId = new Random(Environment.TickCount + ip.GetHashCode()).Next(1, 60000);
                byte[] varbind = Tlv(0x30, Cat(Tlv(0x06, EncodeOid(oid)), new byte[] { 0x05, 0x00 }));
                byte[] vbl = Tlv(0x30, varbind);
                byte[] pduContent = Cat(Tlv(0x02, IntVal(reqId)), new byte[] { 0x02, 0x01, 0x00 }, new byte[] { 0x02, 0x01, 0x00 }, vbl);
                byte[] pdu = Tlv(0xA0, pduContent);
                byte[] msg = Tlv(0x30, Cat(Tlv(0x02, new byte[] { 0x00 }), Tlv(0x04, Encoding.ASCII.GetBytes("public")), pdu));

                UdpClient u = new UdpClient();
                u.Client.ReceiveTimeout = timeout;
                u.Send(msg, msg.Length, ip, 161);
                IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                byte[] resp = u.Receive(ref ep);
                u.Close();
                if (resp == null || resp.Length < 20) return null;

                int pos = 0; byte tag; int len, vp;
                // outer sequence
                if (!ReadTlv(resp, ref pos, out tag, out len, out vp)) return null;
                int p = vp;
                ReadTlv(resp, ref p, out tag, out len, out vp); // version
                ReadTlv(resp, ref p, out tag, out len, out vp); // community
                ReadTlv(resp, ref p, out tag, out len, out vp); // pdu
                int p2 = vp;
                ReadTlv(resp, ref p2, out tag, out len, out vp); // reqid
                ReadTlv(resp, ref p2, out tag, out len, out vp); // errstat
                ReadTlv(resp, ref p2, out tag, out len, out vp); // erridx
                ReadTlv(resp, ref p2, out tag, out len, out vp); // varbindlist
                int p3 = vp;
                ReadTlv(resp, ref p3, out tag, out len, out vp); // varbind
                int p4 = vp;
                ReadTlv(resp, ref p4, out tag, out len, out vp); // oid
                if (ReadTlv(resp, ref p4, out tag, out len, out vp))
                {
                    if (tag == 0x04 || tag == 0x05)
                        return Encoding.ASCII.GetString(resp, vp, len).Trim();
                }
                return null;
            }
            catch { return null; }
        }

        public static byte[] BuildPayload(string template, string newIp, string mask, string gw, string oldIp)
        {
            string s = template;
            s = s.Replace("{IP}", newIp).Replace("{MASK}", mask).Replace("{GW}", gw).Replace("{OLDIP}", oldIp);
            List<byte> buf = new List<byte>();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\' && i + 1 < s.Length)
                {
                    char n = s[i + 1];
                    if ((n == 'x' || n == 'X') && i + 3 < s.Length)
                    {
                        int v;
                        if (int.TryParse(s.Substring(i + 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out v))
                        {
                            buf.Add((byte)v); i += 3; continue;
                        }
                    }
                    else if (n == 'r') { buf.Add(13); i++; continue; }
                    else if (n == 'n') { buf.Add(10); i++; continue; }
                    else if (n == 't') { buf.Add(9); i++; continue; }
                    else if (n == '0') { buf.Add(0); i++; continue; }
                    else if (n == '\\') { buf.Add((byte)'\\'); i++; continue; }
                }
                buf.Add((byte)c);
            }
            return buf.ToArray();
        }

        public static string SendUdp(string ip, int port, byte[] data, int timeout)
        {
            try
            {
                UdpClient u = new UdpClient();
                u.Client.ReceiveTimeout = timeout;
                u.Send(data, data.Length, ip, port);
                string reply = "";
                try
                {
                    IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                    byte[] r = u.Receive(ref ep);
                    reply = "  设备回应 " + r.Length + " 字节";
                }
                catch { }
                u.Close();
                return "UDP已发送 " + data.Length + " 字节 -> " + ip + ":" + port + reply;
            }
            catch (Exception ex) { return "UDP发送失败: " + ex.Message; }
        }

        public static string SendTcp(string ip, int port, byte[] data, int timeout)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeout, false)) { return "TCP连接超时 " + ip + ":" + port; }
                c.EndConnect(ar);
                NetworkStream ns = c.GetStream();
                ns.Write(data, 0, data.Length);
                ns.Flush();
                Thread.Sleep(400);
                string reply = "";
                try
                {
                    if (ns.DataAvailable)
                    {
                        byte[] buf = new byte[2048];
                        int n = ns.Read(buf, 0, buf.Length);
                        reply = "  回应: " + Encoding.ASCII.GetString(buf, 0, n).Replace("\r", " ").Replace("\n", " ");
                    }
                }
                catch { }
                return "TCP已发送 " + data.Length + " 字节 -> " + ip + ":" + port + reply;
            }
            catch (Exception ex) { return "TCP发送失败: " + ex.Message; }
            finally { try { if (c != null) c.Close(); } catch { } }
        }

        // HP JetDirect / 通用打印服务器 FTP 配置通道
        public static string FtpConfig(string ip, string newIp, string mask, string gw, int timeout)
        {
            string content = "#\r\nip-config=manual\r\nip=" + newIp + "\r\nsubnet-mask=" + mask + "\r\ndefault-gateway=" + gw + "\r\n";
            string[] names = new string[] { "/CONFIG", "/config", "/auto" };
            StringBuilder sb = new StringBuilder();
            foreach (string nm in names)
            {
                try
                {
                    FtpWebRequest req = (FtpWebRequest)FtpWebRequest.Create("ftp://" + ip + nm);
                    req.Method = WebRequestMethods.Ftp.UploadFile;
                    req.Credentials = new NetworkCredential("anonymous", "anonymous@");
                    req.UseBinary = false;
                    req.Timeout = timeout;
                    req.ReadWriteTimeout = timeout;
                    byte[] data = Encoding.ASCII.GetBytes(content);
                    req.ContentLength = data.Length;
                    using (Stream s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                    using (FtpWebResponse resp = (FtpWebResponse)req.GetResponse())
                    {
                        sb.AppendLine("FTP上传 " + nm + " 成功: " + resp.StatusDescription.Trim());
                    }
                    return sb.ToString();
                }
                catch (Exception ex)
                {
                    sb.AppendLine("FTP " + nm + " 失败: " + ex.Message);
                }
            }
            return sb.ToString();
        }

        // PJL 通道（HP/PCL 类网络打印机）
        public static string PjlConfig(string ip, string newIp, string mask, string gw, int timeout)
        {
            string pjl =
                "\x1B%-12345X@PJL\r\n" +
                "@PJL DEFAULT IPADDRESS=\"" + newIp + "\"\r\n" +
                "@PJL DEFAULT SUBNETMASK=\"" + mask + "\"\r\n" +
                "@PJL DEFAULT GATEWAY=\"" + gw + "\"\r\n" +
                "\x1B%-12345X";
            return SendTcp(ip, 9100, Encoding.ASCII.GetBytes(pjl), timeout);
        }

        public static bool IsAdmin()
        {
            try
            {
                System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent();
                System.Security.Principal.WindowsPrincipal p = new System.Security.Principal.WindowsPrincipal(id);
                return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }
}
