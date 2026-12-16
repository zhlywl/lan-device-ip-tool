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
    static class CameraClient
    {
        static string HttpDo(string url, string method, string body, string user, string pass, int timeout, string ct)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = method;
                req.Timeout = timeout;
                req.ReadWriteTimeout = timeout;
                req.KeepAlive = false;
                req.PreAuthenticate = true;
                req.UserAgent = "Mozilla/5.0";
                if (!string.IsNullOrEmpty(user))
                {
                    CredentialCache cc = new CredentialCache();
                    cc.Add(new Uri(url), "Digest", new NetworkCredential(user, pass));
                    cc.Add(new Uri(url), "Basic", new NetworkCredential(user, pass));
                    req.Credentials = cc;
                }
                if (body != null)
                {
                    byte[] b = Encoding.UTF8.GetBytes(body);
                    req.ContentType = ct;
                    req.ContentLength = b.Length;
                    using (Stream s = req.GetRequestStream()) s.Write(b, 0, b.Length);
                }
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    string txt = sr.ReadToEnd();
                    if (txt.Length > 300) txt = txt.Substring(0, 300);
                    return "HTTP " + (int)resp.StatusCode + " " + txt.Trim();
                }
            }
            catch (WebException we)
            {
                string extra = "";
                try
                {
                    if (we.Response != null)
                    {
                        using (StreamReader sr = new StreamReader(we.Response.GetResponseStream(), Encoding.UTF8))
                        {
                            extra = sr.ReadToEnd();
                            if (extra.Length > 200) extra = extra.Substring(0, 200);
                        }
                    }
                }
                catch { }
                return "失败 " + we.Message + (extra.Length > 0 ? " | " + extra.Trim() : "");
            }
            catch (Exception ex) { return "失败 " + ex.Message; }
        }

        // 海康 ISAPI：PUT /ISAPI/System/Network/interfaces/1
        public static string Hikvision(string ip, string user, string pass, string newIp, string mask, string gw, int timeout)
        {
            string xml =
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<NetworkInterface version=\"2.0\" xmlns=\"http://www.hikvision.com/ver20/XMLSchema\">" +
                "<id>1</id><IPAddress><ipAddress>" + newIp + "</ipAddress>" +
                "<subnetMask>" + mask + "</subnetMask><addressingType>static</addressingType>" +
                "<DefaultGateway><ipAddress>" + gw + "</ipAddress></DefaultGateway></IPAddress></NetworkInterface>";
            return "海康ISAPI: " + HttpDo("http://" + ip + "/ISAPI/System/Network/interfaces/1", "PUT", xml, user, pass, timeout, "application/xml");
        }

        // 大华 CGI：configManager.cgi?action=setConfig
        public static string Dahua(string ip, string user, string pass, string newIp, string mask, string gw, int timeout)
        {
            string url = "http://" + ip + "/cgi-bin/configManager.cgi?action=setConfig" +
                "&Network.eth0.IPAddress=" + newIp +
                "&Network.eth0.SubnetMask=" + mask +
                "&Network.eth0.DefaultGateway=" + gw;
            string r1 = HttpDo(url, "GET", null, user, pass, timeout, "text/plain");
            return "大华CGI: " + r1;
        }

        static string Sha1B64(byte[] data)
        {
            using (SHA1 sha = SHA1.Create())
            {
                return Convert.ToBase64String(sha.ComputeHash(data));
            }
        }

        // ONVIF：WS-Security UsernameToken + SetNetworkInterfaces
        public static string Onvif(string ip, string user, string pass, string newIp, string mask, string gw, int timeout)
        {
            try
            {
                string devUrl = "http://" + ip + "/onvif/device_service";
                byte[] nonce = new byte[16];
                Random rnd = new Random(Environment.TickCount);
                rnd.NextBytes(nonce);
                string created = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
                byte[] raw = new byte[nonce.Length + created.Length + pass.Length];
                Array.Copy(nonce, 0, raw, 0, nonce.Length);
                Array.Copy(Encoding.ASCII.GetBytes(created), 0, raw, nonce.Length, created.Length);
                Array.Copy(Encoding.ASCII.GetBytes(pass), 0, raw, nonce.Length + created.Length, pass.Length);
                string digest = Sha1B64(raw);
                string nonceB64 = Convert.ToBase64String(nonce);

                string sec =
                    "<s:Header><Security s:mustUnderstand=\"1\" xmlns=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\">" +
                    "<UsernameToken><Username>" + user + "</Username>" +
                    "<Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">" + digest + "</Password>" +
                    "<Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">" + nonceB64 + "</Nonce>" +
                    "<Created>" + created + "</Created></UsernameToken></Security></s:Header>";

                string env1 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">" + sec +
                    "<s:Body><GetNetworkInterfaces xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/></s:Body></s:Envelope>";

                string resp1 = HttpDo(devUrl, "POST", env1, null, null, timeout, "application/soap+xml; charset=utf-8");
                if (resp1.StartsWith("失败")) return "ONVIF获取网卡信息失败: " + resp1;

                string token = Pick(resp1, "Token");
                string name = Pick(resp1, "Name");
                string hw = Pick(resp1, "HwAddress");
                string mtu = Pick(resp1, "MTU");
                if (token == null) return "ONVIF: 未解析到网卡 Token，设备可能不支持 ONVIF 配置";
                if (name == null) name = "eth0";
                if (hw == null) hw = "00:00:00:00:00:00";
                if (mtu == null) mtu = "1500";
                int prefix = NetTools.MaskToPrefix(mask);

                string env2 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                    "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">" + sec +
                    "<s:Body><SetNetworkInterfaces xmlns=\"http://www.onvif.org/ver10/device/wsdl\">" +
                    "<InterfaceToken>" + token + "</InterfaceToken>" +
                    "<NetworkInterface><Enabled>true</Enabled>" +
                    "<Info><Name>" + name + "</Name><HwAddress>" + hw + "</HwAddress><MTU>" + mtu + "</MTU></Info>" +
                    "<IPv4><Enabled>true</Enabled>" +
                    "<Manual><Address>" + newIp + "</Address><PrefixLength>" + prefix + "</PrefixLength></Manual>" +
                    "<DHCP>false</DHCP></IPv4>" +
                    "</NetworkInterface></SetNetworkInterfaces></s:Body></s:Envelope>";

                string resp2 = HttpDo(devUrl, "POST", env2, null, null, timeout, "application/soap+xml; charset=utf-8");
                return "ONVIF(网卡 " + token + "): " + resp2;
            }
            catch (Exception ex) { return "ONVIF失败: " + ex.Message; }
        }

        static string Pick(string xml, string tag)
        {
            int i = xml.IndexOf("<" + tag + ">");
            if (i < 0) i = xml.IndexOf(":" + tag + ">");
            if (i < 0) return null;
            int s = xml.IndexOf('>', i);
            int e = xml.IndexOf("</", s);
            if (s < 0 || e < 0) return null;
            string v = xml.Substring(s + 1, e - s - 1).Trim();
            return v.Length == 0 ? null : v;
        }

        // 厂商/账号探测：告诉用户这台摄像头到底是什么牌子、密码对不对
        public static string Probe(string ip, string user, string pass, int timeout)
        {
            StringBuilder sb = new StringBuilder();
            string server = NetTools.HttpServerHeader(ip, timeout);
            sb.Append("HTTP服务头: " + (server.Length > 0 ? server : "(无)"));

            string hik = HttpDo("http://" + ip + "/ISAPI/System/deviceInfo", "GET", null, user, pass, timeout, "application/xml");
            sb.AppendLine();
            sb.Append("海康ISAPI探测: " + (hik.Length > 220 ? hik.Substring(0, 220) : hik));

            string dahua = HttpDo("http://" + ip + "/cgi-bin/magicBox.cgi?action=getDeviceType", "GET", null, user, pass, timeout, "text/plain");
            sb.AppendLine();
            sb.Append("大华CGI探测: " + (dahua.Length > 220 ? dahua.Substring(0, 220) : dahua));
            return sb.ToString();
        }
    }
}
