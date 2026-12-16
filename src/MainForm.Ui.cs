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
        Label NewLabel(string text, int x, int y, int w)
        {
            Label l = new Label();
            l.Text = text;
            l.Left = x; l.Top = y; l.Width = w;
            l.TextAlign = ContentAlignment.MiddleLeft;
            return l;
        }

        TextBox NewText(string text, int x, int y, int w)
        {
            TextBox t = new TextBox();
            t.Text = text;
            t.Left = x; t.Top = y; t.Width = w;
            return t;
        }

        Button NewButton(string text, int x, int y, int w, int h)
        {
            Button b = new Button();
            b.Text = text;
            b.Left = x; b.Top = y; b.Width = w; b.Height = h;
            return b;
        }

        // ---------- 日志 / 状态 ----------
        void Log(string msg)
        {
            if (InvokeRequired) { BeginInvoke((MethodInvoker)delegate { Log(msg); }); return; }
            txtLog.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + msg + Environment.NewLine);
            txtLog.SelectionStart = txtLog.Text.Length;
            txtLog.ScrollToCaret();
        }

        void SetStatus(string s)
        {
            if (InvokeRequired) { BeginInvoke((MethodInvoker)delegate { SetStatus(s); }); return; }
            lblStatus.Text = s;
        }

        void SetBar(int v)
        {
            if (InvokeRequired) { BeginInvoke((MethodInvoker)delegate { SetBar(v); }); return; }
            if (v < bar.Minimum) v = bar.Minimum;
            if (v > bar.Maximum) v = bar.Maximum;
            bar.Value = v;
        }

        void LoadNics()
        {
            cmbNic.Items.Clear();
            _nics.Clear();
            _nicIps.Clear();
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (UnicastIPAddressInformation u in ni.GetIPProperties().UnicastAddresses)
                {
                    if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    _nics.Add(ni);
                    _nicIps.Add(u);
                    cmbNic.Items.Add(ni.Name + "  |  " + u.Address + "/" + u.PrefixLength);
                }
            }
            if (cmbNic.Items.Count > 0)
            {
                cmbNic.SelectedIndex = 0;
                ShowNicInfo();
            }
        }

        void ShowNicInfo()
        {
            int i = cmbNic.SelectedIndex;
            if (i < 0 || i >= _nicIps.Count) return;
            UnicastIPAddressInformation u = _nicIps[i];
            byte[] b = u.Address.GetAddressBytes();
            lblNic.Text = "本机地址 " + u.Address + "  掩码前缀 /" + u.PrefixLength +
                "   所在网段 " + b[0] + "." + b[1] + "." + b[2] + ".x   网关 " + GetGateway(_nics[i]);
        }

        string GetGateway(NetworkInterface ni)
        {
            try
            {
                foreach (GatewayIPAddressInformation g in ni.GetIPProperties().GatewayAddresses)
                {
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork) return g.Address.ToString();
                }
            }
            catch { }
            return "-";
        }
    }
}
