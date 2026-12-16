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
    public partial class MainForm : Form
    {
        TextBox txtStart, txtEnd, txtNewIp, txtMask, txtGateway, txtPacket, txtLog, txtPort;
        TextBox txtUser, txtPass;
        CheckBox chkQuick;
        Button btnScan, btnStop, btnApply, btnSuggest, btnAux, btnWeb, btnAdmin, btnClearLog, btnTest, btnEye;
        ProgressBar bar;
        Label lblStatus, lblNic, lblHint, lblType;
        ComboBox cmbNic, cmbMethod, cmbVendor;
        ListView lv;

        volatile bool _stop;
        Dictionary<string, string> _arp = new Dictionary<string, string>();
        List<NetworkInterface> _nics = new List<NetworkInterface>();
        List<UnicastIPAddressInformation> _nicIps = new List<UnicastIPAddressInformation>();

        public MainForm()
        {
            BuildUi();
            LoadNics();
            Log("工具已启动。本机管理员权限: " + (NetTools.IsAdmin() ? "是" : "否"));
            Log("提示：扫描 192.168.0.1-192.168.255.255 全段约需 1-3 分钟；只扫本机网段更快。");
        }

        void BuildUi()
        {
            Text = "局域网设备 IP 修改工具 v1.0";
            Width = 1136;
            Height = 728;
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei", 9F);
            MinimumSize = new Size(1100, 690);
            BackColor = Color.FromArgb(246, 247, 250);

            // ===== 顶部 =====
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 104;
            top.BackColor = Color.White;
            Controls.Add(top);

            top.Controls.Add(NewLabel("起始IP", 14, 14, 58));
            txtStart = NewText("192.168.0.1", 74, 10, 126);
            top.Controls.Add(txtStart);

            top.Controls.Add(NewLabel("结束IP", 210, 14, 58));
            txtEnd = NewText("192.168.255.255", 270, 10, 126);
            top.Controls.Add(txtEnd);

            btnScan = NewButton("开始扫描", 408, 9, 88, 26);
            btnScan.Click += delegate { StartScan(); };
            top.Controls.Add(btnScan);

            btnStop = NewButton("停止", 502, 9, 56, 26);
            btnStop.Enabled = false;
            btnStop.Click += delegate { _stop = true; Log("已请求停止扫描"); };
            top.Controls.Add(btnStop);

            chkQuick = new CheckBox();
            chkQuick.Text = "快速模式";
            chkQuick.Left = 566;
            chkQuick.Top = 13;
            chkQuick.Width = 82;
            chkQuick.Checked = true;
            top.Controls.Add(chkQuick);

            top.Controls.Add(NewLabel("本机网卡", 14, 54, 62));
            cmbNic = new ComboBox();
            cmbNic.Left = 78; cmbNic.Top = 50; cmbNic.Width = 300;
            cmbNic.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbNic.SelectedIndexChanged += delegate { ShowNicInfo(); };
            top.Controls.Add(cmbNic);

            btnAux = NewButton("加临时IP(跨网段)", 388, 49, 138, 26);
            btnAux.Click += delegate { AddAuxIp(); };
            top.Controls.Add(btnAux);

            btnAdmin = NewButton("以管理员重启", 532, 49, 112, 26);
            btnAdmin.Click += delegate { RestartAsAdmin(); };
            top.Controls.Add(btnAdmin);

            lblNic = new Label();
            lblNic.Left = 14; lblNic.Top = 82; lblNic.Width = 1060; lblNic.Height = 18;
            lblNic.ForeColor = Color.FromArgb(90, 90, 90);
            top.Controls.Add(lblNic);

            bar = new ProgressBar();
            bar.Left = 690; bar.Top = 50; bar.Width = 420; bar.Height = 16;
            bar.Minimum = 0; bar.Maximum = 100;
            bar.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            top.Controls.Add(bar);

            lblStatus = new Label();
            lblStatus.Left = 690; lblStatus.Top = 74; lblStatus.Width = 420; lblStatus.Height = 18;
            lblStatus.ForeColor = Color.FromArgb(60, 100, 180);
            lblStatus.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            top.Controls.Add(lblStatus);

            // ===== 底部 =====
            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 336;
            bottom.BackColor = Color.White;
            Controls.Add(bottom);

            GroupBox gb = new GroupBox();
            gb.Text = "  修改选中设备的 IP  ";
            gb.Left = 10; gb.Top = 6; gb.Width = 1098; gb.Height = 172;
            gb.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            bottom.Controls.Add(gb);

            gb.Controls.Add(NewLabel("新IP", 12, 22, 44));
            txtNewIp = NewText("", 56, 18, 104);
            gb.Controls.Add(txtNewIp);

            btnSuggest = NewButton("推荐空闲IP", 166, 17, 84, 26);
            btnSuggest.Click += delegate { SuggestIp(); };
            gb.Controls.Add(btnSuggest);

            gb.Controls.Add(NewLabel("掩码", 258, 22, 44));
            txtMask = NewText("255.255.255.0", 300, 18, 104);
            gb.Controls.Add(txtMask);

            gb.Controls.Add(NewLabel("网关", 412, 22, 44));
            txtGateway = NewText("", 454, 18, 104);
            gb.Controls.Add(txtGateway);

            btnWeb = NewButton("打开Web管理页", 566, 17, 110, 26);
            btnWeb.Click += delegate { OpenWeb(); };
            gb.Controls.Add(btnWeb);

            gb.Controls.Add(NewLabel("下发方式", 12, 62, 62));
            cmbMethod = new ComboBox();
            cmbMethod.Left = 76; cmbMethod.Top = 58; cmbMethod.Width = 168;
            cmbMethod.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbMethod.Items.Add("摄像头 IP (海康/大华/ONVIF)");
            cmbMethod.Items.Add("自动 (FTP 后 PJL)");
            cmbMethod.Items.Add("HP JetDirect FTP 配置");
            cmbMethod.Items.Add("PJL 9100 指令");
            cmbMethod.Items.Add("自定义数据包 (UDP)");
            cmbMethod.Items.Add("自定义数据包 (TCP)");
            cmbMethod.SelectedIndex = 1;
            gb.Controls.Add(cmbMethod);

            gb.Controls.Add(NewLabel("端口", 252, 62, 34));
            txtPort = NewText("9100", 288, 58, 46);
            gb.Controls.Add(txtPort);

            txtPacket = NewText("", 342, 58, 340);
            txtPacket.Text = "\\x1B\\x00{IP}";
            gb.Controls.Add(txtPacket);

            gb.Controls.Add(NewLabel("用户名", 12, 98, 50));
            txtUser = NewText("admin", 66, 94, 96);
            gb.Controls.Add(txtUser);

            gb.Controls.Add(NewLabel("密码", 168, 98, 44));
            txtPass = NewText("", 214, 94, 100);
            txtPass.UseSystemPasswordChar = true;
            gb.Controls.Add(txtPass);

            btnEye = NewButton("显示", 318, 93, 50, 26);
            btnEye.Click += delegate
            {
                txtPass.UseSystemPasswordChar = !txtPass.UseSystemPasswordChar;
                btnEye.Text = txtPass.UseSystemPasswordChar ? "显示" : "隐藏";
            };
            gb.Controls.Add(btnEye);

            cmbVendor = new ComboBox();
            cmbVendor.Left = 376; cmbVendor.Top = 94; cmbVendor.Width = 120;
            cmbVendor.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbVendor.Items.Add("自动识别");
            cmbVendor.Items.Add("海康 ISAPI");
            cmbVendor.Items.Add("大华 CGI");
            cmbVendor.Items.Add("ONVIF");
            cmbVendor.SelectedIndex = 0;
            gb.Controls.Add(cmbVendor);

            btnTest = NewButton("测试账号", 504, 93, 80, 26);
            btnTest.Click += delegate { TestCamera(); };
            gb.Controls.Add(btnTest);

            lblType = new Label();
            lblType.Text = "（选中摄像头后在此填写账号密码）";
            lblType.Left = 592; lblType.Top = 98; lblType.Width = 500; lblType.Height = 18;
            lblType.ForeColor = Color.FromArgb(150, 90, 0);
            lblType.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            gb.Controls.Add(lblType);

            lblHint = new Label();
            lblHint.Text = "自定义包占位符 {IP} {MASK} {GW} {OLDIP}，十六进制用 \\xNN；摄像头改 IP 需要设备账号密码";
            lblHint.Left = 12; lblHint.Top = 144; lblHint.Width = 900; lblHint.Height = 18;
            lblHint.ForeColor = Color.Gray;
            gb.Controls.Add(lblHint);

            btnApply = NewButton("执行修改", 930, 18, 150, 54);
            btnApply.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnApply.BackColor = Color.FromArgb(0, 122, 255);
            btnApply.ForeColor = Color.White;
            btnApply.FlatStyle = FlatStyle.Flat;
            btnApply.Click += delegate { ApplyIp(); };
            gb.Controls.Add(btnApply);

            GroupBox gb2 = new GroupBox();
            gb2.Text = "  日志  ";
            gb2.Left = 10; gb2.Top = 182; gb2.Width = 1098; gb2.Height = 140;
            gb2.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            bottom.Controls.Add(gb2);

            txtLog = new TextBox();
            txtLog.Multiline = true;
            txtLog.ScrollBars = ScrollBars.Vertical;
            txtLog.Left = 10; txtLog.Top = 26; txtLog.Width = 1074; txtLog.Height = 104;
            txtLog.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            txtLog.BackColor = Color.FromArgb(250, 250, 252);
            txtLog.ReadOnly = true;
            gb2.Controls.Add(txtLog);

            btnClearLog = NewButton("清空日志", 976, 4, 110, 22);
            btnClearLog.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnClearLog.Click += delegate { txtLog.Clear(); };
            gb2.Controls.Add(btnClearLog);

            // ===== 中间列表 =====
            Panel mid = new Panel();
            mid.Dock = DockStyle.Fill;
            mid.Padding = new Padding(12, 8, 12, 8);
            mid.BackColor = Color.FromArgb(246, 247, 250);
            Controls.Add(mid);

            lv = new ListView();
            lv.Dock = DockStyle.Fill;
            lv.View = View.Details;
            lv.FullRowSelect = true;
            lv.GridLines = false;
            lv.HideSelection = false;
            lv.Columns.Add("IP 地址", 124);
            lv.Columns.Add("MAC 地址", 148);
            lv.Columns.Add("设备类型", 88);
            lv.Columns.Add("厂商", 156);
            lv.Columns.Add("开放端口", 176);
            lv.Columns.Add("型号信息", 230);
            lv.Columns.Add("状态", 96);
            lv.BackColor = Color.White;
            lv.SelectedIndexChanged += delegate { OnSelectDevice(); };
            mid.Controls.Add(lv);
        }
    }
}
