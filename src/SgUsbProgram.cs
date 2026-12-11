// SG Home USB - Windows .NET Framework 4 / C# 5 GUI host.
// Build with SgUsbFileSystem.cs and VerifiedUsb.cs. No source disk writes.
// WinFsp API: FileSystemHost.Mount(string, byte[], bool, uint), Unmount().
// Global Mount Manager syntax: \\.\S: (WinFsp maintainer, issue #646).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using DiscUtils.Ext;
using Fsp;

namespace SgHomeUsb
{
    internal sealed class Options
    {
        internal bool SelfTest, Probe;
        internal string OwnerSid;
        internal char PreferredDrive = 'S';

        internal static Options Parse(string[] args)
        {
            Options result = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--self-test") result.SelfTest = true;
                else if (args[i] == "--probe") result.Probe = true;
                else if (args[i] == "--owner-sid")
                {
                    if (++i >= args.Length) throw new ArgumentException("Missing owner SID.");
                    result.OwnerSid = new SecurityIdentifier(args[i]).Value;
                }
                else if (args[i] == "--drive")
                {
                    if (++i >= args.Length) throw new ArgumentException("Missing drive letter.");
                    string drive = args[i].TrimEnd(':').ToUpperInvariant();
                    if (drive.Length != 1 || drive[0] < 'D' || drive[0] > 'Z')
                        throw new ArgumentException("Drive must be a letter from D to Z.");
                    result.PreferredDrive = drive[0];
                }
                else throw new ArgumentException("Unknown or incomplete argument.");
            }
            if (result.SelfTest && result.Probe)
                throw new ArgumentException("Choose --self-test or --probe, not both.");
            return result;
        }
    }

    internal static class Program
    {
        internal const string Title = "SG Home USB";
        internal const string ExpectedSerial = VerifiedUsb.ExpectedSerial;
        private static readonly object ReportLock = new object();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string name, StringBuilder target, int length);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindow(string className, string title);
        [DllImport("user32.dll")]
        private static extern bool ShowWindowAsync(IntPtr window, int command);
        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr window);

        [STAThread]
        private static int Main(string[] args)
        {
            bool quiet = Array.IndexOf(args, "--probe") >= 0 || Array.IndexOf(args, "--self-test") >= 0;
            try
            {
                Options options = Options.Parse(args);
                if (options.SelfTest) return SelfTest();
                if (options.OwnerSid == null)
                    using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                        options.OwnerSid = identity.User.Value;
                if (options.Probe) return Probe(options);

                using (Mutex singleton = new Mutex(false, @"Local\SGHomeUSB." + options.OwnerSid))
                {
                    bool acquired;
                    try { acquired = singleton.WaitOne(0); }
                    catch (AbandonedMutexException) { acquired = true; }
                    if (!acquired)
                    {
                        IntPtr window = FindWindow(null, Title);
                        if (window != IntPtr.Zero)
                        {
                            ShowWindowAsync(window, 9); // SW_RESTORE, also shows a hidden window.
                            SetForegroundWindow(window);
                        }
                        return 0;
                    }
                    try
                    {
                        Application.EnableVisualStyles();
                        Application.SetCompatibleTextRenderingDefault(false);
                        Application.Run(new MainWindow(options));
                    }
                    finally { singleton.ReleaseMutex(); }
                }
                return 0;
            }
            catch (Exception ex)
            {
                Report("error", "Error", false, null, null, ex.ToString());
                if (!quiet) MessageBox.Show(ex.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        internal static bool DriveInUse(char letter)
        {
            StringBuilder target = new StringBuilder(4096);
            if (QueryDosDevice(letter + ":", target, target.Capacity) != 0) return true;
            int error = Marshal.GetLastWin32Error();
            if (error == 2) return false; // ERROR_FILE_NOT_FOUND only.
            return true; // Unexpected errors must never make a drive look free.
        }

        internal static List<char> FreeLetters(char preferred, Predicate<char> inUse)
        {
            List<char> letters = new List<char>();
            if (!inUse(preferred)) letters.Add(preferred);
            for (char letter = 'Z'; letter >= 'D'; letter--)
                if (letter != preferred && !inUse(letter)) letters.Add(letter);
            return letters;
        }

        internal static string Quote(string value)
        {
            if (value == null) return "null";
            StringBuilder text = new StringBuilder("\"");
            foreach (char c in value)
            {
                if (c == '"' || c == '\\') text.Append('\\').Append(c);
                else if (c < 32) text.Append("\\u").Append(((int)c).ToString("x4"));
                else text.Append(c);
            }
            return text.Append('"').ToString();
        }

        internal static void Report(string file, string state, bool connected,
            UsbConnection connection, string ownerSid, string detail)
        {
            // Receipt failures must not tear down a working read-only filesystem.
            try
            {
                string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SGHomeUSB");
                string json = "{\n  \"timeUtc\": " + Quote(DateTime.UtcNow.ToString("o")) +
                    ",\n  \"state\": " + Quote(state) + ",\n  \"connected\": " + (connected ? "true" : "false") +
                    ",\n  \"readOnly\": true,\n  \"globalMount\": " + (connected ? "true" : "false") +
                    ",\n  \"drive\": " + Quote(connection == null ? null : connection.Drive) +
                    ",\n  \"ownerSid\": " + Quote(ownerSid) +
                    ",\n  \"serial\": " + Quote(connection == null ? null : connection.Serial) +
                    ",\n  \"identity\": " + Quote(connection == null ? null : connection.IdentitySummary) +
                    ",\n  \"detail\": " + Quote(detail) + "\n}\n";
                lock (ReportLock)
                {
                    Directory.CreateDirectory(directory);
                    File.WriteAllText(Path.Combine(directory, file + ".json"), json, new UTF8Encoding(false));
                }
                Console.WriteLine(json);
            }
            catch (Exception ex) { Trace.WriteLine("SG Home USB receipt: " + ex.Message); }
        }

        private static int Probe(Options options)
        {
            using (VerifiedUsbContext usb = VerifiedUsb.Open())
            {
                UsbConnection.Verify(usb);
                using (ExtFileSystem filesystem = new ExtFileSystem(usb.RootStream))
                {
                    if (filesystem.CanWrite) throw new IOException("The Linux reader unexpectedly permits writes.");
                    int count = filesystem.GetFileSystemEntries(@"\").Length;
                    usb.CheckPresent();
                    Report("probe", "Read-only source verified", false, null, options.OwnerSid,
                        usb.IdentitySummary + "; root entries=" + count + "; WinFsp=" + FileSystemHost.Version());
                }
            }
            return 0;
        }

        private static int SelfTest()
        {
            // No USB, filesystem mount, WinFsp dispatcher, or GUI calls.
            List<char> free = FreeLetters('S', delegate(char c) { return c == 'C'; });
            if (free.Count != 23 || free[0] != 'S') throw new Exception("Free-drive preference failed.");
            free = FreeLetters('S', delegate(char c) { return c == 'S' || c == 'Z'; });
            if (free.Count != 21 || free[0] != 'Y' || free.Contains('S')) throw new Exception("Occupied-drive handling failed.");
            if (FreeLetters('S', delegate(char c) { return true; }).Count != 0) throw new Exception("No-free-drive handling failed.");
            bool rejected = false;
            try { Options.Parse(new string[] { "--drive", "C:" }); }
            catch (ArgumentException) { rejected = true; }
            if (!rejected) throw new Exception("System-drive argument guard failed.");
            if (Quote("a\\b\n\"") != "\"a\\\\b\\u000a\\\"\"") throw new Exception("JSON escaping failed.");
            Report("self-test", "Passed", false, null, null, "Five host guard checks; no device access.");
            return 0;
        }
    }

    internal sealed class UsbConnection : IDisposable
    {
        private VerifiedUsbContext _usb;
        private ExtFileSystem _filesystem;
        private SgUsbFileSystem _adapter;
        private FileSystemHost _host;
        internal string Drive, IdentitySummary, Serial;
        internal bool Mounted { get { return _host != null; } }

        internal static void Verify(VerifiedUsbContext usb)
        {
            if (!String.Equals(usb.Serial, Program.ExpectedSerial, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The verified device is not the SG Home USB SanDisk.");
            if (usb.RootStream.CanWrite || !usb.RootStream.CanRead || !usb.RootStream.CanSeek)
                throw new IOException("The USB partition stream is not a seekable read-only source.");
        }

        internal static UsbConnection Connect(char drive, string ownerSid)
        {
            UsbConnection result = new UsbConnection();
            try
            {
                if (drive < 'D' || drive > 'Z' || Program.DriveInUse(drive))
                    throw new IOException("That drive letter is already in use. Choose a free letter.");
                result._usb = VerifiedUsb.Open();
                Verify(result._usb);
                result.IdentitySummary = result._usb.IdentitySummary;
                result.Serial = result._usb.Serial;
                result.Drive = drive + ":";
                result._filesystem = new ExtFileSystem(result._usb.RootStream);
                if (result._filesystem.CanWrite) throw new IOException("The Linux reader unexpectedly permits writes.");
                result._filesystem.GetFileSystemEntries(@"\"); // Fail before mount if the root cannot be parsed.
                result._adapter = new SgUsbFileSystem(result._filesystem, ownerSid);
                result._host = new FileSystemHost(result._adapter);
                // Global namespace makes the drive visible to ordinary Explorer.
                // Adapter GetSecurity/GetSecurityByName enforce the owner/SYSTEM/Admin DACL.
                string mount = @"\\.\" + result.Drive;
                int status = result._host.Mount(mount, result._adapter.SecurityDescriptor, true, 0);
                if (status < 0) throw new IOException("Could not connect the view (WinFsp 0x" + unchecked((uint)status).ToString("X8") + ").");
                result._usb.CheckPresent();
                Directory.GetFileSystemEntries(result.Drive + @"\"); // Exercise actual mounted directory callbacks.
                return result;
            }
            catch
            {
                result.Dispose();
                throw;
            }
        }

        internal void CheckPresent() { _usb.CheckPresent(); }

        public void Dispose()
        {
            // All connect failures, disconnects, device loss and orderly exit use this path.
            // Stop and join dispatcher before closing adapter streams, parser, then source.
            // If unmount fails, leave those resources alive for active callbacks and retry.
            if (_host != null) { _host.Unmount(); _host = null; }
            try
            {
                if (_adapter != null)
                {
                    SgUsbFileSystem adapter = _adapter;
                    _adapter = null;
                    adapter.Dispose();
                }
            }
            finally
            {
                try
                {
                    if (_filesystem != null)
                    {
                        ExtFileSystem filesystem = _filesystem;
                        _filesystem = null;
                        filesystem.Dispose();
                    }
                }
                finally
                {
                    if (_usb != null)
                    {
                        VerifiedUsbContext usb = _usb;
                        _usb = null;
                        usb.Dispose();
                    }
                }
            }
        }
    }

    internal sealed class MainWindow : Form
    {
        private readonly Options _options;
        private readonly Label _status = new Label();
        private readonly Label _identity = new Label();
        private readonly ComboBox _drive = new ComboBox();
        private readonly Button _connect = new Button();
        private readonly Button _open = new Button();
        private readonly Button _disconnect = new Button();
        private readonly NotifyIcon _tray = new NotifyIcon();
        private readonly System.Windows.Forms.Timer _timer = new System.Windows.Forms.Timer();
        private UsbConnection _connection;
        private bool _busy, _exitRequested, _shownTrayHint;

        internal MainWindow(Options options)
        {
            _options = options;
            Text = Program.Title;
            Icon = SystemIcons.Application;
            ClientSize = new Size(590, 245);
            MinimumSize = new Size(606, 284);
            Font = new Font("Segoe UI", 10F);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            TableLayoutPanel layout = new TableLayoutPanel();
            layout.Dock = DockStyle.Fill; layout.Padding = new Padding(18); layout.ColumnCount = 1; layout.RowCount = 5;
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
            _status.Dock = DockStyle.Fill; _status.Text = "Checking the SG Home USB…"; _status.Font = new Font(Font, FontStyle.Bold);
            _identity.Dock = DockStyle.Fill; _identity.Text = "SanDisk Ultra USB 3.0\nBrowse and copy Linux files in File Explorer.";
            FlowLayoutPanel selection = new FlowLayoutPanel(); selection.Dock = DockStyle.Fill;
            Label driveLabel = new Label(); driveLabel.AutoSize = true; driveLabel.Text = "Drive letter"; driveLabel.Padding = new Padding(0, 5, 8, 0);
            _drive.DropDownStyle = ComboBoxStyle.DropDownList; _drive.Width = 70;
            selection.Controls.Add(driveLabel); selection.Controls.Add(_drive);
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.Dock = DockStyle.Fill;
            _open.Text = "Open files"; _connect.Text = "Connect / Refresh"; _disconnect.Text = "Disconnect view";
            Button close = new Button(); close.Text = "Close";
            foreach (Button button in new Button[] { _open, _connect, _disconnect, close })
            { button.AutoSize = true; button.Height = 32; buttons.Controls.Add(button); }
            Label hint = new Label(); hint.AutoSize = true; hint.Text = "Read-only view. Close keeps it available in the notification area."; hint.ForeColor = SystemColors.GrayText;
            layout.Controls.Add(_status, 0, 0); layout.Controls.Add(_identity, 0, 1); layout.Controls.Add(selection, 0, 2);
            layout.Controls.Add(buttons, 0, 3); layout.Controls.Add(hint, 0, 4); Controls.Add(layout);

            _open.Click += delegate { OpenFiles(); };
            _connect.Click += delegate { if (_connection == null) Connect(); else Check(true); };
            _disconnect.Click += delegate { Disconnect("View disconnected. The USB remains connected."); };
            close.Click += delegate { HideToTray(); };
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("Show SG Home USB", null, delegate { ShowWindow(); });
            menu.Items.Add("Open files", null, delegate { OpenFiles(); });
            menu.Items.Add("Disconnect view", null, delegate { Disconnect("View disconnected. The USB remains connected."); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("About", null, delegate { ShowAbout(); });
            menu.Items.Add("Exit", null, delegate { ExitApplication(); });
            _tray.Icon = Icon; _tray.Text = Program.Title; _tray.ContextMenuStrip = menu; _tray.Visible = true;
            _tray.DoubleClick += delegate { ShowWindow(); };
            _timer.Interval = 3000; _timer.Tick += delegate { if (!_busy && _connection != null) Check(false); };
            _timer.Start();
            FillDrives(); UpdateButtons();
            Shown += delegate { BeginInvoke(new Action(Connect)); };
        }

        private void FillDrives()
        {
            if (_connection != null) return;
            _drive.Items.Clear();
            foreach (char letter in Program.FreeLetters(_options.PreferredDrive, Program.DriveInUse)) _drive.Items.Add(letter + ":");
            if (_drive.Items.Count != 0) _drive.SelectedIndex = 0;
        }

        private void UpdateButtons()
        {
            _open.Enabled = !_busy && _connection != null;
            _disconnect.Enabled = !_busy && _connection != null;
            _connect.Enabled = !_busy;
            _drive.Enabled = !_busy && _connection == null;
        }

        private void Status(string message, bool good)
        { _status.Text = message; _status.ForeColor = good ? Color.DarkGreen : SystemColors.ControlText; }

        private void Run(Action work, Action<Exception> complete)
        {
            _busy = true; UpdateButtons();
            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception error = null;
                try { work(); } catch (Exception ex) { error = ex; }
                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        _busy = false; complete(error); UpdateButtons();
                        if (_exitRequested && !_busy) ExitApplication();
                    }));
                }
                catch (InvalidOperationException) { }
            });
        }

        private void Connect()
        {
            if (_busy || _connection != null) return;
            if (_drive.SelectedItem == null) { FillDrives(); if (_drive.SelectedItem == null) { Status("No free drive letter is available.", false); return; } }
            char letter = _drive.SelectedItem.ToString()[0];
            Status("Connecting the read-only view…", false);
            UsbConnection made = null;
            Run(delegate { made = UsbConnection.Connect(letter, _options.OwnerSid); }, delegate(Exception error)
            {
                if (error != null)
                {
                    Status("Not connected: " + error.Message, false); FillDrives();
                    Program.Report("status", "Connection failed", false, null, _options.OwnerSid, error.ToString());
                    return;
                }
                _connection = made;
                _identity.Text = made.IdentitySummary;
                Status("Connected at " + made.Drive + " — read-only", true);
                Program.Report("status", "Connected", true, made, _options.OwnerSid, "Global view mounted; root directory callbacks verified.");
            });
        }

        private void Check(bool showResult)
        {
            if (_busy || _connection == null) return;
            UsbConnection current = _connection;
            Run(delegate { current.CheckPresent(); }, delegate(Exception error)
            {
                if (error == null) { if (showResult) Status("Connected at " + current.Drive + " — read-only", true); return; }
                Program.Report("device-loss", "USB unavailable", true, current, _options.OwnerSid, error.ToString());
                Disconnect("USB unavailable. Reinsert it, then choose Connect / Refresh.");
            });
        }

        private void Disconnect(string message)
        {
            if (_busy || _connection == null) return;
            UsbConnection old = _connection;
            Status("Disconnecting the file view…", false);
            Run(delegate { old.Dispose(); }, delegate(Exception error)
            {
                if (!old.Mounted) _connection = null;
                if (error != null && old.Mounted)
                {
                    _exitRequested = false; ShowWindow();
                    Status("Could not disconnect the view: " + error.Message, false);
                }
                else { Status(message, false); FillDrives(); }
                Program.Report("status", _connection == null ? "Disconnected" : "Disconnect failed", _connection != null,
                    _connection, _options.OwnerSid, error == null ? message : error.ToString());
            });
        }

        private void OpenFiles()
        {
            if (_busy || _connection == null) { ShowWindow(); return; }
            try
            {
                Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"),
                    _connection.Drive + @"\") { UseShellExecute = true });
            }
            catch (Exception ex) { Status("Could not open File Explorer: " + ex.Message, false); ShowWindow(); }
        }

        private void ShowWindow() { Show(); WindowState = FormWindowState.Normal; Activate(); BringToFront(); }

        private void ShowAbout()
        {
            ShowWindow();
            using (Form about = new Form())
            {
                about.Text = "About " + Program.Title; about.Font = Font;
                about.ClientSize = new Size(600, 285); about.FormBorderStyle = FormBorderStyle.FixedDialog;
                about.MaximizeBox = false; about.MinimizeBox = false; about.StartPosition = FormStartPosition.CenterParent;
                FlowLayoutPanel panel = new FlowLayoutPanel();
                panel.Dock = DockStyle.Fill; panel.Padding = new Padding(16);
                panel.FlowDirection = FlowDirection.TopDown; panel.WrapContents = false;
                Label notice = new Label(); notice.AutoSize = true; notice.MaximumSize = new Size(565, 0);
                notice.Text = Program.Title + "\nOriginal application source: MIT licence.\n\n" +
                    "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos\n" +
                    "WinFsp is separately licensed under GPLv3 with its FLOSS exception.\n\n" +
                    "DiscUtils 0.16.13: MIT licence.\nCopyright (c) 2008-2011, Kenneth Bell\nCopyright (c) 2014, Quamotion";
                panel.Controls.Add(notice);
                foreach (string address in new string[] { "https://github.com/winfsp/winfsp", "https://github.com/DiscUtils/DiscUtils" })
                {
                    string url = address;
                    LinkLabel link = new LinkLabel(); link.AutoSize = true; link.Text = url;
                    link.LinkClicked += delegate
                    {
                        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
                        catch (Exception ex) { MessageBox.Show(about, ex.Message, Program.Title); }
                    };
                    panel.Controls.Add(link);
                }
                Button close = new Button(); close.Text = "Close"; close.AutoSize = true; close.DialogResult = DialogResult.OK;
                panel.Controls.Add(close); about.AcceptButton = close; about.CancelButton = close;
                about.Controls.Add(panel); about.ShowDialog(this);
            }
        }

        private void HideToTray()
        {
            Hide();
            if (!_shownTrayHint)
            {
                _shownTrayHint = true;
                _tray.ShowBalloonTip(2000, Program.Title, "The file view stays available. Use this icon to reopen SG Home USB or exit.", ToolTipIcon.Info);
            }
        }

        private void ExitApplication()
        {
            _exitRequested = true;
            if (_busy) return;
            if (_connection != null) { Disconnect("View disconnected."); return; }
            Close();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_exitRequested && e.CloseReason == CloseReason.UserClosing)
            { e.Cancel = true; HideToTray(); return; }
            if (_busy || _connection != null)
            { e.Cancel = true; ExitApplication(); return; }
            _timer.Stop(); _timer.Dispose(); _tray.Visible = false; _tray.Dispose();
            base.OnFormClosing(e);
        }
    }
}
