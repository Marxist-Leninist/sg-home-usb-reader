param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$JobId)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Public reference: refuse before any profile, job, GUI, QEMU or device access.
$TemplateConfigured = $false
$ExpectedSerial = ''
$ExpectedFilesystemUuid = ''
$app = ''
if(-not $TemplateConfigured -or [string]::IsNullOrWhiteSpace($app) -or
   [string]::IsNullOrWhiteSpace($ExpectedSerial) -or
   $ExpectedFilesystemUuid -notmatch '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'){
    throw 'Unconfigured reference template. Review and pin the exact device, filesystem and protected paths first.'
}
$mcp = Join-Path $app 'Mcp'
$jobs = Join-Path $env:ProgramData 'SGHomeUSB\McpJobs'
$jobDirectory = Join-Path $jobs $JobId
$requestPath = Join-Path $jobDirectory 'request.json'
$resultPath = Join-Path $jobDirectory 'result.json'
$profilePath = Join-Path $mcp 'profile.json'
$utf8 = New-Object Text.UTF8Encoding($false,$true)
$clock = [Diagnostics.Stopwatch]::StartNew()
$workLimit = 240000L # Reserve the last minute of the 300-second job for cleanup.
$totalLimit = 300000L
$request = $null; $profile = $null; $usb = $null; $guest = $null; $editMutex = $null
$ownsMutex = $false; $ownsAttempt = $false; $priorAttempt = $false; $abandonedMutex = $false; $validatedJob = $false
$commitPossible = $false; $commitVerified = $false
$shutdownClean = $false; $guestExited = $false; $guiReconnected = $false; $guiWasConnected = $false
$gui = $null; $guiDisabled = $false; $guiDisconnected = $false; $oldDrive = $null
$backupHash = $null; $backupPath = $null; $failure = $null; $shutdownSent = $false
$sequence = 0; $rawRequestHash = $null; $rawProfileHash = $null; $guestBefore = $null; $guestAfter = $null

function Require([bool]$Condition,[string]$Message) { if(-not $Condition){throw $Message} }
function Field($Object,[string]$Name,$Default=$null) {
    if($null -eq $Object){return $Default}
    if($Object -is [Collections.IDictionary]){if($Object.Keys -ccontains $Name){return $Object[$Name]};return $Default}
    $property=$Object.PSObject.Properties[$Name]
    if($null -ne $property){return $property.Value};return $Default
}
function Sha([byte[]]$Bytes) {
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try {return ([BitConverter]::ToString($algorithm.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally {$algorithm.Dispose()}
}
function File-Sha([string]$Path) {
    $stream=New-Object IO.FileStream($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try {return ([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
    finally {$algorithm.Dispose();$stream.Dispose()}
}
function Save-Bytes([string]$Path,[byte[]]$Bytes,[bool]$NewOnly=$false) {
    if($NewOnly){$temporary=$Path}else{$temporary=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'}
    $stream=New-Object IO.FileStream($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    if(-not $NewOnly){
        if([IO.File]::Exists($Path)){[IO.File]::Replace($temporary,$Path,[NullString]::Value)}else{[IO.File]::Move($temporary,$Path)}
    }
}
function Save-Json([string]$Path,$Value,[bool]$NewOnly=$false) {
    Save-Bytes $Path ($utf8.GetBytes(($Value|ConvertTo-Json -Depth 16 -Compress))) $NewOnly
}
function Save-Terminal($Value) {
    # Publish a complete, immutable terminal receipt. Never replace an existing one.
    $temporary=Join-Path $jobDirectory ('terminal-'+[Guid]::NewGuid().ToString('N')+'.tmp')
    Save-Bytes $temporary ($utf8.GetBytes(($Value|ConvertTo-Json -Depth 16 -Compress))) $true
    try {[IO.File]::Move($temporary,$resultPath)}catch{
        if([IO.File]::Exists($resultPath)){[IO.File]::Delete($temporary)}else{throw}
    }
}
function Save-Review([string]$Reason) {
    $path=Join-Path $jobs 'needs-review.json'
    if(-not [IO.File]::Exists($path)){
        Save-Json $path ([ordered]@{job_id=$JobId;request_id=$request.request_id;reason=$Reason;time_utc=[DateTime]::UtcNow.ToString('o')})
    }
}
function As-Utc($Value) {
    if($Value -is [DateTimeOffset]){return $Value.UtcDateTime}
    if($Value -is [DateTime]){
        if($Value.Kind -eq [DateTimeKind]::Unspecified){return [DateTime]::SpecifyKind($Value,[DateTimeKind]::Utc)}
        return $Value.ToUniversalTime()
    }
    # These protocol fields are UTC even when DiscUtils omits a trailing Z.
    # Never interpret a zone-less July value using the host's BST offset.
    $styles=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    return [DateTimeOffset]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,$styles).UtcDateTime
}
function Progress([string]$Phase) {
    Save-Json (Join-Path $jobDirectory 'progress.json') ([ordered]@{
        schema=1;state='running';terminal=$false;phase=$Phase;job_id=$JobId;request_id=$request.request_id
        time_utc=[DateTime]::UtcNow.ToString('o');worker_pid=$PID;commit_may_have_started=$commitPossible
    })
}
function No-Reparse([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($null -ne $item){
        Require (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) ('Reparse points are not accepted: '+$item.FullName)
        if($item -is [IO.FileInfo]){$item=$item.Directory}else{$item=$item.Parent}
    }
}
function Protected-Path([string]$Path) {
    No-Reparse $Path
    # Program Files can inherit full control for Windows servicing TrustedInstaller.
    # Permit only its exact built-in service SID, not an arbitrary writable principal.
    $allowed=@($profile.user_sid,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $acl=Get-Acl -LiteralPath $Path
    # Modify also contains read bits; only actual mutating rights belong in this mask.
    $writeMask=[int64]([Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership)
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if(($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0){continue}
        if($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and (([int64]$rule.FileSystemRights -band $writeMask) -ne 0)){
            Require ($rule.IdentityReference.Value -in $allowed) ('A protected job/profile path permits another identity to write: '+$Path)
        }
    }
}
function Validate-Assets {
    foreach($name in @('qemu','kernel','initramfs')){
        $path=[string](Field $profile ($name+'_path'))
        $expected=[string](Field $profile ($name+'_sha256'))
        Require ($expected -cmatch '^[a-f0-9]{64}$') ('Missing pinned '+$name+' SHA256.')
        Require ([IO.Path]::IsPathRooted($path) -and $path -notmatch '^\\\\' -and [IO.File]::Exists($path)) ('Invalid '+$name+' path.')
        No-Reparse $path
        Require ((File-Sha $path) -ceq $expected) ($name+' hash has changed.')
    }
    Require ([IO.Path]::GetFileName($profile.qemu_path) -ieq 'qemu-system-x86_64.exe') 'The configured executable is not the bounded QEMU system worker.'
}

# All background stdio handling is compiled C#, without PowerShell event runspaces.
# Queues, individual lines and diagnostic tails are bounded; stdin sends time out.
$nativeSource=@'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
namespace SgUsbWorker {
 public sealed class ConsoleProcess : IDisposable {
  public readonly Process Process;
  private readonly ConcurrentQueue<string> lines=new ConcurrentQueue<string>();
  private readonly object errorLock=new object();
  private string errorTail="";
  private string bootConsoleTail="";
  private bool bootConsoleClosed;
  private int queuedCharacters;
  public volatile string Failure;
  public volatile bool OutputEnded;
  private volatile bool inputFailed;
  private readonly object sendLock=new object();
  private NamedPipeClientStream serialPipe;
  private StreamReader serialReader;
  private StreamWriter serialWriter;
  private bool connectAttempted;
  private volatile bool serialReady;
  private uint serverProcessId;
  public bool SerialAclVerified {get;private set;}
  public uint ServerProcessId {get{return serverProcessId;}}
  public string InputEncodingName {get{return serialWriter==null?"unconnected":serialWriter.Encoding.WebName;}}
  public int InputPreambleBytes {get{return serialWriter==null?-1:serialWriter.Encoding.GetPreamble().Length;}}
  [DllImport("kernel32.dll",SetLastError=true)]
  private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint serverPid);
  public ConsoleProcess(string file,string[] args,string directory) {
   var quoted=new List<string>();foreach(string a in args)quoted.Add(Quote(a));
   Process=new Process();Process.StartInfo=new ProcessStartInfo(file,String.Join(" ",quoted.ToArray())) {
    WorkingDirectory=directory,UseShellExecute=false,CreateNoWindow=true,
    RedirectStandardInput=false,RedirectStandardOutput=true,RedirectStandardError=true,
    StandardOutputEncoding=new UTF8Encoding(false,true),StandardErrorEncoding=new UTF8Encoding(false,false)
   };
   if(!Process.Start())throw new IOException("QEMU did not start.");
   // Return the owned Process before connecting or doing anything else that can fail.
  }
  public void ConnectSerial(string pipeName,string expectedSid,int milliseconds) {
   if(connectAttempted)throw new IOException("Serial connection was already attempted.");
   connectAttempted=true;
   try {
    // These are QEMU host diagnostics, not the guest's serial protocol.
    new Thread(delegate(){Pump(Process.StandardOutput,false);}){IsBackground=true}.Start();
    new Thread(delegate(){Pump(Process.StandardError,false);}){IsBackground=true}.Start();
    if(!System.Text.RegularExpressions.Regex.IsMatch(pipeName,"\\A[a-f0-9]{32}\\z"))throw new IOException("Invalid local serial pipe name.");
    if(milliseconds<1||milliseconds>15000)throw new IOException("Invalid serial connection deadline.");
    using(WindowsIdentity identity=WindowsIdentity.GetCurrent()) {
     if(identity.User==null||identity.User.Value!=expectedSid)throw new IOException("Serial client user identity changed.");
    }
    serialPipe=new NamedPipeClientStream(".",pipeName,
     PipeAccessRights.ReadWrite|PipeAccessRights.ReadPermissions|PipeAccessRights.ChangePermissions,
     PipeOptions.Asynchronous,TokenImpersonationLevel.Anonymous,HandleInheritability.None);
    serialPipe.Connect(milliseconds);
    VerifyPipeServer();
    RestrictPipeAccess(expectedSid);
    VerifyPipeServer();
    serialReader=new StreamReader(serialPipe,new UTF8Encoding(false,true),false,4096);
    serialWriter=new StreamWriter(serialPipe,new UTF8Encoding(false,true),4096);
    serialWriter.NewLine="\n";
    serialReady=true;
    new Thread(delegate(){Pump(serialReader,true);}){IsBackground=true}.Start();
   }catch{inputFailed=true;CloseSerial();throw;}
  }
  private void VerifyPipeServer() {
   uint actual;
   if(Process.HasExited||serialPipe==null||!serialPipe.IsConnected||
      !GetNamedPipeServerProcessId(serialPipe.SafePipeHandle,out actual))
    throw new IOException("Cannot verify the local QEMU serial pipe owner.");
   if(actual!=(uint)Process.Id||Process.HasExited)throw new IOException("The serial pipe belongs to another process.");
   serverProcessId=actual;
  }
  private void RestrictPipeAccess(string sid) {
   var permitted=new HashSet<string>(new[]{sid,"S-1-5-18","S-1-5-32-544"},StringComparer.Ordinal);
   var security=new PipeSecurity();security.SetAccessRuleProtection(true,false);
   foreach(string who in permitted)security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(who),PipeAccessRights.FullControl,AccessControlType.Allow));
   serialPipe.SetAccessControl(security);
   var actual=serialPipe.GetAccessControl();
   if(!actual.AreAccessRulesProtected)throw new IOException("The serial pipe ACL is not protected.");
   var granted=new HashSet<string>(StringComparer.Ordinal);
   foreach(PipeAccessRule rule in actual.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
    string who=rule.IdentityReference.Value;
    if(rule.IsInherited||rule.AccessControlType!=AccessControlType.Allow||!permitted.Contains(who)||
       (rule.PipeAccessRights&PipeAccessRights.FullControl)!=PipeAccessRights.FullControl)
     throw new IOException("The serial pipe ACL permits an unexpected identity or access rule.");
    granted.Add(who);
   }
   if(!granted.SetEquals(permitted))throw new IOException("The serial pipe ACL is incomplete.");
   SerialAclVerified=true;
  }
  private void CloseSerial() {
   serialReady=false;
   NamedPipeClientStream pipe=Interlocked.Exchange(ref serialPipe,null);
   if(pipe!=null){try{pipe.Dispose();}catch{}}
  }
  private void Pump(StreamReader stream,bool stdout) {
   try {
    var line=new StringBuilder();var chunk=new char[4096];int count;
    while((count=stream.Read(chunk,0,chunk.Length))>0) {
     if(!stdout){lock(errorLock){errorTail+=new string(chunk,0,count);if(errorTail.Length>8192)errorTail=errorTail.Substring(errorTail.Length-8192);}continue;}
     for(int i=0;i<count;i++) {
      char c=chunk[i];if(c=='\n'){
       string value=line.ToString().TrimEnd('\r');line.Clear();
       RememberBootLine(value);
       if(Interlocked.Add(ref queuedCharacters,value.Length)>8388608||lines.Count>=512){Failure="Guest output exceeded the bounded queue.";return;}
       lines.Enqueue(value);
      }else {line.Append(c);if(line.Length>3145728){Failure="Guest line exceeded 3 MiB.";return;}}
     }
    }
    if(stdout&&line.Length!=0){RememberBootLine(line.ToString());Failure="Guest closed stdout with an incomplete protocol line.";}
   }catch(Exception e){Failure="Guest output read failed: "+e.Message;}
   finally{if(stdout)OutputEnded=true;}
  }
  private void RememberBootLine(string value) {
   lock(errorLock) {
    if(bootConsoleClosed)return;
    // The protocol uses JSON object envelopes. Stop at its first possible envelope;
    // no protocol replies, file content or backup payloads enter this boot-only tail.
    if(value.TrimStart().StartsWith("{",StringComparison.Ordinal)){bootConsoleClosed=true;return;}
    string addition=value.Length>=8191?value.Substring(value.Length-8191)+"\n":value+"\n";
    bootConsoleTail+=addition;
    if(bootConsoleTail.Length>8192)bootConsoleTail=bootConsoleTail.Substring(bootConsoleTail.Length-8192);
   }
  }
  public string TakeLine(){string line;if(!lines.TryDequeue(out line))return null;Interlocked.Add(ref queuedCharacters,-line.Length);return line;}
  public string ErrorTail {get{lock(errorLock)return errorTail;}}
  public string BootConsoleTail {get{lock(errorLock)return bootConsoleTail;}}
  public void Send(string value,int milliseconds) {
   lock(sendLock) {
    if(inputFailed||!serialReady)throw new IOException("Guest serial transport is unavailable or previously failed.");
    if(value.Length>3145728)throw new IOException("Guest request exceeds the line limit.");
    if(milliseconds<1||milliseconds>10000)throw new IOException("Invalid serial send deadline.");
    try {
     VerifyPipeServer();
     StreamWriter writer=serialWriter;
     Task send=Task.Factory.StartNew(delegate(){writer.WriteLine(value);writer.Flush();});
     send.ContinueWith(delegate(Task failed){var observed=failed.Exception;},TaskContinuationOptions.OnlyOnFaulted);
     if(!send.Wait(milliseconds))throw new TimeoutException("Guest serial pipe did not accept the request in time.");
    }catch{inputFailed=true;CloseSerial();throw;}
   }
  }
  public void Dispose(){CloseSerial();if(Process.HasExited){Process.Dispose();}}
  private static string Quote(string value) {
   var b=new StringBuilder();b.Append('"');int slashes=0;
   foreach(char c in value){if(c=='\\'){slashes++;continue;}if(c=='"'){b.Append('\\',slashes*2+1);b.Append('"');}else{b.Append('\\',slashes);b.Append(c);}slashes=0;}
   b.Append('\\',slashes*2);return b.Append('"').ToString();
  }
 }
 public static class Ui {
  private delegate bool EnumProc(IntPtr handle,IntPtr data);
  [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc callback,IntPtr data);
  [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr window,EnumProc callback,IntPtr data);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr window,StringBuilder text,int size);
  [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window,out uint pid);
  [DllImport("user32.dll")] private static extern bool IsWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr window);
  [DllImport("user32.dll")] private static extern bool EnableWindow(IntPtr window,bool enabled);
  [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern IntPtr SendMessageTimeoutW(IntPtr window,uint message,IntPtr wparam,IntPtr lparam,uint flags,uint timeout,out IntPtr result);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] private static extern uint QueryDosDeviceW(string name,StringBuilder target,int size);
  public static IntPtr Window(int pid) {
   var found=new List<IntPtr>();EnumWindows(delegate(IntPtr h,IntPtr ignored){uint owner;GetWindowThreadProcessId(h,out owner);var text=new StringBuilder(256);GetWindowTextW(h,text,text.Capacity);if(owner==(uint)pid&&text.ToString()=="SG Home USB")found.Add(h);return true;},IntPtr.Zero);
   if(found.Count!=1)throw new IOException("Expected one SG Home USB window for the verified process.");return found[0];
  }
  public static IntPtr Button(IntPtr parent,int pid,string caption) {
   var found=new List<IntPtr>();EnumChildWindows(parent,delegate(IntPtr h,IntPtr ignored){uint owner;GetWindowThreadProcessId(h,out owner);var text=new StringBuilder(256);GetWindowTextW(h,text,text.Capacity);if(owner==(uint)pid&&text.ToString()==caption)found.Add(h);return true;},IntPtr.Zero);
   if(found.Count!=1)throw new IOException("Expected one GUI control: "+caption);return found[0];
  }
  public static void Check(IntPtr handle,int pid){uint owner;GetWindowThreadProcessId(handle,out owner);if(!IsWindow(handle)||owner!=(uint)pid)throw new IOException("The verified GUI control disappeared or changed process.");}
  public static void SetEnabled(IntPtr handle,int pid,bool value){Check(handle,pid);EnableWindow(handle,value);if(IsWindowEnabled(handle)!=value)throw new IOException("Could not set the GUI control state.");}
  public static void Click(IntPtr handle,int pid){Check(handle,pid);if(!IsWindowEnabled(handle))throw new IOException("The GUI is busy.");IntPtr result;if(SendMessageTimeoutW(handle,0x00F5,IntPtr.Zero,IntPtr.Zero,2,2000,out result)==IntPtr.Zero)throw new IOException("The GUI did not acknowledge its control message.");}
  public static bool DriveExists(string drive){var text=new StringBuilder(4096);if(QueryDosDeviceW(drive,text,text.Capacity)!=0)return true;if(Marshal.GetLastWin32Error()==2)return false;throw new IOException("Cannot verify that the former Explorer drive is gone.");}
  public static Mutex EditMutex(string serial,string sid){var security=new MutexSecurity();foreach(string who in new[]{sid,"S-1-5-18","S-1-5-32-544"})security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(who),MutexRights.FullControl,AccessControlType.Allow));bool created;return new Mutex(false,"Global\\SGHomeUSBEdit."+serial,out created,security);}
 }
}
'@

function Current-View {
    $path=Join-Path $env:LOCALAPPDATA 'SGHomeUSB\status.json'
    if(-not [IO.File]::Exists($path)){return $null}
    try {return ([IO.File]::ReadAllText($path)|ConvertFrom-Json)}catch{return $null}
}
function Assert-GuiProcess {
    if($null -eq $gui){return}
    $process=Get-Process -Id $gui.pid -ErrorAction Stop
    Require ($process.Path -ieq (Join-Path $app 'SGHomeUSB.exe')) 'The GUI executable path changed.'
    Require ($process.StartTime.ToUniversalTime().Ticks -eq $gui.started_ticks) 'The GUI process identity changed.'
    [SgUsbWorker.Ui]::Check($gui.window,$gui.pid)
    if($guiDisabled){[SgUsbWorker.Ui]::SetEnabled($gui.connect,$gui.pid,$false)}
}
function Assert-Disconnected {
    Assert-GuiProcess
    $view=Current-View
    Require ($null -ne $view -and (Field $view 'connected') -eq $false) 'Explorer has not confirmed its view is disconnected.'
    if($oldDrive){Require (-not [SgUsbWorker.Ui]::DriveExists($oldDrive)) 'The former Explorer drive is still present.'}
}
function Find-And-DisconnectGui {
    $processes=@(Get-Process -Name SGHomeUSB -ErrorAction SilentlyContinue | Where-Object {$_.Path -ieq (Join-Path $app 'SGHomeUSB.exe')})
    Require ($processes.Count -eq 1) 'Exactly one installed SG Home USB GUI must be running for an edit.'
    $process=$processes[0];$window=[SgUsbWorker.Ui]::Window($process.Id)
    $script:gui=[ordered]@{pid=$process.Id;started_ticks=$process.StartTime.ToUniversalTime().Ticks;window=$window;connect=[SgUsbWorker.Ui]::Button($window,$process.Id,'Connect / Refresh');disconnect=[SgUsbWorker.Ui]::Button($window,$process.Id,'Disconnect view')}
    $deadline=[Math]::Min($clock.ElapsedMilliseconds+15000,$workLimit)
    while(-not [SgUsbWorker.Ui]::IsWindowEnabled($gui.connect)){
        Assert-GuiProcess;Require ($clock.ElapsedMilliseconds -lt $deadline) 'The GUI remained busy before disconnect.';Start-Sleep -Milliseconds 100
    }
    $view=Current-View;Require ($null -ne $view) 'A GUI state receipt is required before editing.'
    $script:guiWasConnected=(Field $view 'connected') -eq $true
    if($guiWasConnected){
        Require ((Field $view 'serial') -ceq $profile.serial -and (Field $view 'ownerSid') -ceq $profile.user_sid) 'The current Explorer view belongs to another device or owner.'
        $script:oldDrive=[string](Field $view 'drive');Require ($oldDrive -cmatch '^[D-Z]:$') 'Unexpected Explorer drive receipt.'
        [SgUsbWorker.Ui]::Click($gui.disconnect,$gui.pid)
        $deadline=[Math]::Min($clock.ElapsedMilliseconds+30000,$workLimit)
        do {
            Assert-GuiProcess;$view=Current-View
            if($null -ne $view -and (Field $view 'connected') -eq $false -and -not [SgUsbWorker.Ui]::DriveExists($oldDrive)){break}
            Require ($clock.ElapsedMilliseconds -lt $deadline) 'The Explorer view did not disconnect in time.';Start-Sleep -Milliseconds 100
        }while($true)
    }
    $script:guiDisabled=$true;[SgUsbWorker.Ui]::SetEnabled($gui.connect,$gui.pid,$false)
    Assert-Disconnected;$script:guiDisconnected=$true
}
function Receive-Guest([long]$Id,[string]$Operation,[int]$Seconds,[bool]$Cleanup=$false) {
    $limit=if($Cleanup){$totalLimit}else{$workLimit}
    $deadline=[Math]::Min($clock.ElapsedMilliseconds+1000L*$Seconds,$limit)
    while($clock.ElapsedMilliseconds -lt $deadline){
        if(-not $Cleanup){Assert-Disconnected}
        if($guest.Failure){
            if($Operation -eq 'ready'){throw ($guest.Failure+' Boot console: '+$guest.BootConsoleTail)}
            throw $guest.Failure
        }
        $line=$guest.TakeLine()
        if($null -ne $line){
            if(-not $line.TrimStart().StartsWith('{')){continue}
            $message=$line|ConvertFrom-Json
            Require ((Field $message 'protocol') -ceq 'sg-home-usb-guest/1') 'Unexpected guest protocol.'
            if($Operation -eq 'ready'){
                if((Field $message 'event') -ceq 'fatal'){
                    $startupError=Field $message 'error'
                    $startupType=[string](Field $startupError 'type' 'unknown')
                    $startupMessage=[string](Field $startupError 'message' 'Guest startup failed.')
                    if($startupType.Length -gt 128){$startupType=$startupType.Substring(0,128)}
                    if($startupMessage.Length -gt 1024){$startupMessage=$startupMessage.Substring(0,1024)}
                    throw ('Guest startup failed: '+$startupType+': '+$startupMessage)
                }
                Require ((Field $message 'event') -ceq 'ready') 'Expected the guest readiness event.'
                return $message
            }
            $responseId=[long](Field $message 'id' -1)
            if($Cleanup -and $responseId -lt $Id){continue} # A timed-out earlier operation may finish before shutdown.
            Require ($responseId -eq $Id -and (Field $message 'op') -ceq $Operation) 'Guest response identity mismatch.'
            if((Field $message 'ok') -ne $true){
                $errorObject=Field $message 'error'
                throw ('Guest refused '+$Operation+': '+[string](Field $errorObject 'message' 'unknown error'))
            }
            return (Field $message 'result')
        }
        if($guest.Process.HasExited -and $guest.OutputEnded){
            $detail=$guest.ErrorTail
            if($Operation -eq 'ready'){$detail+=' Boot console: '+$guest.BootConsoleTail}
            throw ('Guest exited before its response. '+$detail)
        }
        Start-Sleep -Milliseconds 50
    }
    throw ('Guest '+$Operation+' timed out.')
}
function Guest-Call([string]$Operation,$Fields,[int]$Seconds=60,[bool]$Cleanup=$false) {
    $script:sequence++
    $message=[ordered]@{id=$sequence;op=$Operation}
    foreach($key in $Fields.Keys){$message[$key]=$Fields[$key]}
    $limit=if($Cleanup){$totalLimit}else{$workLimit}
    $remaining=$limit-$clock.ElapsedMilliseconds
    Require ($remaining -gt 0) 'The bounded worker deadline was reached.'
    $guest.Send(($message|ConvertTo-Json -Depth 12 -Compress),[int][Math]::Min(10000,$remaining))
    return (Receive-Guest $sequence $Operation $Seconds $Cleanup)
}
function Verify-Filesystem($Information) {
    Require ([string](Field $Information 'uuid') -ceq $profile.filesystem_uuid) 'Guest filesystem UUID mismatch.'
    Require ([long](Field $Information 'device_bytes' -1) -eq [long]$profile.root_length) 'Guest block device exceeds or differs from the bounded root partition.'
    $bytes=[long](Field $Information 'filesystem_bytes' -1)
    Require ($bytes -gt 0 -and $bytes -le [long]$profile.root_length) 'The ext4 filesystem exceeds the partition bounds.'
    Require ((Field $Information 'clean') -eq $true -and (Field $Information 'needs_recovery') -eq $false) 'The ext4 filesystem is dirty or needs recovery; no write is allowed.'
}
function Verify-Read($Read,[string]$Expected,[bool]$Original) {
    Require ((Field $Read 'path') -ceq $request.path -and (Field $Read 'sha256') -ceq $Expected) 'Guest file path or hash changed.'
    $encoded=[string](Field $Read 'content_b64');Require ($encoded.Length -le 87384) 'Guest file exceeds the edit limit.'
    $bytes=[Convert]::FromBase64String($encoded)
    Require ($bytes.Length -le 65536 -and (Sha $bytes) -ceq $Expected) 'Guest content hash or size mismatch.'
    $null=$utf8.GetString($bytes)
    $stat=Field $Read 'stat';$expectedStat=$request.expected_stat
    foreach($field in @('uid','gid','mode','nlink')){
        Require ([long](Field $stat $field -1) -eq [long](Field $expectedStat $field -2)) ('File '+$field+' changed.')
    }
    Require ([long](Field $stat 'size' -1) -eq $bytes.Length -and [long](Field $stat 'nlink') -eq 1) 'The file is not the expected single-link regular file.'
    if($Original){
        Require ([long](Field $stat 'ino' -1) -eq [long]$expectedStat.inode -and $bytes.Length -eq [long]$expectedStat.size) 'The original file identity or size changed.'
        # DiscUtils exposes second-resolution ext timestamps. The guest's read token
        # subsequently pins nanosecond mtime/ctime, inode, mode, ownership and xattrs.
        $date=As-Utc $expectedStat.modified_utc
        $epoch=New-Object DateTime(1970,1,1,0,0,0,[DateTimeKind]::Utc)
        $expectedSeconds=[decimal]::Truncate(([decimal]$date.Ticks-[decimal]$epoch.Ticks)/10000000)
        $actualSeconds=[decimal]::Truncate([decimal](Field $stat 'mtime_ns')/1000000000)
        Require ($expectedSeconds -eq $actualSeconds) 'The original file modification time changed.'
    }
    return ,$bytes
}
function Shutdown-Guest {
    if($null -eq $guest){return}
    if(-not $guest.Process.HasExited -and -not $shutdownSent){
        $script:shutdownSent=$true
        $reply=Guest-Call 'shutdown' ([ordered]@{}) 30 $true
        Verify-Filesystem (Field $reply 'filesystem')
        Require ((Field $reply 'unmounted') -eq $true -and (Field $reply 'clean') -eq $true) 'Guest did not confirm a clean unmount.'
        $script:shutdownClean=$true
    }
    $remaining=[Math]::Min(15000,[Math]::Max(0,$totalLimit-$clock.ElapsedMilliseconds))
    Require ($guest.Process.WaitForExit([int]$remaining)) 'QEMU did not exit after guest shutdown.'
    $script:guestExited=$true
    Require ($guest.Process.ExitCode -eq 0) 'QEMU returned a nonzero exit code.'
}
function Restore-Gui([bool]$Reconnect) {
    if($null -eq $gui){return}
    Assert-GuiProcess
    $script:guiDisabled=$false;[SgUsbWorker.Ui]::SetEnabled($gui.connect,$gui.pid,$true)
    if(-not $Reconnect){return}
    $started=[DateTime]::UtcNow
    [SgUsbWorker.Ui]::Click($gui.connect,$gui.pid)
    $deadline=[Math]::Min($clock.ElapsedMilliseconds+30000,$totalLimit)
    do {
        Assert-GuiProcess;$view=Current-View
        if($null -ne $view -and (Field $view 'connected') -eq $true){
            Require ((Field $view 'serial') -ceq $profile.serial -and (Field $view 'ownerSid') -ceq $profile.user_sid) 'The reconnected GUI has another device or owner.'
            $at=As-Utc (Field $view 'timeUtc')
            $drive=[string](Field $view 'drive')
            if($at -ge $started -and $drive -cmatch '^[D-Z]:$' -and [SgUsbWorker.Ui]::DriveExists($drive)){
                $script:guiReconnected=$true;return
            }
        }
        Require ($clock.ElapsedMilliseconds -lt $deadline) 'The prior Explorer view did not reconnect in time.'
        Start-Sleep -Milliseconds 100
    }while($true)
}

try {
    Require ([IO.Directory]::Exists($jobDirectory) -and [IO.File]::Exists($requestPath)) 'The protected request is missing.'
    $profile=[IO.File]::ReadAllText($profilePath)|ConvertFrom-Json
    Require ($env:COMPUTERNAME -ceq $profile.hostname -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq $profile.user_sid) 'Host/user identity mismatch.'
    Require ($profile.serial -ceq $ExpectedSerial -and $profile.filesystem_uuid -ceq $ExpectedFilesystemUuid) 'Unexpected pinned device/filesystem profile.'
    Require ([long]$profile.root_offset -eq 134217728L -and [long]$profile.root_length -eq 3085959168L) 'Unexpected root partition geometry.'
    foreach($path in @($mcp,$profilePath,$jobs,$jobDirectory,$requestPath)){Protected-Path $path}
    $rawProfileHash=File-Sha $profilePath;$rawRequestHash=File-Sha $requestPath
    # Preserve ISO timestamp strings exactly when reproducing the bridge's payload
    # hash. Windows PowerShell's ConvertFrom-Json may coerce them into DateTime.
    Add-Type -AssemblyName System.Web.Extensions
    $jsonReader=New-Object Web.Script.Serialization.JavaScriptSerializer
    $jsonReader.MaxJsonLength=1048576;$jsonReader.RecursionLimit=32
    $request=$jsonReader.DeserializeObject([IO.File]::ReadAllText($requestPath))
    Require ($request.schema -eq 1 -and $request.action -ceq 'write_text' -and $request.job_id -ceq $JobId) 'Unexpected job schema or operation.'
    Require ($request.request_id -cmatch '^[A-Za-z0-9_-]{16,96}$') 'Invalid request identity.'
    Require ((Sha ($utf8.GetBytes($request.request_id))).Substring(0,32) -ceq $JobId) 'The request ID does not match the job directory.'
    $validatedJob=$true
    Require ($request.serial -ceq $profile.serial -and $request.filesystem_uuid -ceq $profile.filesystem_uuid) 'The job belongs to another USB/filesystem.'
    Require ($request.expected_sha256 -cmatch '^[a-f0-9]{64}$' -and $request.new_sha256 -cmatch '^[a-f0-9]{64}$') 'Invalid edit hashes.'
    Require ($request.path -cmatch '^/[^\x00-\x1f\\:]+$' -and $request.path.Length -le 2048) 'Use one bounded absolute Linux file path.'
    Require (@($request.path.Substring(1).Split('/')|Where-Object {$_ -in @('','.','..')}).Count -eq 0) 'Noncanonical path components are refused.'
    $newBytes=[Convert]::FromBase64String($request.content_base64);$newText=$utf8.GetString($newBytes)
    Require ($newBytes.Length -le 65536 -and $newText.IndexOf([char]0) -lt 0 -and (Sha $newBytes) -ceq $request.new_sha256) 'New content is invalid or has changed.'
    Require ($request.expected_stat.type -ceq 'Regular' -and [long]$request.expected_stat.nlink -eq 1) 'An existing single-link regular file is required.'
    $savedStat=$request.expected_stat
    $orderedStat=[ordered]@{type=$savedStat.type;uid=$savedStat.uid;gid=$savedStat.gid;mode=$savedStat.mode;inode=$savedStat.inode;nlink=$savedStat.nlink;size=$savedStat.size;modified_utc=$savedStat.modified_utc}
    $canonical=[ordered]@{schema=1;request_id=$request.request_id;action='write_text';path=$request.path;expected_sha256=$request.expected_sha256;content_base64=$request.content_base64;new_sha256=$request.new_sha256;expected_stat=$orderedStat}
    Require ((Sha ($utf8.GetBytes(($canonical|ConvertTo-Json -Depth 6 -Compress)))) -ceq $request.payload_sha256) 'The persisted request payload hash differs.'
    if([IO.File]::Exists($resultPath)){[IO.File]::ReadAllText($resultPath);exit 0}
    Add-Type -TypeDefinition $nativeSource -ReferencedAssemblies @('System.dll','System.Core.dll')
    $editMutex=[SgUsbWorker.Ui]::EditMutex($profile.serial,$profile.user_sid)
    try {$ownsMutex=$editMutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$ownsMutex=$true;$abandonedMutex=$true}
    if(-not $ownsMutex){
        if([IO.File]::Exists((Join-Path $jobDirectory 'worker-started.json'))){
            [ordered]@{state='running';terminal=$false;job_id=$JobId;request_id=$request.request_id;phase='another_edit_worker_holds_mutex'}|ConvertTo-Json -Compress
        }else{
            $busy=[ordered]@{state='failed';terminal=$true;job_id=$JobId;request_id=$request.request_id;error='Another USB edit worker owns the device. This request was not applied.';needs_review=$false;automatic_replay_allowed=$false}
            Save-Terminal $busy;$busy|ConvertTo-Json -Compress
        }
        exit 0
    }
    if($abandonedMutex){Save-Review 'The edit mutex was abandoned. A prior QEMU child may still be running. No new write is allowed until the prior worker and device have been reviewed.'}
    if([IO.File]::Exists($resultPath)){[IO.File]::ReadAllText($resultPath);exit 0}
    $ownsAttempt=$true
    Require (-not $abandonedMutex) 'The previous edit worker abandoned its mutex. Refusing a new edit; a prior QEMU process may still own the USB.'
    $startedPath=Join-Path $jobDirectory 'worker-started.json'
    if([IO.File]::Exists($startedPath)){
        $priorAttempt=$true
        $commitPossible=[IO.File]::Exists((Join-Path $jobDirectory 'commit-intent.json'))
        throw 'This durable request already had a worker attempt. It will not be replayed; inspect its previous receipts and any surviving QEMU process.'
    }
    Require (-not [IO.File]::Exists((Join-Path $jobs 'needs-review.json'))) 'A previous edit requires recovery review before another write.'
    Save-Json $startedPath ([ordered]@{job_id=$JobId;request_id=$request.request_id;worker_pid=$PID;started_utc=[DateTime]::UtcNow.ToString('o');payload_sha256=$request.payload_sha256}) $true
    $ownsAttempt=$true
    Progress 'validating_and_disconnecting'
    Validate-Assets
    foreach($dll in @('DiscUtils.Streams.dll','DiscUtils.Core.dll','DiscUtils.Ext.dll','SGHomeUSB.exe')){$null=[Reflection.Assembly]::LoadFrom((Join-Path $app $dll))}
    $usb=[SgHomeUsb.VerifiedUsb]::Open();Require ($usb.Serial -ceq $profile.serial -and -not $usb.RootStream.CanWrite) 'Unexpected source handle identity/access.'
    Find-And-DisconnectGui
    $usb.CheckPresent()
    $source=[ordered]@{driver='host_device';filename=('\\.\PhysicalDrive'+$usb.DiskNumber);'node-name'='sgsource';'read-only'=$false;cache=[ordered]@{direct=$true;'no-flush'=$false}}
    $bounded=[ordered]@{driver='raw';file='sgsource';offset=[long]$profile.root_offset;size=[long]$profile.root_length;'node-name'='sgroot';'read-only'=$false}
    $serialEntropy=New-Object byte[] 16
    $serialRandom=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$serialRandom.GetBytes($serialEntropy)}finally{$serialRandom.Dispose()}
    $serialName=([BitConverter]::ToString($serialEntropy)).Replace('-','').ToLowerInvariant()
    $arguments=@('-accel','tcg,thread=single','-cpu','max','-m','512','-smp','1','-nodefaults','-nic','none','-display','none','-monitor','none','-chardev',('pipe,id=sgpipe,path='+$serialName),'-serial','chardev:sgpipe','-no-reboot',
        '-kernel',[string]$profile.kernel_path,'-initrd',[string]$profile.initramfs_path,'-append','console=ttyS0 rdinit=/init quiet loglevel=0 panic=-1 random.trust_cpu=on',
        '-blockdev',($source|ConvertTo-Json -Depth 6 -Compress),'-blockdev',($bounded|ConvertTo-Json -Depth 6 -Compress),'-device','virtio-blk-pci,drive=sgroot')
    Progress 'booting_bounded_guest'
    $guest=New-Object SgUsbWorker.ConsoleProcess([string]$profile.qemu_path,[string[]]$arguments,([IO.Path]::GetDirectoryName($profile.qemu_path)))
    Save-Json (Join-Path $jobDirectory 'qemu.json') ([ordered]@{pid=$guest.Process.Id;started_utc=$guest.Process.StartTime.ToUniversalTime().ToString('o');path=$profile.qemu_path;disk_number=$usb.DiskNumber;root_offset=$profile.root_offset;root_length=$profile.root_length;serial_transport='named_pipe';serial_pipe=$serialName}) $true
    $connectLimit=[Math]::Min(15000,$workLimit-$clock.ElapsedMilliseconds)
    Require ($connectLimit -gt 0) 'The worker deadline was reached before connecting the serial pipe.'
    $guest.ConnectSerial($serialName,[string]$profile.user_sid,[int]$connectLimit)
    Save-Json (Join-Path $jobDirectory 'transport.json') ([ordered]@{serial_transport='named_pipe';server_pid=$guest.ServerProcessId;input_encoding=$guest.InputEncodingName;input_preamble_bytes=$guest.InputPreambleBytes;acl_verified=$guest.SerialAclVerified}) $true
    $ready=Receive-Guest 0 'ready' 120
    Require ((Field $ready 'read_only') -eq $true) 'Guest did not start read only.'
    Verify-Filesystem (Field $ready 'filesystem')
    $status=Guest-Call 'status' ([ordered]@{})
    Require ($status.read_only -eq $true -and $status.mounted -eq $true -and $status.poisoned -eq $false -and $status.stages -eq 0) 'Guest is not in a fresh read-only state.'
    Verify-Filesystem $status.filesystem
    Progress 'reading_and_staging'
    $guestBefore=Guest-Call 'read' ([ordered]@{path=$request.path;max_bytes=65536})
    $oldBytes=Verify-Read $guestBefore $request.expected_sha256 $true
    $stage=Guest-Call 'stage_write' ([ordered]@{path=$request.path;read_token=$guestBefore.read_token;expected_sha256=$request.expected_sha256;content_b64=$request.content_base64})
    Require ($stage.stage_id -cmatch '^[a-f0-9]{32}$' -and $stage.path -ceq $request.path -and $stage.old_sha256 -ceq $request.expected_sha256 -and $stage.new_sha256 -ceq $request.new_sha256 -and $stage.writes_started -eq $false) 'Guest stage does not match the requested edit.'
    Require ($stage.backup_sha256 -cmatch '^[a-f0-9]{64}$' -and $stage.backup_b64.Length -le 2796204) 'The backup envelope exceeds the bounded limit.'
    $backupBytes=[Convert]::FromBase64String($stage.backup_b64);$backupHash=Sha $backupBytes
    Require ($backupHash -ceq $stage.backup_sha256 -and $backupBytes.Length -le 2097152) 'Guest backup hash mismatch.'
    $backup=$utf8.GetString($backupBytes)|ConvertFrom-Json
    Require ($backup.schema -ceq 'sg-home-usb-backup/1' -and $backup.path -ceq $request.path -and $backup.filesystem_uuid -ceq $profile.filesystem_uuid -and $backup.sha256 -ceq $request.expected_sha256) 'Backup identity does not match the original file.'
    Require ((Sha ([Convert]::FromBase64String($backup.content_b64))) -ceq $request.expected_sha256) 'Backup content hash mismatch.'
    foreach($key in @('dev','ino','mode','uid','gid','nlink','size','atime_ns','mtime_ns','ctime_ns')){Require ([decimal]$backup.stat.$key -eq [decimal]$guestBefore.stat.$key) ('Backup metadata differs: '+$key)}
    $backupPath=Join-Path $jobDirectory 'backup.json'
    Save-Bytes $backupPath $backupBytes $true # Preserve canonical bytes verbatim, never reserialize for the acknowledgement.
    Require ((File-Sha $backupPath) -ceq $backupHash) 'The durable backup failed read-back verification.'
    Protected-Path $backupPath
    Progress 'backup_durable_before_commit'
    $usb.CheckPresent();Assert-Disconnected;Validate-Assets
    Require ((File-Sha $profilePath) -ceq $rawProfileHash -and (File-Sha $requestPath) -ceq $rawRequestHash) 'The pinned profile or request changed during the operation.'
    $status=Guest-Call 'status' ([ordered]@{})
    Verify-Filesystem $status.filesystem
    Require ($status.read_only -eq $true -and $status.poisoned -eq $false -and $status.stages -eq 1) 'Guest mode or staged-write state changed before commit.'
    $usb.CheckPresent();Assert-Disconnected
    # This durable marker precedes sending any command that can request writes.
    Save-Json (Join-Path $jobDirectory 'commit-intent.json') ([ordered]@{stage_id=$stage.stage_id;backup_sha256=$backupHash;old_sha256=$request.expected_sha256;new_sha256=$request.new_sha256;time_utc=[DateTime]::UtcNow.ToString('o')}) $true
    $commitPossible=$true;Progress 'commit_dispatched'
    $committed=Guest-Call 'commit_write' ([ordered]@{stage_id=$stage.stage_id;apply=$true;backup_ack_sha256=$backupHash})
    Require ($committed.path -ceq $request.path -and $committed.stage_id -ceq $stage.stage_id -and $committed.old_sha256 -ceq $request.expected_sha256 -and $committed.sha256 -ceq $request.new_sha256 -and $committed.new_sha256 -ceq $request.new_sha256 -and $committed.backup_sha256 -ceq $backupHash) 'Guest commit acknowledgement differs from the pinned edit.'
    Require ($committed.read_only -eq $true -and $committed.clean -eq $true -and $committed.replacement_committed -eq $true) 'Guest did not return to a clean read-only state.'
    $guestAfter=Guest-Call 'read' ([ordered]@{path=$request.path;max_bytes=65536})
    $actual=Verify-Read $guestAfter $request.new_sha256 $false
    Require ([Convert]::ToBase64String($actual) -ceq $request.content_base64) 'Post-remount read-back bytes differ from the request.'
    $commitVerified=$true;Progress 'readback_verified_shutting_down'
    Shutdown-Guest
    $usb.CheckPresent();$usb.Dispose();$usb=$null
    Progress 'restoring_explorer'
    Restore-Gui $guiWasConnected
    Require (-not $guiWasConnected -or $guiReconnected) 'The previous Explorer view was not restored.'
} catch {
    $failure=$_.Exception.Message
} finally {
    if($null -ne $guest -and -not $guestExited){
        try {Shutdown-Guest}catch{if(-not $failure){$failure=$_.Exception.Message}}
        if(-not $guest.Process.HasExited){
            # Kill only the exact Process object created here, after clean shutdown failed.
            try {$guest.Process.Kill();$null=$guest.Process.WaitForExit(5000)}catch{}
            if(-not $failure){$failure='QEMU required forced termination; a clean unmount was not confirmed.'}
        }
        if($guest.Process.HasExited){$guestExited=$true}
    }
    if($null -ne $usb){try{$usb.Dispose()}catch{};$usb=$null}
    if($null -ne $gui){
        try {
            # Before commit dispatch the guest has only used ro,noload. A confirmed
            # exited process no longer holds that view even if readiness failed.
            if($guiWasConnected -and -not $guiReconnected -and ((-not $commitPossible -and ($null -eq $guest -or $guestExited)) -or ($shutdownClean -and $guestExited))){Restore-Gui $true}
            elseif($guiDisabled){Restore-Gui $false}
        }catch{if(-not $failure){$failure=$_.Exception.Message}}
    }
    if($ownsAttempt){
        $childUnresolved=$null -ne $guest -and -not $guestExited
        $verified=$commitVerified -and $shutdownClean -and $guestExited -and (-not $guiWasConnected -or $guiReconnected) -and -not $failure
        $state=if($verified){'verified'}elseif($commitPossible -or $priorAttempt -or $abandonedMutex -or $childUnresolved){'indeterminate'}else{'failed'}
        $result=[ordered]@{schema=1;state=$state;terminal=$true;phase=if($verified){'complete'}else{'requires_review'};job_id=$JobId;request_id=$request.request_id;path=$request.path
            old_sha256=$request.expected_sha256;new_sha256=$request.new_sha256;actual_sha256=if($null -ne $guestAfter){$guestAfter.sha256}else{$null}
            changed=if($verified){$true}else{$null};commit_may_have_started=$commitPossible;readback_verified=$commitVerified;clean_unmount=$shutdownClean;qemu_exited=$guestExited;qemu_lifetime_uncertain=$childUnresolved
            gui_previously_connected=$guiWasConnected;gui_reconnected=$guiReconnected;backup_path=$backupPath;backup_sha256=$backupHash
            needs_review=($state -eq 'indeterminate');automatic_replay_allowed=$false;error=$failure;elapsed_ms=$clock.ElapsedMilliseconds;time_utc=[DateTime]::UtcNow.ToString('o')}
        try {
            if($priorAttempt -or $abandonedMutex -or $childUnresolved -or ($commitPossible -and (-not $shutdownClean -or -not $guestExited))){
                Save-Review 'A prior attempt, surviving QEMU child or possible write requires recovery review. Confirm the exact child exit and filesystem state before clearing this marker.'
            }
            Save-Terminal $result
            $result|ConvertTo-Json -Depth 16 -Compress
        }catch{[Console]::Error.WriteLine('Could not save terminal receipt: '+$_.Exception.Message)}
    }elseif($failure){
        $early=[ordered]@{state='failed';terminal=$true;job_id=$JobId;error=$failure;automatic_replay_allowed=$false;needs_review=$false}
        if($validatedJob){
            $early['request_id']=$request.request_id
            # A trusted fresh job can receive a failure receipt even before assets or
            # Add-Type succeed. A job with an active/prior worker is never overwritten.
            if(-not [IO.File]::Exists((Join-Path $jobDirectory 'worker-started.json')) -and -not [IO.File]::Exists($resultPath)){
                try {
                    if($null -eq $editMutex){$editMutex=New-Object Threading.Mutex($false,('Global\SGHomeUSBEdit.'+$profile.serial))}
                    if(-not $ownsMutex){try{$ownsMutex=$editMutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$ownsMutex=$true;$abandonedMutex=$true}}
                    if($ownsMutex){
                        if($abandonedMutex){Save-Review 'An earlier worker abandoned the edit mutex; inspect its surviving QEMU process before another write.';$early['needs_review']=$true}
                        if(-not [IO.File]::Exists((Join-Path $jobDirectory 'worker-started.json'))){Save-Terminal $early}
                    }
                }catch{[Console]::Error.WriteLine('Could not persist early failure: '+$_.Exception.Message)}
            }
        }
        $early|ConvertTo-Json -Compress
    }
    if($null -ne $guest){try{$guest.Dispose()}catch{}}
    if($ownsMutex){try{$editMutex.ReleaseMutex()}catch{}}
    if($null -ne $editMutex){$editMutex.Dispose()}
}
if($failure){if($commitPossible){exit 2}else{exit 1}}
