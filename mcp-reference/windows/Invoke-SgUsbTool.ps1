param([string]$RequestBase64,[string]$InvocationId,[string]$RequestSHA256)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
# Public reference: refuse before any profile, job, DLL or device access.
$TemplateConfigured=$false
$app=''
if(-not $TemplateConfigured -or [string]::IsNullOrWhiteSpace($app)){
    throw 'Unconfigured reference template. Review the setup guide and configure protected local paths first.'
}
$mcp=Join-Path $app 'Mcp'
$jobs=Join-Path $env:ProgramData 'SGHomeUSB\McpJobs'
$utf8=New-Object Text.UTF8Encoding($false,$true)
$invocationDirectory=$null
$action='invalid_request'
$accessGuard=$null
$ownsAccessGuard=$false
function Get-Sha([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Get-Field($Object,[string]$Name,$Default=$null) {
    if($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $Default
}
function Get-JobId([string]$Id) {
    if($Id -notmatch '^[A-Za-z0-9_-]{16,96}$') { throw 'request_id must contain 16-96 letters, digits, underscores or hyphens.' }
    return (Get-Sha ($utf8.GetBytes($Id))).Substring(0,32)
}
function Lock-Filesystem {
    $security=New-Object Security.AccessControl.MutexSecurity
    foreach($sid in @($profile.user_sid,'S-1-5-18','S-1-5-32-544')){
        $identity=New-Object Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object Security.AccessControl.MutexAccessRule($identity,[Security.AccessControl.MutexRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    $created=$false
    $script:accessGuard=[Threading.Mutex]::new($false,('Global\SGHomeUSBEdit.'+$profile.serial),[ref]$created,$security)
    try {$script:ownsAccessGuard=$accessGuard.WaitOne(0)}
    catch [Threading.AbandonedMutexException] {
        $script:ownsAccessGuard=$true
        $review=Join-Path $jobs 'needs-review.json'
        if(-not [IO.File]::Exists($review)){
            Save-Json $review ([ordered]@{reason='An earlier USB process abandoned its filesystem mutex. Review its worker and any surviving QEMU process before further filesystem access.';time_utc=[DateTime]::UtcNow.ToString('o')})
        }
        throw 'A previous USB operation ended without releasing its filesystem lock; recovery review is required.'
    }
    if(-not $ownsAccessGuard){throw 'Another USB read or edit currently owns the filesystem.'}
    if([IO.File]::Exists((Join-Path $jobs 'needs-review.json'))){throw 'A previous USB operation requires recovery review.'}
}
function Save-Json([string]$Path,$Value) {
    $data=$utf8.GetBytes(($Value|ConvertTo-Json -Depth 12 -Compress))
    $tmp=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    $stream=New-Object IO.FileStream($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try {$stream.Write($data,0,$data.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    if([IO.File]::Exists($Path)){[IO.File]::Replace($tmp,$Path,[NullString]::Value)}else{[IO.File]::Move($tmp,$Path)}
}
function Complete-Response($Response) {
    if($invocationDirectory){
        $envelope=[ordered]@{schema=1;invocation_id=$InvocationId;request_sha256=$RequestSHA256.ToLowerInvariant();operation=$action;response=$Response}
        Save-Json (Join-Path $invocationDirectory 'output.json') $envelope
        $envelope|ConvertTo-Json -Depth 16 -Compress
    } else {$Response|ConvertTo-Json -Depth 14 -Compress}
}
function Get-Path([string]$Value) {
    if([string]::IsNullOrWhiteSpace($Value)){return '/'}
    if($Value.Length -gt 2048 -or $Value -notmatch '^/' -or $Value -match '[\x00-\x1f\\:]'){throw 'Use an absolute Linux path without control characters, backslashes or colons.'}
    $parts=@($Value.Split('/') | Where-Object {$_ -ne ''})
    if(@($parts | Where-Object {$_ -eq '..' -or $_ -eq '.'}).Count -ne 0){throw 'Dot path components are not accepted.'}
    return '/'+($parts -join '/')
}
function Get-CurrentView {
    $status=Join-Path $env:LOCALAPPDATA 'SGHomeUSB\status.json'
    $view=if(Test-Path -LiteralPath $status){[IO.File]::ReadAllText($status)|ConvertFrom-Json}else{$null}
    $processes=@(Get-Process -Name SGHomeUSB -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq (Join-Path $app 'SGHomeUSB.exe')} | Select-Object Id,MainWindowTitle)
    return [ordered]@{view=$view;processes=$processes}
}
function Get-Job([string]$Id) {
    $jobId=Get-JobId $Id
    $dir=Join-Path $jobs $jobId
    $requestPath=Join-Path $dir 'request.json'
    if(-not [IO.File]::Exists($requestPath)){return [ordered]@{state='not_found';terminal=$true;request_id=$Id;job_id=$jobId}}
    $saved=[IO.File]::ReadAllText($requestPath)|ConvertFrom-Json
    if($saved.request_id -cne $Id){throw 'Job identity mismatch.'}
    $resultPath=Join-Path $dir 'result.json'
    if([IO.File]::Exists($resultPath)){return ([IO.File]::ReadAllText($resultPath)|ConvertFrom-Json)}
    $progressPath=Join-Path $dir 'progress.json'
    if([IO.File]::Exists($progressPath)){return ([IO.File]::ReadAllText($progressPath)|ConvertFrom-Json)}
    return [ordered]@{state='prepared';terminal=$false;request_id=$Id;job_id=$jobId;phase='awaiting_durable_launch'}
}
function Get-Stat($Filesystem,[string]$Path) {
    $u=$Filesystem.GetUnixFileInfo($Path)
    $length=if($u.FileType -eq [DiscUtils.UnixFileType]::Regular){$Filesystem.GetFileLength($Path)}else{$null}
    return [ordered]@{type=$u.FileType.ToString();uid=$u.UserId;gid=$u.GroupId;mode=[int]$u.Permissions;inode=$u.Inode;nlink=$u.LinkCount;size=$length;modified_utc=$Filesystem.GetLastWriteTimeUtc($Path).ToString('o')}
}
function Read-FileBytes($Filesystem,[string]$Path,[int]$Maximum) {
    $stream=$Filesystem.OpenFile($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read)
    try {
        if($stream.Length -gt $Maximum){throw ('File exceeds the requested maximum of '+$Maximum+' bytes.')}
        $data=New-Object byte[] ([int]$stream.Length)
        $done=0
        while($done -lt $data.Length){$got=$stream.Read($data,$done,$data.Length-$done);if($got -le 0){throw 'Short file read.'};$done+=$got}
        return ,$data
    } finally {$stream.Dispose()}
}
try {
    if($InvocationId){
        if($RequestBase64 -or $InvocationId -notmatch '^[a-f0-9]{32}$' -or $RequestSHA256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'Invalid durable invocation identity.'}
        $invocationDirectory=Join-Path (Join-Path $env:ProgramData 'SGHomeUSB\McpInvocations') $InvocationId
        $inputPath=Join-Path $invocationDirectory 'input.json'
        if(-not [IO.File]::Exists($inputPath) -or (Get-Item -LiteralPath $inputPath).Length -gt 524288){throw 'Input file is missing or exceeds its limit.'}
        $inputBytes=[IO.File]::ReadAllBytes($inputPath)
        if((Get-Sha $inputBytes) -cne $RequestSHA256.ToLowerInvariant()){throw 'Durable request hash mismatch.'}
    } else {
        if(-not $RequestBase64 -or $RequestBase64.Length -gt 700000){throw 'Request is missing or exceeds the transport limit.'}
        $inputBytes=[Convert]::FromBase64String($RequestBase64)
    }
    $request=$utf8.GetString($inputBytes)|ConvertFrom-Json
    if((Get-Field $request 'schema') -ne 1){throw 'Unsupported request schema.'}
    $action=[string](Get-Field $request 'action')
    if($action -notin @('status','list','read','write_text')){throw 'Unsupported USB operation.'}
    $profile=[IO.File]::ReadAllText((Join-Path $mcp 'profile.json'))|ConvertFrom-Json
    if($env:COMPUTERNAME -cne $profile.hostname -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $profile.user_sid){throw 'Host identity mismatch.'}
    if($action -eq 'status'){
        $result=[ordered]@{state='available';terminal=$true;read_backend='DiscUtils';write_backend_ready=([IO.File]::Exists((Join-Path $mcp 'Write-SgUsbWorker.ps1')) -and [IO.File]::Exists($profile.qemu_path) -and [IO.File]::Exists($profile.kernel_path) -and [IO.File]::Exists($profile.initramfs_path));explorer=(Get-CurrentView)}
        $id=[string](Get-Field $request 'request_id' '')
        if($id){$result=Get-Job $id}
    } else {
        # The OS mutex outlives SG request/lease timeouts. Hold it until every
        # reader handle is disposed, so an uncertain read cannot overlap a write.
        Lock-Filesystem
        foreach($dll in @('DiscUtils.Streams.dll','DiscUtils.Core.dll','DiscUtils.Ext.dll','SGHomeUSB.exe')){$null=[Reflection.Assembly]::LoadFrom((Join-Path $app $dll))}
        $linuxPath=Get-Path ([string](Get-Field $request 'path' '/'))
        $path=$linuxPath.Replace('/','\')
        $usb=[SgHomeUsb.VerifiedUsb]::Open()
        $fs=$null
        try {
            if($usb.Serial -cne $profile.serial){throw 'Configured USB identity differs from the verified device.'}
            $fs=New-Object DiscUtils.Ext.ExtFileSystem($usb.RootStream)
            if($fs.CanWrite -or $usb.RootStream.CanWrite){throw 'Unexpected writable reader.'}
            if($action -eq 'list'){
                $limit=[int](Get-Field $request 'limit' 100)
                if($limit -lt 1 -or $limit -gt 200){throw 'limit must be 1-200.'}
                $all=@($fs.GetFileSystemEntries($path)|Sort-Object)
                $entries=foreach($entry in @($all|Select-Object -First $limit)){
                    $display=$entry.Replace('\','/')
                    try {[ordered]@{path=$display;name=($display.Split('/')[-1]);stat=(Get-Stat $fs $entry)}}
                    catch {[ordered]@{path=$display;name=($display.Split('/')[-1]);error=$_.Exception.Message}}
                }
                $result=[ordered]@{path=$linuxPath;entries=@($entries);total=$all.Count;truncated=($all.Count -gt $limit);read_only=$true}
            } elseif($action -eq 'read') {
                $maximum=[int](Get-Field $request 'max_bytes' 65536)
                if($maximum -lt 1 -or $maximum -gt 65536){throw 'max_bytes must be 1-65536.'}
                $stat=Get-Stat $fs $path
                if($stat.type -notin @('Regular','Link')){throw 'Only regular files or filesystem-internal file links can be read.'}
                $data=Read-FileBytes $fs $path $maximum
                $text=$null
                try {$text=$utf8.GetString($data)}catch{}
                $result=[ordered]@{path=$linuxPath;sha256=(Get-Sha $data);bytes=$data.Length;content_text=$text;content_base64=[Convert]::ToBase64String($data);stat=$stat;read_only=$true}
            } else {
                $id=[string](Get-Field $request 'request_id' '')
                $jobId=Get-JobId $id
                $expected=([string](Get-Field $request 'expected_sha256' '')).ToLowerInvariant()
                if($expected -notmatch '^[a-f0-9]{64}$'){throw 'A full expected_sha256 is required before editing.'}
                if($null -eq $request.PSObject.Properties['content']){throw 'content is required.'}
                $content=[string]$request.content
                $newBytes=$utf8.GetBytes($content)
                if($newBytes.Length -gt 65536){throw 'Edits are limited to 65536 UTF-8 bytes.'}
                $stat=Get-Stat $fs $path
                if($stat.type -ne 'Regular' -or $stat.nlink -ne 1){throw 'Edits require an existing regular file with exactly one hard link.'}
                $oldBytes=Read-FileBytes $fs $path 65536
                $null=$utf8.GetString($oldBytes)
                $oldHash=Get-Sha $oldBytes
                if($oldHash -cne $expected){throw 'File changed: expected_sha256 does not match. Read it again before editing.'}
                $worker=Join-Path $mcp 'Write-SgUsbWorker.ps1'
                if(-not [IO.File]::Exists($worker) -or -not [IO.File]::Exists($profile.qemu_path) -or -not [IO.File]::Exists($profile.kernel_path) -or -not [IO.File]::Exists($profile.initramfs_path)){throw 'The Linux edit backend is not installed completely.'}
                $canonical=[ordered]@{schema=1;request_id=$id;action='write_text';path=$linuxPath;expected_sha256=$expected;content_base64=[Convert]::ToBase64String($newBytes);new_sha256=(Get-Sha $newBytes);expected_stat=$stat}
                $payloadHash=Get-Sha ($utf8.GetBytes(($canonical|ConvertTo-Json -Depth 6 -Compress)))
                $dir=Join-Path $jobs $jobId
                [IO.Directory]::CreateDirectory($dir)|Out-Null
                $savedPath=Join-Path $dir 'request.json'
                if([IO.File]::Exists($savedPath)){
                    $saved=[IO.File]::ReadAllText($savedPath)|ConvertFrom-Json
                    if($saved.payload_sha256 -cne $payloadHash){throw 'This request_id already belongs to a different edit.'}
                    $result=Get-Job $id
                } else {
                    $canonical['job_id']=$jobId
                    $canonical['payload_sha256']=$payloadHash
                    $canonical['created_utc']=[DateTime]::UtcNow.ToString('o')
                    $canonical['serial']=$profile.serial
                    $canonical['filesystem_uuid']=$profile.filesystem_uuid
                    Save-Json $savedPath $canonical
                    if($canonical.new_sha256 -ceq $expected){
                        $result=[ordered]@{state='verified';terminal=$true;phase='unchanged';request_id=$id;job_id=$jobId;old_sha256=$expected;new_sha256=$expected;changed=$false}
                        Save-Json (Join-Path $dir 'result.json') $result
                    } else {
                        $launch=[ordered]@{request_id=('sgusb_'+$jobId);kind='powershell_script';path=$worker;sha256=(Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash.ToLowerInvariant();working_directory=$mcp;arguments=@('-JobId',$jobId);expected_hostname=$profile.hostname;expected_user_sid=$profile.user_sid}
                        $result=[ordered]@{state='prepared';terminal=$false;phase='awaiting_durable_launch';job_id=$jobId;request_id=$id;launch=$launch}
                    }
                }
            }
            $usb.CheckPresent()
        } finally {if($null -ne $fs){$fs.Dispose()};$usb.Dispose()}
    }
    Complete-Response ([ordered]@{ok=$true;schema=1;result=$result})
} catch {
    Complete-Response ([ordered]@{ok=$false;schema=1;error=[ordered]@{code='USB_OPERATION_FAILED';message=$_.Exception.Message}})
    # Transport succeeded; the operation refusal is carried in the JSON result.
    exit 0
} finally {
    if($ownsAccessGuard){try{$accessGuard.ReleaseMutex()}catch{}}
    if($null -ne $accessGuard){$accessGuard.Dispose()}
}
