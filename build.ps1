$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$sourceDirectory = Join-Path $projectRoot 'src'
$libraryDirectory = Join-Path $projectRoot 'lib'
$outputDirectory = Join-Path $projectRoot 'bin'
$references = @('winfsp-msil.dll', 'DiscUtils.Core.dll', 'DiscUtils.Ext.dll', 'DiscUtils.Streams.dll')
foreach ($name in $references) {
    if (-not (Test-Path -LiteralPath (Join-Path $libraryDirectory $name))) {
        throw "Missing lib/$name. Obtain the dependency from its official distribution."
    }
}
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$buildArguments = @('/nologo', '/target:winexe', '/platform:x64', '/langversion:5',
    "/out:$outputDirectory\SGHomeUSB.exe", "/win32manifest:$sourceDirectory\SgHomeUSB.manifest",
    '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll')
foreach ($name in $references) { $buildArguments += "/reference:$libraryDirectory\$name" }
foreach ($name in @('SgUsbProgram.cs', 'SgUsbFileSystem.cs', 'VerifiedUsb.cs')) {
    $buildArguments += (Join-Path $sourceDirectory $name)
}
& $compiler @buildArguments
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
foreach ($name in $references) {
    Copy-Item -LiteralPath (Join-Path $libraryDirectory $name) -Destination $outputDirectory -Force
}
Write-Host 'Built bin/SGHomeUSB.exe. The unconfigured template rejects device access.'
