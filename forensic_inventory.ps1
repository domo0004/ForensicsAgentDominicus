$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$issues = [Collections.Generic.List[string]]::new()
$inventory = @{
    network_adapters = [Collections.Generic.List[object]]::new()
    software = [Collections.Generic.List[object]]::new()
    scheduled_tasks = [Collections.Generic.List[object]]::new()
    startup_items = [Collections.Generic.List[object]]::new()
}
$fileCache = @{}
$filePattern = '(?i)^\s*(?:"([^"]+)"|(.+?\.(?:exe|dll|sys|msi|ps1|psm1|vbs|js|bat|cmd))(?=[\s,]|$))'

function Add-Issue($Scope, $Message) {
    if ($issues.Count -lt 100) { $issues.Add("${Scope}: $Message") }
}

function Get-CommandFile([string]$CommandLine) {
    if ($CommandLine -match '(?i)^\s*(?:"[^"]*\\(?:powershell|pwsh)(?:\.exe)?"|(?:[^\s"]*\\)?(?:powershell|pwsh)(?:\.exe)?)(?=\s)') {
        $script = [regex]::Match($CommandLine, '(?i)(?:^|\s)-file\s+(?:"([^"]+)"|([^\s]+))')
        if ($script.Success) { return $script.Groups[1].Value + $script.Groups[2].Value }
    }
    $first = [regex]::Match($CommandLine, $filePattern)
    if ($first.Success) { return $first.Groups[1].Value + $first.Groups[2].Value }
    return ''
}

function Get-LocalItem([string]$Value) {
    $path = [Environment]::ExpandEnvironmentVariables($Value.Trim())
    if ($path -notmatch '^[A-Za-z]:\\[^:]+$') { return }
    $path = [IO.Path]::GetFullPath($path)
    $root = [IO.Path]::GetPathRoot($path)
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) { return }
    $cursor = $root
    foreach ($part in $path.Substring($root.Length).Split('\')) {
        $cursor = [IO.Path]::Combine($cursor, $part)
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    }
    return $item
}

function Add-FileMetadata($Row, [string]$Value) {
    if (-not $Value) { return }
    if (-not $fileCache.ContainsKey($Value)) {
        $metadata = @{ signature_status = 'File unavailable' }
        try {
            $file = Get-LocalItem $Value
            if ($file -is [IO.FileInfo]) {
                $metadata.signature_path = $file.FullName
                $metadata.binary_version = [string]$file.VersionInfo.FileVersion
                if ($file.Extension -match '^\.(exe|dll|sys|msi|ps1|psm1|vbs|js)$') {
                    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop
                    $metadata.signature_status = [string]$signature.Status
                    $certificate = $signature.SignerCertificate
                    if ($certificate) {
                        $metadata.certificate_subject = [string]$certificate.Subject
                        $metadata.certificate_issuer = [string]$certificate.Issuer
                        $metadata.certificate_thumbprint = [string]$certificate.Thumbprint
                        if ($certificate.NotBefore) {
                            $metadata.certificate_not_before = $certificate.NotBefore.ToUniversalTime().ToString('o')
                        }
                        if ($certificate.NotAfter) {
                            $metadata.certificate_not_after = $certificate.NotAfter.ToUniversalTime().ToString('o')
                        }
                    }
                } else {
                    $metadata.signature_status = 'No supported signature check for this file type'
                }
            }
        } catch {
            $metadata.signature_status = 'Verification unavailable'
        }
        $fileCache[$Value] = $metadata
    }
    foreach ($entry in $fileCache[$Value].GetEnumerator()) { $Row[$entry.Key] = $entry.Value }
}

$hostName = [Environment]::MachineName
try {
    $nameInfo = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if ($nameInfo.DomainName -and $hostName -notlike '*.*') { $hostName += '.' + $nameInfo.DomainName }
} catch { Add-Issue 'Host DNS suffix' $_.Exception.Message }
$captured = [DateTime]::UtcNow.ToString('o')

try {
    Get-NetAdapter -IncludeHidden | ForEach-Object {
        $inventory.network_adapters.Add(@{
            name = [string]$_.Name; mac_address = [string]$_.MacAddress; state = [string]$_.Status
            description = [string]$_.InterfaceDescription
        })
    }
} catch { Add-Issue 'Network adapters' $_.Exception.Message }

$uninstallRoots = @(
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'Registry::HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'Registry::HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($root in $uninstallRoots) {
    try {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root) {
            try {
                $product = Get-ItemProperty -LiteralPath $key.PSPath
                if (-not $product.DisplayName) { continue }
                $row = @{ name = [string]$product.DisplayName; version = [string]$product.DisplayVersion
                          publisher = [string]$product.Publisher; install_date = [string]$product.InstallDate
                          path = [string]$product.InstallLocation; installation_scope = [string]$key.Name }
                Add-FileMetadata $row (Get-CommandFile $product.DisplayIcon)
                $inventory.software.Add($row)
            } catch { Add-Issue 'Uninstall entry' $_.Exception.Message }
        }
    } catch { Add-Issue 'Software registry' $_.Exception.Message }
}
try {
    Get-AppxPackage -PackageTypeFilter Main | ForEach-Object {
        $inventory.software.Add(@{
            name = [string]$_.Name; version = [string]$_.Version; publisher = [string]$_.Publisher
            path = [string]$_.InstallLocation; installation_scope = 'MSIX/AppX registration for the current user'
            signature_status = 'Package metadata (' + [string]$_.SignatureKind + ')'
        })
    }
} catch { Add-Issue 'MSIX/AppX registrations' $_.Exception.Message }

try {
    foreach ($task in Get-ScheduledTask) {
        $row = @{ name = [string]$task.TaskPath + [string]$task.TaskName; author = [string]$task.Author
                  run_as = [string]$task.Principal.UserId; state = [string]$task.State }
        $commands = foreach ($action in $task.Actions) {
            if ($action.Execute) { ([string]$action.Execute + ' ' + [string]$action.Arguments).Trim() }
        }
        $row.command_line = @($commands) -join ' | '
        try {
            $row.task_xml = [string](Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath)
        } catch { Add-Issue $row.name $_.Exception.Message }
        $inventory.scheduled_tasks.Add($row)
    }
} catch { Add-Issue 'Scheduled tasks' $_.Exception.Message }

foreach ($hive in @('HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER')) {
    foreach ($branch in @('SOFTWARE', 'SOFTWARE\WOW6432Node')) {
        foreach ($name in @('Run', 'RunOnce')) {
            $location = "$hive\$branch\Microsoft\Windows\CurrentVersion\$name"
            try {
                $registry = 'Registry::' + $location
                if (-not (Test-Path -LiteralPath $registry)) { continue }
                $key = Get-Item -LiteralPath $registry
                foreach ($entry in $key.GetValueNames()) {
                    $command = $key.GetValue($entry, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($command -isnot [string] -or -not $command) { continue }
                    $row = @{ name = $entry; startup_location = $location; command_line = $command }
                    if (-not $entry) { $row.name = '(Default value)' }
                    Add-FileMetadata $row (Get-CommandFile $command)
                    $inventory.startup_items.Add($row)
                }
            } catch { Add-Issue $location $_.Exception.Message }
        }
    }
}

foreach ($scope in @('Startup', 'CommonStartup')) {
    try {
        $folder = [Environment]::GetFolderPath($scope)
        if (-not $folder) { continue }
        $directory = Get-LocalItem $folder
        if ($directory -isnot [IO.DirectoryInfo]) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force) {
            if ($file.Name -ieq 'desktop.ini' -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $row = @{ name = $file.Name; startup_location = $folder; path = $file.FullName; command_line = $file.FullName }
            $target = $file.FullName
            if ($file.Extension -ieq '.lnk') {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    $shortcut = $shell.CreateShortcut($file.FullName)
                    $target = [string]$shortcut.TargetPath
                    if ($target) {
                        $row.command_line = ('"' + $target + '" ' + [string]$shortcut.Arguments).Trim()
                        $target = Get-CommandFile $row.command_line
                    }
                } catch { Add-Issue $file.Name $_.Exception.Message; $target = '' }
            }
            Add-FileMetadata $row $target
            $inventory.startup_items.Add($row)
        }
    } catch { Add-Issue $scope $_.Exception.Message }
}

$result = @{ host = $hostName; captured_at = $captured; inventory = $inventory; issues = $issues; os_family = 'Windows' }
try {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption,Version,BuildNumber,ProductType
    $result.os_name = [string]$operatingSystem.Caption
    $result.os_version = [string]$operatingSystem.Version
    $result.os_build = [string]$operatingSystem.BuildNumber
    switch ($operatingSystem.ProductType) {
        1 { $result.host_role = 'Workstation' }
        2 { $result.host_role = 'Domain controller' }
        3 { $result.host_role = 'Server' }
    }
} catch { Add-Issue 'Windows OS inventory' $_.Exception.Message }
$webService = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if ($webService -and $webService.Status -eq 'Running') { $result.web_server = $true }
[Console]::WriteLine((ConvertTo-Json -InputObject $result -Depth 8 -Compress))
