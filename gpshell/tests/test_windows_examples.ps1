# Cardless Windows PowerShell 5.1 test for the native release suite.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../examples/gpshell3/run-examples.ps1')

# Only placeholders for the existence checks; all gpshell calls are simulated.
$binary = $PSCommandPath
$publicPem = $cap
$privatePem = $cap
$isd = 'A000000151000000'
$original = '{"applications":[{"aid":"D276000001"}],"securityDomains":[{"aid":"A000000151000000"}],"loadFiles":[{"aid":"F000000001","executableModules":[]}],"keys":[{"keySetVersion":1,"keyIndex":1,"keyType":"AES"}]}'

function Read-Host([string]$Prompt) {
    if ($Prompt -like '*typing J3R452*') { return 'J3R452' }
    if ($Prompt -like '*default SCP03*') { return 'yes' }
    if ($Prompt -like '*Type RUN*') { return 'RUN' }
    throw "Unexpected prompt: $Prompt"
}
function Get-Option($List, $Flag) {
    $i = [array]::IndexOf($List,$Flag)
    if ($i -lt 0) { throw "Missing $Flag" }
    $List[$i+1]
}
function Invoke-Gpshell([string[]]$Arguments) {
    $cmd = @($Arguments | Where-Object { $_ -in @('inspect-card','list-apps','list-keys',
        'hash','sign-dap','sign-load-token','sign-install-token','install-sd','put-auth',
        'put-dap-key','install','del-key','delete','apdu','put-dm-token','put-dm-receipt') })[0]
    $script:steps += $cmd
    switch ($cmd) {
        'inspect-card' {
            $serial = if ($scenario -eq 'swap' -and 'install' -in $steps) { '87654321' } else { '12345678' }
            $result = @{cardPresent=$true;reader='Contact Reader';selectedIsd=$isd;cplc=@{icSerialNumber=$serial}}
        }
        'list-apps' { $result = $state | Select-Object applications,securityDomains,loadFiles }
        'list-keys' { $result = @{keys=$state.keys} }
        'install-sd' { $state.applications += @{aid=$domainAid;associatedSecurityDomainAid=$isd}; return }
        'put-dm-token' { $state.keys += @{keyIndex=1;keySetVersion=112;keyType='ECC Public Key'}; return }
        'put-dm-receipt' { $state.keys += @{keyIndex=1;keySetVersion=113;keyType='AES'}; return }
        'install' {
            if ('--install-only' -notin $Arguments) {
                $state.loadFiles += @{aid=$packageAid;executableModules=@($appAid)}
            }
            if ('--load-only' -notin $Arguments) { $state.applications += @{aid=$appAid} }
            if ($scenario -eq 'foreign') { $state.applications += @{aid='OTHER'} }
            if ($scenario -eq 'failure') { throw 'Simulated failed install' }
            if ('--load-token' -in $Arguments) {
                if ('--install-token' -notin $Arguments -or $domainAid -notin $Arguments) {
                    throw 'Missing DM tokens or test domain.'
                }
                $state.applications[-1].associatedSecurityDomainAid = $domainAid
                $state.loadFiles[-1].associatedSecurityDomainAid = $domainAid
                $state.securityDomains += @{aid=$domainAid}
            }
            if ('--load-only' -in $Arguments -and (Get-Option $Arguments '--dap-sd') -ne $domainAid) {
                throw 'Invalid DAP domain.'
            }
            return
        }
        'delete' {
            $target = $Arguments[-1]
            if ($target -notin $appAid,$domainAid,$packageAid) { throw "Unexpected delete target $target" }
            $state.applications = @($state.applications | Where-Object { $_.aid -ne $target })
            $state.loadFiles = @($state.loadFiles | Where-Object { $_.aid -ne $target })
            if ($target -eq $packageAid -and 112 -in $state.keys.keySetVersion) {
                # list-apps stops listing the DM domain as soon as its last child is gone.
                $state.securityDomains = @($state.securityDomains | Where-Object { $_.aid -ne $domainAid })
                if ($scenario -eq 'missing domain') {
                    $state.applications = @($state.applications | Where-Object { $_.aid -ne $domainAid })
                }
                if ($scenario -eq 'changed key') { $state.keys[-1].keyIndex = 2 }
            }
            return
        }
        'apdu' {
            $version = switch ($Arguments[-1]) {
                '80E4008003D2017000' {112}
                '80E4008003D2017100' {113}
                default { throw 'Unexpected APDU' }
            }
            $state.keys = @($state.keys | Where-Object { $_.keySetVersion -ne $version })
            $result = @{statusWord='9000'}
        }
        { $_ -in 'put-auth','del-key','put-dap-key' } { return }
        { $_ -in 'hash','sign-dap','sign-load-token','sign-install-token' } { return 'AABBCCDD' }
        default { throw "Unexpected command: $cmd" }
    }
    As-Json @{ok=$true;result=$result}
}

foreach ($scenario in 'success','collision','key collision','foreign','swap','failure','missing domain','changed key') {
    $state = ConvertFrom-Json $original
    $steps = @()
    if ($scenario -eq 'collision') { $state.loadFiles[0].executableModules = @($appAid) }
    if ($scenario -eq 'key collision') { $state.keys += @{keySetVersion=113;keyIndex=2} }
    $message = ''
    try { Start-Examples } catch { $message = $_.Exception.Message }
    if ($scenario -eq 'success') {
        if ($message) { throw $message }
        if ((As-Json $state) -cne $original) { throw 'Baseline mismatch' }
        foreach ($cmd in 'sign-dap','put-dap-key','put-dm-token','put-dm-receipt','sign-load-token','sign-install-token') {
            if ($cmd -notin $steps) { throw "Missing test command $cmd" }
        }
        if (@($steps -eq 'apdu').Count -ne 2) { throw 'Expected two version deletes' }
    } elseif ($scenario -in 'missing domain','changed key') {
        if ($message -notlike 'Unexpected inventory*' -or 'apdu' -in $steps -or
            @($steps -eq 'delete').Count -ne 7) {
            throw "Failed to stop before DM key deletion for $scenario"
        }
    } else {
        if (!$message -or 'delete' -in $steps -or 'apdu' -in $steps -or 'del-key' -in $steps) {
            throw "Unsafe handling of $scenario"
        }
        if ($scenario -like '*collision' -and 'install' -in $steps) { throw 'Missed baseline collision' }
    }
}
Write-Host 'Windows hardware suite simulations passed.'
