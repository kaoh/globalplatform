#requires -Version 5.1
param([string]$Reader, [switch]$Help)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
$packageAid = 'D0D1D2D3D4D501'
$appAid = 'D0D1D2D3D4D50101'
$domainAid = 'D4D4D4D4D4010101'
$cap = Join-Path $PSScriptRoot 'helloworld.cap'
$publicPem = 'ecc_public_key_test.pem'
$privatePem = 'ecc_private_key_test.pem'
$binary = Join-Path $PSScriptRoot '../../../bin/gpshell3.exe'

function Invoke-Gpshell([string[]]$Arguments) {
    $output = & $binary @Arguments
    if ($LASTEXITCODE -ne 0) {
        # Only report command names; arguments can contain keys.
        $operation = $Arguments | Where-Object { $_ -in 'inspect-card','list-apps','list-keys',
            'install','install-sd','put-auth','put-dap-key','put-dm-token','put-dm-receipt',
            'hash','sign-dap','sign-load-token','sign-install-token','delete','del-key','apdu' } |
            Select-Object -First 1
        throw "gpshell3 $operation failed (exit $LASTEXITCODE). Stopping."
    }
    $output -join "`n"
}

function Read-Result([string[]]$Arguments) {
    $reply = ConvertFrom-Json (Invoke-Gpshell (@('--output','json') + $Arguments))
    if ($reply.ok -ne $true) { throw 'gpshell3 returned an unsuccessful result.' }
    $reply.result
}

function Get-Identity([string]$Name) {
    $cmd = @('inspect-card')
    if ($Name) { $cmd += @('--reader', $Name) }
    $result = Read-Result $cmd
    if (!$result.cardPresent -or !$result.reader -or ($Name -and $Name -cne $result.reader) -or
        $result.selectedIsd -notmatch '^(?:[0-9A-F]{2}){5,16}$' -or
        $result.cplc.icSerialNumber -notmatch '^(?!00000000$|FFFFFFFF$)[0-9A-F]{8}$') {
        throw 'Cannot identify one card. Select a contact reader using -Reader "NAME".'
    }
    [pscustomobject][ordered]@{reader=$result.reader; isd=$result.selectedIsd; cplc=$result.cplc}
}

function As-Json($Value) { ConvertTo-Json -InputObject $Value -Depth 40 -Compress }

function Get-CardArgs {
    if ((As-Json (Get-Identity $identity.reader)) -cne $identityJson) { throw 'Card changed.' }
    @('--reader', $identity.reader, '--sd', $identity.isd, '--scp', '3', '--key', $isdKey)
}

function Send-Card([string[]]$Command) {
    $null = Invoke-Gpshell (@(Get-CardArgs) + $Command)
}

function Get-Inventory {
    $reg = Read-Result (@(Get-CardArgs) + 'list-apps')
    $keys = (Read-Result (@(Get-CardArgs) + 'list-keys')).keys
    if ($reg.applications -isnot [array] -or !$reg.loadFiles.Count -or
        !$reg.securityDomains.Count -or !$keys.Count) { throw 'Incomplete card inventory.' }
    [pscustomobject][ordered]@{applications=$reg.applications; loadFiles=$reg.loadFiles
        securityDomains=$reg.securityDomains; keys=$keys}
}

function Assert-Inventory($Expected, [string]$Stage) {
    $actual = Get-Inventory
    foreach ($group in 'applications','loadFiles','securityDomains','keys') {
        if ((As-Json $actual.$group) -cne (As-Json $Expected.$group)) {
            throw "Unexpected inventory ($group) $Stage. Stopping before any further changes."
        }
    }
}

function Assert-Available($State) {
    foreach ($aid in @($appAid,$packageAid,$domainAid)) {
        if ((As-Json $State) -match ('"' + $aid + '"')) { throw "Test AID already present: $aid" }
    }
    if ($State.keys | Where-Object { $_.keySetVersion -in 112,113 }) {
        throw 'DM test key version already in use.'
    }
}

function Get-HexResult([string[]]$Command) {
    $hex = (Invoke-Gpshell $Command).Trim()
    if ($hex -notmatch '^(?:[0-9A-F]{2})+$') { throw "Invalid output from $($Command[0])." }
    $hex
}

function Remove-AidFromSnapshot($State, [string]$Aid) {
    foreach ($group in 'applications','loadFiles','securityDomains') {
        $State.$group = @($State.$group | Where-Object { $_.aid -ne $Aid })
    }
}

function Assert-Installed($State, $Flow) {
    $remaining = ConvertFrom-Json (As-Json $State)
    $packages = @($State.loadFiles | Where-Object { $_.aid -eq $packageAid })
    $apps = @($State.applications | Where-Object { $_.aid -eq $appAid })
    if ($packages.Count -ne 1 -or $apps.Count -ne 1 -or
        $packages[0].executableModules.Count -ne 1 -or $packages[0].executableModules[0] -ne $appAid) {
        throw 'Unexpected HelloWorld package or instance.'
    }
    $remaining.loadFiles = @($remaining.loadFiles | Where-Object { $_.aid -ne $packageAid })
    $remaining.applications = @($remaining.applications | Where-Object { $_.aid -ne $appAid })
    if ($Flow -ne 'install') {
        $domains = @($remaining.applications | Where-Object { $_.aid -eq $domainAid })
        if ($domains.Count -ne 1 -or $domains[0].associatedSecurityDomainAid -ne $identity.isd) {
            throw 'Unexpected test Security Domain.'
        }
        foreach ($group in 'applications','securityDomains') {
            $remaining.$group = @($remaining.$group | Where-Object { $_.aid -ne $domainAid })
        }
    }
    if ($Flow -eq 'dm') {
        if ($apps[0].associatedSecurityDomainAid -ne $domainAid -or
            $packages[0].associatedSecurityDomainAid -ne $domainAid) {
            throw 'Unexpected DM ownership of the HelloWorld package or instance.'
        }
        foreach ($v in 112,113) {
            $items = @($remaining.keys | Where-Object { $_.keySetVersion -eq $v })
            $type = if ($v -eq 112) { 'ECC Public Key' } else { 'AES' }
            if ($items.Count -ne 1 -or $items[0].keyIndex -ne 1 -or $items[0].keyType -ne $type) {
                throw "Unexpected key inventory in test version $v."
            }
        }
        $remaining.keys = @($remaining.keys | Where-Object { $_.keySetVersion -notin 112,113 })
    }
    if ((As-Json $remaining) -cne (As-Json $baseline)) { throw 'Unexpected additions or changes. Stopping before cleanup.' }
}

function Invoke-Example([string]$Flow) {
    Write-Host "Running $Flow"
    Assert-Inventory $baseline "before $Flow"
    if ((Get-FileHash -LiteralPath $cap -Algorithm SHA256).Hash -ne
        '728ea21d93b4306c29b779c033a1081659ed0e69eeb1077de80481d8f9652d97') { throw 'Unexpected HelloWorld CAP.' }

    $domainSession = @('--sd',$domainAid,'--kv','1','--key','404142434445464748494A4B4C4D4E40')
    if ($Flow -ne 'install') { $hash = Get-HexResult @('hash','--sha256',$cap) }
    if ($Flow -eq 'dap') { $sig = Get-HexResult @('sign-dap','ecc',$hash,$privatePem) }
    if ($Flow -eq 'dm') {
        $load = Get-HexResult @('sign-load-token',$cap,$domainAid,$hash,$privatePem)
        $token = Get-HexResult @('sign-install-token',$packageAid,$appAid,$appAid,$privatePem)
        Send-Card @('put-dm-token','--kv','0','--new-kv','0x70','--token-type','ecc',$publicPem)
        Send-Card @('put-dm-receipt','--kv','0','--new-kv','0x71','--receipt-type','aes',
                    '101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F')
    }
    if ($Flow -ne 'install') {
        $priv = if ($Flow -eq 'dap') { 'dap-verif,mandated-dap' } else { 'delegated-mgmt' }
        Send-Card @('install-sd','--load-file','A0000001515350','--module','A000000151535041',
                    '--priv',$priv,'--extradition-here','isd','--delete-here','isd','--extradition-away','isd',$domainAid)
        Send-Card @('--sd',$domainAid,'--scp','3','--sec','mac','put-auth','--kv','0','--new-kv','1',
                    '--type','aes','--key',$domainSession[-1])
    }
    switch ($Flow) {
        'install' { Send-Card @('install',$cap) }
        'dap' {
            Send-Card ($domainSession + @('put-dap-key','--kv','0','--new-kv','0x73','--key-type','ecc',$publicPem))
            Send-Card @('install','--load-only','--hash',$hash,'--dap',$sig,'--dap-sd',$domainAid,$cap)
            Send-Card @('install','--install-only','--load-file',$packageAid,'--module',$appAid,'--applet',$appAid)
        }
        'dm' {
            Send-Card ($domainSession + @('install','--hash',$hash,'--load-token',$load,'--install-token',$token,$cap))
        }
    }

    $expected = Get-Inventory
    Assert-Installed $expected $Flow
    if ($Flow -eq 'dap') { Send-Card ($domainSession + @('del-key','--kv','0x73')) }
    foreach ($aid in $appAid,$packageAid) {
        Assert-Inventory $expected "before deleting $aid"
        Send-Card @('delete',$aid)
        Remove-AidFromSnapshot $expected $aid
    }
    if ($Flow -eq 'dm') {
        # list-apps derives securityDomains from the ISD and references by installed
        # content. After the last DM child is gone, the domain itself remains in applications.
        $expected.securityDomains = @($expected.securityDomains | Where-Object { $_.aid -ne $domainAid })
        foreach ($v in 112,113) {
            Assert-Inventory $expected "before deleting DM key version $v"
            $reply = Read-Result (@(Get-CardArgs) + @('apdu','--auth',('80E4008003D201{0:X2}00' -f $v)))
            if ($reply.statusWord -ne '9000') { throw "Card refused deletion of test version $v." }
            $expected.keys = @($expected.keys | Where-Object { $_.keySetVersion -ne $v })
        }
    }
    if ($Flow -ne 'install') {
        Assert-Inventory $expected "before deleting $domainAid"
        Send-Card @('delete',$domainAid)
    }
    Assert-Inventory $baseline "after $Flow"
    Write-Host "$Flow passed. Original registry and key metadata verified."
}

function Start-Examples {
    foreach ($file in $binary,$cap,$publicPem,$privatePem) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing file: $file. Extract the complete ZIP." }
    }
    $identity = Get-Identity $Reader
    $identityJson = As-Json $identity
    Write-Host "Reader: $($identity.reader)  ISD: $($identity.isd)  Serial: $($identity.cplc.icSerialNumber)"
    if ((Read-Host 'Confirm J3R452 contact card, SCP03 and exclusive use by typing J3R452') -cne 'J3R452') { throw 'Cancelled.' }
    $answer = Read-Host 'Shared default SCP03 ISD key (40..4F)? [yes/no, Enter cancels]'
    if ($answer -in 'yes','y','ja','j') { $isdKey = '404142434445464748494A4B4C4D4E4F' }
    elseif ($answer -in 'no','n','nein') {
        $secret = Read-Host 'Custom shared SCP03 key (hex, hidden)' -AsSecureString
        try { $isdKey = [System.Net.NetworkCredential]::new('', $secret).Password } finally { $secret.Dispose() }
        if ($isdKey -notmatch '^(?:[0-9A-F]{32}|[0-9A-F]{48}|[0-9A-F]{64})$') { throw 'Invalid key.' }
    } else { throw 'Cancelled.' }
    $baseline = Get-Inventory
    Assert-Available $baseline
    Write-Host (ConvertTo-Json $baseline -Depth 40)
    if ((Read-Host 'Use this inventory as the protected baseline. Type RUN') -cne 'RUN') { throw 'Cancelled.' }
    foreach ($flow in 'install','dap','dm') { Invoke-Example $flow }
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($Help) { Write-Output 'Usage: run-examples.bat [-Reader "contact reader"]'; exit 0 }
    Push-Location -LiteralPath $PSScriptRoot
    try { Start-Examples } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
    finally { Pop-Location }
}
