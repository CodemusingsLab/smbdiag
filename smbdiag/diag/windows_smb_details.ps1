[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$configuration = Get-SmbClientConfiguration |
    Select-Object EnableSMB1Protocol, EnableSMB2Protocol,
        EnableSecuritySignature, RequireSecuritySignature
$connections = @(Get-SmbConnection |
    Select-Object ServerName, ShareName, UserName, Dialect,
        NumOpens, Encrypted, Signed)
[pscustomobject]@{
    ClientConfiguration = $configuration
    Connections = $connections
} | ConvertTo-Json -Depth 3 -Compress
