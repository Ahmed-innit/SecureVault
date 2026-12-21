<#
.SYNOPSIS
  SecureVault Micro-Finance — Windows Defender Firewall policy helper (3-machine office LAN).

.DESCRIPTION
  Default mode is DRY-RUN (prints the exact rules without modifying your firewall).
  Pass -Apply (in an elevated Administrator PowerShell) ONLY on the dedicated server
  machine, after adjusting -OfficeSubnet to match your actual office LAN.
  Pass -Rollback to cleanly remove the SecureVault rules.

.EXAMPLE
  .\firewall_policy.ps1
  .\firewall_policy.ps1 -OfficeSubnet "192.168.10.0/24" -Apply
  .\firewall_policy.ps1 -Rollback
#>

param(
    [string]$OfficeSubnet = "192.168.10.0/24",
    [int]$AppPort = 8443,
    [switch]$Apply,
    [switch]$Rollback
)

$AllowRuleName = "SecureVault-Allow-HTTPS-LAN"
$BlockRuleName = "SecureVault-Block-HTTPS-External"
$BlockHttpName = "SecureVault-Block-Plain-HTTP"

if ($Rollback) {
    Write-Host "[*] Removing SecureVault firewall rules..." -ForegroundColor Yellow
    Remove-NetFirewallRule -DisplayName $AllowRuleName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $BlockRuleName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $BlockHttpName -ErrorAction SilentlyContinue
    Write-Host "[+] Rollback complete." -ForegroundColor Green
    exit 0
}

Write-Host "=== SecureVault 3-Machine Office Firewall Policy ===" -ForegroundColor Cyan
Write-Host "Allowed LAN subnet : $OfficeSubnet"
Write-Host "Application port   : TCP $AppPort (HTTPS only)"
Write-Host "Blocked plaintext  : TCP 80, 5000 (prevent unencrypted HTTP fallback)"
Write-Host ""

if (-not $Apply) {
    Write-Host "[DRY-RUN] No firewall changes made. Re-run as Administrator with -Apply to enforce:" -ForegroundColor Yellow
    Write-Host "  1. ALLOW  TCP $AppPort from $OfficeSubnet (Private/Domain profile)"
    Write-Host "  2. BLOCK  TCP $AppPort from any other remote address"
    Write-Host "  3. BLOCK  TCP 80 and 5000 inbound on Private/Domain/Public"
    Write-Host "Verify after applying: Get-NetFirewallRule -DisplayName 'SecureVault-*' | Format-Table DisplayName, Enabled, Action, Direction"
    exit 0
}

# Enforce Administrator check before changing host firewall
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Administrator privileges are required when running with -Apply."
    exit 1
}

# Replace existing rules idempotently
Remove-NetFirewallRule -DisplayName $AllowRuleName -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $BlockRuleName -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $BlockHttpName -ErrorAction SilentlyContinue

New-NetFirewallRule -DisplayName $AllowRuleName `
    -Direction Inbound -Protocol TCP -LocalPort $AppPort `
    -RemoteAddress $OfficeSubnet -Action Allow -Profile Private,Domain | Out-Null

New-NetFirewallRule -DisplayName $BlockRuleName `
    -Direction Inbound -Protocol TCP -LocalPort $AppPort `
    -RemoteAddress Internet -Action Block -Profile Any | Out-Null

New-NetFirewallRule -DisplayName $BlockHttpName `
    -Direction Inbound -Protocol TCP -LocalPort 80,5000 `
    -Action Block -Profile Any | Out-Null

Write-Host "[+] SecureVault firewall policy applied." -ForegroundColor Green
Get-NetFirewallRule -DisplayName "SecureVault-*" | Format-Table DisplayName, Enabled, Action, Direction
