<#
.SYNOPSIS
  SecureVault — Restrict local NTFS permissions on cryptographic key files.

.DESCRIPTION
  Default mode is READ-ONLY (shows current ACLs without modifying anything).
  Pass -Apply to restrict `.env`, `key.pem`, and `ed25519_private.pem` to the
  current user, SYSTEM, and Administrators only.
#>

param(
    [switch]$Apply
)

$KeyFiles = @(".env", "key.pem", "ed25519_private.pem")
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

Write-Host "=== SecureVault Key File Permission Check ===" -ForegroundColor Cyan
foreach ($f in $KeyFiles) {
    if (-not (Test-Path $f)) {
        Write-Host "[MISSING] $f" -ForegroundColor Yellow
        continue
    }
    if (-not $Apply) {
        Write-Host "`n[READ-ONLY] Current ACL for ${f}:" -ForegroundColor Gray
        icacls $f
    } else {
        Write-Host "[APPLY] Restricting ACL on $f to $CurrentUser, SYSTEM, Administrators..." -ForegroundColor Green
        icacls $f /inheritance:r | Out-Null
        icacls $f /grant:r "${CurrentUser}:(R,W)" "SYSTEM:(F)" "Administrators:(F)" | Out-Null
        icacls $f
    }
}

if (-not $Apply) {
    Write-Host "`nNo permissions were changed. Re-run with -Apply to tighten ACLs." -ForegroundColor Yellow
}
