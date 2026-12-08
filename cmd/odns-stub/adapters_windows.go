//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const taskName = "ODNS Stub"

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ODNS")
}

// powershell runs a script with extra environment variables and returns stdout.
func powershell(script string, env ...string) (string, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
		"$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.Encoding]::UTF8; "+script)
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if strings.Contains(msg, "Access is denied") || strings.Contains(msg, "PermissionDenied") {
			msg = "access denied: run this from an administrator terminal"
		}
		return "", fmt.Errorf("powershell: %v: %s", err, msg)
	}
	return out.String(), nil
}

const ifKey = `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`
const ifKey6 = `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\`

const captureScript = `
$out = @()
foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
  $i = $a.ifIndex
  $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
  $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
  $g = $a.InterfaceGuid
  $p4 = Get-ItemProperty -Path ('` + ifKey + `' + $g) -ErrorAction SilentlyContinue
  $p6 = Get-ItemProperty -Path ('` + ifKey6 + `' + $g) -ErrorAction SilentlyContinue
  $out += [pscustomobject]@{ Index = [int]$i; Alias = [string]$a.Name; Desc = [string]$a.InterfaceDescription;
    V4 = [string[]]$v4; V6 = [string[]]$v6; Static4 = [string]$p4.NameServer; Static6 = [string]$p6.NameServer;
    Dhcp4 = [string]$p4.DhcpNameServer }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
`

func captureAdapters() ([]adapter, error) {
	out, err := powershell(captureScript)
	if err != nil {
		return nil, err
	}
	var st []adapter
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &st); err != nil {
		return nil, fmt.Errorf("parsing adapter list: %w", err)
	}
	return st, nil
}

func indexes(st []adapter) string {
	var s []string
	for _, a := range st {
		s = append(s, fmt.Sprint(a.Index))
	}
	return strings.Join(s, ",")
}

// applyLoopback points every adapter at the stub, IPv4 and IPv6.
func applyLoopback(st []adapter) error {
	if len(st) == 0 {
		return fmt.Errorf("no active network adapters")
	}
	_, err := powershell(`
foreach ($i in $env:ODNS_IDX.Split(',')) {
  Set-DnsClientServerAddress -InterfaceIndex ([int]$i) -ServerAddresses ('127.0.0.1','::1') -ErrorAction SilentlyContinue
}
Clear-DnsClientCache`, "ODNS_IDX="+indexes(st))
	return err
}

// restoreAdapters puts back static servers where there were any and
// returns the other adapters to automatic (DHCP) DNS.
func restoreAdapters(st []adapter) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = powershell(`
$st = $env:ODNS_STATE | ConvertFrom-Json
foreach ($a in $st) {
  $s = @()
  foreach ($x in @($a.Static4, $a.Static6)) { if ($x) { $s += @($x -split '[ ,]+' | Where-Object { $_ }) } }
  $s = @($s | Where-Object { $_ -ne '127.0.0.1' -and $_ -ne '::1' })
  if ($s.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $a.Index -ServerAddresses $s -ErrorAction SilentlyContinue }
  else { Set-DnsClientServerAddress -InterfaceIndex $a.Index -ResetServerAddresses -ErrorAction SilentlyContinue }
}
Clear-DnsClientCache`, "ODNS_STATE="+string(b))
	return err
}

// resetLoopbackAdapters returns any adapter that points at the stub to
// automatic DNS. Used when no saved settings exist.
func resetLoopbackAdapters() error {
	_, err := powershell(`
foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
  $s = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue).ServerAddresses)
  if ($s -contains '127.0.0.1' -or $s -contains '::1') {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
  }
}
Clear-DnsClientCache`)
	return err
}

// liveDHCPServers returns the DNS servers the current network handed out
// over DHCP, for the interfaces with a default route, best route first.
// Windows records these even while the adapter uses our static setting.
func liveDHCPServers() []string {
	out, err := powershell(`
$res = @()
foreach ($r in (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric)) {
  $a = Get-NetAdapter -InterfaceIndex $r.ifIndex -ErrorAction SilentlyContinue
  if (-not $a -or $a.Status -ne 'Up') { continue }
  $p = Get-ItemProperty -Path ('` + ifKey + `' + $a.InterfaceGuid) -ErrorAction SilentlyContinue
  if ($p.DhcpNameServer) { $res += @($p.DhcpNameServer -split '[ ,]+' | Where-Object { $_ }) }
}
$res -join ' '`)
	if err != nil {
		return nil
	}
	var list []string
	for _, s := range strings.Fields(out) {
		if usableServer(s) {
			list = append(list, s)
		}
	}
	return list
}

func installTask(exe, cfg string) error {
	_, err := powershell(`
$a = New-ScheduledTaskAction -Execute $env:ODNS_EXE -Argument ('run -config "' + $env:ODNS_CFG + '"')
$t = New-ScheduledTaskTrigger -AtStartup
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName '`+taskName+`' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName '`+taskName+`'`, "ODNS_EXE="+exe, "ODNS_CFG="+cfg)
	return err
}

func uninstallTask() error {
	_, err := powershell(`
Stop-ScheduledTask -TaskName '` + taskName + `' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName '` + taskName + `' -Confirm:$false`)
	return err
}
