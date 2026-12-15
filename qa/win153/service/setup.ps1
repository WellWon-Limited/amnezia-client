# The shipping installer's wizard runs the service-start hook on the Finish button.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:AVPN_API_URL -ne 'http://127.0.0.1:9') { throw 'Disposable CI only' }
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$installer = "$env:RUNNER_TEMP\TribeVPN-qa-installer.exe"
if ($env:TRIBE_QA_INSTALLER_TYPE -eq 'legacy') {
    $p = Start-Process $installer -ArgumentList '/ALLOWWIN10' -PassThru
} else {
    $p = Start-Process $installer -PassThru
}
$null = $p.Handle
$root = [Windows.Automation.AutomationElement]::RootElement
$button = [Windows.Automation.PropertyCondition]::new(
    [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button)
$until = (Get-Date).AddSeconds(110)
$last = ''
while (!$p.HasExited -and (Get-Date) -lt $until) {
    Start-Sleep -Milliseconds 700
    $procs = @(Get-Process -Name TribeVPN-qa-installer,TribeVPN-installer -ErrorAction SilentlyContinue)
    foreach ($proc in $procs) {
        $filter = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty,$proc.Id)
        # A finishing wizard can vanish during the desktop search itself.
        try {
            $windows = $root.FindAll([Windows.Automation.TreeScope]::Children,$filter)
        } catch [Windows.Automation.ElementNotAvailableException] { continue }
        foreach ($win in $windows) {
            try {
                $buttons = @($win.FindAll([Windows.Automation.TreeScope]::Descendants,$button) |
                    Where-Object { $_.Current.IsEnabled -and !$_.Current.IsOffscreen })
                $labels = ($buttons | ForEach-Object { $_.Current.Name }) -join ','
                if ($labels -ne $last) { Write-Host "Setup choices: $labels"; $last = $labels }
                $next = $buttons | Where-Object { ($_.Current.Name -replace '[&> .]','') -match '^(Next|Install|Finish|Done)$' } | Select-Object -First 1
                if ($next) {
                    Write-Host "Invoke $($next.Current.Name)"
                    $next.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
                    Start-Sleep -Seconds 1
                }
            } catch [Windows.Automation.ElementNotAvailableException] { continue }
        }
    }
}
if (!$p.WaitForExit(3000) -or $p.ExitCode -ne 0) { throw "Wizard did not finish normally: $($p.ExitCode)" }
Start-Sleep -Seconds 5
sc.exe queryex Tribe-service
sc.exe qfailure Tribe-service
if ((Get-Service Tribe-service).Status -ne 'Running') { throw 'Wizard left service stopped' }
$svc = Get-CimInstance Win32_Service -Filter "Name='Tribe-service'"
if (!$svc.ProcessId) { throw 'No running service PID' }
"QA_SERVICE_PID=$($svc.ProcessId)" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
$gui = Get-Process -Name AmneziaVPN -ErrorAction Stop
if (!$gui.Responding) { throw 'GUI unresponsive after install' }
Write-Host "PASS wizard started service and GUI, PID=$($gui.Id)"
