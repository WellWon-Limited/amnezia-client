# Open the installed application's own menu through the interactive Windows shell.
param([Parameter(Mandatory)][Diagnostics.Process]$App)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Windows.Forms
if (-not ('TrayMouse' -as [type])) {
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class TrayMouse {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
}
'@
}
$root = [Windows.Automation.AutomationElement]::RootElement
$children = [Windows.Automation.TreeScope]::Children
$descendants = [Windows.Automation.TreeScope]::Descendants
$any = [Windows.Automation.Condition]::TrueCondition
$buttonCondition = [Windows.Automation.PropertyCondition]::new(
    [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button)
$menuCondition = [Windows.Automation.PropertyCondition]::new(
    [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::MenuItem)
function Find-ShellWindow($class) {
    $filter = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::ClassNameProperty,$class)
    return $root.FindFirst($children,$filter)
}
function Invoke-QuitCommand($item) {
    $rect = $item.Current.BoundingRectangle
    Write-Host "Quit enabled=$($item.Current.IsEnabled) offscreen=$($item.Current.IsOffscreen) box=$rect"
    if (!$item.Current.IsEnabled) { throw 'Quit command was disabled' }
    $pattern = $null
    if ($item.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
        Write-Host 'Dispatching Quit via the menu UI Automation Invoke pattern'
        $pattern.Invoke()
    } else {
        if ($rect.IsEmpty -or $rect.Width -lt 2 -or $rect.Height -lt 2) { throw 'Quit has no clickable bounds' }
        Write-Host 'Dispatching Quit via mouse'
        Click-Element $item $false
    }
}
function Click-Element($item,[bool]$right) {
    $box = $item.Current.BoundingRectangle
    if ($box.IsEmpty -or $box.Width -lt 2 -or $box.Height -lt 2) { return }
    [void][TrayMouse]::SetCursorPos([int]($box.X+$box.Width/2),[int]($box.Y+$box.Height/2))
    $down = if ($right) {8} else {2}
    $up = if ($right) {16} else {4}
    [TrayMouse]::mouse_event($down,0,0,0,[UIntPtr]::Zero)
    [TrayMouse]::mouse_event($up,0,0,0,[UIntPtr]::Zero)
}
function Get-QuitItem {
    foreach ($window in $root.FindAll($children,$any)) {
        if ($window.Current.ProcessId -ne $App.Id) { continue }
        foreach ($item in $window.FindAll($descendants,$menuCondition)) {
            if ($item.Current.IsEnabled -and -not $item.Current.IsOffscreen -and
                $item.Current.Name -match '(?i)(quit|exit).*Tribe\s*VPN') { return $item }
        }
    }
}
$shell = Find-ShellWindow 'Shell_TrayWnd'
if (-not $shell) { throw "No Explorer tray available in desktop session $($App.SessionId)." }
$visited = [Collections.Generic.List[string]]::new()
foreach ($class in 'Shell_TrayWnd','NotifyIconOverflowWindow') {
    for ($i=0; $i -lt 40; $i++) {
        $window = Find-ShellWindow $class
        if ($class -eq 'NotifyIconOverflowWindow' -and (-not $window -or $window.Current.IsOffscreen)) {
            $more = $shell.FindAll($descendants,$buttonCondition) |
                Where-Object { $_.Current.Name -match 'hidden icons|notification chevron' } | Select-Object -First 1
            if (-not $more) { break }
            Click-Element $more $false
            Start-Sleep -Milliseconds 350
            $window = Find-ShellWindow $class
        }
        if (-not $window) { break }
        $items = @($window.FindAll($descendants,$buttonCondition) | Where-Object { -not $_.Current.IsOffscreen })
        if ($i -ge $items.Count) { break }
        $visited.Add([string]$items[$i].Current.Name)
        Click-Element $items[$i] $true
        Start-Sleep -Milliseconds 350
        $quit = Get-QuitItem
        if ($quit) {
            Write-Host "Selecting real process-owned menu item '$($quit.Current.Name)', PID $($App.Id)"
            Invoke-QuitCommand $quit
            return
        }
        [Windows.Forms.SendKeys]::SendWait('{ESC}')
        Start-Sleep -Milliseconds 200
    }
}
Write-Host "Explorer did not expose a button for the application; visited: $($visited -join ', ')."
# On hosted Windows the taskbar can omit all notification buttons. Open this one process's real Qt tray
# context menu via the same context-menu notification that its platform plugin receives from Explorer.
# This exercises the installed menu/action but cannot prove visibility of the icon on a user's taskbar.
if (-not ('TribeTrayWindow' -as [type])) {
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class TribeTrayWindow {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr prev, string cls, string name);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    public static bool ShowContextMenu(int processId, int x, int y) {
        IntPtr h=IntPtr.Zero;
        while ((h=FindWindowEx(IntPtr.Zero,h,null,"QTrayIconMessageWindow"))!=IntPtr.Zero) {
            uint pid;
            GetWindowThreadProcessId(h,out pid);
            if (pid==(uint)processId) {
                return PostMessage(h,0x8000+101,(IntPtr)((x & 65535) | ((y & 65535)<<16)),(IntPtr)0x007B);
            }
        }
        return false;
    }
}
'@
}
$screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
$x = [int]($screen.Width/2)
$y = [int]($screen.Height/2)
if (-not [TribeTrayWindow]::ShowContextMenu($App.Id,$x,$y)) { throw "No Qt tray window for GUI PID $($App.Id)" }
$until = (Get-Date).AddSeconds(6)
do {
    Start-Sleep -Milliseconds 250
    $quit = Get-QuitItem
    if ($quit) {
        Write-Host "Qt tray context notification opened actual menu item '$($quit.Current.Name)', PID $($App.Id)"
        Invoke-QuitCommand $quit
        return
    }
} while ((Get-Date) -lt $until)
throw 'Hosted desktop did not expose a selectable Quit command from the tested GUI process.'
