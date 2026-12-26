# See click-menu.sh.
$ErrorActionPreference = 'Stop'
$labels = @($args)
$picture = $null
if ($labels.Count -gt 1 -and $labels[0] -eq '--picture') {
  $picture = $labels[1]
  $labels = @($labels | Select-Object -Skip 2)
}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type -Namespace Native -Name User32 -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string kind, string title);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);
'@
$window = [Native.User32]::FindWindowW('warren-tray', 'warren')
if ($window -eq [IntPtr]::Zero) { throw 'warren has no icon here' }

# What the taskbar says after a right click on the icon, near the screen's corner.
$screen = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$at = (($screen.Bottom - 4) -shl 16) -bor ($screen.Right - 120)
[void][Native.User32]::PostMessageW($window, 0x8000, [IntPtr]$at, [IntPtr]0x7B)

$ui = [Windows.Automation.AutomationElement]
function Find($scope, $property, $value) {
  $condition = New-Object Windows.Automation.PropertyCondition $property, $value
  foreach ($try in 1..30) {
    $found = $ui::RootElement.FindAll($scope, $condition)
    if ($found.Count) { return $found }
    Start-Sleep -Milliseconds 100
  }
  throw "nothing on the screen is $value"
}
function Menus { Find 'Children' $ui::ClassNameProperty '#32768' }

$opened = 1
[void](Menus)
foreach ($n in 0..($labels.Count - 1)) {
  if (-not $labels.Count) { break }
  $items = foreach ($menu in Menus) {
    $menu.FindAll('Descendants', (New-Object Windows.Automation.PropertyCondition $ui::ControlTypeProperty, ([Windows.Automation.ControlType]::MenuItem)))
  }
  $item = $items | Where-Object { $_.Current.Name -eq $labels[$n] } | Select-Object -Last 1
  if (-not $item) { throw "no '$($labels[$n])' among: $(($items | ForEach-Object { $_.Current.Name }) -join ', ')" }
  if ($n -lt $labels.Count - 1 -or $picture) {
    $item.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
    Start-Sleep -Milliseconds 600
    $opened++
  } else {
    $item.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
  }
}
if ($picture) {
  Start-Sleep -Milliseconds 400
  $all = [Windows.Forms.Screen]::PrimaryScreen.Bounds
  $image = New-Object Drawing.Bitmap $all.Width, $all.Height
  [Drawing.Graphics]::FromImage($image).CopyFromScreen($all.Location, [Drawing.Point]::Empty, $all.Size)
  $image.Save($picture)
  foreach ($n in 1..$opened) { [Windows.Forms.SendKeys]::SendWait('{ESC}') }
}
