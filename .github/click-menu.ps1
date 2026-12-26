# See click-menu.sh.
$ErrorActionPreference = 'Stop'
$labels = @($args)
$picture = ''
if ($labels.Count -gt 1 -and $labels[0] -eq '--picture') {
  $picture = $labels[1]
  $labels = @($labels | Select-Object -Skip 2)
}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Tray {
  delegate bool Each(IntPtr window, IntPtr data);
  [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowW(string kind, string title);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr data);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, StringBuilder name, int size);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, IntPtr process);
  [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr menu);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetMenuStringW(IntPtr menu, uint item, StringBuilder text, int size, uint how);
  [DllImport("user32.dll")] static extern bool GetMenuItemRect(IntPtr window, IntPtr menu, uint item, out Rect rect);
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] static extern void mouse_event(uint what, uint x, uint y, uint data, IntPtr extra);

  static IntPtr Icon() {
    IntPtr window = FindWindowW("warren-tray", null);
    if (window == IntPtr.Zero) throw new Exception("warren has no icon here");
    return window;
  }

  // Its open menus, the one on top first.
  static List<IntPtr> Menus() {
    uint thread = GetWindowThreadProcessId(Icon(), IntPtr.Zero);
    List<IntPtr> menus = new List<IntPtr>();
    EnumWindows(delegate(IntPtr window, IntPtr data) {
      StringBuilder name = new StringBuilder(64);
      GetClassNameW(window, name, 64);
      if (name.ToString() == "#32768" && IsWindowVisible(window) && GetWindowThreadProcessId(window, IntPtr.Zero) == thread) menus.Add(window);
      return true;
    }, IntPtr.Zero);
    return menus;
  }

  static void Until(int count) {
    for (int n = 0; n < 50 && Menus().Count != count; n++) Thread.Sleep(50);
    if (Menus().Count != count) throw new Exception(Menus().Count + " menus are open instead of " + count);
  }

  public static void Exists() { Icon(); }

  public static void Close() {
    const uint CancelMode = 0x1F;
    PostMessageW(Icon(), CancelMode, IntPtr.Zero, IntPtr.Zero);
    Until(0);
  }

  // What the taskbar says after a right click on the icon.
  public static void Open(int x, int y) {
    PostMessageW(Icon(), 0x8000, (IntPtr)((y << 16) | x), (IntPtr)0x7B);
    Until(1);
  }

  public static void Click(string label, bool opens) {
    const uint GetMenu = 0x1E1, ByPosition = 0x400;
    List<IntPtr> menus = Menus();
    IntPtr menu = SendMessageW(menus[0], GetMenu, IntPtr.Zero, IntPtr.Zero);
    List<string> labels = new List<string>();
    for (uint n = 0; n < GetMenuItemCount(menu); n++) {
      StringBuilder text = new StringBuilder(256);
      GetMenuStringW(menu, n, text, 256, ByPosition);
      labels.Add(text.ToString());
      if (text.ToString() != label) continue;
      Rect at;
      GetMenuItemRect(menus[0], menu, n, out at);
      SetCursorPos((at.Left + at.Right) / 2, (at.Top + at.Bottom) / 2);
      Thread.Sleep(150);
      mouse_event(2, 0, 0, 0, IntPtr.Zero);
      Thread.Sleep(50);
      mouse_event(4, 0, 0, 0, IntPtr.Zero);
      Until(opens ? menus.Count + 1 : 0);
      return;
    }
    throw new Exception("no '" + label + "' among: " + string.Join(", ", labels.ToArray()));
  }
}
'@
if (-not $labels.Count -and -not $picture) { [Tray]::Exists(); exit }

[Tray]::Close()
$screen = [Windows.Forms.Screen]::PrimaryScreen
[Tray]::Open($screen.WorkingArea.Right - 120, $screen.WorkingArea.Bottom - 4)
for ($n = 1; $n -le $labels.Count; $n++) {
  [Tray]::Click($labels[$n - 1], ($n -lt $labels.Count -or $picture -ne ''))
}
if ($picture) {
  Start-Sleep -Milliseconds 500
  $all = $screen.Bounds
  $image = New-Object Drawing.Bitmap $all.Width, $all.Height
  [Drawing.Graphics]::FromImage($image).CopyFromScreen($all.Location, [Drawing.Point]::Empty, $all.Size)
  $image.Save((Join-Path (Get-Location) $picture))
  [Tray]::Close()
}
