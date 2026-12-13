#------------------------------------------------------------------------------
# Wyrm — tools/qa/wyrmctl.ps1
# QA helper: drive a running Wyrm window with real mouse/keyboard input and take screenshots (Windows only).
# Used by RELEASE_TEST_PLAN.md. Coordinates are physical pixels relative to the top-left of the Wyrm main window.
#
#   .\wyrmctl.ps1 shot  [-text "x0,y0,x1,y1"] [-out file.png]   screenshot (whole window, or a crop)
#   .\wyrmctl.ps1 click  -x 850 -y 91                            left click   (also: dclick, rclick)
#   .\wyrmctl.ps1 scroll -x 900 -y 600 -text -360                wheel (negative = down)
#   .\wyrmctl.ps1 type   -text "http://127.0.0.1:8765/"          literal text
#   .\wyrmctl.ps1 key    -text "^a"                              SendKeys syntax: ^=Ctrl %=Alt +=Shift {ENTER} {ESC} {F1}
#   .\wyrmctl.ps1 focus                                          bring Wyrm to the front
#   .\wyrmctl.ps1 resize -text "x,y,width,height"                move/resize the main window
#   .\wyrmctl.ps1 info                                           print the window rectangle
# -proc picks the process (default "Wyrm"; use "python" when running from source with run.py).
#------------------------------------------------------------------------------
param([string]$cmd = "shot", [int]$x = 0, [int]$y = 0, [string]$text = "", [string]$out = "", [string]$proc = "Wyrm")
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class WyrmW {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(int f, int dx, int dy, int d, int e);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool r);
  public struct RECT { public int L, T, R, B; }
  public delegate bool EP(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EP f, IntPtr l);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  // The main window is the largest visible top-level window of the process (menus/popups are smaller).
  public static IntPtr Biggest(uint[] pids) {
    IntPtr best = IntPtr.Zero; long area = 0;
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (Array.IndexOf(pids, p) >= 0 && IsWindowVisible(h)) { RECT r; GetWindowRect(h, out r);
        long a = (long)(r.R - r.L) * (r.B - r.T); if (a > area) { area = a; best = h; } } return true; }, IntPtr.Zero);
    return best; }
}
"@
[WyrmW]::SetProcessDPIAware() | Out-Null
$pids = [uint32[]]@(Get-Process -Name $proc -ErrorAction Stop | ForEach-Object { [uint32]$_.Id })
$h = [WyrmW]::Biggest($pids)
if ($h -eq [IntPtr]::Zero) { throw "No visible '$proc' window found" }
$r = New-Object WyrmW+RECT; [WyrmW]::GetWindowRect($h, [ref]$r) | Out-Null
$ax = $r.L + $x; $ay = $r.T + $y
switch ($cmd) {
  "focus"  { [System.Windows.Forms.SendKeys]::SendWait("%"); [WyrmW]::ShowWindow($h, 9) | Out-Null
             [WyrmW]::SetForegroundWindow($h) | Out-Null; Start-Sleep -Milliseconds 300; "focused" }
  "info"   { "rect=$($r.L),$($r.T),$($r.R),$($r.B) size=$($r.R - $r.L)x$($r.B - $r.T)" }
  "shot"   {
    $ox = 0; $oy = 0; $w = $r.R - $r.L; $hh = $r.B - $r.T
    if ($text) { $a = $text.Split(',') | ForEach-Object { [int]$_ }; $ox = $a[0]; $oy = $a[1]; $w = $a[2] - $a[0]; $hh = $a[3] - $a[1] }
    $bmp = New-Object System.Drawing.Bitmap $w, $hh
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($r.L + $ox, $r.T + $oy, 0, 0, $bmp.Size)
    if (-not $out) { $out = Join-Path ([IO.Path]::GetTempPath()) "wyrm-shot.png" }
    $bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
    "saved $out size=${w}x${hh}"
  }
  "click"  { [WyrmW]::SetCursorPos($ax, $ay); [WyrmW]::mouse_event(2,0,0,0,0); [WyrmW]::mouse_event(4,0,0,0,0); "click $x,$y" }
  "dclick" { [WyrmW]::SetCursorPos($ax, $ay); 1..2 | ForEach-Object { [WyrmW]::mouse_event(2,0,0,0,0); [WyrmW]::mouse_event(4,0,0,0,0); Start-Sleep -Milliseconds 60 }; "dclick $x,$y" }
  "rclick" { [WyrmW]::SetCursorPos($ax, $ay); [WyrmW]::mouse_event(8,0,0,0,0); [WyrmW]::mouse_event(16,0,0,0,0); "rclick $x,$y" }
  "scroll" { [WyrmW]::SetCursorPos($ax, $ay); [WyrmW]::mouse_event(0x800,0,0,[int]$text,0); "scroll $text" }
  "resize" { $a = $text.Split(',') | ForEach-Object { [int]$_ }; [WyrmW]::MoveWindow($h, $a[0], $a[1], $a[2], $a[3], $true) | Out-Null; "resized $text" }
  "type"   { [System.Windows.Forms.SendKeys]::SendWait(($text -replace '([+^%~(){}\[\]])', '{$1}')); "typed" }
  "key"    { [System.Windows.Forms.SendKeys]::SendWait($text); "key $text" }
  default  { throw "Unknown command '$cmd'" }
}
