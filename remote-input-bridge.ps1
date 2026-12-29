$ErrorActionPreference = 'Stop'
$source = @'
using System;
using System.Runtime.InteropServices;
public static class NexTalkNativeInput {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
}
'@
Add-Type -TypeDefinition $source
[void][NexTalkNativeInput]::SetProcessDPIAware()
Write-Output 'NEX_READY'

while ($line = [Console]::ReadLine()) {
  try {
    $item = ConvertFrom-Json -InputObject $line
    switch ($item.type) {
      'move' {
        $width = [NexTalkNativeInput]::GetSystemMetrics(0)
        $height = [NexTalkNativeInput]::GetSystemMetrics(1)
        if ($width -gt 0 -and $height -gt 0) {
          $x = [Math]::Max(0, [Math]::Min($width - 1, [int]([double]$item.x * ($width - 1))))
          $y = [Math]::Max(0, [Math]::Min($height - 1, [int]([double]$item.y * ($height - 1))))
          [void][NexTalkNativeInput]::SetCursorPos($x, $y)
        }
      }
      'button' {
        $flag = switch ("$($item.button):$($item.action)") {
          'left:down' { 0x0002 } 'left:up' { 0x0004 }
          'right:down' { 0x0008 } 'right:up' { 0x0010 }
          'middle:down' { 0x0020 } 'middle:up' { 0x0040 }
          default { 0 }
        }
        if ($flag) { [NexTalkNativeInput]::mouse_event([uint32]$flag, 0, 0, 0, [UIntPtr]::Zero) }
      }
      'wheel' {
        $wheel = [int](-[double]$item.deltaY)
        $wheelData = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$wheel), 0)
        [NexTalkNativeInput]::mouse_event(0x0800, 0, 0, $wheelData, [UIntPtr]::Zero)
      }
      'key' {
        $flags = if ($item.action -eq 'up') { 0x0002 } else { 0 }
        [NexTalkNativeInput]::keybd_event([byte]$item.vk, 0, [uint32]$flags, [UIntPtr]::Zero)
      }
      'release' {
        foreach ($key in 1..255) { [NexTalkNativeInput]::keybd_event([byte]$key, 0, 0x0002, [UIntPtr]::Zero) }
        foreach ($flag in @(0x0004, 0x0010, 0x0040)) { [NexTalkNativeInput]::mouse_event([uint32]$flag, 0, 0, 0, [UIntPtr]::Zero) }
      }
    }
  } catch {
    [Console]::Error.WriteLine($_.Exception.Message)
  }
}
