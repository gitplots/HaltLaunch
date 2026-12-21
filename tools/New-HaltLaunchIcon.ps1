#Requires -Version 5.1
<#
.SYNOPSIS
    Draws the HaltLaunch icon (a dark shield with a blue edge and a white tick) and saves
    it as app\Assets\haltlaunch.ico. The drawing is HaltLaunch's own; nothing is copied
    from another product.

.DESCRIPTION
    Only needed when the icon should change; the .ico file is kept in the project.

.EXAMPLE
    .\tools\New-HaltLaunchIcon.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $OutFile) {
    $OutFile = Join-Path -Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) -ChildPath 'app\Assets\haltlaunch.ico'
}
Add-Type -AssemblyName System.Drawing

function Get-ShieldPng {
    param([int]$Size)

    $bitmap = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.Clear([System.Drawing.Color]::Transparent)
        $u = $Size / 100.0   # the shape is drawn on a 100 x 100 grid

        $path = New-Object System.Drawing.Drawing2D.GraphicsPath
        $path.AddLine([single](50 * $u), [single](7 * $u), [single](87 * $u), [single](21 * $u))
        $path.AddBezier([single](87 * $u), [single](21 * $u), [single](87 * $u), [single](60 * $u), [single](72 * $u), [single](82 * $u), [single](50 * $u), [single](94 * $u))
        $path.AddBezier([single](50 * $u), [single](94 * $u), [single](28 * $u), [single](82 * $u), [single](13 * $u), [single](60 * $u), [single](13 * $u), [single](21 * $u))
        $path.CloseFigure()

        $fill = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml('#1C2430'))
        $edge = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml('#2563A8'), [single]([Math]::Max(1.0, 7 * $u)))
        $edge.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $graphics.FillPath($fill, $path)
        $graphics.DrawPath($edge, $path)

        $tick = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [single]([Math]::Max(1.5, 10 * $u)))
        $tick.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $tick.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $tick.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $points = @(
            (New-Object System.Drawing.PointF([single](31 * $u), [single](50 * $u)))
            (New-Object System.Drawing.PointF([single](45 * $u), [single](64 * $u)))
            (New-Object System.Drawing.PointF([single](70 * $u), [single](37 * $u)))
        )
        $graphics.DrawLines($tick, [System.Drawing.PointF[]]$points)

        $stream = New-Object System.IO.MemoryStream
        $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
        , $stream.ToArray()
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

$sizes = @(16, 24, 32, 48, 64, 256)
$images = @($sizes | ForEach-Object { , (Get-ShieldPng -Size $_) })

$out = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter($out)
$writer.Write([uint16]0)              # reserved
$writer.Write([uint16]1)              # 1 = icon
$writer.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $side = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }   # 0 means 256
    $writer.Write([byte]$side)
    $writer.Write([byte]$side)
    $writer.Write([byte]0)            # no palette
    $writer.Write([byte]0)            # reserved
    $writer.Write([uint16]1)          # planes
    $writer.Write([uint16]32)         # bits per pixel
    $writer.Write([uint32]$images[$i].Length)
    $writer.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($image in $images) { $writer.Write([byte[]]$image) }
$writer.Flush()

if ($PSCmdlet.ShouldProcess($OutFile, 'Write the icon file')) {
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force
    [System.IO.File]::WriteAllBytes($OutFile, $out.ToArray())
    Write-Output "Icon written: $OutFile ($($out.Length) bytes, sizes $($sizes -join ', '))"
}
