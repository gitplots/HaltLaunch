# Helpers for tests of the downloaded programs (YARA-X, capa, Grype): small stand-in archives and
# a stand-in pinned list. Dot-source this file in BeforeAll. Nothing here downloads anything.

function global:New-TestZip {
    # A zip with the given files: @{ 'name/in/zip' = 'text' }.
    param([string]$Path, [System.Collections.IDictionary]$Files)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [System.IO.File]::Create($Path)
    $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $Files.Keys) {
            $writer = New-Object System.IO.StreamWriter($zip.CreateEntry([string]$name).Open())
            $writer.Write([string]$Files[$name])
            $writer.Dispose()
        }
    }
    finally { $zip.Dispose(); $stream.Dispose() }
}

function global:New-TestTarGz {
    # A small ustar archive. Entries: @{ Name; Text; Kind } with Kind '0' (file), '2' (link), '5' (folder).
    param([string]$Path, [object[]]$Entries)
    $ascii = [System.Text.Encoding]::ASCII
    $memory = New-Object System.IO.MemoryStream
    foreach ($entry in $Entries) {
        $data = $ascii.GetBytes([string]$entry.Text)
        $header = New-Object byte[] 512
        $put = { param($text, $at) $bytes = $ascii.GetBytes([string]$text); [Array]::Copy($bytes, 0, $header, $at, $bytes.Length) }
        & $put $entry.Name 0
        & $put '0000644' 100
        & $put '0000000' 108
        & $put '0000000' 116
        & $put ([Convert]::ToString($data.Length, 8).PadLeft(11, '0')) 124
        & $put '00000000000' 136
        $header[156] = [byte][char]$entry.Kind
        & $put 'ustar' 257
        & $put '00' 263
        for ($i = 148; $i -lt 156; $i++) { $header[$i] = 32 }
        $sum = 0
        foreach ($b in $header) { $sum += $b }
        & $put ([Convert]::ToString($sum, 8).PadLeft(6, '0')) 148
        $header[154] = 0
        $header[155] = 32
        $memory.Write($header, 0, 512)
        $memory.Write($data, 0, $data.Length)
        $pad = (512 - ($data.Length % 512)) % 512
        if ($pad) { $memory.Write((New-Object byte[] $pad), 0, $pad) }
    }
    $memory.Write((New-Object byte[] 1024), 0, 1024)
    $file = [System.IO.File]::Create($Path)
    $gzip = New-Object System.IO.Compression.GZipStream($file, [System.IO.Compression.CompressionMode]::Compress)
    $bytes = $memory.ToArray()
    $gzip.Write($bytes, 0, $bytes.Length)
    $gzip.Dispose()
    $file.Dispose()
}

function global:New-TestToolPin {
    # A stand-in for the pinned list with one tool (key yaraX, capa or grype) at version 9.8.7,
    # with the same release file for every kind of computer.
    param([string]$Key, [string]$File, [string]$Sha256)
    $one = [pscustomobject]@{ file = $File; mb = 1; sha256 = $Sha256 }
    $files = [pscustomobject]@{ 'Windows-amd64' = $one; 'Linux-amd64' = $one; 'Linux-arm64' = $one; 'MacOS-amd64' = $one; 'MacOS-arm64' = $one }
    $tool = [pscustomobject]@{
        version = '9.8.7'
        source  = 'test'
        release = [pscustomobject]@{ source = 'test'; url = 'https://github.com/o/r/releases/download/v{version}/{file}'; files = $files }
    }
    $pins = [pscustomobject]@{}
    $pins | Add-Member -NotePropertyName $Key -NotePropertyValue $tool
    $pins
}
