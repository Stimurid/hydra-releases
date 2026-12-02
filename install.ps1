<#
  HYDRA: first install or manual update on any Windows computer, from the public repository Stimurid/hydra-releases.
  Works in Windows PowerShell 5.1 (no extra software). Packages are plain by default (owner 2026-12-02); an encrypted one
  (update.json "encrypted": true) asks for the owner's HYDRA build passphrase.

  Run (PowerShell):
    powershell -NoProfile -ExecutionPolicy Bypass -Command "iex ([Text.Encoding]::UTF8.GetString((New-Object Net.WebClient).DownloadData('https://raw.githubusercontent.com/Stimurid/hydra-releases/main/install.ps1')).TrimStart([char]0xFEFF))"
  or, after downloading this file:
    powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1 [-Dest <folder>] [-Version 0.3.156]

  What it does: downloads update.json and the package (no GitHub account needed), checks SHA-256, (encrypted only: asks for the
  passphrase, decrypts and checks it), unpacks into a temporary folder next to the destination and swaps the folders in one
  step. The previous version is kept as <Dest>.previous. Then it tells you what to click in chrome://extensions (once).
  The index of chats for «Смысл» (semantic_space\graph.local.json, update.json optionalAssets.graph) is a separate release asset and
  is installed by default (-NoGraph skips it); when the installed graph already has the published hash it is kept, not downloaded.
  A graph that cannot be downloaded or opened does not stop the install: HYDRA works without it and «Смысл» says so.
#>
param(
  # Not under %LOCALAPPDATA%: Chrome's File System Access blocks AppData, and HYDRA's self-update writes into its own folder.
  [string]$Dest = (Join-Path $env:USERPROFILE 'HYDRA\extension\chatgpt'),
  [string]$Version = '',
  [string]$Source = 'https://raw.githubusercontent.com/Stimurid/hydra-releases/main',
  [string]$PackageFile = '',
  [System.Security.SecureString]$Passphrase = $null,
  [switch]$NoGraph
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Security

function Get-Bytes([string]$url) { (New-Object Net.WebClient).DownloadData($url) }
function Read-U32BE([byte[]]$b, [int]$i) { ([uint32]$b[$i] -shl 24) -bor ([uint32]$b[$i + 1] -shl 16) -bor ([uint32]$b[$i + 2] -shl 8) -bor [uint32]$b[$i + 3] }
function Get-Sha256([byte[]]$b) { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLowerInvariant() }
# A downloaded blob (SHA-256 already checked) -> the HYDRAPKG1 container bytes: plain = gzip itself; encrypted = HYDRAENC1 around it.
# The passphrase is passed in (asked once at the top level): $script: scope differs between iex, -File and a script block.
function Open-HydraBlob([byte[]]$blob, [System.Security.SecureString]$Secret) {
  if ($blob.Length -gt 2 -and $blob[0] -eq 0x1f -and $blob[1] -eq 0x8b) {
    $gz = $blob   # plain package: the gzip container itself
  } else {
    $magic = [Text.Encoding]::ASCII.GetBytes("HYDRAENC1`n")
    for ($i = 0; $i -lt 10; $i++) { if ($blob[$i] -ne $magic[$i]) { throw 'Это не пакет HYDRA' } }
    $salt = $blob[10..25]; $iv = $blob[26..41]; $iter = [int](Read-U32BE $blob 42)
    if (-not $Secret) { throw 'нужен пароль сборки' }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try { $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    Write-Host 'Проверяю пароль (несколько секунд)...'
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes ([Text.Encoding]::UTF8.GetBytes($pass)), ([byte[]]$salt), $iter, ([Security.Cryptography.HashAlgorithmName]::SHA256)
    $k = $kdf.GetBytes(64); $pass = $null
    $aesKey = $k[0..31]; $macKey = $k[32..63]
    $bodyLen = $blob.Length - 32
    $hmac = New-Object Security.Cryptography.HMACSHA256 (,([byte[]]$macKey))
    $calc = $hmac.ComputeHash($blob, 0, $bodyLen)
    $diff = 0; for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($calc[$i] -bxor $blob[$bodyLen + $i]) }
    if ($diff -ne 0) { throw 'Неверный пароль (или пакет повреждён). Ничего не изменено.' }
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = [byte[]]$aesKey; $aes.IV = [byte[]]$iv
    $gz = $aes.CreateDecryptor().TransformFinalBlock($blob, 46, $bodyLen - 46)
  }
  $in = New-Object IO.MemoryStream (,$gz); $zs = New-Object IO.Compression.GZipStream $in, ([IO.Compression.CompressionMode]::Decompress)
  $ms = New-Object IO.MemoryStream; $zs.CopyTo($ms); $zs.Dispose(); $pkg = $ms.ToArray()
  $pm = [Text.Encoding]::ASCII.GetBytes("HYDRAPKG1`n")
  for ($i = 0; $i -lt 10; $i++) { if ($pkg[$i] -ne $pm[$i]) { throw 'Пакет повреждён (контейнер)' } }
  , $pkg
}
# Writes the files of a HYDRAPKG1 container under $dir; -Only limits it to the listed paths (anything else = refused). Returns the count.
function Expand-HydraPkg([byte[]]$pkg, [string]$dir, [string[]]$Only = $null) {
  $i = 10; $n = 0
  while ($i -lt $pkg.Length) {
    $pl = [int](Read-U32BE $pkg $i); $i += 4
    $rel = [Text.Encoding]::UTF8.GetString($pkg, $i, $pl); $i += $pl
    $dl = [int](Read-U32BE $pkg $i); $i += 4
    if ($rel -match '(^|/)\.\.(/|$)' -or $rel -match '^[/\\]' -or $rel -match ':') { throw "Недопустимый путь в пакете: $rel" }
    if ($Only -and $Only -notcontains $rel) { throw "Неожиданный файл в пакете: $rel" }
    $target = Join-Path $dir ($rel -replace '/', '\')
    New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
    $fs = [IO.File]::Create($target); $fs.Write($pkg, $i, $dl); $fs.Close(); $i += $dl; $n++
  }
  $n
}

Write-Host 'HYDRA: читаю список версий...'
if ($Source -match '^https?://') { $updText = [Text.Encoding]::UTF8.GetString((Get-Bytes ("$Source/update.json?t=" + [DateTime]::UtcNow.Ticks))) }
else { $updText = [IO.File]::ReadAllText((Join-Path $Source 'update.json'), [Text.Encoding]::UTF8) }
$upd = $updText | ConvertFrom-Json
if ($upd.schema -ne 'hydra.update.v1') { throw 'update.json: неизвестный формат' }
$want = if ($Version) { $Version } else { $upd.latest }
$entry = $upd.versions | Where-Object { $_.version -eq $want } | Select-Object -First 1
if (-not $entry) { throw "Версии $want нет в update.json" }

Write-Host ("HYDRA {0}: скачиваю пакет ({1:N1} МБ)..." -f $entry.version, ($entry.size / 1MB))
if ($PackageFile) { $blob = [IO.File]::ReadAllBytes($PackageFile) }
elseif ($Source -match '^https?://') { $blob = Get-Bytes $entry.url }
else { $blob = [IO.File]::ReadAllBytes((Join-Path $Source $entry.file)) }
$sha = Get-Sha256 $blob
if ($sha -ne $entry.sha256) { throw "SHA-256 не совпал: пакет повреждён или подменён ($sha)" }
Write-Host 'SHA-256 совпал.'

if (-not ($blob.Length -gt 2 -and $blob[0] -eq 0x1f -and $blob[1] -eq 0x8b) -and -not $Passphrase) {
  $Passphrase = Read-Host 'Пароль сборки HYDRA (его знает владелец)' -AsSecureString
}
$pkg = Open-HydraBlob $blob $Passphrase

$Dest = [IO.Path]::GetFullPath($Dest)
$parent = Split-Path $Dest -Parent
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$staging = Join-Path $parent ('.hydra-staging-' + $stamp)
New-Item -ItemType Directory -Path $staging | Out-Null
try {
  $n = Expand-HydraPkg $pkg $staging
  $man = [IO.File]::ReadAllText((Join-Path $staging 'manifest.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
  if ($man.version -ne $entry.version) { throw "manifest.json: версия $($man.version), ожидалась $($entry.version)" }
  if (-not $man.key) { throw 'manifest.json без key: ID расширения сменится, установка остановлена' }
  # The index of chats («Смысл»): optional, separate asset; kept from the installed copy when its hash is the published one.
  $graphNote = $null
  $ga = $upd.optionalAssets.graph
  if ($ga -and $NoGraph) { $graphNote = 'индекс чатов не ставился (-NoGraph)' }
  elseif ($ga) {
    $graphRel = 'semantic_space\graph.local.json'; $graphNew = Join-Path $staging $graphRel; $graphOld = Join-Path $Dest $graphRel
    try {
      if ((Test-Path -LiteralPath $graphOld) -and (Get-Sha256 ([IO.File]::ReadAllBytes($graphOld))) -eq $ga.hash) {
        New-Item -ItemType Directory -Force -Path (Split-Path $graphNew -Parent) | Out-Null
        Copy-Item -LiteralPath $graphOld -Destination $graphNew -Force
        $graphNote = 'индекс чатов не изменился, оставлен установленный'
      } else {
        Write-Host ("Скачиваю индекс чатов для «Смысл» ({0:N1} МБ)..." -f ($ga.size / 1MB))
        if ($Source -match '^https?://') { $gblob = Get-Bytes $ga.url } else { $gblob = [IO.File]::ReadAllBytes((Join-Path $Source $ga.file)) }
        if ((Get-Sha256 $gblob) -ne $ga.sha256) { throw 'SHA-256 индекса не совпал' }
        [void](Expand-HydraPkg (Open-HydraBlob $gblob $Passphrase) $staging @('semantic_space/graph.local.json'))
        if ((Get-Sha256 ([IO.File]::ReadAllBytes($graphNew))) -ne $ga.hash) { throw 'содержимое индекса не совпало с update.json' }
        $graphNote = ('индекс чатов установлен ({0:N1} МБ)' -f ((Get-Item -LiteralPath $graphNew).Length / 1MB))
      }
    } catch {
      if (Test-Path -LiteralPath $graphNew) { Remove-Item -LiteralPath $graphNew -Force -ErrorAction SilentlyContinue }
      $graphNote = 'индекс чатов НЕ установлен: ' + $_.Exception.Message + '. HYDRA работает без него; повторите установку позже.'
    }
  }
  $previous = $Dest + '.previous'
  if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force }
  if (Test-Path -LiteralPath $Dest) { Rename-Item -LiteralPath $Dest -NewName (Split-Path $previous -Leaf) }
  try { Rename-Item -LiteralPath $staging -NewName (Split-Path $Dest -Leaf) }
  catch { if (Test-Path -LiteralPath $previous) { Rename-Item -LiteralPath $previous -NewName (Split-Path $Dest -Leaf) }; throw }
} catch {
  if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
  throw
}
Write-Host ''
Write-Host ("Готово: HYDRA {0} ({1} файлов) в {2}" -f $entry.version, $n, $Dest)
if ($graphNote) { Write-Host ('«Смысл»: ' + $graphNote) }
Write-Host 'Если HYDRA ещё не загружена из этой папки (один раз):'
Write-Host '  1. Откройте chrome://extensions и включите «Режим разработчика» (справа вверху).'
Write-Host ('  2. «Загрузить распакованное» -> выберите папку ' + $Dest)
Write-Host '     Если HYDRA уже стоит из другой папки: НЕ нажимайте «Удалить» (сотрёт данные), просто загрузите поверх.'
Write-Host '  3. Обновите (F5) открытые вкладки ChatGPT.'
Write-Host 'Если HYDRA уже загружена из этой папки: chrome://extensions -> HYDRA -> «Обновить» (круглая стрелка).'
