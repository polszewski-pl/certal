$ErrorActionPreference = 'Stop'
$base = Get-ChildItem -LiteralPath "$env:RUNNER_TOOL_CACHE/Python" -Directory |
    Where-Object { $_.Name -match '^3\.14\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if (!$base) { throw 'CPython 3.14 is required' }
$dir = Join-Path $base.FullName 'x64'
foreach ($name in 'python.exe', 'python314.dll') {
    $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $dir $name)
    if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Python Software Foundation') {
        throw "Untrusted runner CPython file $name"
    }
}
"CERTAL_WINDOWS_PYTHON=$dir\python.exe" >> $env:GITHUB_ENV
"pythonLocation=$dir" >> $env:GITHUB_ENV
$dir >> $env:GITHUB_PATH
