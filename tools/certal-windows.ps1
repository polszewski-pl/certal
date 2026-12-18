# Select CPython for this Certal invocation only. No profile or machine settings change.
$ErrorActionPreference = 'Stop'
$previousPython = [Environment]::GetEnvironmentVariable('CERTAL_WINDOWS_PYTHON', 'Process')
$pythonPath = $previousPython
if ($null -eq $pythonPath) {
    $paths = @(
        "$env:ProgramFiles\Python314\python.exe"
        "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"
        if ($env:pythonLocation -match '^[A-Za-z]:[\\/]') { "$env:pythonLocation\python.exe" }
    )
    $pythonPath = $paths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (!$pythonPath) { throw 'Set CERTAL_WINDOWS_PYTHON to the absolute path of a trusted CPython 3.14 installation.' }
}
if ($pythonPath -notmatch '^[A-Za-z]:[\\/]' -or [IO.Path]::GetFileName($pythonPath) -ne 'python.exe') {
    throw 'Expected an absolute local path to python.exe.'
}
foreach ($file in $pythonPath, (Join-Path (Split-Path -Parent $pythonPath) 'python314.dll')) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName',$false) -cne 'Python Software Foundation') {
        throw 'Expected a valid Python Software Foundation signature.'
    }
}
try {
    $env:CERTAL_WINDOWS_PYTHON = $pythonPath
    & node.exe (Join-Path $PSScriptRoot '..\bin\certal.mjs') @args
    $result = $LASTEXITCODE
} finally {
    # Assigning $null through Env: removes a previously absent variable on both shells.
    $env:CERTAL_WINDOWS_PYTHON = $previousPython
}
exit $result
