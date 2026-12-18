# All calls run in one disposable PowerShell process. A separate shell per
# invocation would hide the difference between a missing and an empty variable.
param([Parameter(Mandatory)][string]$Wrapper)
$ErrorActionPreference = 'Stop'
$python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
function Assert-Restored {
    $actual = [Environment]::GetEnvironmentVariable('CERTAL_WINDOWS_PYTHON', 'Process')
    if (![object]::Equals($expected, $actual)) {
        throw "Wrapper changed the $case setting"
    }
}

foreach ($case in 'absent', 'configured') {
    $expected = if ($case -eq 'configured') { $python } else { $null }
    $env:CERTAL_WINDOWS_PYTHON = $expected
    Assert-Restored
    foreach ($attempt in 1,2) {
        $output = & $Wrapper status
        if ($LASTEXITCODE -ne 0 -or !($output -match '^task\s+ACTIVE\s*$')) {
            throw "Unexpected status on attempt $attempt"
        }
        Assert-Restored
        "$case" + ":$attempt"
    }

    # Make the real Node command unavailable after Python has been selected.
    $searchPath = $env:PATH
    try {
        $env:PATH = Split-Path -Parent $python
        $null = & $Wrapper status
        throw 'Expected a missing Node command'
    } catch [System.Management.Automation.CommandNotFoundException] {
        if ($_.Exception.CommandName -ne 'node.exe') { throw }
    } finally {
        $env:PATH = $searchPath
    }
    Assert-Restored
    "$case" + ':exception'
}
