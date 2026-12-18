# SECURITY-PACK-1 (framework §12.10 point 11, "Transcript"; 2.1.142): every script a person runs writes a LOCAL log of what it
# did and prints where it is, so the change can be audited afterwards. ONE shared helper, no module: each published script
# loads it (Start-EpsInstall.ps1 carries it inline, byte for byte - a test keeps the two equal).
#  - The log: <local app data>/Entra Policy Suite/logs/<script>-<UTC time>-<process id>.log (EPS_LOG_DIR overrides the folder).
#  - What it holds: the script, the version, the time, who ran it on which machine, its parameters (any value whose name says
#    key, password, credential or token, any secure string or credential object: replaced by <hidden>), then every line the
#    script and the scripts it calls print (Write-Host, Write-Warning), each with its UTC time.
#  - Never a secret: the hidden values above are also cut from every printed line, and so is anything shaped like a
#    sign-in token.
#  - One log per run: a script another logged script calls writes into the caller's log. The capture lives only as long as
#    the script runs (the two commands it wraps are functions in the script's own scope), so nothing is left behind in the
#    console it was started from.
#  - A log that cannot be written never stops the script: one yellow line says so and the run goes on.
function Start-EpsScriptLog {
    param([Parameter(Mandatory)][string]$Name, [System.Collections.IDictionary]$Parameters = @{}, [switch]$Quiet)
    $shown = [ordered]@{}; $hide = [System.Collections.Generic.List[string]]::new()
    foreach ($k in @($Parameters.Keys | Sort-Object)) {
        $v = $Parameters[$k]
        $byName = "$k" -match '(?i)key|password|secret|credential|token|connectionstring'
        if ($byName -or ("$v" -match '(?i)(password|pwd|sharedaccesskey|accountkey|sig)=') -or $v -is [securestring] -or $v -is [pscredential]) {
            # 2.1.145: hidden in every later line as on the parameters line - each item of a string[]; a short value only when
            # its parameter's name says it is secret (a short value found by its shape alone would cut ordinary words); two values
            # that differ only in case are two values (the list and the replace below are both case-sensitive)
            $shown[$k] = '<hidden>'; foreach ($i in @($v)) { if ($i -is [string] -and $i.Length -and ($byName -or $i.Length -ge 6) -and -not $hide.Contains($i)) { $hide.Add($i) } }
        } elseif ($v -is [scriptblock]) { $shown[$k] = '<script block>' }
        elseif ($v -is [System.Management.Automation.SwitchParameter]) { $shown[$k] = [bool]$v }
        else { $shown[$k] = (@($v) | ForEach-Object { "$_" }) -join ', ' }
    }
    $parent = Get-Variable -Name EpsScriptLogFile -ValueOnly -ErrorAction SilentlyContinue
    if ($parent -and (Test-Path -LiteralPath $parent -PathType Leaf)) {
        # 2.1.145: the called script ADDS its hidden values to the caller's (read through the scopes) - in its own script scope, so
        # the caller's list is as before once it ends; never a list of its own only, that would show the caller's values meanwhile
        $ph = @(Get-Variable -Name EpsScriptLogHidden -ValueOnly -ErrorAction SilentlyContinue); $all = [System.Collections.Generic.List[string]]::new()
        foreach ($h in @(@($ph | ForEach-Object { $_ }) + @($hide))) { if ($h -and -not $all.Contains("$h")) { $all.Add("$h") } }
        $script:EpsScriptLogHidden = @($all)
        Add-EpsScriptLogLine -Text "== $Name started by the script above; parameters: $(($shown.Keys | ForEach-Object { "-$_ $($shown[$_])" }) -join ' ')"
        return $parent
    }
    $dir = if ("$env:EPS_LOG_DIR".Trim()) { "$env:EPS_LOG_DIR".Trim() } else {
        $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not $base) { $base = [IO.Path]::GetTempPath() }
        Join-Path (Join-Path $base 'Entra Policy Suite') 'logs' }
    $file = Join-Path $dir ('{0}-{1}-{2}.log' -f ($Name -replace '[^A-Za-z0-9_.-]', '_'), [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'), $PID)
    try {
        [void][IO.Directory]::CreateDirectory($dir)
        $ver = ''; $vf = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'   # the release root (engine/_shared or tools/setup -> ..\..)
        if (Test-Path -LiteralPath $vf -PathType Leaf) { $ver = ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $vf).ProviderPath)).Trim() }
        $who = "$([Environment]::UserName)"; if ([Environment]::UserDomainName) { $who = "$([Environment]::UserDomainName)\$who" }
        $head = @("Entra Policy Suite - $Name$(if ($ver) { " $ver" })", "Started (UTC): $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'))",
            "Run by: $who on $([Environment]::MachineName) (PowerShell $($PSVersionTable.PSVersion))",
            "Parameters: $(if ($shown.Count) { ($shown.Keys | ForEach-Object { "-$_ $($shown[$_])" }) -join ' ' } else { '(none)' })", '')
        [IO.File]::WriteAllLines($file, [string[]]$head, [Text.UTF8Encoding]::new($false))
    } catch {
        Microsoft.PowerShell.Utility\Write-Host "No local log of this run could be written ($((("$($_.Exception.Message)") -split "`n")[0])) - the run goes on." -ForegroundColor Yellow
        return ''
    }
    $script:EpsScriptLogFile = $file; $script:EpsScriptLogHidden = @($hide)
    # the two capture functions, in the calling script's own scope (gone when the script ends)
    ${function:script:Write-Host} = ${function:Write-EpsScriptLogHost}
    ${function:script:Write-Warning} = ${function:Write-EpsScriptLogWarning}
    if (-not $Quiet) { Microsoft.PowerShell.Utility\Write-Host "Log of this run: $file" }
    $file
}
function Add-EpsScriptLogLine {
    param([string]$Text)
    $f = Get-Variable -Name EpsScriptLogFile -ValueOnly -ErrorAction SilentlyContinue
    if (-not $f) { return }
    $t = "$Text"
    # review 2.1.142: Get-Variable -ValueOnly hands the list on as ONE object - taken into a variable first, so each hidden value is
    # replaced on its own (with several, "$h" was the whole list joined and nothing was hidden)
    $hl = Get-Variable -Name EpsScriptLogHidden -ValueOnly -ErrorAction SilentlyContinue
    # 2.1.145: the longest first - a short value inside a longer one would cut it and leave the rest readable. Each is replaced by a
    # character no text holds, and that one by <hidden> at the end, so a short value never matches inside the word <hidden>
    foreach ($h in @($hl | Where-Object { $_ } | Sort-Object { "$_".Length } -Descending)) { $t = $t.Replace("$h", "`0") }
    $t = $t.Replace("`0", '<hidden>')
    $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*', '<hidden>')
    try { [IO.File]::AppendAllText($f, "$([datetime]::UtcNow.ToString('HH:mm:ss')) $t$([Environment]::NewLine)", [Text.UTF8Encoding]::new($false)) } catch { }
}
function Write-EpsScriptLogHost {
    [CmdletBinding()]
    param([Parameter(Position = 0, ValueFromPipeline = $true, ValueFromRemainingArguments = $true)][object]$Object, [switch]$NoNewline, [object]$Separator,
        [System.ConsoleColor]$ForegroundColor, [System.ConsoleColor]$BackgroundColor)
    process {
        Add-EpsScriptLogLine -Text ((@($Object) | ForEach-Object { "$_" }) -join $(if ($null -ne $Separator) { "$Separator" } else { ' ' }))
        Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
    }
}
function Write-EpsScriptLogWarning {
    [CmdletBinding()]
    param([Parameter(Position = 0, ValueFromPipeline = $true, Mandatory = $true)][AllowEmptyString()][string]$Message)
    process {
        Add-EpsScriptLogLine -Text "WARNING: $Message"
        Microsoft.PowerShell.Utility\Write-Warning @PSBoundParameters
    }
}
