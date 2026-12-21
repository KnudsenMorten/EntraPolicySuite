# EntraPolicySuite -- the settings catalog (framework §12.9 SETTING-INFO-1, DESIGN §5.8): every setting the product reads,
# its type and limits, who may change it, and the "More info" text. ONE source: the web app renders the Settings page
# from it, every save is validated against it here, and tests/Test-EpsSettings.ps1 fails when the code reads a setting
# the catalog does not have or an entry misses an info field.
#
# A save is one transaction: the value (eps.Setting) and its journal row (eps.ConfigChange, CONFIG-1 - the history and
# undo) together, with the value the person saw checked first, so two people saving at once cannot overwrite each other
# unseen. Undo = saving the earlier value again (a new journal row, never a rewrite of history).

Set-StrictMode -Off

$script:EpsSettingsCatalog = $null
$script:EpsSettingInfoFields = 'what', 'enabled', 'disabled', 'risk', 'requires', 'recommended', 'docUrl'
$script:EpsSettingTypes = 'boolean', 'enum', 'int', 'number', 'text', 'timezone', 'list'
$script:EpsSettingConfirmWhen = 'on', 'off', 'value', 'widen', 'narrow', 'raise', 'change'

# 2.1.159 SECURITY-LANE-1 (owner 2026-12-19: "Yes, security releases install anyway"): every text about it follows the ONE constant
# $script:EpsSecurityLaneLive (EPS-Updater.ps1) and is read from engine/settings/security-lane-texts.json only while that is on
$script:EpsSecurityLaneRead = $null
function Get-EpsSecurityLaneLive {
    # Is it on in this code? The engine's jobs have the constant; the web app and the documentation tools do not load EPS-Updater.ps1, so they
    # read its one line. Not found = off. -FromFile: always the line (the documentation tool)
    param([string]$Path = (Join-Path $PSScriptRoot 'EPS-Updater.ps1'), [switch]$FromFile)
    if (-not $FromFile) { $v = Get-Variable -Name EpsSecurityLaneLive -Scope Script -ValueOnly -ErrorAction SilentlyContinue; if ($null -ne $v) { return ($v -is [bool] -and $v) } }
    if (-not $script:EpsSecurityLaneRead -or $script:EpsSecurityLaneRead.Path -cne $Path -or $FromFile) {
        $on = try { [regex]::IsMatch([IO.File]::ReadAllText([IO.Path]::GetFullPath($Path)), '(?m)^\$script:EpsSecurityLaneLive\s=\s\$true\b') } catch { $false }
        $script:EpsSecurityLaneRead = @{ Path = $Path; On = $on }
    }
    $script:EpsSecurityLaneRead.On
}
function Get-EpsSecurityLaneTexts {
    # The texts while it is on; $null while it is off (or when they cannot be read: the texts of before are then shown)
    param([string]$Path = (Join-Path (Split-Path -Parent $PSScriptRoot) 'settings/security-lane-texts.json'))
    if (-not (Get-EpsSecurityLaneLive)) { return $null }
    try { [IO.File]::ReadAllText([IO.Path]::GetFullPath($Path)) | ConvertFrom-Json } catch { $null }
}
function Set-EpsSecurityLaneCatalogTexts {
    # Lays the texts over a settings catalog as read (a sentence beside the switch and its More info). Off = the catalog as it is
    param([AllowNull()]$Catalog)
    $t = Get-EpsSecurityLaneTexts; if (-not $t -or -not $Catalog) { return }
    foreach ($p in $t.settings.PSObject.Properties) {
        $s = @($Catalog.settings | Where-Object { $_.key -ceq $p.Name })[0]; if (-not $s) { continue }
        if ("$($p.Value.note)") { $s | Add-Member -NotePropertyName note -NotePropertyValue "$($p.Value.note)" -Force }
        foreach ($i in $p.Value.info.PSObject.Properties) { $s.info | Add-Member -NotePropertyName $i.Name -NotePropertyValue "$($i.Value)" -Force }
    }
}
function Get-EpsUpdateJobNote {
    # PURE given the texts. The sentence under the Update job on the Jobs page: what an off switch means for security updates. '' = nothing is
    # off, or it is not active. The full stops come first: they are the ones that stop security updates too
    param([bool]$JobsOn = $true, [bool]$JobOn = $true, [bool]$UpdatesOn = $true, $Texts = (Get-EpsSecurityLaneTexts))
    if (-not $Texts) { return '' }
    if (-not $JobsOn) { "$($Texts.jobs.allJobsOff)" } elseif (-not $JobOn) { "$($Texts.jobs.updateJobOff)" } elseif (-not $UpdatesOn) { "$($Texts.jobs.updatesOff)" } else { '' }
}

function Get-EpsSettingsCatalog {
    param([string]$Path = (Join-Path (Split-Path -Parent $PSScriptRoot) 'settings\catalog.json'), [switch]$Reload)
    if ($Reload -or -not $script:EpsSettingsCatalog -or $script:EpsSettingsCatalog.Path -ne $Path) {
        $readSettings = {
            $c = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            Set-EpsSecurityLaneCatalogTexts -Catalog $c
            $byKey = @{}; foreach ($s in @($c.settings)) { $byKey[$s.key] = $s }
            @{ Path = $Path; Catalog = $c; ByKey = $byKey }
        }
        # 2.1.150: in the web app ONE copy for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead)
        $script:EpsSettingsCatalog = if (-not $Reload -and $global:EpsWebShared -is [System.Collections.IDictionary]) { Get-EpsSharedRead -SharedKey 'settings.catalog' -SharedStamp $Path -SharedBuild $readSettings } else { & $readSettings }
    }
    $script:EpsSettingsCatalog
}

function Get-EpsSettingEntry { param([string]$Key) (Get-EpsSettingsCatalog).ByKey[$Key] }

function Test-EpsSettingsCatalog {
    # every problem in the catalog, as text; none = the catalog is complete
    param($Catalog = (Get-EpsSettingsCatalog).Catalog)
    $groups = @($Catalog.groups | ForEach-Object id)
    $seen = @{}
    foreach ($s in @($Catalog.settings)) {
        $k = "$($s.key)"
        if ($k -notmatch '^[A-Z][A-Za-z]+(\.[A-Z][A-Za-z]+)+$') { "'$k': not a setting key (Feature.Name)"; continue }
        if ($seen[$k]) { "'$k': listed twice" }; $seen[$k] = 1
        if (-not $s.label) { "${k}: no label" }
        if ($groups -notcontains $s.group) { "${k}: group '$($s.group)' is not in the groups list" }
        # 2.1.148: the tagging limits and the one brake stand under Guards, whatever their key starts with
        if ($k.Split('.')[0] -ne $s.group -and -not ($s.group -eq 'Guard' -and $k -match '^(User|Device)Tagging\.Guard\.|^Targeting\.Membership\.Freeze$')) { "${k}: the group is not the key's feature ($($s.group))" }
        if ($script:EpsSettingTypes -notcontains $s.type) { "${k}: type '$($s.type)' is unknown" }
        if ($s.role -notin 'Admin', 'SuperAdmin') { "${k}: role must be Admin or SuperAdmin" }
        # 2.1.145: docUrl is the in-app "Read more on invardia.com" link - present only for a key the public catalog publishes
        # (tools/docs/Export-EpsPublicPack.ps1 refuses a left-out key with one, and a published key without one)
        foreach ($f in $script:EpsSettingInfoFields) { if ($f -ne 'docUrl' -and -not "$($s.info.$f)".Trim()) { "${k}: info.$f is missing" } }
        if ($s.info.docUrl -and $s.info.docUrl -ne "$($Catalog.docBase)$k/") { "${k}: info.docUrl must be $($Catalog.docBase)$k/" }
        if ($null -eq $s.default) { "${k}: no default" }
        elseif ($s.editable -ne $false) { $d = ConvertTo-EpsSettingValue -Entry $s -Value $s.default; if (-not $d.Ok) { "${k}: the default is not valid ($($d.Error))" } }
        if ($s.type -eq 'enum' -and @($s.values).Count -lt 2) { "${k}: an enum needs at least two values" }
        # 2.1.141 SETTING-OFF-BAR-1: "offBar": true marks a switch the "Switched off" bar names when it is off - a boolean that is on by default
        if ($null -ne $s.offBar -and ($s.offBar -isnot [bool] -or ($s.offBar -and ($s.type -ne 'boolean' -or "$($s.default)" -ne 'true')))) { "${k}: offBar is only for a boolean switch that is on by default (true)" }
        if ($s.editable -eq $false -and -not $s.setBy) { "${k}: not editable, but no setBy says where it is set" }
        foreach ($c in @($s.confirm)) {
            if (-not $c) { continue }
            if ($script:EpsSettingConfirmWhen -notcontains $c.when) { "${k}: confirm.when '$($c.when)' is unknown" }
            if (-not $c.title -or -not $c.body) { "${k}: a confirmation needs a title and a body" }
            if ($c.when -eq 'value' -and @($s.values) -notcontains $c.value) { "${k}: confirm value '$($c.value)' is not one of the values" }
            if ($c.when -in 'on', 'off' -and $s.type -ne 'boolean') { "${k}: confirm '$($c.when)' is for a boolean" }
            if ($c.when -in 'widen', 'narrow' -and $s.type -ne 'list') { "${k}: confirm '$($c.when)' is for a list" }
            if ($c.when -eq 'raise' -and $s.type -notin 'int', 'number') { "${k}: confirm 'raise' is for a number" }
        }
        foreach ($d in @($s.dependsOn)) { if ($d -and -not ($Catalog.settings | Where-Object key -eq $d)) { "${k}: dependsOn '$d' is not in the catalog" } }
        if ($s.dependsOnByValue) {
            foreach ($p in $s.dependsOnByValue.PSObject.Properties) {
                if (@($s.values) -notcontains $p.Name) { "${k}: dependsOnByValue '$($p.Name)' is not one of the values" }
                foreach ($d in @($p.Value)) { if ($d -and -not ($Catalog.settings | Where-Object key -eq $d)) { "${k}: dependsOnByValue '$d' is not in the catalog" } }
            }
        }
    }
}

function ConvertTo-EpsSettingValue {
    # validate + normalise one value for its entry: @{ Ok; Value (the stored text); Error }
    param([Parameter(Mandatory)]$Entry, $Value)
    $bad = { param($t) @{ Ok = $false; Value = $null; Error = $t } }
    $good = { param($v) @{ Ok = $true; Value = $v; Error = $null } }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Entry.type -ne 'list' -and ($Value -is [array] -or $Value -is [Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject])) { return & $bad 'a single value is expected' }
    # ConvertFrom-Json made an ISO-looking text a DateTime: give the text back (round-trip form)
    if ($Value -is [datetime]) { $Value = $Value.ToString('o', $inv) }
    $s = if ($null -eq $Value) { '' } else { "$Value" }
    if ($Entry.type -ne 'list' -and $s -match '[\u0000-\u001f\u007f]') { return & $bad 'control characters are not allowed' }
    switch ($Entry.type) {
        'boolean' { if ($Value -is [bool]) { return & $good $(if ($Value) { 'true' } else { 'false' }) }
                    if ($s -in 'true', 'false') { return & $good $s.ToLowerInvariant() }; return & $bad 'true or false' }
        'enum'    { $m = @($Entry.values | Where-Object { $_ -eq $s }); if ($m.Count) { return & $good "$($m[0])" }; return & $bad "one of: $(@($Entry.values) -join ', ')" }
        'int'     { $n = [long]0; if (-not [long]::TryParse($s.Trim(), [Globalization.NumberStyles]::Integer, $inv, [ref]$n)) { return & $bad 'a whole number' }
                    if (($null -ne $Entry.min -and $n -lt $Entry.min) -or ($null -ne $Entry.max -and $n -gt $Entry.max)) { return & $bad "from $($Entry.min) to $($Entry.max)" }
                    return & $good $n.ToString($inv) }
        'number'  { $n = [double]0; if (-not [double]::TryParse($s.Trim(), [Globalization.NumberStyles]::Float, $inv, [ref]$n) -or [double]::IsNaN($n) -or [double]::IsInfinity($n)) { return & $bad 'a number (with . as the decimal point)' }
                    if (($null -ne $Entry.min -and $n -lt $Entry.min) -or ($null -ne $Entry.max -and $n -gt $Entry.max)) { return & $bad "from $($Entry.min) to $($Entry.max)" }
                    return & $good $n.ToString('R', $inv) }
        'text'    { $t = $s.Trim(); if ($Entry.maxLength -and $t.Length -gt $Entry.maxLength) { return & $bad "at most $($Entry.maxLength) characters" }
                    if ($Entry.pattern -and $t -and $t -notmatch $Entry.pattern) { return & $bad 'not in the expected format' }
                    return & $good $t }
        'timezone' { $t = $s.Trim(); if (-not $t -or $t.Length -gt 64) { return & $bad 'a time zone id' }
                     try { [void][TimeZoneInfo]::FindSystemTimeZoneById($t); return & $good $t } catch { return & $bad "'$t' is not a time zone this server knows (e.g. Europe/Copenhagen or UTC)" } }
        'list'    {
            $items = if ($null -eq $Value) { @() } elseif ($Value -is [string]) {
                if (-not $Value.Trim()) { @() } else { try { @($Value | ConvertFrom-Json -NoEnumerate) } catch { return & $bad 'a list (JSON array of text)' } }
            } else { @($Value) }
            if ($items.Count -eq 1 -and $items[0] -is [array]) { $items = @($items[0]) }
            $out = [System.Collections.Generic.List[string]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($i in $items) {
                if ($null -ne $i -and $i -isnot [string] -and $i -isnot [ValueType]) { return & $bad 'each item is a piece of text' }
                $t = "$i".Trim(); if (-not $t) { continue }
                if ($t -match '[\u0000-\u001f\u007f]') { return & $bad 'control characters are not allowed' }
                if ($Entry.itemMaxLength -and $t.Length -gt $Entry.itemMaxLength) { return & $bad "'$t' is longer than $($Entry.itemMaxLength) characters" }
                if ($Entry.itemPattern -and $t -notmatch $Entry.itemPattern) { return & $bad "'$t' is not $(if ($Entry.itemHint) { $Entry.itemHint } else { 'in the expected format' })" }
                if ($seen.Add($t)) { $out.Add($t) }
            }
            if ($Entry.maxItems -and $out.Count -gt $Entry.maxItems) { return & $bad "at most $($Entry.maxItems) items" }
            return & $good (ConvertTo-Json -InputObject @($out) -Compress) }
    }
    & $bad "unknown type '$($Entry.type)'"
}

function Set-EpsSettingsViewWords {
    <# PURE. 2.1.147 (owner 2026-12-17: "i have set eps-assigned but why do we have another group targetting methd"): CA.GroupType is the ONE
       choice of who fills the groups. The older scripts' CA.GroupTargetingMethod is never a second one: its row is hidden (still in the
       answer, its value untouched); only a Manual_* value changes anything (Get-EpsGroupMethodFor), so only that is said - as a
       sentence under the choice. And the names behind the chosen template numbers, so the page never shows bare numbers. #>
    param([object[]]$Rows = @())
    $of = { param($k) @($Rows | Where-Object { $_ -and $_.key -eq $k })[0] }
    $m = & $of 'CA.GroupTargetingMethod'; $g = & $of 'CA.GroupType'
    if ($m) {
        $m.hidden = $true; $m.shownWith = 'CA.GroupType'
        $v = if (Get-Command ConvertTo-EpsCaTargetingMethod -ErrorAction SilentlyContinue) { ConvertTo-EpsCaTargetingMethod "$($m.value)" } else { "$($m.value)" }
        if ($g -and $v -like 'Manual_*') { $g.note = "Your groups are filled by hand: one set per $(if ($v -eq 'Manual_Assignment_Simple') { 'user type' } else { 'policy' })." }
    }
    # the overwrite limits of tagging: while Entra Policy Suite fills the groups a run over them only warns (Get-EpsTagOverwriteHold)
    $fg = & $of 'Targeting.Membership.EpsFillsGroups'; $fills = $fg -and "$(if ($fg.isSet) { $fg.value } else { $fg.default })".Trim() -eq 'true'
    foreach ($x in $Rows) { if ($x -and $x.limit -and $x.limit.kind -eq 'overwrites') { $x.warnOnly = [bool]$fills } }
    $t = & $of 'CA.ManagedTemplates'
    if ($t -and "$($t.value)".Trim() -and (Get-Command Get-EpsCaTemplateCatalog -ErrorAction SilentlyContinue)) {
        $n = [ordered]@{}
        try { $by = (Get-EpsCaTemplateCatalog).ById; foreach ($id in @("$($t.value)" | ConvertFrom-Json)) { if ($by["$id"]) { $n["$id"] = "$($by["$id"].name)" } } } catch { }
        $t.pickNames = $n
    }
}

function Get-EpsSettingGetStartedSteps {
    <# PURE. key -> @{ step; title } for every setting a Get Started step sets (the steps' own lists, EPS-Wizard.ps1 $script:EpsWizardSteps; the GetStarted.*
       answers by their step). Without the steps loaded: the GetStarted.* keys and the tagging modes by their known steps. #>
    $m = @{}
    $steps = Get-Variable -Name EpsWizardSteps -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    foreach ($st in @($steps)) { foreach ($k in @(@($st.settings) + @($st.later) | Where-Object { $_ })) { if (-not $m.ContainsKey("$k")) { $m["$k"] = @{ step = "$($st.key)"; title = "$($st.title)" } } } }
    if (-not $m.Count) { foreach ($k in 'UserTagging.Mode', 'DeviceTagging.Mode') { $m[$k] = @{ step = 'tagmode'; title = 'Tagging mode' } } }
    if (-not $m.ContainsKey('Names.Chosen')) { $m['Names.Chosen'] = @{ step = 'names'; title = 'Names' } }
    $m
}

function Get-EpsSettingNote {
    # PURE. 2.1.160: the sentence beside a switch. The support link's last sentence ("still asks for updates") is left out where updates are off too
    param([string]$Key, [string]$Note, [bool]$UpdatesOff)
    if (-not $Note) { return $null }
    if ($Key -eq 'Uplink.Enabled' -and $UpdatesOff) { return ($Note -replace '\s*The installation still asks for updates\.$', '') }
    $Note
}
function Get-EpsSettingsView {
    # the Settings page: every catalog entry with its current value, plus any stored setting the catalog does not know
    # (shown read-only, so nothing is hidden)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $cat = Get-EpsSettingsCatalog
    $stored = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value, UpdatedAtUtc, UpdatedBy FROM eps.Setting')) { $stored[$r.Name] = $r }
    $at = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") } }
    # EPS PRO: a Pro feature's settings (proFeature) are listed only when the licence enables that feature
    $proOn = @{}
    $gsStep = Get-EpsSettingGetStartedSteps
    $updOff = "$(if ($stored['Update.Enabled']) { $stored['Update.Enabled'].Value })".Trim() -eq 'false'
    $rows = foreach ($s in @($cat.Catalog.settings)) {
        if ($s.proFeature) {
            if (-not $proOn.ContainsKey("$($s.proFeature)")) { $proOn["$($s.proFeature)"] = [bool]((Get-Command Test-EpsProFeature -ErrorAction SilentlyContinue) -and (Test-EpsProFeature -ConnectionString $ConnectionString -Feature "$($s.proFeature)").Enabled -eq $true) }
            if (-not $proOn["$($s.proFeature)"]) { continue }
        }
        $r = $stored[$s.key]
        # 2.1.103 review A: a default that writes in the tenant is the install-aware one where nothing is stored (Get-EpsInstallAwareDefault)
        $dflt = $s.default; if (-not $r -and (Get-Command Get-EpsInstallAwareDefault -ErrorAction SilentlyContinue)) { $ia = Get-EpsInstallAwareDefault -ConnectionString $ConnectionString -Name $s.key -Stored $stored; if ($null -ne $ia) { $dflt = $ia } }
        [ordered]@{ key = $s.key; group = $s.group; label = $s.label; type = $s.type; values = $s.values; valueLabels = $s.valueLabels; min = $s.min; max = $s.max; maxLength = $s.maxLength
            maxItems = $s.maxItems; itemHint = $s.itemHint; default = $dflt; role = $s.role; editable = ($s.editable -ne $false); setBy = $s.setBy; pick = $s.pick
            note = $(Get-EpsSettingNote -Key $s.key -Note "$($s.note)" -UpdatesOff $updOff); limit = $s.limit; limitLabel = $s.limitLabel; hidden = $false; shownWith = $null; pickNames = $null; warnOnly = $null
            active = ($s.active -ne $false); page = ($s.page -ne $false); confirm = @($s.confirm | Where-Object { $_ }); info = $s.info
            # 2.1.150 (coordinator): a setting Get Started sets and the page does not list says "Set in Get Started", with the step - no Use default there
            setIn = $(if ($s.page -eq $false -and $gsStep[$s.key]) { $gsStep[$s.key] })
            # WRITE-RIGHT-BEFORE-SAVE-1 (2.1.104): the value that writes in the tenant and the permission it needs - the page asks
            # GET /api/settings/<key>/write-right before it saves that value
            writeRight = $(if (Get-Command Get-EpsSettingWriteRightInfo -ErrorAction SilentlyContinue) { Get-EpsSettingWriteRightInfo -Key $s.key })
            value = $(if ($r) { $r.Value } else { $null }); isSet = [bool]$r; updatedAtUtc = $(if ($r) { & $at $r.UpdatedAtUtc }); updatedBy = $(if ($r) { $r.UpdatedBy }) }
    }
    Set-EpsSettingsViewWords -Rows @($rows)
    $unknown = foreach ($k in @($stored.Keys | Sort-Object)) { if (-not $cat.ByKey[$k]) { $r = $stored[$k]; [ordered]@{ key = $k; value = $r.Value; updatedAtUtc = (& $at $r.UpdatedAtUtc); updatedBy = $r.UpdatedBy } } }
    $usedGroups = @($rows | ForEach-Object { $_.group } | Select-Object -Unique)
    @{ groups = @($cat.Catalog.groups | Where-Object { $usedGroups -contains $_.id -or $_.id -notlike 'Pro*' }); rows = @($rows); unknown = @($unknown) }
}

function Save-EpsSetting {
    # one transaction: check the value the person saw (-Expected; $null = not set), write it, journal it.
    # Returns @{ Saved; Conflict; Before; BeforeSet; After }.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
          [Parameter(Mandatory)][string]$Actor, [switch]$CheckExpected, $Expected, [string]$Source = 'gui')
    # 2.1.138 CONFIG-1.1 (Invardia's audit): a setting's journal row carries its commit id, approver and undone commit like every other change (the
    # request's or the commit's context; a writer without one gets a new id), and its real source
    $jids = if (Get-Command Get-EpsJournalIds -ErrorAction SilentlyContinue) { Get-EpsJournalIds } else { @{ Cols = ', CommitId'; Vals = ", N'$([guid]::NewGuid())'"; Source = 'gui' } }
    if ($Source -ceq 'gui') { $Source = $jids.Source }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $Entry.key; f = $Entry.group; v = $Value; a = $Actor; chk = [bool]$CheckExpected; exp = $(if ($null -ne $Expected) { "$Expected" }); src = $Source } -Query (@'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @had BIT = 0, @before NVARCHAR(MAX) = NULL, @conflict BIT = 0;
SELECT @had = 1, @before = Value FROM eps.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n;
IF @chk = 1 AND NOT ((@had = 0 AND @exp IS NULL) OR (@had = 1 AND @exp IS NOT NULL AND ISNULL(@before, N'') = @exp)) SET @conflict = 1;
IF @conflict = 0 AND (@had = 0 OR ISNULL(@before, N'') <> @v COLLATE Latin1_General_BIN2)
BEGIN
    MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, @f, @v, @a);
    INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source/*ids: CommitId, ApprovedBy, UndoOf*/)
    VALUES (@a, 'Setting', @n, CASE WHEN @had = 1 THEN 'Update' ELSE 'Create' END,
            CASE WHEN @had = 1 THEN (SELECT @before AS value FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) END,
            (SELECT @v AS value FOR JSON PATH, WITHOUT_ARRAY_WRAPPER), @src/*idv*/);
    COMMIT;
    SELECT CAST(1 AS BIT) AS Saved, @conflict AS Conflict, @had AS BeforeSet, @before AS Before;
END
ELSE
BEGIN
    COMMIT;   -- nothing was written; 2.1.121: COMMIT (not ROLLBACK) so a save inside a signed support change's transaction never ends that transaction
    SELECT CAST(0 AS BIT) AS Saved, @conflict AS Conflict, @had AS BeforeSet, @before AS Before;
END
'@).Replace('/*ids: CommitId, ApprovedBy, UndoOf*/', $jids.Cols).Replace('/*idv*/', $jids.Vals))[0]
    @{ Saved = [bool]$r.Saved; Conflict = [bool]$r.Conflict; Before = $r.Before; BeforeSet = [bool]$r.BeforeSet; After = $Value }
}

function Get-EpsSettingHistory {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [int]$Top = 50)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $Key; t = $Top } -Query "SELECT TOP (@t) ChangeId, AtUtc, Actor, Action, BeforeJson, AfterJson, Source FROM eps.ConfigChange WHERE Entity = 'Setting' AND EntityKey = @k ORDER BY ChangeId DESC")
}
