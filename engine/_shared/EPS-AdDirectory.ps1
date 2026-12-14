# EntraPolicySuite -- Active Directory for the hybrid worker, through .NET System.DirectoryServices (DESIGN §6: no
# ActiveDirectory module, framework NO-AZ). Windows only; runs on the worker as its gMSA (the scheduled task's
# run-as account), never as SYSTEM: a write as SYSTEM would be the computer account's, not the delegated gMSA's.
#
# New-EpsAdDirectory returns the interface the worker uses - the same shape a test's fake AD has:
#   FindUser(sid, upn)            -> a user handle, or $null      (by objectSid first: Entra's onPremisesSecurityIdentifier)
#   GetAttribute(user, attribute) -> the value ('' when not set)
#   SetAttribute(user, attribute, value)  ('' / $null clears it)
#   HasAttribute(attribute)       -> is it in this AD's schema (extensionAttribute5/9 exist only with the Exchange schema)
#   GetGroupUserMembers(name)     -> the UPNs of the group's user members, RECURSIVE (v1: Get-ADGroupMember -Recursive),
#                                    or $null when no group has that name / sAMAccountName

Set-StrictMode -Off

function ConvertTo-EpsLdapFilterValue {
    # RFC 4515 escaping of a value inside an LDAP filter: \ * ( ) NUL - a group name from a rule is not trusted
    param([AllowEmptyString()][string]$Value)
    $sb = [Text.StringBuilder]::new()
    foreach ($ch in $Value.ToCharArray()) {
        switch ($ch) { '\' { [void]$sb.Append('\5c') } '*' { [void]$sb.Append('\2a') } '(' { [void]$sb.Append('\28') } ')' { [void]$sb.Append('\29') } ([char]0) { [void]$sb.Append('\00') } default { [void]$sb.Append($ch) } }
    }
    $sb.ToString()
}

function Assert-EpsAdWriter {
    # AD is written as the delegated gMSA only
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($me.IsSystem) { throw 'refused: the hybrid worker writes AD as its gMSA (the scheduled task''s run-as account), never as SYSTEM' }
    $me.Name
}

function New-EpsAdSearcher {
    # 2.1.96 (review C H1, internal's worker hung 6 days): EVERY AD search has time limits - the client gives up after 2
    # minutes, the DC stops the search after 2 minutes and a page after 1 minute (a search that never answers no longer
    # holds the cycle). The same helper is in EPS-AdDelegation.ps1 (loaded alone by Initialize-EpsHybridWorkerAd.ps1).
    param([Parameter(Mandatory)]$Root)
    $ds = [System.DirectoryServices.DirectorySearcher]::new($Root)
    $ds.ClientTimeout = [TimeSpan]::FromMinutes(2); $ds.ServerTimeLimit = [TimeSpan]::FromMinutes(2); $ds.ServerPageTimeLimit = [TimeSpan]::FromMinutes(1)
    $ds
}

function New-EpsAdDirectory {
    param([string]$Server)   # a DC; empty = the domain's locator picks one
    if (-not $IsWindows) { throw 'the AD layer runs on the Windows hybrid worker only' }
    Add-Type -AssemblyName System.DirectoryServices
    $root = if ($Server) { "LDAP://$Server/" } else { 'LDAP://' }
    $ad = [pscustomobject]@{ Server = $Server; Root = $root; Schema = @{} }
    # search the domain (its default naming context) - a bare "LDAP:" cannot be searched (found live 2026-10-31)
    # a RootDSE read can come back empty once (seen live 2026-10-31) - read it again before giving up
    $ad | Add-Member ScriptMethod SearchRoot {
        for ($i = 0; $i -lt 3; $i++) {
            $rootDse = [System.DirectoryServices.DirectoryEntry]::new("$($this.Root)RootDSE")
            try { $rootDse.RefreshCache(@('defaultNamingContext')); $nc = [string]$rootDse.Properties['defaultNamingContext'].Value } catch { $nc = $null }
            if ($nc) { return [System.DirectoryServices.DirectoryEntry]::new("$($this.Root)$nc") }
            Start-Sleep -Seconds 2
        }
        throw "could not read the domain's naming context from $($this.Root)RootDSE - is a domain controller reachable?"
    }
    # WORKER-GUI (2.0.82): what the worker is connected to - read only (RootDSE + one search for a single user object):
    # @{ Domain (DNS form); Server (the DC that answered); NamingContext; CanReadUsers }
    $ad | Add-Member ScriptMethod Describe {
        $rootDse = [System.DirectoryServices.DirectoryEntry]::new("$($this.Root)RootDSE")
        $rootDse.RefreshCache(@('defaultNamingContext', 'dnsHostName'))
        $nc = [string]$rootDse.Properties['defaultNamingContext'].Value
        $dns = (@($nc -split ',' | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.')
        $read = $false
        try { $ds = New-EpsAdSearcher -Root ($this.SearchRoot()); $ds.Filter = '(&(objectCategory=person)(objectClass=user))'; $ds.SizeLimit = 1; [void]$ds.PropertiesToLoad.Add('objectSid'); $read = [bool]$ds.FindOne() } catch { $read = $false }
        [pscustomobject]@{ Domain = $dns; Server = [string]$rootDse.Properties['dnsHostName'].Value; NamingContext = $nc; CanReadUsers = $read }
    }
    $ad | Add-Member ScriptMethod HasAttribute {
        param([string]$Attribute)
        if (-not $this.Schema.ContainsKey($Attribute)) {
            $rootDse = [System.DirectoryServices.DirectoryEntry]::new("$($this.Root)RootDSE")
            $ds = New-EpsAdSearcher -Root ([System.DirectoryServices.DirectoryEntry]::new("$($this.Root)$([string]$rootDse.Properties['schemaNamingContext'][0])"))
            $ds.Filter = "(lDAPDisplayName=$(ConvertTo-EpsLdapFilterValue $Attribute))"
            $this.Schema[$Attribute] = [bool]$ds.FindOne()
        }
        $this.Schema[$Attribute]
    }
    $ad | Add-Member ScriptMethod FindUser {
        param([string]$Sid, [string]$Upn)
        if ($Sid) {
            try {
                $e = [System.DirectoryServices.DirectoryEntry]::new("$($this.Root)<SID=$Sid>")
                [void]$e.RefreshCache(@('distinguishedName', 'objectClass'))
                if ($e.Properties['objectClass'] -contains 'user') { return $e }
            } catch { }
        }
        if ($Upn) {
            $ds = New-EpsAdSearcher -Root ($this.SearchRoot())
            $ds.Filter = "(&(objectCategory=person)(objectClass=user)(userPrincipalName=$(ConvertTo-EpsLdapFilterValue $Upn)))"
            $r = $ds.FindOne()
            if ($r) { return $r.GetDirectoryEntry() }
        }
        $null
    }
    $ad | Add-Member ScriptMethod GetAttribute {
        param($User, [string]$Attribute)
        [void]$User.RefreshCache(@($Attribute))
        $v = $User.Properties[$Attribute].Value
        if ($null -eq $v) { '' } else { [string]$v }
    }
    $ad | Add-Member ScriptMethod SetAttribute {
        param($User, [string]$Attribute, [string]$Value)
        [void](Assert-EpsAdWriter)
        if ([string]::IsNullOrEmpty($Value)) { $User.Properties[$Attribute].Clear() } else { $User.Properties[$Attribute].Value = $Value }
        $User.CommitChanges()
    }
    $ad | Add-Member ScriptMethod GetGroupUserMembers {
        param([string]$Name)
        $base = $this.SearchRoot()
        $ds = New-EpsAdSearcher -Root ($base)
        $n = ConvertTo-EpsLdapFilterValue $Name
        $ds.Filter = "(&(objectCategory=group)(|(name=$n)(sAMAccountName=$n)))"
        [void]$ds.PropertiesToLoad.Add('distinguishedName')
        # SEC-AUDIT-1 S2: a name is unique only inside one OU - more than one match is refused, never "the first one"
        $all = $ds.FindAll()
        try { $hits = @(foreach ($x in $all) { [string]$x.Properties['distinguishedname'][0] }) } finally { $all.Dispose() }
        if (-not $hits.Count) { return $null }
        if ($hits.Count -gt 1) { throw "refused: $($hits.Count) AD groups are named '$Name' - the rule's group is ambiguous" }
        $dn = $hits[0]
        # LDAP_MATCHING_RULE_IN_CHAIN: every user member, through nested groups (v1's Get-ADGroupMember -Recursive)
        $ms = New-EpsAdSearcher -Root ($base)
        $ms.Filter = "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-EpsLdapFilterValue $dn)))"
        $ms.PageSize = 1000
        [void]$ms.PropertiesToLoad.Add('userPrincipalName')
        $upns = [System.Collections.Generic.List[string]]::new()
        $res = $ms.FindAll()
        try { foreach ($r in $res) { $u = $r.Properties['userprincipalname']; if ($u.Count) { $upns.Add([string]$u[0]) } } } finally { $res.Dispose() }
        , $upns.ToArray()
    }
    $ad | Add-Member ScriptMethod GetAllUsers {
        # every user, read once (the identity report's AD columns; v1 queried the same DC once per DC - B5): paged, only
        # the attributes the report reads. READ ONLY.
        $ds = New-EpsAdSearcher -Root ($this.SearchRoot())
        $ds.Filter = '(&(objectCategory=person)(objectClass=user))'; $ds.PageSize = 1000
        foreach ($a in 'objectSid', 'sAMAccountName', 'userPrincipalName', 'userAccountControl', 'lockoutTime', 'lastLogonTimestamp', 'accountExpires', 'whenCreated', 'description') { [void]$ds.PropertiesToLoad.Add($a) }
        $out = [System.Collections.Generic.List[object]]::new()
        $res = $ds.FindAll()
        try { foreach ($r in $res) { $p = @{}; foreach ($n in $r.Properties.PropertyNames) { $p[$n] = $r.Properties[$n][0] }; $out.Add((ConvertFrom-EpsAdUserProperties $p)) } } finally { $res.Dispose() }
        , $out.ToArray()
    }
    $ad
}

function ConvertFrom-EpsFileTime($v) {
    # an AD FILETIME (Int64; 0 or Int64.MaxValue = never) -> UTC [datetime] or $null
    if ($null -eq $v) { return $null }
    $n = [long]$v
    if ($n -le 0 -or $n -eq [long]::MaxValue) { return $null }
    try { [datetime]::FromFileTimeUtc($n) } catch { $null }
}

function ConvertFrom-EpsSidBytes {
    # objectSid bytes -> 'S-1-5-21-...'. Pure and on every platform ([Security.Principal.SecurityIdentifier] is
    # Windows-only). Layout: revision, sub-authority count, a 48-bit big-endian authority, then 32-bit little-endian
    # sub-authorities.
    param([Parameter(Mandatory)][byte[]]$Bytes)
    if ($Bytes.Length -lt 8 -or $Bytes.Length -lt 8 + 4 * $Bytes[1]) { throw 'not a SID (too short)' }
    [long]$auth = 0; for ($i = 2; $i -lt 8; $i++) { $auth = ($auth -shl 8) -bor $Bytes[$i] }
    $parts = [System.Collections.Generic.List[string]]::new(); $parts.Add("S-$($Bytes[0])-$auth")
    for ($k = 0; $k -lt $Bytes[1]; $k++) { $parts.Add([string][BitConverter]::ToUInt32($Bytes, 8 + 4 * $k)) }
    $parts -join '-'
}

function ConvertFrom-EpsAdUserProperties {
    # one AD search result (lower-case property names, as DirectorySearcher returns them) -> the snapshot row. Pure.
    param([Parameter(Mandatory)][hashtable]$P)
    $uac = [int]$(if ($null -ne $P['useraccountcontrol']) { $P['useraccountcontrol'] } else { 0 })
    $sid = $P['objectsid']; if ($sid -is [byte[]]) { $sid = ConvertFrom-EpsSidBytes -Bytes $sid }
    $desc = [string]$P['description']; if ($desc.Length -gt 1024) { $desc = $desc.Substring(0, 1024) }
    [pscustomobject]@{
        Sid = [string]$sid; SamAccountName = [string]$P['samaccountname']; UserPrincipalName = [string]$P['userprincipalname']
        Enabled = -not ($uac -band 0x2)
        LockedOut = ($null -ne $P['lockouttime'] -and [long]$P['lockouttime'] -gt 0)   # lockoutTime set = locked until it expires or is reset
        PasswordNeverExpires = [bool]($uac -band 0x10000)
        CannotChangePassword = [bool]($uac -band 0x40)                                  # the UAC flag (the ACE is not read)
        LastLogonUtc = ConvertFrom-EpsFileTime $P['lastlogontimestamp']
        AccountExpiresUtc = ConvertFrom-EpsFileTime $P['accountexpires']
        WhenCreatedUtc = $(if ($P['whencreated'] -is [datetime]) { $P['whencreated'].ToUniversalTime() })
        Description = $desc
    }
}
