# Condition module MemberOfGroup (DESIGN §5.6b kind 2). v1 1:1: a synced user is checked against the AD group's
# recursive user members by UPN (read by the hybrid worker), a cloud user against the Entra group's members by object id.
# The target is the group's display name (AD: its name), as in v1.
@{
    Id          = 'MemberOfGroup'
    ObjectType  = 'User'
    Description = 'the user is a member of the group (AD group for synced users, Entra group for cloud users)'
    Select      = @('id', 'userPrincipalName', 'onPremisesSyncEnabled')
    Needs       = @('EntraGroupMembers', 'AdGroupMembers')
    Validate    = { param($Target) if ([string]::IsNullOrWhiteSpace($Target)) { 'a group name is required' } }
    Evaluate    = {
        param($Object, $Target, $Context)
        $synced = [bool](Get-EpsValue $Object 'onPremisesSyncEnabled')
        if ($synced) {
            if ($null -eq $Context.AdGroupMembers) { return @{ Met = $false; Unavailable = 'AD group membership was not read (no hybrid worker)' } }
            # the worker reads a group on its next cycle after a job first asks for it: until then it is unknown, not "no member"
            if (-not $Context.AdGroupMembers.ContainsKey($Target)) { return @{ Met = $false; Unavailable = "AD group '$Target' has no snapshot from the hybrid worker yet" } }
            $set = $Context.AdGroupMembers[$Target]
            $who = [string](Get-EpsValue $Object 'userPrincipalName')
            $met = [bool]($set -and $who -and $set.Contains($who))
            return @{ Met = $met; Actual = "AD group '$Target' $(if ($set) { "has $($set.Count) user(s)" } else { 'not found' }), user $who $(if ($met) { 'is' } else { 'is not' }) a member" }
        }
        if ($null -eq $Context.EntraGroupMembers) { return @{ Met = $false; Unavailable = 'Entra group membership was not read' } }
        # a name the engine REFUSED (two groups with that name, or its pinned group is gone): its membership is unknown
        # 2.1.96 (review A low) made a name with NO group refused too; 2.1.99 GROUP-MISSING-1 takes that back: a group that does
        # not exist has no members (Get-EpsEntraGroupMembers gives it an empty set and warns by name). Refused = unknown stays
        # for two groups with one name and a pinned group that is gone.
        # 2.1.108 GROUP-MISSING-RULE-1: a pinned group that is gone (no group in the tenant) stays unknown, said as a group that
        # does not exist - the run reports the rule (eps-rule-0105), never a source not read (eps-src-0101)
        if ($Context.EntraGroupsRefused -and $Context.EntraGroupsRefused.Contains($Target) -and $Context.EntraGroupsGone -and $Context.EntraGroupsGone.Contains($Target)) { return @{ Met = $false; Unavailable = "Entra group '$Target' does not exist (its pinned group is gone) - its membership is unknown" } }
        if ($Context.EntraGroupsRefused -and $Context.EntraGroupsRefused.Contains($Target)) { return @{ Met = $false; Unavailable = "Entra group '$Target' was refused (two groups have this name, or its pinned group is gone) - its membership is unknown" } }
        $set = $Context.EntraGroupMembers[$Target]
        $id  = [string](Get-EpsValue $Object 'id')
        $met = [bool]($set -and $id -and $set.Contains($id))
        @{ Met = $met; Actual = "Entra group '$Target' $(if ($set) { "has $($set.Count) member(s)" } else { 'not found' }), user $(if ($met) { 'is' } else { 'is not' }) a member" }
    }
}
