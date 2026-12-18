# Import from the older scripts

This page is only for teams that used the older Entra Policy Suite scripts: a set of PowerShell scripts with CSV rule files. In a new tenant there is nothing to import. Entra Policy Suite 2 runs the same rule engine as a service with a database and a web app. Your rules move across as they are, so the tags your dynamic groups and Conditional Access policies read stay the same.

The scripts are never changed by the import. They keep running until you switch them off, so you can compare both before you do.

## What moves

| File of the older scripts | Becomes |
|---|---|
| `Identity_Tagging.csv` and `Identity_Tagging_AccountInfo.csv` | User rules, in the file's order. Rows with the same ConditionGroup become one rule with its conditions joined by AND. |
| `Device_Tagging.csv` | Device rules |
| The attribute per tag type in the user tagging script | The tag types and their extension attributes |
| `Entra_Policy_Suite_custom.config` | Settings (group targeting method, authentication strength names, the denied-countries location name), the break-glass accounts and the administrative units |
| `Entra_Policy_Suite_locked.config` | The target groups the Conditional Access templates use |
| `EntraNamedLocations_AzureNetworkServiceTags.csv` | The service tag list |

Every value a rule sets becomes an allowed value of its tag type. The demo files are never read.

## Two ways to import

Both are in the web app. Nobody needs a database right to import.

### Import everything

A SuperAdmin opens **Administration > Settings > Import from the older scripts** (after an import also linked from a module's **Set up**) and chooses the files from the scripts' `DATA` folder - `Identity_Tagging.csv`, `Identity_Tagging_AccountInfo.csv`, `Device_Tagging.csv`, `Device_Tagging_AccountInfo.csv`, `EntraNamedLocations_AzureNetworkServiceTags.csv`, `Entra_Policy_Suite_custom.config`, `Entra_Policy_Suite_locked.config` - and, for the extension attribute per tag type, `Entra-Policy-Suite\Entra-ID-User-Tagging.ps1`. Any part of them is fine.

**Read the files** shows the plan and saves nothing: area by area (tag types, tag values, user rules, device rules, settings, break-glass accounts, administrative units, target groups, service tags) what is new, what changes (old and new value) and what is already so, with the hints on the rules. **Import** asks for an optional reason; Entra Policy Suite then writes it in one transaction, and the change journal and the audit trail record who imported what.

A second import replaces the rules of the first one and leaves rules you made in the web app alone. The imported rules are marked as imported, so they can be removed as a set.

To see the same plan on the machine that has the scripts' folder, without the web app, `Import-EpsV1Data.ps1` reads the folder and shows it; it writes nothing (with `-Apply` it lists the files to upload):

```powershell
./Import-EpsV1Data.ps1 -Path <the scripts' folder>
```

### Only the rules

On the **Rules** page (**Tagging > Rules**), choose **More > Edit as grid** and **Import CSV ...**. Upload `Identity_Tagging.csv` (or `Device_Tagging.csv`). The page shows the plan before anything is staged: the rules it would create, the hints on them, and any value your install does not have yet. Tick **add the missing values** to add those values to their tag types in the same change, before the rules that set them - otherwise add them on the Tag types page first. The import is staged on the [Waiting for approval](commit-queue) page like any other change, and an admin commits it.

![The import dialog on the Rules page](images/docs-rules-import.png)

The same dialog imports and exports the rules in the Entra Policy Suite 2 CSV format, so you can keep a copy or edit many rules in Excel.

## Hints the import shows

The import marks rows that are probably a mistake, without stopping:

- a rule that can never match (two conditions that contradict each other);
- a rule that never wins, because an earlier rule for the same tag type always matches first;
- the same condition twice in one rule;
- an unknown condition type (for example a typo);
- rows that share a ConditionGroup with different targets on the same field - typically rows that were copied and kept the original's group, which joins them to the original rule by AND;
- a value mode that does not fit its tag type.

Fix them on the Rules page after the import, or in the CSV before it.

## Switch over

1. Import, then run user and device tagging in **Preview** on everyone. With the same rules, the plan should show few or no changes: the scripts already wrote the same tags.
2. Press **Write tags ...** for a test scope on the **Jobs** page and check the users in the **Tag changes** page.
3. Switch the scripts' scheduled tasks off, then set the tagging mode to **Apply**.

Two issues of the older scripts that Entra Policy Suite 2 does not have: the rule order is an explicit number (it does not depend on the PowerShell version), and the identity report reads Active Directory once per run through the hybrid worker.

Rules imported with version 2.1.93 or older were sorted by persona instead of keeping your CSV order. Version 2.1.97 puts them back in your CSV order once, by itself: the main file first, then the other files, then the line. Rules you made in the app keep their place after the rule they followed, and a rule set you reordered by hand, or imported with 2.1.94 or newer, is kept as it is. The next tagging run on everyone is then a Preview that writes nothing; when it finds no mass change, the runs the safety limit stopped because of the old order are closed, otherwise they stay stopped for you to decide.

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
