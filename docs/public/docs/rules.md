# Rules

A rule gives a tag value to the users (or devices) that meet its conditions. Rules are the core of Entra Policy Suite: everything your dynamic groups and Conditional Access policies rely on starts here.

## How rules decide

- A rule belongs to a **persona** (a name for who it describes, for example `Internal_Admin`), sets one **tag type** (for example Classification) to one **value**, and has one or more **conditions**.
- All conditions of one rule must be true (AND).
- The rules for one tag type are tried in **run order** (OR). How the winner is chosen depends on the tag type's value mode:
  - **First** (the default): the first rule that matches wins.
  - **Last**: the last rule that matches wins.
  - **Multiple**: every matching value is written, comma-separated, into the one attribute. Only for a tag type that allows several values: dynamic groups and Conditional Access compare the whole value, so a tag they read keeps one value.
- A user rule has two values: one for AD-synced users and one for cloud-only users (for example `Internal_Admin_AD_Synced` and `Internal_Admin_Cloud`).
- A tag type with a list of values is picked from that list, never typed; a tag type without a list takes any text. Picking the AD-synced value proposes the cloud value: its cloud counterpart when the list has one (`Internal_User_AD_Synced_MFA` gives `Internal_User_Cloud_MFA`), else the same value. **Same as AD-synced** and **Use the cloud peer** set it in one click; a cloud value you pick yourself is kept.
- When no rule matches, the object gets the tag type's **fallback value** (for example `NonManaged_User_Cloud`).
- A condition whose data the tenant cannot provide (for example AD group membership without a hybrid worker) is reported as unavailable in the run, never as a silent "no match".

## The Rules page (Tagging > Rules)

The page has two views of the same rules, **List** (the default) and **Groups**. The grid, for editing many rules like in Excel, is under **More > Edit as grid**. User rules and device rules are shown apart: switch between **User tagging rules** and **Device tagging rules** at the top.

### List

One row per rule, sorted by tag type, then priority (**Sort** switches to the run order). Each row has the persona (user rules), the tag type with the extension attribute it writes to, its priority, the value it sets - for user rules one value for AD-synced users and one for cloud users - and its conditions, which must all match - each on one line in words, for example "UPN like adm-*". **Matched** says how many objects the rule decided in the last run on everyone, and **State** whether it is on, off, staged or a hint. An admin also has **Edit**, **Duplicate**, **Up**, **Down**, **Priority...** and **Delete** on the row. A rule with more than three conditions shows the rest under **More info**.

### Groups

The rules grouped by persona (or by tag type, condition type or run order), each with its conditions (one line each), its state and **Matched**: how many objects the rule decided in the last run on everyone. Filter by tag type, state (on, off, staged, hint) and condition type - each filter shows its count - or search.

![The Rules page, grouped by persona](images/docs-rules-groups.png)

Click a rule to open its side panel (it opens only for a selected rule; close it with the x): the details, **Edit**, **Duplicate** (a new rule right after this one), **Move up / Move down**, the **history** of every saved version (an earlier version can be put back) and **Delete** (a deleted rule can be put back from **Deleted rules**).

![A rule's side panel](images/docs-rules-side-panel.png)

### Priority

Every rule shows its **Priority**: its place in the order the rules of its tag type are tried in, 1 first. It is the order the engine really uses, so for a First tag type the rule with the lowest priority that matches wins (for a Last tag type, the highest). The list and the grid are sorted by tag type, then priority; **Sort** switches to the run order (#) of all rules.

To change it, use **Up** / **Down** (one place within the tag type) or **Priority...** (type the new place) on the rule, or type a new number in the **Priority** cell of the grid. Each change is one move: it is checked, goes through the commit queue like every other change, and is kept in the rule's history. A test run names the rule that set each tag with its priority, for example "rule 12 Admins (priority 2 of 5 in Classification)".

### Test runs

**Test run** (on the Rules page) tries the rules on the people you pick: a list of users or devices, the members of a group, the users in an OU, a filter or a saved scope - for all tag types or the ones you choose. **Test** writes nothing; **Apply to these only** writes the tags of exactly those people. The engine runs it; the page follows it until it has run.

**Tagging > Rules > Test runs** shows each run: how many tags would change per tag value and per rule, and per person every tag as it is now and as the rules want it, with the rule that decided it. Open a person to see the whole decision: every rule that was evaluated, top down, and each condition's real value against the rule's target.

When a test of all tag types looks right, a SuperAdmin can **Go live**: the same rules run once on everyone. Go live is refused when the rules changed after the test (test again first), and the mass-change guard still holds a run that changes too much. The scheduled tagging runs go on as before.

### Grid (Excel-like)

Open it with **More > Edit as grid**. The grid works like a spreadsheet. One row per rule (a rule with several conditions has its conditions in the row).

![The Rules page as a grid](images/docs-rules-grid.png)

| You want to | Do this |
|---|---|
| Select | Click a cell; Shift+click for a range; Ctrl+click to add a row; **Select all shown** for everything the filter shows |
| Edit a cell | Double-click it, or press Enter or F2, or just start typing |
| Copy to Excel | Ctrl+C, or **Copy** (the selected cells) / **Copy with headers** (every column of the selected rules) |
| Paste from Excel | Ctrl+V in the grid, or **Paste ...** |
| Fill down | Ctrl+D, or **Fill down** |
| Add or duplicate | **Add row**, **Duplicate** (copies right after the selection) |
| Switch on or off | **On** / **Off** for every selected rule |
| Set one value on many rules | **Set** *column* **to** *value* |
| Move rules | **Move** to the top, to the bottom, before or after a rule number - or select the rules and drag their **#** between two other rules (with no search or filter set) |
| Change a priority | Type the new number in the rule's **Priority** cell (or press Enter on it) - one move, sent at once |
| Delete | **Delete** (or the Delete key) marks the selected rules; press it again to unmark |
| Take an edit back | **Undo** (Ctrl+Z) and **Redo** (Ctrl+Y), step by step, for every edit on the page that is not staged yet |
| Export or import | **Export CSV**, **Import CSV ...** (the Entra Policy Suite 2 format, or the files of the older scripts - see [Import from the older scripts](move-from-v1)) |

Edits in the grid are drafts on your screen until you press **Review and send**. The review lists every change field by field, with before and after, and the hints of the result (for example "never wins: rule 12" on a duplicate you did not change yet). One reason covers the whole batch. Once a change is staged, it is taken back by discarding it in the commit queue.

## Every change is checked, then staged

When you save, the change is checked first:

- the tag type exists and is on, and the value is on its list of allowed values;
- every condition type exists and accepts its target;
- nobody saved the same rule since you opened it.

A change that fails a check is refused with the reason, and nothing is staged. A change that passes waits on the [Waiting for approval](commit-queue) page until an admin commits it.

## Hints

Hints are markers on a rule. They never block a save:

- **never wins** - an earlier rule of a First tag type (or a later one of a Last tag type) always matches first;
- **can never match** - two conditions contradict each other (for example `UPN_Like adm-*` and `UPN_NotLike adm-*`);
- **the same condition twice**;
- **an unknown tag type or condition type**, or a target the condition type does not accept;
- **cloned rows** - imported rows that share a ConditionGroup and so are joined by AND, which is rarely what was meant.

## Before a new rule set goes live

1. Run a **Preview** on everyone (**Operations > Jobs**). Check the counts per tag value and per rule on the Tag history page.
2. Press **Write tags ...** for a test scope (one user or a few) on the **Jobs** page and check them.
3. Then let the schedule run in Apply mode.

A run whose plan would change far more objects than usual is held for an admin's approval (the mass-change guard).

Verified against Entra Policy Suite 2.0.16 on 2026-11-01
