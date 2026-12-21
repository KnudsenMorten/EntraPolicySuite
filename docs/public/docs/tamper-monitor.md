# Tamper monitor

The tags drive the dynamic groups, and the groups drive Conditional Access. Someone who sets a user's Classification to `Break_Glass_Account`, or clears an Authentication tag, takes that user out of the MFA policies - without touching a single policy. The tamper monitor makes such a change visible.

## What it does

- It watches exactly the attributes your enabled tag types use, on users and devices.
- It finds a change to a watched tag that Entra Policy Suite did not make. For a synced user, a change made in Active Directory is found once directory sync brings it to Entra ID, and the event says it came from on-premises AD.
- One exception (since 2.1.129): a break-glass account that loses `Break_Glass_Account`, and a user who is not a break-glass account that gets it, are always a **High** finding - also when Entra Policy Suite made the change, and also from a writer on the allow list. The forced **High** covers the Classification value `Break_Glass_Account`; an Authentication value that starts with `Break_Glass_Account_` is protected by the tag guard but is not forced High (an engine change of it raises no alert). Restore puts the value back as it was; on a break-glass account it writes only its break-glass value. Restore is refused when the break-glass accounts cannot be checked (press Restore again shortly), and while a break-glass account cannot be found in Entra it never takes a break-glass value away from anyone (fix it in the Get Started step Break-glass accounts).
- It names who made the change when the Entra audit log says so (Entra ID P1), and says what the change means - for example that the user is outside the policies that exclude break-glass accounts.
- It sends one alert mail for the new findings, the ones that need a person first, to the alert recipients (see [Install](install), step 4).
- It never overwrites a foreign change silently. With automatic restore on, it restores first and then sends one mail that says what is true: put back, being put back by the hybrid worker, or could not be put back. Only a change that needs a person is marked "Action needed". When one that was waiting is settled, you get one more mail. Every restore is in Tag changes and shows on this page as Restored. Automatic restore is on by default for new installations (off for installations made before 2.1.103); with it off, the change stays until an admin decides.

The first run records what each watched tag holds. Later runs report what changed since.

## Severity

A change **to or from** a high-severity value is **High**. By default that is every value with `Break_Glass` in its name. Every other change is **Normal**.

## The Tamper Detection of Attribute Changes page (Security > Tamper Detection of Attribute Changes)

The page was called "Changes outside Entra Policy Suite" before version 2.1.99; links to it still open it.

![The Tamper Detection of Attribute Changes page](images/docs-tamper.png)

Each event shows when it was found, the severity, the object, the attribute, the old and the new value, who changed it, and what it means. An admin chooses:

| Action | What happens |
|---|---|
| **Accept** | The change was legitimate (for example an approved change). It stays. The engine checks your own sign-in and closes the event as accepted at the next monitor run, within minutes, not at once. |
| **Restore** | The engine writes its own value back at the monitor's next run. |

Both are in the audit trail with the reason.

### A break-glass sign-in name that now belongs to another user (since 2.1.131)

Entra Policy Suite keeps the object id of each break-glass account. If the account's sign-in name later points to a **different** user - the name was given to someone else, or the account was deleted and made again - you get a **High** finding: "Break-glass account *name*: its sign-in name now belongs to another user".

This also holds when the account was deleted first and its sign-in name came back later: Entra Policy Suite remembers the last account it knew. The finding appears even when the tamper monitor is switched off: the hourly check of the break-glass accounts raises it too. The alert mail goes out also when the tamper monitor is off, and no alert level holds it back.

Until you answer it, the stored account stays the break-glass account. The new user gets nothing: no break-glass tag and no exclusion. Because it may be the account made again, it is also never taken out of an exclusion group, disabled as a stale account, or stripped of a break-glass tag. The finding has no Accept and no Restore. You choose:

If the stored account itself is deleted in Entra, the finding and the mail say so, and neither answer is recommended. If you made the account again yourself, a SuperAdmin picks **Use the new account instead**. If you did not, find out who made the new user before you choose.

| Action | Who | What happens |
|---|---|---|
| **Keep the stored account** (recommended while the stored account still exists) | Admin | The stored account stays the break-glass account. If it is deleted in Entra, it stays an open finding until it is restored or taken off the list. Your answer is saved and checked, and the finding closes and shows as Closed (stored account kept). The new user is then treated as any other user. If the name later points to yet another user, you get a new finding. |
| **Use the new account instead** | SuperAdmin | The new user becomes the break-glass account; the old one no longer is. The change is checked, the alert recipients get a mail, and the finding shows as Closed (new account used). Then check that every Conditional Access policy excludes the right account. |

Until you answer, the finding shows as Open. Both answers are in the audit trail. A finding that no longer matches - the stored account changed, the sign-in name now points to yet another user or is no longer in Entra, or the account was removed from the list or switched off - closes by itself and shows as Closed (account changed).

### A break-glass account that is deleted or disabled in Entra

Entra Policy Suite checks every account on your break-glass list about every 15 minutes, also when the tamper monitor or Conditional Access is switched off. With both the tamper monitor and the sign-in methods job switched off, it checks every hour. When an account is deleted or disabled in Entra, you get a **High** finding here and one critical alert mail at once. No alert level and no personal notification setting holds that mail back.

The finding says which account it is, whether it is deleted or disabled, since when if Entra says so, how many working break-glass accounts are left, and what to do: restore it in Entra (a deleted user can be restored for 30 days) or enable it, or take it off the list. An account on the list that was never in Entra becomes a finding after a day.

Home shows it under what needs you, and the account's row is red in the list of **Get Started**, step **Break-glass accounts**. The finding has no Accept and no Restore: it closes by itself when the account works again or is off the list. You then get one short mail that it is resolved, and the closing is in the audit trail. If the account is deleted again later, you get a new finding and a new mail. When Entra does not find an account but has no record of a deletion, two checks must say the same before it counts as deleted. When Entra cannot be read, the list says **Not known** - never that the account is deleted. While an account does not work, the step **Break-glass accounts** stays open. The page says when the accounts were last checked; an Admin can press **Check now**.

**Restore foreign changes automatically** (Settings > Tamper monitor) restores every foreign change in the same run that finds it. It is on by default for new installations (off for installations made before 2.1.103). Keep it on only when every legitimate writer is known. Known writers - for example an HR provisioning app that sets the Company tag - can be put on an allow list by a SuperAdmin; their changes are recorded, and shown as from a known writer.

## What it needs

- The tamper monitor on (the default; a SuperAdmin can switch it off in Settings > Tamper monitor).
- `AuditLog.Read.All` for the engine identity and Entra ID P1 to say who made a change. Without the audit log the change is still found; only "who" is unknown, and the event says so.
- The alert mail set up (see [Install](install), step 4) for the alerts.

Verified against Entra Policy Suite 2.1.131 on 2026-12-14
