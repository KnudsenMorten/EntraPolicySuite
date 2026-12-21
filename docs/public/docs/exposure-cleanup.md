# Exposure Clean-up

Exposure Clean-up helps you decide which accounts to close or protect better. It shows the facts of each account in plain words, for example "Has not signed in for 214 days". The people who know the accounts sign off. Then an administrator closes them with one click.

Nothing in your tenant changes until an administrator presses **Disable** (or later **Delete**).

## What you see (Community and Pro)

Open **Exposure Clean-up** in the top menu. The facts are worked out at the end of each run of the identity report, so they show after its next run.

- **The overview** shows, per persona, how many accounts could be closed or better protected: people, guests, admins, service accounts, shared device accounts and shared mailboxes.
- **The list** shows each account with its facts, the recommendation and how sure Entra Policy Suite is. Click a name to see all facts of one account.
- **Export CSV** and **Export Excel** give the same list as a file. **Mail this** sends it on a schedule (see [Alerts and reports](alerts-and-reports)).

The facts include:

- when the account last signed in (in Entra and in AD), or that it never signed in;
- whether it signs in with a person there, or only through a program;
- when it was created, whether it is synced from AD, and whether it is disabled in AD;
- its licenses, an admin role, its strongest sign-in method, and whether its password never expires;
- for service and shared device accounts: whether they sign in from outside your trusted locations (when the sign-in logs are read through Log Analytics).

The recommendations:

| Persona | Recommendation |
|---|---|
| People, guests, shared devices | Not signed in for a long time; never signed in; only failed sign-ins; closed in AD but open in Entra; disabled but still licensed |
| Admins | The same, and admins without a passkey, security key or Windows Hello for Business. An admin account is closed in Microsoft Entra, not here. |
| Shared devices | Signs in from outside your trusted locations; password only |
| Shared mailboxes | The mailbox account can sign in (blocking the sign-in keeps the mailbox working) |
| Service accounts | a) not used in the cloud, b) not used at all, c) a program signs in: it can be an app registration, d) a person signs in: it can use a security key instead of a password, e) signs in from outside your trusted locations |

**Never proposed:** your break-glass accounts, and accounts created less than 30 days ago. An enabled account with neither a sign-in date nor a creation date is counted as "not enough data" and gets no recommendation, never "unused". An account with no sign-in date but created more than 30 days ago is shown as "never signed in".

**What Entra Policy Suite does not see:** use of a mailbox by others, files or lists that name the account, work that runs once a year, and use in AD without a fresh AD sign-in date. Look at an account before you close it when you are not sure.

The number of days is a setting: **Settings > Pro: stale identities** (inactive after 90 days, never signed in after 30 days).

## Sign-off (Pro)

Different people know different accounts, for example the helpdesk knows the people and IT knows the service accounts.

1. **Who signs off.** On **Exposure Clean-up > Sign-off**, an Admin sets per persona who signs off:
   - nobody (an Admin decides alone),
   - in a row (step 2 sees the answer of step 1), or
   - side by side.

   A signer is a role in Entra Policy Suite (for example `role:Admin`) or a person in **Administration > People & roles**. Choose whether one yes is enough or everybody must say yes.
2. **Decide.** On the overview, pick accounts and press one button:
   - **Disable account** (a SuperAdmin): the accounts are disabled at once, checked again in Microsoft Entra, read back and recorded. The dialog ends with the result for each account. Your comment is kept with the decision.
   - **Ask for sign-off**: the people who sign off this kind of account get them. Entra Policy Suite keeps the facts as they were shown. When nobody signs off that kind of account yet, it says so at once.
   - **Keep**: the accounts stay as they are; the decision is recorded.
3. **Answer.** A signer opens **Exposure Clean-up > Sign-off** and answers **Yes, close it**, **No, keep it** or **Ask me later**. A comment is welcome, never required. One "keep" keeps the account. No answer means the account is kept and shown as waiting.
4. **Disable account.** When the last signer has said yes, a SuperAdmin picks the accounts and presses **Disable account**. First a preview shows what will happen to each account. The engine then checks each account again in Microsoft Entra. It disables it, reads it back and records it.
   - An account that signed in after the sign-off is not disabled. It goes back to the list as "used again". Press **Disable account** again to close it anyway.
   - An account synced from AD is closed in AD.
   - A disabled person can go on for up to an hour with what is already open.
5. **Enable again** opens an account that Exposure Clean-up disabled.
6. **Delete** has its own button. It can be used 30 days after the disable (service accounts: 90 days). A deleted user can be restored in Microsoft Entra (Deleted users) for 30 days. Entra Policy Suite never removes it from there. Keep the mailbox and OneDrive first if they are needed.

Disabling, enabling and deleting needs the setting **Allow the clean-up to disable approved accounts** (Settings > Pro: stale identities). While it is on, the engine holds the Microsoft Graph permission User.ReadWrite.All.

## Service accounts (Pro)

**Exposure Clean-up > Service accounts** shows a) to e) for every account with the service account persona, in one row each. The first that fits is the recommendation: closing beats moving, and moving beats protecting. Export it as CSV or Excel.

## Report, audit and change log (Pro)

**Exposure Clean-up > Report** shows, per persona and period:

- the accounts found now, sent, answered yes, kept, approved, disabled, deleted, enabled again and still waiting, with the oldest wait in days;
- **who signed what**: each answer with the facts the signer saw;
- **the change log**: each change in your tenant with the value before and after, who clicked, the request, Microsoft's answer and the read-back.

Each part has **Export CSV**, **Export Excel** and **Mail this**. A mailed report goes through **Administration > Alerts & reports**, like every other report, with the Excel file attached. **Audit CSV** / **Audit Excel** export every recorded step: each fact shown, answer, comment and click.

Each account's page shows its timeline: every step and every change, with who, when and what. The records are kept in the audit trail and the change journal of Entra Policy Suite. Nobody can change or delete them there.
