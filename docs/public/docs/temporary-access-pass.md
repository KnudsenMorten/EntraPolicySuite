# Temporary Access Passes

A Temporary Access Pass is a time-limited code from Microsoft Entra ID. A person signs in with it and registers a passkey, without needing a phone or a key that is registered already.

Entra Policy Suite makes these passes in two places:

- **For the people of a registration wave** who have no passkey yet. Use it when a wave runs and some people cannot register by themselves. See the steps below.
- **For one break-glass account**, when it needs a new key or a new phone. See [A pass for one break-glass account](#a-pass-for-one-break-glass-account).

## Who does what

| Who | Does |
|---|---|
| A SuperAdmin of Entra Policy Suite (the person who asks) | Prepares the change, makes the passes and hands them out. Both steps are done by the same person. |
| A Global Administrator or Privileged Role Administrator | Runs the command that gives the engine the right, and the command that takes it away again |
| A SuperAdmin of Entra Policy Suite (the same person or another one) | Records the write grant |

One person can do all of it when that person has the roles. The right and the write grant are explained in [A right for one change](rights-for-one-change).

## What must be true first

1. **Temporary Access Pass is on in your tenant.** The Authentication methods page shows what its last read found; click **Read the tenant** there to read it again. While it is off, no pass can be made. Turn it on in the Microsoft Entra admin center, under **Authentication methods > Policies > Temporary Access Pass**. Check there that the people are in its scope, and how long a pass may last.
2. **You have a strong sign-in method of your own.** To make a pass, you sign in to Entra Policy Suite with a passkey or security key, Windows Hello for Business or the Microsoft Authenticator app, at most 15 minutes before. A one-time code from an authenticator app or from a small code device also counts, after your password. A text message, a phone call, a certificate or a Temporary Access Pass does not count. If you only have those, register a passkey or the Authenticator app for yourself first.
3. **The sign-in log of Microsoft Entra shows your sign-in.** Microsoft writes this log, and it can be some minutes late. Sometimes it is later than that. See [The sign-in log is late](#the-sign-in-log-is-late).
4. **The wave has started.** Its people are read when it starts.

## Give passes to the people of a wave

Plan about an hour the first time: a new right can take about 30 minutes to reach the engine. Start with a small wave, so you know the steps before you do many people.

### 1. Prepare

1. Open **Conditional Access > Authentication methods** and go to **Temporary Access Pass for the missing**. Only a SuperAdmin sees this part.
2. Pick the **Wave**. The list shows how many people are missing in each.
3. Set how many minutes a pass is valid: 60 by default, from 10 minutes to 480 (8 hours). Your tenant's own maximum also applies.
4. Leave **usable once** on, unless people need the pass more than one time.
5. To include a person who has an admin role, write the person's sign-in name in the field for admins. Use a comma between names. Leave it empty to include no admins.
6. Click **Prepare passes for the missing ...** and confirm.

Entra Policy Suite now reads the people in Microsoft Entra and prepares one change. No pass is made yet. The table below the button shows the change: **For** has everyone who gets a pass, with admins marked, and **Left out** has everyone else with the reason. Read both before you go on. If it is wrong, an Admin or SuperAdmin cancels the change on **Pending changes**, and you prepare a new one.

One change holds at most 500 people. A larger wave is refused, so make smaller waves.

### 2. Give the right and record the grant

Click **Record the sign-in methods write grant** on the change, here or on **Operations > Jobs > Pending changes**. The window names the person who makes the passes and everyone the passes are for.

1. A Global Administrator or Privileged Role Administrator runs the first command in the window. It gives the engine the right `UserAuthMethod-TAP.ReadWrite.All`. This is a strong right: whoever holds it can make a pass for any user and sign in as that user. Give it only for this change.
2. A SuperAdmin sets how long the grant is valid and clicks **Record the grant**. The window suggests 120 minutes.
3. Wait about 30 minutes, so that the right reaches the engine.

If the window says **The names could not be read**, do not record the grant. Close the window and open it again.

### 3. Make the passes

1. Sign in to Entra Policy Suite again with your passkey, security key, Windows Hello for Business or the Authenticator app. If Microsoft does not ask for it, sign in from a new private browser window: there it does.
2. Wait a few minutes for Microsoft's sign-in log.
3. Open **Conditional Access > Authentication methods** and click **Make the passes** on the change, within 15 minutes of signing in.
4. **Keep the page open** until it has the passes. Only this page in this browser can open them. Do not reload it, and do not go to another page.

The people are read once more right before the passes are made. Someone who got a passkey in the meantime is left out, and the list says so.

When the engine is done, the page opens the passes by itself, once:

- **Two or more passes** are downloaded as one CSV file, `eps-temporary-access-passes.csv`, with the sign-in name, the pass and the time it is valid until.
- **One pass** is shown on the page. Copy it at once: it is gone when you leave the page.

In the CSV file, a pass can have the mark `'` in front, so that Excel does not read it as a formula. The page then shows that pass as it really is. Use the one on the page.

Entra Policy Suite keeps no readable copy. Keep the file safe, and delete it when the passes are handed out.

### 4. Hand out the passes

Give each person only their own pass, in a way where you know who you are talking to: in person, or in a call with someone you recognize. Do not send it to a mailbox the person cannot open yet.

The person opens the **Security info** page of their Microsoft account (https://mysignins.microsoft.com/security-info), signs in with the pass and adds a passkey. With a pass that is usable once, Microsoft gives the person 10 minutes after the sign-in to finish.

### 5. Take the right away again

When the change is done, a Global Administrator or Privileged Role Administrator runs the second command in the window. The same command is at the end of the change's result. The right is never taken away by itself. See [Take the right away](rights-for-one-change#take-the-right-away).

## The time limits

| Time | What it means |
|---|---|
| 15 minutes | You must have signed in with your strong method at most this long before you click **Make the passes** |
| 20 minutes | One run makes passes for at most this long. People it did not come to are listed as not tried. They get no pass from this change: prepare a new one for them. |
| 30 minutes | A pass can be opened in your browser for this long after it was made. After that, its encrypted copy can no longer be opened and is deleted. |
| 10 minutes without news | Your page stops waiting when the engine shows no progress for this long. See the table below. |
| 7 days | A prepared change that nobody uses ends by itself |

The pass itself stays valid in Microsoft Entra until its own time is over or it is used, also when nobody opened it. If you lost a pass, delete it in the Microsoft Entra admin center: **Users** > the person > **Authentication methods**.

## Who is left out

| Reason on the page | What to do |
|---|---|
| **already has a passkey** | Nothing, if the passkey works. This also covers an old passkey that the wave shows as not used. If the person lost it, remove it in Microsoft Entra first, or make the pass there. |
| **already has a Temporary Access Pass** | Use that pass, or delete it in Microsoft Entra and prepare a new change. A pass that expired or was used does not count. |
| **has an Entra admin role (active or eligible)** | Prepare again with the person's sign-in name in the field for admins. A person who can reach an admin role through a group counts as an admin too. |
| **a break-glass account** | Never in a wave. Use the Break-glass page. |
| **the person who asks** | You never get a pass from your own change. Ask another SuperAdmin. |
| **not found** | The account is not in Microsoft Entra any more |
| **could not be read just now** | Try again in a few minutes. Nobody gets a pass on a guess. If the page says that a role assignment belongs to something that does not exist any more, remove that assignment in the Microsoft Entra admin center (**Roles and administrators**) first. The engine's log names it. |

## The sign-in log is late

Microsoft Entra writes the sign-in log, and Entra Policy Suite cannot make it faster. When your sign-in is not in it yet, no pass is made and the prepared change is kept.

| The page says | What to do |
|---|---|
| **The sign-in log of Microsoft Entra is not ready yet** | Wait a few minutes and click **Make the passes** again. If you signed in more than 15 minutes ago, sign in again first. |
| **The sign-in log of Microsoft Entra is slow right now** | Nothing you change here helps. Come back later the same day, sign in again, wait some minutes and try once more. |
| **MFA could not be proven** | Your sign-in did not use a method that counts. Sign in from a new private browser window with one that does. |

If the grant has run out in the meantime, record it again on the same change.

## When something goes wrong

Look at the **Result** and **Not made** columns of the change. A line in red needs you.

| What you see | What to do |
|---|---|
| **not known if a pass was made** | Open the Microsoft Entra admin center, **Users** > the person > **Authentication methods**, now. Delete a Temporary Access Pass that is there. Then prepare a new change for the person. |
| **a pass was made that nobody can open, and it could not be taken away** | The same: delete it in the Microsoft Entra admin center |
| A message that passes are **missing** (the engine made more than the page received) | Save the passes you have first. Then load the page again, compare, and delete the passes nobody can open. |
| **The page stopped waiting after 10 minutes** | Passes made after that can be opened by nobody. Look at the change again, and delete each pass it made in the Microsoft Entra admin center. |
| **The engine stopped in the middle of this run** | Look at each person the result names, and delete a pass that is there |
| **No pass to open: they were read already, or more than 30 minutes passed** | Delete the unused passes in the Microsoft Entra admin center, and prepare a new change |
| **You asked more than 10 minutes ago** | The engine was busy. No pass was made and the change is kept. Click **Make the passes** again. |
| **needs delegation** | There is no grant yet, the grant has run out, or the right has not reached the engine yet. Wait, or record the grant again. |
| **Microsoft asked to wait** | Microsoft was too busy for this person. Prepare a new change later. |
| **not made** with another reason | No pass was made for this person. Read the reason, then prepare a new change. |

A change is used once. After a run, the people who still need a pass need a new change with its own write grant.

## A pass for one break-glass account

Use this when a break-glass account needs a new security key or a new phone.

1. Sign in to Entra Policy Suite with your passkey, security key, Windows Hello for Business or the Authenticator app. The page needs a fresh sign-in for both clicks below.
2. In the **Security** menu, open **Break-glass** and go to **Register a new key or phone**. An Admin can open the page. Only a SuperAdmin sees this part.
3. Pick the account. Set the minutes: 60 by default, from 10 to 60.
4. Type the account's sign-in name again to confirm, and click **Make a one-time pass**. This first click only prepares the change. No pass is made.
5. Give the right and record the grant on **Operations > Jobs > Pending changes**, as for a wave.
6. After about 30 minutes, sign in again with your strong method, wait a few minutes for the sign-in log, and go back to the Break-glass page. Pick the same account, type its name again and click **Make a one-time pass** once more. Now the pass is made and shown on the page, once.
7. Copy it, sign in as the break-glass account, and register the new key or phone.
8. Take the right away again.

A pass for a break-glass account is always usable once and lasts at most 1 hour. Every new pass is a new change and needs its own write grant. If the account has a pass that still works, no new one is made.

Test the account afterwards. The page shows the account's sign-in methods and whether they are as its kind needs.

## What is kept

The audit trail keeps who got a pass, when, how long it was valid, whether it was usable once, who asked, how many were made, and who was left out or not made. It never holds a pass. See [Access and audit](access-and-audit).

On **Pending changes**, **Jobs** and **Runs**, only a SuperAdmin sees who a pass is for. The list on the Authentication methods page shows the changes of the last 7 days, and every change that still waits.

Verified against Entra Policy Suite 2.1.159 on 2026-12-19
