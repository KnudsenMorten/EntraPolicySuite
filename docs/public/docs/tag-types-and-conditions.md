# Tag types and conditions

Before you write rules, decide which tags you need. A **tag type** is one tag Entra Policy Suite writes, each in its own extension attribute. A **condition type** is something a rule can test.

## The shipped tag types

Entra dynamic groups and Conditional Access policies read their attributes.

| Tag type | Applies to | Attribute | What it says |
|---|---|---|---|
| AccountInfo | Users | extensionAttribute5 | Extra information about the account, for example Admin_Account or Service_Account |
| Classification | Users | extensionAttribute6 | Who the identity is: internal user, admin, external user, guest, service account, shared mailbox, Teams Room, break-glass account |
| Authentication | Users | extensionAttribute7 | How the identity must sign in, for example Internal_Admin_Cloud_FIDO or Internal_User_Cloud_MFA |
| Pilot | Users | extensionAttribute8 | The pilot ring a user is in (`_pilot1`, `_pilot2`, `_pilot3`), read by the pilot groups of the Conditional Access templates |
| Company | Users | extensionAttribute9 | A company code, for tenants with more than one company |
| DeviceCategory | Devices | extensionAttribute6 | What a device is: a privileged access workstation, a corporate Windows device, a kiosk, a personal phone |

![The Tag values page](images/docs-tag-types.png)

## The Tag values page

The page (**Tagging > Tag values**) has two parts: **User tag types** and **Device tag types**. Each part starts with an overview of the 15 extension attributes of users (or devices): which tag type holds each one, whether it is **Active** or **Off**, and which are free.

Each tag type is a card with its name, **Active** or **Off**, the extension attribute it is written to, the value mode and how many rules set it. Its values are listed open under **Values**, each with the rules that set it. The fallback values are folded under **Fallback**; a tag type that copies a property when no rule matches (for example Company, which copies the company name) says so there. An admin has these buttons on the card: **Edit**, **Switch on** or **Switch off**, **Add value** (at the end of the values) and, for a tag type you added, **Delete**.

## A tag type's settings

| Field | What it does |
|---|---|
| Name and description | Shown on every page that names it |
| Applies to | Users or devices |
| Attribute | The extension attribute it is written to. Two tag types cannot share one attribute. |
| Allowed values | A closed list. A rule can only set a value that is on it. A value that a rule sets cannot be removed. |
| Value mode | First (the first matching rule wins), Last, or Multiple (every matching rule adds its value) |
| Fallback values | What an object gets when no rule matches, for AD-synced and for cloud objects |
| Enabled | A tag type can be switched off as a whole |

## Adding values

Each tag type on the **Tag values** page shows its values in plain sight under **Values**, with who uses each one, and **Add value** at the end of the list. A value goes through the commit queue like any other change; once it is committed it is in the rule editors at once, also in an editor that was already open. In a rule editor, **Missing a value? Add it under Tag types** takes you there.

You can add your own tag types (for example a Department tag on extensionAttribute10) and values. A tag type that rules use cannot simply be saved with another attribute: moving the tags of existing users is a separate, planned change.

## Condition types

Entra Policy Suite ships 56 condition types: 20 for users and 36 for devices. The full list is in [Condition types](condition-types).

There are two kinds:

- **Property conditions** compare one Entra property with the rule's target: `UPN_Like adm-*`, `UserType_Like Guest`, `OperatingSystem_Like Windows*`, `TrustType_Like AzureAd`. Most of them come as a Like / NotLike pair.
- **Built-in modules** need more than one property: group membership (an AD group for synced users, an Entra group for cloud users), the Exchange mailbox type, and Teams Rooms by license.

![The Condition types page](images/docs-condition-types.png)

### Add your own

On the **Condition types** tab (**Tagging > Tag values > Condition types**), an admin adds a property condition for any user or device property by its Microsoft Graph name - a new property Microsoft adds, an extension attribute, a directory schema extension - with the operator it uses (like, not like, equals, contains). The engine reads the property in its next run, in the same single read as every other property the rules need. A condition type that a rule uses cannot be deleted.

New tag types, values and condition types go through the [Waiting for approval](commit-queue) page like rule changes.

Verified against Entra Policy Suite 2.1.109 on 2026-12-08
