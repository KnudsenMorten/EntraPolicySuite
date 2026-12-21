-- eps-schema.sql -- the EntraPolicySuite 2.0 store (DESIGN §3: the v1 CSV and config files move to SQL).
-- Applied by the install and by the nightly updater. Idempotent and ADDITIVE only (IF NOT EXISTS guards, PIM's model):
-- a run on an existing database creates what is missing and never drops, renames or narrows anything.
-- Identical on Azure SQL (Entra-only, managed identities as contained users) and on SQL Server 2019+.
--
-- No secret is ever stored here: break-glass passwords are shown once and never kept (DESIGN §5.1a), the product reads
-- no Key Vault, and identities are managed identities.

IF SCHEMA_ID('eps') IS NULL EXEC ('CREATE SCHEMA eps');

-- ---- schema version: one row per applied version of this file ------------------------------------------------------
IF OBJECT_ID('eps.SchemaVersion') IS NULL
CREATE TABLE eps.SchemaVersion (
    Version       INT           NOT NULL PRIMARY KEY,
    AppliedAtUtc  DATETIME2     NOT NULL CONSTRAINT DF_SchemaVersion_At DEFAULT SYSUTCDATETIME(),
    ProductVersion NVARCHAR(40) NULL
);

-- ---- settings: every behaviour a GUI setting (DESIGN §5.8, framework CONFIG-1) --------------------------------------
IF OBJECT_ID('eps.Setting') IS NULL
CREATE TABLE eps.Setting (
    Name          NVARCHAR(200)  NOT NULL PRIMARY KEY,   -- 'UserTagging.Enabled', 'NamedLocations.Region', ...
    Feature       NVARCHAR(60)   NOT NULL,               -- CA | UserTagging | DeviceTagging | IdentityReport | NamedLocations | Evaluator | TamperMonitor | Platform
    Value         NVARCHAR(MAX)  NULL,                   -- JSON or plain text
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_Setting_At DEFAULT SYSUTCDATETIME(),
    UpdatedBy     NVARCHAR(320)  NULL
);

-- the change journal behind undo (CONFIG-1 / AUDIT-1): every save of a setting, rule, tag type ...
IF OBJECT_ID('eps.ConfigChange') IS NULL
CREATE TABLE eps.ConfigChange (
    ChangeId      BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    AtUtc         DATETIME2      NOT NULL CONSTRAINT DF_ConfigChange_At DEFAULT SYSUTCDATETIME(),
    Actor         NVARCHAR(320)  NOT NULL,
    Entity        NVARCHAR(60)   NOT NULL,               -- Setting | UserTagRule | DeviceTagRule | TagType | ...
    EntityKey     NVARCHAR(400)  NOT NULL,
    Action        NVARCHAR(20)   NOT NULL,               -- Create | Update | Delete | Import
    BeforeJson    NVARCHAR(MAX)  NULL,
    AfterJson     NVARCHAR(MAX)  NULL,
    Source        NVARCHAR(60)   NULL                    -- gui | v1-import | updater
);

-- ---- tag types (DESIGN §5.6a) -------------------------------------------------------------------------------------
IF OBJECT_ID('eps.TagType') IS NULL
CREATE TABLE eps.TagType (
    Name                 NVARCHAR(60)   NOT NULL,
    ObjectType           NVARCHAR(10)   NOT NULL,        -- User | Device
    Description          NVARCHAR(1000) NULL,
    Attribute            NVARCHAR(60)   NOT NULL,        -- extensionAttribute1..15
    ValueMode            NVARCHAR(10)   NOT NULL CONSTRAINT DF_TagType_Mode DEFAULT 'First',   -- First | Last | Multiple
    AllowMultiple        BIT            NOT NULL CONSTRAINT DF_TagType_Multi DEFAULT 0,
    FallbackAD           NVARCHAR(1024) NULL,
    FallbackCloud        NVARCHAR(1024) NULL,
    FallbackFromProperty NVARCHAR(100)  NULL,            -- v1 Company <- companyName, only when the type has no rules
    Enabled              BIT            NOT NULL CONSTRAINT DF_TagType_Enabled DEFAULT 1,
    Shipped              BIT            NOT NULL CONSTRAINT DF_TagType_Shipped DEFAULT 0,
    UpdatedAtUtc         DATETIME2      NOT NULL CONSTRAINT DF_TagType_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TagType PRIMARY KEY (ObjectType, Name),
    CONSTRAINT CK_TagType_Object CHECK (ObjectType IN ('User', 'Device')),
    CONSTRAINT CK_TagType_Mode CHECK (ValueMode IN ('First', 'Last', 'Multiple')),
    CONSTRAINT CK_TagType_Attr CHECK (Attribute LIKE 'extensionAttribute[1-9]' OR Attribute LIKE 'extensionAttribute1[0-5]')
);
-- broken-reference guard (DESIGN §5.9): two tag types of one object type on one attribute
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_TagType_Attribute' AND object_id = OBJECT_ID('eps.TagType'))
CREATE UNIQUE INDEX UX_TagType_Attribute ON eps.TagType (ObjectType, Attribute);

-- the closed list of values a tag type allows; IsPattern = a wildcard for generated values (v1 Exchange_*)
IF OBJECT_ID('eps.TagValue') IS NULL
CREATE TABLE eps.TagValue (
    ObjectType    NVARCHAR(10)   NOT NULL,
    TagType       NVARCHAR(60)   NOT NULL,
    Value         NVARCHAR(1024) NOT NULL,
    IsPattern     BIT            NOT NULL CONSTRAINT DF_TagValue_Pattern DEFAULT 0,
    Description   NVARCHAR(1000) NULL,
    CONSTRAINT PK_TagValue PRIMARY KEY (ObjectType, TagType, Value),
    CONSTRAINT FK_TagValue_Type FOREIGN KEY (ObjectType, TagType) REFERENCES eps.TagType (ObjectType, Name)
);

-- ---- the people store (framework PEOPLE-SEARCH-1, 2.1.89): the web app makes no Graph call - its pickers search THIS
-- table, which only the ENGINE fills with its own read rights: (a) a scoped collect of the principals EPS's own rows name
-- (alert recipients, exclude lists, the access list, the break-glass accounts, the allow list, the group conditions,
-- the verified domains), (b) a targeted lookup of a typed name (eps.DirectoryLookup). Names only - no secret, no token.
IF OBJECT_ID('eps.DirectoryObject') IS NULL
CREATE TABLE eps.DirectoryObject (
    Kind          NVARCHAR(20)   NOT NULL,               -- user | group | device | application | domain
    ObjectId      NVARCHAR(100)  NOT NULL,               -- the Entra object id (a domain: its name)
    DisplayName   NVARCHAR(400)  NULL,
    Principal     NVARCHAR(320)  NULL,                   -- user: UPN; application: appId; device: deviceId; domain: its name
    Mail          NVARCHAR(320)  NULL,
    Detail        NVARCHAR(400)  NULL,                   -- a device's operating system, a domain's "default" / "initial"
    Source        NVARCHAR(20)   NOT NULL CONSTRAINT DF_DirectoryObject_Source DEFAULT 'collect',   -- collect | lookup
    SeenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_DirectoryObject_Seen DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_DirectoryObject PRIMARY KEY (Kind, ObjectId),
    CONSTRAINT CK_DirectoryObject_Kind CHECK (Kind IN ('user', 'group', 'device', 'application', 'domain')),
    CONSTRAINT CK_DirectoryObject_Source CHECK (Source IN ('collect', 'lookup'))
);
-- ONE validated lookup request per typed name, written by the web app (kind + key only - never a Graph path or filter
-- text); the engine builds the Graph read itself, answers it and marks it Done / Failed
IF OBJECT_ID('eps.DirectoryLookup') IS NULL
CREATE TABLE eps.DirectoryLookup (
    LookupId       BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Kind           NVARCHAR(20)   NOT NULL,              -- user | group | device | application | domain
    KeyType        NVARCHAR(10)   NOT NULL,              -- prefix | upn | id
    KeyText        NVARCHAR(100)  NOT NULL,
    RequestedBy    NVARCHAR(320)  NOT NULL,
    RequestedAtUtc DATETIME2      NOT NULL CONSTRAINT DF_DirectoryLookup_At DEFAULT SYSUTCDATETIME(),
    Status         NVARCHAR(12)   NOT NULL CONSTRAINT DF_DirectoryLookup_Status DEFAULT 'Pending',   -- Pending | Done | Failed
    AnsweredAtUtc  DATETIME2      NULL,
    Found          INT            NULL,
    Error          NVARCHAR(400)  NULL,
    CONSTRAINT CK_DirectoryLookup_Kind CHECK (Kind IN ('user', 'group', 'device', 'application', 'domain')),
    CONSTRAINT CK_DirectoryLookup_KeyType CHECK (KeyType IN ('prefix', 'upn', 'id')),
    CONSTRAINT CK_DirectoryLookup_Status CHECK (Status IN ('Pending', 'Done', 'Failed'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_DirectoryLookup_Key' AND object_id = OBJECT_ID('eps.DirectoryLookup'))
CREATE INDEX IX_DirectoryLookup_Key ON eps.DirectoryLookup (Kind, KeyType, KeyText, RequestedAtUtc);

-- ---- condition types (DESIGN §5.6b): the customer's own property conditions; shipped ones live in the release ------
IF OBJECT_ID('eps.ConditionType') IS NULL
CREATE TABLE eps.ConditionType (
    Id            NVARCHAR(100)  NOT NULL,
    ObjectType    NVARCHAR(10)   NOT NULL,
    Property      NVARCHAR(200)  NOT NULL,               -- Graph property path, e.g. 'department', 'employeeOrgData.division'
    Operator      NVARCHAR(20)   NOT NULL,               -- like | notlike | equals | boolMatch | boolEquals | contains | notcontains
    Guard         NVARCHAR(20)   NOT NULL CONSTRAINT DF_ConditionType_Guard DEFAULT 'none',
    Description   NVARCHAR(1000) NULL,
    Enabled       BIT            NOT NULL CONSTRAINT DF_ConditionType_Enabled DEFAULT 1,
    CONSTRAINT PK_ConditionType PRIMARY KEY (ObjectType, Id)
);

-- ---- tag rules: one CARD per rule, its conditions ANDed (DESIGN §3 UserTagRule / DeviceTagRule, §5.9) --------------
-- The v1 ConditionGroup survives only as V1ConditionGroup, for the CSV export / re-import (no group number to forget).
IF OBJECT_ID('eps.UserTagRule') IS NULL
CREATE TABLE eps.UserTagRule (
    RuleId            INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RuleSet           NVARCHAR(60)   NOT NULL CONSTRAINT DF_UserTagRule_Set DEFAULT 'default',
    [Order]           INT            NOT NULL,
    Persona           NVARCHAR(200)  NOT NULL,
    TagType           NVARCHAR(60)   NOT NULL,
    TagValueAD        NVARCHAR(1024) NULL,
    TagValueCloud     NVARCHAR(1024) NULL,
    Enabled           BIT            NOT NULL CONSTRAINT DF_UserTagRule_Enabled DEFAULT 1,
    Source            NVARCHAR(30)   NOT NULL CONSTRAINT DF_UserTagRule_Source DEFAULT 'gui',   -- gui | v1-import | pack
    V1ConditionGroup  NVARCHAR(100)  NULL,
    Notes             NVARCHAR(1000) NULL,
    UpdatedAtUtc      DATETIME2      NOT NULL CONSTRAINT DF_UserTagRule_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.UserTagRuleCondition') IS NULL
CREATE TABLE eps.UserTagRuleCondition (
    RuleId        INT            NOT NULL REFERENCES eps.UserTagRule (RuleId) ON DELETE CASCADE,
    Seq           INT            NOT NULL,               -- order inside the card (the last condition's Modified value wins)
    ConditionType NVARCHAR(100)  NOT NULL,
    Target        NVARCHAR(1024) NULL,
    CONSTRAINT PK_UserTagRuleCondition PRIMARY KEY (RuleId, Seq)
);
IF OBJECT_ID('eps.DeviceTagRule') IS NULL
CREATE TABLE eps.DeviceTagRule (
    RuleId            INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RuleSet           NVARCHAR(60)   NOT NULL CONSTRAINT DF_DeviceTagRule_Set DEFAULT 'default',
    [Order]           INT            NOT NULL,
    TagType           NVARCHAR(60)   NOT NULL,
    TagValue          NVARCHAR(1024) NULL,               -- empty = clear the attribute (v1)
    Enabled           BIT            NOT NULL CONSTRAINT DF_DeviceTagRule_Enabled DEFAULT 1,
    Source            NVARCHAR(30)   NOT NULL CONSTRAINT DF_DeviceTagRule_Source DEFAULT 'gui',
    V1ConditionGroup  NVARCHAR(100)  NULL,
    Notes             NVARCHAR(1000) NULL,
    UpdatedAtUtc      DATETIME2      NOT NULL CONSTRAINT DF_DeviceTagRule_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.DeviceTagRuleCondition') IS NULL
CREATE TABLE eps.DeviceTagRuleCondition (
    RuleId        INT            NOT NULL REFERENCES eps.DeviceTagRule (RuleId) ON DELETE CASCADE,
    Seq           INT            NOT NULL,
    ConditionType NVARCHAR(100)  NOT NULL,
    Target        NVARCHAR(1024) NULL,
    CONSTRAINT PK_DeviceTagRuleCondition PRIMARY KEY (RuleId, Seq)
);

-- ---- saved scopes (DESIGN §5.8): one user, a list, a group, an OU, a filter ----------------------------------------
IF OBJECT_ID('eps.Scope') IS NULL
CREATE TABLE eps.Scope (
    Name          NVARCHAR(100)  NOT NULL PRIMARY KEY,
    ObjectType    NVARCHAR(10)   NOT NULL,
    Kind          NVARCHAR(20)   NOT NULL,               -- Everyone | Objects | Group | OU | Filter
    Definition    NVARCHAR(MAX)  NULL,                   -- JSON
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_Scope_At DEFAULT SYSUTCDATETIME()
);

-- ---- CA management inputs (v1 custom + locked config) -------------------------------------------------------------
IF OBJECT_ID('eps.BreakGlassAccount') IS NULL
CREATE TABLE eps.BreakGlassAccount (
    UserPrincipalName      NVARCHAR(320)  NOT NULL PRIMARY KEY,
    DisplayName            NVARCHAR(200)  NULL,
    AuthenticationMethod   NVARCHAR(60)   NULL,
    ClassificationTagValue NVARCHAR(200)  NULL,
    AuthenticationTagValue NVARCHAR(200)  NULL,
    Placement              NVARCHAR(1000) NULL,          -- where the key / account is kept - customer text, never a secret
    Enabled                BIT            NOT NULL CONSTRAINT DF_BreakGlass_Enabled DEFAULT 1,
    UpdatedAtUtc           DATETIME2      NOT NULL CONSTRAINT DF_BreakGlass_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.AdminUnit') IS NULL
CREATE TABLE eps.AdminUnit (
    DisplayName   NVARCHAR(200)  NOT NULL PRIMARY KEY,
    Purpose       NVARCHAR(20)   NOT NULL,               -- Target | Pilot | Exclude | BreakGlass
    Description   NVARCHAR(1000) NULL
);
IF OBJECT_ID('eps.TargetGroup') IS NULL
CREATE TABLE eps.TargetGroup (
    DisplayName   NVARCHAR(256)  NOT NULL PRIMARY KEY,
    VariableName  NVARCHAR(100)  NOT NULL,
    Assignment    NVARCHAR(10)   NOT NULL,               -- Dynamic | Assigned
    Description   NVARCHAR(1000) NULL,
    GroupQuery    NVARCHAR(MAX)  NULL,                   -- the dynamic membership rule
    Locked        BIT            NOT NULL CONSTRAINT DF_TargetGroup_Locked DEFAULT 1   -- shipped with the release
);
IF OBJECT_ID('eps.PolicyTemplate') IS NULL
CREATE TABLE eps.PolicyTemplate (
    TemplateId    NVARCHAR(20)   NOT NULL,               -- CA000 .. CA800
    Version       NVARCHAR(20)   NOT NULL,
    Persona       NVARCHAR(100)  NULL,
    DisplayName   NVARCHAR(256)  NOT NULL,
    BodyJson      NVARCHAR(MAX)  NOT NULL,
    Notes         NVARCHAR(MAX)  NULL,
    CONSTRAINT PK_PolicyTemplate PRIMARY KEY (TemplateId, Version)
);
IF OBJECT_ID('eps.PolicyInstance') IS NULL
CREATE TABLE eps.PolicyInstance (
    TemplateId        NVARCHAR(20)   NOT NULL PRIMARY KEY,
    TemplateVersion   NVARCHAR(20)   NOT NULL,
    Stage             NVARCHAR(20)   NOT NULL,           -- Initial | Pilot1 | Pilot2 | Pilot3 | Prod | Disabled
    TenantPolicyId    UNIQUEIDENTIFIER NULL,
    LastDeployedJson  NVARCHAR(MAX)  NULL,               -- kept for the diff and the rollback
    LastDeployedAtUtc DATETIME2      NULL
);

-- ---- named locations from Azure service tags (DESIGN §5.5) --------------------------------------------------------
IF OBJECT_ID('eps.ServiceTagLocation') IS NULL
CREATE TABLE eps.ServiceTagLocation (
    Tag           NVARCHAR(200)  NOT NULL PRIMARY KEY,
    Enabled       BIT            NOT NULL CONSTRAINT DF_ServiceTag_Enabled DEFAULT 1
);
IF OBJECT_ID('eps.ServiceTagPrefix') IS NULL
CREATE TABLE eps.ServiceTagPrefix (
    Tag           NVARCHAR(200)  NOT NULL,
    Prefix        NVARCHAR(64)   NOT NULL,
    SeenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_ServiceTagPrefix_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_ServiceTagPrefix PRIMARY KEY (Tag, Prefix)
);

-- ---- runs: the same run record for every job (DESIGN §2a "Monitor", §4) ---------------------------------------------
IF OBJECT_ID('eps.Run') IS NULL
CREATE TABLE eps.Run (
    RunId         UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    Job           NVARCHAR(60)   NOT NULL,               -- UserTagging | DeviceTagging | IdentityReport | NamedLocations | PolicyDeploy | Evaluator | TamperMonitor
    Mode          NVARCHAR(10)   NOT NULL,               -- Preview | Apply | Undo
    Scope         NVARCHAR(MAX)  NULL,                   -- JSON; NULL = everyone
    StartedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_Run_Started DEFAULT SYSUTCDATETIME(),
    EndedAtUtc    DATETIME2      NULL,
    Status        NVARCHAR(20)   NOT NULL CONSTRAINT DF_Run_Status DEFAULT 'Running',   -- Running | Succeeded | Failed | Held | PartlyFailed
    HeldReason    NVARCHAR(1000) NULL,                   -- the mass-change guard's counts (DESIGN §5.9)
    ApprovedBy    NVARCHAR(320)  NULL,
    Objects       INT            NULL,
    Planned       INT            NULL,
    Overwrites    INT            NULL,
    Applied       INT            NULL,
    Failed        INT            NULL,
    Skipped       INT            NULL,
    SummaryJson   NVARCHAR(MAX)  NULL,
    UndoOfRunId   UNIQUEIDENTIFIER NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Run_Job' AND object_id = OBJECT_ID('eps.Run'))
CREATE INDEX IX_Run_Job ON eps.Run (Job, StartedAtUtc DESC);

-- every tag the engine writes (or plans): the history, the tamper monitor's "engine's own" record, and undo
IF OBJECT_ID('eps.TagChange') IS NULL
CREATE TABLE eps.TagChange (
    ChangeId      BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RunId         UNIQUEIDENTIFIER NOT NULL REFERENCES eps.Run (RunId),
    ObjectType    NVARCHAR(10)   NOT NULL,
    ObjectId      UNIQUEIDENTIFIER NOT NULL,
    ObjectName    NVARCHAR(400)  NULL,
    Directory     NVARCHAR(10)   NOT NULL,               -- Cloud | AD
    TagType       NVARCHAR(60)   NOT NULL,
    Attribute     NVARCHAR(60)   NOT NULL,
    OldValue      NVARCHAR(1024) NULL,
    NewValue      NVARCHAR(1024) NULL,
    Reason        NVARCHAR(20)   NOT NULL,               -- Rule | Fallback | CopyProperty | Undo | Restore
    Persona       NVARCHAR(400)  NULL,
    RuleIds       NVARCHAR(400)  NULL,
    Status        NVARCHAR(20)   NOT NULL CONSTRAINT DF_TagChange_Status DEFAULT 'Planned',   -- Planned | Applied | Failed | Skipped
    Error         NVARCHAR(2000) NULL,
    AtUtc         DATETIME2      NOT NULL CONSTRAINT DF_TagChange_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TagChange_Object' AND object_id = OBJECT_ID('eps.TagChange'))
CREATE INDEX IX_TagChange_Object ON eps.TagChange (ObjectId, Attribute, AtUtc DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TagChange_Run' AND object_id = OBJECT_ID('eps.TagChange'))
CREATE INDEX IX_TagChange_Run ON eps.TagChange (RunId);

-- the run's log, per the feature's logging level (Off | Normal | Verbose, DESIGN §5.8)
IF OBJECT_ID('eps.RunLog') IS NULL
CREATE TABLE eps.RunLog (
    RunId         UNIQUEIDENTIFIER NOT NULL REFERENCES eps.Run (RunId),
    Seq           INT            NOT NULL,
    AtUtc         DATETIME2      NOT NULL CONSTRAINT DF_RunLog_At DEFAULT SYSUTCDATETIME(),
    Level         NVARCHAR(10)   NOT NULL,               -- Info | Warning | Error | Verbose
    Message       NVARCHAR(MAX)  NOT NULL,
    CONSTRAINT PK_RunLog PRIMARY KEY (RunId, Seq)
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 1)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (1, '2.0.0');

-- ---- version 2: the scheduler (DESIGN §4) ---------------------------------------------------------------------------
-- One row per recurring job. The tick (every 5 min) starts a job's Container Apps Job when it is due. Schedule is a
-- setting the customer changes in the GUI: 'daily HH:mm' | 'weekly <ddd> HH:mm' | 'every <N>m' | 'manual', in the
-- Platform.TimeZone setting's time zone. The updater converges missing rows with the defaults, never overwrites one.
IF OBJECT_ID('eps.JobSchedule') IS NULL
CREATE TABLE eps.JobSchedule (
    Job             NVARCHAR(60)   NOT NULL PRIMARY KEY,
    Schedule        NVARCHAR(40)   NOT NULL,
    AcaJobName      NVARCHAR(32)   NOT NULL,             -- the Container Apps Job the tick starts
    Enabled         BIT            NOT NULL CONSTRAINT DF_JobSchedule_Enabled DEFAULT 1,
    LastStartedUtc  DATETIME2      NULL,                 -- the tick's claim: set atomically before the start
    LastStartResult NVARCHAR(400)  NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_JobSchedule_At DEFAULT SYSUTCDATETIME()
);
-- "Run now", a preview, a scoped test run, an approved re-run of a held run: written by the GUI, started by the tick,
-- taken by the job (Pending -> Dispatched -> Running -> Done | Failed | Refused)
IF OBJECT_ID('eps.JobRequest') IS NULL
CREATE TABLE eps.JobRequest (
    RequestId       UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    Job             NVARCHAR(60)   NOT NULL,
    Mode            NVARCHAR(10)   NOT NULL,             -- Preview | Apply
    Scope           NVARCHAR(MAX)  NULL,                 -- JSON; NULL = everyone
    RequestedBy     NVARCHAR(320)  NOT NULL,
    ApprovedBy      NVARCHAR(320)  NULL,                 -- an admin's approval of a held run
    RequestedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_JobRequest_At DEFAULT SYSUTCDATETIME(),
    Status          NVARCHAR(20)   NOT NULL CONSTRAINT DF_JobRequest_Status DEFAULT 'Pending',
    StatusText      NVARCHAR(1000) NULL,
    RunId           UNIQUEIDENTIFIER NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_JobRequest_Upd DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_JobRequest_Status' AND object_id = OBJECT_ID('eps.JobRequest'))
CREATE INDEX IX_JobRequest_Status ON eps.JobRequest (Status, Job, RequestedAtUtc);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 2)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (2, '2.0.0');

GO
-- ---- version 3: which path wrote a tag (Graph, or v1's Exchange fallback for a mail-enabled user) ------------------
IF COL_LENGTH('eps.TagChange', 'Via') IS NULL
ALTER TABLE eps.TagChange ADD Via NVARCHAR(40) NULL;     -- Graph | Exchange Set-Mailbox | Exchange Set-MailUser | Worker

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 3)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (3, '2.0.0');

GO
-- ---- version 4: the tag tamper monitor (DESIGN §5.7a) ------------------------------------------------------------
-- the last value the monitor saw per watched attribute (its baseline), the delta links, and every foreign change found
IF OBJECT_ID('eps.WatchedValue') IS NULL
CREATE TABLE eps.WatchedValue (
    ObjectType    NVARCHAR(10)   NOT NULL,
    ObjectId      UNIQUEIDENTIFIER NOT NULL,
    Attribute     NVARCHAR(60)   NOT NULL,
    Value         NVARCHAR(1024) NULL,
    ObjectName    NVARCHAR(400)  NULL,
    SeenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_WatchedValue_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_WatchedValue PRIMARY KEY (ObjectType, ObjectId, Attribute)
);
IF OBJECT_ID('eps.MonitorState') IS NULL
CREATE TABLE eps.MonitorState (
    Name          NVARCHAR(100)  NOT NULL PRIMARY KEY,   -- 'delta:User', 'delta:Device', 'fullCompare'
    Value         NVARCHAR(MAX)  NULL,                   -- the delta link / the last full compare
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_MonitorState_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.TamperEvent') IS NULL
CREATE TABLE eps.TamperEvent (
    EventId       BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RunId         UNIQUEIDENTIFIER NULL,
    FoundAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TamperEvent_At DEFAULT SYSUTCDATETIME(),
    ObjectType    NVARCHAR(10)   NOT NULL,
    ObjectId      UNIQUEIDENTIFIER NOT NULL,
    ObjectName    NVARCHAR(400)  NULL,
    TagType       NVARCHAR(60)   NULL,
    Attribute     NVARCHAR(60)   NOT NULL,
    OldValue      NVARCHAR(1024) NULL,
    NewValue      NVARCHAR(1024) NULL,
    Severity      NVARCHAR(10)   NOT NULL,               -- High | Normal
    Initiator     NVARCHAR(400)  NULL,                   -- who, from the audit log; NULL = unknown (no audit log / not found)
    InitiatorKind NVARCHAR(20)   NULL,                   -- user | app | sync | unknown
    FoundBy       NVARCHAR(20)   NOT NULL,               -- delta | fullCompare
    Detail        NVARCHAR(2000) NULL,                   -- what it means ("is now outside ...")
    Status        NVARCHAR(20)   NOT NULL CONSTRAINT DF_TamperEvent_Status DEFAULT 'Open',   -- Open | Restored | Accepted | Allowed | Superseded | Replaced
    ResolvedBy    NVARCHAR(320)  NULL,
    ResolvedAtUtc DATETIME2      NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TamperEvent_Open' AND object_id = OBJECT_ID('eps.TamperEvent'))
CREATE INDEX IX_TamperEvent_Open ON eps.TamperEvent (Status, FoundAtUtc DESC);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 4)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (4, '2.0.0');

GO
-- ---- version 5: the hybrid worker (DESIGN §6) - the cloud and the worker meet only here, never inbound ------------
IF OBJECT_ID('eps.WorkerHeartbeat') IS NULL
CREATE TABLE eps.WorkerHeartbeat (
    WorkerName    NVARCHAR(100)  NOT NULL PRIMARY KEY,
    Machine       NVARCHAR(256)  NULL,
    RunAs         NVARCHAR(256)  NULL,                   -- the gMSA the worker writes AD as
    Version       NVARCHAR(40)   NULL,
    LastSeenUtc   DATETIME2      NOT NULL,
    LastResult    NVARCHAR(1000) NULL
);
-- one AD change per package (an AD-synced user's tag): queued by the tagging job, claimed and applied by the worker
IF OBJECT_ID('eps.WorkPackage') IS NULL
CREATE TABLE eps.WorkPackage (
    PackageId     BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Kind          NVARCHAR(30)   NOT NULL,               -- AdSetAttribute
    ChangeId      BIGINT         NULL REFERENCES eps.TagChange (ChangeId),
    RunId         UNIQUEIDENTIFIER NULL,
    Payload       NVARCHAR(MAX)  NOT NULL,               -- JSON: sid, upn, attribute, value
    Status        NVARCHAR(20)   NOT NULL CONSTRAINT DF_WorkPackage_Status DEFAULT 'Queued',   -- Queued | Claimed | Done | Failed
    Attempts      INT            NOT NULL CONSTRAINT DF_WorkPackage_Attempts DEFAULT 0,
    ClaimedBy     NVARCHAR(100)  NULL,
    ClaimedAtUtc  DATETIME2      NULL,
    DoneAtUtc     DATETIME2      NULL,
    Error         NVARCHAR(2000) NULL,
    QueuedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_WorkPackage_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_WorkPackage_Status' AND object_id = OBJECT_ID('eps.WorkPackage'))
CREATE INDEX IX_WorkPackage_Status ON eps.WorkPackage (Status, QueuedAtUtc);
-- AD group members (recursive, user objects) for the MemberOfGroup rules on AD-synced users: the job asks for a group,
-- the worker keeps its snapshot fresh
IF OBJECT_ID('eps.AdGroupSnapshotInfo') IS NULL
CREATE TABLE eps.AdGroupSnapshotInfo (
    GroupName      NVARCHAR(256)  NOT NULL PRIMARY KEY,
    Found          BIT            NULL,                  -- NULL = never read yet
    Members        INT            NULL,
    RequestedAtUtc DATETIME2      NOT NULL CONSTRAINT DF_AdGroupInfo_Req DEFAULT SYSUTCDATETIME(),
    RefreshedAtUtc DATETIME2      NULL,
    Error          NVARCHAR(1000) NULL
);
IF OBJECT_ID('eps.AdGroupMember') IS NULL
CREATE TABLE eps.AdGroupMember (
    GroupName     NVARCHAR(256)  NOT NULL,
    MemberUpn     NVARCHAR(320)  NOT NULL,
    CONSTRAINT PK_AdGroupMember PRIMARY KEY (GroupName, MemberUpn)
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 5)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (5, '2.0.0');

GO
-- ---- version 6: the tamper alerts (DESIGN §5.7a) -------------------------------------------------------------------
-- an event is alerted once (the mail of the run that found it)
IF COL_LENGTH('eps.TamperEvent', 'AlertedAtUtc') IS NULL
ALTER TABLE eps.TamperEvent ADD AlertedAtUtc DATETIME2 NULL;
-- the break-glass accounts the Azure Monitor rules watch: Entra (UPN + object id) or AD (sAMAccountName + SID)
IF COL_LENGTH('eps.BreakGlassAccount', 'Directory') IS NULL
ALTER TABLE eps.BreakGlassAccount ADD Directory NVARCHAR(10) NOT NULL CONSTRAINT DF_BreakGlass_Directory DEFAULT 'Entra';   -- Entra | AD
IF COL_LENGTH('eps.BreakGlassAccount', 'ObjectId') IS NULL
ALTER TABLE eps.BreakGlassAccount ADD ObjectId UNIQUEIDENTIFIER NULL;          -- Entra object id
IF COL_LENGTH('eps.BreakGlassAccount', 'Sid') IS NULL
ALTER TABLE eps.BreakGlassAccount ADD Sid NVARCHAR(200) NULL;                  -- AD objectSid

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 6)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (6, '2.0.0');

GO
-- ---- version 7: the web app (DESIGN §2) - who may use it, the audit trail (framework AUDIT-1), signed requests (§12.11f)
-- who may do what in the GUI: a person (by Entra object id; the UPN only until the first sign-in fills the id). A verified
-- user with no row is a Reader (fail closed); the last SuperAdmin cannot be removed (the web app's guard).
IF OBJECT_ID('eps.WebAccess') IS NULL
CREATE TABLE eps.WebAccess (
    Principal     NVARCHAR(320)  NOT NULL PRIMARY KEY,   -- the UPN, lower-case
    ObjectId      UNIQUEIDENTIFIER NULL,
    Role          NVARCHAR(20)   NOT NULL,
    GrantedBy     NVARCHAR(320)  NOT NULL,
    GrantedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_WebAccess_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_WebAccess_Role CHECK (Role IN ('SuperAdmin', 'Admin', 'Reader'))
);
-- AUDIT-1.1: one row per event, from every surface (web, job, setup). Append-only IN THE DATABASE: no runtime identity is
-- owner or ddladmin (framework §12.23), so the DENY binds every one of them, including identities added later.
IF OBJECT_ID('eps.AuditEvent') IS NULL
CREATE TABLE eps.AuditEvent (
    Id            BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    TsUtc         DATETIME2      NOT NULL CONSTRAINT DF_AuditEvent_Ts DEFAULT SYSUTCDATETIME(),
    Action        NVARCHAR(100)  NOT NULL,               -- domain.object.verb, a closed list (EPS-Audit.ps1)
    Actor         NVARCHAR(320)  NOT NULL,
    ActorSource   NVARCHAR(20)   NOT NULL,               -- web | job | setup
    Target        NVARCHAR(1000) NULL,
    Reason        NVARCHAR(1000) NULL,
    Outcome       NVARCHAR(20)   NOT NULL,               -- ok | error | refused | held
    OutcomeText   NVARCHAR(2000) NULL,
    BeforeJson    NVARCHAR(MAX)  NULL,
    AfterJson     NVARCHAR(MAX)  NULL,
    CorrelationId UNIQUEIDENTIFIER NULL,
    RunId         UNIQUEIDENTIFIER NULL,
    WhatIf        BIT            NOT NULL CONSTRAINT DF_AuditEvent_WhatIf DEFAULT 0
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AuditEvent_Ts' AND object_id = OBJECT_ID('eps.AuditEvent'))
CREATE INDEX IX_AuditEvent_Ts ON eps.AuditEvent (TsUtc DESC);
DENY UPDATE, DELETE ON eps.AuditEvent TO public;
-- a request that leads to an outside change carries the requester's signed token and when the web app verified it; the
-- engine verifies it again before it acts. CorrelationId = the audit event of the request (request -> run -> changes).
IF COL_LENGTH('eps.JobRequest', 'SignedToken') IS NULL
ALTER TABLE eps.JobRequest ADD SignedToken NVARCHAR(MAX) NULL, SignedVerifiedAtUtc DATETIME2 NULL, CorrelationId UNIQUEIDENTIFIER NULL, Reason NVARCHAR(1000) NULL;

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 7)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (7, '2.0.0');

-- ---- version 8: the CA Policy Analyzer (DESIGN §5.7; v1 CAPolicyEvaluator) - READ ONLY towards the tenant ----------------
-- the tenant's CA policies as the analyzer last read them (the GUI picks from it: the web app never calls Graph)
IF OBJECT_ID('eps.CaPolicy') IS NULL
CREATE TABLE eps.CaPolicy (
    PolicyId      UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    DisplayName   NVARCHAR(256)  NOT NULL,
    State         NVARCHAR(60)   NULL,                   -- enabled | disabled | enabledForReportingButNotEnforced
    ModifiedAtUtc DATETIMEOFFSET NULL,
    SeenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_CaPolicy_Seen DEFAULT SYSUTCDATETIME()
);
-- one analysis = one policy in one run (an ad-hoc run or a monitor's)
IF OBJECT_ID('eps.CaAnalysis') IS NULL
CREATE TABLE eps.CaAnalysis (
    AnalysisId     UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    RunId          UNIQUEIDENTIFIER NOT NULL,
    PolicyId       UNIQUEIDENTIFIER NOT NULL,
    DisplayName    NVARCHAR(256)  NOT NULL,
    PolicyState    NVARCHAR(60)   NULL,
    Mode           NVARCHAR(20)   NOT NULL,              -- SignInLogs | WhatIf
    WindowStartUtc DATETIME2      NULL,
    WindowEndUtc   DATETIME2      NULL,
    InScope        INT            NOT NULL,
    Impacted       INT            NOT NULL,
    NotImpacted    INT            NOT NULL,
    Errors         INT            NOT NULL,
    ByClassJson    NVARCHAR(MAX)  NULL,
    ConditionsJson NVARCHAR(MAX)  NULL,                  -- WhatIf: the simulated sign-in
    UnresolvedJson NVARCHAR(MAX)  NULL,                  -- conditions that could not be simulated (said, never guessed)
    WarningsJson   NVARCHAR(MAX)  NULL,
    Monitor        NVARCHAR(100)  NULL,                  -- the monitor that ran it; NULL = ad hoc
    CreatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_CaAnalysis_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_CaAnalysis_Mode CHECK (Mode IN ('SignInLogs', 'WhatIf'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaAnalysis_At' AND object_id = OBJECT_ID('eps.CaAnalysis'))
CREATE INDEX IX_CaAnalysis_At ON eps.CaAnalysis (CreatedAtUtc DESC);
-- per user (or service principal): the classification and why
IF OBJECT_ID('eps.CaAnalysisResult') IS NULL
CREATE TABLE eps.CaAnalysisResult (
    AnalysisId        UNIQUEIDENTIFIER NOT NULL REFERENCES eps.CaAnalysis (AnalysisId) ON DELETE CASCADE,
    Seq               INT            NOT NULL,
    UserId            NVARCHAR(64)   NULL,
    UserPrincipalName NVARCHAR(320)  NULL,
    DisplayName       NVARCHAR(400)  NULL,
    IsSpn             BIT            NOT NULL CONSTRAINT DF_CaAnalysisResult_Spn DEFAULT 0,
    Classification    NVARCHAR(30)   NOT NULL,           -- BLOCKED | REGRESSED | CHALLENGED | RECOVERED | OK | NO_SIGNIN | ALLOWED | NOT_IN_SCOPE | ERROR | SPN_*
    Impacted          BIT            NOT NULL,
    Reason            NVARCHAR(1000) NULL,
    GrantControls     NVARCHAR(400)  NULL,
    SessionControls   NVARCHAR(400)  NULL,
    LastSignInUtc     DATETIME2      NULL,
    Country           NVARCHAR(10)   NULL,
    City              NVARCHAR(200)  NULL,
    IPAddress         NVARCHAR(64)   NULL,
    DeviceOS          NVARCHAR(100)  NULL,
    Browser           NVARCHAR(200)  NULL,
    ClientApp         NVARCHAR(100)  NULL,
    Application       NVARCHAR(400)  NULL,
    RiskLevel         NVARCHAR(30)   NULL,
    RiskState         NVARCHAR(60)   NULL,
    CAResult          NVARCHAR(60)   NULL,
    FailureReason     NVARCHAR(1000) NULL,
    SignInCount       INT            NULL,
    CountriesSeen     NVARCHAR(400)  NULL,
    DistinctIPCount   INT            NULL,
    CONSTRAINT PK_CaAnalysisResult PRIMARY KEY (AnalysisId, Seq)
);
-- the monitors (owner 2026-10-30: several, in parallel, each with its own policy set and parameters)
IF OBJECT_ID('eps.CaMonitor') IS NULL
CREATE TABLE eps.CaMonitor (
    Name          NVARCHAR(100)  NOT NULL PRIMARY KEY,
    Definition    NVARCHAR(MAX)  NOT NULL,               -- JSON: the policy set, mode, window, switches, scale parameters
    Schedule      NVARCHAR(60)   NOT NULL,               -- the tick's schedule grammar (daily 07:00, every 4h, ...)
    Enabled       BIT            NOT NULL CONSTRAINT DF_CaMonitor_Enabled DEFAULT 0,
    LastStartedUtc DATETIME2     NULL,
    LastStartResult NVARCHAR(400) NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaMonitor_At DEFAULT SYSUTCDATETIME()
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 8)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (8, '2.0.0');

-- ---- the commit queue (owner 2026-10-31: "so an admin can make changes and then we manually approve from a commit
-- queue", "it must not instantly start when a single chg is made", "same setup" as PIM) --------------------------------
-- A rule / tag type / tag value / condition type change is STAGED here instead of written; a commit replays it through
-- the same save (validation, journal) and then requests the tagging run. Rows are never deleted: Pending -> Applied |
-- Failed | Discarded | Superseded (a later change to the same thing replaced it).
IF OBJECT_ID('eps.PendingChange') IS NULL
CREATE TABLE eps.PendingChange (
    Id             BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ObjectType     NVARCHAR(10)   NOT NULL,               -- User | Device
    Entity         NVARCHAR(60)   NOT NULL,               -- UserTagRule | DeviceTagRule | TagType | TagValue | ConditionType
    EntityKey      NVARCHAR(400)  NOT NULL,
    Op             NVARCHAR(20)   NOT NULL,               -- Create | Update | Delete | Move
    Summary        NVARCHAR(1000) NOT NULL,
    Action         NVARCHAR(60)   NOT NULL,               -- the audit action of the save it replays (rule.update ...)
    Method         NVARCHAR(10)   NOT NULL,
    Path           NVARCHAR(400)  NOT NULL,
    BodyJson       NVARCHAR(MAX)  NULL,                   -- the staged request body (the "after")
    BeforeJson     NVARCHAR(MAX)  NULL,                   -- what it was when staged (the "before")
    StagedBy       NVARCHAR(320)  NOT NULL,
    StagedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_PendingChange_At DEFAULT SYSUTCDATETIME(),
    StageReason    NVARCHAR(1000) NULL,
    Status         NVARCHAR(20)   NOT NULL CONSTRAINT DF_PendingChange_Status DEFAULT 'Pending',
    CommitId       UNIQUEIDENTIFIER NULL,
    CommittedBy    NVARCHAR(320)  NULL,
    CommittedAtUtc DATETIME2      NULL,
    Error          NVARCHAR(2000) NULL,
    DiscardedBy    NVARCHAR(320)  NULL,
    DiscardedAtUtc DATETIME2      NULL,
    DiscardReason  NVARCHAR(1000) NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_PendingChange_Status' AND object_id = OBJECT_ID('eps.PendingChange'))
CREATE INDEX IX_PendingChange_Status ON eps.PendingChange (Status, Id);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 9)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (9, '2.0.3');

GO
-- ---- version 10: the identity report (DESIGN §5.4; owner 2026-10-31: "make identyreport as gui view with filters",
-- "that shows gaps", "similar to excel pivots", "save views like fx si can") ---------------------------------------------
-- One SNAPSHOT per report run: every user and device as a JSON row (the GUI filters any column over it, LIST-1), the
-- gap views as membership, the ready-made pivots computed at the run. Old snapshots are pruned (IdentityReport.KeepRuns).
IF OBJECT_ID('eps.IdentitySnapshot') IS NULL
CREATE TABLE eps.IdentitySnapshot (
    RunId          UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    CreatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_IdentitySnapshot_At DEFAULT SYSUTCDATETIME(),
    Users          INT            NOT NULL,
    Devices        INT            NOT NULL,
    ViewCountsJson NVARCHAR(MAX)  NULL,                   -- { view name: count }
    PivotsJson     NVARCHAR(MAX)  NULL,                   -- the ready-made pivots
    NotesJson      NVARCHAR(MAX)  NULL,                   -- what the run could not see (no AD snapshot, ...)
    ConfigJson     NVARCHAR(MAX)  NULL                    -- the settings the run used
);
IF OBJECT_ID('eps.IdentityRow') IS NULL
CREATE TABLE eps.IdentityRow (
    RunId          UNIQUEIDENTIFIER NOT NULL REFERENCES eps.IdentitySnapshot (RunId) ON DELETE CASCADE,
    Kind           NVARCHAR(10)   NOT NULL,               -- User | Device
    ObjectId       NVARCHAR(64)   NOT NULL,
    Name           NVARCHAR(400)  NULL,                   -- display name / device name (the default order)
    Data           NVARCHAR(MAX)  NOT NULL,               -- the row, every column (JSON)
    CONSTRAINT PK_IdentityRow PRIMARY KEY (RunId, Kind, ObjectId),
    CONSTRAINT CK_IdentityRow_Kind CHECK (Kind IN ('User', 'Device'))
);
IF OBJECT_ID('eps.IdentityViewMember') IS NULL
CREATE TABLE eps.IdentityViewMember (
    RunId          UNIQUEIDENTIFIER NOT NULL REFERENCES eps.IdentitySnapshot (RunId) ON DELETE CASCADE,
    ViewName       NVARCHAR(60)   NOT NULL,
    Kind           NVARCHAR(10)   NOT NULL,
    ObjectId       NVARCHAR(64)   NOT NULL,
    CONSTRAINT PK_IdentityViewMember PRIMARY KEY (RunId, ViewName, Kind, ObjectId)
);
-- saved views (LIST-1 layouts + the base view + a pivot): personal, or shared (SuperAdmin) with one default per page
IF OBJECT_ID('eps.SavedView') IS NULL
CREATE TABLE eps.SavedView (
    ViewId         UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    Page           NVARCHAR(40)   NOT NULL,               -- identity
    Name           NVARCHAR(100)  NOT NULL,
    Owner          NVARCHAR(320)  NOT NULL,               -- who saved it
    Shared         BIT            NOT NULL CONSTRAINT DF_SavedView_Shared DEFAULT 0,
    IsDefault      BIT            NOT NULL CONSTRAINT DF_SavedView_Default DEFAULT 0,
    Definition     NVARCHAR(MAX)  NOT NULL,               -- { v: 1, base, columns, hidden, sort, search, filters, pageSize, pivot }
    UpdatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_SavedView_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SavedView_Page' AND object_id = OBJECT_ID('eps.SavedView'))
CREATE INDEX IX_SavedView_Page ON eps.SavedView (Page, Shared, Owner);
-- the hybrid worker's AD snapshot of every user (the report's AD_* columns; B5: joined on the SID)
IF OBJECT_ID('eps.AdUserSnapshot') IS NULL
CREATE TABLE eps.AdUserSnapshot (
    Sid                  NVARCHAR(200)  NOT NULL PRIMARY KEY,
    SamAccountName       NVARCHAR(256)  NULL,
    UserPrincipalName    NVARCHAR(320)  NULL,
    Enabled              BIT            NULL,
    LockedOut            BIT            NULL,
    PasswordNeverExpires BIT            NULL,
    CannotChangePassword BIT            NULL,
    LastLogonUtc         DATETIME2      NULL,             -- lastLogonTimestamp (replicated; within ~14 days)
    AccountExpiresUtc    DATETIME2      NULL,
    WhenCreatedUtc       DATETIME2      NULL,
    Description          NVARCHAR(1024) NULL,
    RefreshedAtUtc       DATETIME2      NOT NULL
);
IF OBJECT_ID('eps.AdUserSnapshotInfo') IS NULL
CREATE TABLE eps.AdUserSnapshotInfo (
    Id             INT            NOT NULL PRIMARY KEY CONSTRAINT CK_AdUserSnapshotInfo_One CHECK (Id = 1),
    RequestedAtUtc DATETIME2      NULL,                   -- the report asks; the worker reads AD on its next cycle
    RefreshedAtUtc DATETIME2      NULL,
    Users          INT            NULL,
    Error          NVARCHAR(2000) NULL
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 10)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (10, '2.0.5');

GO
-- ---- version 11: SEC-AUDIT-1 hardening (2.0.7) ------------------------------------------------------------------------
-- S2: a group a rule names is pinned to its object id the first time the name resolves to exactly one group
IF OBJECT_ID('eps.GroupPin') IS NULL
CREATE TABLE eps.GroupPin (
    Source         NVARCHAR(10)     NOT NULL,             -- Entra
    Name           NVARCHAR(256)    NOT NULL,
    ObjectId       UNIQUEIDENTIFIER NOT NULL,
    PinnedAtUtc    DATETIME2        NOT NULL CONSTRAINT DF_GroupPin_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_GroupPin PRIMARY KEY (Source, Name)
);
-- S7: a saved view belongs to an OBJECT ID (a name can be given to someone else)
IF COL_LENGTH('eps.SavedView', 'OwnerId') IS NULL
ALTER TABLE eps.SavedView ADD OwnerId UNIQUEIDENTIFIER NULL;
GO
-- S1: a request's times are the DATABASE's, never the writer's: the engine checks the requester's token at the time the
-- row was written, so a token copied from an old request into a new one is outside its life and refused
CREATE OR ALTER TRIGGER eps.TR_JobRequest_Stamp ON eps.JobRequest AFTER INSERT AS
BEGIN
    SET NOCOUNT ON;
    UPDATE q SET RequestedAtUtc = SYSUTCDATETIME(),
                 SignedVerifiedAtUtc = CASE WHEN q.SignedToken IS NULL THEN NULL ELSE SYSUTCDATETIME() END
    FROM eps.JobRequest q JOIN inserted i ON i.RequestId = q.RequestId;
END
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 11)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (11, '2.0.7');
GO
-- ---- version 12: Conditional Access management, the READ-ONLY half (DESIGN §5.1; owner 2026-10-30: "dont touch any ca
-- policy stuff ... it must not automatically do things i have not approved"). Nothing here is an order to the engine: it is
-- what the engine READ (the bodies, the names) and what the operator RECORDED (an adoption). No table holds a desired state.
-- the policy's whole body as last read, and the engine's review of it (template match, stage, the diff, break-glass)
IF COL_LENGTH('eps.CaPolicy', 'BodyJson') IS NULL
ALTER TABLE eps.CaPolicy ADD BodyJson NVARCHAR(MAX) NULL;
IF COL_LENGTH('eps.CaPolicy', 'ReviewJson') IS NULL
ALTER TABLE eps.CaPolicy ADD ReviewJson NVARCHAR(MAX) NULL;
GO
-- the names of the objects the policies name (groups, users, roles, named locations, applications), as last read - the
-- documentation and the diff show names, the web app never calls Graph
IF OBJECT_ID('eps.CaDirectoryName') IS NULL
CREATE TABLE eps.CaDirectoryName (
    Kind          NVARCHAR(20)   NOT NULL,               -- user | group | role | location | application
    ObjectId      NVARCHAR(100)  NOT NULL,
    Name          NVARCHAR(400)  NULL,
    Detail        NVARCHAR(MAX)  NULL,                   -- a group's membership rule, a user's UPN
    CONSTRAINT PK_CaDirectoryName PRIMARY KEY (Kind, ObjectId)
);
-- the operator's RECORD that he adopted a policy (owner 2026-10-30: "adopt them into eps"): nothing in the tenant changes
IF OBJECT_ID('eps.CaAdoption') IS NULL
CREATE TABLE eps.CaAdoption (
    PolicyId        UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    DisplayName     NVARCHAR(256)  NOT NULL,
    TemplateId      NVARCHAR(20)   NULL,                 -- CA000 .. CA800; NULL = adopted without a template
    TemplateVersion NVARCHAR(20)   NULL,
    StageAtAdopt    NVARCHAR(20)   NULL,                 -- Initial | Pilot1 | Pilot2 | Pilot3 | Prod | Custom
    Status          NVARCHAR(10)   NOT NULL,             -- Adopted | Released
    AdoptedBodyJson NVARCHAR(MAX)  NOT NULL,             -- the body as the operator adopted it: the drift baseline
    AdoptedBodyHash CHAR(64)       NOT NULL,
    AdoptedBy       NVARCHAR(320)  NOT NULL,
    AdoptedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_CaAdoption_At DEFAULT SYSUTCDATETIME(),
    AdoptReason     NVARCHAR(1000) NULL,
    ReleasedBy      NVARCHAR(320)  NULL,
    ReleasedAtUtc   DATETIME2      NULL,
    ReleaseReason   NVARCHAR(1000) NULL,
    CONSTRAINT CK_CaAdoption_Status CHECK (Status IN ('Adopted', 'Released'))
);
-- what the CA monitor found on an adopted policy (CA.Monitoring.Enabled): SHOWN and alerted, never acted on
IF OBJECT_ID('eps.CaFinding') IS NULL
CREATE TABLE eps.CaFinding (
    FindingId     BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    PolicyId      UNIQUEIDENTIFIER NOT NULL,
    DisplayName   NVARCHAR(256)  NOT NULL,
    Kind          NVARCHAR(20)   NOT NULL,               -- Drift | BreakGlass | Missing
    Detail        NVARCHAR(2000) NOT NULL,
    DetailJson    NVARCHAR(MAX)  NULL,
    Status        NVARCHAR(10)   NOT NULL CONSTRAINT DF_CaFinding_Status DEFAULT 'Open',   -- Open | Cleared
    FirstSeenUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaFinding_First DEFAULT SYSUTCDATETIME(),
    LastSeenUtc   DATETIME2      NOT NULL CONSTRAINT DF_CaFinding_Last DEFAULT SYSUTCDATETIME(),
    ClearedAtUtc  DATETIME2      NULL,
    AlertedAtUtc  DATETIME2      NULL,
    CONSTRAINT CK_CaFinding_Kind CHECK (Kind IN ('Drift', 'BreakGlass', 'Missing')),
    CONSTRAINT CK_CaFinding_Status CHECK (Status IN ('Open', 'Cleared'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaFinding_Open' AND object_id = OBJECT_ID('eps.CaFinding'))
CREATE INDEX IX_CaFinding_Open ON eps.CaFinding (Status, PolicyId, Kind);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 12)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (12, '2.0.13');

-- ---- v13: the Invardia uplink (UPLINK-1, owner 2026-11-01: "Yes, identified only") ------------------------------------
-- the uplink job's own state: one watermark per job ('watermark:eps-<job>' = the newest run end Invardia took), the
-- heartbeat ('heartbeat' = the last interval Invardia answered 2xx), each alert's episode ('alert:<AlertId>') and the
-- last cycle's plain result ('last'). The per-install key is NEVER stored here: it stays in the install's Key Vault.
IF OBJECT_ID('eps.UplinkState') IS NULL
CREATE TABLE eps.UplinkState (
    Name          NVARCHAR(150)  NOT NULL PRIMARY KEY,
    Value         NVARCHAR(4000) NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_UplinkState_At DEFAULT SYSUTCDATETIME()
);
-- the support state Invardia answers to the heartbeat (framework SECAUDIT-1a): RECORDED and SHOWN only - nothing is
-- granted from it yet (the just-in-time grant is a separate, owner-proven step). One row per change of state; the same
-- state again only moves LastSeenUtc / MaxUntilUtc.
IF OBJECT_ID('eps.SupportEvent') IS NULL
CREATE TABLE eps.SupportEvent (
    SupportEventId BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ReceivedAtUtc DATETIME2      NOT NULL CONSTRAINT DF_SupportEvent_At DEFAULT SYSUTCDATETIME(),
    LastSeenUtc   DATETIME2      NOT NULL CONSTRAINT DF_SupportEvent_Seen DEFAULT SYSUTCDATETIME(),
    State         NVARCHAR(10)   NOT NULL,               -- open | closed
    AccessLevel   NVARCHAR(50)   NULL,                   -- the consented level Invardia names
    Reason        NVARCHAR(300)  NULL,
    TicketNumber  NVARCHAR(40)   NULL,
    OpenedBy      NVARCHAR(200)  NULL,
    MaxUntilUtc   DATETIME2      NULL,                   -- open: support ends at the latest then
    EnvironmentId UNIQUEIDENTIFIER NULL,
    CONSTRAINT CK_SupportEvent_State CHECK (State IN ('open', 'closed'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SupportEvent_Latest' AND object_id = OBJECT_ID('eps.SupportEvent'))
CREATE INDEX IX_SupportEvent_Latest ON eps.SupportEvent (ReceivedAtUtc DESC);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 13)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (13, '2.0.16');

-- ---- v14: the CA Policy Analyzer's personas (CA-PERSONA, owner 2026-11-02: "it should be possible edit/delete/create
-- existing monitors persona. this functionality replaces the series button") ---------------------------------------------
-- A persona = a name + picked policies (ids) + name rules (CA2 = every CA2xx; CA006 = only the CA006 variants; CA6* a
-- wildcard). The engine seeds the template personas ONCE (each as rules = its template numbers) when the list is empty,
-- and writes every change from the signed request (journaled in eps.ConfigChange). A monitor names personas and resolves
-- them at each run, so a change joins. The web app only reads it.
IF OBJECT_ID('eps.CaPersona') IS NULL
CREATE TABLE eps.CaPersona (
    Name          NVARCHAR(100)  NOT NULL PRIMARY KEY,
    PolicyIdsJson NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_CaPersona_Ids DEFAULT N'[]',      -- JSON array of policy ids
    RulesJson     NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_CaPersona_Rules DEFAULT N'[]',    -- JSON array of name rules
    Source        NVARCHAR(20)   NOT NULL CONSTRAINT DF_CaPersona_Source DEFAULT 'custom', -- template (seeded) | custom
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaPersona_At DEFAULT SYSUTCDATETIME(),
    UpdatedBy     NVARCHAR(320)  NULL,
    CONSTRAINT CK_CaPersona_Source CHECK (Source IN ('template', 'custom'))
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 14)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (14, '2.0.24');

-- ---- v15: a persona's exclude list (CA-LIMITS, owner 2026-11-02: "fix all 4 limits") ----------------------------------
-- A persona takes (its picked policies + the policies its rules take) minus ExcludeIdsJson. The seed is now marked once
-- in eps.Setting 'CaAnalyzer.PersonasSeeded' (written by the engine), so an empty list after the seed stays empty.
IF COL_LENGTH('eps.CaPersona', 'ExcludeIdsJson') IS NULL
ALTER TABLE eps.CaPersona ADD ExcludeIdsJson NVARCHAR(MAX) NOT NULL CONSTRAINT DF_CaPersona_Excl DEFAULT N'[]';  -- JSON array of policy ids

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 15)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (15, '2.0.25');

-- ---- v16: what the install has TAKEN of the template library (TEMPLATE-UPDATES, owner 2026-11-02: "templates can be used
-- for updates if new features are added but always operator controlled. easy to see chg is importantant") ----------------
-- One row per CA number: the template as taken (the "before" of the next update; NULL = not taken / its removal taken) and
-- the persona its number was taken into (NULL = none taken). The engine writes the baseline once (the library the install
-- imported) and what the operator takes from the Template updates view; the web app only reads it. A newer library changes
-- nothing by itself, and nothing here ever writes a Conditional Access policy.
IF OBJECT_ID('eps.CaTemplateTaken') IS NULL
CREATE TABLE eps.CaTemplateTaken (
    TemplateId    NVARCHAR(20)   NOT NULL PRIMARY KEY,   -- CA000 .. CA800
    Version       NVARCHAR(20)   NULL,
    TemplateJson  NVARCHAR(MAX)  NULL,                   -- the compared parts of the template, canonical JSON
    TemplateHash  CHAR(64)       NULL,
    Persona       NVARCHAR(100)  NULL,                   -- the persona the number was taken into ('' = none)
    Library       NVARCHAR(40)   NOT NULL,               -- the library it was taken from
    TakenAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_CaTemplateTaken_At DEFAULT SYSUTCDATETIME(),
    TakenBy       NVARCHAR(320)  NULL
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 16)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (16, '2.0.26');

-- ---- v17: the Conditional Access stage moves (CA-LIFECYCLE, owner 2026-11-03: "in ca policy i need buttons to easily
-- controll and movevto another lufecycle phase like pilot1, pilot2"; "Write on approval", "SuperAdmin only") -----------------
-- One row per move the engine made from a SuperAdmin's signed request: the policy before (as read live just before the
-- write) and after (as read back), for the history and a step back. Written only by the engine; the web app reads it.
IF OBJECT_ID('eps.CaStageMove') IS NULL
CREATE TABLE eps.CaStageMove (
    MoveId        BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    PolicyId      UNIQUEIDENTIFIER NOT NULL,
    DisplayName   NVARCHAR(256)  NOT NULL,                -- the name after the move
    FromStage     NVARCHAR(20)   NOT NULL,
    ToStage       NVARCHAR(20)   NOT NULL,                -- Pilot1 .. Prod, or Disabled
    BeforeJson    NVARCHAR(MAX)  NOT NULL,
    AfterJson     NVARCHAR(MAX)  NOT NULL,
    Result        NVARCHAR(40)   NOT NULL,                -- applied | applied, differs
    ResultText    NVARCHAR(2000) NULL,
    RequestedBy   NVARCHAR(320)  NOT NULL,
    Reason        NVARCHAR(2000) NULL,
    MovedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_CaStageMove_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaStageMove_Policy')
CREATE INDEX IX_CaStageMove_Policy ON eps.CaStageMove (PolicyId, MovedAtUtc DESC);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 17)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (17, '2.0.27');

-- ---- v18: GET-STARTED, the onboarding check (owner 2026-11-03: "i also need a get started wizard to onboard fxbreak
-- glass, auth methods, naming conv for groups etc. see all req in v1 scripts"; DESIGN §5.10) ----------------------------
-- One row per item the engine checked (step, item, state ok | missing | check | info | unknown, what it found). The engine
-- replaces the rows at each check; the web app's Get started page reads them. Nothing in the tenant is written.
IF OBJECT_ID('eps.OnboardingCheck') IS NULL
CREATE TABLE eps.OnboardingCheck (
    CheckId       BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Step          NVARCHAR(40)   NOT NULL,
    Item          NVARCHAR(200)  NOT NULL,
    Title         NVARCHAR(400)  NOT NULL,
    State         NVARCHAR(20)   NOT NULL,
    Detail        NVARCHAR(2000) NULL,
    CheckedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_OnboardingCheck_At DEFAULT SYSUTCDATETIME(),
    CheckedBy     NVARCHAR(320)  NULL
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 18)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (18, '2.0.28');

-- ---- v19: ID-ACTIONS, an action per user in the identity report (owner 2026-11-03: "we need a way to add 4 fields per
-- user: notes + action (dropdwn) like disable, delete, investigate, remove sync cloud + ActionWho (text field) +
-- ActionStatus (not started, in progress, closed)") -----------------------------------------------------------------------
-- Kept by the object id, so it stays across report runs; merged into each row when the report is read (filter, sort,
-- pivot, export). A record for follow-up: EPS does not act on it. The engine writes it (an Admin's request); the web reads.
IF OBJECT_ID('eps.IdentityAction') IS NULL
CREATE TABLE eps.IdentityAction (
    Kind          NVARCHAR(10)   NOT NULL,                -- User
    ObjectId      NVARCHAR(64)   NOT NULL,
    Name          NVARCHAR(400)  NULL,                    -- the display name when it was set (for the journal)
    Notes         NVARCHAR(2000) NULL,
    Action        NVARCHAR(40)   NULL,                    -- Disable | Delete | Investigate | Remove from cloud sync
    ActionWho     NVARCHAR(200)  NULL,
    ActionStatus  NVARCHAR(20)   NULL,                    -- Not started | In progress | Closed
    UpdatedBy     NVARCHAR(320)  NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_IdentityAction_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_IdentityAction PRIMARY KEY (Kind, ObjectId)
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 19)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (19, '2.0.30');

-- v20 (2.0.63, OPEN-01 / framework SUPPORT ACCESS): the support access level the support job (caj-eps-support, as the
-- database setup identity - the database owner) last read from Invardia ITSELF, and what it applied. NO product role has
-- any grant on it: the engine, the web app and the worker can neither raise nor lower support access through it.
IF OBJECT_ID('eps.SupportAccess') IS NULL
CREATE TABLE eps.SupportAccess (
    Id            INT            NOT NULL CONSTRAINT PK_SupportAccess PRIMARY KEY CONSTRAINT CK_SupportAccess_One CHECK (Id = 1),
    Level         NVARCHAR(20)   NOT NULL,                -- none | troubleshoot (read) | setup (read + admin in a session); 'read' = troubleshoot (before 2.1.66)
    AppId         NVARCHAR(36)   NULL,                    -- the Support app's client id (lower case)
    SessionUntil  DATETIME2      NULL,                    -- admin until (an open session from Invardia), else NULL
    Applied       NVARCHAR(400)  NULL,                    -- what the last run did, in plain words
    CheckedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_SupportAccess_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_SupportAccess_Level CHECK (Level IN ('none', 'read', 'troubleshoot', 'setup'))
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 20)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (20, '2.0.63');

-- v21 (2.0.73, OPEN-01 auto-check #4): what the support-access job READ BACK after it applied the level - the heartbeat
-- reports it (the engine may only read this table; only the job, as the database owner, writes it)
IF COL_LENGTH('eps.SupportAccess', 'ReadUser') IS NULL ALTER TABLE eps.SupportAccess ADD ReadUser BIT NULL;
IF COL_LENGTH('eps.SupportAccess', 'AdminNow') IS NULL ALTER TABLE eps.SupportAccess ADD AdminNow BIT NULL;

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 21)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (21, '2.0.73');

-- v22 (2.0.81, CA-GROUPS - owner 2026-11-05: "make sure to also include the underlying groups that must be provisioned
-- and managed"): the groups (and administrative units, Name 'au:<name>') Entra Policy Suite manages, as the engine last
-- read them in the tenant. The engine writes it (a read, a group change); the web app shows it.
IF OBJECT_ID('eps.ManagedGroup') IS NULL
CREATE TABLE eps.ManagedGroup (
    Name          NVARCHAR(300)  NOT NULL CONSTRAINT PK_ManagedGroup PRIMARY KEY,
    ObjectId      NVARCHAR(64)   NULL,
    Found         BIT            NULL,                    -- NULL = could not be read
    Dynamic       BIT            NULL,
    RuleInTenant  NVARCHAR(MAX)  NULL,
    Processing    NVARCHAR(20)   NULL,                    -- On | Paused
    Members       INT            NULL,
    AdminUnit     NVARCHAR(256)  NULL,                    -- the unit it is in ('' none, NULL not readable)
    Error         NVARCHAR(400)  NULL,
    CheckedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ManagedGroup_At DEFAULT SYSUTCDATETIME()
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 22)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (22, '2.0.81');

-- v23 (2.0.82, CA-TEMPLATES - owner 2026-11-05: Templates "Side-by-side only"; V1-PARITY P5 / P6): a new template version
-- tested NEXT TO the policy it replaces (v1's Install_Latest_Policy_Disabled), then promoted (the new one to Prod, the old
-- one off and kept), rolled back (the old one back as it was, the new one off) or the old one removed. One row per pair;
-- OldBeforeJson = the old policy's name, state and users as they were before the promote (what a roll back puts back).
-- The engine writes it from a SuperAdmin's signed request; the web app shows it on both policies' pages.
IF OBJECT_ID('eps.CaVersionPair') IS NULL
CREATE TABLE eps.CaVersionPair (
    PairId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaVersionPair PRIMARY KEY,
    TemplateId    NVARCHAR(20)   NOT NULL,
    OldPolicyId   UNIQUEIDENTIFIER NOT NULL,
    NewPolicyId   UNIQUEIDENTIFIER NOT NULL,
    OldVersion    NVARCHAR(20)   NULL,
    NewVersion    NVARCHAR(20)   NOT NULL,
    Status        NVARCHAR(12)   NOT NULL,                -- Testing | Promoted | RolledBack | Removed
    OldBeforeJson NVARCHAR(MAX)  NULL,
    CreatedBy     NVARCHAR(320)  NOT NULL,
    CreatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaVersionPair_At DEFAULT SYSUTCDATETIME(),
    ChangedBy     NVARCHAR(320)  NULL,
    ChangedAtUtc  DATETIME2      NULL,
    Reason        NVARCHAR(2000) NULL,
    CONSTRAINT CK_CaVersionPair_Status CHECK (Status IN ('Testing', 'Promoted', 'RolledBack', 'Removed'))
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 23)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (23, '2.0.82');

GO
-- v24 (2.0.82, WORKER-GUI - owner 2026-11-05: "i didnt see the ad hybrid worker anywhere in the gui or where to configure
-- it or see the services" / "is that not built"; V1-PARITY P14 several AD environments): the worker reports its scheduled
-- task (state, on / off, last / next run, last result), its AD domain + domain controller and its AD environment; a work
-- package carries the AD environment it is for (NULL = any worker) and the answer of a read-only connection test.
IF COL_LENGTH('eps.WorkerHeartbeat', 'AdDomain') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD
    AdDomain       NVARCHAR(256) NULL,              -- the domain the worker reads / writes (from RootDSE)
    AdServer       NVARCHAR(256) NULL,              -- the domain controller it used
    Environment    NVARCHAR(50)  NULL,              -- its AD environment (v1: Internal_Prod / DMZ_Prod / ...), NULL = the only one
    HostType       NVARCHAR(20)  NULL,              -- AzureVm | Arc
    TaskState      NVARCHAR(20)  NULL,              -- the scheduled task as the worker read it: Ready | Running | Disabled | Queued | Unknown
    TaskEnabled    BIT           NULL,
    TaskLastRunUtc DATETIME2     NULL,
    TaskLastResult NVARCHAR(40)  NULL,              -- the previous run's result code (0x0 = ok)
    TaskNextRunUtc DATETIME2     NULL;
IF COL_LENGTH('eps.WorkPackage', 'Environment') IS NULL
ALTER TABLE eps.WorkPackage ADD
    Environment    NVARCHAR(50)   NULL,             -- the AD environment the package is for; NULL = any worker
    Result         NVARCHAR(2000) NULL,             -- what the worker answered (a connection test)
    RequestedBy    NVARCHAR(320)  NULL;             -- a person's test or retry (the tagging job leaves it empty)

GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 24)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (24, '2.0.82');

-- v25 (2.0.82, UNDO-BACKUP - owner 2026-11-05: "i need to have both a new feature Undo + another new feature
-- backup/restore. look at how PIM does it"; "it must work for both ca policies + tagging so i can recover"; "ok go with
-- daily keep 30"; V1-PARITY P10 = v1's JSON export of every CA policy): immutable backup sets. A CA set holds every
-- policy (adopted or not), named location and authentication strength as read (one row each, v1's JSON); a configuration
-- set holds the tagging configuration (rules as this app's CSV, tag types, values, condition types, scopes) and the
-- non-secret settings. Kind: Daily (the Backup job, the newest 30 kept), BeforeChange (taken by the engine BEFORE each of
-- its CA writes / before each commit - kept 30 days), Manual ("Back up now", kept 30 days). Nothing ever UPDATEs a set:
-- the engine inserts and prunes, the web app reads.
IF OBJECT_ID('eps.CaBackup') IS NULL
CREATE TABLE eps.CaBackup (
    BackupId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaBackup PRIMARY KEY,
    Kind           NVARCHAR(16)   NOT NULL,
    TakenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_CaBackup_At DEFAULT SYSUTCDATETIME(),
    TakenBy        NVARCHAR(320)  NOT NULL,
    Cause          NVARCHAR(400)  NULL,
    Policies       INT            NOT NULL CONSTRAINT DF_CaBackup_P DEFAULT 0,
    NamedLocations INT            NOT NULL CONSTRAINT DF_CaBackup_N DEFAULT 0,
    AuthStrengths  INT            NOT NULL CONSTRAINT DF_CaBackup_A DEFAULT 0,
    CONSTRAINT CK_CaBackup_Kind CHECK (Kind IN ('Daily', 'BeforeChange', 'Manual'))
);
IF OBJECT_ID('eps.CaBackupItem') IS NULL
CREATE TABLE eps.CaBackupItem (
    BackupId       BIGINT         NOT NULL CONSTRAINT FK_CaBackupItem_Set REFERENCES eps.CaBackup (BackupId),
    ItemType       NVARCHAR(20)   NOT NULL,
    ObjectId       NVARCHAR(64)   NOT NULL,
    DisplayName    NVARCHAR(400)  NULL,
    BodyJson       NVARCHAR(MAX)  NOT NULL,
    CONSTRAINT PK_CaBackupItem PRIMARY KEY (BackupId, ItemType, ObjectId),
    CONSTRAINT CK_CaBackupItem_Type CHECK (ItemType IN ('policy', 'namedLocation', 'authStrength'))
);
IF OBJECT_ID('eps.ConfigBackup') IS NULL
CREATE TABLE eps.ConfigBackup (
    BackupId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ConfigBackup PRIMARY KEY,
    Kind           NVARCHAR(16)   NOT NULL,
    TakenAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_ConfigBackup_At DEFAULT SYSUTCDATETIME(),
    TakenBy        NVARCHAR(320)  NOT NULL,
    Cause          NVARCHAR(400)  NULL,
    RefId          NVARCHAR(64)   NULL,                    -- the commit it was taken before
    CountsJson     NVARCHAR(MAX)  NULL,
    CONSTRAINT CK_ConfigBackup_Kind CHECK (Kind IN ('Daily', 'BeforeChange', 'Manual'))
);
IF OBJECT_ID('eps.ConfigBackupItem') IS NULL
CREATE TABLE eps.ConfigBackupItem (
    BackupId       BIGINT         NOT NULL CONSTRAINT FK_ConfigBackupItem_Set REFERENCES eps.ConfigBackup (BackupId),
    Entity         NVARCHAR(40)   NOT NULL,               -- Setting | TagType | TagValue | ConditionType | Scope | Rules
    ItemKey        NVARCHAR(400)  NOT NULL,
    BodyJson       NVARCHAR(MAX)  NOT NULL,
    CONSTRAINT PK_ConfigBackupItem PRIMARY KEY (BackupId, Entity, ItemKey)
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 25)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (25, '2.0.82');
GO
-- v26 (V1-PARITY P11, owner 2026-11-05 "solution must be min 1:1 on pair with the old eps script solution"): per identity
-- report run, what went to Log Analytics (v1's EntraUsersMetadata_CL) and v1's exposure lists read back from it - written
-- by the engine after the run, shown on the Identity page; it goes with its snapshot
IF OBJECT_ID('eps.IdentityLaRun') IS NULL
CREATE TABLE eps.IdentityLaRun (
    RunId          UNIQUEIDENTIFIER NOT NULL PRIMARY KEY REFERENCES eps.IdentitySnapshot (RunId) ON DELETE CASCADE,
    CheckedAtUtc   DATETIME2      NOT NULL,
    UploadRows     INT            NOT NULL,             -- the report's users
    UploadSent     INT            NOT NULL,             -- taken by the Logs Ingestion API
    UploadOk       BIT            NOT NULL,
    UploadText     NVARCHAR(2000) NULL,                 -- what happened, in words
    TablesJson     NVARCHAR(400)  NULL,                 -- the tables with data in 90 days (the sign-in logs?)
    ExposureJson   NVARCHAR(MAX)  NULL,                 -- the eight lists: [{ name, set, count, truncated, columns, rows, error }]
    Note           NVARCHAR(2000) NULL                  -- why a list could not be built
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 26)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (26, '2.0.83');
GO
-- v30 (2.0.83, GROUPS-ACTIONS - owner 2026-11-05: "should i see buttn here like edit so i can modify a group dynamic
-- membership or create or validate etc"): a dynamic group's rule the OPERATOR set on Conditional Access > Groups (Edit
-- rule). It is this install's rule for that group: "Set rule", the group force update and a stage move keep it (a pilot
-- group's custom rule is its Pilot1 base, widened per stage) until the operator picks "back to v1's rule" (the row goes).
-- The engine writes it with the group change; the web app shows it.
IF OBJECT_ID('eps.GroupRuleOverride') IS NULL
CREATE TABLE eps.GroupRuleOverride (
    Name           NVARCHAR(300)  NOT NULL CONSTRAINT PK_GroupRuleOverride PRIMARY KEY,
    MembershipRule NVARCHAR(MAX)  NOT NULL,
    SetBy          NVARCHAR(256)  NOT NULL,
    Reason         NVARCHAR(1000) NULL,
    SetAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_GroupRuleOverride_At DEFAULT SYSUTCDATETIME()
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 30)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (30, '2.0.83');

-- ---- version 31: CA-EDIT-PICKERS (owner 2026-11-05: "talk with graph to understand the optins per field" / "consider a
-- discovery process monthly to get available options per field via graph"): the options per Conditional Access policy
-- field as the monthly CaOptions job discovered them - the enum members from Graph v1.0's $metadata (Source = metadata)
-- and the tenant's lists (Source = tenant: authentication strengths, named locations, terms of use, role definitions;
-- Value = the object's id, Label = its name). The Edit form offers these; the shipped engine/ca/graph-enums.json is the
-- fall-back while the table is empty. Written by the engine only; the web app reads it.
IF OBJECT_ID('eps.CaGraphOption') IS NULL
CREATE TABLE eps.CaGraphOption (
    Field          NVARCHAR(200)  NOT NULL,                -- conditions.clientAppTypes | tenant.authStrength | ...
    Value          NVARCHAR(200)  NOT NULL,
    Label          NVARCHAR(400)  NULL,
    Detail         NVARCHAR(400)  NULL,                    -- a strength's type (builtIn / custom), a location's kind
    Source         NVARCHAR(20)   NOT NULL,                -- metadata | tenant
    InCatalog      BIT            NOT NULL CONSTRAINT DF_CaGraphOption_InCat DEFAULT 0,   -- 0 = new from Graph (not in the shipped catalog)
    FirstSeenUtc   DATETIME2      NOT NULL CONSTRAINT DF_CaGraphOption_First DEFAULT SYSUTCDATETIME(),
    LastSeenUtc    DATETIME2      NOT NULL CONSTRAINT DF_CaGraphOption_Last DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_CaGraphOption PRIMARY KEY (Field, Value),
    CONSTRAINT CK_CaGraphOption_Source CHECK (Source IN ('metadata', 'tenant'))
);

IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 31)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (31, '2.0.83');
GO
-- v27 (2.0.83, SQL-STATS - framework §12.27; found by SI 2026-11-05: views took 1-2 min with the right indexes because
-- statistics were stale and AUTO_UPDATE_STATISTICS_ASYNC was OFF, so the first read after a big write rebuilt them
-- synchronously inside the user's request). (1) statistics are rebuilt in the BACKGROUND: the database setting, set once,
-- in its own batch (ALTER DATABASE cannot run in a transaction) by the identity that applies this file (the database
-- setup job, a member of the server's admin group - never a component).
IF (SELECT is_auto_update_stats_async_on FROM sys.databases WHERE database_id = DB_ID()) = 0
    ALTER DATABASE CURRENT SET AUTO_UPDATE_STATISTICS_ASYNC ON;
GO
-- (2) after a bulk write the engine refreshes what that write made stale: ONE procedure, EXECUTE AS OWNER, so the engine
-- holds EXECUTE on it and never ALTER on a table. Only statistics whose modifications pass 20 % of the rows + 500,
-- SAMPLED (the default sample, never FULLSCAN), at most @MaxStats per call and @MaxSeconds in all; it changes no data.
-- Returns one row per statistic it looked at: TableName, StatName, RowCnt, Mods, Result ('updated' or the error).
-- SQL-STATS-PROOF (framework §12.27 point 5, v39 / 2.1.9): @ReportOnly = 1 changes nothing and returns ONE row for the
-- heartbeat - StatsTotal, StatsStale (modifications > 20 % of the rows + 500), AsyncOn (AUTO_UPDATE_STATISTICS_ASYNC).
CREATE OR ALTER PROCEDURE eps.RefreshChangedStats @MaxStats INT = 40, @MaxSeconds INT = 120, @ReportOnly BIT = 0
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    IF @ReportOnly = 1
    BEGIN
        SELECT COUNT(*) AS StatsTotal, ISNULL(SUM(CASE WHEN sp.modification_counter > 0.2 * sp.rows + 500 THEN 1 ELSE 0 END), 0) AS StatsStale,
               (SELECT CAST(is_auto_update_stats_async_on AS INT) FROM sys.databases WHERE database_id = DB_ID()) AS AsyncOn
        FROM sys.stats s
        JOIN sys.objects o ON o.object_id = s.object_id AND o.type = 'U' AND o.schema_id = SCHEMA_ID('eps')
        CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp;
        RETURN;
    END
    DECLARE @t0 DATETIME2 = SYSUTCDATETIME(), @sql NVARCHAR(600), @tbl SYSNAME, @st SYSNAME, @rows BIGINT, @mods BIGINT;
    DECLARE @out TABLE (TableName SYSNAME, StatName SYSNAME, RowCnt BIGINT, Mods BIGINT, Result NVARCHAR(400));
    IF @MaxStats IS NULL OR @MaxStats < 1 OR @MaxStats > 200 SET @MaxStats = 40;
    IF @MaxSeconds IS NULL OR @MaxSeconds < 5 OR @MaxSeconds > 900 SET @MaxSeconds = 120;
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT TOP (@MaxStats) o.name, s.name, sp.rows, sp.modification_counter
        FROM sys.stats s
        JOIN sys.objects o ON o.object_id = s.object_id AND o.type = 'U' AND o.schema_id = SCHEMA_ID('eps')
        CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp
        WHERE sp.modification_counter > 0.2 * sp.rows + 500
        ORDER BY sp.modification_counter DESC;
    OPEN c;
    FETCH NEXT FROM c INTO @tbl, @st, @rows, @mods;
    WHILE @@FETCH_STATUS = 0 AND DATEDIFF(SECOND, @t0, SYSUTCDATETIME()) < @MaxSeconds
    BEGIN
        SET @sql = N'UPDATE STATISTICS eps.' + QUOTENAME(@tbl) + N' ' + QUOTENAME(@st) + N';';
        BEGIN TRY
            EXEC sys.sp_executesql @sql;
            INSERT INTO @out VALUES (@tbl, @st, @rows, @mods, N'updated');
        END TRY
        BEGIN CATCH
            INSERT INTO @out VALUES (@tbl, @st, @rows, @mods, LEFT(ERROR_MESSAGE(), 400));
        END CATCH
        FETCH NEXT FROM c INTO @tbl, @st, @rows, @mods;
    END
    CLOSE c; DEALLOCATE c;
    SELECT TableName, StatName, RowCnt, Mods, Result FROM @out;
END
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 27)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (27, '2.0.83');

-- v32 (RULES-MATCHED, owner 2026-11-03: "maybe give more context here which users are in scope like a list" / "a button
-- with more context"): WHO each tagging rule decided in a run (changed or already right) - at most 10,000 per rule and
-- run (the run's Matched count stays exact), written by the tagging job, read by the Rules page's Matched button; the
-- lists of older runs are dropped by the job (no foreign key: a run row can go without its list)
IF OBJECT_ID('eps.TagRuleHit') IS NULL
CREATE TABLE eps.TagRuleHit (
    RunId         UNIQUEIDENTIFIER NOT NULL,
    ObjectType    NVARCHAR(10)   NOT NULL,
    RuleId        INT            NOT NULL,
    ObjectId      UNIQUEIDENTIFIER NOT NULL,
    ObjectName    NVARCHAR(400)  NULL,
    TagType       NVARCHAR(60)   NOT NULL,
    Value         NVARCHAR(1024) NULL,                   -- what the rule set
    CurrentValue  NVARCHAR(1024) NULL,                   -- what the object had when the run read it
    Changed       BIT            NOT NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TagRuleHit_RunRule')
CREATE CLUSTERED INDEX IX_TagRuleHit_RunRule ON eps.TagRuleHit (RunId, RuleId, ObjectName);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 32)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (32, '2.0.83');

-- v33 (INSTALL-PRO, Invardia GO 2026-11-05; the owner: "it must be on par with other 2"): THE install's Pro licence - one
-- row, the licence FILE text as Invardia signed it (verified on every read, never trusted as stored). Framework §12.25:
-- written ONLY by the update job (it knocks, pulls, verifies, then stores it in the install's Key Vault AND here); no person
-- pastes or uploads a licence. Also the knock / pull state (shown on the Licence page) and the install-key claim's state
-- (LIC-01: claimed / refused with Invardia's reason / retry; a refused claim is not asked again until the licence changes -
-- ClaimLicenceHash - or "Claim again"). The web app reads it and may only clear the claim / a rejected request. No secret
-- here: the install key goes to the install's Key Vault (uplink-key); the pull token to eps.LicensePull (engine only).
IF OBJECT_ID('eps.License') IS NULL
CREATE TABLE eps.License (
    Id               INT            NOT NULL CONSTRAINT PK_Licence PRIMARY KEY CONSTRAINT CK_Licence_One CHECK (Id = 1),
    LicenceText      NVARCHAR(MAX)  NULL,
    SetBy            NVARCHAR(256)  NULL,
    SetAtUtc         DATETIME2      NULL,
    ClaimAction      NVARCHAR(20)   NULL,
    ClaimMessage     NVARCHAR(1000) NULL,
    ClaimAtUtc       DATETIME2      NULL,
    ClaimLicenceHash NVARCHAR(64)   NULL,
    RequestStatus    NVARCHAR(20)   NULL,     -- Pending | Rejected | Installed | Expired | Error
    RequestMessage   NVARCHAR(1000) NULL,
    RequestId        NVARCHAR(100)  NULL,
    RequestAtUtc     DATETIME2      NULL,
    NextPollUtc      DATETIME2      NULL,
    SupersededBy     NVARCHAR(100)  NULL,     -- the heartbeat answer's supersededBy (a licence id): the update job knocks for the successor
    UsersInScope     INT            NULL,     -- the Business cap: users in scope at the last user tagging run
    UsageState       NVARCHAR(10)   NULL      -- none | ok | warn | at | over (a warning only; nothing ever stops)
);
GO
IF OBJECT_ID('eps.LicensePull') IS NULL
CREATE TABLE eps.LicensePull (
    Id           INT            NOT NULL CONSTRAINT PK_LicencePull PRIMARY KEY CONSTRAINT CK_LicencePull_One CHECK (Id = 1),
    PullToken    NVARCHAR(400)  NULL,
    InstallId    NVARCHAR(36)   NULL,         -- the install's lasting id (INV-S16): created once, kept
    UpdatedAtUtc DATETIME2      NOT NULL CONSTRAINT DF_LicencePull_At DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 33)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (33, '2.0.86');

-- v34 (EPS PRO, 2026-11-05 - Pro features, read and written only when a Pro licence enables them; DESIGN §12):
-- 'passkey-tracker': a target date and an owner (the digest's recipient) per persona, and the daily count per persona
IF OBJECT_ID('eps.ProPasskeyTarget') IS NULL
CREATE TABLE eps.ProPasskeyTarget (
    Persona       NVARCHAR(200)  NOT NULL PRIMARY KEY,
    TargetDate    DATE           NULL,
    Owner         NVARCHAR(320)  NULL,                   -- who gets the digest (ProPasskey.DigestEnabled)
    LastDigestUtc DATETIME2      NULL,
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyTarget_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.ProPasskeyProgress') IS NULL
CREATE TABLE eps.ProPasskeyProgress (
    Day           DATE           NOT NULL,
    Persona       NVARCHAR(200)  NOT NULL,
    Users         INT            NOT NULL,
    Ready         INT            NOT NULL,
    AtUtc         DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyProgress_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_ProPasskeyProgress PRIMARY KEY (Day, Persona)
);
-- 'stale-identities': an Admin's review of one account (keep / disable, why), the SuperAdmin's approval and what the
-- engine did (disabled / reenabled / failed) - the undo reads it
IF OBJECT_ID('eps.ProStaleDecision') IS NULL
CREATE TABLE eps.ProStaleDecision (
    ObjectId      NVARCHAR(64)   NOT NULL PRIMARY KEY,
    Upn           NVARCHAR(320)  NULL,
    Decision      NVARCHAR(10)   NOT NULL,               -- keep | disable
    Reason        NVARCHAR(1000) NOT NULL,
    DecidedBy     NVARCHAR(320)  NOT NULL,
    DecidedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProStaleDecision_At DEFAULT SYSUTCDATETIME(),
    Status        NVARCHAR(20)   NOT NULL,               -- marked | disabled | reenabled | failed
    ApprovedBy    NVARCHAR(320)  NULL,
    ApprovedAtUtc DATETIME2      NULL,
    ResultText    NVARCHAR(1000) NULL,
    DoneAtUtc     DATETIME2      NULL,
    CONSTRAINT CK_ProStaleDecision_Decision CHECK (Decision IN ('keep', 'disable')),
    CONSTRAINT CK_ProStaleDecision_Status CHECK (Status IN ('marked', 'disabled', 'reenabled', 'failed'))
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 34)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (34, '2.0.86');
-- ---- version 35: EPS Pro - license optimization + policy as code (owner 2026-11-05: "continue build all pending incl pro
-- features"; Invardia: every existing feature stays Community, these are Pro - gated by the license) -------------------
-- eps.ProLicensePrice: the customer's own price per license (SKU part number), EUR per user per month - seeded once with a
-- starting point the customer edits; never fetched. Read by the license optimization page to price a saving.
IF OBJECT_ID('eps.ProLicensePrice') IS NULL
CREATE TABLE eps.ProLicensePrice (
    SkuPartNumber  NVARCHAR(100)  NOT NULL CONSTRAINT PK_ProLicensePrice PRIMARY KEY,
    Name           NVARCHAR(200)  NULL,
    MonthlyEur     DECIMAL(10, 2) NOT NULL,
    Source         NVARCHAR(20)   NOT NULL CONSTRAINT DF_ProLicensePrice_Src DEFAULT 'customer',   -- seed | customer
    UpdatedBy      NVARCHAR(320)  NULL,
    UpdatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_ProLicensePrice_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_ProLicensePrice_Src CHECK (Source IN ('seed', 'customer')),
    CONSTRAINT CK_ProLicensePrice_Eur CHECK (MonthlyEur >= 0)
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.ProLicensePrice)
INSERT INTO eps.ProLicensePrice (SkuPartNumber, Name, MonthlyEur, Source) VALUES
 ('SPE_E5', 'Microsoft 365 E5', 54.75, 'seed'), ('SPE_E3', 'Microsoft 365 E3', 33.75, 'seed'),
 ('ENTERPRISEPREMIUM', 'Office 365 E5', 35.70, 'seed'), ('ENTERPRISEPACK', 'Office 365 E3', 21.80, 'seed'),
 ('STANDARDPACK', 'Office 365 E1', 9.40, 'seed'), ('SPB', 'Microsoft 365 Business Premium', 20.60, 'seed'),
 ('O365_BUSINESS_PREMIUM', 'Microsoft 365 Business Standard', 11.70, 'seed'), ('O365_BUSINESS_ESSENTIALS', 'Microsoft 365 Business Basic', 5.60, 'seed'),
 ('EMSPREMIUM', 'Enterprise Mobility + Security E5', 15.40, 'seed'), ('EMS', 'Enterprise Mobility + Security E3', 9.90, 'seed'),
 ('AAD_PREMIUM', 'Microsoft Entra ID P1', 5.60, 'seed'), ('AAD_PREMIUM_P2', 'Microsoft Entra ID P2', 8.40, 'seed'),
 ('INTUNE_A', 'Microsoft Intune Plan 1', 7.50, 'seed'), ('EXCHANGESTANDARD', 'Exchange Online (Plan 1)', 3.70, 'seed'),
 ('EXCHANGEENTERPRISE', 'Exchange Online (Plan 2)', 7.50, 'seed'), ('ATP_ENTERPRISE', 'Defender for Office 365 (Plan 1)', 1.90, 'seed'),
 ('THREAT_INTELLIGENCE', 'Defender for Office 365 (Plan 2)', 4.70, 'seed');
GO
-- eps.ProPolicyCodeSync: each push to / read from the customer's Git repository (policy as code) - what, when, which commit.
-- The Git access key is NEVER here: it is a Key Vault secret the engine reads at the call.
IF OBJECT_ID('eps.ProPolicyCodeSync') IS NULL
CREATE TABLE eps.ProPolicyCodeSync (
    SyncId         BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ProPolicyCodeSync PRIMARY KEY,
    Kind           NVARCHAR(10)   NOT NULL,                -- push | import
    AtUtc          DATETIME2      NOT NULL CONSTRAINT DF_ProPolicyCodeSync_At DEFAULT SYSUTCDATETIME(),
    RequestedBy    NVARCHAR(320)  NOT NULL,
    Provider       NVARCHAR(20)   NOT NULL,                -- github | azuredevops
    Repository     NVARCHAR(300)  NOT NULL,
    Ref            NVARCHAR(200)  NULL,                    -- the branch / tag / commit asked for
    CommitSha      NVARCHAR(64)   NULL,                    -- the commit written / read
    Files          INT            NOT NULL CONSTRAINT DF_ProPolicyCodeSync_F DEFAULT 0,
    -- an import: the CA backup set it was stored as (Kind Manual, so the EXISTING restore path - plan, break-glass check,
    -- a backup first, ONE write per policy, a new policy created OFF, never a delete - applies it); this link is what
    -- marks a set as read from Git
    BackupId       BIGINT         NULL,
    Result         NVARCHAR(20)   NOT NULL,                -- ok | failed
    ResultText     NVARCHAR(2000) NULL,
    CONSTRAINT CK_ProPolicyCodeSync_Kind CHECK (Kind IN ('push', 'import'))
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 35)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (35, '2.0.86');

GO
-- v36 (2.0.102, WORKER-UPD - framework §5.5, Invardia 2026-11-08): the hybrid worker updates itself once a day (a task as
-- SYSTEM, Invardia's signed Community release of the version this install runs) and reports the outcome here - the page
-- and the support read show it beside the worker's heartbeat.
IF COL_LENGTH('eps.WorkerHeartbeat', 'UpdateResult') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD
    UpdateResult   NVARCHAR(1000) NULL,             -- the last daily update: updated | current | waiting | refused | switched back | failed + why
    UpdateAtUtc    DATETIME2      NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 36)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (36, '2.0.102');

GO
-- v37 (2.0.115, the per-user sign-in methods - SecurityInsight's design; owner 2026-11-09 "Both, as SI (Recommended)" /
-- "remember to do the cachin"): one row per user - the change key the identity report saw (CurrentStamp / CurrentHash),
-- the key its detail was read under (ReadStamp / ReadHash), when it was read and tried, and the detail (JSON:
-- every method, the device behind WHfB / Authenticator, a phone number masked). The SignInMethods job fills it; the
-- report only writes the current key and reads the detail.
IF OBJECT_ID('eps.UserSignInMethods') IS NULL
CREATE TABLE eps.UserSignInMethods (
    UserId         NVARCHAR(64)   NOT NULL PRIMARY KEY,   -- the Entra object id, lower case
    Upn            NVARCHAR(320)  NULL,
    Privileged     BIT            NOT NULL CONSTRAINT DF_UserSignInMethods_Priv DEFAULT 0,
    CurrentStamp   NVARCHAR(64)   NULL,                   -- the registration report's lastUpdatedDateTime (as the report saw it)
    CurrentHash    NVARCHAR(64)   NULL,                   -- SHA-256 of its registered methods (lower case, sorted, once each)
    ReadStamp      NVARCHAR(64)   NULL,                   -- the key the detail was read under
    ReadHash       NVARCHAR(64)   NULL,
    ReadAtUtc      DATETIME2      NULL,                   -- NULL = never read: unknown, never "no MFA"
    LastTryAtUtc   DATETIME2      NULL,                   -- a user tried in the last 10 minutes is not picked again
    SeenAtUtc      DATETIME2      NOT NULL,               -- the last identity report that listed the user
    DevicesRead    BIT            NULL,
    Detail         NVARCHAR(MAX)  NULL,                   -- JSON: every method, the device behind WHfB / Authenticator
    Error          NVARCHAR(1000) NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_UserSignInMethods_Pick' AND object_id = OBJECT_ID('eps.UserSignInMethods'))
CREATE INDEX IX_UserSignInMethods_Pick ON eps.UserSignInMethods (Privileged DESC, ReadAtUtc, LastTryAtUtc) INCLUDE (SeenAtUtc, CurrentStamp, CurrentHash, ReadStamp, ReadHash, DevicesRead);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 37)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (37, '2.0.115');
GO
-- STALL-1 (framework 8.18, owner via Invardia 2026-11-10: a hanging job at a customer was not detected): a run that
-- keeps going without progress is caught. The job's watchdog (EPS-Watchdog.ps1) writes how many SQL statements and Graph
-- pages the run has finished (Progress) and when that number last moved (ProgressAtUtc); NULL = no watchdog (older image).
IF COL_LENGTH('eps.Run', 'Progress') IS NULL ALTER TABLE eps.Run ADD Progress BIGINT NULL;
IF COL_LENGTH('eps.Run', 'ProgressAtUtc') IS NULL ALTER TABLE eps.Run ADD ProgressAtUtc DATETIME2 NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 38)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (38, '2.0.122');
GO
-- v39 (2.1.9, SQL-STATS-PROOF - framework §12.27 point 5): eps.RefreshChangedStats @ReportOnly (above, CREATE OR ALTER);
-- the last refresh is eps.UplinkState stats.refreshed (written by the engine). No table change.
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 39)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (39, '2.1.9');
GO
-- v40 (2.1.68, the shared support levels of 2.1.66 - Invardia decision 2026-11-24): the job stores 'setup' (read + admin only
-- in a session); the level check of an existing table allowed only none / read / troubleshoot, so every run since 2.1.66
-- failed at its state row (internal 2026-11-24, tickets SUP-2026-00688 / -00689). The old check is switched off and a second one allows 'setup'.
IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_SupportAccess_Level' AND parent_object_id = OBJECT_ID('eps.SupportAccess') AND definition NOT LIKE '%setup%')
BEGIN
    -- additive only (nothing removed - Test-EpsSqlStore): the old check is switched off, a second check with 'setup' takes its place
    ALTER TABLE eps.SupportAccess NOCHECK CONSTRAINT CK_SupportAccess_Level;
    IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_SupportAccess_Level2')
        ALTER TABLE eps.SupportAccess WITH CHECK ADD CONSTRAINT CK_SupportAccess_Level2 CHECK (Level IN ('none', 'read', 'troubleshoot', 'setup'));
END
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 40)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (40, '2.1.68');
GO
-- v41 (2.1.72, framework ONE-SENDER-1 A - owner 2026-11-25 "Fix all 3, next release"): Mail.Sender is the ONLY From, also
-- through an SMTP relay. Once: the former Mail.SmtpFrom goes into an EMPTY Mail.Sender, and - when a relay credential is set -
-- into an empty Mail.SmtpUser (the relay's sign-in user name, a credential, never a From), so no SMTP install stops signing
-- in or sending. Mail.SmtpFrom is then never read again (data only; no table change; nothing removed).
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 41)
BEGIN
    DECLARE @epsSmtpFrom NVARCHAR(400) = (SELECT TOP (1) CONVERT(NVARCHAR(400), Value) FROM eps.Setting WHERE Name = N'Mail.SmtpFrom');
    IF LEN(ISNULL(@epsSmtpFrom, N'')) > 0
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM eps.Setting WHERE Name = N'Mail.Sender' AND LEN(ISNULL(CONVERT(NVARCHAR(400), Value), N'')) > 0)
            MERGE eps.Setting AS d USING (SELECT N'Mail.Sender' AS Name) AS s ON d.Name = s.Name
            WHEN MATCHED THEN UPDATE SET Value = @epsSmtpFrom, UpdatedAtUtc = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (Name, Feature, Value) VALUES (N'Mail.Sender', N'Mail', @epsSmtpFrom);
        IF EXISTS (SELECT 1 FROM eps.Setting WHERE Name = N'Mail.SmtpCredentialSecret' AND LEN(ISNULL(CONVERT(NVARCHAR(400), Value), N'')) > 0)
           AND NOT EXISTS (SELECT 1 FROM eps.Setting WHERE Name = N'Mail.SmtpUser' AND LEN(ISNULL(CONVERT(NVARCHAR(400), Value), N'')) > 0)
            MERGE eps.Setting AS d USING (SELECT N'Mail.SmtpUser' AS Name) AS s ON d.Name = s.Name
            WHEN MATCHED THEN UPDATE SET Value = @epsSmtpFrom, UpdatedAtUtc = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (Name, Feature, Value) VALUES (N'Mail.SmtpUser', N'Mail', @epsSmtpFrom);
    END
    INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (41, '2.1.72');
END
GO
-- v42 (2.1.75, MAIL-RETRY - Invardia 2026-11-26: "a failed alert mail is sent again, so none is lost silently"): the
-- tamper / CA monitor pattern (AlertedAtUtc set ONLY when the send succeeds; the next cycle sends what is not marked) for two
-- more mails. Additive columns only; no mail text is stored - the mail is rebuilt from the rows at the resend.
--   eps.Run.AlertedAtUtc            the CA Policy Analyzer's impact mail of THAT run (one row per run; the analyses of the
--                                   run hang off it by RunId). NULL on every other job's run.
--   eps.JobRequest.NoticeSentAtUtc  the "Invardia Support applied a fix" notice of THAT Support app request (the request row
--                                   is the action's record; the audit trail is append-only and cannot be marked)
IF COL_LENGTH('eps.Run', 'AlertedAtUtc') IS NULL
ALTER TABLE eps.Run ADD AlertedAtUtc DATETIME2 NULL;
IF COL_LENGTH('eps.JobRequest', 'NoticeSentAtUtc') IS NULL
ALTER TABLE eps.JobRequest ADD NoticeSentAtUtc DATETIME2 NULL;
-- (2.1.75 review L3) a CLAIM before each resend - the tick, the end of an analyzer run and a passed probe may resend at the
-- same time: only the sender whose UPDATE claimed the row (unmarked, no claim or one older than 10 min) sends; cleared
-- again on a failed send, so the next cycle tries
IF COL_LENGTH('eps.Run', 'AlertClaimAtUtc') IS NULL
ALTER TABLE eps.Run ADD AlertClaimAtUtc DATETIME2 NULL;
IF COL_LENGTH('eps.JobRequest', 'NoticeClaimAtUtc') IS NULL
ALTER TABLE eps.JobRequest ADD NoticeClaimAtUtc DATETIME2 NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 42)
BEGIN
    -- once, at the upgrade: what ran BEFORE this version is taken as handled (its send was never recorded), so the first
    -- resend after the upgrade never mails an old run or an old notice a second time
    UPDATE eps.Run SET AlertedAtUtc = COALESCE(EndedAtUtc, StartedAtUtc) WHERE Job = N'CAPolicyAnalyzer' AND AlertedAtUtc IS NULL;
    UPDATE eps.JobRequest SET NoticeSentAtUtc = UpdatedAtUtc WHERE Job = N'Config' AND RequestedBy LIKE N'app:%' AND NoticeSentAtUtc IS NULL;
    INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (42, '2.1.75');
END
GO
-- v43 (2.1.75, SECIMG-1 - owner 2026-11-25: "it must also go into each solutions, so we have a Baseline Image Security
-- Update release log menu item" / "both shown in invardia + solutions"; the read path agreed with Invardia 2026-11-26):
-- this install's own security image releases, as Invardia's GET /api/updates/entrapolicysuite/security-image-releases
-- answers them. The ENGINE fetches them with the install key (the web identity holds no Key Vault right) after each
-- heartbeat and once after an image-only update, and replaces the rows in one transaction on a good answer only; a
-- refused or failed fetch keeps the last good rows (the status is eps.UplinkState 'secimg.status'). The web app reads
-- them (SELECT only). One row = one row of the route, nothing dropped: Version NULL = detected, no release yet; every time
-- UTC or NULL (not recorded); the rings as the route gives them ([{ ring, at }], ring 0..3).
IF OBJECT_ID('eps.SecurityImageRelease') IS NULL
CREATE TABLE eps.SecurityImageRelease (
    SecurityImageReleaseId INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Product           NVARCHAR(60)   NOT NULL,
    Version           NVARCHAR(50)   NULL,
    DetectedAtUtc     DATETIME2      NULL,
    StartedAtUtc      DATETIME2      NULL,
    RingsJson         NVARCHAR(1000) NOT NULL CONSTRAINT DF_SecurityImageRelease_Rings DEFAULT N'[]',
    HoursToNewestRing DECIMAL(12, 2) NULL,
    NewestRing        INT            NULL,
    InProgress        BIT            NULL,
    Replaced          BIT            NULL,
    What              NVARCHAR(400)  NULL,
    FetchedAtUtc      DATETIME2      NOT NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 43)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (43, '2.1.75');
GO
-- v44 (2.1.82, SUPPORTREAD-NARROW-1 - Invardia 2026-11-30: "its own item, and do it"): the support-read identity records its
-- own finished run ONLY through this procedure, EXECUTE AS OWNER (the eps.RefreshChangedStats pattern) - it no longer holds
-- INSERT on eps.Run, so it cannot write any other run row (a "Running" Update row that would hold the overlap guard). The
-- shape is fixed here: Job 'SupportRead', Mode 'Preview', the run already ended (EndedAtUtc = now), its status one of the
-- three a read ends with, its start never in the future and never more than a day back; nothing else can be set.
CREATE OR ALTER PROCEDURE eps.RecordSupportReadRun @RunId UNIQUEIDENTIFIER, @StartedAtUtc DATETIME2, @Status NVARCHAR(20), @HeldReason NVARCHAR(1000) = NULL, @Applied INT = 0, @Failed INT = 0
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    IF @Status NOT IN (N'Succeeded', N'Held', N'Failed') THROW 50044, N'eps.RecordSupportReadRun: the status must be Succeeded, Held or Failed', 1;
    DECLARE @now DATETIME2 = SYSUTCDATETIME();
    DECLARE @at DATETIME2 = CASE WHEN @StartedAtUtc IS NULL OR @StartedAtUtc > @now OR @StartedAtUtc < DATEADD(DAY, -1, @now) THEN @now ELSE @StartedAtUtc END;
    INSERT INTO eps.Run (RunId, Job, Mode, StartedAtUtc, EndedAtUtc, Status, HeldReason, Applied, Failed)
    VALUES (ISNULL(@RunId, NEWID()), N'SupportRead', N'Preview', @at, @now, @Status, LEFT(@HeldReason, 1000),
            CASE WHEN @Applied > 0 THEN 1 ELSE 0 END, CASE WHEN @Failed > 0 THEN 1 ELSE 0 END);
END
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 44)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (44, '2.1.82');
GO
-- v45 (2.1.89, framework SECAUDIT-1a 4c / SUPPORT-SQL-JIT-1): the GRANT MARKER - one row per role the support job ADDED to
-- the Support app's database user, written in the SAME transaction as the role add: the role, when it was added, when it
-- ends (the session's end, at most 8 h after the add), whether the role was already held before (PreExisting - such a role
-- is never removed), the grant id. Close / expiry removes ONLY roles whose marker says the grant added them, then the
-- Support app's open sessions are ended. The marker stays after the revoke (RevokedUtc / RevokedBy / Attempts / LastError)
-- as the history. No product role has any grant on the table: only the support job (the database owner) and the sweep
-- procedure below (EXECUTE AS OWNER) touch it.
IF OBJECT_ID('eps.SupportJitMarker') IS NULL
CREATE TABLE eps.SupportJitMarker (
    MarkerId     INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SupportJitMarker PRIMARY KEY,
    GrantId      UNIQUEIDENTIFIER NOT NULL,
    UserSid      VARBINARY(85)    NOT NULL,
    RoleName     NVARCHAR(128)    NOT NULL,
    AddedUtc     DATETIME2(0)     NOT NULL,
    ExpiresUtc   DATETIME2(0)     NOT NULL,
    PreExisting  BIT              NOT NULL,
    Reason       NVARCHAR(120)    NULL,
    Ticket       NVARCHAR(40)     NULL,
    OpenedBy     NVARCHAR(120)    NULL,
    RevokedUtc   DATETIME2(0)     NULL,
    RevokedBy    NVARCHAR(20)     NULL,
    Attempts     INT              NOT NULL CONSTRAINT DF_SupportJitMarker_Attempts DEFAULT (0),
    LastError    NVARCHAR(400)    NULL
);
-- one OPEN marker per user + role
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_SupportJitMarker_Open' AND object_id = OBJECT_ID('eps.SupportJitMarker'))
CREATE UNIQUE INDEX UX_SupportJitMarker_Open ON eps.SupportJitMarker (UserSid, RoleName) WHERE RevokedUtc IS NULL;
GO
-- THE SWEEP (framework SECAUDIT-1a 4c "every marker past its expiry is revoked by ANY of several independent sweepers"): the
-- support job (caj-eps-support, every 5 minutes - every update run starts it once more), the engine check (the tick), the
-- heartbeat and the web app call this ONE procedure (@Source names which). EXECUTE AS OWNER keeps the CALLER's principal in
-- the SQL audit, and in 2.1.89 the audit leaves nothing out (Invardia 2026-12-05) - every sweep is audited. The callers hold
-- EXECUTE on it and nothing else - it takes NO principal parameter, only revokes, and only what an EXPIRED marker says the
-- grant added (never a pre-existing role, never the read user, never another user), then ends the Support app's open
-- sessions. A revoke that fails stays open, counted and retried by every sweeper. Returns ONE row: what it did and the state
-- after it (the heartbeat's SupportSqlAccess).
CREATE OR ALTER PROCEDURE eps.SupportJitSweep @Source NVARCHAR(20) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @src NVARCHAR(20) = CASE WHEN @Source IN (N'tick', N'web', N'heartbeat', N'support-job') THEN @Source ELSE N'unknown' END;
    DECLARE @now DATETIME2(0) = SYSUTCDATETIME(), @id INT, @sid VARBINARY(85), @role NVARCHAR(128), @pre BIT, @user SYSNAME,
            @s NVARCHAR(400), @err NVARCHAR(400), @found INT = 0, @revoked INT = 0, @failed INT = 0, @spid INT,
            @ended INT = 0, @notEnded INT = 0, @lastErr NVARCHAR(400) = NULL, @still BIT, @removed BIT;
    DECLARE @sids TABLE (UserSid VARBINARY(85) PRIMARY KEY);
    DECLARE m CURSOR LOCAL FAST_FORWARD FOR
        SELECT MarkerId, UserSid, RoleName, PreExisting FROM eps.SupportJitMarker WHERE RevokedUtc IS NULL AND ExpiresUtc <= @now;
    OPEN m; FETCH NEXT FROM m INTO @id, @sid, @role, @pre;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @found = @found + 1; SET @err = NULL;
        SET @user = (SELECT name FROM sys.database_principals WHERE sid = @sid);
        BEGIN TRY
            SET @removed = 0;
            BEGIN TRANSACTION;
            -- review I (6): the marker is READ AGAIN under a lock inside this transaction - a renewal or a close by another
            -- sweeper / the support job that came in between wins (it is no longer expired or no longer open: nothing done)
            -- scoped read F S2: ONE lock order with the grant - the marker is locked through the filtered index
            -- UX_SupportJitMarker_Open first (as the grant does), never the clustered row first (that order deadlocked: 1205)
            SET @still = CASE WHEN EXISTS (SELECT 1 FROM eps.SupportJitMarker WITH (UPDLOCK, HOLDLOCK, INDEX(UX_SupportJitMarker_Open)) WHERE UserSid = @sid AND RoleName = @role AND RevokedUtc IS NULL AND MarkerId = @id AND ExpiresUtc <= @now) THEN 1 ELSE 0 END;
            IF @still = 1
            BEGIN
                -- ONLY a role the grant ADDED (not pre-existing), only the role the marker names, only db_owner
                IF @pre = 0 AND @user IS NOT NULL AND @role = N'db_owner' AND IS_ROLEMEMBER(@role, @user) = 1
                BEGIN SET @s = N'ALTER ROLE ' + QUOTENAME(@role) + N' DROP MEMBER ' + QUOTENAME(@user) + N';'; EXEC sys.sp_executesql @s; SET @removed = 1; END
                UPDATE eps.SupportJitMarker SET RevokedUtc = @now, RevokedBy = @src, Attempts = Attempts + 1, LastError = NULL WHERE MarkerId = @id;
            END
            COMMIT TRANSACTION;
            IF @still = 1 SET @revoked = @revoked + 1; ELSE SET @found = @found - 1;
            -- review J N2: the sessions end only for a user whose role THIS sweep actually removed
            IF @removed = 1 AND NOT EXISTS (SELECT 1 FROM @sids WHERE UserSid = @sid) INSERT INTO @sids (UserSid) VALUES (@sid);
        END TRY
        BEGIN CATCH
            IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
            SET @err = LEFT(ERROR_MESSAGE(), 400); SET @failed = @failed + 1; SET @lastErr = @err;
            UPDATE eps.SupportJitMarker SET Attempts = Attempts + 1, LastError = @err WHERE MarkerId = @id;
        END CATCH
        FETCH NEXT FROM m INTO @id, @sid, @role, @pre;
    END
    CLOSE m; DEALLOCATE m;
    -- THEN the Support app's open sessions in this database end: a session opened before the end never keeps the right. A
    -- session that could not be ended is counted (the support job, as the database owner, ends it on its next run)
    -- (review J N2: the whole session cursor inside TRY - a failed read of the sessions is said, never an error of the sweep)
    BEGIN TRY
        DECLARE k CURSOR LOCAL FAST_FORWARD FOR
            SELECT es.session_id FROM sys.dm_exec_sessions es
            WHERE es.session_id <> @@SPID AND es.is_user_process = 1
              AND EXISTS (SELECT 1 FROM @sids x WHERE x.UserSid = es.original_security_id OR x.UserSid = es.security_id);
        OPEN k; FETCH NEXT FROM k INTO @spid;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            BEGIN TRY SET @s = N'KILL ' + CAST(@spid AS NVARCHAR(10)) + N';'; EXEC (@s); SET @ended = @ended + 1; END TRY
            BEGIN CATCH SET @notEnded = @notEnded + 1; SET @lastErr = LEFT(ERROR_MESSAGE(), 400); END CATCH
            FETCH NEXT FROM k INTO @spid;
        END
        CLOSE k; DEALLOCATE k;
    END TRY
    BEGIN CATCH
        -- scoped read F N2: a failed session read / kill loop leaves sessions NOT ended - counted, so the support job ends them
        SET @lastErr = LEFT(ERROR_MESSAGE(), 400); SET @notEnded = @notEnded + 1;
        IF CURSOR_STATUS('local', 'k') >= -1 BEGIN BEGIN TRY CLOSE k; END TRY BEGIN CATCH END CATCH; DEALLOCATE k; END
    END CATCH
    DECLARE @su SYSNAME = (SELECT name FROM sys.database_principals WHERE name = N'invardia-support');
    SELECT @found AS Found, @revoked AS Revoked, @failed AS Failed, @ended AS SessionsEnded, @notEnded AS SessionsNotEnded,
           CAST(CASE WHEN @su IS NULL THEN 0 ELSE 1 END AS BIT) AS UserExists,
           CAST(CASE WHEN @su IS NOT NULL AND IS_ROLEMEMBER(N'eps_support_read', @su) = 1 THEN 1 ELSE 0 END AS BIT) AS ReadOnly,
           CAST(CASE WHEN @su IS NOT NULL AND IS_ROLEMEMBER(N'db_owner', @su) = 1 THEN 1 ELSE 0 END AS BIT) AS InOwner,
           CAST(CASE WHEN EXISTS (SELECT 1 FROM eps.SupportJitMarker WHERE RevokedUtc IS NULL AND PreExisting = 0 AND ExpiresUtc > @now) THEN 1 ELSE 0 END AS BIT) AS JitOpen,
           (SELECT MAX(ExpiresUtc) FROM eps.SupportJitMarker WHERE RevokedUtc IS NULL AND PreExisting = 0 AND ExpiresUtc > @now) AS JitUntil,
           (SELECT COUNT(*) FROM eps.SupportJitMarker WHERE RevokedUtc IS NULL AND ExpiresUtc <= @now) AS ExpiredOpen,
           @lastErr AS LastError;
END
GO
-- review I (4, SUPPORT-ACCESS-1 point 3): the heartbeat's SupportSessions - the marker keeps the session's level and when it was
-- closed BEFORE its end (a close by the support job; NULL = still open or ended by itself)
IF COL_LENGTH('eps.SupportJitMarker', 'SessionLevel') IS NULL
ALTER TABLE eps.SupportJitMarker ADD SessionLevel NVARCHAR(20) NULL;
IF COL_LENGTH('eps.SupportJitMarker', 'ClosedUtc') IS NULL
ALTER TABLE eps.SupportJitMarker ADD ClosedUtc DATETIME2(0) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 45)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (45, '2.1.89');
GO
-- 2.1.90 (Invardia 1.0.1557, SUPPORT-SQL-JIT-1 hard max 8 h): the marker keeps the support session's id - the 8 h run from
-- the session's FIRST start (the consent's openedUtc); a new session id = a new window
IF COL_LENGTH('eps.SupportJitMarker', 'SessionId') IS NULL
ALTER TABLE eps.SupportJitMarker ADD SessionId UNIQUEIDENTIFIER NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 46)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (46, '2.1.90');
GO
-- 2.1.90 UX-A (owner 2026-12-05 "if a job has cleared, then it must clear the red"): "Mark as seen" of ONE run - an Admin's
-- signed request, written by the engine (the web identity only reads eps.Run). A run marked seen no longer counts as
-- needing attention; the job's next run that fails counts again (the mark is per run)
IF COL_LENGTH('eps.Run', 'AckedBy') IS NULL
ALTER TABLE eps.Run ADD AckedBy NVARCHAR(256) NULL;
IF COL_LENGTH('eps.Run', 'AckedAtUtc') IS NULL
ALTER TABLE eps.Run ADD AckedAtUtc DATETIME2 NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 47)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (47, '2.1.90');
GO
-- v48 (2.1.92, framework PEOPLE-SEARCH-1, lane C): the people store eps.DirectoryObject + eps.DirectoryLookup (created after
-- eps.TagValue at the top of this file); a database below v48 gets the full setup run, never grants only
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 48)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (48, '2.1.92');
GO
-- ==== v49 (2.1.94) TARGETING PACKAGES (internal/specs/targeting-release-a-contract.md "FULL scope"; the agreed design
-- internal/TARGETING-ADJUSTMENTS.md v5 items 1-41 + Principle 0). ADDITIVE only: new eps.Tgt* tables + eps.GroupMemberChange,
-- no existing table changes. Who writes what (Principle 0 - operator actions only for every major change):
--   CORE  (EPS-TgtModel / EPS-TgtSync, the engine): the shipped content (TgtPackage .. TgtRingSet, Shipped = 1, 3-way merge,
--         item 7), the read snapshots (Tgt*Snap), the object cache + delta links (TgtObject, TgtDeltaLink), TgtSyncState.
--   WRITE (EPS-TgtMembership / -TgtSwitch / -TgtReports / -TgtDelegation, the engine, from signed eps.JobRequest rows): the
--         ledger eps.GroupMemberChange, TgtGroupInstance, TgtParity, TgtStop, TgtKillSwitch, TgtRunPartition, TgtSwitch,
--         TgtIntuneChange, TgtReportSchedule / TgtReportFile, TgtPackageRole / TgtPackageApprover.
--   WEB   reads only (eps_web SELECT); every write is a signed request the engine applies (SEC-AUDIT-1 S1).
-- Every write feature ships OFF / dry-run (TgtPackage.WritesEnabled = 0, DryRun = 1): deploying changes nothing in the tenant.

-- ---- built-in + customer package content (item 7: Shipped + ShippedJson + CustomerEdited = the 3-way merge inputs) ----
IF OBJECT_ID('eps.TgtPackage') IS NULL
CREATE TABLE eps.TgtPackage (
    PackageId       NVARCHAR(40)   NOT NULL PRIMARY KEY,   -- CA | Intune | <custom, Pro>
    Name            NVARCHAR(200)  NOT NULL,
    Product         NVARCHAR(20)   NOT NULL,               -- CA | Intune | Custom
    Separator       NVARCHAR(4)    NOT NULL,
    AltSeparators   NVARCHAR(20)   NULL,                   -- JSON array: names parsed with these read as the separator
    Template        NVARCHAR(400)  NOT NULL,               -- {Prefix}-{Product}-{PolicyRef}-{Target}-{Dimensions...}-{Lifecycle}-{Role}-{GroupType}
    Enabled         BIT            NOT NULL CONSTRAINT DF_TgtPackage_Enabled DEFAULT 1,
    Edition         NVARCHAR(20)   NOT NULL CONSTRAINT DF_TgtPackage_Edition DEFAULT 'Community',   -- Community (built-in, both) | Pro (custom packages)
    AllowedGroupTypes NVARCHAR(100) NULL,                  -- JSON array: Dynamic, Assigned (spec "Allowed group types")
    DryRun          BIT            NOT NULL CONSTRAINT DF_TgtPackage_DryRun DEFAULT 1,      -- spec working rule: dry-run until switched live
    WritesEnabled   BIT            NOT NULL CONSTRAINT DF_TgtPackage_Writes DEFAULT 0,      -- feature flag, OFF by default
    SecondApprover  BIT            NOT NULL CONSTRAINT DF_TgtPackage_Second DEFAULT 0,      -- item 27 per package (owner 2026-12-06)
    ContentVersion  INT            NOT NULL CONSTRAINT DF_TgtPackage_CVer DEFAULT 1,        -- item 15: a stale save is refused
    ContentJson     NVARCHAR(MAX)  NULL,                   -- the package object as the model reads it (no dimensions)
    Shipped         BIT            NOT NULL CONSTRAINT DF_TgtPackage_Shipped DEFAULT 0,
    ShippedJson     NVARCHAR(MAX)  NULL,                   -- the content this release shipped (3-way merge base)
    CustomerEdited  BIT            NOT NULL CONSTRAINT DF_TgtPackage_Edited DEFAULT 0,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtPackage_At DEFAULT SYSUTCDATETIME(),
    UpdatedBy       NVARCHAR(320)  NULL
);
IF OBJECT_ID('eps.TgtDimension') IS NULL
CREATE TABLE eps.TgtDimension (
    PackageId       NVARCHAR(40)   NOT NULL,
    DimensionId     NVARCHAR(60)   NOT NULL,
    Name            NVARCHAR(200)  NOT NULL,
    Slot            NVARCHAR(20)   NOT NULL CONSTRAINT DF_TgtDimension_Slot DEFAULT 'Dimensions',   -- a template slot (Prefix, Product, PolicyRef, Target, Lifecycle, Role, GroupType) or Dimensions
    AppliesTo       NVARCHAR(10)   NOT NULL CONSTRAINT DF_TgtDimension_Applies DEFAULT 'User',      -- User | Device
    SourceAttribute NVARCHAR(200)  NULL,                   -- user.extensionAttribute6, device.extensionAttribute6, eps.<tag> ...
    Operator        NVARCHAR(20)   NULL,                   -- -eq | -ne | -startsWith | -contains | -in | -match | token (anchored, item 4)
    Position        INT            NOT NULL CONSTRAINT DF_TgtDimension_Pos DEFAULT 0,
    ShownInName     BIT            NOT NULL CONSTRAINT DF_TgtDimension_Shown DEFAULT 1,
    DefaultColumn   BIT            NOT NULL CONSTRAINT DF_TgtDimension_Col DEFAULT 0,
    ContentJson     NVARCHAR(MAX)  NULL,
    Shipped         BIT            NOT NULL CONSTRAINT DF_TgtDimension_Shipped DEFAULT 0,
    ShippedJson     NVARCHAR(MAX)  NULL,
    CustomerEdited  BIT            NOT NULL CONSTRAINT DF_TgtDimension_Edited DEFAULT 0,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtDimension_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtDimension PRIMARY KEY (PackageId, DimensionId)
);
IF OBJECT_ID('eps.TgtDimensionValue') IS NULL
CREATE TABLE eps.TgtDimensionValue (
    PackageId       NVARCHAR(40)   NOT NULL,
    DimensionId     NVARCHAR(60)   NOT NULL,
    ValueId         NVARCHAR(100)  NOT NULL,
    Display         NVARCHAR(200)  NOT NULL,
    NameToken       NVARCHAR(100)  NULL,                   -- empty = left out of the name (Prod, Include)
    MatchValues     NVARCHAR(MAX)  NULL,                   -- JSON array on the source attribute
    SortOrder       INT            NOT NULL CONSTRAINT DF_TgtDimensionValue_Sort DEFAULT 0,
    ContentJson     NVARCHAR(MAX)  NULL,                   -- aliases, attr map, ring, compose ...
    Shipped         BIT            NOT NULL CONSTRAINT DF_TgtDimensionValue_Shipped DEFAULT 0,
    ShippedJson     NVARCHAR(MAX)  NULL,
    CustomerEdited  BIT            NOT NULL CONSTRAINT DF_TgtDimensionValue_Edited DEFAULT 0,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtDimensionValue_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtDimensionValue PRIMARY KEY (PackageId, DimensionId, ValueId)
);
-- item 2: VariableName = the immutable definition id, unique per package (and across the built-in ones)
IF OBJECT_ID('eps.TgtDefinition') IS NULL
CREATE TABLE eps.TgtDefinition (
    DefinitionId    NVARCHAR(200)  NOT NULL PRIMARY KEY,
    PackageId       NVARCHAR(40)   NOT NULL,
    Purpose         NVARCHAR(1000) NULL,
    Target          NVARCHAR(10)   NOT NULL CONSTRAINT DF_TgtDefinition_Target DEFAULT 'User',   -- User | Device | Both (Intune Assigned, owner 2026-12-06)
    Role            NVARCHAR(10)   NOT NULL CONSTRAINT DF_TgtDefinition_Role DEFAULT 'Include', -- Include | Exclude
    Lifecycle       NVARCHAR(20)   NOT NULL CONSTRAINT DF_TgtDefinition_Life DEFAULT 'Prod',    -- Pilot1 | Pilot2 | Pilot3 | Pilot | Prod
    Dims            NVARCHAR(MAX)  NULL,                   -- JSON { dimensionId: valueId }
    PolicyRef       NVARCHAR(20)   NULL,                   -- CA251 (an optional dimension)
    GroupTypes      NVARCHAR(60)   NOT NULL CONSTRAINT DF_TgtDefinition_Types DEFAULT '["Dynamic"]',
    AssignmentMode  NVARCHAR(20)   NULL,                   -- AutoReport | AutoEnforce | AutoAllowManual | Manual (Assigned groups)
    RingSetId       NVARCHAR(100)  NULL,
    RingOrder       INT            NULL,
    Basis           NVARCHAR(20)   NULL,                   -- attributes | profile | fixed | none
    DesignedRule    NVARCHAR(MAX)  NULL,                   -- the v1 rule, compared with the generated one (differences listed)
    Enabled         BIT            NOT NULL CONSTRAINT DF_TgtDefinition_Enabled DEFAULT 1,
    Version         INT            NOT NULL CONSTRAINT DF_TgtDefinition_Ver DEFAULT 1,           -- item 15
    ContentJson     NVARCHAR(MAX)  NULL,
    Shipped         BIT            NOT NULL CONSTRAINT DF_TgtDefinition_Shipped DEFAULT 0,
    ShippedJson     NVARCHAR(MAX)  NULL,
    CustomerEdited  BIT            NOT NULL CONSTRAINT DF_TgtDefinition_Edited DEFAULT 0,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtDefinition_At DEFAULT SYSUTCDATETIME(),
    UpdatedBy       NVARCHAR(320)  NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtDefinition_Package' AND object_id = OBJECT_ID('eps.TgtDefinition'))
CREATE INDEX IX_TgtDefinition_Package ON eps.TgtDefinition (PackageId, RingSetId);
-- item 1: one purpose with an ordered list of rings, cumulative by default (owner 2026-12-06 Q1: "pilot2 includes pilot1")
IF OBJECT_ID('eps.TgtRingSet') IS NULL
CREATE TABLE eps.TgtRingSet (
    RingSetId       NVARCHAR(100)  NOT NULL PRIMARY KEY,
    PackageId       NVARCHAR(40)   NOT NULL,
    Purpose         NVARCHAR(400)  NULL,
    Cumulative      BIT            NOT NULL CONSTRAINT DF_TgtRingSet_Cum DEFAULT 1,
    Members         NVARCHAR(MAX)  NULL,                   -- JSON array of DefinitionIds in ring order
    Shipped         BIT            NOT NULL CONSTRAINT DF_TgtRingSet_Shipped DEFAULT 0,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtRingSet_At DEFAULT SYSUTCDATETIME()
);

-- ---- read snapshots (TargetingSync, read only towards the tenant; one transaction per part) ---------------------------
IF OBJECT_ID('eps.TgtGroupSnap') IS NULL
CREATE TABLE eps.TgtGroupSnap (
    ObjectId        UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    DisplayName     NVARCHAR(256)  NOT NULL,
    Description     NVARCHAR(1024) NULL,
    DefinitionId    NVARCHAR(200)  NULL,
    PackageId       NVARCHAR(40)   NULL,
    GroupType       NVARCHAR(10)   NULL,                   -- Dynamic | Assigned (from groupTypes, not the name)
    Lifecycle       NVARCHAR(20)   NULL,
    Role            NVARCHAR(10)   NULL,
    Target          NVARCHAR(10)   NULL,
    PolicyRef       NVARCHAR(20)   NULL,
    Dims            NVARCHAR(MAX)  NULL,                   -- JSON { dimensionId: valueId }
    MembershipRule  NVARCHAR(MAX)  NULL,
    ProcessingState NVARCHAR(20)   NULL,                   -- On | Paused (item 12: a paused group is never green)
    RoleAssignable  BIT            NOT NULL CONSTRAINT DF_TgtGroupSnap_Role DEFAULT 0,
    MemberCount     INT            NULL,                   -- transitive count (item 17); NULL = not read
    ExpectedCount   INT            NULL,                   -- the EPS evaluation (membership engine); NULL = not evaluated
    Unmanaged       BIT            NOT NULL CONSTRAINT DF_TgtGroupSnap_Unm DEFAULT 0,
    ParseReason     NVARCHAR(400)  NULL,                   -- why a name did not parse (the unmanaged list)
    EpsTag          NVARCHAR(200)  NULL,                   -- the EPS:<id> description tag, when present (item 22)
    Prefix          NVARCHAR(40)   NULL,                   -- the accepted name prefix the group uses (Entra-CA-, EPS-Entra-CA-, Intune_ ...); NULL = none
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtGroupSnap_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtGroupSnap_Def' AND object_id = OBJECT_ID('eps.TgtGroupSnap'))
CREATE INDEX IX_TgtGroupSnap_Def ON eps.TgtGroupSnap (PackageId, DefinitionId);
-- item 6: links observed + expected (ExpectedBy = wizard | switch | none) so a portal change is drift
IF OBJECT_ID('eps.TgtLinkSnap') IS NULL
CREATE TABLE eps.TgtLinkSnap (
    LinkId          BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ObjectId        UNIQUEIDENTIFIER NOT NULL,             -- the group
    TargetKind      NVARCHAR(10)   NOT NULL,               -- CA | Intune
    TargetId        NVARCHAR(100)  NOT NULL,
    TargetName      NVARCHAR(400)  NULL,
    TargetType      NVARCHAR(100)  NULL,                   -- policy | configurationPolicy | deviceCompliancePolicy | mobileApp ...
    Role            NVARCHAR(10)   NOT NULL,               -- Include | Exclude
    FilterId        NVARCHAR(100)  NULL,
    FilterMode      NVARCHAR(20)   NULL,                   -- include | exclude
    Intent          NVARCHAR(40)   NULL,                   -- app intent: required | available | uninstall
    ExpectedBy      NVARCHAR(20)   NULL,
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtLinkSnap_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_TgtLinkSnap_Kind CHECK (TargetKind IN ('CA', 'Intune')),
    CONSTRAINT CK_TgtLinkSnap_Role CHECK (Role IN ('Include', 'Exclude'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtLinkSnap_Group' AND object_id = OBJECT_ID('eps.TgtLinkSnap'))
CREATE INDEX IX_TgtLinkSnap_Group ON eps.TgtLinkSnap (ObjectId, TargetKind);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtLinkSnap_Target' AND object_id = OBJECT_ID('eps.TgtLinkSnap'))
CREATE INDEX IX_TgtLinkSnap_Target ON eps.TgtLinkSnap (TargetKind, TargetId);
IF OBJECT_ID('eps.TgtCaSnap') IS NULL
CREATE TABLE eps.TgtCaSnap (
    PolicyId        NVARCHAR(100)  NOT NULL PRIMARY KEY,
    Number          NVARCHAR(20)   NULL,                   -- CA251 (from the display name)
    DisplayName     NVARCHAR(400)  NOT NULL,
    State           NVARCHAR(40)   NULL,                   -- enabled | disabled | enabledForReportingButNotEnforced
    GrantControls   NVARCHAR(MAX)  NULL,                   -- JSON
    AuthStrength    NVARCHAR(200)  NULL,
    Guidance        NVARCHAR(20)   NULL,                   -- the DEFAULT from the grant controls: Minimum | Recommended | Optional
    GuidanceSource  NVARCHAR(10)   NULL,                   -- default (an override is the setting Targeting.CaGuidance.<policyId>)
    BreakGlass      NVARCHAR(10)   NULL,                   -- ok | missing | n/a (off)
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtCaSnap_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.TgtIntuneSnap') IS NULL
CREATE TABLE eps.TgtIntuneSnap (
    ObjectId        NVARCHAR(100)  NOT NULL PRIMARY KEY,
    Name            NVARCHAR(400)  NULL,
    ObjectType      NVARCHAR(60)   NOT NULL,               -- configurationPolicy | deviceConfiguration | deviceCompliancePolicy | intent | ...
    Platform        NVARCHAR(60)   NULL,
    LastModifiedUtc DATETIME2      NULL,
    Assignments     INT            NULL,
    Readable        BIT            NOT NULL CONSTRAINT DF_TgtIntuneSnap_Read DEFAULT 1,
    Reason          NVARCHAR(400)  NULL,
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtIntuneSnap_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.TgtFilterSnap') IS NULL
CREATE TABLE eps.TgtFilterSnap (
    FilterId        NVARCHAR(100)  NOT NULL PRIMARY KEY,   -- Intune assignment filters (beta deviceManagement/assignmentFilters)
    Name            NVARCHAR(400)  NULL,
    Platform        NVARCHAR(60)   NULL,
    ManagementType  NVARCHAR(40)   NULL,                   -- devices | apps
    FilterRule      NVARCHAR(MAX)  NULL,
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtFilterSnap_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.TgtMemberSnap') IS NULL
CREATE TABLE eps.TgtMemberSnap (
    GroupObjectId   UNIQUEIDENTIFIER NOT NULL,
    MemberId        UNIQUEIDENTIFIER NOT NULL,
    DisplayName     NVARCHAR(400)  NULL,
    MemberType      NVARCHAR(10)   NOT NULL,               -- user | device | group (a nested group = one member, item 17)
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtMemberSnap_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtMemberSnap PRIMARY KEY (GroupObjectId, MemberId)
);
-- the attribute cache the EPS filter evaluates (item 37: kept by users/delta + devices/delta, the daily reconcile rebuilds it)
IF OBJECT_ID('eps.TgtObject') IS NULL
CREATE TABLE eps.TgtObject (
    ObjectId        UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    ObjectType      NVARCHAR(10)   NOT NULL,               -- user | device
    DisplayName     NVARCHAR(400)  NULL,
    AttrJson        NVARCHAR(MAX)  NULL,                   -- the attributes the dimensions read (Get-EpsTgtReadAttributes)
    Deleted         BIT            NOT NULL CONSTRAINT DF_TgtObject_Del DEFAULT 0,   -- @removed in a delta (counts as a removal, item 37)
    ChangedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtObject_Chg DEFAULT SYSUTCDATETIME(),
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtObject_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtObject_Type' AND object_id = OBJECT_ID('eps.TgtObject'))
CREATE INDEX IX_TgtObject_Type ON eps.TgtObject (ObjectType, ChangedAtUtc);
-- item 37 mass-wipe: each dimension-attribute change a delta saw (rolling 24 h per object type)
IF OBJECT_ID('eps.TgtObjectChange') IS NULL
CREATE TABLE eps.TgtObjectChange (
    ChangeId        BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    ObjectId        UNIQUEIDENTIFIER NOT NULL,
    ObjectType      NVARCHAR(10)   NOT NULL,
    Attribute       NVARCHAR(100)  NOT NULL,               -- '@removed' for a deleted object
    OldValue        NVARCHAR(400)  NULL,
    NewValue        NVARCHAR(400)  NULL,
    RunId           UNIQUEIDENTIFIER NULL,
    AtUtc           DATETIME2      NOT NULL CONSTRAINT DF_TgtObjectChange_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtObjectChange_At' AND object_id = OBJECT_ID('eps.TgtObjectChange'))
CREATE INDEX IX_TgtObjectChange_At ON eps.TgtObjectChange (ObjectType, AtUtc);
-- item 37: one delta link per resource (users | devices | groups); a page failure never advances it (item 8)
IF OBJECT_ID('eps.TgtDeltaLink') IS NULL
CREATE TABLE eps.TgtDeltaLink (
    Resource        NVARCHAR(20)   NOT NULL PRIMARY KEY,
    DeltaLink       NVARCHAR(MAX)  NULL,
    SelectHash      NVARCHAR(64)   NULL,                   -- the selected attribute set: a change = a full run
    LastDeltaUtc    DATETIME2      NULL,
    LastFullUtc     DATETIME2      NULL,
    LastResult      NVARCHAR(400)  NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtDeltaLink_At DEFAULT SYSUTCDATETIME()
);
-- per part of the sync job (groups, members, ca, intune.<type>, filters, users, devices, content): fail closed per part (item 8)
IF OBJECT_ID('eps.TgtSyncState') IS NULL
CREATE TABLE eps.TgtSyncState (
    Part            NVARCHAR(60)   NOT NULL PRIMARY KEY,
    LastRunUtc      DATETIME2      NULL,
    Result          NVARCHAR(20)   NULL,                   -- ok | refused | failed | skipped
    Reason          NVARCHAR(1000) NULL,
    Items           INT            NULL,
    RunId           UNIQUEIDENTIFIER NULL
);

-- ---- the membership engine (WRITE builder; every table here is written by the engine only) ---------------------------
-- item 2: group instances by objectId (renames safe); the twin pair = the same DefinitionId, two GroupTypes
IF OBJECT_ID('eps.TgtGroupInstance') IS NULL
CREATE TABLE eps.TgtGroupInstance (
    ObjectId        UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    DefinitionId    NVARCHAR(200)  NOT NULL,
    GroupType       NVARCHAR(10)   NOT NULL,               -- Dynamic | Assigned
    CurrentName     NVARCHAR(256)  NULL,
    AssignmentMode  NVARCHAR(20)   NULL,
    ExpectedCount   INT            NULL,
    ActualCount     INT            NULL,
    ParityStatus    NVARCHAR(10)   NULL,                   -- green | yellow | red | syncing
    GreenStreak     INT            NOT NULL CONSTRAINT DF_TgtGroupInstance_Green DEFAULT 0,   -- counts RECONCILES (item 39)
    LastSyncUtc     DATETIME2      NULL,
    AdoptedAtUtc    DATETIME2      NULL,
    AdoptedBy       NVARCHAR(320)  NULL,
    CONSTRAINT CK_TgtGroupInstance_Type CHECK (GroupType IN ('Dynamic', 'Assigned'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtGroupInstance_Def' AND object_id = OBJECT_ID('eps.TgtGroupInstance'))
CREATE INDEX IX_TgtGroupInstance_Def ON eps.TgtGroupInstance (DefinitionId);
-- item 5: the engine's member writes - the "EPS added" ledger is DERIVED from Status = 'Applied' rows (a failed write never counts)
IF OBJECT_ID('eps.GroupMemberChange') IS NULL
CREATE TABLE eps.GroupMemberChange (
    ChangeId        BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RunId           UNIQUEIDENTIFIER NULL,
    RequestId       UNIQUEIDENTIFIER NULL,                 -- the signed request, when an operator started it
    GroupObjectId   UNIQUEIDENTIFIER NOT NULL,
    DefinitionId    NVARCHAR(200)  NULL,
    MemberId        UNIQUEIDENTIFIER NOT NULL,
    MemberType      NVARCHAR(10)   NOT NULL,               -- user | device
    MemberName      NVARCHAR(400)  NULL,
    Action          NVARCHAR(10)   NOT NULL,               -- Add | Remove
    Reason          NVARCHAR(400)  NULL,                   -- in scope | out of scope | enforce: manual member | expired hand-pick ...
    Mode            NVARCHAR(10)   NOT NULL CONSTRAINT DF_GroupMemberChange_Mode DEFAULT 'DryRun',   -- DryRun | Live
    Status          NVARCHAR(12)   NOT NULL CONSTRAINT DF_GroupMemberChange_Status DEFAULT 'Planned', -- Planned | Applied | Failed | Skipped | Stopped
    Chunk           INT            NULL,                   -- item 40: a run resumes from the last applied chunk
    Error           NVARCHAR(1000) NULL,
    Actor           NVARCHAR(320)  NULL,                   -- 'engine' or the operator
    ExpiresUtc      DATETIME2      NULL,                   -- item 32: a hand-picked member until a date
    AtUtc           DATETIME2      NOT NULL CONSTRAINT DF_GroupMemberChange_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_GroupMemberChange_Action CHECK (Action IN ('Add', 'Remove'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_GroupMemberChange_Group' AND object_id = OBJECT_ID('eps.GroupMemberChange'))
CREATE INDEX IX_GroupMemberChange_Group ON eps.GroupMemberChange (GroupObjectId, MemberId, AtUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_GroupMemberChange_Run' AND object_id = OBJECT_ID('eps.GroupMemberChange'))
CREATE INDEX IX_GroupMemberChange_Run ON eps.GroupMemberChange (RunId, Chunk);
-- 2.1.117 (review D M2, PERF-REGRESS-1): the hand-picks with an end date (item 32) - the membership run finds the ones past it by a
-- seek on this small filtered index (only rows with an end date), never by a sort of every journal row. Idempotent, ADD ONLY.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_GroupMemberChange_Expires' AND object_id = OBJECT_ID('eps.GroupMemberChange'))
CREATE INDEX IX_GroupMemberChange_Expires ON eps.GroupMemberChange (ExpiresUtc) INCLUDE (GroupObjectId, MemberId, Status, Mode, Action) WHERE ExpiresUtc IS NOT NULL;
-- item 12 / 39: parity per definition pair per sync (3 green RECONCILES before a switch)
IF OBJECT_ID('eps.TgtParity') IS NULL
CREATE TABLE eps.TgtParity (
    ParityId        BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    DefinitionId    NVARCHAR(200)  NOT NULL,
    RunId           UNIQUEIDENTIFIER NULL,
    IsReconcile     BIT            NOT NULL CONSTRAINT DF_TgtParity_Rec DEFAULT 0,
    Expected        INT            NULL,
    DynamicActual   INT            NULL,
    AssignedActual  INT            NULL,
    Missing         INT            NULL,
    Extra           INT            NULL,
    DetailJson      NVARCHAR(MAX)  NULL,                   -- missing / extra by name, per object type
    Status          NVARCHAR(10)   NOT NULL,               -- green | yellow | red
    AtUtc           DATETIME2      NOT NULL CONSTRAINT DF_TgtParity_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtParity_Def' AND object_id = OBJECT_ID('eps.TgtParity'))
CREATE INDEX IX_TgtParity_Def ON eps.TgtParity (DefinitionId, AtUtc);
-- items 9, 16, 37: every stop that fired (per group / package / tenant); released ONLY by a SuperAdmin's signed request
IF OBJECT_ID('eps.TgtStop') IS NULL
CREATE TABLE eps.TgtStop (
    StopId          BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Scope           NVARCHAR(10)   NOT NULL,               -- Group | Package | Tenant
    ScopeKey        NVARCHAR(200)  NOT NULL,               -- the group objectId | the package id | 'tenant'
    Kind            NVARCHAR(20)   NOT NULL,               -- Threshold | Rolling | MassWipe | EmptyInclude | ExcludeRemoval | ExcludeAdd | Unavailable | LinkAppeared
    DetailJson      NVARCHAR(MAX)  NULL,
    RunId           UNIQUEIDENTIFIER NULL,
    Status          NVARCHAR(10)   NOT NULL CONSTRAINT DF_TgtStop_Status DEFAULT 'Open',   -- Open | Released
    Reason          NVARCHAR(1000) NULL,                   -- why it fired, in plain words (the alert and the GUI)
    RaisedAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_TgtStop_At DEFAULT SYSUTCDATETIME(),
    AlertedAtUtc    DATETIME2      NULL,
    ReleasedBy      NVARCHAR(320)  NULL,
    ReleasedAtUtc   DATETIME2      NULL,
    ReleaseReason   NVARCHAR(1000) NULL,
    ReleaseRequestId UNIQUEIDENTIFIER NULL,
    ApprovedAdds    INT            NULL,                   -- a released GROUP stop: the next run may apply up to these counts
    ApprovedRemoves INT            NULL,
    ConsumedAtUtc   DATETIME2      NULL,                   -- the run that used the approved counts
    CONSTRAINT CK_TgtStop_Scope CHECK (Scope IN ('Group', 'Package', 'Tenant'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtStop_Open' AND object_id = OBJECT_ID('eps.TgtStop'))
CREATE INDEX IX_TgtStop_Open ON eps.TgtStop (Status, Scope, ScopeKey);
-- item 16: per package ('Package:<id>') and the global 'Global' freeze of membership writes
IF OBJECT_ID('eps.TgtKillSwitch') IS NULL
CREATE TABLE eps.TgtKillSwitch (
    Scope           NVARCHAR(60)   NOT NULL PRIMARY KEY,
    Engaged         BIT            NOT NULL CONSTRAINT DF_TgtKillSwitch_On DEFAULT 0,
    Reason          NVARCHAR(1000) NULL,
    SetBy           NVARCHAR(320)  NULL,
    SetAtUtc        DATETIME2      NULL,
    RequestId       UNIQUEIDENTIFIER NULL
);
-- item 41: partitioned runs read + evaluate per partition, ONE writer per group; item 39: progress for the "Syncing" view
IF OBJECT_ID('eps.TgtRunPartition') IS NULL
CREATE TABLE eps.TgtRunPartition (
    RunId           UNIQUEIDENTIFIER NOT NULL,
    PartitionNo     INT            NOT NULL,
    Lane            NVARCHAR(20)   NULL,
    Status          NVARCHAR(12)   NOT NULL CONSTRAINT DF_TgtRunPartition_Status DEFAULT 'Pending',   -- Pending | Running | Done | Failed | Throttled
    ObjectsTotal    INT            NULL,
    ObjectsDone     INT            NULL,
    WritesPlanned   INT            NULL,
    WritesDone      INT            NULL,
    ResumeToken     NVARCHAR(MAX)  NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtRunPartition_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtRunPartition PRIMARY KEY (RunId, PartitionNo)
);
-- items 13, 28, 34: switch / rollback / Intune assign - each an operator's signed request, stage-move pattern, compensated
IF OBJECT_ID('eps.TgtSwitch') IS NULL
CREATE TABLE eps.TgtSwitch (
    SwitchId        BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Kind            NVARCHAR(20)   NOT NULL,               -- Switch | Rollback | IntuneAssign | IntuneUnassign
    PackageId       NVARCHAR(40)   NULL,
    TargetKind      NVARCHAR(10)   NOT NULL,               -- CA | Intune
    TargetId        NVARCHAR(100)  NOT NULL,
    TargetName      NVARCHAR(400)  NULL,
    TargetType      NVARCHAR(100)  NULL,                   -- the Intune collection (configurationPolicies, mobileApps ...)
    Slot            NVARCHAR(10)   NULL,                   -- Include | Exclude
    FromObjectId    UNIQUEIDENTIFIER NULL,
    ToObjectId      UNIQUEIDENTIFIER NULL,
    FilterId        NVARCHAR(100)  NULL,
    FilterMode      NVARCHAR(20)   NULL,
    ExpectedHash    NVARCHAR(64)   NULL,                   -- item 13: refuse when the live object changed since the preview
    BackupRef       NVARCHAR(100)  NULL,                   -- Backup-EpsCaBeforeWrite / the Intune before-image
    PreviewJson     NVARCHAR(MAX)  NULL,                   -- affected people by name (item 12)
    BeforeJson      NVARCHAR(MAX)  NULL,
    AfterJson       NVARCHAR(MAX)  NULL,
    RequestJson     NVARCHAR(MAX)  NULL,                   -- the operator's request as prepared (the engine runs exactly this)
    Status          NVARCHAR(20)   NOT NULL CONSTRAINT DF_TgtSwitch_Status DEFAULT 'Requested',   -- Prepared | AwaitingApproval | NeedsDelegation | Applying | Applied | Failed | RolledBack | Refused
    Reason          NVARCHAR(1000) NULL,
    RequestId       UNIQUEIDENTIFIER NULL,
    RequestedBy     NVARCHAR(320)  NULL,
    ApprovedBy      NVARCHAR(320)  NULL,                   -- item 27: the second approver (per package)
    RollbackOfId    BIGINT         NULL,
    RequestedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_TgtSwitch_At DEFAULT SYSUTCDATETIME(),
    AppliedAtUtc    DATETIME2      NULL,
    ResultText      NVARCHAR(1000) NULL
);
-- item 35: package delegation (Viewer | Operator | Manager); only a SuperAdmin edits it, by a journaled signed request
IF OBJECT_ID('eps.TgtPackageRole') IS NULL
CREATE TABLE eps.TgtPackageRole (
    PackageId       NVARCHAR(40)   NOT NULL,
    PrincipalId     UNIQUEIDENTIFIER NOT NULL,
    PrincipalType   NVARCHAR(10)   NOT NULL,               -- User | Group (transitive membership from the people store)
    PrincipalName   NVARCHAR(400)  NULL,
    Role            NVARCHAR(10)   NOT NULL,               -- Viewer | Operator | Manager
    GrantedBy       NVARCHAR(320)  NULL,
    GrantedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtPackageRole_At DEFAULT SYSUTCDATETIME(),
    RequestId       UNIQUEIDENTIFIER NULL,
    CONSTRAINT PK_TgtPackageRole PRIMARY KEY (PackageId, PrincipalId),
    CONSTRAINT CK_TgtPackageRole_Role CHECK (Role IN ('Viewer', 'Operator', 'Manager'))
);
-- the second approvers PER PACKAGE (owner 2026-12-06: "the seconnd approver must be possible to define per package")
IF OBJECT_ID('eps.TgtPackageApprover') IS NULL
CREATE TABLE eps.TgtPackageApprover (
    PackageId       NVARCHAR(40)   NOT NULL,
    PrincipalId     UNIQUEIDENTIFIER NOT NULL,
    PrincipalType   NVARCHAR(10)   NOT NULL,
    PrincipalName   NVARCHAR(400)  NULL,
    AddedBy         NVARCHAR(320)  NULL,
    AddedAtUtc      DATETIME2      NOT NULL CONSTRAINT DF_TgtPackageApprover_At DEFAULT SYSUTCDATETIME(),
    RequestId       UNIQUEIDENTIFIER NULL,
    CONSTRAINT PK_TgtPackageApprover PRIMARY KEY (PackageId, PrincipalId)
);
-- the six reports + the coverage gap (phase 8): schedule per report, each run kept as a stored file (owner Q7: mail AND a file)
IF OBJECT_ID('eps.TgtReportSchedule') IS NULL
CREATE TABLE eps.TgtReportSchedule (
    Kind            NVARCHAR(40)   NOT NULL PRIMARY KEY,   -- CaInPilot | CaGuidanceGaps | CaWrongTargeting | CaBreakGlass | IntuneInPilot | IntuneUnassigned | CoverageGap
    Schedule        NVARCHAR(40)   NULL,                   -- daily HH:mm | weekly <day> HH:mm | monthly <d> HH:mm (ConvertFrom-EpsSchedule)
    Recipients      NVARCHAR(MAX)  NULL,                   -- JSON array
    Enabled         BIT            NOT NULL CONSTRAINT DF_TgtReportSchedule_On DEFAULT 0,
    LastRunUtc      DATETIME2      NULL,
    LastResult      NVARCHAR(400)  NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtReportSchedule_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.TgtReportFile') IS NULL
CREATE TABLE eps.TgtReportFile (
    FileId          BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Kind            NVARCHAR(40)   NOT NULL,
    RunId           UNIQUEIDENTIFIER NULL,
    FileName        NVARCHAR(200)  NOT NULL,
    Format          NVARCHAR(10)   NOT NULL,               -- csv | html
    RowsFlagged     INT            NULL,
    Content         NVARCHAR(MAX)  NULL,                   -- text (CSV / HTML) - personal data: filtered by the Viewer role on read (item 35 k)
    Html            NVARCHAR(MAX)  NULL,                   -- the mail body of the run (Content = the CSV)
    MailResult      NVARCHAR(400)  NULL,
    RequestedBy     NVARCHAR(320)  NULL,                   -- 'schedule' or the operator
    CreatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtReportFile_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtReportFile_Kind' AND object_id = OBJECT_ID('eps.TgtReportFile'))
CREATE INDEX IX_TgtReportFile_Kind ON eps.TgtReportFile (Kind, CreatedAtUtc);
-- ---- the WRITE side's working tables that have no CORE equivalent (folded in from EPS-TgtMembership.ps1 at the merge) ---
-- (the assignment mode lives in TgtGroupInstance.AssignmentMode; the attribute changes in TgtObjectChange)
-- item 40: what a run left unwritten per group (a kill switch or throttling) - resumed by the next run within the hour
IF OBJECT_ID('eps.TgtResume') IS NULL
CREATE TABLE eps.TgtResume (
    GroupObjectId   NVARCHAR(64)   NOT NULL PRIMARY KEY,
    RunId           UNIQUEIDENTIFIER NOT NULL,
    PackageId       NVARCHAR(40)   NULL,
    Mode            NVARCHAR(20)   NULL,
    AddsJson        NVARCHAR(MAX)  NOT NULL,
    RemovesJson     NVARCHAR(MAX)  NOT NULL,
    Reason          NVARCHAR(400)  NULL,
    CreatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtResume_At DEFAULT SYSUTCDATETIME()
);
-- the last plan per group (dry-run or live): the GUI's preview of what the engine would add / remove and why
IF OBJECT_ID('eps.TgtMembershipPlan') IS NULL
CREATE TABLE eps.TgtMembershipPlan (
    GroupObjectId   NVARCHAR(64)   NOT NULL PRIMARY KEY,
    RunId           UNIQUEIDENTIFIER NOT NULL,
    PlanJson        NVARCHAR(MAX)  NOT NULL,
    AtUtc           DATETIME2      NOT NULL CONSTRAINT DF_TgtMembershipPlan_At DEFAULT SYSUTCDATETIME()
);
-- item 41 (c): ONE adaptive Graph write budget shared by every lane
IF OBJECT_ID('eps.TgtThrottle') IS NULL
CREATE TABLE eps.TgtThrottle (
    Name            NVARCHAR(40)   NOT NULL PRIMARY KEY,   -- 'graph'
    Concurrency     INT            NOT NULL,
    ThrottledUntilUtc DATETIME2    NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtThrottle_At DEFAULT SYSUTCDATETIME()
);
-- item 35 (c, i): the transitive USER members of each group that holds a package role, as the engine last read them
IF OBJECT_ID('eps.TgtPrincipalGroup') IS NULL
CREATE TABLE eps.TgtPrincipalGroup (
    GroupId         UNIQUEIDENTIFIER NOT NULL,
    UserId          UNIQUEIDENTIFIER NOT NULL,
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtPrincipalGroup_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtPrincipalGroup PRIMARY KEY (GroupId, UserId)
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtPrincipalGroup_User' AND object_id = OBJECT_ID('eps.TgtPrincipalGroup'))
CREATE INDEX IX_TgtPrincipalGroup_User ON eps.TgtPrincipalGroup (UserId);
-- item 34: the per-change Intune write grant (never standing) for ONE eps.TgtSwitch row
IF OBJECT_ID('eps.TgtWriteGrant') IS NULL
CREATE TABLE eps.TgtWriteGrant (
    GrantId         UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    OperationId     BIGINT         NOT NULL,               -- eps.TgtSwitch.SwitchId
    RightName       NVARCHAR(80)   NOT NULL,
    GrantedBy       NVARCHAR(320)  NOT NULL,
    GrantedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtWriteGrant_At DEFAULT SYSUTCDATETIME(),
    ExpiresAtUtc    DATETIME2      NOT NULL,
    UsedAtUtc       DATETIME2      NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 49)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (49, '2.1.94');
GO
-- ==== v50 (2.1.96) review C M1: the AD user of a change is bound to its change record. Add-EpsWorkPackages writes the user's
-- on-premises SID on the change (ObjectSid) when it queues the package; the worker compares it when present and refuses a
-- package for another AD user. A change without it (queued before the upgrade) still runs; refusing a missing one comes in the
-- next release (reviewers + owner 2026-12-06). ADDITIVE: one NULL column.
IF COL_LENGTH('eps.TagChange', 'ObjectSid') IS NULL
ALTER TABLE eps.TagChange ADD ObjectSid NVARCHAR(200) NULL;
GO
-- 2.1.96 review A-M4 (agreed form): a request is BOUND to what it asks. The DATABASE computes a hash of Job + Mode + Scope at
-- insert (TR_JobRequest_Stamp, below) - never the writer; nobody may UPDATE those columns or the hash afterwards (DENY to
-- public; the trigger's own update runs under the table owner), and the engine recomputes the hash before it acts
-- (Test-EpsSignedRequest). The web role may not READ a request's token (sql/eps-grants.json "deny"). ADDITIVE: one NULL column.
IF COL_LENGTH('eps.JobRequest', 'RequestHash') IS NULL
ALTER TABLE eps.JobRequest ADD RequestHash CHAR(64) NULL;   -- SHA-256 as upper-case hex
GO
CREATE OR ALTER TRIGGER eps.TR_JobRequest_Stamp ON eps.JobRequest AFTER INSERT AS
BEGIN
    SET NOCOUNT ON;
    -- S1 (2.0.7): the times are the database's; A-M4 (2.1.96): the hash of what the request asks, the database's too.
    -- NCHAR(31) (unit separator) between the parts; a NULL Scope hashes as an empty one. UTF-16LE (NVARCHAR) bytes.
    UPDATE q SET RequestedAtUtc = SYSUTCDATETIME(),
                 SignedVerifiedAtUtc = CASE WHEN q.SignedToken IS NULL THEN NULL ELSE SYSUTCDATETIME() END,
                 RequestHash = CONVERT(CHAR(64), HASHBYTES('SHA2_256', CONCAT(CAST(q.Job AS NVARCHAR(MAX)), NCHAR(31), q.Mode, NCHAR(31), ISNULL(q.Scope, N''))), 2)
    FROM eps.JobRequest q JOIN inserted i ON i.RequestId = q.RequestId;
END
GO
DENY UPDATE (Job, Mode, Scope, RequestHash) ON eps.JobRequest TO public;
GO
-- A-M4: a closed request keeps no token (every closing path clears it from 2.1.96; this clears what older releases left)
UPDATE eps.JobRequest SET SignedToken = NULL WHERE SignedToken IS NOT NULL AND Status NOT IN (N'Pending', N'Dispatched', N'Running');
GO
-- 2.1.96 review A-M6: the group-member delta's batches keep a FIXED membership (the group ids in the batch's filter), so a
-- new group goes to the open batch and a removed one leaves a hole - the other batches keep their links
IF COL_LENGTH('eps.TgtDeltaLink', 'Members') IS NULL
ALTER TABLE eps.TgtDeltaLink ADD Members NVARCHAR(MAX) NULL;
GO
-- 2.1.96 review B-M6: the member search / trace finds a person or device by MemberId (TRY_CONVERT on the indexed column)
-- without scanning every group's members - the primary key leads with GroupObjectId, so MemberId gets its own index
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtMemberSnap_Member' AND object_id = OBJECT_ID('eps.TgtMemberSnap'))
CREATE NONCLUSTERED INDEX IX_TgtMemberSnap_Member ON eps.TgtMemberSnap (MemberId) INCLUDE (MemberType, DisplayName);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 50)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (50, '2.1.96');
GO
-- ==== v51 (2.1.99) WORKER-FAILED-CARD-1: an Admin marks a failed AD tag change as handled (a reason, audited
-- worker.package.handled, applied by the engine - eps_engine may UPDATE only these three columns). A handled package stays
-- Failed in the history and leaves the "failed" card, the Overview count and the Operations badge. ADDITIVE: three NULL
-- columns. (WORKER-REMOVE-1 needs no schema: the engine gets DELETE on eps.WorkerHeartbeat in sql/eps-grants.json.)
IF COL_LENGTH('eps.WorkPackage', 'HandledAtUtc') IS NULL
ALTER TABLE eps.WorkPackage ADD HandledAtUtc DATETIME2 NULL, HandledBy NVARCHAR(320) NULL, HandledReason NVARCHAR(1000) NULL;
-- ==== v51 (2.1.99) ADDITIVE: two new Pro tables and one new table, nothing existing changes.
-- PASSKEY-SCOPE-1 (owner 2026-12-07): who the passkey rollout counts. A persona row says in / out with the Admin's reason; a
-- persona without a row takes the default (IN: Internal_User, External_User, Internal_Admin, External_Admin,
-- Break_Glass_Account - every other persona OUT). A person row takes ONE person out of (or into) the rollout whatever the
-- persona says, with a reason. Written by the web app (an Admin, audited pro.passkey.scope / pro.passkey.person); the engine
-- reads them when it counts the day's progress.
IF OBJECT_ID('eps.ProPasskeyScope') IS NULL
CREATE TABLE eps.ProPasskeyScope (
    Persona       NVARCHAR(200)  NOT NULL PRIMARY KEY,
    InScope       BIT            NOT NULL,
    Reason        NVARCHAR(1000) NOT NULL,
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyScope_At DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('eps.ProPasskeyPerson') IS NULL
CREATE TABLE eps.ProPasskeyPerson (
    ObjectId      NVARCHAR(64)   NOT NULL PRIMARY KEY,
    Upn           NVARCHAR(320)  NULL,
    InScope       BIT            NOT NULL,               -- 1 = put in (an out-of-scope persona), 0 = taken out
    Active        BIT            NOT NULL CONSTRAINT DF_ProPasskeyPerson_Active DEFAULT 1,   -- 0 = the choice removed (the persona decides again); the web app never DELETEs
    Reason        NVARCHAR(1000) NOT NULL,
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyPerson_At DEFAULT SYSUTCDATETIME()
);
-- REPORT-MAIL-1 (owner 2026-12-07): "Mail this" - one row per subscription. Kind report = a grid's export (Source = its
-- export path, Filter = the saved view / filter) mailed as a summary + an .xlsx attachment; Kind alerts = the open alerts of
-- the kinds named (AlertKinds) at the level named (AlertLevel: critical | standard | everything), one mail per problem
-- (ALERT-MAIL-1 / ALERT-QUIET-1). Recipients: people with an Entra Policy Suite role - each gets only what HIS role may see.
-- Written by the engine from an Admin's signed request (report.mail.change / report.mail.delete); the hourly
-- TargetingReports job sends what is due and keeps the state (LastSentUtc, LastHash, State).
IF OBJECT_ID('eps.ReportMail') IS NULL
CREATE TABLE eps.ReportMail (
    Id            INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    Name          NVARCHAR(200)  NOT NULL,
    Kind          NVARCHAR(10)   NOT NULL,               -- report | alerts
    Source        NVARCHAR(200)  NULL,                   -- report: the grid's export path (/api/.../export)
    Filter        NVARCHAR(MAX)  NULL,                   -- report: the grid's query (JSON object of strings)
    Frequency     NVARCHAR(10)   NOT NULL,               -- daily | weekly | changes (alerts: changes)
    Recipients    NVARCHAR(MAX)  NOT NULL,               -- JSON array of UPNs (each with an Entra Policy Suite role)
    AlertKinds    NVARCHAR(400)  NULL,                   -- alerts: JSON array (runs, tamper, worker, ca, grant, outofstep)
    AlertLevel    NVARCHAR(12)   NULL,                   -- alerts: critical | standard | everything
    Enabled       BIT            NOT NULL CONSTRAINT DF_ReportMail_On DEFAULT 1,
    CreatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ReportMail_At DEFAULT SYSUTCDATETIME(),
    LastSentUtc   DATETIME2      NULL,
    LastCheckUtc  DATETIME2      NULL,
    LastHash      NVARCHAR(64)   NULL,                   -- report "when it changes": the rows' hash last mailed
    LastResult    NVARCHAR(1000) NULL,
    State         NVARCHAR(MAX)  NULL,                   -- alerts: the open problems mailed (JSON { alertId: { first, last } })
    CONSTRAINT CK_ReportMail_Kind CHECK (Kind IN ('report', 'alerts')),
    CONSTRAINT CK_ReportMail_Freq CHECK (Frequency IN ('daily', 'weekly', 'changes'))
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 51)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (51, '2.1.99');
GO
-- ==== v52 (2.1.101) OFFSWITCH-STORED-1: the engine stores the switched-off list for the web app in eps.UplinkState
-- 'offswitches' (the web reads that one row and never computes it) - the list is longer than 4,000 characters, so Value
-- becomes NVARCHAR(MAX). WIDENING ONLY: every stored value stays as it is.
IF COL_LENGTH('eps.UplinkState', 'Value') <> -1
ALTER TABLE eps.UplinkState ALTER COLUMN Value NVARCHAR(MAX) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 52)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (52, '2.1.101');

GO
-- ==== 2.1.104 part C, JOB-PROGRESS (framework 12.20, owner 2026-10-11 "i am blind regarding the phases (completion %)"):
-- the running job's phase record next to the watchdog's Progress - what it does now (Phase), how far (PhaseDone of
-- PhaseTotal, NULL = not known), since when that phase runs (PhaseSinceUtc) and when it was last written (PhaseAtUtc).
-- Written best-effort by Set-EpsRunPhase (EPS-Scheduler.ps1), at most every 15 s and on every phase change; never a failure
-- signal. ADD ONLY, NULL = no phase written (older image or a job that writes none). The engine role holds UPDATE on eps.Run.
IF COL_LENGTH('eps.Run', 'Phase') IS NULL ALTER TABLE eps.Run ADD Phase NVARCHAR(80) NULL;
IF COL_LENGTH('eps.Run', 'PhaseDone') IS NULL ALTER TABLE eps.Run ADD PhaseDone INT NULL;
IF COL_LENGTH('eps.Run', 'PhaseTotal') IS NULL ALTER TABLE eps.Run ADD PhaseTotal INT NULL;
IF COL_LENGTH('eps.Run', 'PhaseSinceUtc') IS NULL ALTER TABLE eps.Run ADD PhaseSinceUtc DATETIME2 NULL;
IF COL_LENGTH('eps.Run', 'PhaseAtUtc') IS NULL ALTER TABLE eps.Run ADD PhaseAtUtc DATETIME2 NULL;
GO
-- ==== 2.1.104 part C, ENV-REPORT-1 (framework 12.8, owner 2026-10-09; name "System Documentation" owner 2026-11-25): the
-- document the UPDATE job makes (Save-EpsSystemDocSnapshot, EPS-SystemDoc.ps1: GET / SELECT reads only) - the newest 5 kept;
-- the web app only SELECTs the newest (GET /api/systemdoc). No secret value is ever in it (Remove-EpsSystemDocSecret).
IF OBJECT_ID('eps.SystemDoc') IS NULL
CREATE TABLE eps.SystemDoc (
    Id             INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SystemDoc PRIMARY KEY,
    ReadAtUtc      DATETIME2      NOT NULL CONSTRAINT DF_SystemDoc_At DEFAULT SYSUTCDATETIME(),
    ProductVersion NVARCHAR(30)   NULL,
    DocJson        NVARCHAR(MAX)  NOT NULL,
    Html           NVARCHAR(MAX)  NOT NULL,
    UnreadJson     NVARCHAR(MAX)  NULL                    -- the parts the update job could not read (health only, never shown as a gap row)
);
GO
-- ==== 2.1.104 part C, CONFIG-1.1 (framework, operator 2026-10-06): the journal's commit id, the approver and the commit an
-- undo reverses. ADD ONLY, NULL = an older row / a writer that sets none. CommitId = the AUDIT-1 CorrelationId of the
-- configuration request, or the commit queue's commit id (eps.PendingChange.CommitId) - written by Get-EpsJournalSql.
IF COL_LENGTH('eps.ConfigChange', 'CommitId') IS NULL ALTER TABLE eps.ConfigChange ADD CommitId NVARCHAR(64) NULL;
IF COL_LENGTH('eps.ConfigChange', 'ApprovedBy') IS NULL ALTER TABLE eps.ConfigChange ADD ApprovedBy NVARCHAR(320) NULL;
IF COL_LENGTH('eps.ConfigChange', 'UndoOf') IS NULL ALTER TABLE eps.ConfigChange ADD UndoOf NVARCHAR(64) NULL;
-- CONFIG-1.3: a backup can be PINNED (kept past the retention, e.g. before a large change) - set by the engine from an
-- Admin's signed request (backup.pin); Remove-EpsExpiredBackups never removes a pinned set.
IF COL_LENGTH('eps.ConfigBackup', 'Pinned') IS NULL ALTER TABLE eps.ConfigBackup ADD Pinned BIT NOT NULL CONSTRAINT DF_ConfigBackup_Pinned DEFAULT 0;
IF COL_LENGTH('eps.CaBackup', 'Pinned') IS NULL ALTER TABLE eps.CaBackup ADD Pinned BIT NOT NULL CONSTRAINT DF_CaBackup_Pinned DEFAULT 0;
GO
-- ==== 2.1.139 SEC-DEVIATION-1: NOT USED ANY MORE - the feature is taken out (decision 343e8e43); the table stays, empty, because the schema only adds.
-- No role has a right on it. Was: 2.1.104 part C, SECRETS-WRITE (framework 12.25; BEHIND Security.SecretWrite.Enabled, default off): a secret value a
-- SuperAdmin set in the web app, SEALED for the update job's hand-over key (AES-256-GCM, the data key RSA-OAEP-256-wrapped
-- by the Key Vault key whose private half never leaves the vault) - never the value. The web app inserts (never deletes,
-- one row per setting) and reads the state; the update job opens it inside the vault, writes the secret, then DELETES the row (EPS-SecretHandover.ps1).
IF OBJECT_ID('eps.PendingSecret') IS NULL
CREATE TABLE eps.PendingSecret (
    PendingId      INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_PendingSecret PRIMARY KEY,
    SettingName    NVARCHAR(200)  NOT NULL,
    VaultItemName  NVARCHAR(127)  NOT NULL,   -- the Key Vault item it is stored as (a name, never a value)
    KeyVersion     NVARCHAR(64)   NOT NULL,
    WrappedKey     NVARCHAR(1024) NOT NULL,
    Nonce          NVARCHAR(32)   NOT NULL,
    Tag            NVARCHAR(32)   NOT NULL,
    Ciphertext     NVARCHAR(MAX)  NOT NULL,
    CreatedAtUtc   DATETIME2(0)   NOT NULL CONSTRAINT DF_PendingSecret_At DEFAULT SYSUTCDATETIME(),
    CreatedBy      NVARCHAR(320)  NOT NULL,
    Attempts       INT            NOT NULL CONSTRAINT DF_PendingSecret_Attempts DEFAULT (0),
    LastAttemptUtc DATETIME2(0)   NULL,
    FailureText    NVARCHAR(400)  NULL,
    CONSTRAINT UX_PendingSecret_Setting UNIQUE (SettingName)
);
GO
-- ==== v53 (2.1.104 part C): JOB-PROGRESS eps.Run Phase*, ENV-REPORT-1 eps.SystemDoc, CONFIG-1 journal ids + Pinned, SECRETS-WRITE eps.PendingSecret (all above, idempotent)
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 53)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (53, '2.1.104');
GO
-- ==== v54 (2.1.110 part A) HOME-CACHE-1 (owner 2026-12-09 "yes build the cache"): Home's numbers, computed by the ENGINE after
-- each run that can change them (Save-EpsHomeCache, EPS-WebApi.ps1) - one row per part (facts, overview, getstarted, attention,
-- license) with the time it was computed and the engine version that computed it. The web app only SELECTs it (GET /api/home);
-- a part with no row is unknown on the page, never 0. ADDITIVE: one new table, nothing existing changes.
IF OBJECT_ID('eps.HomeCache') IS NULL
CREATE TABLE eps.HomeCache (
    Part           NVARCHAR(40)   NOT NULL CONSTRAINT PK_HomeCache PRIMARY KEY,
    ValueJson      NVARCHAR(MAX)  NOT NULL,
    ComputedAtUtc  DATETIME2(0)   NOT NULL CONSTRAINT DF_HomeCache_At DEFAULT SYSUTCDATETIME(),
    ProductVersion NVARCHAR(30)   NULL
);
GO
-- ==== 2.1.110 part B, BG-FINDING-EXEMPT-1 (B) (owner 2026-12-09 "yes C": "SuperAdmin, a reason required, 90 days, audited";
-- "the finding comes back when the policy changes"): a SuperAdmin's accept of ONE break-glass finding - a RECORD, nothing in
-- the tenant changes. It holds only for the policy's body as it was (PolicyHash = the review hash then) and until ExpiresAtUtc;
-- the engine ends it (EndedAtUtc, EndedWhy) when the policy changed or the 90 days are over. The engine writes it (from the
-- signed request; Save-EpsCaFindingAccept / Update-EpsCaFindingAccepts); the web app only reads it. ADD ONLY: a new table.
IF OBJECT_ID('eps.CaFindingAccept') IS NULL
CREATE TABLE eps.CaFindingAccept (
    AcceptId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaFindingAccept PRIMARY KEY,
    PolicyId       UNIQUEIDENTIFIER NOT NULL,
    Kind           NVARCHAR(20)   NOT NULL,                -- the finding kind accepted (BreakGlass)
    DisplayName    NVARCHAR(400)  NULL,
    PolicyHash     NVARCHAR(64)   NOT NULL,                -- the policy's body hash when accepted (a change ends the accept)
    Reason         NVARCHAR(400)  NOT NULL,
    AcceptedBy     NVARCHAR(320)  NOT NULL,
    AcceptedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaFindingAccept_At DEFAULT SYSUTCDATETIME(),
    ExpiresAtUtc   DATETIME2      NOT NULL,                -- AcceptedAtUtc + 90 days
    EndedAtUtc     DATETIME2      NULL,
    EndedWhy       NVARCHAR(200)  NULL,
    CONSTRAINT CK_CaFindingAccept_Kind CHECK (Kind IN ('BreakGlass'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaFindingAccept_Policy' AND object_id = OBJECT_ID('eps.CaFindingAccept'))
CREATE INDEX IX_CaFindingAccept_Policy ON eps.CaFindingAccept (PolicyId, Kind, EndedAtUtc);
GO
-- ==== 2.1.110 part C, TGT-USED-IS-MANAGED-1 (owner 2026-12-09: "it is used so it should be managed"): a group in a targeting
-- prefix whose name does not parse, that a Conditional Access policy or an Intune assignment USES, is managed: AdoptedBy = 'use'
-- (taken in by its use, not by its name - the page says so). Set by the engine's targeting sync (Update-EpsTgtAdoptByUse).
-- ADD ONLY, NULL = taken in by its name (or unmanaged).
IF COL_LENGTH('eps.TgtGroupSnap', 'AdoptedBy') IS NULL ALTER TABLE eps.TgtGroupSnap ADD AdoptedBy NVARCHAR(10) NULL;
-- 2.1.146: the members compared with the expected people, person by person (Update-EpsTgtExpectedCounts): expected but not in the group,
-- and in the group but not expected; NULL = not known (never 0)
IF COL_LENGTH('eps.TgtGroupSnap', 'MissingCount') IS NULL ALTER TABLE eps.TgtGroupSnap ADD MissingCount INT NULL;
IF COL_LENGTH('eps.TgtGroupSnap', 'ExtraCount') IS NULL ALTER TABLE eps.TgtGroupSnap ADD ExtraCount INT NULL;
GO
-- ==== 2.1.110 part C, TGT-UNUSED-DELETE-1 (owner 2026-12-09: "multiselect delete group option if it is not used anymore"): each
-- group the engine deletes from "Not linked - can be deleted" is saved here FIRST (name, description, type, rule, member ids) -
-- Entra security groups have no recycle bin. "Restore ..." makes it again for 30 days (RestoredObjectId = the new group).
-- The engine writes; the web app only reads.
IF OBJECT_ID('eps.TgtDeletedGroup') IS NULL
CREATE TABLE eps.TgtDeletedGroup (
    DeletedId        INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_TgtDeletedGroup PRIMARY KEY,
    ObjectId         UNIQUEIDENTIFIER NOT NULL,          -- the deleted group's id
    DisplayName      NVARCHAR(256)  NOT NULL,
    Description      NVARCHAR(1024) NULL,
    GroupType        NVARCHAR(10)   NOT NULL,             -- Dynamic | Assigned
    PackageId        NVARCHAR(40)   NULL,
    GroupJson        NVARCHAR(MAX)  NOT NULL,             -- mailNickname, groupTypes, securityEnabled, mailEnabled, membershipRule, processing state
    MemberIds        NVARCHAR(MAX)  NOT NULL,             -- JSON array of the member object ids
    MemberCount      INT            NOT NULL,
    DeletedAtUtc     DATETIME2      NOT NULL CONSTRAINT DF_TgtDeletedGroup_At DEFAULT SYSUTCDATETIME(),
    DeletedBy        NVARCHAR(320)  NOT NULL,
    Reason           NVARCHAR(400)  NULL,
    RestoredAtUtc    DATETIME2      NULL,
    RestoredBy       NVARCHAR(320)  NULL,
    RestoredObjectId UNIQUEIDENTIFIER NULL,
    RestoreText      NVARCHAR(400)  NULL
);
GO
-- ==== 2.1.110 part C, NL-ID-1 (owner 2026-12-09 "can you fix it", eps-rule-0106 name-taken): the id of each service-tag named
-- location after Entra Policy Suite wrote or first matched it - the job matches by id first, then by name. Duplicates (other
-- locations of the same name) are listed for "Remove duplicate ..." (a SuperAdmin's click, the engine deletes, read back).
IF OBJECT_ID('eps.NamedLocationId') IS NULL
CREATE TABLE eps.NamedLocationId (
    Tag            NVARCHAR(200)  NOT NULL CONSTRAINT PK_NamedLocationId PRIMARY KEY,
    DisplayName    NVARCHAR(256)  NOT NULL,
    LocationId     NVARCHAR(64)   NOT NULL,
    HowMatched     NVARCHAR(40)   NULL,                   -- written | id | name | used by a policy | oldest
    DuplicatesJson NVARCHAR(MAX)  NULL,                   -- [{ id, displayName, createdDateTime, usedBy: [policy names] }]
    MatchedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_NamedLocationId_At DEFAULT SYSUTCDATETIME()
);
GO
-- ==== 2.1.110 (owner decision 6ac8f69b "A) Yes" - a read-only database performance view for support; Invardia's API security
-- review of 2d04d5c18): the Support app's database user never gets VIEW DATABASE (PERFORMANCE) STATE itself - cached plans and
-- Query Store can hold compiled parameter values (the licence pull token, a signed job token). It gets EXECUTE on THIS
-- procedure only (the support job grants it at troubleshoot / setup). EXECUTE AS OWNER (the eps.SupportJitSweep pattern): it
-- takes NO parameter and returns AGGREGATES only - the top waits, and per query_hash the execution count and the CPU /
-- duration / reads totals. No query text, no plan, no plan handle, no parameter value, nothing from Query Store.
CREATE OR ALTER PROCEDURE eps.SupportPerfStats
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    SELECT TOP (20) w.wait_type AS WaitType, w.waiting_tasks_count AS WaitingTasks, w.wait_time_ms AS WaitMs,
           w.max_wait_time_ms AS MaxWaitMs, w.signal_wait_time_ms AS SignalWaitMs
    FROM sys.dm_db_wait_stats w
    WHERE w.wait_time_ms > 0
    ORDER BY w.wait_time_ms DESC;
    SELECT TOP (25) CONVERT(VARCHAR(18), q.query_hash, 1) AS QueryHash, SUM(q.execution_count) AS Executions,
           SUM(q.total_worker_time) / 1000 AS CpuMs, SUM(q.total_elapsed_time) / 1000 AS DurationMs,
           SUM(q.total_logical_reads) AS LogicalReads, SUM(q.total_physical_reads) AS PhysicalReads,
           MAX(q.last_execution_time) AS LastExecution
    FROM sys.dm_exec_query_stats q
    GROUP BY q.query_hash
    ORDER BY SUM(q.total_worker_time) DESC;
END
GO
-- ==== v54 (2.1.110): eps.HomeCache (A), eps.CaFindingAccept (B), eps.TgtGroupSnap.AdoptedBy + eps.TgtDeletedGroup + eps.NamedLocationId (C), eps.SupportPerfStats (E) (all above, idempotent)
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 54)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (54, '2.1.110');
GO
-- ==== v55 (2.1.111 part G): GUARD-STRICT-WARN-1 - eps.Run.StrictNote: a run that the halved strict-mode limits WOULD have stopped
-- runs under the limits as set and says so here (the run page and Guards show it). Idempotent; other 2.1.111 parts may add to v55.
IF COL_LENGTH('eps.Run', 'StrictNote') IS NULL ALTER TABLE eps.Run ADD StrictNote NVARCHAR(1000) NULL;
GO
-- ==== v55 (2.1.111 part P) PERF-PREPARED-PAGES-1 (owner 2026-12-09 "eps is so SLOW everywhere" / "go"): the indexes the Runs and
-- Jobs pages sort and filter eps.Run by - internal holds ~30,000 runs and every read sorted or scanned all of them. ADD ONLY:
-- two indexes, nothing existing changes. IX_Run_Started: the Runs list, newest first (one page of 100, the count by job /
-- status). IX_Run_JobReal: each job's newest runs (the Jobs page's last real run, the runs that need attention) with the
-- columns their filter reads, so neither reads the wide rows of every run.
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Run_Started' AND object_id = OBJECT_ID('eps.Run'))
CREATE INDEX IX_Run_Started ON eps.Run (StartedAtUtc DESC) INCLUDE (Job, Status, Mode, AckedAtUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_Run_JobReal' AND object_id = OBJECT_ID('eps.Run'))
CREATE INDEX IX_Run_JobReal ON eps.Run (Job, StartedAtUtc DESC, RunId DESC) INCLUDE (Mode, Status, EndedAtUtc, AckedAtUtc, Scope);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 55)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (55, '2.1.111');
GO
-- ==== 2.1.115 SIGNED-EVIDENCE-1 (framework SECURITY-BASELINE-1 v2 point 2): a signed request stores an ID token or the
-- verified claims + hash, never a token the API accepts. ONCE (its own marker on the column, so no schema number is needed):
-- every SignedToken an older release stored is cleared. A request still waiting is then refused by the engine (ask again).
IF NOT EXISTS (SELECT 1 FROM sys.extended_properties WHERE class = 1 AND major_id = OBJECT_ID(N'eps.JobRequest') AND minor_id = COLUMNPROPERTY(OBJECT_ID(N'eps.JobRequest'), N'SignedToken', 'ColumnId') AND name = N'eps_signed_evidence')
BEGIN
    UPDATE eps.JobRequest SET SignedToken = NULL WHERE SignedToken IS NOT NULL;
    EXEC sys.sp_addextendedproperty @name = N'eps_signed_evidence', @value = N'2.1.115: ID token or claims + SHA-256',
        @level0type = N'SCHEMA', @level0name = N'eps', @level1type = N'TABLE', @level1name = N'JobRequest', @level2type = N'COLUMN', @level2name = N'SignedToken';
END
GO
-- ==== 2.1.116 SIGNED-EVIDENCE-1 (framework SECURITY-BASELINE-1 v3: one ID token per request): an ID token is the proof of
-- ONE change. eps.SignedTokenUse holds the SHA-256 of every ID token a request row carried (the UTF-16LE text, as HASHBYTES
-- reads NVARCHAR), its primary key the hash: the first change that carries a token claims it; a row of ANOTHER change
-- (another CorrelationId) carrying the same token is refused by the database at insert (TR_JobRequest_Stamp below, THROW
-- 51116 'EPS-PROOF-REPLAY') - atomic: the claim is read with UPDLOCK + HOLDLOCK and the primary key refuses a second insert.
-- The rows ONE change writes share its CorrelationId (a commit queuing user + device tagging, the engine running a Config
-- request), so they pass. The hash survives the token's purge; a claim older than 2 days is removed by the ENGINE once per run
-- (Clear-EpsOldTokenClaims, EPS-WebAuth.ps1 - the schema stays additive; the token expired long before - the web app takes
-- none with 5 minutes or less left). ADDITIVE: one new table; nothing existing changes.
-- 2.1.117 (review C H1): the hash is of the SIGNED PART only - the text before the token's last '.' (header.payload): the
-- signature's last base64url character has spare bits, so one signature has several spellings; the signed part has one.
-- The same expression in the trigger, the one-time claim below and the web app's check (EPS-WebApi.ps1).
IF OBJECT_ID('eps.SignedTokenUse') IS NULL
CREATE TABLE eps.SignedTokenUse (
    TokenHash       BINARY(32)       NOT NULL CONSTRAINT PK_SignedTokenUse PRIMARY KEY,   -- SHA-256 of the ID token
    CorrelationId   UNIQUEIDENTIFIER NULL,                                                 -- the change that claimed it
    FirstRequestId  UNIQUEIDENTIFIER NOT NULL,
    UsedAtUtc       DATETIME2        NOT NULL CONSTRAINT DF_SignedTokenUse_At DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignedTokenUse_At' AND object_id = OBJECT_ID('eps.SignedTokenUse'))
CREATE INDEX IX_SignedTokenUse_At ON eps.SignedTokenUse (UsedAtUtc);
GO
-- the ID tokens rows ALREADY hold (requests written by 2.1.115 still waiting) are claimed once, by their first row; rows of
-- older data that share a token keep it as they are (never a failed schema step) - only a NEW row with it is refused
INSERT INTO eps.SignedTokenUse (TokenHash, CorrelationId, FirstRequestId, UsedAtUtc)
SELECT x.H, x.CorrelationId, x.RequestId, x.RequestedAtUtc
FROM (SELECT CONVERT(BINARY(32), HASHBYTES('SHA2_256', LEFT(q.SignedToken, DATALENGTH(q.SignedToken) / 2 - CHARINDEX(N'.', REVERSE(q.SignedToken))))) AS H, q.CorrelationId, q.RequestId, q.RequestedAtUtc,
             ROW_NUMBER() OVER (PARTITION BY HASHBYTES('SHA2_256', LEFT(q.SignedToken, DATALENGTH(q.SignedToken) / 2 - CHARINDEX(N'.', REVERSE(q.SignedToken)))) ORDER BY q.RequestedAtUtc, q.RequestId) AS n
      FROM eps.JobRequest q WHERE q.SignedToken LIKE N'eyJ%') x
WHERE x.n = 1 AND NOT EXISTS (SELECT 1 FROM eps.SignedTokenUse u WHERE u.TokenHash = x.H);
GO
CREATE OR ALTER TRIGGER eps.TR_JobRequest_Stamp ON eps.JobRequest AFTER INSERT AS
BEGIN
    SET NOCOUNT ON;
    -- S1 (2.0.7): the times are the database's; A-M4 (2.1.96): the hash of what the request asks, the database's too.
    -- NCHAR(31) (unit separator) between the parts; a NULL Scope hashes as an empty one. UTF-16LE (NVARCHAR) bytes.
    UPDATE q SET RequestedAtUtc = SYSUTCDATETIME(),
                 SignedVerifiedAtUtc = CASE WHEN q.SignedToken IS NULL THEN NULL ELSE SYSUTCDATETIME() END,
                 RequestHash = CONVERT(CHAR(64), HASHBYTES('SHA2_256', CONCAT(CAST(q.Job AS NVARCHAR(MAX)), NCHAR(31), q.Mode, NCHAR(31), ISNULL(q.Scope, N''))), 2)
    FROM eps.JobRequest q JOIN inserted i ON i.RequestId = q.RequestId;
    -- 2.1.116 SECURITY-BASELINE-1 v3: one ID token per change (eps.SignedTokenUse above)
    IF EXISTS (SELECT 1 FROM inserted WHERE SignedToken LIKE N'eyJ%')
    BEGIN
        DECLARE @t TABLE (TokenHash BINARY(32) NOT NULL, CorrelationId UNIQUEIDENTIFIER NULL, RequestId UNIQUEIDENTIFIER NOT NULL);
        INSERT INTO @t (TokenHash, CorrelationId, RequestId)
        SELECT CONVERT(BINARY(32), HASHBYTES('SHA2_256', LEFT(i.SignedToken, DATALENGTH(i.SignedToken) / 2 - CHARINDEX(N'.', REVERSE(i.SignedToken))))), i.CorrelationId, i.RequestId FROM inserted i WHERE i.SignedToken LIKE N'eyJ%';
        IF EXISTS (SELECT 1 FROM @t t JOIN eps.SignedTokenUse u WITH (UPDLOCK, HOLDLOCK) ON u.TokenHash = t.TokenHash
                   WHERE u.CorrelationId IS NULL OR t.CorrelationId IS NULL OR u.CorrelationId <> t.CorrelationId)
           OR EXISTS (SELECT 1 FROM @t GROUP BY TokenHash HAVING COUNT(DISTINCT CorrelationId) > 1 OR (COUNT(*) > 1 AND COUNT(CorrelationId) < COUNT(*)))
            THROW 51116, N'EPS-PROOF-REPLAY: this sign-in proof was already used for another change', 1;
        INSERT INTO eps.SignedTokenUse (TokenHash, CorrelationId, FirstRequestId)
        SELECT x.TokenHash, x.CorrelationId, x.RequestId
        FROM (SELECT t.TokenHash, t.CorrelationId, t.RequestId, ROW_NUMBER() OVER (PARTITION BY t.TokenHash ORDER BY t.RequestId) AS n FROM @t t) x
        WHERE x.n = 1 AND NOT EXISTS (SELECT 1 FROM eps.SignedTokenUse u WITH (UPDLOCK, HOLDLOCK) WHERE u.TokenHash = x.TokenHash);
    END
END
GO
-- ==== 2.1.116 part dz (TARGETING-ADJUSTMENTS v5 items 18 and 3). ADD ONLY, idempotent, no schema number (other 2.1.116 parts may
-- number theirs): two read snapshots the TargetingSync job writes and the views read.
-- item 18: the Intune managed devices mapped to their Entra device by azureADDeviceId (= the Entra device's deviceId) - one row per
-- Intune record: a device enrolled again has several (Duplicate, the newest is Latest); a record with no Entra device or no id is
-- said (Status); a device without a primary user is Shared.
IF OBJECT_ID('eps.TgtDeviceMap') IS NULL
CREATE TABLE eps.TgtDeviceMap (
    IntuneDeviceId  NVARCHAR(64)   NOT NULL CONSTRAINT PK_TgtDeviceMap PRIMARY KEY,
    AzureAdDeviceId NVARCHAR(64)   NULL,
    EntraObjectId   UNIQUEIDENTIFIER NULL,                 -- the Entra device object (NULL = none has this deviceId)
    DeviceName      NVARCHAR(400)  NULL,
    PrimaryUserId   NVARCHAR(64)   NULL,
    PrimaryUserUpn  NVARCHAR(400)  NULL,
    Shared          BIT            NOT NULL CONSTRAINT DF_TgtDeviceMap_Shared DEFAULT 0,
    Duplicate       BIT            NOT NULL CONSTRAINT DF_TgtDeviceMap_Dup DEFAULT 0,
    Latest          BIT            NOT NULL CONSTRAINT DF_TgtDeviceMap_Latest DEFAULT 1,
    Status          NVARCHAR(20)   NOT NULL,               -- mapped | noentra | noid | entraduplicate
    LastSyncUtc     DATETIME2      NULL,
    SeenAtUtc       DATETIME2      NOT NULL CONSTRAINT DF_TgtDeviceMap_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtDeviceMap_Entra' AND object_id = OBJECT_ID('eps.TgtDeviceMap'))
CREATE INDEX IX_TgtDeviceMap_Entra ON eps.TgtDeviceMap (EntraObjectId);
-- item 3 (A): Entra's own answer for a SAMPLE of members of a Dynamic group where Entra Policy Suite's evaluation and the group differ
-- (beta groups/{id}/evaluateDynamicMembership, one member per call, throttled) - the latest check per group and member
IF OBJECT_ID('eps.TgtSpotCheck') IS NULL
CREATE TABLE eps.TgtSpotCheck (
    GroupObjectId   UNIQUEIDENTIFIER NOT NULL,
    MemberId        UNIQUEIDENTIFIER NOT NULL,
    MemberName      NVARCHAR(400)  NULL,
    EpsSays         BIT            NOT NULL,               -- Entra Policy Suite's evaluation: a member
    EntraSays       BIT            NULL,                   -- Entra's evaluateDynamicMembership answer (NULL = not answered)
    InGroup         BIT            NOT NULL,               -- a member of the group in the last read
    CheckedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_TgtSpotCheck_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_TgtSpotCheck PRIMARY KEY (GroupObjectId, MemberId)
);
GO
-- ==== 2.1.119 part b (framework MAIL-2 point 2, Invardia 2026-12-11). ADD ONLY, idempotent, no schema number (other 2.1.119
-- parts may number theirs): the per-recipient notification settings of Administration > Alerts & reports > Notifications -
-- one row per mail address: the page the mail's button opens (Audience), the mail types switched off (OffTypes, a JSON array)
-- and the lowest alert severity mailed (SeverityFloor). NO row = the mails exactly as before. Written by the engine from an
-- Admin's signed request (mail.pref.change); read by the senders at send time and by the web app's page.
IF OBJECT_ID('eps.MailRecipientPref') IS NULL
CREATE TABLE eps.MailRecipientPref (
    Recipient       NVARCHAR(320)  NOT NULL CONSTRAINT PK_MailRecipientPref PRIMARY KEY,   -- the mail address, lower case
    Audience        NVARCHAR(20)   NULL,                   -- NULL = the page the mail is about | soc | posture | manager
    OffTypes        NVARCHAR(400)  NULL,                   -- JSON array of the mail types switched off (NULL / [] = none)
    SeverityFloor   NVARCHAR(12)   NULL,                   -- NULL = every alert | warning | critical
    UpdatedBy       NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_MailRecipientPref_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_MailRecipientPref_Audience CHECK (Audience IS NULL OR Audience IN ('soc', 'posture', 'manager')),
    CONSTRAINT CK_MailRecipientPref_Floor CHECK (SeverityFloor IS NULL OR SeverityFloor IN ('warning', 'critical'))
);
GO
-- 2.1.119 part A: SECIMG-1 - each security image release keeps Invardia's imageLabel (the Microsoft image name + version; NULL when
-- Invardia sends none). Additive and nullable: an older engine leaves it NULL.
IF COL_LENGTH('eps.SecurityImageRelease', 'ImageLabel') IS NULL ALTER TABLE eps.SecurityImageRelease ADD ImageLabel NVARCHAR(200) NULL;
GO
-- ==== 2.1.118 part sr (framework PRIVATE-SUPPORT-READ-1 v2 point 10, owner decision 15f4b90b): the support-query job's own
-- install values, read from the install's OWN stored state - never from anything a job start could set. ONE row (Id = 1):
-- InstallId + ReaderClientId (the client id of id-eps-support-read) are written by the database setup job (caj-eps-dbinit,
-- from what the installer / the updater gave it); EnvironmentId by the support access job (caj-eps-support, from Invardia's
-- consent answer). Both run as id-eps-dbinit; NO product role holds a grant on this table (sql/eps-grants.json). The job reads
-- it only through the view epssupportread.v_support_query_install (sql/eps-supportread.sql). ADD ONLY, no schema number.
IF OBJECT_ID('eps.SupportQueryInstall') IS NULL
CREATE TABLE eps.SupportQueryInstall (
    Id              INT            NOT NULL CONSTRAINT PK_SupportQueryInstall PRIMARY KEY CONSTRAINT CK_SupportQueryInstall_One CHECK (Id = 1),
    InstallId       NVARCHAR(64)   NULL,
    EnvironmentId   NVARCHAR(36)   NULL,
    ReaderClientId  NVARCHAR(36)   NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_SupportQueryInstall_At DEFAULT SYSUTCDATETIME()
);
GO
-- ==== 2.1.120 part d (owner decision 1ae9f825, 2026-12-11: "PIM and EPS build a drain switch"). ADD ONLY, idempotent, no
-- schema number: the hybrid worker's DRAIN switch on its heartbeat row. The first four are written by the ENGINE from an
-- Admin's signed request (worker.drain; eps_engine may UPDATE only these four): DrainRequestedUtc NOT NULL = drain (the worker
-- takes no new work package - its claim refuses itself in SQL - and lets what it runs finish), DrainDeadlineUtc = the end of
-- the bounded wait, DrainChangedUtc / DrainChangedBy = the last drain or undrain. The last three are the WORKER's own report
-- (its heartbeat role): what it saw at its last check (active | draining), since when, and when it checked. NULL = a worker
-- that never reported a drain check (an older worker): its drain state is not read.
IF COL_LENGTH('eps.WorkerHeartbeat', 'DrainRequestedUtc') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD
    DrainRequestedUtc  DATETIME2     NULL,
    DrainDeadlineUtc   DATETIME2     NULL,
    DrainChangedUtc    DATETIME2     NULL,
    DrainChangedBy     NVARCHAR(320) NULL,
    DrainSeenState     NVARCHAR(12)  NULL,
    DrainSeenSinceUtc  DATETIME2     NULL,
    DrainSeenUtc       DATETIME2     NULL;
GO
-- 2.1.120 part d, fix round (framework HYBRID-WORKER-1 "drain", Invardia's ruling agreed with PIM). ADD ONLY, idempotent, no
-- schema number. Who asked (DrainSource admin | patch-flow), when the drain clears itself (DrainHoldUntilUtc), the last clear and
-- why (DrainClearedUtc / DrainClearedReason - kept visible), and the request the worker SAW at its last check
-- (DrainSeenRequestUtc: "drained" is acknowledged only when it equals the current DrainRequestedUtc - no clock compared).
IF COL_LENGTH('eps.WorkerHeartbeat', 'DrainSource') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD
    DrainSource         NVARCHAR(20)  NULL,
    DrainHoldUntilUtc   DATETIME2     NULL,
    DrainClearedUtc     DATETIME2     NULL,
    DrainClearedReason  NVARCHAR(400) NULL,
    DrainSeenRequestUtc DATETIME2     NULL;
GO
-- reviewer D (d): the drain state reads each worker's live claims and its newest finished package - seekable per worker
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_WorkPackage_ClaimedBy' AND object_id = OBJECT_ID('eps.WorkPackage'))
CREATE INDEX IX_WorkPackage_ClaimedBy ON eps.WorkPackage (ClaimedBy, Status, DoneAtUtc) INCLUDE (ClaimedAtUtc);
GO
-- 2.1.121 (Invardia 12.32 L1). ADD ONLY, idempotent, no schema number: the database user (USER_NAME() - the worker's own
-- managed identity, a contained user whose SID is its client id) that owns this heartbeat row. Set by SQL itself when the
-- worker's first heartbeat inserts the row (the DEFAULT - the worker's MERGE never names the column, and no role holds UPDATE
-- on it); a row from before 2.1.121 (NULL) learns it at its first eps.SetWorkerDrainFromWorker call [2.1.122: replaced - the
-- row is bound only by the worker's own heartbeat, eps.SetWorkerHeartbeatFromWorker, at the end of this file]. The procedure acts only
-- for the identity on the row. A worker removed on the Hybrid worker page (its row deleted) registers again at its next cycle.
IF COL_LENGTH('eps.WorkerHeartbeat', 'WorkerIdentity') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD WorkerIdentity NVARCHAR(128) NULL CONSTRAINT DF_WorkerHeartbeat_Identity DEFAULT (USER_NAME());
GO
-- The worker's OWN way to drain / clear (framework HYBRID-WORKER-1: the patch flow drains before it patches; every drain clears
-- itself). The worker role cannot write the drain-request columns (its UPDATE is column-level); it holds EXECUTE on this
-- procedure and nothing more on them. @Action drain: only when no drain is asked (an asked one is kept - the patch flow waits on
-- it), wait 1-240 min, hold 0-480 min after the wait. @Action clear: only the drain the caller SAW (@Expect = its
-- DrainRequestedUtc - a newer drain is never cleared) and, for @Source hold, only once DrainHoldUntilUtc has passed (SQL's own
-- clock). Every change is journaled (eps.ConfigChange) and audited (eps.AuditEvent worker.drain). Returns ONE row.
-- 2.1.121 (Invardia 12.32 L1 + L2): the procedure acts only for the identity on the row (WorkerIdentity = USER_NAME(); a row
-- from before 2.1.121 learns it here, at its first call) - another identity is refused. Every call that changes nothing
-- (refused / unknown / already / nothing) is audited too: worker.drain, Outcome refused, the result in OutcomeText.
CREATE OR ALTER PROCEDURE eps.SetWorkerDrainFromWorker
    @WorkerName NVARCHAR(100), @Action NVARCHAR(10), @Source NVARCHAR(20), @WaitMinutes INT = 15, @HoldMinutes INT = 60,
    @Expect DATETIME2 = NULL, @Reason NVARCHAR(400) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @now DATETIME2 = SYSUTCDATETIME(), @actor NVARCHAR(320) = N'worker:' + ISNULL(@WorkerName, N''), @n INT = 0,
            @req DATETIME2, @dl DATETIME2, @hold DATETIME2, @src NVARCHAR(20), @result NVARCHAR(20), @before NVARCHAR(400), @after NVARCHAR(400),
            @me NVARCHAR(128) = USER_NAME(), @bound NVARCHAR(128), @why NVARCHAR(400), @cid UNIQUEIDENTIFIER = NEWID();
    IF @Action IS NULL OR @Source IS NULL OR @Action NOT IN (N'drain', N'clear') OR @Source NOT IN (N'patch-flow', N'restart', N'hold')
       OR (@Action = N'drain' AND (@Source <> N'patch-flow' OR @WaitMinutes IS NULL OR @HoldMinutes IS NULL OR @WaitMinutes NOT BETWEEN 1 AND 240 OR @HoldMinutes NOT BETWEEN 0 AND 480))
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText)
        VALUES (N'worker.drain', @actor, N'job', N'HybridWorker|' + ISNULL(@WorkerName, N''), LEFT(@Reason, 1000), N'refused',
                CONCAT(N'refused: ', LEFT(ISNULL(@Action, N''), 10), N' / ', LEFT(ISNULL(@Source, N''), 20), N' is not a drain the worker may ask (wait 1-240, hold 0-480 minutes)'));
        SELECT N'refused' AS Result, CAST(NULL AS DATETIME2) AS DrainRequestedUtc, CAST(NULL AS DATETIME2) AS DrainDeadlineUtc, CAST(NULL AS DATETIME2) AS DrainHoldUntilUtc; RETURN;
    END
    BEGIN TRAN;
    SELECT @req = DrainRequestedUtc, @dl = DrainDeadlineUtc, @hold = DrainHoldUntilUtc, @src = DrainSource, @bound = WorkerIdentity FROM eps.WorkerHeartbeat WITH (UPDLOCK, HOLDLOCK) WHERE WorkerName = @WorkerName;
    IF @@ROWCOUNT = 0
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText)
        VALUES (N'worker.drain', @actor, N'job', N'HybridWorker|' + ISNULL(@WorkerName, N''), LEFT(@Reason, 1000), N'refused', N'unknown: no worker of that name has reported');
        COMMIT; SELECT N'unknown' AS Result, CAST(NULL AS DATETIME2) AS DrainRequestedUtc, CAST(NULL AS DATETIME2) AS DrainDeadlineUtc, CAST(NULL AS DATETIME2) AS DrainHoldUntilUtc; RETURN;
    END
    -- 2.1.122: a row is bound by the worker's own heartbeat (eps.SetWorkerHeartbeatFromWorker) - never by the first caller here;
    -- a row with no identity yet is refused until its worker's next heartbeat binds it
    IF @me IS NULL OR @bound IS NULL OR @bound <> @me
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText)
        VALUES (N'worker.drain', @actor, N'job', N'HybridWorker|' + @WorkerName, LEFT(@Reason, 1000), N'refused',
                CASE WHEN @bound IS NULL THEN CONCAT(N'refused: worker ', @WorkerName, N' has no bound identity yet (its next heartbeat binds it)')
                     ELSE CONCAT(N'refused: the caller (database user ', ISNULL(@me, N'?'), N') is not the identity of worker ', @WorkerName) END);
        COMMIT; SELECT N'refused' AS Result, CAST(NULL AS DATETIME2) AS DrainRequestedUtc, CAST(NULL AS DATETIME2) AS DrainDeadlineUtc, CAST(NULL AS DATETIME2) AS DrainHoldUntilUtc; RETURN;
    END
    SET @before = CONCAT(N'{"drain":', CASE WHEN @req IS NULL THEN N'false' ELSE N'true' END, N',"source":"', ISNULL(@src, N''), N'","requestedUtc":"', ISNULL(CONVERT(NVARCHAR(30), @req, 126), N''), N'"}');
    IF @Action = N'drain'
    BEGIN
        IF @req IS NOT NULL SET @result = N'already'
        ELSE
        BEGIN
            SELECT @req = @now, @dl = DATEADD(MINUTE, @WaitMinutes, @now), @hold = DATEADD(MINUTE, @WaitMinutes + @HoldMinutes, @now), @src = N'patch-flow';
            UPDATE eps.WorkerHeartbeat SET DrainRequestedUtc = @req, DrainDeadlineUtc = @dl, DrainHoldUntilUtc = @hold, DrainSource = @src, DrainChangedUtc = @now, DrainChangedBy = @actor WHERE WorkerName = @WorkerName AND DrainRequestedUtc IS NULL;
            SET @n = @@ROWCOUNT; SET @result = CASE WHEN @n = 1 THEN N'drain' ELSE N'already' END;
        END
    END
    ELSE
    BEGIN
        IF @req IS NULL OR @Expect IS NULL OR @req <> @Expect OR (@Source = N'hold' AND (@hold IS NULL OR @hold > @now)) SET @result = N'nothing'
        ELSE
        BEGIN
            UPDATE eps.WorkerHeartbeat SET DrainRequestedUtc = NULL, DrainDeadlineUtc = NULL, DrainHoldUntilUtc = NULL, DrainSource = NULL, DrainChangedUtc = @now, DrainChangedBy = @actor,
                DrainClearedUtc = @now, DrainClearedReason = LEFT(ISNULL(@Reason, @Source), 400) WHERE WorkerName = @WorkerName AND DrainRequestedUtc = @Expect;
            SET @n = @@ROWCOUNT; SET @result = CASE WHEN @n = 1 THEN N'cleared' ELSE N'nothing' END;
            IF @n = 1 SELECT @req = NULL, @dl = NULL, @hold = NULL;
        END
    END
    IF @n = 1
    BEGIN
        SET @after = CONCAT(N'{"drain":', CASE WHEN @Action = N'drain' THEN N'true' ELSE N'false' END, N',"source":"', @Source, N'","by":"worker","deadlineUtc":"', ISNULL(CONVERT(NVARCHAR(30), @dl, 126), N''), N'"}');
        INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (@actor, N'HybridWorker', @WorkerName, N'Update', @before, @after, @Source, CONVERT(NVARCHAR(64), @cid));
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, BeforeJson, AfterJson, CorrelationId)
        VALUES (N'worker.drain', @actor, N'job', N'HybridWorker|' + @WorkerName, LEFT(@Reason, 1000), N'ok',
                CASE WHEN @Action = N'drain' THEN N'drained by the patch flow on the worker server' ELSE CONCAT(N'drain cleared by itself (', @Source, N')') END, @before, @after, @cid);
    END
    ELSE
    BEGIN
        SET @why = CASE WHEN @result = N'already' THEN N'already: a drain is asked already - it is kept'
                        ELSE CONCAT(N'nothing: no drain to clear for ', @Source, N' (none asked, a newer one, or its hold has not ended)') END;
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, BeforeJson)
        VALUES (N'worker.drain', @actor, N'job', N'HybridWorker|' + @WorkerName, LEFT(@Reason, 1000), N'refused', @why, @before);
    END
    COMMIT;
    SELECT @result AS Result, @req AS DrainRequestedUtc, @dl AS DrainDeadlineUtc, @hold AS DrainHoldUntilUtc;
END
GO
-- ==== 2.1.121 (framework SUPPORT-CHANGE-SIGNED-1, owner decision 500b88c4 A): the ONE-USE journal of the Invardia Support app's
-- signed change requests. The ENGINE records each request's requestId AND nonce once, IN THE SAME TRANSACTION as the change's
-- own writes (point 6 d: the setting write, the fix's work package / job request, the closed support event) - both commit or
-- neither does: an apply that fails leaves no row (the request is not spent). The engine's gate only READS this table (a seen
-- request refused early); a second row with either key (a copied request row, an old envelope in a new row, a concurrent apply
-- hitting the primary key / unique nonce) is refused as a replay and the whole transaction rolls back. Kept at least 24 h past
-- the request's expiresAt (the engine deletes rows 48 h past it). Only eps_engine holds a grant (SELECT, INSERT, DELETE).
-- ADD ONLY, idempotent, no schema number.
IF OBJECT_ID('eps.SupportChangeUse') IS NULL
CREATE TABLE eps.SupportChangeUse (
    RequestId       UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_SupportChangeUse PRIMARY KEY,
    Nonce           CHAR(32)         NOT NULL CONSTRAINT UQ_SupportChangeUse_Nonce UNIQUE,
    ExpiresAtUtc    DATETIME2        NOT NULL,
    JobRequestId    UNIQUEIDENTIFIER NULL,
    UsedAtUtc       DATETIME2        NOT NULL CONSTRAINT DF_SupportChangeUse_At DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SupportChangeUse_Expires' AND object_id = OBJECT_ID('eps.SupportChangeUse'))
CREATE INDEX IX_SupportChangeUse_Expires ON eps.SupportChangeUse (ExpiresAtUtc);
GO
-- ==== 2.1.121 (Invardia ruling on SUPPORT-CHANGE-SIGNED-1: a support-session close is FINAL per sessionId): each support event
-- keeps the sessionId Invardia named for it (the heartbeat answer's support / supportConsent sessionId). A sessionId with a
-- closed row is never opened again - only a NEW sessionId opens a session. ADD ONLY, nullable, idempotent, no schema number.
IF COL_LENGTH('eps.SupportEvent', 'SessionId') IS NULL ALTER TABLE eps.SupportEvent ADD SessionId NVARCHAR(36) NULL;
GO
-- ==== 2.1.121 (SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90)): the hybrid worker's own metadata-service block, as its hourly
-- update (as SYSTEM, the worker's heartbeat role) applied and read it back on its last run: MetadataBlock applied | missing |
-- failed (NULL = not reported: a worker older than 2.1.121, or an Azure Arc server where the rule is not used - the reason
-- says which), MetadataBlockReason = why, MetadataBlockAtUtc = when. ADD ONLY, nullable, idempotent, no schema number.
IF COL_LENGTH('eps.WorkerHeartbeat', 'MetadataBlock') IS NULL
ALTER TABLE eps.WorkerHeartbeat ADD
    MetadataBlock        NVARCHAR(10)  NULL,
    MetadataBlockReason  NVARCHAR(400) NULL,
    MetadataBlockAtUtc   DATETIME2     NULL;
GO
-- 2.1.121 (security review L4): the worker writes ITS OWN row's metadata-service block state only through this procedure, bound
-- like eps.SetWorkerDrainFromWorker: WorkerIdentity = USER_NAME() (a row from before 2.1.121, NULL, learns it at its first
-- call); another identity is refused and audited (worker.metadatablock). The worker role holds EXECUTE on it and no UPDATE on
-- the three MetadataBlock columns. @State applied | missing | failed, or NULL (not used here: an Azure Arc server). The time is
-- SQL's own clock. Returns ONE row: Result = set | unknown | refused.
CREATE OR ALTER PROCEDURE eps.SetWorkerMetadataBlockFromWorker
    @WorkerName NVARCHAR(100), @State NVARCHAR(10) = NULL, @Reason NVARCHAR(400) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @me NVARCHAR(128) = USER_NAME(), @bound NVARCHAR(128), @actor NVARCHAR(320) = N'worker:' + ISNULL(@WorkerName, N'');
    IF @WorkerName IS NULL OR (@State IS NOT NULL AND @State NOT IN (N'applied', N'missing', N'failed'))
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
        VALUES (N'worker.metadatablock', @actor, N'job', N'HybridWorker|' + ISNULL(@WorkerName, N''), N'refused',
                CONCAT(N'refused: ''', LEFT(ISNULL(@State, N''), 10), N''' is not a metadata-service block state (applied, missing, failed)'));
        SELECT N'refused' AS Result; RETURN;
    END
    BEGIN TRAN;
    SELECT @bound = WorkerIdentity FROM eps.WorkerHeartbeat WITH (UPDLOCK, HOLDLOCK) WHERE WorkerName = @WorkerName;
    IF @@ROWCOUNT = 0
    BEGIN
        COMMIT; SELECT N'unknown' AS Result; RETURN;
    END
    -- 2.1.122: bound by the worker's own heartbeat only; a row with no identity yet is refused (no learn-on-first-call)
    IF @me IS NULL OR @bound IS NULL OR @bound <> @me
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
        VALUES (N'worker.metadatablock', @actor, N'job', N'HybridWorker|' + @WorkerName, N'refused',
                CASE WHEN @bound IS NULL THEN CONCAT(N'refused: worker ', @WorkerName, N' has no bound identity yet (its next heartbeat binds it)')
                     ELSE CONCAT(N'refused: the caller (database user ', ISNULL(@me, N'?'), N') is not the identity of worker ', @WorkerName) END);
        COMMIT; SELECT N'refused' AS Result; RETURN;
    END
    UPDATE eps.WorkerHeartbeat SET MetadataBlock = @State, MetadataBlockReason = LEFT(@Reason, 400), MetadataBlockAtUtc = SYSUTCDATETIME()
    WHERE WorkerName = @WorkerName AND WorkerIdentity = @me;
    COMMIT;
    SELECT N'set' AS Result;
END
GO
-- 2.1.122 (Invardia 12.32 L1 follow-up): the worker's heartbeat goes through this procedure only - the worker role holds no
-- INSERT on eps.WorkerHeartbeat and no UPDATE on the heartbeat's own columns. The row is bound to the caller's database user
-- (USER_NAME(), SQL's own value - never one the worker sends): a new row is inserted WITH WorkerIdentity = USER_NAME() (and no
-- drain or metadata-block values: those come only through eps.SetWorkerDrainFromWorker / eps.SetWorkerMetadataBlockFromWorker);
-- a row from before 2.1.121 (NULL) is bound here, by its worker's own heartbeat, once (audited worker.heartbeat); a row bound to
-- another identity is refused and audited - its values unchanged. Returns ONE row: Result = inserted | updated | bound | refused.
CREATE OR ALTER PROCEDURE eps.SetWorkerHeartbeatFromWorker
    @WorkerName NVARCHAR(100), @Machine NVARCHAR(256) = NULL, @RunAs NVARCHAR(256) = NULL, @Version NVARCHAR(40) = NULL,
    @LastSeenUtc DATETIME2, @LastResult NVARCHAR(1000) = NULL, @AdDomain NVARCHAR(256) = NULL, @AdServer NVARCHAR(256) = NULL,
    @Environment NVARCHAR(50) = NULL, @HostType NVARCHAR(20) = NULL, @TaskState NVARCHAR(20) = NULL, @TaskEnabled BIT = NULL,
    @TaskLastRunUtc DATETIME2 = NULL, @TaskLastResult NVARCHAR(40) = NULL, @TaskNextRunUtc DATETIME2 = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @me NVARCHAR(128) = USER_NAME(), @bound NVARCHAR(128), @result NVARCHAR(20), @actor NVARCHAR(320) = N'worker:' + ISNULL(@WorkerName, N'');
    IF @WorkerName IS NULL OR LTRIM(RTRIM(@WorkerName)) = N'' OR @LastSeenUtc IS NULL OR @me IS NULL
    BEGIN
        SELECT N'refused' AS Result; RETURN;
    END
    BEGIN TRAN;
    SELECT @bound = WorkerIdentity FROM eps.WorkerHeartbeat WITH (UPDLOCK, HOLDLOCK) WHERE WorkerName = @WorkerName;
    IF @@ROWCOUNT = 0
    BEGIN
        INSERT INTO eps.WorkerHeartbeat (WorkerName, Machine, RunAs, Version, LastSeenUtc, LastResult, AdDomain, AdServer, Environment, HostType,
                                         TaskState, TaskEnabled, TaskLastRunUtc, TaskLastResult, TaskNextRunUtc, WorkerIdentity)
        VALUES (@WorkerName, @Machine, @RunAs, @Version, @LastSeenUtc, @LastResult, @AdDomain, @AdServer, @Environment, @HostType,
                @TaskState, @TaskEnabled, @TaskLastRunUtc, @TaskLastResult, @TaskNextRunUtc, @me);
        SET @result = N'inserted';
    END
    ELSE IF @bound IS NULL OR @bound = @me
    BEGIN
        UPDATE eps.WorkerHeartbeat SET Machine = @Machine, RunAs = @RunAs, Version = @Version, LastSeenUtc = @LastSeenUtc, LastResult = @LastResult,
            AdDomain = @AdDomain, AdServer = @AdServer, Environment = @Environment, HostType = @HostType, TaskState = @TaskState, TaskEnabled = @TaskEnabled,
            TaskLastRunUtc = @TaskLastRunUtc, TaskLastResult = @TaskLastResult, TaskNextRunUtc = @TaskNextRunUtc, WorkerIdentity = @me
        WHERE WorkerName = @WorkerName AND (WorkerIdentity IS NULL OR WorkerIdentity = @me);
        SET @result = CASE WHEN @bound IS NULL THEN N'bound' ELSE N'updated' END;
        IF @bound IS NULL
            INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
            VALUES (N'worker.heartbeat', @actor, N'job', N'HybridWorker|' + @WorkerName, N'ok',
                    CONCAT(N'bound to the worker''s own database user ', @me, N' by its heartbeat (a row from before 2.1.121)'));
    END
    ELSE
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
        VALUES (N'worker.heartbeat', @actor, N'job', N'HybridWorker|' + @WorkerName, N'refused',
                CONCAT(N'refused: the caller (database user ', @me, N') is not the identity of worker ', @WorkerName));
        SET @result = N'refused';
    END
    COMMIT;
    SELECT @result AS Result;
END
GO
-- ==== 2.1.122 (SUPPORT-CHANGE-SIGNED-1, a close is final): who closed a support event. 'support-app' = the Invardia Support
-- app's close (Invoke-EpsSupportSessionClose) - after it, a heartbeat "open" that names no sessionId is ignored until an answer
-- names a NEW sessionId (also when the closed session had no sessionId). NULL = closed by Invardia's answer. ADD ONLY, nullable,
-- idempotent, no schema number.
IF COL_LENGTH('eps.SupportEvent', 'ClosedBy') IS NULL ALTER TABLE eps.SupportEvent ADD ClosedBy NVARCHAR(20) NULL;
GO
-- 2.1.122 (SUPPORT-CHANGE-SIGNED-1 point 5 at the door): the web app's READ-ONLY one-use pre-check. The web role holds EXECUTE on
-- this procedure and nothing on eps.SupportChangeUse: it answers only how many journal rows carry this requestId or nonce (0 =
-- free). The one use itself is written by the engine with the apply.
CREATE OR ALTER PROCEDURE eps.GetSupportChangeUsed
    @RequestId UNIQUEIDENTIFIER, @Nonce CHAR(32)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT COUNT(*) AS Used FROM eps.SupportChangeUse WHERE RequestId = @RequestId OR Nonce = @Nonce;
END
GO
-- 2.1.122 (item 11 of the 2.1.121 reviews): the worker's last direct writes on eps.WorkerHeartbeat move into procedures bound to
-- its OWN row (WorkerIdentity = USER_NAME()); the worker role then holds SELECT and EXECUTE only on the table's side - it can no
-- longer change another worker's columns. A row bound to another identity (or not bound yet) is never changed.
-- (a) the drain check it SAW (SQL's own clock; the request it saw) -> its DrainSeenState, or no row
CREATE OR ALTER PROCEDURE eps.SetWorkerDrainSeenFromWorker
    @WorkerName NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    UPDATE eps.WorkerHeartbeat SET
        DrainSeenSinceUtc = CASE WHEN DrainSeenSinceUtc IS NULL OR ISNULL(DrainSeenState, N'') <> CASE WHEN DrainRequestedUtc IS NULL THEN N'active' ELSE N'draining' END THEN SYSUTCDATETIME() ELSE DrainSeenSinceUtc END,
        DrainSeenState = CASE WHEN DrainRequestedUtc IS NULL THEN N'active' ELSE N'draining' END,
        DrainSeenUtc = SYSUTCDATETIME(),
        DrainSeenRequestUtc = DrainRequestedUtc
    OUTPUT INSERTED.DrainSeenState
    WHERE WorkerName = @WorkerName AND WorkerIdentity = USER_NAME();
END
GO
-- (b) the daily update's outcome (Write-EpsWorkerUpdateBeat) -> Result set | unknown | refused (refused audited)
CREATE OR ALTER PROCEDURE eps.SetWorkerUpdateResultFromWorker
    @WorkerName NVARCHAR(100), @Result NVARCHAR(1000), @AtUtc DATETIME2
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @me NVARCHAR(128) = USER_NAME(), @bound NVARCHAR(128), @found INT;
    SELECT @bound = WorkerIdentity FROM eps.WorkerHeartbeat WHERE WorkerName = @WorkerName;
    SET @found = @@ROWCOUNT;
    IF @found = 0 BEGIN SELECT N'unknown' AS Result; RETURN; END
    IF @me IS NULL OR @bound IS NULL OR @bound <> @me
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
        VALUES (N'worker.heartbeat', N'worker:' + @WorkerName, N'job', N'HybridWorker|' + @WorkerName, N'refused',
                CONCAT(N'refused: the update result of worker ', @WorkerName, N' from database user ', ISNULL(@me, N'?'), N' - not its identity'));
        SELECT N'refused' AS Result; RETURN;
    END
    UPDATE eps.WorkerHeartbeat SET UpdateResult = @Result, UpdateAtUtc = @AtUtc WHERE WorkerName = @WorkerName AND WorkerIdentity = @me;
    SELECT N'set' AS Result;
END
GO
-- (c) the hourly update task stopped a hung worker task (Update-EpsHybridWorker.ps1) -> Result set | unknown | refused (refused audited)
CREATE OR ALTER PROCEDURE eps.SetWorkerTaskStoppedFromWorker
    @WorkerName NVARCHAR(100), @Result NVARCHAR(1000)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @me NVARCHAR(128) = USER_NAME(), @bound NVARCHAR(128), @found INT;
    SELECT @bound = WorkerIdentity FROM eps.WorkerHeartbeat WHERE WorkerName = @WorkerName;
    SET @found = @@ROWCOUNT;
    IF @found = 0 BEGIN SELECT N'unknown' AS Result; RETURN; END
    IF @me IS NULL OR @bound IS NULL OR @bound <> @me
    BEGIN
        INSERT INTO eps.AuditEvent (Action, Actor, ActorSource, Target, Outcome, OutcomeText)
        VALUES (N'worker.heartbeat', N'worker:' + @WorkerName, N'job', N'HybridWorker|' + @WorkerName, N'refused',
                CONCAT(N'refused: a task stop of worker ', @WorkerName, N' from database user ', ISNULL(@me, N'?'), N' - not its identity'));
        SELECT N'refused' AS Result; RETURN;
    END
    UPDATE eps.WorkerHeartbeat SET LastResult = @Result, TaskState = N'Stopped' WHERE WorkerName = @WorkerName AND WorkerIdentity = @me;
    SELECT N'set' AS Result;
END
GO
-- 2.1.123 (PRIVATE-SUPPORT-READ-1 v4 point 6: "the product shows it to the customer in its own portal, so the customer sees every
-- support read"): the web app's READ-ONLY view of the support-query journal. The web role holds EXECUTE on this procedure and
-- NOTHING on the journal tables (the shared helper's rule: no permission of any kind on eps.SupportQueryAudit /
-- eps.SupportQueryNonce) nor on schema epssupportread (its read-back allows the read identity only). It returns the rows of the
-- helper's customer-facing audit view epssupportread.SupportQueryAuditVisible - ONLY the rows the read identity committed, so a
-- row anyone else appended never shows - newest first, at most @Top (1-500). Metadata only: who started it, the query, ticket,
-- reason, consent level, rows, bytes, the result's hash (never a row of the result), outcome, when. EXECUTE AS OWNER: the view's
-- ledger filter reads sys.database_ledger_transactions, which needs the owner's VIEW LEDGER CONTENT. No journal deployed yet =
-- no rows (the same columns).
CREATE OR ALTER PROCEDURE eps.GetSupportQueryJournal
    @Top INT = 200
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    IF @Top IS NULL OR @Top < 1 SET @Top = 1;
    IF @Top > 500 SET @Top = 500;
    IF OBJECT_ID(N'[epssupportread].[SupportQueryAuditVisible]', N'V') IS NULL
        SELECT CAST(NULL AS BIGINT) AS AuditId, CAST(NULL AS DATETIME2(3)) AS AtUtc, CAST(NULL AS UNIQUEIDENTIFIER) AS RequestId,
               CAST(NULL AS VARCHAR(8)) AS Phase, CAST(NULL AS NVARCHAR(128)) AS QueryName, CAST(NULL AS NVARCHAR(64)) AS Ticket,
               CAST(NULL AS NVARCHAR(200)) AS Reason, CAST(NULL AS VARCHAR(16)) AS ConsentLevel, CAST(NULL AS BIGINT) AS RowsRead,
               CAST(NULL AS BIGINT) AS Bytes, CAST(NULL AS CHAR(64)) AS ResultHash, CAST(NULL AS VARCHAR(32)) AS Outcome,
               CAST(NULL AS NVARCHAR(64)) AS StartedBy
        WHERE 1 = 0;
    ELSE
        EXEC sys.sp_executesql N'SELECT TOP (@n) AuditId, AtUtc, RequestId, Phase, QueryName, Ticket, Reason, ConsentLevel, RowsRead, Bytes, ResultHash, Outcome, StartedBy FROM [epssupportread].[SupportQueryAuditVisible] ORDER BY AuditId DESC;', N'@n INT', @n = @Top;
END
GO
-- ==== v56 (2.1.135) CA-EXCEPTION-1 (owner 2026-12-14, decision cfce25ca A: "both in 2.1.135"; DESIGN §15.7 b): "Exclude a user
-- from all policies until a date" - ONE user at a time, an end date and a reason. EPS adds the user to the per-policy exclude
-- groups (the assigned Entra-CA-...-Excluded groups the policies already exclude) - no policy body is changed - and takes the
-- user out again at the end date (the engine) or when a person ends it early. eps.CaException = one exception;
-- eps.CaExceptionGroup = each exclude group it touched: AddedByEps = 1 when EPS added the user (taken out at the end), 0 when
-- the user was a member already (left as it is). The engine writes both (from the signed request, and at the end date); the
-- web app only reads them. ADD ONLY: two new tables.
IF OBJECT_ID('eps.CaException') IS NULL
CREATE TABLE eps.CaException (
    ExceptionId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaException PRIMARY KEY,
    UserId            UNIQUEIDENTIFIER NOT NULL,
    UserPrincipalName NVARCHAR(320)  NOT NULL,
    Reason            NVARCHAR(400)  NOT NULL,
    UntilUtc          DATETIME2      NOT NULL,                -- the end date: the engine takes the user out at its first run after it
    Status            NVARCHAR(20)   NOT NULL CONSTRAINT DF_CaException_Status DEFAULT N'Active',   -- Active | Ended
    CreatedBy         NVARCHAR(320)  NOT NULL,
    CreatedAtUtc      DATETIME2      NOT NULL CONSTRAINT DF_CaException_At DEFAULT SYSUTCDATETIME(),
    EndedAtUtc        DATETIME2      NULL,
    EndedBy           NVARCHAR(320)  NULL,
    EndedWhy          NVARCHAR(400)  NULL,
    LastTryUtc        DATETIME2      NULL,                    -- the last removal try that did not complete
    LastError         NVARCHAR(1000) NULL,
    CONSTRAINT CK_CaException_Status CHECK (Status IN (N'Active', N'Ended'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaException_Status' AND object_id = OBJECT_ID('eps.CaException'))
CREATE INDEX IX_CaException_Status ON eps.CaException (Status, UntilUtc) INCLUDE (UserId);
IF OBJECT_ID('eps.CaExceptionGroup') IS NULL
CREATE TABLE eps.CaExceptionGroup (
    ExceptionId       BIGINT         NOT NULL,
    GroupId           UNIQUEIDENTIFIER NOT NULL,
    GroupName         NVARCHAR(400)  NULL,
    Policies          NVARCHAR(MAX)  NULL,                    -- the policies that exclude this group when the exception was made (JSON names)
    AddedByEps        BIT            NOT NULL,
    RemovedAtUtc      DATETIME2      NULL,
    CONSTRAINT PK_CaExceptionGroup PRIMARY KEY (ExceptionId, GroupId)
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 56)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (56, '2.1.135');
GO
-- ==== v57 (2.1.142) JOB-PROGRESS point 1 (framework 12.20; Invardia's ruling 2026-12-16: "a separate service run row kind"): the three
-- service jobs that keep no running run row - the configuration job (Config), the database setup (DbInit) and the support access
-- job (SupportAccess) - write their progress here while they run: one row per execution, its step (phase, done of total) and its end.
-- A table of its own, never eps.Run: every reader that treats a Running eps.Run row as work (the update hold, the hung-run stopper,
-- the urgent-update cancel, the image prune, the run-limit closer, the stall watchdog) cannot see it - also the readers of an older
-- release during the update that brings this one. Their ONE finished eps.Run row at the end stays as before. Rows older than 7 days
-- go (the engine). ADD ONLY: one new table.
IF OBJECT_ID('eps.ServiceRun') IS NULL
CREATE TABLE eps.ServiceRun (
    RunId         UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_ServiceRun PRIMARY KEY,
    Job           NVARCHAR(60)   NOT NULL,                -- Config | DbInit | SupportAccess
    StartedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ServiceRun_Started DEFAULT SYSUTCDATETIME(),
    EndedAtUtc    DATETIME2      NULL,                    -- NULL while it runs
    Status        NVARCHAR(20)   NULL,                    -- NULL while it runs; Succeeded | PartlyFailed | Failed at its end
    Phase         NVARCHAR(120)  NULL,
    PhaseDone     INT            NULL,
    PhaseTotal    INT            NULL,
    PhaseSinceUtc DATETIME2      NULL,
    PhaseAtUtc    DATETIME2      NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ServiceRun_Job' AND object_id = OBJECT_ID('eps.ServiceRun'))
CREATE INDEX IX_ServiceRun_Job ON eps.ServiceRun (Job, StartedAtUtc DESC);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 57)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (57, '2.1.142');
GO
-- ==== v58 (2.1.146): eps.TgtGroupSnap.MissingCount / ExtraCount (above, idempotent)
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 58)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (58, '2.1.146');
GO
-- ==== v59 (2.1.150, built for 2.1.148, owner 2026-12-17 "to see the stored value on the extension attibute"): what a live read of one user or device found,
-- with its tag attributes (JSON, at most 10 objects); the engine writes it with its answer, pruned with the lookup after 7 days. ADD ONLY
IF COL_LENGTH('eps.DirectoryLookup', 'AnswerJson') IS NULL ALTER TABLE eps.DirectoryLookup ADD AnswerJson NVARCHAR(MAX) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 59)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (59, '2.1.150');
GO
-- ==== v60 (2.1.150) THE SCOPED FILL (owner 2026-12-17: "otherwise we gain no benefit compared to entra dynamic, goal was the speed"): the
-- users / devices the directory check saw change, or whose tags a run wrote, wait here for a membership run of exactly them (in the same
-- process, at once; the hourly run takes what is left). One row per object (queued again = its time moves); a run takes rows by DELETE ...
-- OUTPUT while it holds the membership lease (eps.MonitorState 'tgtFill.lease'). Rows older than 2 hours go (the hourly run planned them).
-- ADD ONLY: one new table. (v60, not v59: 2.1.148's lookup branch holds v59.)
IF OBJECT_ID('eps.TgtFillQueue') IS NULL
CREATE TABLE eps.TgtFillQueue (
    ObjectId      UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TgtFillQueue PRIMARY KEY,
    ObjectType    NVARCHAR(10)   NOT NULL,                -- user | device
    QueuedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_TgtFillQueue_At DEFAULT SYSUTCDATETIME(),
    Source        NVARCHAR(20)   NULL                     -- directory | tagging | retry
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 60)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (60, '2.1.150');
GO
-- ==== v61 (2.1.154, built as 2.1.153) AUTHREG-WAVES-1 (owner 2026-12-18: "i woud like to have a way to support nudging in waves controllin the registration" /
-- "maybe make a new category so it is clear to people that it is dynamic baed on the registation"): the registration waves (Wave 1..N, each
-- Automatic / Manual / Pilot, a start date, an optional deadline that only lists), the people of each wave with their passkey state (read
-- every 15 minutes while the wave runs), and the registration-based groups (EPS-assigned (by registration)) with their scope. ADD ONLY:
-- three new tables, nothing else changes.
IF OBJECT_ID('eps.AuthRegWave') IS NULL
CREATE TABLE eps.AuthRegWave (
    WaveId        INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AuthRegWave PRIMARY KEY,
    Number        INT            NOT NULL,                -- Wave 1..N
    Name          NVARCHAR(120)  NULL,
    Mode          NVARCHAR(12)   NOT NULL,                -- Automatic | Manual | Pilot
    SelectBy      NVARCHAR(20)   NULL,                    -- Automatic: tag | group | department | list
    SelectValue   NVARCHAR(MAX)  NULL,                    -- JSON array of the values
    GroupIdsJson  NVARCHAR(MAX)  NULL,                    -- Manual: JSON array of group object ids
    PilotRing     INT            NULL,                    -- Pilot: 1 | 2 | 3
    PilotGroupId  NVARCHAR(40)   NULL,                    -- Pilot: the group found at the start
    StartAtUtc    DATETIME2      NULL,                    -- the start date an operator set (NULL = Start now)
    DeadlineUtc   DATETIME2      NULL,                    -- only lists who is missing - never blocks
    Status        NVARCHAR(16)   NOT NULL CONSTRAINT DF_AuthRegWave_Status DEFAULT 'Draft',   -- Draft | Scheduled | Starting | Running | Ending | Ended
    StatusText    NVARCHAR(400)  NULL,
    StartChangeId BIGINT         NULL,                    -- eps.TgtSwitch: the campaign change of the start
    EndChangeId   BIGINT         NULL,                    -- eps.TgtSwitch: the campaign change of the end
    StartedAtUtc  DATETIME2      NULL,
    EndedAtUtc    DATETIME2      NULL,
    LastReadUtc   DATETIME2      NULL,                    -- the last read of its people's passkeys
    CreatedBy     NVARCHAR(256)  NOT NULL,
    StartedBy     NVARCHAR(256)  NULL,                    -- who started it, or set its start date
    CreatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_AuthRegWave_At DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc  DATETIME2      NULL,
    CONSTRAINT CK_AuthRegWave_Mode CHECK (Mode IN ('Automatic', 'Manual', 'Pilot')),
    CONSTRAINT CK_AuthRegWave_Status CHECK (Status IN ('Draft', 'Scheduled', 'Starting', 'Running', 'Ending', 'Ended'))
);
GO
IF OBJECT_ID('eps.AuthRegWaveMember') IS NULL
CREATE TABLE eps.AuthRegWaveMember (
    WaveId          INT              NOT NULL,
    UserId          UNIQUEIDENTIFIER NOT NULL,
    DisplayName     NVARCHAR(256)    NULL,
    State           NVARCHAR(10)     NULL,                -- active | stale | none | unread
    StateText       NVARCHAR(200)    NULL,
    RegisteredAtUtc DATETIME2        NULL,                -- first read with an active passkey
    LastUsedUtc     DATETIME2        NULL,
    AddedAtUtc      DATETIME2        NOT NULL CONSTRAINT DF_AuthRegWaveMember_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_AuthRegWaveMember PRIMARY KEY (WaveId, UserId)
);
GO
IF OBJECT_ID('eps.AuthRegGroup') IS NULL
CREATE TABLE eps.AuthRegGroup (
    GroupObjectId UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_AuthRegGroup PRIMARY KEY,
    Name          NVARCHAR(256)  NOT NULL,
    Kind          NVARCHAR(20)   NOT NULL,                -- PasskeyDeviceBound | PasskeySynced
    Persona       NVARCHAR(80)   NOT NULL,
    ScopeKind     NVARCHAR(10)   NOT NULL,                -- wave | group
    ScopeId       NVARCHAR(40)   NOT NULL,
    CreatedBy     NVARCHAR(256)  NOT NULL,
    CreatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_AuthRegGroup_At DEFAULT SYSUTCDATETIME(),
    LastRunUtc    DATETIME2      NULL,
    LastText      NVARCHAR(400)  NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 61)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (61, '2.1.154');
GO
-- ==== v62 (2.1.157) AUTHREG-TAP-1 (owner: yes to a bulk Temporary Access Pass for the passkey rollout; the security design is Invardia's):
-- the browser's one-time public key beside the signed request (written ONLY by the web app, read by the engine), the one use of that key,
-- and the passes as CIPHERTEXT only (RSA-OAEP 3072 to the browser's key) until their first read (deleted then) or the sweep (30 minutes).
-- Never in a backup or a configuration export (those read named tables only). ADD ONLY: three new tables, nothing else changes.
IF OBJECT_ID('eps.TapKeyRequest') IS NULL
CREATE TABLE eps.TapKeyRequest (
    RequestId       UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TapKeyRequest PRIMARY KEY,   -- = eps.JobRequest.RequestId (same transaction)
    PublicKeySpki   NVARCHAR(1000)   NOT NULL,                -- the browser's RSA-OAEP 3072 public key, SPKI, base64
    PublicKeySha256 CHAR(64)         NOT NULL,                -- SHA-256 of the SPKI bytes, lower-case hex
    RequestedBy     NVARCHAR(320)    NOT NULL,
    CreatedAtUtc    DATETIME2        NOT NULL CONSTRAINT DF_TapKeyRequest_At DEFAULT SYSUTCDATETIME()
);
GO
IF OBJECT_ID('eps.TapKeyUse') IS NULL
CREATE TABLE eps.TapKeyUse (
    RequestId       UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TapKeyUse PRIMARY KEY,       -- a key is used once: a second use = a key violation
    UsedAtUtc       DATETIME2        NOT NULL CONSTRAINT DF_TapKeyUse_At DEFAULT SYSUTCDATETIME()
);
GO
IF OBJECT_ID('eps.TapSealed') IS NULL
CREATE TABLE eps.TapSealed (
    SealedId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_TapSealed PRIMARY KEY,
    RequestId         UNIQUEIDENTIFIER NOT NULL,
    UserId            UNIQUEIDENTIFIER NOT NULL,
    UserPrincipalName NVARCHAR(320)    NOT NULL,
    Ciphertext        NVARCHAR(600)    NOT NULL,              -- RSA-OAEP 3072 ciphertext, base64 (always 512 characters) - never a plain pass
    ExpiresAtUtc      DATETIME2        NOT NULL,              -- when the pass itself ends (shown with it)
    CreatedAtUtc      DATETIME2        NOT NULL CONSTRAINT DF_TapSealed_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_TapSealed_Cipher CHECK (LEN(Ciphertext) = 512)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TapSealed_Request' AND object_id = OBJECT_ID('eps.TapSealed'))
CREATE INDEX IX_TapSealed_Request ON eps.TapSealed (RequestId, CreatedAtUtc);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 62)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (62, '2.1.157');
GO
-- ==== v63 (2.1.160) how a request ended, as data: {"state":"partial | notShown | unsure | different", ...} - the page reads this, never the words of
-- StatusText (those are cut at 1,000 characters). NULL = plainly done, refused or failed. ADD ONLY: one NULL column.
IF COL_LENGTH('eps.JobRequest', 'EndJson') IS NULL
ALTER TABLE eps.JobRequest ADD EndJson NVARCHAR(MAX) NULL;
GO
-- GROUPS-FAST-1: the whole answer of a page, worked out by the ENGINE at the end of the runs that read or fill the groups, so the page shows at once, with its
-- time. Not in eps.HomeCache: an older version counts and reads ALL rows of that table (a put-back would work Home's numbers out at every check). Used only
-- by the same app version and the same content (ContentStamp); never in a backup or an export (those read named tables only). ADD ONLY: one new table
IF OBJECT_ID('eps.PageCache') IS NULL
CREATE TABLE eps.PageCache (
    Page           NVARCHAR(60)   NOT NULL CONSTRAINT PK_PageCache PRIMARY KEY,   -- groups|<package>|<who fills the groups>; switch|<package>|<who is to fill them>
    ValueJson      NVARCHAR(MAX)  NOT NULL,
    ContentStamp   NVARCHAR(400)  NOT NULL,
    ReadAtUtc      DATETIME2(3)   NOT NULL,                                       -- when the numbers were BEGUN to be read: a later change is not in them
    ProductVersion NVARCHAR(30)   NOT NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 63)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (63, '2.1.160');
GO
-- ==== v64 (2.1.160) SCALE-OUT-1 / PASSKEY-SCALE-1 (owner 2026-12-19: "you cannot have 1000000 users in memory" / "use audit data, chg log,"): ONE
-- stored passkey state per person, IN the sign-in methods store (eps.UserSignInMethods; Invardia: "not a second one"), the staging table of its
-- first read, the mark of each change log, and the people of the groups the registration page and the waves look at. ADD ONLY: new columns that
-- may be empty and new tables; nothing that is there changes. Empty until the new road is switched on (Test-EpsScaleOut).
IF COL_LENGTH('eps.UserSignInMethods', 'PkSource') IS NULL
ALTER TABLE eps.UserSignInMethods ADD PkSource NVARCHAR(10) NULL,   -- report | read (the person's own passkeys were read); NULL = not read, never "no passkey"
    DisplayName     NVARCHAR(256)  NULL,
    Kinds           NVARCHAR(2000) NULL,                  -- the sign-in methods the registration report names for the person
    KindsStampUtc   DATETIME2      NULL,                  -- the report's own time for the person
    PkAny           BIT            NULL,                  -- has a passkey
    PkBound         BIT            NULL,                  -- ... a device-bound one (NULL = not known yet)
    PkSynced        BIT            NULL,                  -- ... a synced one (NULL = not known yet)
    PkAnyAtUtc      DATETIME2      NULL,                  -- the newest use or registration of any passkey
    PkBoundAtUtc    DATETIME2      NULL,                  -- ... of a device-bound one
    PkLastUsedUtc   DATETIME2      NULL,
    PkReadAtUtc     DATETIME2      NULL,                  -- when the person's own passkeys were read
    PkDue           TINYINT        NULL,                  -- to be read: 1 the change log names the person, 2 never read and needed, 3 the daily check
    PkTryAtUtc      DATETIME2      NULL,
    PkChangedAtUtc  DATETIME2      NULL,                  -- the newest change Microsoft's log names (Microsoft's own time)
    PkLogSeenAtUtc  DATETIME2      NULL,                  -- when that change was first seen in the log
    PkDetail        NVARCHAR(MAX)  NULL;                  -- JSON: each passkey (type, attestation, model, registered, last used)
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_UserSignInMethods_PkDue' AND object_id = OBJECT_ID('eps.UserSignInMethods'))
CREATE INDEX IX_UserSignInMethods_PkDue ON eps.UserSignInMethods (PkDue, PkTryAtUtc) WHERE PkDue IS NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_UserSignInMethods_PkSynced' AND object_id = OBJECT_ID('eps.UserSignInMethods'))
CREATE INDEX IX_UserSignInMethods_PkSynced ON eps.UserSignInMethods (PkSynced, UserId) INCLUDE (PkAny, DisplayName, Upn) WHERE PkAny = 1;
GO
IF OBJECT_ID('eps.PasskeyReportStage') IS NULL
CREATE TABLE eps.PasskeyReportStage (
    RunId       NVARCHAR(64)   NOT NULL,
    PartNo      INT            NOT NULL,
    RowNo       BIGINT         NOT NULL,
    UserId      NVARCHAR(64)   NULL,
    Upn         NVARCHAR(320)  NULL,
    DisplayName NVARCHAR(400)  NULL,
    Kinds       NVARCHAR(2000) NULL,
    StampUtc    DATETIME2      NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'CX_PasskeyReportStage' AND object_id = OBJECT_ID('eps.PasskeyReportStage'))
CREATE CLUSTERED INDEX CX_PasskeyReportStage ON eps.PasskeyReportStage (RunId, PartNo);
GO
IF OBJECT_ID('eps.ChangeLogMark') IS NULL
CREATE TABLE eps.ChangeLogMark (
    LogName          NVARCHAR(60)   NOT NULL CONSTRAINT PK_ChangeLogMark PRIMARY KEY,
    State            NVARCHAR(20)   NOT NULL,             -- reading (the first read runs) | live | repair (the mark is too old: read all again)
    MarkUtc          DATETIME2      NULL,                 -- everything the log showed up to here is stored
    ReadRunId        NVARCHAR(64)   NULL,
    ReadStartedAtUtc DATETIME2      NULL,
    ReadEndedAtUtc   DATETIME2      NULL,
    ReportAtUtc      DATETIME2      NULL,                 -- the newest time in the report that was read
    LastOkAtUtc      DATETIME2      NULL,
    LastErrorAtUtc   DATETIME2      NULL,                 -- newer than LastOkAtUtc = the log cannot be read now; the mark stays
    LastError        NVARCHAR(1000) NULL,
    LastText         NVARCHAR(1000) NULL,
    SeenDeletedAtUtc DATETIME2      NULL                  -- the first "deleted" event really seen: from then on the log finds removed methods
);
GO
IF OBJECT_ID('eps.AuthRegScope') IS NULL
CREATE TABLE eps.AuthRegScope (
    ScopeId     NVARCHAR(60)   NOT NULL,                  -- scope:<group id> = a group's people; members:<group id> = the members of a group EPS fills
    UserId      NVARCHAR(64)   NOT NULL,                  -- the Entra object id, lower case
    DisplayName NVARCHAR(256)  NULL,
    TagValue    NVARCHAR(256)  NULL,
    CONSTRAINT PK_AuthRegScope PRIMARY KEY (ScopeId, UserId)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_AuthRegScope_Name' AND object_id = OBJECT_ID('eps.AuthRegScope'))
CREATE INDEX IX_AuthRegScope_Name ON eps.AuthRegScope (ScopeId, DisplayName, UserId) INCLUDE (TagValue);
GO
IF OBJECT_ID('eps.AuthRegScopeStage') IS NULL
CREATE TABLE eps.AuthRegScopeStage (
    RunId       NVARCHAR(64)   NOT NULL,
    RowNo       BIGINT         NOT NULL,
    UserId      NVARCHAR(64)   NOT NULL,
    DisplayName NVARCHAR(400)  NULL,
    TagValue    NVARCHAR(400)  NULL,
    AddedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_AuthRegScopeStage_At DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'CX_AuthRegScopeStage' AND object_id = OBJECT_ID('eps.AuthRegScopeStage'))
CREATE CLUSTERED INDEX CX_AuthRegScopeStage ON eps.AuthRegScopeStage (RunId, UserId);
GO
IF OBJECT_ID('eps.AuthRegScopeRead') IS NULL
CREATE TABLE eps.AuthRegScopeRead (
    ScopeId     NVARCHAR(60)   NOT NULL CONSTRAINT PK_AuthRegScopeRead PRIMARY KEY,
    ReadAtUtc   DATETIME2      NULL,                      -- the last COMPLETE read; a read that stopped half way changes nothing but Error
    People      INT            NULL,
    Error       NVARCHAR(1000) NULL
);
GO
-- MEMBER-SCALE-1 (DESIGN 20.9; owner 2026-12-19: "perf to detect as fast as possible is crucial for security and intune chg and depl. eps assigned
-- member"): who must be in which EPS-assigned group is worked out in SQL from one short fingerprint per person and device; nothing here holds a
-- name or more attributes than the rules read. ADD ONLY, empty until the new road is switched on.
IF OBJECT_ID('eps.TgtJudge') IS NULL
CREATE TABLE eps.TgtJudge (
    ObjectId    UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TgtJudge PRIMARY KEY,
    ObjectType  NVARCHAR(10)   NOT NULL,                  -- user | device
    Sig         BINARY(16)     NOT NULL,                  -- the fingerprint of the values the rules read
    Upn         NVARCHAR(320)  NULL                       -- finds the break-glass accounts by their sign-in name
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtJudge_Sig' AND object_id = OBJECT_ID('eps.TgtJudge'))
CREATE INDEX IX_TgtJudge_Sig ON eps.TgtJudge (Sig) INCLUDE (ObjectType);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtJudge_Upn' AND object_id = OBJECT_ID('eps.TgtJudge'))
CREATE INDEX IX_TgtJudge_Upn ON eps.TgtJudge (Upn) WHERE Upn IS NOT NULL;
GO
IF OBJECT_ID('eps.TgtSig') IS NULL
CREATE TABLE eps.TgtSig (
    Sig         BINARY(16)     NOT NULL CONSTRAINT PK_TgtSig PRIMARY KEY,
    ObjectType  NVARCHAR(10)   NOT NULL,
    SampleJson  NVARCHAR(MAX)  NULL,                      -- the values behind it, only those the rules read; NULL = the object came without attributes
    JudgedBy    BINARY(16)     NULL                       -- the rules AND the evaluator the answers were made with; another one now = judged again
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtSig_JudgedBy' AND object_id = OBJECT_ID('eps.TgtSig'))
CREATE INDEX IX_TgtSig_JudgedBy ON eps.TgtSig (JudgedBy, Sig);
GO
IF OBJECT_ID('eps.TgtVerdict') IS NULL
CREATE TABLE eps.TgtVerdict (
    FilterId    BINARY(16)     NOT NULL,                  -- one rule, as it is judged
    Sig         BINARY(16)     NOT NULL,
    Verdict     TINYINT        NOT NULL,                  -- 1 = yes, 2 = cannot be judged (a value is missing); no row = no
    CONSTRAINT PK_TgtVerdict PRIMARY KEY (FilterId, Sig)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtVerdict_Sig' AND object_id = OBJECT_ID('eps.TgtVerdict'))
CREATE INDEX IX_TgtVerdict_Sig ON eps.TgtVerdict (Sig) INCLUDE (Verdict);
GO
IF OBJECT_ID('eps.TgtWant') IS NULL
CREATE TABLE eps.TgtWant (
    GroupObjectId UNIQUEIDENTIFIER NOT NULL,
    Kind        CHAR(1)        NOT NULL,                  -- M = the members EPS writes (its lower rings' rules included) | E = the number shown as expected
    FilterId    BINARY(16)     NOT NULL,
    CONSTRAINT PK_TgtWant PRIMARY KEY (Kind, GroupObjectId, FilterId)
);
GO
IF OBJECT_ID('eps.TgtMemberList') IS NULL
CREATE TABLE eps.TgtMemberList (
    GroupObjectId UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TgtMemberList PRIMARY KEY,
    ReadAtUtc     DATETIME2    NULL,                      -- the stored list was last read whole from Entra; NULL = not whole: nothing is decided from it
    Error         NVARCHAR(1000) NULL,
    DecidedAtUtc  DATETIME2    NULL,                      -- the last full comparison of the group ...
    DecidedMembers INT         NULL                       -- ... and its members then: later small changes are added up from here
);
GO
IF OBJECT_ID('eps.TgtMemberStage') IS NULL
CREATE TABLE eps.TgtMemberStage (
    RunId         UNIQUEIDENTIFIER NOT NULL,
    RowNo         BIGINT       NOT NULL,
    GroupObjectId UNIQUEIDENTIFIER NOT NULL,
    MemberId      UNIQUEIDENTIFIER NOT NULL,
    MemberType    NVARCHAR(10) NOT NULL,
    Gone          BIT          NOT NULL,
    AddedAtUtc    DATETIME2    NOT NULL CONSTRAINT DF_TgtMemberStage_At DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'CX_TgtMemberStage' AND object_id = OBJECT_ID('eps.TgtMemberStage'))
CREATE CLUSTERED INDEX CX_TgtMemberStage ON eps.TgtMemberStage (RunId, GroupObjectId, MemberId, RowNo);
GO
IF OBJECT_ID('eps.TgtMemberWork') IS NULL
CREATE TABLE eps.TgtMemberWork (
    GroupObjectId UNIQUEIDENTIFIER NOT NULL,
    Action        CHAR(1)      NOT NULL,                  -- A = in, R = out
    MemberId      UNIQUEIDENTIFIER NOT NULL,
    MemberType    NVARCHAR(10) NOT NULL,
    RunId         UNIQUEIDENTIFIER NOT NULL,
    State         TINYINT      NOT NULL,                  -- 0 = to do | 1 = sent, the answer is not stored yet | 2 = refused by Entra in this run
    Excl          BIT          NOT NULL,                  -- the group takes people out of a policy
    Own           BIT          NOT NULL,                  -- R: EPS put the member in (never a hand-picked one)
    SeenAtUtc     DATETIME2    NULL,                      -- when the check saw the change behind it
    CONSTRAINT PK_TgtMemberWork PRIMARY KEY (GroupObjectId, Action, MemberId)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_TgtMemberWork_Member' AND object_id = OBJECT_ID('eps.TgtMemberWork'))
CREATE INDEX IX_TgtMemberWork_Member ON eps.TgtMemberWork (MemberId, Action) INCLUDE (Excl, State, RunId);
GO
IF OBJECT_ID('eps.TgtFillTaken') IS NULL
CREATE TABLE eps.TgtFillTaken (
    ObjectId      UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_TgtFillTaken PRIMARY KEY,
    ObjectType    NVARCHAR(10) NOT NULL,
    QueuedAtUtc   DATETIME2    NOT NULL,
    RunId         UNIQUEIDENTIFIER NOT NULL,
    Ready         BIT          NOT NULL CONSTRAINT DF_TgtFillTaken_Ready DEFAULT 0   -- read whole: may be judged
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 64)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (64, '2.1.160');
GO
-- ==== v65 (2.1.160) PASSKEY-MOVE-1 "Move to passkeys" (Pro, owner 2026-12-19, decision 846a8ab0; step 64 is the scale-out's): the plan an Admin
-- keeps in the wizard. eps.ProPasskeyMove = who, how fast, how long (InputJson) and the plan's settings and counts per wave (PlanJson - no people
-- in it); eps.ProPasskeyMovePerson = the plan's people, one row each (their wave, or none: has a passkey, Windows Hello only, or asked by an
-- earlier plan's running wave), written SET-BASED by the ENGINE from the identity report's rows (SCALE: never a tenant in memory). Both written
-- only by the engine from the signed request (pro.passkeymove.save), read by the web app; a new plan sets the one before it to Replaced (kept)
-- and removes the people rows of the replaced plans. Nothing in the tenant: each wave is a registration wave an operator starts.
-- ADD ONLY and re-runnable: two new tables and their index, nothing else changes.
IF OBJECT_ID('eps.ProPasskeyMove') IS NULL
CREATE TABLE eps.ProPasskeyMove (
    MoveId        INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ProPasskeyMove PRIMARY KEY,
    InputJson     NVARCHAR(MAX)  NOT NULL,                -- the wizard's answers (target, calls a day, the two "of 100", days off, order, weeks, reminders, the end)
    PlanJson      NVARCHAR(MAX)  NOT NULL,                -- the plan: people a day, the waves (ask date, asked until, people, only SMS / voice), the totals, the end date
    Status        NVARCHAR(12)   NOT NULL CONSTRAINT DF_ProPasskeyMove_Status DEFAULT 'Active',   -- Active | Replaced
    CreatedBy     NVARCHAR(320)  NOT NULL,
    CreatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyMove_At DEFAULT SYSUTCDATETIME(),
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ProPasskeyMove_Up DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_ProPasskeyMove_Status CHECK (Status IN ('Active', 'Replaced'))
);
GO
IF OBJECT_ID('eps.ProPasskeyMovePerson') IS NULL
CREATE TABLE eps.ProPasskeyMovePerson (
    MoveId        INT              NOT NULL,
    UserId        UNIQUEIDENTIFIER NOT NULL,
    WaveNo        INT              NULL,                  -- the plan's wave; NULL = not asked by this plan
    Kind          NVARCHAR(10)     NOT NULL,              -- what the person had when the plan was made: passkey | hello | weak | mfa | none
    Name          NVARCHAR(256)    NULL,
    Upn           NVARCHAR(320)    NULL,
    Persona       NVARCHAR(200)    NULL,
    CONSTRAINT PK_ProPasskeyMovePerson PRIMARY KEY (MoveId, UserId)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ProPasskeyMovePerson_Wave' AND object_id = OBJECT_ID('eps.ProPasskeyMovePerson'))
CREATE INDEX IX_ProPasskeyMovePerson_Wave ON eps.ProPasskeyMovePerson (MoveId, WaveNo, Name) INCLUDE (Kind, Upn, Persona);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 65)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (65, '2.1.160');
GO
-- ==== v66 (2.1.160) EXPOSURE-CLEANUP-1 (owner decision 411ad035): Exposure Clean-up's sign-off. ADD ONLY: four new tables.
-- (64 = SCALE-OUT-1, 65 kept free for PASSKEY-MOVE-1; MAX(Version) decides, a gap is allowed.)
-- ExposureRule: who signs per persona (people | guests | admins | service | shared | mailbox): Mode serial | parallel, the steps as JSON
-- ([["role:Admin"], ["helpdesk@contoso.com"]] - an EPS role, or a person named in eps.WebAccess), Enough one | all. No row or Mode alone = the Admin decides alone.
IF OBJECT_ID('eps.ExposureRule') IS NULL
CREATE TABLE eps.ExposureRule (
    Persona       NVARCHAR(20)   NOT NULL CONSTRAINT PK_ExposureRule PRIMARY KEY,
    Mode          NVARCHAR(10)   NOT NULL CONSTRAINT CK_ExposureRule_Mode CHECK (Mode IN ('serial', 'parallel', 'alone')),   -- alone = nobody signs (never a DELETE)
    StepsJson     NVARCHAR(4000) NOT NULL,
    Enough        NVARCHAR(10)   NOT NULL CONSTRAINT CK_ExposureRule_Enough CHECK (Enough IN ('one', 'all')),
    AnswerDays    INT            NOT NULL CONSTRAINT DF_ExposureRule_Days DEFAULT 14,
    UpdatedBy     NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_ExposureRule_At DEFAULT SYSUTCDATETIME()
);
-- ExposureCase: one account sent for a decision, with the facts AS THEY WERE SHOWN (FactsJson, never changed afterwards) and where it stands
IF OBJECT_ID('eps.ExposureCase') IS NULL
CREATE TABLE eps.ExposureCase (
    CaseId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ExposureCase PRIMARY KEY,
    ObjectId        NVARCHAR(64)   NOT NULL,
    Upn             NVARCHAR(320)  NULL,
    DisplayName     NVARCHAR(400)  NULL,
    Persona         NVARCHAR(20)   NOT NULL,
    Recommendation  NVARCHAR(40)   NOT NULL,
    FactsJson       NVARCHAR(MAX)  NOT NULL,
    FactsAtUtc      DATETIME2      NULL,                 -- the identity report run the facts came from
    LastSignInUtc   DATETIME2      NULL,                 -- the newest sign-in in those facts: a newer one before the disable = used again
    Mode            NVARCHAR(10)   NOT NULL,             -- serial | parallel | alone
    Step            INT            NOT NULL CONSTRAINT DF_ExposureCase_Step DEFAULT 1,
    State           NVARCHAR(20)   NOT NULL,
    CreatedBy       NVARCHAR(320)  NOT NULL,
    CreatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_ExposureCase_At DEFAULT SYSUTCDATETIME(),
    DueUtc          DATETIME2      NULL,
    DecidedAtUtc    DATETIME2      NULL,
    DisabledBy      NVARCHAR(320)  NULL,
    DisabledAtUtc   DATETIME2      NULL,
    DeletedBy       NVARCHAR(320)  NULL,
    DeletedAtUtc    DATETIME2      NULL,
    ResultText      NVARCHAR(1000) NULL,
    RuleStepsJson   NVARCHAR(4000) NULL,                 -- the sign-off steps AS SENT (a later change of the rule never changes this case)
    RuleEnough      NVARCHAR(10)   NULL,
    UpdatedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_ExposureCase_Upd DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_ExposureCase_State CHECK (State IN ('signoff', 'approved', 'kept', 'usedagain', 'disabled', 'deleted', 'reenabled', 'failed', 'closed'))
);
IF COL_LENGTH('eps.ExposureCase', 'RuleStepsJson') IS NULL
ALTER TABLE eps.ExposureCase ADD RuleStepsJson NVARCHAR(4000) NULL, RuleEnough NVARCHAR(10) NULL;
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureCase_Object' AND object_id = OBJECT_ID('eps.ExposureCase'))
CREATE INDEX IX_ExposureCase_Object ON eps.ExposureCase (ObjectId, CaseId DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureCase_State' AND object_id = OBJECT_ID('eps.ExposureCase'))
CREATE INDEX IX_ExposureCase_State ON eps.ExposureCase (State, Persona) INCLUDE (CreatedAtUtc, DisabledAtUtc);
-- ExposureSignoff: one signer's place in one step of a case, and the answer (yes | keep | later) with the sentences that person saw
IF OBJECT_ID('eps.ExposureSignoff') IS NULL
CREATE TABLE eps.ExposureSignoff (
    SignoffId     BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ExposureSignoff PRIMARY KEY,
    CaseId        BIGINT         NOT NULL,
    Step          INT            NOT NULL,
    Signer        NVARCHAR(320)  NOT NULL,               -- role:Admin | a person's sign-in name
    Answer        NVARCHAR(10)   NULL CONSTRAINT CK_ExposureSignoff_Answer CHECK (Answer IS NULL OR Answer IN ('yes', 'keep', 'later')),
    AnsweredBy    NVARCHAR(320)  NULL,
    ForSigner     BIT            NOT NULL CONSTRAINT DF_ExposureSignoff_For DEFAULT 0,   -- an Admin answered for the signer
    Comment       NVARCHAR(2000) NULL,
    FactsShown    NVARCHAR(MAX)  NULL,
    LaterUtc      DATETIME2      NULL,
    AnsweredAtUtc DATETIME2      NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureSignoff_Case' AND object_id = OBJECT_ID('eps.ExposureSignoff'))
CREATE INDEX IX_ExposureSignoff_Case ON eps.ExposureSignoff (CaseId, Step);
-- ExposureComment: a comment on a case (always voluntary, NO-REASON-1); never changed or deleted
IF OBJECT_ID('eps.ExposureComment') IS NULL
CREATE TABLE eps.ExposureComment (
    CommentId     BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ExposureComment PRIMARY KEY,
    CaseId        BIGINT         NOT NULL,
    Author        NVARCHAR(320)  NOT NULL,
    Text          NVARCHAR(2000) NOT NULL,
    AtUtc         DATETIME2      NOT NULL CONSTRAINT DF_ExposureComment_At DEFAULT SYSUTCDATETIME()
);
-- The facts per identity report run, STORED by the engine at the run's end (owner "Scale without limits": never a tenant in memory):
-- one row per user (ExposureFact) and one per recommendation (ExposureFactRec); ExposureFactRun marks a run whose facts are complete.
-- The pages read them with SQL paging and GROUP BY counts. Only the newest complete run is kept.
IF OBJECT_ID('eps.ExposureFactRun') IS NULL
CREATE TABLE eps.ExposureFactRun (
    RunId          UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_ExposureFactRun PRIMARY KEY,
    BuiltAtUtc     DATETIME2      NOT NULL,
    Accounts       INT            NOT NULL,
    LocationsKnown BIT            NOT NULL,
    InactiveDays   INT            NOT NULL,
    NeverDays      INT            NOT NULL
);
IF OBJECT_ID('eps.ExposureFact') IS NULL
CREATE TABLE eps.ExposureFact (
    RunId          UNIQUEIDENTIFIER NOT NULL,
    ObjectId       NVARCHAR(64)   NOT NULL,
    Upn            NVARCHAR(320)  NULL,
    Name           NVARCHAR(400)  NULL,
    Persona        NVARCHAR(20)   NOT NULL,
    Rec            NVARCHAR(40)   NULL,                  -- the first recommendation (NULL = nothing to do)
    Sure           NVARCHAR(10)   NULL,
    Why            NVARCHAR(1000) NULL,
    Offered        BIT            NOT NULL,              -- the Pro Disable button may act on it
    Synced         BIT            NOT NULL,
    Enabled        BIT            NOT NULL,
    Excluded       NVARCHAR(200)  NULL,                  -- never proposed, and why (break-glass, too new)
    NotEnoughData  BIT            NOT NULL,
    DaysSince      INT            NULL,
    LastSignInUtc  DATETIME2      NULL,
    Licences       NVARCHAR(1000) NULL,
    Department     NVARCHAR(200)  NULL,
    FactsJson      NVARCHAR(MAX)  NULL,                  -- the sentences
    RecsJson       NVARCHAR(MAX)  NULL,                  -- every recommendation with how sure and why
    DetailJson     NVARCHAR(MAX)  NULL,                  -- addresses and programs (service / shared accounts): shown to Admins only
    CONSTRAINT PK_ExposureFact PRIMARY KEY (RunId, ObjectId)
);
IF COL_LENGTH('eps.ExposureFact', 'DetailJson') IS NULL
ALTER TABLE eps.ExposureFact ADD DetailJson NVARCHAR(MAX) NULL;
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureFact_List' AND object_id = OBJECT_ID('eps.ExposureFact'))
CREATE INDEX IX_ExposureFact_List ON eps.ExposureFact (RunId, Persona, Rec) INCLUDE (DaysSince, Offered, Excluded);
-- the list's sorts (review M4): days since the last sign-in (the default), name, sign-in name - each with the object id the page order ends on
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureFact_Days' AND object_id = OBJECT_ID('eps.ExposureFact'))
CREATE INDEX IX_ExposureFact_Days ON eps.ExposureFact (RunId, Rec, Excluded, DaysSince, ObjectId) INCLUDE (Persona, Offered);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureFact_Name' AND object_id = OBJECT_ID('eps.ExposureFact'))
CREATE INDEX IX_ExposureFact_Name ON eps.ExposureFact (RunId, Name, ObjectId) INCLUDE (Persona, Rec, Excluded);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureFact_Upn' AND object_id = OBJECT_ID('eps.ExposureFact'))
CREATE INDEX IX_ExposureFact_Upn ON eps.ExposureFact (RunId, Upn, ObjectId) INCLUDE (Persona, Rec, Excluded);
IF OBJECT_ID('eps.ExposureFactRec') IS NULL
CREATE TABLE eps.ExposureFactRec (
    RunId          UNIQUEIDENTIFIER NOT NULL,
    ObjectId       NVARCHAR(64)   NOT NULL,
    Persona        NVARCHAR(20)   NOT NULL,
    Code           NVARCHAR(40)   NOT NULL,
    Sure           NVARCHAR(10)   NULL,
    Why            NVARCHAR(1000) NULL,
    CONSTRAINT PK_ExposureFactRec PRIMARY KEY (RunId, ObjectId, Code)
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ExposureFactRec_Code' AND object_id = OBJECT_ID('eps.ExposureFactRec'))
CREATE INDEX IX_ExposureFactRec_Code ON eps.ExposureFactRec (RunId, Code, Persona);
GO
DENY UPDATE, DELETE ON eps.ExposureComment TO public;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 66)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (66, '2.1.160');
GO
-- ==== v68 (2.1.162) CA-MOVE-1 (DESIGN 24.4 / 24.8 step 3, owner 2026-12-20 "approved, start building the redesign"): the Conditional Access move grid's server
-- job. (67 = the paused object store of eps-2.1.162-store; MAX(Version) decides, a gap is allowed.) ADD ONLY: four new tables, nothing that is there changes.
-- CaMoveBatch: one click of "Move selected" or "Roll back" (1-10 policies), run by the ENGINE from the person's signed request - closing the page does not stop it.
-- CaMoveItem: one policy of a batch, in its order, with where it is (Waiting -> Moving -> Moved | NotChanged | Unconfirmed; NotStarted = the batch stopped before
-- it; RolledBack = a later roll back took it back), the pairs it moves (PairsJson) and the switch requests that wrote it (SwitchIds, the way back).
-- CaMovePair: per moved policy, each old -> new group and the move time - the hook the shadow comparison after a move reads (DESIGN 24.4, step 4).
-- CaMoveMember: the members of the two groups of one pair, read LIVE right before the write, page by page (never a tenant in memory); compared in SQL and
-- deleted again at once.
IF OBJECT_ID('eps.CaMoveBatch') IS NULL
CREATE TABLE eps.CaMoveBatch (
    BatchId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaMoveBatch PRIMARY KEY,
    Kind          NVARCHAR(10)   NOT NULL CONSTRAINT CK_CaMoveBatch_Kind CHECK (Kind IN ('move', 'rollback')),
    RequestId     UNIQUEIDENTIFIER NULL,                  -- the person's signed request (eps.JobRequest)
    RequestedBy   NVARCHAR(320)  NOT NULL,
    Status        NVARCHAR(10)   NOT NULL CONSTRAINT CK_CaMoveBatch_Status CHECK (Status IN ('Running', 'Done', 'Stopped', 'Failed')),
    Total         INT            NOT NULL,
    Moved         INT            NOT NULL CONSTRAINT DF_CaMoveBatch_Moved DEFAULT 0,
    ResultText    NVARCHAR(1000) NULL,
    StartedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaMoveBatch_At DEFAULT SYSUTCDATETIME(),
    EndedAtUtc    DATETIME2      NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaMoveBatch_At' AND object_id = OBJECT_ID('eps.CaMoveBatch'))
CREATE INDEX IX_CaMoveBatch_At ON eps.CaMoveBatch (StartedAtUtc DESC) INCLUDE (Kind, Status);
IF OBJECT_ID('eps.CaMoveItem') IS NULL
CREATE TABLE eps.CaMoveItem (
    ItemId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaMoveItem PRIMARY KEY,
    BatchId       BIGINT         NOT NULL,
    Seq           INT            NOT NULL,
    PolicyId      UNIQUEIDENTIFIER NOT NULL,
    PolicyName    NVARCHAR(256)  NOT NULL,
    ExpectedHash  CHAR(64)       NULL,                    -- the policy as the grid showed it (Get-EpsCaBodyHash)
    Status        NVARCHAR(12)   NOT NULL CONSTRAINT CK_CaMoveItem_Status CHECK (Status IN ('Waiting', 'Moving', 'Moved', 'NotChanged', 'Unconfirmed', 'NotStarted', 'RolledBack')),
    StatusText    NVARCHAR(1000) NULL,
    PairsJson     NVARCHAR(MAX)  NULL,                    -- [{ slot, from, to, fromName, toName }]
    SwitchIds     NVARCHAR(400)  NULL,                    -- eps.TgtSwitch rows that wrote it, comma separated
    RollbackOfItemId BIGINT      NULL,                    -- a roll back: the item it takes back
    ReadBackAtUtc DATETIME2      NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_CaMoveItem_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaMoveItem_Batch' AND object_id = OBJECT_ID('eps.CaMoveItem'))
CREATE INDEX IX_CaMoveItem_Batch ON eps.CaMoveItem (BatchId, Seq);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaMoveItem_Policy' AND object_id = OBJECT_ID('eps.CaMoveItem'))
CREATE INDEX IX_CaMoveItem_Policy ON eps.CaMoveItem (PolicyId, ItemId) INCLUDE (Status);
IF OBJECT_ID('eps.CaMovePair') IS NULL
CREATE TABLE eps.CaMovePair (
    PairId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaMovePair PRIMARY KEY,
    PolicyId        UNIQUEIDENTIFIER NOT NULL,
    Slot            NVARCHAR(10)   NOT NULL CONSTRAINT CK_CaMovePair_Slot CHECK (Slot IN ('include', 'exclude')),
    OldGroupId      UNIQUEIDENTIFIER NOT NULL,            -- the Entra dynamic group the policy left (kept as the shadow)
    NewGroupId      UNIQUEIDENTIFIER NOT NULL,            -- its EPS-assigned twin the policy uses now
    MovedAtUtc      DATETIME2      NOT NULL,              -- the read-back that showed the move
    ItemId          BIGINT         NOT NULL,
    RolledBackAtUtc DATETIME2      NULL                   -- the read-back that showed the way back
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaMovePair_Old' AND object_id = OBJECT_ID('eps.CaMovePair'))
CREATE INDEX IX_CaMovePair_Old ON eps.CaMovePair (OldGroupId, NewGroupId) INCLUDE (PolicyId, MovedAtUtc, RolledBackAtUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_CaMovePair_Policy' AND object_id = OBJECT_ID('eps.CaMovePair'))
CREATE INDEX IX_CaMovePair_Policy ON eps.CaMovePair (PolicyId, ItemId);
IF OBJECT_ID('eps.CaMoveMember') IS NULL
CREATE TABLE eps.CaMoveMember (
    ItemId        BIGINT         NOT NULL,
    Pair          INT            NOT NULL,
    Side          CHAR(1)        NOT NULL CONSTRAINT CK_CaMoveMember_Side CHECK (Side IN ('o', 'n')),   -- o = the group in the policy now, n = the one it goes to
    MemberId      UNIQUEIDENTIFIER NOT NULL,
    DisplayName   NVARCHAR(400)  NULL,
    CONSTRAINT PK_CaMoveMember PRIMARY KEY (ItemId, Pair, Side, MemberId) WITH (IGNORE_DUP_KEY = ON)
);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 68)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (68, '2.1.162');
GO
-- ==== v69 (2.1.162) GROUP-PAIRS-1 (DESIGN 24.2 / 24.4 / 24.8 step 4, owner 2026-12-20 "approved, start building the redesign"): Groups > Group pairs and the
-- shadow after a move. ADD ONLY: two new tables and four nullable columns on eps.CaMovePair (v68); nothing that is there changes.
-- GroupPairState: one row per old (Entra dynamic) group and its EPS-assigned twin - the engine's last compare of the two STORED member lists, done in SQL
-- (EXCEPT both ways) at any size: the counts, the first names each way, the people added by hand (accepted or not), the lamp and when it was read.
-- GroupPairLive: member rows read from Graph page by page (never a group in memory) - the switch's live check (o / n = the group now / the one after) and the
-- paged read of a large group's members before they replace its stored list; deleted again at once (and after a day at the latest).
-- CaMovePair.Shadow*/Diverged*: the old group is compared with its twin each cycle for Targeting.Shadow.Days (14) after the move, or until a person ends it;
-- a divergence is kept here (amber + an alert) until the two hold the same people again.
IF OBJECT_ID('eps.GroupPairState') IS NULL
CREATE TABLE eps.GroupPairState (
    OldGroupId    UNIQUEIDENTIFIER NOT NULL,
    NewGroupId    UNIQUEIDENTIFIER NOT NULL,
    Known         BIT            NOT NULL,                -- both stored lists are whole (their stored count = their rows)
    OldMembers    INT            NULL,
    NewMembers    INT            NULL,
    Missing       INT            NULL,                    -- in the old group, not in the EPS-assigned group
    Extra         INT            NULL,                    -- in the EPS-assigned group, not in the old one (people added by hand counted apart)
    HandOpen      INT            NOT NULL CONSTRAINT DF_GroupPairState_HandOpen DEFAULT 0,   -- added by hand, not accepted
    Accepted      INT            NOT NULL CONSTRAINT DF_GroupPairState_Accepted DEFAULT 0,   -- added by hand and accepted (until their end date)
    Queued        INT            NOT NULL CONSTRAINT DF_GroupPairState_Queued DEFAULT 0,     -- of the difference: waiting in the fill queue
    Lamp          NVARCHAR(5)    NOT NULL CONSTRAINT CK_GroupPairState_Lamp CHECK (Lamp IN ('green', 'amber', 'red', 'grey')),
    Why           NVARCHAR(400)  NULL,
    MissingNames  NVARCHAR(1000) NULL,
    ExtraNames    NVARCHAR(1000) NULL,
    HandNames     NVARCHAR(1000) NULL,
    HandHash      NVARCHAR(64)   NULL,                    -- the people added by hand as the accept takes them (Set-EpsTgtMovePicksAccept -Expected)
    ReadAtUtc     DATETIME2      NULL,                    -- the older of the two stored reads
    ComparedAtUtc DATETIME2      NOT NULL CONSTRAINT DF_GroupPairState_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_GroupPairState PRIMARY KEY (OldGroupId, NewGroupId)
);
IF OBJECT_ID('eps.GroupPairLive') IS NULL
CREATE TABLE eps.GroupPairLive (
    RunId         UNIQUEIDENTIFIER NOT NULL,
    Side          CHAR(1)        NOT NULL CONSTRAINT CK_GroupPairLive_Side CHECK (Side IN ('o', 'n')),
    MemberId      UNIQUEIDENTIFIER NOT NULL,
    DisplayName   NVARCHAR(400)  NULL,
    MemberType    NVARCHAR(10)   NOT NULL,
    AddedAtUtc    DATETIME2      NOT NULL CONSTRAINT DF_GroupPairLive_At DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_GroupPairLive PRIMARY KEY (RunId, Side, MemberId) WITH (IGNORE_DUP_KEY = ON)
);
IF COL_LENGTH('eps.CaMovePair', 'ShadowEndedAtUtc') IS NULL
ALTER TABLE eps.CaMovePair ADD ShadowEndedAtUtc DATETIME2 NULL, ShadowEndedBy NVARCHAR(320) NULL, DivergedAtUtc DATETIME2 NULL, DivergedText NVARCHAR(1000) NULL;
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 69)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (69, '2.1.162');
GO
-- ==== v70 (2.1.162) SIGNIN-WATCH-1 (DESIGN 24.9, owner 2026-12-20 "can we also include a way to monitor the sign-in logs every 5 min ..."):
-- the sign-in issue monitor's store. ADD ONLY: seven new tables. (67 = the paused store branch, 68 = the CA move grid, 69 = kept for the
-- group pairs; MAX(Version) decides, a gap is allowed.) Written by the engine's "Watch sign-ins" cycle (every 5 minutes, light), read by
-- the pages. Never a tenant in memory: every Graph page is written here as it comes, and every check is a SQL query.
-- SignInCursor: where each read stands - the time it read up to (the next read starts there, with a short overlap for Microsoft's own
-- delay), the first time it read (what the store covers), and "as of" for the pages.
IF OBJECT_ID('eps.SignInCursor') IS NULL
CREATE TABLE eps.SignInCursor (
    Name          NVARCHAR(40)   NOT NULL CONSTRAINT PK_SignInCursor PRIMARY KEY,   -- user-interactive | spn | devices
    CursorUtc     DATETIME2      NULL,
    FirstUtc      DATETIME2      NULL,
    AsOfUtc       DATETIME2      NULL,
    ReadRows      INT            NOT NULL CONSTRAINT DF_SignInCursor_Rows DEFAULT 0,
    Pages         INT            NOT NULL CONSTRAINT DF_SignInCursor_Pages DEFAULT 0,
    LastError     NVARCHAR(1000) NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_SignInCursor_At DEFAULT SYSUTCDATETIME()
);
-- SignInEvent: one failed sign-in per policy that failed it (PolicyKey '' = no Conditional Access policy decided it), or one device that
-- fell out of compliance (Kind device). A read that overlaps the last one never adds a row twice (UX_SignInEvent_Key).
IF OBJECT_ID('eps.SignInEvent') IS NULL
CREATE TABLE eps.SignInEvent (
    EventId       BIGINT IDENTITY(1,1) NOT NULL,
    SignInId      NVARCHAR(100)  NOT NULL,
    PolicyKey     NVARCHAR(64)   NOT NULL CONSTRAINT DF_SignInEvent_Policy DEFAULT N'',
    AtUtc         DATETIME2      NOT NULL,
    Kind          NVARCHAR(10)   NOT NULL,               -- user | spn | device
    SubjectId     NVARCHAR(64)   NOT NULL,
    SubjectName   NVARCHAR(320)  NULL,
    DisplayName   NVARCHAR(400)  NULL,
    AppName       NVARCHAR(256)  NULL,
    PolicyResult  NVARCHAR(30)   NULL,                   -- failure | reportOnlyFailure | reportOnlyInterrupted | (none)
    Reason        NVARCHAR(30)   NOT NULL,               -- blocked | device-not-compliant | device-not-managed | mfa | strength | other | device-noncompliant
    ErrorCode     INT            NULL,
    FailureText   NVARCHAR(400)  NULL,
    Ip            NVARCHAR(64)   NULL,
    Country       NVARCHAR(8)    NULL,
    DeviceOs      NVARCHAR(100)  NULL,
    CONSTRAINT PK_SignInEvent PRIMARY KEY CLUSTERED (AtUtc, EventId),
    CONSTRAINT CK_SignInEvent_Kind CHECK (Kind IN ('user', 'spn', 'device'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_SignInEvent_Key' AND object_id = OBJECT_ID('eps.SignInEvent'))
CREATE UNIQUE INDEX UX_SignInEvent_Key ON eps.SignInEvent (SignInId, PolicyKey);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInEvent_Policy' AND object_id = OBJECT_ID('eps.SignInEvent'))
CREATE INDEX IX_SignInEvent_Policy ON eps.SignInEvent (PolicyKey, AtUtc) INCLUDE (SubjectId, Reason, PolicyResult, Kind);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInEvent_Subject' AND object_id = OBJECT_ID('eps.SignInEvent'))
CREATE INDEX IX_SignInEvent_Subject ON eps.SignInEvent (SubjectId, Reason, AtUtc) INCLUDE (Kind, PolicyKey);
-- SignInPolicyOk: per person and policy the newest sign-in the policy let through (report-only or enforced) - the CA Policy Analyzer reads
-- it with the failures above instead of its own read of a day of sign-ins
IF OBJECT_ID('eps.SignInPolicyOk') IS NULL
CREATE TABLE eps.SignInPolicyOk (
    PolicyId      NVARCHAR(64)   NOT NULL,
    SubjectId     NVARCHAR(64)   NOT NULL,
    ReportOnly    BIT            NOT NULL,
    LastOkUtc     DATETIME2      NOT NULL,
    SubjectName   NVARCHAR(320)  NULL,
    DisplayName   NVARCHAR(400)  NULL,
    AppName       NVARCHAR(256)  NULL,
    CONSTRAINT PK_SignInPolicyOk PRIMARY KEY (PolicyId, SubjectId, ReportOnly)
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInPolicyOk_At' AND object_id = OBJECT_ID('eps.SignInPolicyOk'))
CREATE INDEX IX_SignInPolicyOk_At ON eps.SignInPolicyOk (LastOkUtc);
-- SignInDevice: each Intune device's compliance as last read (only devices that synced since the cursor are read again)
IF OBJECT_ID('eps.SignInDevice') IS NULL
CREATE TABLE eps.SignInDevice (
    DeviceId      NVARCHAR(64)   NOT NULL CONSTRAINT PK_SignInDevice PRIMARY KEY,
    DeviceName    NVARCHAR(256)  NULL,
    UserId        NVARCHAR(64)   NULL,
    Upn           NVARCHAR(320)  NULL,
    Os            NVARCHAR(100)  NULL,
    Compliance    NVARCHAR(30)   NULL,
    LastSyncUtc   DATETIME2      NULL,
    ChangedAtUtc  DATETIME2      NULL
);
-- SignInIssue: ONE row per person (or device, policy, watch) and reason - never one per sign-in. Open -> acked -> resolved, or closed by
-- itself when the failures stopped (CloseText says when). Notified / escalated once.
IF OBJECT_ID('eps.SignInIssue') IS NULL
CREATE TABLE eps.SignInIssue (
    IssueId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SignInIssue PRIMARY KEY,
    Kind           NVARCHAR(10)   NOT NULL,              -- repeat | workload | spike | device | watch
    Area           NVARCHAR(10)   NOT NULL,              -- CA | Intune
    SubjectId      NVARCHAR(64)   NOT NULL,              -- the person / workload / device; the policy (spike); the watch (watch)
    SubjectName    NVARCHAR(320)  NULL,
    DisplayName    NVARCHAR(400)  NULL,
    PolicyKey      NVARCHAR(64)   NOT NULL CONSTRAINT DF_SignInIssue_Policy DEFAULT N'',
    PolicyName     NVARCHAR(256)  NULL,
    Reason         NVARCHAR(30)   NOT NULL,
    Persona        NVARCHAR(100)  NULL,
    WatchId        BIGINT         NULL,
    FirstUtc       DATETIME2      NOT NULL,
    LastUtc        DATETIME2      NOT NULL,
    Hits           INT            NOT NULL CONSTRAINT DF_SignInIssue_Hits DEFAULT 0,
    State          NVARCHAR(10)   NOT NULL CONSTRAINT DF_SignInIssue_State DEFAULT N'open',
    Detail         NVARCHAR(1000) NULL,
    RecentChange   NVARCHAR(400)  NULL,
    NotifiedAtUtc  DATETIME2      NULL,
    NotifiedTo     NVARCHAR(1000) NULL,
    EscalatedAtUtc DATETIME2      NULL,
    AckBy          NVARCHAR(320)  NULL,
    AckAtUtc       DATETIME2      NULL,
    ResolvedBy     NVARCHAR(320)  NULL,
    ResolvedAtUtc  DATETIME2      NULL,
    CloseText      NVARCHAR(400)  NULL,
    CreatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_SignInIssue_At DEFAULT SYSUTCDATETIME(),
    UpdatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_SignInIssue_Upd DEFAULT SYSUTCDATETIME(),
    CONSTRAINT CK_SignInIssue_Kind CHECK (Kind IN ('repeat', 'workload', 'spike', 'device', 'watch')),
    CONSTRAINT CK_SignInIssue_State CHECK (State IN ('open', 'acked', 'resolved', 'closed'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInIssue_Key' AND object_id = OBJECT_ID('eps.SignInIssue'))
CREATE INDEX IX_SignInIssue_Key ON eps.SignInIssue (Kind, SubjectId, Reason, PolicyKey, State);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInIssue_State' AND object_id = OBJECT_ID('eps.SignInIssue'))
CREATE INDEX IX_SignInIssue_State ON eps.SignInIssue (State, LastUtc DESC) INCLUDE (Kind, Area, NotifiedAtUtc);
-- SignInRule: who is told. Persona '_CA' and '_Intune' = the defaults; any other row = the override of that persona (Tagging personas,
-- engine/targeting/packages.json). A NULL column = the default's value. Written by the engine from an Admin's signed request.
IF OBJECT_ID('eps.SignInRule') IS NULL
CREATE TABLE eps.SignInRule (
    Persona        NVARCHAR(100)  NOT NULL CONSTRAINT PK_SignInRule PRIMARY KEY,
    Threshold      INT            NULL,                  -- failures in the window that make an issue (1 = any failure)
    WindowMinutes  INT            NULL,
    TargetJson     NVARCHAR(2000) NULL,                  -- JSON array of mail addresses (none = the alert recipients)
    EscalateMinutes INT           NULL,                  -- not acknowledged after this many minutes = escalated (0 / NULL = never)
    EscalateJson   NVARCHAR(2000) NULL,                  -- JSON array of mail addresses for the escalation
    UpdatedBy      NVARCHAR(320)  NOT NULL,
    UpdatedAtUtc   DATETIME2      NOT NULL CONSTRAINT DF_SignInRule_At DEFAULT SYSUTCDATETIME()
);
-- SignInWatch: "Watch it" after a policy change - one policy, a short rolling window against the hour before the change, ended by itself
IF OBJECT_ID('eps.SignInWatch') IS NULL
CREATE TABLE eps.SignInWatch (
    WatchId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SignInWatch PRIMARY KEY,
    PolicyId       NVARCHAR(64)   NOT NULL,
    PolicyName     NVARCHAR(256)  NULL,
    Change         NVARCHAR(30)   NOT NULL,              -- stage | edit | deploy | move
    ChangeText     NVARCHAR(400)  NULL,
    ChangedBy      NVARCHAR(320)  NOT NULL,
    ChangedAtUtc   DATETIME2      NOT NULL,
    WindowMinutes  INT            NOT NULL CONSTRAINT DF_SignInWatch_Window DEFAULT 15,
    EndsAtUtc      DATETIME2      NOT NULL,
    State          NVARCHAR(10)   NOT NULL CONSTRAINT DF_SignInWatch_State DEFAULT N'active',
    UndoMoveId     BIGINT         NULL,                  -- the policy's history row the Roll back undoes (eps.CaStageMove)
    RollbackJson   NVARCHAR(2000) NULL,                  -- a move to EPS-assigned groups: the groups to move back
    LastCheckUtc   DATETIME2      NULL,
    LastPeople     INT            NOT NULL CONSTRAINT DF_SignInWatch_People DEFAULT 0,
    NotifiedPeople INT            NOT NULL CONSTRAINT DF_SignInWatch_Told DEFAULT 0,
    EndedBy        NVARCHAR(320)  NULL,
    EndedAtUtc     DATETIME2      NULL,
    CONSTRAINT CK_SignInWatch_State CHECK (State IN ('active', 'ended'))
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_SignInWatch_State' AND object_id = OBJECT_ID('eps.SignInWatch'))
CREATE INDEX IX_SignInWatch_State ON eps.SignInWatch (State, EndsAtUtc) INCLUDE (PolicyId);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 70)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (70, '2.1.162');
-- ==== v71 (2.1.162) INTUNE-MOVE-1 (DESIGN 24.4 / 24.8 step 5, owner 2026-12-20 "approved, start building the redesign"; "intune person act under intune"): the
-- Intune move grid's server job - the same model as the Conditional Access move (v68). (70 = the sign-in issue monitor of eps-2.1.162-signinmon; MAX(Version)
-- decides, a gap is allowed.) ADD ONLY: three new tables, nothing that is there changes. Intune objects are known by their Intune id (text: not every id is a
-- GUID), so they have tables of their own beside eps.CaMove*.
-- IntuneMoveBatch: one click of "Move selected", "Roll back" or a bulk assign / unassign of more than 10 objects, run by the ENGINE from the person's signed
-- request, one object at a time - closing the page does not stop it.
-- IntuneMoveItem: one Intune object of a batch, in its order, with where it is (Waiting -> Moving -> Moved | NotChanged | Unconfirmed; NotStarted = the batch
-- stopped before it; RolledBack = a later roll back took it back), what it changes (PairsJson: the pairs, or the groups assigned / unassigned) and the
-- eps.TgtSwitch row that wrote it (SwitchId: its backup of the whole assignment list, the way back).
-- IntuneMovePair: per moved object, each old -> new group and the move time - the shadow comparison after a move reads it with eps.CaMovePair (DESIGN 24.4).
IF OBJECT_ID('eps.IntuneMoveBatch') IS NULL
CREATE TABLE eps.IntuneMoveBatch (
    BatchId       BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_IntuneMoveBatch PRIMARY KEY,
    Kind          NVARCHAR(10)   NOT NULL CONSTRAINT CK_IntuneMoveBatch_Kind CHECK (Kind IN ('move', 'rollback', 'assign')),
    RequestId     UNIQUEIDENTIFIER NULL,                  -- the person's signed request (eps.JobRequest)
    RequestedBy   NVARCHAR(320)  NOT NULL,
    Status        NVARCHAR(10)   NOT NULL CONSTRAINT CK_IntuneMoveBatch_Status CHECK (Status IN ('Running', 'Done', 'Stopped', 'Failed')),
    Total         INT            NOT NULL,
    Moved         INT            NOT NULL CONSTRAINT DF_IntuneMoveBatch_Moved DEFAULT 0,
    ResultText    NVARCHAR(1000) NULL,
    StartedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_IntuneMoveBatch_At DEFAULT SYSUTCDATETIME(),
    EndedAtUtc    DATETIME2      NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_IntuneMoveBatch_At' AND object_id = OBJECT_ID('eps.IntuneMoveBatch'))
CREATE INDEX IX_IntuneMoveBatch_At ON eps.IntuneMoveBatch (StartedAtUtc DESC) INCLUDE (Kind, Status);
IF OBJECT_ID('eps.IntuneMoveItem') IS NULL
CREATE TABLE eps.IntuneMoveItem (
    ItemId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_IntuneMoveItem PRIMARY KEY,
    BatchId       BIGINT         NOT NULL,
    Seq           INT            NOT NULL,
    ObjectId      NVARCHAR(100)  NOT NULL,                -- the Intune object (eps.TgtIntuneSnap.ObjectId)
    ObjectType    NVARCHAR(100)  NULL,                    -- its collection (configurationPolicies, mobileApps ...)
    ObjectName    NVARCHAR(400)  NOT NULL,
    ExpectedHash  CHAR(64)       NULL,                    -- its assignments as the grid showed them (Get-EpsTgtIntuneHash)
    Status        NVARCHAR(12)   NOT NULL CONSTRAINT CK_IntuneMoveItem_Status CHECK (Status IN ('Waiting', 'Moving', 'Moved', 'NotChanged', 'Unconfirmed', 'NotStarted', 'RolledBack')),
    StatusText    NVARCHAR(1000) NULL,
    PairsJson     NVARCHAR(MAX)  NULL,                    -- a move: [{ slot, from, to, fromName, toName }]; an assign: { add, remove }
    SwitchId      BIGINT         NULL,                    -- the eps.TgtSwitch row that wrote it (its BeforeJson = the backup)
    RollbackOfItemId BIGINT      NULL,                    -- a roll back: the item it takes back
    ReadBackAtUtc DATETIME2      NULL,
    UpdatedAtUtc  DATETIME2      NOT NULL CONSTRAINT DF_IntuneMoveItem_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_IntuneMoveItem_Batch' AND object_id = OBJECT_ID('eps.IntuneMoveItem'))
CREATE INDEX IX_IntuneMoveItem_Batch ON eps.IntuneMoveItem (BatchId, Seq);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_IntuneMoveItem_Object' AND object_id = OBJECT_ID('eps.IntuneMoveItem'))
CREATE INDEX IX_IntuneMoveItem_Object ON eps.IntuneMoveItem (ObjectId, ItemId) INCLUDE (Status);
IF OBJECT_ID('eps.IntuneMovePair') IS NULL
CREATE TABLE eps.IntuneMovePair (
    PairId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_IntuneMovePair PRIMARY KEY,
    ObjectId        NVARCHAR(100)  NOT NULL,
    Slot            NVARCHAR(10)   NOT NULL CONSTRAINT CK_IntuneMovePair_Slot CHECK (Slot IN ('include', 'exclude')),
    OldGroupId      UNIQUEIDENTIFIER NOT NULL,            -- the Entra dynamic group the object left (kept as the shadow)
    NewGroupId      UNIQUEIDENTIFIER NOT NULL,            -- its EPS-assigned twin the object uses now
    MovedAtUtc      DATETIME2      NOT NULL,              -- the read-back that showed the move
    ItemId          BIGINT         NOT NULL,
    RolledBackAtUtc DATETIME2      NULL,                  -- the read-back that showed the way back
    ShadowEndedAtUtc DATETIME2     NULL,
    ShadowEndedBy   NVARCHAR(320)  NULL,
    DivergedAtUtc   DATETIME2      NULL,
    DivergedText    NVARCHAR(1000) NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_IntuneMovePair_Old' AND object_id = OBJECT_ID('eps.IntuneMovePair'))
CREATE INDEX IX_IntuneMovePair_Old ON eps.IntuneMovePair (OldGroupId, NewGroupId) INCLUDE (ObjectId, MovedAtUtc, RolledBackAtUtc);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_IntuneMovePair_Object' AND object_id = OBJECT_ID('eps.IntuneMovePair'))
CREATE INDEX IX_IntuneMovePair_Object ON eps.IntuneMovePair (ObjectId, ItemId);
GO
IF NOT EXISTS (SELECT 1 FROM eps.SchemaVersion WHERE Version = 71)
INSERT INTO eps.SchemaVersion (Version, ProductVersion) VALUES (71, '2.1.162');
GO
