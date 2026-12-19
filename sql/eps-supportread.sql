-- Entra Policy Suite - the support read views (framework PRIVATE-SUPPORT-READ-1 v2 point 3; EPS's agreed view list,
-- internal/support-read-views.md; owner decision 15f4b90b). Deployed by the database setup job caj-eps-dbinit AFTER the
-- shared helper's journal script (which makes the schema epssupportread, owned by the owner of schema eps), one batch per
-- view, each batch starting with its CREATE line (the stored definition is that text: its SHA-256 is the pack query's
-- viewSha256, computed at build by tools/build/Update-EpsSupportQueryPack.ps1 and checked again by the job at start).
-- Rules for every view here: views only, no user function or synonym, a last-N limit in the view, metadata only, the person
-- who acted only as ActorHash (16 hex of SHA2_256 of the lower-cased name), never personal directory data, backups, keys or
-- signed requests. A comment-only batch (this one) is skipped by the deploy.
GO
CREATE OR ALTER VIEW [epssupportread].[v_runs]
AS
SELECT TOP (500) r.RunId, r.Job, r.Mode, r.Status, r.StartedAtUtc, r.EndedAtUtc, LEFT(r.HeldReason, 500) AS HeldReason,
  r.Objects, r.Planned, r.Overwrites, r.Applied, r.Failed, r.Skipped, r.UndoOfRunId
FROM eps.Run AS r
ORDER BY r.StartedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_run_log_counts]
AS
SELECT l.RunId, l.Level, COUNT_BIG(*) AS Lines, MIN(l.AtUtc) AS FirstAtUtc, MAX(l.AtUtc) AS LastAtUtc
FROM eps.RunLog AS l
WHERE l.RunId IN (SELECT TOP (500) r.RunId FROM eps.Run AS r ORDER BY r.StartedAtUtc DESC)
GROUP BY l.RunId, l.Level;
GO
CREATE OR ALTER VIEW [epssupportread].[v_jobs]
AS
SELECT TOP (100) j.Job, j.Schedule, j.AcaJobName, j.Enabled, j.LastStartedUtc, j.LastStartResult, j.UpdatedAtUtc
FROM eps.JobSchedule AS j
WHERE j.Job <> N'UpdateNowForce'
ORDER BY j.Job;
GO
CREATE OR ALTER VIEW [epssupportread].[v_monitors]
AS
SELECT TOP (100) m.Name, m.Schedule, m.Enabled, m.LastStartedUtc, m.LastStartResult, m.UpdatedAtUtc
FROM eps.CaMonitor AS m
ORDER BY m.UpdatedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_settings]
AS
SELECT TOP (500) s.Name, s.Feature, LEFT(s.Value, 300) AS Value, s.UpdatedAtUtc
FROM eps.Setting AS s
WHERE s.Name LIKE N'update-%'
   OR s.Name IN (N'Platform.TimeZone', N'Platform.JobsEnabled', N'Platform.WebAppAlwaysOn', N'Platform.AutoRaiseSizes',
     N'Security.SignedRequests', N'UserTagging.Enabled', N'CommitQueue.Enabled', N'CommitQueue.SecondApprover', N'UserTagging.Mode',
     N'UserTagging.RunOnDirectoryChange', N'UserTagging.Guard.MaxChanges', N'UserTagging.Guard.MaxChangesPercent',
     N'UserTagging.Guard.MaxOverwrites', N'UserTagging.Guard.MaxOverwritesPercent', N'Guard.Mail.Enabled', N'Guard.Release.Enabled',
     N'Anomaly.Percent', N'Anomaly.Minimum', N'Anomaly.Mail.Enabled', N'DeviceTagging.Enabled', N'DeviceTagging.Mode',
     N'DeviceTagging.RunOnDirectoryChange', N'DeviceTagging.Guard.MaxChanges', N'DeviceTagging.Guard.MaxChangesPercent',
     N'DeviceTagging.Guard.MaxOverwrites', N'DeviceTagging.Guard.MaxOverwritesPercent', N'TamperMonitor.Enabled', N'TamperMonitor.AutoRestore',
     N'CAPolicyAnalyzer.Enabled', N'CA.Monitoring.Enabled', N'CA.GroupTargetingMethod', N'CA.GroupType', N'Names.Chosen', N'GetStarted.OldVersionTags', N'GetStarted.OldVersionTaggingStopped', N'NamedLocations.Enabled', N'IdentityReport.Enabled',
     N'SignInMethods.Enabled', N'SignInMethods.Scope', N'SignInMethods.MaxAgeDays', N'SignInMethods.FillMinutes', N'IdentityReport.KeepRuns',
     N'IdentityReport.MailWorkbook', N'IdentityReport.LogAnalytics.Enabled', N'IdentityReport.DeviceCountWindowDays',
     N'IdentityReport.InactiveDays', N'IdentityReport.LongInactiveDays', N'IdentityReport.GuestInactiveDays',
     N'IdentityReport.NewHireGraceDays', N'IdentityReport.HireDateAttribute', N'Uplink.Enabled', N'Uplink.Alerts.Enabled',
     N'Uplink.Guard.Enabled', N'Uplink.Setup.Enabled', N'Uplink.Health.Enabled', N'Uplink.LastRunByVersion.Enabled',
     N'Uplink.Health.MarginEntraPercent', N'Uplink.Health.MarginDevicesPercent', N'Update.Enabled', N'ProStale.InactiveDays',
     N'ProStale.NeverSignedInDays', N'ProStale.DisableEnabled', N'HybridWorker.StaleMinutes', N'Log.Level.UserTagging',
     N'Log.Level.DeviceTagging', N'Log.Level.IdentityReport', N'Log.Level.CAPolicyAnalyzer', N'Log.Level.NamedLocations',
     N'Log.Level.Uplink', N'Log.Level.Update', N'Log.Level.Backup', N'Log.KeepDays', N'Backup.Enabled', N'Backup.RetentionDays',
     N'CaOptions.Enabled', N'TargetingSync.Enabled', N'TargetingMembership.Enabled', N'TargetingSwitch.Enabled', N'TargetingReports.Enabled',
     N'Targeting.Membership.EpsFillsGroups', N'Targeting.Membership.Freeze.CA', N'Targeting.Membership.Freeze.Intune',
     N'Targeting.Membership.Freeze', N'Targeting.Stop.Percent', N'Targeting.Stop.Absolute', N'Targeting.Stop.Floor',
     N'Targeting.Stop.ExcludeAddPercent', N'Targeting.Stop.ExcludeAddAbsolute', N'Targeting.Stop.FirstFill', N'Targeting.MassWipe.Percent',
     N'Targeting.Membership.ResumeMaxMinutes', N'Targeting.Membership.PartitionAbove', N'Targeting.Report.CaPilot.Schedule',
     N'Targeting.Report.CaGuidanceGaps.Schedule', N'Targeting.Report.CaWrongTargeting.Schedule', N'Targeting.Report.CaBreakGlass.Schedule',
     N'Targeting.Report.IntunePilot.Schedule', N'Targeting.Report.IntuneUnassigned.Schedule', N'Targeting.Report.CoverageGap.Schedule',
     N'ProPolicyCode.Provider', N'GetStarted.ImportNotNeeded', N'GetStarted.BreakGlassLater', N'GetStarted.WebAppCaConfirmed')
ORDER BY s.Name;
GO
CREATE OR ALTER VIEW [epssupportread].[v_licence]
AS
SELECT TOP (1) l.ClaimAction, LEFT(l.ClaimMessage, 300) AS ClaimMessage, l.ClaimAtUtc, l.RequestStatus,
  LEFT(l.RequestMessage, 300) AS RequestMessage, l.RequestAtUtc, l.NextPollUtc, l.SupersededBy, l.UsersInScope, l.UsageState, l.SetAtUtc
FROM eps.License AS l
WHERE l.Id = 1
ORDER BY l.Id;
GO
CREATE OR ALTER VIEW [epssupportread].[v_workers]
AS
SELECT TOP (50) w.WorkerName, w.Machine, w.Version, w.LastSeenUtc, LEFT(w.LastResult, 300) AS LastResult,
  LEFT(w.UpdateResult, 300) AS UpdateResult, w.UpdateAtUtc
FROM eps.WorkerHeartbeat AS w
ORDER BY w.LastSeenUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_uplink_state]
AS
SELECT TOP (100) u.Name, LEFT(u.Value, 300) AS Value, u.UpdatedAtUtc
FROM eps.UplinkState AS u
WHERE u.Name IN (N'health', N'setup', N'guard', N'webapp.health', N'webapp.arm', N'web.probes.mismatch', N'update-head-check')
   OR u.Name LIKE N'kindwait:%'
ORDER BY u.Name;
GO
CREATE OR ALTER VIEW [epssupportread].[v_audit]
AS
SELECT TOP (1000) a.Id, a.TsUtc, a.Action, a.ActorSource,
  CASE WHEN a.Actor IS NULL THEN NULL ELSE LOWER(LEFT(CONVERT(varchar(64), HASHBYTES('SHA2_256', LOWER(a.Actor)), 2), 16)) END AS ActorHash,
  CASE WHEN a.Target IS NULL THEN NULL ELSE LOWER(LEFT(CONVERT(varchar(64), HASHBYTES('SHA2_256', LOWER(a.Target)), 2), 16)) END AS TargetHash,
  a.Outcome, a.WhatIf, a.CorrelationId, a.RunId
FROM eps.AuditEvent AS a
ORDER BY a.TsUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_config_changes]
AS
SELECT TOP (500) c.ChangeId, c.AtUtc,
  CASE WHEN c.Actor IS NULL THEN NULL ELSE LOWER(LEFT(CONVERT(varchar(64), HASHBYTES('SHA2_256', LOWER(c.Actor)), 2), 16)) END AS ActorHash,
  c.Entity, c.Action, c.Source
FROM eps.ConfigChange AS c
ORDER BY c.AtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_support_events]
AS
SELECT TOP (100) e.SupportEventId, e.ReceivedAtUtc, e.LastSeenUtc, e.State, e.AccessLevel, e.TicketNumber, e.MaxUntilUtc
FROM eps.SupportEvent AS e
ORDER BY e.ReceivedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_targeting_sync]
AS
SELECT TOP (50) t.Part, t.LastRunUtc, t.Result, LEFT(t.Reason, 300) AS Reason, t.Items, t.RunId
FROM eps.TgtSyncState AS t
ORDER BY t.Part;
GO
CREATE OR ALTER VIEW [epssupportread].[v_managed_groups]
AS
SELECT TOP (200) g.Name, g.ObjectId, g.Found, g.Dynamic, g.Processing, g.Members, LEFT(g.Error, 300) AS Error, g.CheckedAtUtc
FROM eps.ManagedGroup AS g
ORDER BY g.CheckedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_ca_policies]
AS
SELECT TOP (500) p.PolicyId, p.DisplayName, p.State, p.ModifiedAtUtc, p.SeenAtUtc
FROM eps.CaPolicy AS p
ORDER BY p.ModifiedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_onboarding]
AS
SELECT TOP (100) o.CheckId, o.Step, o.Item, o.Title, o.State, o.CheckedAtUtc
FROM eps.OnboardingCheck AS o
ORDER BY o.CheckId;
GO
CREATE OR ALTER VIEW [epssupportread].[v_tamper_counts]
AS
SELECT CONVERT(date, t.FoundAtUtc) AS Day, t.ObjectType, t.Severity, t.Status, COUNT_BIG(*) AS Events
FROM eps.TamperEvent AS t
WHERE t.FoundAtUtc >= DATEADD(DAY, -30, SYSUTCDATETIME())
GROUP BY CONVERT(date, t.FoundAtUtc), t.ObjectType, t.Severity, t.Status;
GO
CREATE OR ALTER VIEW [epssupportread].[v_schema]
AS
SELECT TOP (50) v.Version, v.AppliedAtUtc, v.ProductVersion
FROM eps.SchemaVersion AS v
ORDER BY v.AppliedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_security_image]
AS
SELECT TOP (50) s.SecurityImageReleaseId, s.Product, s.Version, s.DetectedAtUtc, s.StartedAtUtc, s.RingsJson, s.HoursToNewestRing,
  s.NewestRing, s.InProgress, s.Replaced, LEFT(s.What, 300) AS What, s.FetchedAtUtc
FROM eps.SecurityImageRelease AS s
ORDER BY s.DetectedAtUtc DESC;
GO
CREATE OR ALTER VIEW [epssupportread].[v_support_query_install]
AS
SELECT TOP (1) i.InstallId, i.EnvironmentId, i.ReaderClientId, a.AppId AS SupportAppId,
  CASE a.Level WHEN N'read' THEN 'metadata' WHEN N'troubleshoot' THEN 'troubleshoot' WHEN N'setup' THEN 'troubleshoot' ELSE 'off' END AS ConsentLevel
FROM (SELECT 1 AS One) AS x
LEFT JOIN eps.SupportQueryInstall AS i ON i.Id = 1
LEFT JOIN eps.SupportAccess AS a ON a.Id = 1
ORDER BY x.One;
