# EntraPolicySuite 2.0 -- ONE image for everything (DESIGN §2): the tick job and every work job run
# tools/eps-engine/job-entry.ps1 and differ only by EPS_JOB; the web app is EPS_JOB = Web (tools/eps-web, behind the
# shared sign-in front, which is its own pinned image in the same revision).
# Built in the customer's own registry (ACR Basic; az acr build / the registry's build task - nothing is built on a workstation).
#
# Build context = repo root:
#   docker build -f SOLUTIONS/EntraPolicySuite/tools/eps-engine/Dockerfile -t <acr>/eps-engine:<version> .
#
# PIM's image rules, copied (tools/pim-manager/Dockerfile):
#   * REST only, NO PowerShell module and no az CLI (framework NO-AZ). The SQL data plane has no REST API, so the TDS
#     driver is a pinned .NET ASSEMBLY (Microsoft.Data.SqlClient), not a module - EPS-SqlStore Add-Types it from
#     $env:EPS_SQLCLIENT_DLL. The gallery tooling is removed, so a module cannot even be installed at runtime.
#   * base images PINNED BY DIGEST (a tag is a mutable pointer). To refresh: read the registry's digest for the tag
#     (HEAD https://mcr.microsoft.com/v2/<repo>/manifests/<tag> -> Docker-Content-Digest), replace it here.
#     IMAGE-PATCH-1 (framework, owner 2026-11-10: "we need to include this in the framework so we immediately patch images
#     when this happens"): every pin is refreshed weekly and at once on a fixable High / Critical finding, and the runtime
#     stage takes the OS security updates at build (apt-get upgrade only - no package is ever added), so an image built today
#     carries today's fixed packages even when the base tag has not moved. Refreshed 2026-11-10.
#   * IMAGE-PATCH-1 point 0 (owner 2026-11-10: "this is very critical and approved. each solution must move to .net 10 +
#     latest ps you mentioned"; "i dont understand why we download ps from ms if it is included in image"): .NET 8 and
#     PowerShell 7.4 reached end of support on 2026-11-10. Every stage is mcr.microsoft.com/dotnet/sdk:10.0-noble by
#     digest - it SHIPS PowerShell 7.6 LTS and the .NET team rebuilds it on every security update. No package is
#     installed; the build FAILS unless pwsh reports 7.6.x.
#   * the solution tree is PRUNED in a build stage (tests, fixtures, internal, output, docs never reach a layer).
#   * the image runs as a NON-ROOT user (uid/gid 10001). It writes only to the temp directory.
# tests/Test-EpsContainerImage.ps1 checks every one of these rules.

# ---- stage 1: the pinned SQL driver assembly (no PS module) ----
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS sqldriver
WORKDIR /drv
RUN dotnet new classlib -n shim -o shim \
 && cd shim \
 && dotnet add package Microsoft.Data.SqlClient --version 5.2.2 \
 && dotnet publish -c Release -o /drv/out \
 && test -f /usr/share/zoneinfo/Europe/Copenhagen

# ---- stage 1b (2.1.42, framework c5704c10): MICROSOFT's token library, pinned - the web app and the engine verify a
# person's token with Microsoft.IdentityModel.JsonWebTokens (no hand-written JWT code). Its own folder (never mixed with
# the SQL driver's copies); every file's SHA-256 is checked here, so a different build of the package fails the image.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS idm
WORKDIR /idm
RUN dotnet new classlib -n shim -o shim \
 && cd shim \
 && dotnet add package Microsoft.IdentityModel.JsonWebTokens --version 8.14.0 \
 && dotnet publish -c Release -o /idm/out \
 && cd /idm/out \
 && echo "7761c80de8e9cb0f01d74ffcddd3fc620e1cc92bddc6f7fcacc342acfb0077d2  Microsoft.IdentityModel.JsonWebTokens.dll" | sha256sum -c - \
 && echo "da667d128077d2ae0141a562e73871db157639747fbfa30d0ebdb693adce718a  Microsoft.IdentityModel.Tokens.dll" | sha256sum -c - \
 && echo "3fe5d858fe4a698281cad38a9535b535ed626a874d060a6763c085544b1089ee  Microsoft.IdentityModel.Logging.dll" | sha256sum -c - \
 && echo "24e97b54b6b5c234a124a336757e3116617ac6c30b655cdae74517dc2ecb5746  Microsoft.IdentityModel.Abstractions.dll" | sha256sum -c - \
 && mkdir -p /idm/keep \
 && cp Microsoft.IdentityModel.JsonWebTokens.dll Microsoft.IdentityModel.Tokens.dll Microsoft.IdentityModel.Logging.dll Microsoft.IdentityModel.Abstractions.dll /idm/keep/
# ---- stage 2: the solution tree, pruned to what runs in a container ----
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS src
# 2.1.123 (SHARED-IMAGE-JOB-MERGE-1): TWO build contexts build this file - the repo root (the install and the update job:
# SOLUTIONS/EntraPolicySuite in it) and the release archive itself (Invardia's shared image-update job: the solution's files at
# its root). Both end as the same tree in /src/EntraPolicySuite; this build stage never ships (the runtime copies the pruned tree).
COPY . /ctx
RUN mkdir -p /src \
 && if [ -d /ctx/SOLUTIONS/EntraPolicySuite ]; then mv /ctx/SOLUTIONS/EntraPolicySuite /src/EntraPolicySuite; else mv /ctx /src/EntraPolicySuite; fi
WORKDIR /src/EntraPolicySuite
RUN rm -rf tests internal output docs CLAUDE.md \
 && rm -f engine/_shared/vendor/customer-trust/*.Tests.ps1 engine/_shared/vendor/support-query/*.Tests.ps1 \
 && test -f VERSION \
 && test -f tools/eps-engine/job-entry.ps1 && test -f tools/eps-engine/image-update-start.ps1 && test -f tools/eps-engine/image-update-report-switch.ps1 \
 && test -f tools/eps-web/Start-EpsWeb.ps1 \
 && test -f tools/eps-web/www/index.html \
 && { test -f "whats-new/$(tr -d '\r\n' < VERSION).json" || tr -d '\r\n' < VERSION | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; } \
 && test -f tools/eps-web/www/whatsnew/whats-new.js \
 && test -f sql/eps-schema.sql \
 && test -f engine/conditions/catalog.json \
 && test -f engine/settings/catalog.json && test -f engine/settings/security-lane-texts.json \
 && test -f engine/ca/templates.json \
 && test -f engine/ca/graph-enums.json \
 && test -f engine/onboarding/defaults.json \
 && test -f engine/rights/eps-rights.json \
 && test -f engine/intune/inv-intune-baseline.json && test -f engine/intune/proven.json \
 && test -f engine/authreg/eps-auth-baseline.json && test -f engine/authreg/proven.json \
 && test -f engine/uplink/setup-catalog.json && test -f engine/_shared/EPS-UplinkKinds.ps1 && test -f engine/_shared/EPS-Health.ps1 \
 && for f in EPS-ApiTiers EPS-WebAppApi EPS-Conditions EPS-TagEngine EPS-FastEval EPS-V1Import EPS-SqlStore EPS-Guard EPS-Graph EPS-Exchange EPS-TagJob EPS-TagWords EPS-Scheduler EPS-TamperMonitor EPS-HybridWorker EPS-WorkerPage EPS-BreakGlassPage EPS-AuthRegTap EPS-Exposure EPS-WorkerDrain EPS-Mail EPS-WebAuth EPS-Audit EPS-Settings EPS-Rules EPS-CaAnalyzer EPS-SignInWatch EPS-DeployReady EPS-CaManage EPS-CaWrite EPS-CaOptions EPS-Backup EPS-Onboarding EPS-GroupManage EPS-GroupWrite EPS-OnboardManage EPS-OnboardWrite EPS-IdentityReport EPS-SignInMethods EPS-LogAnalytics EPS-WebApi EPS-ConfigEngine EPS-Uplink EPS-Updater EPS-UpdateApply EPS-SupportAccess EPS-Arm EPS-ArmList EPS-DbInit EPS-Install EPS-InstallWeb EPS-InstallNetwork EPS-JobRename InvardiaUpdate.verify EPS-Licence EPS-SupportRead EPS-SupportQuery EPS-Watchdog EPS-SqlAdminPersons EPS-RightsLive EPS-Wizard EPS-DirectoryEngine EPS-TgtModel EPS-TgtSync EPS-TgtDelegation EPS-TgtMembership EPS-TgtJudge EPS-TgtMembershipScale EPS-TgtSwitch EPS-TgtReports EPS-TgtWebBridge EPS-CaMove EPS-IntuneMove EPS-GroupPairs EPS-IntuneBaseline EPS-AuthRegistration EPS-AuthRegWaves EPS-PasskeyView EPS-PasskeyState EPS-UplinkKinds EPS-Health EPS-CustomerTrust EPS-CustomerTrustText EPS-TlsExempt EPS-SupportChange EPS-ImageUpdate; do test -f engine/_shared/$f.ps1 || exit 1; done \
 && test -f engine/_shared/parts/PartStorage.ps1 && test -f engine/_shared/parts/PartCore.ps1 && test -f engine/_shared/parts/PartWorker.ps1 && test -f engine/_shared/parts/PartSql.ps1 \
 && test -f engine/_shared/vendor/customer-trust/CustomerTrust.ps1 \
 && test -f engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1 && test -f engine/_shared/vendor/image-update/VERSION && test -f engine/_shared/vendor/image-update/SHA256SUMS.txt \
 && test -f engine/_shared/vendor/support-query/SupportQuery.ps1 && test -f engine/_shared/vendor/support-query/VERSION && test -f engine/_shared/vendor/support-query/support-signing-keys.json && test -f engine/_shared/vendor/support-query/SHA256SUMS.txt && test -f engine/support-query/eps-support-query-pack.json && test -f sql/eps-supportread.sql

# ---- stage 3: runtime ----
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e

# IMAGE-PATCH-1: the OS security updates at build (the base tag has not moved since it was pinned, its packages have).
# Upgrade only - no package is added; the package lists are removed so no apt state ships in the layer.
# 2.1.116 (Defender High, Microsoft.Bcl.Cryptography 10.0.2): the SDK's developer tools (DotnetTools: dotnet-user-jwts,
# user-secrets, watch, dev-certs) are never used in this image and carried that package - removed; the build FAILS if any
# Microsoft.Bcl.Cryptography assembly is still in the image.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/share/dotnet/sdk/*/DotnetTools \
 && pwsh -NoLogo -NoProfile -NonInteractive -Command '$v = $PSVersionTable.PSVersion; if ($v.Major -ne 7 -or $v.Minor -ne 6) { throw "PowerShell $v, not 7.6 LTS" }; if ([Environment]::Version.Major -ne 10) { throw ".NET $([Environment]::Version), not 10" }; Write-Host "PowerShell $v on .NET $([Environment]::Version)"'

# NO gallery / SDK module and NO az CLI in the image (framework NO-AZ, PIM §100.52): the gallery tooling and PSReadLine
# are removed; the build FAILS if any banned module or an az binary is still there.
RUN pwsh -NoLogo -NoProfile -NonInteractive -Command '$ErrorActionPreference = "Stop"; \
    $drop = @("PowerShellGet", "PackageManagement", "Microsoft.PowerShell.PSResourceGet", "PSReadLine"); \
    $isBanned = { param($n) ($drop -contains $n) -or ($n -like "Az") -or ($n -like "Az.*") -or ($n -like "Microsoft.Graph*") -or ($n -like "ExchangeOnline*") -or ($n -like "SqlServer*") -or ($n -like "ActiveDirectory*") }; \
    foreach ($p in @($env:PSModulePath -split ":" | Where-Object { $_ -and (Test-Path -LiteralPath $_) })) { \
        Get-ChildItem -LiteralPath $p -Directory | Where-Object { & $isBanned $_.Name } | Remove-Item -Recurse -Force }; \
    $left = @(Get-Module -ListAvailable | Where-Object { & $isBanned $_.Name } | ForEach-Object { $_.Name } | Sort-Object -Unique); \
    if ($left.Count) { throw ("modules still in the image: " + ($left -join ", ")) }; \
    if (Get-Command az -CommandType Application -ErrorAction SilentlyContinue) { throw "the az CLI is in the image" }; \
    Write-Host "module strip ok"'

RUN groupadd --system --gid 10001 eps \
 && useradd --system --uid 10001 --gid 10001 --create-home --home-dir /home/eps --shell /usr/sbin/nologin eps \
 && mkdir -p /app && chown -R 10001:10001 /app

COPY --from=sqldriver /drv/out/*.dll /opt/sqlclient/
ENV EPS_SQLCLIENT_DLL=/opt/sqlclient/Microsoft.Data.SqlClient.dll
COPY --from=idm /idm/keep/*.dll /opt/identitymodel/
ENV EPS_IDENTITYMODEL_DIR=/opt/identitymodel

# the time-zone database: the PowerShell base image has none, so a 'daily 01:00' schedule in Platform.TimeZone
# (e.g. Europe/Copenhagen) could not be computed (found live 2026-10-31: "schedule error ... not found"). Copied from
# the pinned SDK stage - no package install, the build stays pinned.
COPY --from=sqldriver /usr/share/zoneinfo /usr/share/zoneinfo

WORKDIR /app
COPY --from=src --chown=10001:10001 /src/EntraPolicySuite /app/EntraPolicySuite
ENV HOME=/home/eps

# 2.1.116: AFTER every COPY - the build FAILS if any Microsoft.Bcl.Cryptography assembly is in the image (from the base or a
# copied stage); fails closed: a find that cannot run fails the build too (set -e on the command substitution)
RUN set -e; left=$(find / -xdev -iname 'Microsoft.Bcl.Cryptography*.dll' -print); if [ -n "$left" ]; then echo "Microsoft.Bcl.Cryptography is in the image: $left"; exit 1; fi; echo "Bcl.Cryptography check ok"

# the version the image was built from, so the updater can tell whether a rebuild is needed
ARG EPS_CONTENT_HASH=""
ENV EPS_CONTENT_HASH=$EPS_CONTENT_HASH
# 2.1.131 HEARTBEAT-FIELDS v10: the source commit the image is built from (the release package's changed-components.json
# names it; the build passes it) as the OCI revision label - the updater reads it back for Update.runningImages[].commit.
# Not passed (an older package, a rebuild without the argument) = an empty label = the field left out.
ARG EPS_SOURCE_COMMIT=""
LABEL org.opencontainers.image.revision="${EPS_SOURCE_COMMIT}"

USER 10001:10001
ENTRYPOINT ["pwsh","-NoProfile","-NonInteractive","-File","/app/EntraPolicySuite/tools/eps-engine/job-entry.ps1"]
