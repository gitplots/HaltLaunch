# The Linux test bed for HaltLaunch: Microsoft's .NET SDK image (it includes PowerShell 7),
# pinned by digest, plus the two test tools from the PowerShell Gallery, pinned by version.
# tools/Invoke-LinuxChecks.ps1 builds and uses it. The tests run as a normal user, not root.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e
RUN pwsh -NoProfile -Command "Set-PSRepository PSGallery -InstallationPolicy Trusted; Install-Module Pester -RequiredVersion 5.9.2 -Scope AllUsers -Force -SkipPublisherCheck; Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope AllUsers -Force"
RUN apt-get update && apt-get install -y --no-install-recommends git attr libsecret-tools gnome-keyring dbus && rm -rf /var/lib/apt/lists/* && useradd --create-home --shell /bin/bash tester
USER tester
WORKDIR /home/tester
