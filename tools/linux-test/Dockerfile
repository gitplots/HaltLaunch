# The Linux test bed for HaltLaunch: Microsoft's .NET SDK image (it includes PowerShell 7),
# pinned by digest, plus the two test tools from the PowerShell Gallery, pinned by version.
# tools/Invoke-LinuxChecks.ps1 builds and uses it. The tests run as a normal user, not root.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60
RUN pwsh -NoProfile -Command "Set-PSRepository PSGallery -InstallationPolicy Trusted; Install-Module Pester -RequiredVersion 5.9.2 -Scope AllUsers -Force -SkipPublisherCheck; Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope AllUsers -Force"
RUN apt-get update && apt-get install -y --no-install-recommends git attr libsecret-tools gnome-keyring dbus && rm -rf /var/lib/apt/lists/* && useradd --create-home --shell /bin/bash tester
USER tester
WORKDIR /home/tester
