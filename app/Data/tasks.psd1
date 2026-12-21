# The task catalog: one entry per HaltLaunch task the app can run.
#   Id, Screen, Title, Description, Function   what it is and which function it calls
#   LocalOnly                                  cannot be sent to a VM
#   Needs                                      add-on ids the task cannot run without (HaltLaunch\Data\addons.json)
#   Coverage                                   the command whose "this check leaves out" notice the task shows (default: Id)
#   Systems                                    the systems the task is for (default: all); used by the console menu on Linux and macOS
#   Fixed                                      parameters always passed
#   Inputs                                     the fields on the screen:
#     Name, Label, Help
#     Kind       Text | Folder | File | Path (file or folder) | Number | Switch | Choice
#     Parameter  the function parameter the value goes to
#     Required   the task cannot run without it
#     Default    starting value
#     Min, Max   for Number
#     DefaultSetting  for Number: the HaltLaunch setting the box starts at. A box left at that setting is not passed, so the command's own default (the same setting) applies; a box that was changed is passed
#     Choices    for Choice: @{ Value; Label; Parameters = @{ ... } } - the parameters a choice adds
#     Suggest    'OllamaModels': offer the models on this PC in a drop-down (typing still works)
#     When       'OtherInput=Value': the field only counts (and only shows) for that choice
#                (for a Switch the value is True or False)
@{
    Tasks = @(
        @{
            Id          = 'check-repo'
            Screen      = 'Check'
            Title       = 'Check a GitHub repo'
            Description = 'Is this repo worth downloading? Run it BEFORE cloning. Looks up public information only; downloads and runs nothing.'
            Function    = 'Test-HLRepository'
            Inputs      = @(
                @{ Name = 'Url'; Label = 'Repository address'; Kind = 'Text'; Parameter = 'Url'; Required = $true
                    Help = 'Paste the GitHub address, or type owner/repo.' }
            )
        }
        @{
            Id          = 'scan-repo'
            Screen      = 'Check'
            Title       = 'Scan a cloned repo folder'
            Description = 'Check a cloned repo BEFORE running anything from it: what would run code on install, and known problems in its dependencies. Runs nothing from the repo.'
            Function    = 'Invoke-HLRepositoryScan'
            Inputs      = @(
                @{ Name = 'Path'; Label = 'Repo folder'; Kind = 'Folder'; Parameter = 'Path'; Required = $true }
                @{ Name = 'SkipOnline'; Label = 'Skip online lookups (only the checks that read files)'; Kind = 'Switch'; Parameter = 'SkipOnline' }
                @{ Name = 'InstallDependencies'; Label = 'Afterwards, offer to install the npm dependencies through Safe Chain'; Kind = 'Switch'; Parameter = 'InstallDependencies'
                    Help = 'Asks first, installs with install scripts off, and refuses if anything red was found.' }
            )
        }
        @{
            Id          = 'check-model'
            Screen      = 'Check'
            Title       = 'Check an AI model'
            Description = 'Checks model files without running the model: hashes, file format, the built-in system prompt, and that Ollama only listens on this PC.'
            Function    = 'Test-HLModel'
            Inputs      = @(
                @{ Name = 'Mode'; Label = 'What to check'; Kind = 'Choice'; Default = 'Name'; Required = $true
                    Choices = @(
                        @{ Value = 'Name'; Label = 'An Ollama model on this PC' }
                        @{ Value = 'All'; Label = 'Every Ollama model (large models take minutes)'; Parameters = @{ All = $true } }
                        @{ Value = 'Path'; Label = 'A downloaded model file or folder' }
                    ) }
                @{ Name = 'Name'; Label = 'Model name'; Kind = 'Text'; Parameter = 'Name'; Required = $true; When = 'Mode=Name'; Suggest = 'OllamaModels'
                    Help = 'For example llama3.' }
                @{ Name = 'Path'; Label = 'Model file or folder'; Kind = 'Path'; Parameter = 'Path'; Required = $true; When = 'Mode=Path' }
            )
        }
        @{
            Id          = 'check-installer'
            Screen      = 'Check'
            Title       = 'Check an installer'
            Description = 'Look at an installer (.exe / .msi) BEFORE running it: who signed it, where it came from, and a VirusTotal lookup of its hash. The file is never run or uploaded.'
            Function    = 'Test-HLInstaller'
            Inputs      = @(
                @{ Name = 'Source'; Label = 'What to check'; Kind = 'Choice'; Default = 'File'; Required = $true
                    Choices = @(
                        @{ Value = 'File'; Label = 'An installer file on this PC' }
                        @{ Value = 'Winget'; Label = 'A winget package, before downloading it' }
                    ) }
                @{ Name = 'Path'; Label = 'Installer file'; Kind = 'File'; Parameter = 'Path'; Required = $true; When = 'Source=File' }
                @{ Name = 'WingetId'; Label = 'Winget package id'; Kind = 'Text'; Parameter = 'WingetId'; Required = $true; When = 'Source=Winget'
                    Help = 'For example Git.Git.' }
                @{ Name = 'NoSandboxOffer'; Label = 'Never offer to open it in Windows Sandbox'; Kind = 'Switch'; Parameter = 'NoSandboxOffer'; When = 'Source=File' }
            )
        }
        @{
            Id          = 'check-pip'
            Screen      = 'Check'
            Title       = 'Check a Python (pip) package'
            Description = 'Check a PyPI package BEFORE installing it: look-alike names, how new it is, withdrawn versions and known vulnerabilities. Installs nothing unless you tick the box.'
            Function    = 'Test-HLPipPackage'
            Inputs      = @(
                @{ Name = 'Name'; Label = 'Package name'; Kind = 'Text'; Parameter = 'Name'; Required = $true
                    Help = 'A name, or name==version. For example requests or requests==2.32.0.' }
                @{ Name = 'Install'; Label = 'If nothing is red, install it into a virtual environment'; Kind = 'Switch'; Parameter = 'Install'
                    Help = 'Lists every package that would come with it and asks before installing. Never installs into global Python.' }
                @{ Name = 'Venv'; Label = 'Virtual environment folder'; Kind = 'Folder'; Parameter = 'Venv'; Required = $true; When = 'Install=True'
                    Help = 'Pick a folder, or type a new one; it is created after you say yes.' }
            )
        }
        @{
            Id          = 'scan-system'
            Screen      = 'Check'
            Title       = 'Scan what is already on this PC'
            Description = 'Models, services, scheduled tasks, startup items, extensions and MCP servers. Read-only. Later scans list only what is new or changed.'
            Function    = 'Invoke-HLSystemScan'
            Inputs      = @(
                @{ Name = 'Depth'; Label = 'How much'; Kind = 'Choice'; Default = 'Quick'; Required = $true
                    Choices = @(
                        @{ Value = 'Quick'; Label = 'Quick (about 2 minutes)' }
                        @{ Value = 'Full'; Label = 'Full: also code folders, programs, packages and Docker images (many minutes)'; Parameters = @{ Full = $true } }
                    ) }
                @{ Name = 'MaxVirusTotalLookups'; Label = 'VirusTotal lookups in this run'; Kind = 'Number'; Parameter = 'MaxVirusTotalLookups'; Default = 20; DefaultSetting = 'VirusTotalPerScan'; Min = 0; Max = 200; When = 'Depth=Full'
                    Help = 'Unsigned programs only, 4 a minute. 0 to 200.' }
                @{ Name = 'ShowAll'; Label = 'List every finding again, not only what changed'; Kind = 'Switch'; Parameter = 'ShowAll' }
                @{ Name = 'SkipOnline'; Label = 'Skip online lookups'; Kind = 'Switch'; Parameter = 'SkipOnline' }
            )
        }
        @{
            Id          = 'lockdown-audit'
            Screen      = 'Audit'
            Title       = 'Lockdown audit'
            Description = 'Is this PC still locked down? npm install scripts, MCP pins, global npm packages, VS Code trust, discovery services, event logs, disk encryption, the firewall, the antivirus, remote access, Safe Chain, the Claude Code hook, other package managers and Ollama. Reports only.'
            Function    = 'Invoke-HLLockdownAudit'
            Inputs      = @(
                @{ Name = 'Fix'; Label = 'Afterwards, offer the fixes that need no admin'; Kind = 'Switch'; Parameter = 'Fix'
                    Help = 'Each fix asks first and says what you give up. Admin fixes are only shown as commands for you to run.' }
            )
        }
        @{
            Id          = 'audit-extensions'
            Screen      = 'Audit'
            Title       = 'Editor and browser extensions'
            Description = 'Lists VS Code and Brave extensions with their publisher and what each may do. Flags unknown publishers, extensions not from the store, and ones that can read every website.'
            Function    = 'Get-HLExtensionAudit'
            Inputs      = @()
        }
        @{
            Id          = 'audit-mcp'
            Screen      = 'Audit'
            Title       = 'Claude Code: MCP servers, plugins and skills'
            Description = 'Lists them with source and version. Flags unpinned packages, unknown publishers, and plugins with hooks or scripts from sources not on the known list.'
            Function    = 'Get-HLMcpAudit'
            Inputs      = @(
                @{ Name = 'SkipOnline'; Label = 'Skip online lookups'; Kind = 'Switch'; Parameter = 'SkipOnline' }
            )
        }
        @{
            Id          = 'baseline'
            Screen      = 'BeforeAfter'
            Title       = 'Before: take a baseline'
            Description = 'Run BEFORE an install. Saves a snapshot of services, scheduled tasks, startup items, listening ports, local accounts and administrators.'
            Function    = 'New-HLBaseline'
            Inputs      = @(
                @{ Name = 'Label'; Label = 'Note for the file name (optional)'; Kind = 'Text'; Parameter = 'Label'
                    Help = 'For example the name of what you are about to install.' }
            )
        }
        @{
            Id          = 'post-run-check'
            Screen      = 'BeforeAfter'
            Title       = 'After: what changed?'
            Description = 'Run AFTER the install. Shows what is new or changed since the baseline and what the event logs recorded since then.'
            Function    = 'Invoke-HLPostRunCheck'
            Inputs      = @(
                @{ Name = 'Since'; Label = 'Event logs since (optional)'; Kind = 'Text'; Parameter = 'Since'
                    Help = '90m, 2h, 3d, or a date and time such as 2026-12-13 20:00. Empty: since the baseline.' }
                @{ Name = 'Baseline'; Label = 'Baseline to compare with (optional)'; Kind = 'File'; Parameter = 'Baseline'
                    Help = 'Empty: the newest baseline.' }
            )
        }
        @{
            Id          = 'watch-once'
            Screen      = 'Automation'
            Title       = 'Check Downloads now'
            Description = 'One look at the Downloads folder and the Ollama models, the same look the watcher takes: new installers, scripts, archives and models are checked. Then it stops.'
            Function    = 'Start-HLWatcher'
            LocalOnly   = $true
            Coverage    = 'check-download'
            Fixed       = @{ Once = $true }
            Inputs      = @()
        }
        @{
            Id          = 'weekly-review'
            Screen      = 'Automation'
            Title       = 'Run the weekly review now'
            Description = 'Lockdown audit, event-log review and a quick system scan, in one report. The same thing the Sunday task runs.'
            Function    = 'Invoke-HLWeeklyReview'
            LocalOnly   = $true
            Inputs      = @(
                @{ Name = 'Days'; Label = 'Days of event logs to review'; Kind = 'Number'; Parameter = 'Days'; Default = 7; DefaultSetting = 'WeeklyReviewDays'; Min = 1; Max = 31 }
                @{ Name = 'NoEmail'; Label = 'Do not send an alert email, even if something is red'; Kind = 'Switch'; Parameter = 'NoEmail'; Default = $true
                    Help = 'Unticked: a red finding sends one email from your alert account to your own address.' }
            )
        }
        @{
            Id          = 'test-alert'
            Screen      = 'Automation'
            Title       = 'Send a test alert email'
            Description = 'Sends ONE email from your alert account to your own address, to prove alerts can reach you. It contains only the PC name and the time.'
            Function    = 'Send-HLTestAlert'
            LocalOnly   = $true
            Needs       = @('email-alerts')
            Inputs      = @()
        }
        @{
            Id          = 'safe-chain'
            Screen      = 'Settings'
            Title       = 'Test Safe Chain'
            Description = 'Is Aikido Safe Chain installed, the pinned version, working for npm and pip, and switched on in PowerShell and Git Bash? Read-only.'
            Function    = 'Test-HLSafeChain'
            LocalOnly   = $true
            Needs       = @('package-protection')
            Inputs      = @(
                @{ Name = 'SkipVerify'; Label = 'Skip the "does it really block" test runs (faster)'; Kind = 'Switch'; Parameter = 'SkipVerify' }
            )
        }
        @{
            Id          = 'run-isolated'
            Screen      = 'Isolate'
            Title       = 'Run a folder in a throwaway container'
            Description = 'Runs one command on a copy of the folder inside a locked-down Docker container, then deletes the container. Nothing the code does in there is kept.'
            Function    = 'Invoke-HLIsolatedRun'
            LocalOnly   = $true
            Needs       = @('safe-box')
            Inputs      = @(
                @{ Name = 'Path'; Label = 'Folder with the code'; Kind = 'Folder'; Parameter = 'Path'; Required = $true
                    Help = 'It is mounted read-only and copied inside. Not a whole drive or your whole user folder.' }
                @{ Name = 'Command'; Label = 'Command to run'; Kind = 'Text'; Parameter = 'Command'; Required = $true
                    Help = 'For example npm test, or python main.py. It runs with no network.' }
                @{ Name = 'Install'; Label = 'Install step before the command'; Kind = 'Choice'; Default = 'None'; Required = $true
                    Help = 'An install step asks first. The network is on for that step only, the step runs through Safe Chain, and the network is switched off again before your command runs. Needs the images built below.'
                    Choices = @(
                        @{ Value = 'None'; Label = 'None: no network at any time' }
                        @{ Value = 'NpmCi'; Label = 'npm ci'; Parameters = @{ InstallStep = 'npm ci' } }
                        @{ Value = 'NpmInstall'; Label = 'npm install'; Parameters = @{ InstallStep = 'npm install' } }
                        @{ Value = 'Pip'; Label = 'pip install -r requirements.txt'; Parameters = @{ InstallStep = 'pip install -r requirements.txt' } }
                    ) }
                @{ Name = 'MemoryGB'; Label = 'Memory limit (GB)'; Kind = 'Number'; Parameter = 'MemoryGB'; Default = 4; DefaultSetting = 'IsolatedRunMemoryGB'; Min = 1; Max = 64 }
                @{ Name = 'TimeoutMinutes'; Label = 'Time limit (minutes)'; Kind = 'Number'; Parameter = 'TimeoutMinutes'; Default = 30; DefaultSetting = 'IsolatedRunMinutes'; Min = 1; Max = 1440 }
                @{ Name = 'AllowNetwork'; Label = 'Network on for the whole run (asks first)'; Kind = 'Switch'; Parameter = 'AllowNetwork'; When = 'Install=None'
                    Help = 'The code can then reach the internet and your home network for the whole run.' }
            )
        }
        @{
            Id          = 'build-image'
            Screen      = 'Isolate'
            Title       = 'Build the container images with Safe Chain inside'
            Description = 'Builds two images on this PC: the pinned official Node and Python images, each with the pinned Aikido Safe Chain installed. Asks before downloading (about 300 MB from Docker Hub and npm). Needed once, and again when a pinned version changes.'
            Function    = 'Invoke-HLIsolatedRun'
            LocalOnly   = $true
            Needs       = @('safe-box')
            Fixed       = @{ BuildImage = $true }
            Inputs      = @()
        }
        @{
            Id          = 'run-sandbox'
            Screen      = 'Isolate'
            Title       = 'Open a folder in Windows Sandbox'
            Description = 'Opens a throwaway Windows desktop with the folder on it, read-only. Networking, clipboard, printers, microphone, camera and the virtual GPU are off. Everything in the sandbox is deleted when you close it.'
            Function    = 'Invoke-HLIsolatedRun'
            Systems     = @('Windows')
            LocalOnly   = $true
            Needs       = @('safe-box')
            Fixed       = @{ Sandbox = $true }
            Inputs      = @(
                @{ Name = 'Path'; Label = 'Folder to look at (read-only in the sandbox)'; Kind = 'Folder'; Parameter = 'Path'; Required = $true }
                @{ Name = 'OutputFolder'; Label = 'Give me an output folder for the report'; Kind = 'Switch'; Parameter = 'OutputFolder'; Default = $true
                    Help = 'A new, empty folder beside the report, shown on the sandbox desktop as "Output". What you give up: programs in the sandbox can write files into that one folder. Treat what appears there as untrusted and do not run it.' }
                @{ Name = 'AllowNetwork'; Label = 'Network on (asks first)'; Kind = 'Switch'; Parameter = 'AllowNetwork'
                    Help = 'Programs in the sandbox can then reach the internet and your home network.' }
            )
        }
    )
}
