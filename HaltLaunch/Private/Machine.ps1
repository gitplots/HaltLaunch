# What kind of machine this is, read-only. Used by the override and sandbox features.
# Whether a virtualization layer is running is deliberately not used: WSL2 and Docker
# Desktop switch it on for a physical PC. Only the make and model that the firmware reports, and the user name that
# Windows Sandbox uses, are looked at.

function Get-HLComputerSystem {
    <#
    .SYNOPSIS
        Manufacturer and Model from Win32_ComputerSystem. Mocked in tests; throws when the
        system cannot be read.
    #>
    [CmdletBinding()]
    param()

    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    [pscustomobject]@{
        Manufacturer = [string]$system.Manufacturer
        Model        = [string]$system.Model
    }
}

function Get-HLCurrentUserName {
    <#
    .SYNOPSIS
        The name of the Windows account running this session. Mocked in tests.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    [string][Environment]::UserName
}

function Get-HLMachineKind {
    <#
    .SYNOPSIS
        WindowsSandbox, VirtualMachine, Physical or Unknown, with the evidence in words.
    .DESCRIPTION
        WindowsSandbox: the account is WDAGUtilityAccount. VirtualMachine: Hyper-V's
        "Virtual Machine" model from Microsoft Corporation, or VMware, VirtualBox, innotek,
        QEMU, KVM, Xen, Parallels, Bochs, or Amazon EC2 in the manufacturer or model, or the manufacturer Google together with the model
        Google Compute Engine. Any other Google machine (a Pixelbook, say) is Physical.
        Unknown: the system could not be read. Everything else is Physical.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if ((Get-HLCurrentUserName) -ieq 'WDAGUtilityAccount') {
        return [pscustomobject]@{ Kind = 'WindowsSandbox'; Evidence = 'The account is the one Windows Sandbox uses (WDAGUtilityAccount).' }
    }

    try {
        $system = Get-HLComputerSystem
    }
    catch {
        return [pscustomobject]@{ Kind = 'Unknown'; Evidence = 'The make and model of this computer could not be read.' }
    }

    $maker = [string]$system.Manufacturer
    $model = [string]$system.Model
    $name = ConvertTo-HLSafeText -Text "$maker $model".Trim() -SingleLine -MaxLength 120

    if ($model -ieq 'Virtual Machine' -and $maker -ieq 'Microsoft Corporation') {
        return [pscustomobject]@{ Kind = 'VirtualMachine'; Evidence = "The firmware reports a Hyper-V virtual machine ($name)." }
    }
    $pattern = 'VMware|VirtualBox|innotek|QEMU|\bKVM\b|\bXen\b|Parallels|Bochs|Amazon EC2'
    # Google makes physical PCs too: only Google's cloud VM (maker Google, model Google Compute Engine) counts.
    $googleCloud = ($maker -ieq 'Google' -and $model -ieq 'Google Compute Engine')
    if ($googleCloud -or $maker -match $pattern -or $model -match $pattern) {
        return [pscustomobject]@{ Kind = 'VirtualMachine'; Evidence = "The firmware reports a virtual machine ($name)." }
    }

    [pscustomobject]@{ Kind = 'Physical'; Evidence = "The firmware reports a physical computer ($name)." }
}
