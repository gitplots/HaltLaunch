# Task 6 of the overrides plan: the typed-phrase question and the machine check.
# Nothing here depends on this PC: Get-HLComputerSystem is mocked.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
}

Describe 'Confirm-HLTypedPhrase' {
    AfterEach { Set-HLConfirmHandler }

    It 'passes the question, what is given up and the phrase to the handler' {
        $script:seen = $null
        Set-HLConfirmHandler -Handler { param($Question, $GivesUp, $Phrase) $script:seen = "$Question|$GivesUp|$Phrase"; 'I accept the risk' }
        InModuleScope HaltLaunch { Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'I accept the risk' } | Should -BeTrue
        $script:seen | Should -Be 'q|g|I accept the risk'
    }

    It 'accepts the phrase with other case and with spaces around it' {
        Set-HLConfirmHandler -Handler { '  i ACCEPT the risk ' }
        InModuleScope HaltLaunch { Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'I accept the risk' } | Should -BeTrue
    }

    It 'treats <Name> as No' -ForEach @(
        @{ Name = 'a different sentence'; Handler = { 'I accept' } }
        @{ Name = 'the phrase with extra words'; Handler = { 'I accept the risk now' } }
        @{ Name = 'the boolean $true'; Handler = { $true } }
        @{ Name = 'nothing'; Handler = { } }
        @{ Name = 'two values'; Handler = { 'I accept the risk'; 'I accept the risk' } }
        @{ Name = 'an error'; Handler = { throw 'boom' } }
        @{ Name = 'an empty string'; Handler = { '' } }
        @{ Name = 'a two-argument handler that says $true'; Handler = { param($Question, $GivesUp) $null = $Question, $GivesUp; $true } }
    ) {
        Set-HLConfirmHandler -Handler $Handler
        InModuleScope HaltLaunch { Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'I accept the risk' } | Should -BeFalse
    }

    It 'does not call the handler in an unattended run' {
        $script:called = $false
        Set-HLConfirmHandler -Handler { $script:called = $true; 'I accept the risk' }
        InModuleScope HaltLaunch {
            Invoke-HLUnattended -Script { Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'I accept the risk' }
        } | Should -BeFalse
        $script:called | Should -BeFalse
    }

    It 'is No when there is no console to ask on' {
        # The test host cannot be asked; Read-Host failing must give No, not an error.
        InModuleScope HaltLaunch {
            Mock Read-Host { throw 'no console' }
            Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'x' | Should -BeFalse
        }
    }

    It 'reads the console answer and compares it to the phrase' {
        InModuleScope HaltLaunch {
            Mock Read-Host { 'go ahead' }
            Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'go ahead' | Should -BeTrue
            Mock Read-Host { 'no' }
            Confirm-HLTypedPhrase -Question 'q' -GivesUp 'g' -Phrase 'go ahead' | Should -BeFalse
        }
    }
}

Describe 'Confirm-HLContinue with the third handler argument' {
    AfterEach { Set-HLConfirmHandler }

    It 'passes an empty phrase for a yes/no question and still needs exactly $true' {
        $script:args3 = $null
        Set-HLConfirmHandler -Handler { $script:args3 = @($args); $true }
        InModuleScope HaltLaunch { Confirm-HLContinue -Question 'q' -GivesUp 'g' } | Should -BeTrue
        $script:args3.Count | Should -Be 3
        $script:args3[2] | Should -Be ''
    }

    It 'still treats an old two-argument handler as before' {
        Set-HLConfirmHandler -Handler { param($Question, $GivesUp) $null = $Question, $GivesUp; $true }
        InModuleScope HaltLaunch { Confirm-HLContinue -Question 'q' } | Should -BeTrue
    }
}

Describe 'Get-HLMachineKind' {
    BeforeAll {
        function Get-Kind([string]$Manufacturer, [string]$Model, [string]$User = 'someone', [switch]$Fail) {
            InModuleScope HaltLaunch -Parameters @{ M = $Manufacturer; D = $Model; U = $User; F = [bool]$Fail } {
                param($M, $D, $U, $F)
                $null = $M, $D, $U, $F
                if ($F) { Mock Get-HLComputerSystem { throw 'cim failed' } }
                else { Mock Get-HLComputerSystem { [pscustomobject]@{ Manufacturer = $M; Model = $D } } }
                Mock Get-HLCurrentUserName { $U }
                Get-HLMachineKind
            }
        }
    }

    It 'gives Physical for this PC''s kind of values' {
        (Get-Kind 'LENOVO' '82XV').Kind | Should -Be 'Physical'
        (Get-Kind 'Micro-Star International Co., Ltd.' 'MS-7E07').Kind | Should -Be 'Physical'
    }
    It 'gives WindowsSandbox for the sandbox user' {
        (Get-Kind 'Microsoft Corporation' 'Virtual Machine' 'WDAGUtilityAccount').Kind | Should -Be 'WindowsSandbox'
    }
    It 'gives VirtualMachine for <Name>' -ForEach @(
        @{ Name = 'Hyper-V'; M = 'Microsoft Corporation'; D = 'Virtual Machine' }
        @{ Name = 'VMware'; M = 'VMware, Inc.'; D = 'VMware7,1' }
        @{ Name = 'VirtualBox'; M = 'innotek GmbH'; D = 'VirtualBox' }
        @{ Name = 'QEMU'; M = 'QEMU'; D = 'Standard PC (Q35 + ICH9, 2009)' }
        @{ Name = 'KVM'; M = 'Red Hat'; D = 'KVM' }
        @{ Name = 'Xen'; M = 'Xen'; D = 'HVM domU' }
        @{ Name = 'Parallels'; M = 'Parallels Software International Inc.'; D = 'Parallels Virtual Platform' }
        @{ Name = 'Bochs'; M = 'Bochs'; D = 'Bochs' }
        @{ Name = 'EC2'; M = 'Amazon EC2'; D = 'm5.large' }
        @{ Name = 'Google'; M = 'Google'; D = 'Google Compute Engine' }
    ) {
        $result = Get-Kind $M $D
        $result.Kind | Should -Be 'VirtualMachine'
        $result.Evidence | Should -Not -BeNullOrEmpty
    }
    It 'gives Physical for a Google-made PC that is not Google Compute Engine' {
        (Get-Kind 'Google' 'Pixelbook Go').Kind | Should -Be 'Physical'
        (Get-Kind 'Google' 'Google Pixelbook').Kind | Should -Be 'Physical'
    }
    It 'matches Google Compute Engine without regard to case' {
        (Get-Kind 'google' 'google compute engine').Kind | Should -Be 'VirtualMachine'
    }
    It 'does not call a Microsoft physical machine a VM' {
        (Get-Kind 'Microsoft Corporation' 'Surface Laptop 5').Kind | Should -Be 'Physical'
    }
    It 'gives Unknown when the system cannot be read' {
        (Get-Kind '' '' -Fail).Kind | Should -Be 'Unknown'
    }
    It 'never uses HypervisorPresent' {
        (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Private\Machine.ps1')) | Should -Not -Match 'Hypervisor' -Because 'WSL2 makes that flag true on a physical PC'
    }
}
