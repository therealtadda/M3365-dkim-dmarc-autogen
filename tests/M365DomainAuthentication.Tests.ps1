BeforeDiscovery {
    Import-Module (Join-Path $PSScriptRoot '..\M365DomainAuthentication.psm1') -Force
}

BeforeAll {
    & (Get-Module M365DomainAuthentication) {
        function script:Get-AcceptedDomain { param($ErrorAction) }
        function script:Get-DkimSigningConfig { param($ErrorAction) }
        function script:New-DkimSigningConfig { param($DomainName, $Enabled, $ErrorAction) }
        function script:Set-DkimSigningConfig { param($Identity, $Enabled, $ErrorAction) }
        function script:New-Mailbox { param([switch]$Shared, $Name, $Alias, $DisplayName, $PrimarySmtpAddress, $ErrorAction) }
        function script:Get-EXORecipient { param($Filter, [switch]$IncludeSoftDeletedRecipients, $Properties, $ResultSize, $ErrorAction) }
        function script:Get-EXOMailbox { param($Filter, $Properties, $ResultSize, $ErrorAction) }
        function script:Connect-ExchangeOnline { param($UserPrincipalName, $ShowBanner, $ErrorAction) }
        function script:Get-ConnectionInformation { param($ErrorAction) }
        function script:Disconnect-ExchangeOnline { param($ConnectionId, $Confirm, [switch]$WhatIf, $ErrorAction) }

        function script:New-TestContext {
            [pscustomobject]@{
                Domain = 'example.com'; Zone = 'example.com'; ZonePath = '/zones/example.com'; Token = 'test-token'
                Replace = $false; Addresses = @('dmarc-rua@example.com', 'dmarc-ruf@example.com')
                AcceptedDomains = @('example.com'); Resolvers = @('1.1.1.1', '8.8.8.8')
                Authorities = @('ns1.domaincontrol.com', 'ns2.domaincontrol.com'); OriginalRecords = @()
                Health = [Collections.Generic.List[object]]::new(); Actions = [Collections.Generic.List[object]]::new()
                Changes = [Collections.Generic.List[object]]::new(); Conflicts = [Collections.Generic.List[string]]::new()
                Warnings = [Collections.Generic.List[string]]::new()
            }
        }
        function script:New-TestRecord {
            param($Name, $Type, $Data, $Id = ([guid]::NewGuid().ToString()))
            [pscustomobject]@{ name = $Name; type = $Type; data = $Data; ttl = 600; recordId = $Id }
        }
        function script:New-TestMailbox {
            param($Address, $Type = 'SharedMailbox')
            [pscustomobject]@{
                Identity = $Address; ExternalDirectoryObjectId = "id-$Address"; RecipientTypeDetails = $Type
                EmailAddresses = @("SMTP:$Address"); WhenSoftDeleted = $null
            }
        }
        $rsa = [Security.Cryptography.RSA]::Create(1024)
        try { $script:testKey = 'v=DKIM1; k=rsa; p=' + [Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo()) }
        finally { $rsa.Dispose() }
    }
}

Describe 'Domain, policy, and key validation' {
    InModuleScope M365DomainAuthentication {
        It 'normalizes domain case and a trailing dot' {
            ConvertTo-DomainName 'Example.COM.' | Should -BeExactly 'example.com'
        }
        It 'rejects unsafe domain input <Value>' -TestCases @(
            @{ Value = 'https://example.com' }, @{ Value = 'example.com/zone' },
            @{ Value = '-bad.example.com' }, @{ Value = 'localhost' }, @{ Value = 'example..com' }
        ) {
            param($Value)
            { ConvertTo-DomainName $Value } | Should -Throw
        }
        It 'maps mail subdomains relative to their DNS zone' {
            $ctx = New-TestContext
            $ctx.Domain = 'mail.example.com'
            Get-RelativeName $ctx 'selector1._domainkey' | Should -Be 'selector1._domainkey.mail'
        }
        It 'parses strict DMARC policy without dropping unrelated tags' {
            $tags = Get-DmarcTags 'v=DMARC1; p=reject; sp=quarantine; adkim=s; rua=mailto:a@example.com; xcustom=keep'
            $tags.p | Should -Be 'reject'
            $tags.xcustom | Should -Be 'keep'
            @(Get-ReportAddresses $tags)[0] | Should -Be 'a@example.com'
        }
        It 'rejects malformed or duplicate DMARC tags <Policy>' -TestCases @(
            @{ Policy = 'v=DMARC1; p=invalid' }, @{ Policy = 'p=none; v=DMARC1' },
            @{ Policy = 'v=DMARC1; p=none; p=reject' }, @{ Policy = 'v=DMARC1; p=none; pct=101' },
            @{ Policy = 'v=DMARC1; p=none; aspf=bad' }
        ) {
            param($Policy)
            { Get-DmarcTags $Policy } | Should -Throw
        }
        It 'joins quoted provider TXT chunks' {
            ConvertFrom-ProviderTxt '"v=DMARC1; " "p=none"' | Should -BeExactly 'v=DMARC1; p=none'
        }
        It 'accepts a usable DKIM key and rejects missing, revoked, or malformed keys' {
            Test-DkimPublicKey $script:testKey | Should -BeTrue
            Test-DkimPublicKey 'v=DKIM1; p=' | Should -BeFalse
            Test-DkimPublicKey 'v=DKIM1; p=not-base64' | Should -BeFalse
            Test-DkimPublicKey 'v=DKIM1; k=ed25519; p=YWJj' | Should -BeFalse
            Test-DkimPublicKey ($script:testKey -replace 'DKIM1', 'invalid') | Should -BeFalse
            Test-DkimPublicKey ($script:testKey + '; p=') | Should -BeFalse
        }
    }
}

Describe 'Record planning preserves unrelated state' {
    InModuleScope M365DomainAuthentication {
        BeforeEach {
            $script:ctx = New-TestContext
            Mock Get-RecipientState { [pscustomobject]@{ State = 'Ready'; Identity = 'mailbox'; Address = $Address } }
            $script:dkim = [pscustomobject]@{
                Selector1CNAME = 'selector1-example-com._domainkey.tenant.r-v1.dkim.mail.microsoft'
                Selector2CNAME = 'selector2-example-com._domainkey.tenant.onmicrosoft.com'
            }
        }
        It 'uses both current and legacy Microsoft target values unchanged' {
            $plans = @(Get-RecordPlan $ctx @() $dkim)
            $plans[1].Data | Should -Be $dkim.Selector1CNAME
            $plans[2].Data | Should -Be $dkim.Selector2CNAME
            $plans[0].Data | Should -Be 'v=DMARC1; p=none; rua=mailto:dmarc-rua@example.com; ruf=mailto:dmarc-ruf@example.com'
        }
        It 'preserves strict policies by default and reports differing reporting tags' {
            $original = 'v=DMARC1; p=reject; sp=reject; adkim=s; rua=mailto:old@example.com'
            $plan = Get-DmarcPlan $ctx @((New-TestRecord '_dmarc' TXT $original))
            $plan.Data | Should -BeExactly $original
            $ctx.Conflicts.Count | Should -BeGreaterThan 0
        }
        It 'changes only reporting tags when replacement is requested' {
            $ctx.Replace = $true
            $original = 'v=DMARC1; p=reject; sp=quarantine; adkim=s; xcustom=keep; rua=mailto:old@example.com'
            $plan = Get-DmarcPlan $ctx @((New-TestRecord '_dmarc' TXT $original))
            $tags = Get-DmarcTags $plan.Data
            $tags.p | Should -Be 'reject'
            $tags.sp | Should -Be 'quarantine'
            $tags.adkim | Should -Be 's'
            $tags.xcustom | Should -Be 'keep'
            $tags.rua | Should -Be 'mailto:dmarc-rua@example.com'
            $tags.ruf | Should -Be 'mailto:dmarc-ruf@example.com'
        }
        It 'does not replace unrelated TXT records at the DMARC owner' {
            $plan = Get-DmarcPlan $ctx @((New-TestRecord '_dmarc' TXT 'unrelated-verification=123'))
            $plan.Existing.Count | Should -Be 0
        }
        It 'requires manual resolution of multiple policies even with override rather than downgrading' {
            $ctx.Replace = $true
            $null = Get-DmarcPlan $ctx @(
                (New-TestRecord '_dmarc' TXT 'v=DMARC1; p=reject'),
                (New-TestRecord '_dmarc' TXT 'v=DMARC1; p=quarantine')
            )
            $ctx.Conflicts -join ' ' | Should -Match 'manual resolution'
        }
        It 'treats equivalent hostname case and trailing dots as already correct' {
            $plans = @(Get-RecordPlan $ctx @((New-TestRecord 'selector1._domainkey' CNAME ($dkim.Selector1CNAME.ToUpperInvariant() + '.'))) $dkim)
            $plans[1].Action | Should -Be 'Keep'
        }
        It 'reports incompatible records at selector names' {
            $null = Get-RecordPlan $ctx @((New-TestRecord 'selector1._domainkey' TXT 'other-key')) $dkim
            $ctx.Conflicts.Count | Should -BeGreaterThan 0
        }
        It 'marks existing external destinations unverifiable rather than creating them' {
            $null = Get-DmarcPlan $ctx @((New-TestRecord '_dmarc' TXT 'v=DMARC1; p=reject; rua=mailto:reports@external.test'))
            @($ctx.Health | Where-Object Status -EQ NotVerifiable).Count | Should -Be 1
            Should -Invoke Get-RecipientState -Times 0
        }
    }
}

Describe 'Recipient existence and provisioning' {
    InModuleScope M365DomainAuthentication {
        BeforeEach {
            $script:ctx = New-TestContext
            $script:mailbox = New-TestMailbox 'dmarc-rua@example.com'
            Mock Get-EXORecipient { $script:mailbox }
            Mock Get-EXOMailbox { $script:mailbox }
        }
        It 'accepts a pre-existing shared mailbox including alias ownership' {
            $mailbox.EmailAddresses = @('SMTP:primary@example.com', 'smtp:dmarc-rua@example.com')
            (Get-RecipientState 'dmarc-rua@example.com').State | Should -Be 'Ready'
        }
        It 'reuses user mailboxes without conversion' {
            $mailbox.RecipientTypeDetails = 'UserMailbox'
            (Get-RecipientState 'dmarc-rua@example.com').State | Should -Be 'Ready'
        }
        It 'rejects incompatible recipient types <Type>' -TestCases @(
            @{ Type = 'MailContact' }, @{ Type = 'MailUser' }, @{ Type = 'MailUniversalDistributionGroup' }
        ) {
            param($Type)
            $mailbox.RecipientTypeDetails = $Type
            (Get-RecipientState 'dmarc-rua@example.com').State | Should -Be 'Conflict'
        }
        It 'rejects soft-deleted address ownership' {
            $mailbox.WhenSoftDeleted = [datetime]::UtcNow
            (Get-RecipientState 'dmarc-rua@example.com').State | Should -Be 'Conflict'
        }
        It 'does not treat a recipient lookup error as absence' {
            Mock Get-EXORecipient { throw 'Access denied' }
            { Get-RecipientState 'dmarc-rua@example.com' } | Should -Throw '*Access denied*'
        }
        It 'blocks DMARC publication for an external destination' {
            { Assert-ReportAddresses $ctx 'v=DMARC1; p=none; rua=mailto:a@external.test; ruf=mailto:dmarc-ruf@example.com' } | Should -Throw '*external*'
        }
        It 'independently checks both report addresses' {
            Mock Get-RecipientState {
                if ($Address -like 'dmarc-ruf*') { [pscustomobject]@{ State = 'Missing' } }
                else { [pscustomobject]@{ State = 'Ready' } }
            }
            { Assert-ReportAddresses $ctx 'v=DMARC1; p=none; rua=mailto:dmarc-rua@example.com; ruf=mailto:dmarc-ruf@example.com' } | Should -Throw '*DMARC write blocked*'
            Should -Invoke Get-RecipientState -Times 2
        }
        It 'polls a new config that is temporarily absent and never masks Exchange errors' {
            $script:configReads = 0
            Mock Get-DkimConfig {
                $script:configReads++
                if ($script:configReads -eq 1) { return }
                return [pscustomobject]@{ Selector1CNAME = 's1.example.com'; Selector2CNAME = 's2.example.com' }
            }
            Mock Start-Sleep {}
            (Wait-DkimTargets $ctx 1 1 -AllowMissing).Selector1CNAME | Should -Be 's1.example.com'
            Should -Invoke Get-DkimConfig -Times 2
            Mock Get-DkimConfig { throw 'Access denied' }
            { Wait-DkimTargets $ctx 1 1 -AllowMissing } | Should -Throw '*Access denied*'
        }
        It 'returns pending on selector polling timeout and rejects missing properties' {
            Mock Get-DkimConfig { [pscustomobject]@{ Selector1CNAME = ''; Selector2CNAME = '' } }
            Mock Start-Sleep {}
            Wait-DkimTargets $ctx 0 1 | Should -BeNullOrEmpty
            Should -Invoke Start-Sleep -Times 0
            { Test-DkimTargetsAvailable ([pscustomobject]@{ Selector1CNAME = '' }) } | Should -Throw '*lacks Selector2CNAME*'
        }
        It 'requires provisioning readback even after successful creates' {
            Mock Get-RecipientState { [pscustomobject]@{ State = 'Missing'; Address = $Address } }
            Mock New-Mailbox { [pscustomobject]@{ Identity = $PrimarySmtpAddress } }
            Mock Start-Sleep {}
            Ensure-ReportingMailboxes $ctx 0 1 | Should -BeFalse
            Should -Invoke New-Mailbox -Times 2 -ParameterFilter { $Shared }
            Should -Invoke Get-RecipientState -Times 4
            Should -Invoke Start-Sleep -Times 0
        }
        It 'reconciles an ambiguous mailbox creation without creating a duplicate' {
            $script:recipientReads = @{}
            Mock Get-RecipientState {
                if (-not $script:recipientReads.ContainsKey($Address)) {
                    $script:recipientReads[$Address] = 0
                    return [pscustomobject]@{ State = 'Missing'; Address = $Address }
                }
                return [pscustomobject]@{ State = 'Ready'; Address = $Address; Identity = $Address }
            }
            Mock New-Mailbox { throw 'Response lost' }
            Ensure-ReportingMailboxes $ctx 0 1 | Should -BeTrue
            Should -Invoke New-Mailbox -Times 2
            @($ctx.Changes | Where-Object Action -EQ MailboxObservedAfterUncertainCreate).Count | Should -Be 2
        }
    }
}

Describe 'GoDaddy transport and concurrency' {
    InModuleScope M365DomainAuthentication {
        BeforeEach { $script:ctx = New-TestContext }
        It 'retrieves every page without trusting arbitrary next-link origins' {
            Mock Invoke-GoDaddy {
                if ($Path -match 'page=1&') { return @{ items = @((New-TestRecord a TXT one)); totalPages = 2 } }
                return @{ items = @((New-TestRecord b TXT two)); totalPages = 2 }
            }
            @(Get-ZoneRecords $ctx).Count | Should -Be 2
            Should -Invoke Invoke-GoDaddy -Times 2
        }
        It 'rejects malformed responses instead of assuming no records' {
            Mock Invoke-GoDaddy { @{ error = 'unexpected' } }
            { Get-ZoneRecords $ctx } | Should -Throw '*pagination response*'
        }
        It 'redacts transport errors and never retries a write blindly' {
            Mock Invoke-RestMethod { throw "network failure test-token" }
            { Invoke-GoDaddy $ctx POST '/zones/example.com/dns-records' @{ data = 'test' } } | Should -Throw '*HTTP 0*'
            try { Invoke-GoDaddy $ctx POST '/zones/example.com/dns-records' @{ data = 'test' } } catch { $_.Exception.Message | Should -Not -Match 'test-token' }
            Should -Invoke Invoke-RestMethod -Times 2
        }
        It 'classifies a write HTTP <Status> response as <Outcome>' -TestCases @(
            @{ Status = 403; Outcome = 'Rejected' },
            @{ Status = 500; Outcome = 'Uncertain' },
            @{ Status = 0; Outcome = 'Uncertain' }
        ) {
            param($Status, $Outcome)
            $script:status = $Status
            Mock Invoke-RestMethod {
                $exception = [Exception]::new('sensitive transport details')
                if ($script:status -ne 0) {
                    $exception | Add-Member NoteProperty Response ([pscustomobject]@{ StatusCode = $script:status })
                }
                throw $exception
            }
            $caught = $null
            try { Invoke-GoDaddy $ctx POST '/zones/example.com/dns-records' @{ data = 'test' } }
            catch { $caught = $_.Exception }
            $caught | Should -Not -BeNullOrEmpty
            $caught.Data['WriteOutcome'] | Should -Be $Outcome
            $caught.Data['HttpStatus'] | Should -Be $Status
            $caught.Message | Should -Not -Match 'sensitive transport details'
            Should -Invoke Invoke-RestMethod -Times 1
        }
        It 'bounds safe read retries on a rate limit and honors Retry-After' {
            Mock Start-Sleep {}
            Mock Invoke-RestMethod {
                $exception = [Exception]::new('rate limited')
                $exception | Add-Member NoteProperty Response ([pscustomobject]@{
                    StatusCode = 429
                    Headers = [pscustomobject]@{ RetryAfter = [pscustomobject]@{ Delta = [timespan]::FromSeconds(5) } }
                })
                throw $exception
            }
            { Invoke-GoDaddy $ctx GET '/zones/example.com/dns-records' } | Should -Throw '*Rate limit*'
            Should -Invoke Invoke-RestMethod -Times 3
            Should -Invoke Start-Sleep -Times 2 -ParameterFilter { $Seconds -eq 5 }
        }
        It 'detects a concurrent same-owner change before any write' {
            $old = New-TestRecord 'selector1._domainkey' CNAME old fixed
            $ctx.OriginalRecords = @($old)
            $plan = [pscustomobject]@{ Name = $old.name; Type = 'CNAME'; Data = 'new.example.com'; Existing = @($old); Action = 'Replace' }
            Mock Get-ZoneRecords { New-TestRecord 'selector1._domainkey' CNAME changed fixed }
            Mock Invoke-GoDaddy {}
            { Set-PlannedRecord $ctx $plan } | Should -Throw '*Concurrent DNS change*'
            Should -Invoke Invoke-GoDaddy -Times 0
        }
        It 'blocks DMARC writes if the immediate address check fails' {
            $ctx.OriginalRecords = @()
            $plan = [pscustomobject]@{ Name = '_dmarc'; Type = 'TXT'; Data = 'v=DMARC1; p=none'; Existing = @(); Action = 'Create' }
            Mock Get-ZoneRecords { @() }
            Mock Invoke-GoDaddy {}
            { Set-PlannedRecord $ctx $plan } | Should -Throw '*Both RUA and RUF*'
            Should -Invoke Invoke-GoDaddy -Times 0
        }
        It 'replaces a managed DMARC record while preserving unrelated TXT' {
            $old = New-TestRecord '_dmarc' TXT 'v=DMARC1; p=reject; rua=mailto:old@example.com' policy
            $unrelated = New-TestRecord '_dmarc' TXT 'verification=preserve' unrelated
            $ctx.OriginalRecords = @($old, $unrelated)
            $script:providerRecords = @($old, $unrelated)
            $plan = [pscustomobject]@{
                Name = '_dmarc'; Type = 'TXT'; Data = 'v=DMARC1; p=reject; rua=mailto:dmarc-rua@example.com; ruf=mailto:dmarc-ruf@example.com'
                Existing = @($old); Action = 'Replace'
            }
            Mock Get-ZoneRecords { $script:providerRecords }
            Mock Get-RecipientState { [pscustomobject]@{ State = 'Ready'; Identity = $Address } }
            Mock Invoke-GoDaddy {
                if ($Method -ne 'PUT' -or $Path -notlike '*/policy') { throw 'Unexpected replacement operation' }
                $script:providerRecords[0].data = $Body.data
            }
            Set-PlannedRecord $ctx $plan
            $script:providerRecords[1].data | Should -Be 'verification=preserve'
            @($ctx.Changes | Where-Object { $_.Action -eq 'ReplaceDns' -and $_.Outcome -eq 'Accepted' }).Count | Should -Be 1
            Should -Invoke Invoke-GoDaddy -Times 1 -ParameterFilter { $Method -eq 'PUT' -and $Path -like '*/policy' }
        }
        It 'removes conflicting selector records before creating the requested CNAME' {
            $old = New-TestRecord 'selector1._domainkey' TXT other-key conflicting
            $ctx.OriginalRecords = @($old)
            $script:providerRecords = @($old)
            $script:methods = [Collections.Generic.List[string]]::new()
            $plan = [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 'target.example.com'; Existing = @($old); Action = 'Replace' }
            Mock Get-ZoneRecords { $script:providerRecords }
            Mock Invoke-GoDaddy {
                $script:methods.Add($Method)
                if ($Method -eq 'DELETE') { $script:providerRecords = @(); return }
                if ($Method -eq 'POST') {
                    $record = New-TestRecord $Body.name $Body.type $Body.data created
                    $script:providerRecords = @($record)
                    return $record
                }
                throw 'Unexpected operation'
            }
            Set-PlannedRecord $ctx $plan
            $script:methods -join ',' | Should -Be 'DELETE,POST'
            $script:providerRecords[0].type | Should -Be 'CNAME'
            @($ctx.Changes | Where-Object Action -EQ 'DeleteConflictingDns').Count | Should -Be 1
            @($ctx.Changes | Where-Object Action -EQ 'CreateDns').Count | Should -Be 1
        }
        It 'reports an ambiguous POST and its readback without replaying or claiming ownership' {
            $ctx.OriginalRecords = @()
            $script:reads = 0
            $plan = [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 'target.example.com'; Existing = @(); Action = 'Create' }
            Mock Get-ZoneRecords {
                $script:reads++
                if ($script:reads -gt 1) { New-TestRecord 'selector1._domainkey' CNAME 'target.example.com' }
            }
            Mock Invoke-GoDaddy { throw 'response lost' }
            { Set-PlannedRecord $ctx $plan } | Should -Throw '*outcome uncertain*DesiredValueObserved*'
            Should -Invoke Invoke-GoDaddy -Times 1 -ParameterFilter { $Method -eq 'POST' }
            $ctx.Changes[0].Outcome | Should -Be 'Uncertain'
            $ctx.Changes[0].Observed | Should -Be 'DesiredValueObserved'
        }
        It 'reports explicit provider rejection without reading back or retrying' {
            $script:reads = 0
            Mock Get-ZoneRecords { $script:reads++; @() }
            Mock Invoke-GoDaddy {
                $errorValue = [InvalidOperationException]::new('HTTP 403')
                $errorValue.Data['WriteOutcome'] = 'Rejected'
                throw $errorValue
            }
            $plan = [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 'target.example.com'; Existing = @(); Action = 'Create' }
            { Set-PlannedRecord $ctx $plan } | Should -Throw '*rejected*HTTP 403*'
            Should -Invoke Invoke-GoDaddy -Times 1
            $script:reads | Should -Be 1
            $ctx.Changes[0].Outcome | Should -Be 'Rejected'
        }
        It 'reports a conflicting owner even when the desired value is also present' {
            $plan = [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 'target.example.com' }
            Mock Invoke-GoDaddy { throw 'Response lost' }
            Mock Get-ZoneRecords {
                New-TestRecord 'selector1._domainkey' CNAME 'target.example.com' desired
                New-TestRecord 'selector1._domainkey' TXT 'external' conflict
            }
            { Invoke-RecordMutation $ctx POST '/zones/example.com/dns-records' $null $plan $null } | Should -Throw '*DifferentOrConflicting*'
        }
        It 'classifies uncertain <Method> readback as <Outcome> and never retries' -TestCases @(
            @{ Method = 'POST'; Outcome = 'Absent' },
            @{ Method = 'POST'; Outcome = 'DesiredValueObserved' },
            @{ Method = 'POST'; Outcome = 'DifferentOrConflicting' },
            @{ Method = 'POST'; Outcome = 'ReadbackFailed' },
            @{ Method = 'PUT'; Outcome = 'Absent' },
            @{ Method = 'PUT'; Outcome = 'DesiredValueObserved' },
            @{ Method = 'PUT'; Outcome = 'DifferentOrConflicting' },
            @{ Method = 'PUT'; Outcome = 'ReadbackFailed' },
            @{ Method = 'DELETE'; Outcome = 'Absent' },
            @{ Method = 'DELETE'; Outcome = 'DesiredValueObserved' },
            @{ Method = 'DELETE'; Outcome = 'DifferentOrConflicting' },
            @{ Method = 'DELETE'; Outcome = 'ReadbackFailed' }
        ) {
            param($Method, $Outcome)
            $script:expectedObservation = $Outcome
            $plan = [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 'target.example.com' }
            Mock Invoke-GoDaddy { throw 'Response lost' }
            Mock Get-ZoneRecords {
                switch ($script:expectedObservation) {
                    'Absent' { return }
                    'DesiredValueObserved' { New-TestRecord 'selector1._domainkey' CNAME 'target.example.com' }
                    'DifferentOrConflicting' { New-TestRecord 'selector1._domainkey' TXT 'external' }
                    'ReadbackFailed' { throw 'read failed' }
                }
            }
            { Invoke-RecordMutation $ctx $Method '/zones/example.com/dns-records' $null $plan 'id' } | Should -Throw "*$Outcome*"
            Should -Invoke Invoke-GoDaddy -Times 1
            $ctx.Changes[0].Outcome | Should -Be 'Uncertain'
            $ctx.Changes[0].Observed | Should -Be $Outcome
        }
        It 'detects a concurrent change between replacement delete and create' {
            $old = New-TestRecord 'selector1._domainkey' TXT old existing
            $ctx.OriginalRecords = @($old)
            $script:readCount = 0
            $plan = [pscustomobject]@{ Name = $old.name; Type = 'CNAME'; Data = 'target.example.com'; Existing = @($old); Action = 'Replace' }
            Mock Get-ZoneRecords {
                $script:readCount++
                if ($script:readCount -eq 1) { return $old }
                return (New-TestRecord 'selector1._domainkey' TXT external concurrent)
            }
            Mock Invoke-GoDaddy {}
            { Set-PlannedRecord $ctx $plan } | Should -Throw '*Concurrent DNS change*'
            Should -Invoke Invoke-GoDaddy -Times 1 -ParameterFilter { $Method -eq 'DELETE' }
            Should -Invoke Invoke-GoDaddy -Times 0 -ParameterFilter { $Method -eq 'POST' }
        }
    }
}

Describe 'Mandatory publication health gates' {
    InModuleScope M365DomainAuthentication {
        BeforeEach {
            $script:ctx = New-TestContext
            $script:plans = @(
                [pscustomobject]@{ Name = 'selector1._domainkey'; Type = 'CNAME'; Data = 's1._domainkey.tenant.onmicrosoft.com' },
                [pscustomobject]@{ Name = 'selector2._domainkey'; Type = 'CNAME'; Data = 's2._domainkey.tenant.onmicrosoft.com' },
                [pscustomobject]@{ Name = '_dmarc'; Type = 'TXT'; Data = 'v=DMARC1; p=none; rua=mailto:dmarc-rua@example.com; ruf=mailto:dmarc-ruf@example.com' }
            )
            $script:brokenName = ''
            $script:brokenSource = ''
            $script:failureMode = ''
            Mock Get-DnsAnswer {
                $plan = @($script:plans | Where-Object { "$($_.Name).example.com" -eq $Name })[0]
                if ($Name -like '*tenant.onmicrosoft.com') {
                    $data = if ($script:failureMode -eq 'BadKey') { 'v=DKIM1; p=' } else { $script:testKey }
                    return [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @($data) }
                }
                if ($Name -eq $script:brokenName -and (-not $script:brokenSource -or $Server -eq $script:brokenSource)) {
                    switch ($script:failureMode) {
                        'Error' { throw 'SERVFAIL or timeout' }
                        'Absent' { return }
                        'Stale' { return [pscustomobject]@{ Name = $Name; Type = 'CNAME'; NameHost = 'stale.example.com' } }
                        'MultipleDmarc' {
                            [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @($plan.Data) }
                            [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @('v=DMARC1; p=reject') }
                            return
                        }
                    }
                }
                if ($Type -eq 'CNAME') { return [pscustomobject]@{ Name = $Name; Type = 'CNAME'; NameHost = ($plan.Data.ToUpperInvariant() + '.') } }
                return [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @($plan.Data.Substring(0, 5), $plan.Data.Substring(5)) }
            }
            $script:handoffConfig = [pscustomobject]@{
                Enabled = $false; Status = 'CnameMissing'
                Selector1CNAME = $script:plans[0].Data; Selector2CNAME = $script:plans[1].Data
            }
            Mock Get-DkimConfig { $script:handoffConfig }
            Mock Set-DkimSigningConfig {}
            Mock Start-Sleep {}
        }
        It 'requires matching authoritative, recursive, and key observations' {
            Test-PublicDns $ctx $plans | Should -BeTrue
            @($ctx.Health | Where-Object Status -NE Pass).Count | Should -Be 0
            Should -Invoke Get-DnsAnswer -Times 16
        }
        It 'blocks enablement for <Mode> at <Owner> from <Source>' -TestCases @(
            @{ Mode = 'Absent'; Owner = 'selector1._domainkey.example.com'; Source = '' },
            @{ Mode = 'Absent'; Owner = 'selector2._domainkey.example.com'; Source = '' },
            @{ Mode = 'Absent'; Owner = '_dmarc.example.com'; Source = '' },
            @{ Mode = 'Stale'; Owner = 'selector1._domainkey.example.com'; Source = 'ns2.domaincontrol.com' },
            @{ Mode = 'Stale'; Owner = 'selector2._domainkey.example.com'; Source = '8.8.8.8' },
            @{ Mode = 'Error'; Owner = '_dmarc.example.com'; Source = '1.1.1.1' },
            @{ Mode = 'MultipleDmarc'; Owner = '_dmarc.example.com'; Source = '' },
            @{ Mode = 'BadKey'; Owner = ''; Source = '' }
        ) {
            param($Mode, $Owner, $Source)
            $script:failureMode = $Mode
            $script:brokenName = $Owner
            $script:brokenSource = $Source
            Enable-VerifiedDkim $ctx $plans 0 1 | Should -BeFalse
            Should -Invoke Set-DkimSigningConfig -Times 0
            @($ctx.Health | Where-Object Status -EQ Pending).Count | Should -BeGreaterThan 0
        }
        It 'rechecks public DNS before retrying recognized Microsoft detection lag' {
            $script:dnsChecks = 0
            Mock Test-PublicDns { $script:dnsChecks++; return $script:dnsChecks -eq 1 }
            Mock Set-DkimSigningConfig { Write-Error -ErrorId ValidationException -Message 'CNAME record does not exist' -ErrorAction Stop }
            Enable-VerifiedDkim $ctx $plans 1 1 | Should -BeFalse
            Should -Invoke Set-DkimSigningConfig -Times 1
            Should -Invoke Test-PublicDns -Times 2
        }
        It 'does not swallow unrelated Exchange activation failures' {
            Mock Set-DkimSigningConfig { throw 'Permission denied' }
            { Enable-VerifiedDkim $ctx $plans 0 1 } | Should -Throw '*Permission denied*'
        }
        It 'blocks enablement if selector targets change after DNS health checks' {
            $script:checks = 0
            Mock Get-DkimConfig {
                $script:checks++
                if ($script:checks -gt 1) { $script:handoffConfig.Selector1CNAME = 'changed.example.com' }
                return $script:handoffConfig
            }
            { Enable-VerifiedDkim $ctx $plans 0 1 } | Should -Throw '*selector1 target changed*'
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'verifies activation readback after an ambiguous response without retrying' {
            Mock Set-DkimSigningConfig {
                $script:handoffConfig.Enabled = $true
                $script:handoffConfig.Status = 'Valid'
                throw 'Response lost'
            }
            Enable-VerifiedDkim $ctx $plans 0 1 | Should -BeTrue
            Should -Invoke Set-DkimSigningConfig -Times 1
            $ctx.Changes[0].Action | Should -Be 'DkimObservedAfterError'
        }
        It 'fails safely when activation readback is unavailable' {
            $script:reads = 0
            Mock Get-DkimConfig {
                $script:reads++
                if ($script:reads -gt 2) { throw 'Exchange unavailable' }
                return $script:handoffConfig
            }
            Mock Set-DkimSigningConfig { throw 'Response lost' }
            { Enable-VerifiedDkim $ctx $plans 0 1 } | Should -Throw '*outcome could not be verified*'
            Should -Invoke Set-DkimSigningConfig -Times 1
        }
        It 'does not disable existing signing when DNS is unhealthy' {
            $script:brokenName = '_dmarc.example.com'
            $script:failureMode = 'Absent'
            $script:handoffConfig.Enabled = $true
            $script:handoffConfig.Status = 'Valid'
            Enable-VerifiedDkim $ctx $plans 0 1 | Should -BeFalse
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'does not claim completion when Exchange readback is not Valid' {
            $script:handoffConfig.Enabled = $true
            Enable-VerifiedDkim $ctx $plans 0 1 | Should -BeFalse
            @($ctx.Health | Where-Object { $_.Name -eq 'DKIMEnabled' -and $_.Status -eq 'Pending' }).Count | Should -Be 1
        }
        It 'returns pending on bounded DNS polling expiry' {
            $script:brokenName = '_dmarc.example.com'
            $script:failureMode = 'Absent'
            Wait-PublicDns $ctx $plans 0 1 | Should -BeFalse
            Should -Invoke Start-Sleep -Times 0
        }
    }
}

Describe 'End-to-end workflow with mocked external services' {
    InModuleScope M365DomainAuthentication {
        BeforeEach {
            $script:records = [Collections.Generic.List[object]]::new()
            $script:records.Add((New-TestRecord '@' NS 'ns1.domaincontrol.com'))
            $script:records.Add((New-TestRecord '@' NS 'ns2.domaincontrol.com'))
            $script:records.Add((New-TestRecord '@' TXT 'v=spf1 include:spf.protection.outlook.com -all'))
            $script:mailboxes = @{}
            $script:events = [Collections.Generic.List[string]]::new()
            $script:connectionReads = 0
            $script:config = $null
            $script:dnsBroken = ''
            $script:invokeParameters = @{
                Domain = 'example.com'; AdminUserPrincipalName = 'admin@tenant.onmicrosoft.com'
                GoDaddyToken = (ConvertTo-SecureString 'test-token' -AsPlainText -Force)
                ReportDirectory = (Join-Path $TestDrive 'reports')
            }
            Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
            Mock Connect-ExchangeOnline {}
            Mock Get-ConnectionInformation {
                $script:connectionReads++
                [pscustomobject]@{ ConnectionId = 'existing'; TenantID = 'other-tenant' }
                if ($script:connectionReads -gt 1) { [pscustomobject]@{ ConnectionId = 'owned'; TenantID = 'test-tenant' } }
            }
            Mock Disconnect-ExchangeOnline {}
            Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'example.com' } }
            Mock Get-DkimSigningConfig { $script:config }
            Mock New-DkimSigningConfig {
                $script:events.Add('CreateDisabledDkim')
                $script:config = [pscustomobject]@{
                    Domain = 'example.com'; Enabled = $false; Status = 'CnameMissing'
                    Selector1CNAME = 'selector1-example-com._domainkey.tenant.r-v1.dkim.mail.microsoft'
                    Selector2CNAME = 'selector2-example-com._domainkey.tenant.onmicrosoft.com'
                }
            }
            Mock Set-DkimSigningConfig {
                $script:events.Add('EnableDkim')
                $script:config.Enabled = $true
                $script:config.Status = 'Valid'
            }
            Mock Get-EXORecipient {
                $address = [regex]::Match($Filter, "smtp:([^']+)").Groups[1].Value
                $script:events.Add("Recipient:$address")
                if ($script:mailboxes.ContainsKey($address)) { $script:mailboxes[$address] }
            }
            Mock Get-EXOMailbox {
                $address = [regex]::Match($Filter, "smtp:([^']+)").Groups[1].Value
                $script:events.Add("MailboxReadback:$address")
                if ($script:mailboxes.ContainsKey($address)) { $script:mailboxes[$address] }
            }
            Mock New-Mailbox {
                $script:events.Add("CreateMailbox:$PrimarySmtpAddress")
                $script:mailboxes[$PrimarySmtpAddress] = New-TestMailbox $PrimarySmtpAddress
                $script:mailboxes[$PrimarySmtpAddress]
            }
            Mock Invoke-RestMethod {
                if ($Uri -notlike 'https://api.godaddy.com/v3/domains/zones/example.com/dns-records*') { throw 'Unexpected API origin or route' }
                if ($Headers.Authorization -ne 'Bearer test-token') { throw 'Wrong authentication' }
                if ($Method -eq 'GET') { return @{ items = @($script:records.ToArray()); totalPages = 1 } }
                if ($Method -eq 'POST') {
                    $record = $Body | ConvertFrom-Json
                    $record | Add-Member NoteProperty recordId ([guid]::NewGuid().ToString())
                    $script:records.Add($record)
                    $script:events.Add("Publish:$($record.type):$($record.name)")
                    return $record
                }
                throw "Unexpected mutating method $Method"
            }
            Mock Get-DnsAnswer {
                if ($Name -eq $script:dnsBroken) { throw 'DNS lookup failed' }
                if ($Type -eq 'NS') {
                    if ($Name -eq 'example.com') {
                        [pscustomobject]@{ Name = $Name; Type = 'NS'; NameHost = 'ns1.domaincontrol.com' }
                        [pscustomobject]@{ Name = $Name; Type = 'NS'; NameHost = 'ns2.domaincontrol.com' }
                    }
                    return
                }
                if ($Name -like '*._domainkey.tenant*') {
                    [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @($script:testKey) }
                    return
                }
                $relative = $Name -replace '\.example\.com$', ''
                foreach ($record in @($script:records | Where-Object { $_.name -eq $relative -and $_.type -eq $Type })) {
                    $script:events.Add("PublicDNS:$($record.name):$Server")
                    if ($Type -eq 'CNAME') { [pscustomobject]@{ Name = $Name; Type = 'CNAME'; NameHost = $record.data } }
                    else { [pscustomobject]@{ Name = $Name; Type = 'TXT'; Strings = @($record.data.Substring(0, 5), $record.data.Substring(5)) } }
                }
            }
            Mock Start-Sleep {}
        }
        It 'previews missing configuration and mailboxes with zero writes' {
            $result = Invoke-M365DomainAuthentication @script:invokeParameters
            $result.State | Should -Be 'Preview'
            Should -Invoke New-Mailbox -Times 0
            Should -Invoke New-DkimSigningConfig -Times 0
            Should -Invoke Set-DkimSigningConfig -Times 0
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
            Test-Path $script:invokeParameters.ReportDirectory | Should -BeFalse
            Should -Invoke Disconnect-ExchangeOnline -Times 1 -ParameterFilter { $ConnectionId -eq 'owned' }
            Should -Invoke Disconnect-ExchangeOnline -Times 0 -ParameterFilter { $ConnectionId -eq 'existing' }
        }
        It 'keeps Apply WhatIf read-only, including mailbox creation' {
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply -WhatIf
            $result.State | Should -Be 'Preview'
            Should -Invoke New-Mailbox -Times 0
            Should -Invoke New-DkimSigningConfig -Times 0
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
            Should -Invoke Disconnect-ExchangeOnline -Times 1 -ParameterFilter { $ConnectionId -eq 'owned' -and -not $WhatIf }
        }
        It 'creates mailboxes, verifies addresses, publishes DNS, and only then enables DKIM' {
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.Error | Should -BeNullOrEmpty
            $result.State | Should -Be 'Completed'
            Should -Invoke New-Mailbox -Times 2 -ParameterFilter { $Shared }
            Should -Invoke New-DkimSigningConfig -Times 1 -ParameterFilter { $Enabled -eq $false }
            Should -Invoke Set-DkimSigningConfig -Times 1 -ParameterFilter { $Enabled -eq $true }
            $publish = $script:events.IndexOf('Publish:TXT:_dmarc')
            $script:events.IndexOf('MailboxReadback:dmarc-rua@example.com') | Should -BeLessThan $publish
            $script:events.IndexOf('MailboxReadback:dmarc-ruf@example.com') | Should -BeLessThan $publish
            $script:events.IndexOf('PublicDNS:_dmarc:8.8.8.8') | Should -BeLessThan $script:events.IndexOf('EnableDkim')
            $script:events.IndexOf('PublicDNS:selector2._domainkey:8.8.8.8') | Should -BeLessThan $script:events.IndexOf('EnableDkim')
            Test-Path (Join-Path $result.RunDirectory 'dns-before.json') | Should -BeTrue
            (Get-Content (Join-Path $result.RunDirectory 'result.json') -Raw) | Should -Not -Match 'test-token'
        }
        It 'is idempotent on a second invocation' {
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Completed'
            $script:connectionReads = 0
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Completed'
            Should -Invoke New-Mailbox -Times 2
            Should -Invoke New-DkimSigningConfig -Times 1
            Should -Invoke Invoke-RestMethod -Times 3 -ParameterFilter { $Method -eq 'POST' }
            Should -Invoke Set-DkimSigningConfig -Times 1
        }
        It 'creates only the missing mailbox when the other already exists' {
            $script:mailboxes['dmarc-rua@example.com'] = New-TestMailbox 'dmarc-rua@example.com'
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Completed'
            Should -Invoke New-Mailbox -Times 1 -ParameterFilter { $PrimarySmtpAddress -eq 'dmarc-ruf@example.com' }
        }
        It 'blocks all mutations for an unaccepted domain' {
            Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'different.test' } }
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Failed'
            Should -Invoke New-Mailbox -Times 0
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
        }
        It 'rejects derived names exceeding DNS limits before any service call' {
            $script:invokeParameters.Domain = (('a' * 63), ('b' * 63), ('c' * 63), ('d' * 45), 'com') -join '.'
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Failed'
            $result.Error | Should -Match 'too long'
            Should -Invoke Invoke-RestMethod -Times 0
            Should -Invoke Connect-ExchangeOnline -Times 0
        }
        It 'blocks all mutations on a GoDaddy access failure and redacts the token' {
            Mock Invoke-RestMethod { throw 'Access denied test-token' }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Failed'
            $result.Error | Should -Not -Match 'test-token'
            Should -Invoke Connect-ExchangeOnline -Times 0
            Should -Invoke New-Mailbox -Times 0
        }
        It 'blocks all mutations on failed public delegation checks' {
            $script:dnsBroken = 'example.com'
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Failed'
            Should -Invoke New-Mailbox -Times 0
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'blocks all mutations when a child DNS zone is delegated elsewhere' {
            Mock Get-DnsAnswer {
                if ($Name -in 'example.com', '_domainkey.example.com') {
                    [pscustomobject]@{ Name = $Name; Type = 'NS'; NameHost = 'ns1.domaincontrol.com' }
                    [pscustomobject]@{ Name = $Name; Type = 'NS'; NameHost = 'ns2.domaincontrol.com' }
                }
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Failed'
            $result.Error | Should -Match 'Child-zone delegation'
            Should -Invoke New-Mailbox -Times 0
        }
        It 'preserves existing differing DMARC without override or any mutation' {
            $script:records.Add((New-TestRecord '_dmarc' TXT 'v=DMARC1; p=reject; rua=mailto:old@example.com'))
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Conflict'
            Should -Invoke New-Mailbox -Times 0
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
        }
        It 'does not publish DMARC if a mailbox create succeeds but readback is not ready' {
            Mock Ensure-ReportingMailboxes {
                $null = New-Mailbox -Shared -PrimarySmtpAddress 'dmarc-rua@example.com'
                return $false
            }
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Pending'
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'does not enable DKIM when publication health times out despite successful provider writes' {
            Mock Wait-PublicDns { $false }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Pending'
            Should -Invoke Invoke-RestMethod -Times 3 -ParameterFilter { $Method -eq 'POST' }
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'reports final Exchange-state failure without claiming completion' {
            Mock Enable-VerifiedDkim { $false }
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Pending'
        }
        It 'never changes SPF or any unrelated zone data' {
            $script:records.Add((New-TestRecord 'www' A '192.0.2.1'))
            (Invoke-M365DomainAuthentication @script:invokeParameters -Apply).State | Should -Be 'Completed'
            @($script:records | Where-Object name -EQ 'www').Count | Should -Be 1
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' -and $Body -match '"name":"(@|www)"' }
        }
        It 'previews an existing config with selectors still provisioning without writes' {
            $script:config = [pscustomobject]@{
                Domain = 'example.com'; Enabled = $false; Status = 'NoDKIMKeys'
                Selector1CNAME = ''; Selector2CNAME = $null
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters
            $result.State | Should -Be 'Preview'
            @($result.Health | Where-Object { $_.Name -eq 'DKIMTargets' -and $_.Status -eq 'Pending' }).Count | Should -Be 1
            Should -Invoke New-DkimSigningConfig -Times 0
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
        }
        It 'waits for existing selectors and safely resumes the same run' {
            $script:config = [pscustomobject]@{
                Domain = 'example.com'; Enabled = $false; Status = 'NoDKIMKeys'
                Selector1CNAME = ''; Selector2CNAME = ''
            }
            Mock Start-Sleep {
                $script:config.Selector1CNAME = 'selector1-example-com._domainkey.tenant.r-v1.dkim.mail.microsoft'
                $script:config.Selector2CNAME = 'selector2-example-com._domainkey.tenant.onmicrosoft.com'
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Completed' -Because $result.Error
            Should -Invoke Start-Sleep -Times 1
            Should -Invoke New-DkimSigningConfig -Times 0
            Should -Invoke Set-DkimSigningConfig -Times 1
        }
        It 'returns Pending after selector provisioning timeout and resumes from live state' {
            $script:config = [pscustomobject]@{
                Domain = 'example.com'; Enabled = $false; Status = 'NoDKIMKeys'
                Selector1CNAME = ''; Selector2CNAME = ''
            }
            Mock Wait-DkimTargets { return $null }
            $first = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $first.State | Should -Be 'Pending'
            $first.Stage | Should -Be 'SelectorDiscovery'
            $first.NextAction | Should -Match 'rerun'
            $script:connectionReads = 0
            $script:config.Selector1CNAME = 'selector1-example-com._domainkey.tenant.r-v1.dkim.mail.microsoft'
            $script:config.Selector2CNAME = 'selector2-example-com._domainkey.tenant.onmicrosoft.com'
            $second = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $second.State | Should -Be 'Completed' -Because $second.Error
            Should -Invoke New-Mailbox -Times 2
            Should -Invoke New-DkimSigningConfig -Times 0
        }
        It 'reruns after an uncertain DNS write without duplicate records or mailboxes' {
            $script:postCount = 0
            Mock Invoke-RestMethod {
                if ($Method -eq 'GET') { return @{ items = @($script:records.ToArray()); totalPages = 1 } }
                if ($Method -eq 'POST') {
                    $script:postCount++
                    $record = $Body | ConvertFrom-Json
                    $record | Add-Member NoteProperty recordId ([guid]::NewGuid().ToString())
                    $script:records.Add($record)
                    if ($script:postCount -eq 2) { throw 'Response lost after write' }
                    return $record
                }
                throw "Unexpected method $Method"
            }
            $first = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $first.State | Should -Be 'Partial'
            $first.Stage | Should -Be 'DnsReconciliation'
            $first.Error | Should -Match 'outcome uncertain'
            @($first.Changes | Where-Object { $_.Outcome -eq 'Uncertain' -and $_.Observed -eq 'DesiredValueObserved' }).Count | Should -Be 1
            $saved = Get-Content (Join-Path $first.RunDirectory 'result.json') -Raw | ConvertFrom-Json
            $saved.State | Should -Be 'Partial'
            $saved.Stage | Should -Be 'DnsReconciliation'
            $script:connectionReads = 0
            $second = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $second.State | Should -Be 'Completed' -Because $second.Error
            $script:postCount | Should -Be 3
            Should -Invoke New-Mailbox -Times 2
            Should -Invoke New-DkimSigningConfig -Times 1
            Should -Invoke Set-DkimSigningConfig -Times 1
        }
        It 'blocks activation if the accepted domain disappears during the handoff' {
            $script:domainReads = 0
            Mock Get-AcceptedDomain {
                $script:domainReads++
                if ($script:domainReads -eq 1) { [pscustomobject]@{ DomainName = 'example.com' } }
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Partial'
            $result.Stage | Should -Be 'DkimActivation'
            $result.Error | Should -Match 'no longer accepted'
            Should -Invoke Set-DkimSigningConfig -Times 0
        }
        It 'resumes a partially published subdomain using its parent zone' {
            $script:invokeParameters.Domain = 'mail.example.com'
            $script:invokeParameters.DnsZone = 'example.com'
            $script:postCount = 0
            Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'mail.example.com' } }
            Mock New-DkimSigningConfig {
                $script:config = [pscustomobject]@{
                    Domain = 'mail.example.com'; Enabled = $false; Status = 'CnameMissing'
                    Selector1CNAME = 'selector1-example-com._domainkey.tenant.r-v1.dkim.mail.microsoft'
                    Selector2CNAME = 'selector2-example-com._domainkey.tenant.onmicrosoft.com'
                }
            }
            Mock Invoke-RestMethod {
                if ($Method -eq 'GET') { return @{ items = @($script:records.ToArray()); totalPages = 1 } }
                if ($Method -eq 'POST') {
                    $script:postCount++
                    $record = $Body | ConvertFrom-Json
                    $record | Add-Member NoteProperty recordId ([guid]::NewGuid().ToString())
                    $script:records.Add($record)
                    if ($script:postCount -eq 1) { throw 'Response lost' }
                    return $record
                }
                throw 'Unexpected operation'
            }
            $first = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $first.State | Should -Be 'Partial'
            $script:connectionReads = 0
            $second = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $second.State | Should -Be 'Completed' -Because $second.Error
            @($script:records | Where-Object name -EQ '_dmarc.mail').Count | Should -Be 1
            @($script:records | Where-Object name -EQ 'selector1._domainkey.mail').Count | Should -Be 1
            @($script:records | Where-Object name -EQ 'selector2._domainkey.mail').Count | Should -Be 1
            $script:postCount | Should -Be 3
            Should -Invoke New-Mailbox -Times 2
        }
        It 'stops further changes if progress persistence fails after a side effect' {
            Mock Save-RunProgress {
                if ($Context.Result.Changes.Count -gt 0) { throw 'Progress persistence failed' }
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Partial'
            $result.Error | Should -Match 'persist'
            Should -Invoke New-Mailbox -Times 1
            Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Method -ne 'GET' }
        }
        It 'leaves a durable in-progress record after confirmed side effects' {
            Mock Ensure-ReportingMailboxes {
                Add-RunChange $Context ([pscustomobject]@{ Action = 'CreateSharedMailbox'; Address = 'dmarc-rua@example.com' })
                $script:interimReport = Get-Content (Join-Path $Context.Result.RunDirectory 'result.json') -Raw | ConvertFrom-Json
                return $false
            }
            $result = Invoke-M365DomainAuthentication @script:invokeParameters -Apply
            $result.State | Should -Be 'Pending'
            $script:interimReport.State | Should -Be 'InProgress'
            $script:interimReport.Stage | Should -Be 'MailboxProvisioning'
            $script:interimReport.Changes[0].Address | Should -Be 'dmarc-rua@example.com'
        }
    }
}
