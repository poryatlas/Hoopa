function global:hoopa-env {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments)] [string[]] $Arguments = @())

    $ErrorActionPreference = 'Continue'
    $newErrorRecord = {
        param([string] $Message)
        [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new($Message), 'HoopaEnv', 'InvalidOperation', $null)
    }
    $names = @(@PROXY_VARS@)
    $state = 'inactive'
    if ($script:__hoopa_active -eq 1 -and $script:__hoopa_owner_shell -eq $PID) {
        $state = 'active'
    } elseif (Test-Path -LiteralPath Env:HOOPA_ROUTE) {
        $state = 'inherited'
    }

    switch -CaseSensitive ([string]$Arguments[0]) {
        { $_ -ceq 'on' -or $_ -ceq 'switch' } {
            if ($Arguments.Count -eq 2 -and ($Arguments[1] -ceq '--help' -or $Arguments[1] -ceq '-h')) {
                'Usage: hoopa env on [route] | switch <route>'
                $global:LASTEXITCODE = 0
                return
            }
            if ($Arguments.Count -gt 2 -or ($_ -ceq 'switch' -and $Arguments.Count -lt 2) -or ([string]$Arguments[1]).StartsWith('-')) {
                $global:LASTEXITCODE = 2
                $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env on [route] | switch <route>'))
                return
            }

            $resolveArgs = @()
            if ($Arguments.Count -eq 2) {
                $resolveArgs = @($Arguments[1])
            }
            $PSNativeCommandUseErrorActionPreference = $false
            $response = (& @HOOPA@ env resolve @resolveArgs --json) -join [Environment]::NewLine
            $resolveExitCode = $global:LASTEXITCODE
            if ($resolveExitCode -ne 0) {
                $global:LASTEXITCODE = $resolveExitCode
                $PSCmdlet.WriteError((& $newErrorRecord $response))
                return
            }
            try {
                $payload = ConvertFrom-Json -InputObject $response -AsHashtable -ErrorAction Stop
                $data = $payload['data']
                if ($payload['schema_version'] -cne 'v1' -or $payload['ok'] -ne $true -or
                    $data['route'] -isnot [string] -or -not $data['route'] -or
                    $data['proxy_url'] -isnot [string] -or -not $data['proxy_url'] -or
                    $data['no_proxy'] -isnot [string]) {
                    throw 'Invalid env resolve envelope'
                }
            } catch {
                $global:LASTEXITCODE = 1
                $PSCmdlet.WriteError((& $newErrorRecord 'Cannot read hoopa env resolve JSON'))
                return
            }
            if ($PSVersionTable.PSVersion -lt [version]'7.5' -and $data['no_proxy'] -ceq '') {
                $global:LASTEXITCODE = 1
                $PSCmdlet.WriteError((& $newErrorRecord 'PowerShell 7.5 or newer is required to set an empty no_proxy.'))
                return
            }

            if ($state -ne 'active') {
                $baseline = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
                foreach ($name in $names) {
                    if (Test-Path -LiteralPath "Env:$name") {
                        $value = (Get-Item -LiteralPath "Env:$name").Value
                        if ($PSVersionTable.PSVersion -lt [version]'7.5' -and $value -ceq '') {
                            $global:LASTEXITCODE = 1
                            $PSCmdlet.WriteError((& $newErrorRecord "PowerShell 7.5 or newer is required to restore an empty $name."))
                            return
                        }
                        $baseline[$name] = $value
                    }
                }
            }

            foreach ($name in $names) {
                $value = $data['proxy_url']
                if ($name -ieq 'NO_PROXY') {
                    $value = $data['no_proxy']
                }
                Set-Item -LiteralPath "Env:$name" -Value $value
            }
            $env:HOOPA_ROUTE = $data['route']
            if ($state -ne 'active') {
                $script:__hoopa_baseline = $baseline
                $script:__hoopa_active = 1
                $script:__hoopa_owner_shell = $PID
            }
            $global:LASTEXITCODE = 0
        }
        'off' {
            if ($Arguments.Count -eq 2 -and ($Arguments[1] -ceq '--help' -or $Arguments[1] -ceq '-h')) {
                'Usage: hoopa env off'
                $global:LASTEXITCODE = 0
                return
            }
            if ($Arguments.Count -ne 1) {
                $global:LASTEXITCODE = 2
                $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env off'))
                return
            }
            if ($state -eq 'active') {
                foreach ($name in $names) {
                    if ($script:__hoopa_baseline.ContainsKey($name)) {
                        Set-Item -LiteralPath "Env:$name" -Value $script:__hoopa_baseline[$name]
                    } else {
                        Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
                    }
                }
                $env:HOOPA_ROUTE = $null
                Remove-Variable -Scope Script -Name __hoopa_active, __hoopa_owner_shell, __hoopa_baseline
            }
            $global:LASTEXITCODE = 0
        }
        'status' {
            if ($Arguments.Count -eq 2 -and ($Arguments[1] -ceq '--help' -or $Arguments[1] -ceq '-h')) {
                'Usage: hoopa env status [--json]'
                $global:LASTEXITCODE = 0
                return
            }
            if ($Arguments.Count -gt 2 -or ($Arguments.Count -eq 2 -and $Arguments[1] -cne '--json')) {
                $global:LASTEXITCODE = 2
                $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env status [--json]'))
                return
            }
            $data = [ordered]@{state = $state}
            if ($state -ne 'inactive') {
                $data['route'] = [string]$env:HOOPA_ROUTE
            }
            if ($state -eq 'active') {
                $data['proxy_url'] = [string]$env:HTTP_PROXY
                $data['no_proxy'] = [string]$env:NO_PROXY
            } elseif ($state -eq 'inherited') {
                $data['note'] = 'off will not touch the parent baseline'
            }
            if ($Arguments[1] -ceq '--json') {
                ConvertTo-Json -InputObject ([ordered]@{schema_version = 'v1'; ok = $true; data = $data}) -Compress -Depth 3
            } else {
                foreach ($item in $data.GetEnumerator()) {
                    '{0}: {1}' -f $item.Key, $item.Value
                }
            }
            $global:LASTEXITCODE = 0
        }
        default {
            $global:LASTEXITCODE = 2
            $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env on [route] | switch <route> | off | status [--json]'))
            return
        }
    }
}

function global:hoopa {
    [CmdletBinding(PositionalBinding=$false)]
    param([Parameter(ValueFromRemainingArguments)] [object[]] $rawArgs = @())

    $offset = 0
    $json = $false
    $pinnedHome = @HOME@
    while ($offset -lt $rawArgs.Count) {
        if ($rawArgs[$offset] -ceq '--json') {
            $json = $true
            $offset++
        } elseif ($pinnedHome -and $rawArgs[$offset] -ceq '--home' -and
            ($offset + 1) -lt $rawArgs.Count -and $rawArgs[$offset + 1] -ceq $pinnedHome) {
            $offset += 2
        } elseif ($pinnedHome -and $rawArgs[$offset] -ceq "--home=$pinnedHome") {
            $offset++
        } else {
            break
        }
    }

    if ($rawArgs.Count - $offset -ge 2 -and $rawArgs[$offset] -ceq 'env' -and
        $rawArgs[$offset + 1] -cin @('on', 'switch', 'off', 'status')) {
        $forward = @($rawArgs[($offset + 1)..($rawArgs.Count - 1)])
        if ($json -and $forward.Count -eq 1 -and $forward[0] -ceq 'status') {
            $forward += '--json'
        }
        hoopa-env -Arguments $forward -ErrorAction SilentlyContinue -ErrorVariable hoopaFailure
        if ($hoopaFailure.Count -gt 0) {
            # Write-Error alone leaves a wrapper's caller with $? = $true.
            $ErrorActionPreference = 'Continue'
            $PSCmdlet.WriteError($hoopaFailure[0])
        }
    } elseif ($rawArgs -ccontains '--' -and ($PSBoundParameters.Keys -ne 'rawArgs')) {
        # Never run a child after PowerShell has consumed one of its flags.
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = 2
        $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new(
            [System.ArgumentException]::new('PowerShell bound a command option. Use hoopa -- run <route> -- <command> [args...] to forward all arguments.'),
            'HoopaRunArguments', 'InvalidArgument', $null))
    } else {
        & @HOOPA@ @rawArgs
    }
}
