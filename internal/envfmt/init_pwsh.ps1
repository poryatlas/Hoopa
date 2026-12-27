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
        { $_ -cin @('on', 'switch', 'off') } {
            if ($Arguments.Count -eq 2 -and ($Arguments[1] -ceq '--help' -or $Arguments[1] -ceq '-h')) {
                'Usage: hoopa env <on|switch> [route] [--target <profile>] | off'
                $global:LASTEXITCODE = 0
                return
            }
            $next = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
            if ($_ -ceq 'off') {
                if ($Arguments.Count -ne 1) {
                    $global:LASTEXITCODE = 2
                    $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env off'))
                    return
                }
                if ($state -ne 'active') {
                    $global:LASTEXITCODE = 0
                    return
                }
            } else {
                $resolveArgs = @()
                if ($Arguments.Count -gt 1) {
                    $resolveArgs = $Arguments[1..($Arguments.Count - 1)]
                }
                $PSNativeCommandUseErrorActionPreference = $false
                $response = (& @HOOPA@ env resolve --json --session '--' @resolveArgs) -join [Environment]::NewLine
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
                    foreach ($entry in $data['environment']) {
                        if ($entry -isnot [string] -or $entry -cnotmatch '^[A-Za-z_][A-Za-z_0-9]*=') {
                            throw 'Invalid session assignment'
                        }
                        $key, $value = $entry -split '=', 2
                        $next.Add($key, $value)
                    }
                    foreach ($name in $names + 'HOOPA_ROUTE') {
                        if (!$next.ContainsKey($name)) { throw 'Incomplete session' }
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
            }

            # Keep the current session intact until the whole update succeeds.
            $before = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
            $baseline = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
            $changes = $next.Clone()
            if ($state -eq 'active') {
                foreach ($name in $script:__hoopa_baseline.Keys) {
                    if (!$next.ContainsKey($name)) {
                        $changes[$name] = $script:__hoopa_baseline[$name]
                    }
                }
            }
            foreach ($name in $changes.Keys) {
                $value = $null
                if (Test-Path -LiteralPath "Env:$name") {
                    $value = (Get-Item -LiteralPath "Env:$name").Value
                }
                if (($PSVersionTable.PSVersion -lt [version]'7.5' -and $value -ceq '') -or
                    ($PSVersionTable.PSVersion -lt [version]'7.5' -and $changes[$name] -ceq '')) {
                    $global:LASTEXITCODE = 1
                    $PSCmdlet.WriteError((& $newErrorRecord "PowerShell 7.5 or newer is required for an empty $name."))
                    return
                }
                $before[$name] = $value
                if ($next.ContainsKey($name)) {
                    if ($state -eq 'active' -and $script:__hoopa_baseline.ContainsKey($name)) {
                        $baseline[$name] = $script:__hoopa_baseline[$name]
                    } elseif ($name -ceq 'HOOPA_ROUTE') {
                        $baseline[$name] = $null
                    } else {
                        $baseline[$name] = $value
                    }
                }
            }
            $apply = {
                param($assignments)
                foreach ($name in $assignments.Keys) {
                    if ($null -ne $assignments[$name]) {
                        Set-Item -LiteralPath "Env:$name" -Value $assignments[$name] -ErrorAction Stop
                    } elseif (Test-Path -LiteralPath "Env:$name") {
                        Remove-Item -LiteralPath "Env:$name" -ErrorAction Stop
                    }
                }
            }
            try {
                & $apply $changes
            } catch {
                & $apply $before
                $global:LASTEXITCODE = 1
                $PSCmdlet.WriteError((& $newErrorRecord 'Cannot update shell environment'))
                return
            }
            if ($Arguments[0] -ceq 'off') {
                Remove-Variable -Scope Script -Name __hoopa_active, __hoopa_owner_shell, __hoopa_baseline
            } else {
                $script:__hoopa_baseline = $baseline
                $script:__hoopa_active = 1
                $script:__hoopa_owner_shell = $PID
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
            $PSCmdlet.WriteError((& $newErrorRecord 'Usage: hoopa env <on|switch> [route] [--target <profile>] | off | status [--json]'))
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
