# The pinned binary appends a JSON list of KEY=value strings. Match complete
# tokens before decoding escapes so even quotes and newlines remain data.
function __hoopa_environment
    set -l token '"[A-Za-z_][A-Za-z_0-9]*=(?:[^"\x5c]|\x5c(?:["/bfnrt\x5c]|u[[:xdigit:]]{4}))*"'
    set -l entries (string match -rg -- ',"environment":\[('$token'(?:,'$token')*)\]\}\}$' "$argv[1]")
    set -q entries[1]; or return 1
    for entry in (string match -ar -- $token "$entries")
        set -l value (string sub -s 2 -e -1 -- "$entry")
        set value (string replace -ar -- '\x5c/|\x5c\x5c(*SKIP)(*F)' '/' "$value")
        # A NUL delimiter preserves empty values and trailing newlines.
        printf '%b\0' "$value"
    end
end

function __hoopa_quote_json
    # The sentinel preserves trailing newlines until they have been escaped.
    set -l value "$argv[1]".
    set value (string replace -a -- '\\' '\\\\' "$value" | string collect)
    set value (string replace -a -- '"' '\\"' "$value" | string collect)
    for hex in 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
        set -l byte "\\x$hex"
        set value (string replace -a -- (printf '%b\0' "$byte" | string split0) "\\u00$hex" "$value" | string collect)
    end
    printf '"%s"' (string replace -r -- '\.$' '' "$value" | string collect --allow-empty)
end

function __hoopa_status
    set -l note 'off will not touch the parent baseline'
    if test "$argv[2]" = --json
        printf '{"schema_version":"v1","ok":true,"data":{"state":"%s"' "$argv[1]"
        if test "$argv[1]" != inactive
            printf ',"route":'; __hoopa_quote_json "$HOOPA_ROUTE"
        end
        switch "$argv[1]"
            case active
                printf ',"proxy_url":'; __hoopa_quote_json "$HTTP_PROXY"
                printf ',"no_proxy":'; __hoopa_quote_json "$NO_PROXY"
            case inherited
                printf ',"note":"%s"' "$note"
        end
        printf '}}\n'
    else
        printf 'state: %s\n' "$argv[1]"
        switch "$argv[1]"
            case active
                printf 'route: %s\nproxy_url: %s\nno_proxy: %s\n' "$HOOPA_ROUTE" "$HTTP_PROXY" "$NO_PROXY"
            case inherited
                printf 'route: %s\nnote: %s\n' "$HOOPA_ROUTE" "$note"
        end
    end
end

function __hoopa_assign
    # Fish set preserves the previous status on successful assignment.
    switch "$argv[2]"
        case global_exported
            true
            set -gx $argv[1] $argv[3..-1]
        case global_local
            true
            set -gu $argv[1] $argv[3..-1]
        case none_or_universal
            if set -qg $argv[1]
                set -eg $argv[1]
            end
        case '*'
            return 1
    end
end

function hoopa-env
    set -l __hoopa_owner %self
    if test "$__hoopa_owner" = '%self'
        set __hoopa_owner $fish_pid
    end
    set -l __hoopa_state inactive
    if test "$__hoopa_active" = 1; and test "$__hoopa_owner_shell" = "$__hoopa_owner"
        set __hoopa_state active
    else if set -q HOOPA_ROUTE
        set __hoopa_state inherited
    end

    switch "$argv[1]"
        case on switch off
            if test (count $argv) -eq 2; and begin; test "$argv[2]" = --help; or test "$argv[2]" = -h; end
                printf '%s\n' 'Usage: hoopa env <on|switch> [route] [--target <profile>] | off'
                return 0
            end
            set -l __hoopa_names
            set -l __hoopa_values
            if test "$argv[1]" = off
                if test (count $argv) -ne 1
                    printf '%s\n' 'Usage: hoopa env off' >&2
                    return 2
                end
                test "$__hoopa_state" = active; or return 0
            else
                set -l result (command @HOOPA@ env resolve --json --session -- $argv[2..-1])
                set -l code $status
                if test $code -ne 0
                    printf '%s\n' $result >&2
                    return $code
                end
                if not string match -q -- '{"schema_version":"v1","ok":true,"data":{*}}' "$result"
                    printf '%s\n' 'Cannot read hoopa env resolve JSON' >&2
                    return 1
                end
                for entry in (__hoopa_environment "$result" | string split0)
                    set -l __hoopa_key (string split -m1 -- = "$entry")[1]
                    contains -- "$__hoopa_key" $__hoopa_names; and return 1
                    set -a __hoopa_names "$__hoopa_key"
                    set -a __hoopa_values (string split -m1 -- = "$entry")[2]
                end
                for __hoopa_key in @PROXY_VARS@ HOOPA_ROUTE
                    if not contains -- "$__hoopa_key" $__hoopa_names
                        printf '%s\n' 'Cannot read hoopa env resolve JSON' >&2
                        return 1
                    end
                end
            end

            # Snapshot every key in the union, including unexported lists.
            set -l __hoopa_changes $__hoopa_names
            if test "$__hoopa_state" = active
                for __hoopa_key in $__hoopa_owned
                    contains -- "$__hoopa_key" $__hoopa_names; or set -a __hoopa_changes $__hoopa_key
                end
            end
            for __hoopa_key in $__hoopa_changes
                set -f __hoopa_prior_$__hoopa_key none_or_universal
                if set -qg $__hoopa_key
                    if set -qxg $__hoopa_key
                        set -f __hoopa_prior_$__hoopa_key global_exported
                    else
                        set -f __hoopa_prior_$__hoopa_key global_local
                    end
                    set -f --unpath __hoopa_before_$__hoopa_key $$__hoopa_key
                end
            end
            for __hoopa_key in $__hoopa_changes
                set -l __hoopa_i (contains -i -- "$__hoopa_key" $__hoopa_names)
                if test -n "$__hoopa_i"
                    __hoopa_assign $__hoopa_key global_exported "$__hoopa_values[$__hoopa_i]"
                else
                    set -l __hoopa_saved __hoopa_saved_$__hoopa_key
                    set -l __hoopa_scope __hoopa_scope_$__hoopa_key
                    __hoopa_assign $__hoopa_key $$__hoopa_scope $$__hoopa_saved
                end
                if test $status -ne 0
                    for __hoopa_key in $__hoopa_changes
                        set -l __hoopa_prior __hoopa_prior_$__hoopa_key
                        set -l __hoopa_before __hoopa_before_$__hoopa_key
                        __hoopa_assign $__hoopa_key $$__hoopa_prior $$__hoopa_before
                    end
                    return 1
                end
            end

            # Only retain baselines for variables the new profile owns.
            for __hoopa_key in $__hoopa_changes
                if not contains -- "$__hoopa_key" $__hoopa_names
                    set -eg __hoopa_saved_$__hoopa_key
                    set -eg __hoopa_scope_$__hoopa_key
                else if test "$__hoopa_key" = HOOPA_ROUTE
                    set -gu __hoopa_scope_$__hoopa_key none_or_universal
                else if test "$__hoopa_state" != active; or not contains -- "$__hoopa_key" $__hoopa_owned
                    set -l __hoopa_prior __hoopa_prior_$__hoopa_key
                    set -l __hoopa_before __hoopa_before_$__hoopa_key
                    set -gu __hoopa_scope_$__hoopa_key $$__hoopa_prior
                    set -gu --unpath __hoopa_saved_$__hoopa_key $$__hoopa_before
                end
            end
            if test "$argv[1]" = off
                set -eg __hoopa_owned
                set -eg __hoopa_active
                set -eg __hoopa_owner_shell
                return 0
            end
            set -gu __hoopa_owned $__hoopa_names
            set -gu __hoopa_active 1
            set -gu __hoopa_owner_shell $__hoopa_owner
        case status
            if test (count $argv) -eq 2; and begin; test "$argv[2]" = --help; or test "$argv[2]" = -h; end
                printf '%s\n' 'Usage: hoopa env status [--json]'
                return 0
            end
            if test (count $argv) -gt 2; or begin; set -q argv[2]; and test "$argv[2]" != --json; end
                printf '%s\n' 'Usage: hoopa env status [--json]' >&2
                return 2
            end
            __hoopa_status "$__hoopa_state" "$argv[2]"
        case '*'
            printf '%s\n' 'Usage: hoopa env <on|switch> [route] [--target <profile>] | off | status [--json]' >&2
            return 2
    end
    return 0
end

function hoopa
    set -l forward $argv
    set -l json_flag
    set -l pinned_home @HOME@
    while set -q forward[1]
        switch "$forward[1]"
            case --json
                set json_flag --json
                set forward $forward[2..-1]
            case --home
                test -n "$pinned_home"; and test "$forward[2]" = "$pinned_home"; or break
                set forward $forward[3..-1]
            case '--home=*'
                test -n "$pinned_home"; and test "$forward[1]" = "--home=$pinned_home"; or break
                set forward $forward[2..-1]
            case '*'
                break
        end
    end
    switch "$forward[1]:$forward[2]"
        case env:on env:switch env:off env:status
            if test "$forward[2]" = status; and test (count $forward) -eq 2
                hoopa-env status $json_flag
            else
                hoopa-env $forward[2..-1]
            end
        case '*'
            command @HOOPA@ $argv
    end
end
