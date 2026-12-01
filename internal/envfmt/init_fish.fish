# Match complete JSON tokens, skipping quoted strings that are not the field.
function __hoopa_json_field
    set -l token '"(?:[^"\x5c]|\x5c(?:["/bfnrt\x5c]|u[[:xdigit:]]{4}))*"'
    set -l field (string match -r -- '"'$argv[2]'":('$token')|'$token'(*SKIP)(*F)' "$argv[1]")
    set -q field[2]; or return 1
    set -l value (string replace -r -- '^"(.*)"$' '$1' "$field[2]" | string collect --allow-empty)
    set value (string replace -ar -- '\x5c/|\x5c\x5c(*SKIP)(*F)' '/' "$value" | string collect --allow-empty)
    # A NUL delimiter preserves empty strings and trailing newlines.
    printf '%b\0' "$value"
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
        case on switch
            if test (count $argv) -eq 2; and begin; test "$argv[2]" = --help; or test "$argv[2]" = -h; end
                printf '%s\n' 'Usage: hoopa env on [route] | switch <route>'
                return 0
            end
            if test (count $argv) -gt 2; or begin; test "$argv[1]" = switch; and not set -q argv[2]; end; or string match -q -- '-*' "$argv[2]"
                printf '%s\n' 'Usage: hoopa env on [route] | switch <route>' >&2
                return 2
            end
            set -l __hoopa_result (command @HOOPA@ env resolve $argv[2..-1] --json)
            set -l __hoopa_exit $status
            if test $__hoopa_exit -ne 0
                printf '%s\n' $__hoopa_result >&2
                return $__hoopa_exit
            end
            set -l __hoopa_route (__hoopa_json_field "$__hoopa_result" route | string split0)
            set -l __hoopa_proxy (__hoopa_json_field "$__hoopa_result" proxy_url | string split0)
            set -l __hoopa_no_proxy (__hoopa_json_field "$__hoopa_result" no_proxy | string split0)
            if not string match -q -- '{"schema_version":"v1","ok":true,"data":{*}}' "$__hoopa_result"; or test -z "$__hoopa_route"; or test -z "$__hoopa_proxy"; or not set -q __hoopa_no_proxy[1]
                printf '%s\n' 'Cannot read hoopa env resolve JSON' >&2
                return 1
            end

            for __hoopa_name in @PROXY_VARS@
                if test "$__hoopa_state" != active
                    set -l scope none_or_universal
                    if set -qg $__hoopa_name
                        if set -qxg $__hoopa_name
                            set scope global_exported
                        else
                            set scope global_local
                        end
                        set -gu __hoopa_saved_$__hoopa_name $$__hoopa_name
                    end
                    set -gu __hoopa_scope_$__hoopa_name $scope
                end
                switch $__hoopa_name
                    case NO_PROXY no_proxy
                        set -gx $__hoopa_name "$__hoopa_no_proxy"
                    case '*'
                        set -gx $__hoopa_name "$__hoopa_proxy"
                end
            end
            set -gu __hoopa_active 1
            set -gu __hoopa_owner_shell $__hoopa_owner
            set -gx HOOPA_ROUTE "$__hoopa_route"
        case off
            if test (count $argv) -eq 2; and begin; test "$argv[2]" = --help; or test "$argv[2]" = -h; end
                printf '%s\n' 'Usage: hoopa env off'
                return 0
            end
            if test (count $argv) -ne 1
                printf '%s\n' 'Usage: hoopa env off' >&2
                return 2
            end
            if test "$__hoopa_state" = active
                for __hoopa_name in @PROXY_VARS@
                    set -l saved __hoopa_saved_$__hoopa_name
                    set -l scope __hoopa_scope_$__hoopa_name
                    switch "$$scope"
                        case global_exported
                            set -gx $__hoopa_name $$saved
                        case global_local
                            set -gu $__hoopa_name $$saved
                        case none_or_universal
                            set -eg $__hoopa_name
                    end
                    set -eg $saved
                    set -eg $scope
                end
                set -eg HOOPA_ROUTE
                set -eg __hoopa_active
                set -eg __hoopa_owner_shell
            end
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
            printf '%s\n' 'Usage: hoopa env on [route] | switch <route> | off | status [--json]' >&2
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
