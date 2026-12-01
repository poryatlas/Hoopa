@SETUP@
# Decode the compact v1 envelope from the pinned hoopa binary. The payload
# contains string fields and one string list. None of it is shell code.
__hoopa_read_route() {
    local __hoopa_prefix='{"schema_version":"v1","ok":true,"data":{'
    local __hoopa_json="${1#"$__hoopa_prefix"}" __hoopa_decoded __hoopa_key
    local __hoopa_have_no_proxy=0
    [[ $__hoopa_json != "$1" ]] || return 1

    while :; do
        __hoopa_json_string || return 1
        __hoopa_key=$__hoopa_decoded
        [[ $__hoopa_json == :* ]] || return 1
        __hoopa_json=${__hoopa_json#:}
        case $__hoopa_json in
            \"*)
                __hoopa_json_string || return 1
                case $__hoopa_key in
                    route) __hoopa_route=$__hoopa_decoded ;;
                    proxy_url) __hoopa_proxy=$__hoopa_decoded ;;
                    no_proxy) __hoopa_no_proxy=$__hoopa_decoded; __hoopa_have_no_proxy=1 ;;
                esac
                ;;
            \[*)
                [[ $__hoopa_key == no_proxy_list ]] || return 1
                __hoopa_json=${__hoopa_json#\[}
                if [[ $__hoopa_json != \]* ]]; then
                    while :; do
                        __hoopa_json_string || return 1
                        [[ $__hoopa_json == ,* ]] || break
                        __hoopa_json=${__hoopa_json#,}
                    done
                fi
                [[ $__hoopa_json == \]* ]] || return 1
                __hoopa_json=${__hoopa_json#\]}
                ;;
            *) return 1 ;;
        esac
        case $__hoopa_json in
            ,*) __hoopa_json=${__hoopa_json#,} ;;
            '}}') break ;;
            *) return 1 ;;
        esac
    done
    [[ -n $__hoopa_route && -n $__hoopa_proxy && $__hoopa_have_no_proxy == 1 ]]
}

__hoopa_json_string() {
    local __hoopa_chunk __hoopa_escape __hoopa_piece
    [[ $__hoopa_json == \"* ]] || return 1
    __hoopa_json=${__hoopa_json#\"}
    __hoopa_decoded=
    while :; do
        __hoopa_chunk=${__hoopa_json%%[\"\\]*}
        __hoopa_decoded+=$__hoopa_chunk
        __hoopa_json=${__hoopa_json#"$__hoopa_chunk"}
        case $__hoopa_json in
            \"*) __hoopa_json=${__hoopa_json#\"}; return 0 ;;
            \\*)
                __hoopa_json=${__hoopa_json#\\}
                __hoopa_escape=${__hoopa_json:0:1}
                __hoopa_json=${__hoopa_json:1}
                case $__hoopa_escape in
                    \"|\\|/) __hoopa_piece=$__hoopa_escape ;;
                    b|f|n|r|t) printf -v __hoopa_piece '%b' "\\$__hoopa_escape" ;;
                    u) __hoopa_json_unicode || return 1 ;;
                    *) return 1 ;;
                esac
                __hoopa_decoded+=$__hoopa_piece
                ;;
            *) return 1 ;;
        esac
    done
}

# Emit UTF-8 bytes directly so decoding also works under LC_ALL=C.
__hoopa_json_unicode() {
    local __hoopa_hex=${__hoopa_json:0:4} __hoopa_code __hoopa_low __hoopa_bytes
    [[ $__hoopa_hex == [[:xdigit:]][[:xdigit:]][[:xdigit:]][[:xdigit:]] ]] || return 1
    __hoopa_json=${__hoopa_json:4}
    __hoopa_code=$((16#$__hoopa_hex))
    if (( __hoopa_code >= 0xd800 && __hoopa_code <= 0xdbff )); then
        [[ $__hoopa_json == \\u* ]] || return 1
        __hoopa_json=${__hoopa_json#\\u}
        __hoopa_hex=${__hoopa_json:0:4}
        [[ $__hoopa_hex == [[:xdigit:]][[:xdigit:]][[:xdigit:]][[:xdigit:]] ]] || return 1
        __hoopa_json=${__hoopa_json:4}
        __hoopa_low=$((16#$__hoopa_hex))
        (( __hoopa_low >= 0xdc00 && __hoopa_low <= 0xdfff )) || return 1
        __hoopa_code=$((0x10000 + ((__hoopa_code - 0xd800) << 10) + __hoopa_low - 0xdc00))
    fi
    if (( __hoopa_code == 0 || (__hoopa_code >= 0xdc00 && __hoopa_code <= 0xdfff) )); then
        return 1
    elif (( __hoopa_code < 0x80 )); then
        printf -v __hoopa_bytes '\\x%02x' "$__hoopa_code"
    elif (( __hoopa_code < 0x800 )); then
        printf -v __hoopa_bytes '\\x%02x\\x%02x' \
            "$((0xc0 | (__hoopa_code >> 6)))" "$((0x80 | (__hoopa_code & 63)))"
    elif (( __hoopa_code < 0x10000 )); then
        printf -v __hoopa_bytes '\\x%02x\\x%02x\\x%02x' \
            "$((0xe0 | (__hoopa_code >> 12)))" "$((0x80 | ((__hoopa_code >> 6) & 63)))" \
            "$((0x80 | (__hoopa_code & 63)))"
    else
        printf -v __hoopa_bytes '\\x%02x\\x%02x\\x%02x\\x%02x' \
            "$((0xf0 | (__hoopa_code >> 18)))" "$((0x80 | ((__hoopa_code >> 12) & 63)))" \
            "$((0x80 | ((__hoopa_code >> 6) & 63)))" "$((0x80 | (__hoopa_code & 63)))"
    fi
    printf -v __hoopa_piece '%b' "$__hoopa_bytes"
}

__hoopa_quote_json() {
    local LC_ALL=C __hoopa_text=$1 __hoopa_char
    printf '"'
    while [[ -n $__hoopa_text ]]; do
        __hoopa_char=${__hoopa_text:0:1}
        __hoopa_text=${__hoopa_text:1}
        case $__hoopa_char in
            \"|\\) printf '\\%s' "$__hoopa_char" ;;
            [$'\x01'-$'\x1f']) printf '\\u%04x' "'$__hoopa_char" ;;
            *) printf '%s' "$__hoopa_char" ;;
        esac
    done
    printf '"'
}

__hoopa_status() {
    local __hoopa_note='off will not touch the parent baseline'
    if [[ "$2" == --json ]]; then
        printf '{"schema_version":"v1","ok":true,"data":{"state":"%s"' "$1"
        if [[ $1 != inactive ]]; then
            printf ',"route":'; __hoopa_quote_json "${HOOPA_ROUTE-}"
        fi
        if [[ $1 == active ]]; then
            printf ',"proxy_url":'; __hoopa_quote_json "${HTTP_PROXY-}"
            printf ',"no_proxy":'; __hoopa_quote_json "${NO_PROXY-}"
        elif [[ $1 == inherited ]]; then
            printf ',"note":"%s"' "$__hoopa_note"
        fi
        printf '}}\n'
    else
        printf 'state: %s\n' "$1"
        case $1 in
            active) printf 'route: %s\nproxy_url: %s\nno_proxy: %s\n' "${HOOPA_ROUTE-}" "${HTTP_PROXY-}" "${NO_PROXY-}" ;;
            inherited) printf 'route: %s\nnote: %s\n' "${HOOPA_ROUTE-}" "$__hoopa_note" ;;
        esac
    fi
}

hoopa-env() {
    @LOCAL_OPTIONS@
    local __hoopa_owner="@OWNER@" __hoopa_state=inactive
    local __hoopa_op=${1-} __hoopa_name __hoopa_decl __hoopa_flags
    if [[ ${__hoopa_active-} == 1 && ${__hoopa_owner_shell-} == "$__hoopa_owner" ]]; then
        __hoopa_state=active
    elif [[ ${HOOPA_ROUTE+x} ]]; then
        __hoopa_state=inherited
    fi
    if (( $# > 0 )); then
        shift
    fi

    case $__hoopa_op in
        on|switch)
            if (( $# == 1 )) && [[ $1 == --help || $1 == -h ]]; then
                printf '%s\n' 'Usage: hoopa env on [route] | switch <route>'
                return 0
            fi
            if (( $# > 1 )) || [[ $__hoopa_op == switch && $# == 0 ]] || [[ ${1-} == -* ]]; then
                printf '%s\n' 'Usage: hoopa env on [route] | switch <route>' >&2
                return 2
            fi
            local __hoopa_result __hoopa_exit __hoopa_route= __hoopa_proxy= __hoopa_no_proxy=
            if __hoopa_result=$(command @HOOPA@ env resolve "$@" --json); then
                if ! __hoopa_read_route "$__hoopa_result"; then
                    printf '%s\n' 'Cannot read hoopa env resolve JSON' >&2
                    return 1
                fi
            else
                __hoopa_exit=$?
                printf '%s\n' "$__hoopa_result" >&2
                return "$__hoopa_exit"
            fi

            local __hoopa_caller=1 __hoopa_nested=0
            local -A __hoopa_exported=()
            @CHECK_CALLER@
            for __hoopa_name in @PROXY_VARS@ HOOPA_ROUTE; do
                __hoopa_decl=$(@DECLARE@ "$__hoopa_name" 2>/dev/null) || __hoopa_decl=
                __hoopa_flags=${__hoopa_decl%%" $__hoopa_name="*}
                __hoopa_flags=${__hoopa_flags%" $__hoopa_name"}
                case $__hoopa_flags in
                    'declare -'*r*|'typeset -'*r*|'export -'*r*)
                        printf 'Cannot change readonly variable %s\n' "$__hoopa_name" >&2
                        return 1
                        ;;
                esac
                if [[ $__hoopa_nested == 1 ]] && @SHADOWED@; then
                    printf 'Cannot change %s while shadowed by a function-local variable\n' "$__hoopa_name" >&2
                    return 1
                fi
                case $__hoopa_flags in
                    export|'export -'*|'declare -'*x*|'typeset -'*x*) __hoopa_exported[$__hoopa_name]=1 ;;
                esac
            done

            if [[ $__hoopa_state != active ]]; then
                @DECLARE_BASELINE@ +x __hoopa_saved=() __hoopa_scopes=()
                for __hoopa_name in @PROXY_VARS@; do
                    if [[ @PRESENT@ ]]; then
                        __hoopa_saved[$__hoopa_name]="@VALUE@"
                        if [[ ${__hoopa_exported[$__hoopa_name]-} == 1 ]]; then
                            __hoopa_scopes[$__hoopa_name]=exported
                        else
                            __hoopa_scopes[$__hoopa_name]=local
                        fi
                    fi
                done
            fi
            export HTTP_PROXY="$__hoopa_proxy" HTTPS_PROXY="$__hoopa_proxy" ALL_PROXY="$__hoopa_proxy" NO_PROXY="$__hoopa_no_proxy" || return 1
            export http_proxy="$__hoopa_proxy" https_proxy="$__hoopa_proxy" all_proxy="$__hoopa_proxy" no_proxy="$__hoopa_no_proxy" || return 1
            export HOOPA_ROUTE="$__hoopa_route" || return 1
            if [[ $__hoopa_state != active ]]; then
                __hoopa_active=1
                __hoopa_owner_shell=$__hoopa_owner
                @UNEXPORT@ __hoopa_active __hoopa_owner_shell
            fi
            ;;
        off)
            if (( $# == 1 )) && [[ $1 == --help || $1 == -h ]]; then
                printf '%s\n' 'Usage: hoopa env off'
                return 0
            fi
            if (( $# != 0 )); then
                printf '%s\n' 'Usage: hoopa env off' >&2
                return 2
            fi
            if [[ $__hoopa_state == active ]]; then
                local __hoopa_caller=1 __hoopa_nested=0
                @CHECK_CALLER@
                for __hoopa_name in @PROXY_VARS@ HOOPA_ROUTE; do
                    __hoopa_decl=$(@DECLARE@ "$__hoopa_name" 2>/dev/null) || __hoopa_decl=
                    __hoopa_flags=${__hoopa_decl%%" $__hoopa_name="*}
                    __hoopa_flags=${__hoopa_flags%" $__hoopa_name"}
                    case $__hoopa_flags in
                        'declare -'*r*|'typeset -'*r*|'export -'*r*)
                            printf 'Cannot restore readonly variable %s\n' "$__hoopa_name" >&2
                            return 1
                            ;;
                    esac
                    if [[ $__hoopa_nested == 1 ]] && @SHADOWED@; then
                        printf 'Cannot restore %s while shadowed by a function-local variable\n' "$__hoopa_name" >&2
                        return 1
                    fi
                done
                for __hoopa_name in @PROXY_VARS@; do
                    case ${__hoopa_scopes[$__hoopa_name]-} in
                        exported) export "$__hoopa_name=${__hoopa_saved[$__hoopa_name]}" || return 1 ;;
                        local)
                            printf -v "$__hoopa_name" '%s' "${__hoopa_saved[$__hoopa_name]}" || return 1
                            @UNEXPORT@ "$__hoopa_name" || return 1
                            ;;
                        *) unset "$__hoopa_name" || return 1 ;;
                    esac
                done
                unset HOOPA_ROUTE __hoopa_active __hoopa_owner_shell __hoopa_saved __hoopa_scopes
            fi
            ;;
        status)
            if (( $# == 1 )) && [[ $1 == --help || $1 == -h ]]; then
                printf '%s\n' 'Usage: hoopa env status [--json]'
                return 0
            fi
            if (( $# > 1 )) || [[ $# == 1 && $1 != --json ]]; then
                printf '%s\n' 'Usage: hoopa env status [--json]' >&2
                return 2
            fi
            __hoopa_status "$__hoopa_state" "${1-}"
            ;;
        *)
            printf '%s\n' 'Usage: hoopa env on [route] | switch <route> | off | status [--json]' >&2
            return 2
            ;;
    esac
}

hoopa() {
    @LOCAL_OPTIONS@
    local -a __hoopa_args=("$@")
    local __hoopa_json_flag= __hoopa_home=@HOME@
    while (( $# > 0 )); do
        case $1 in
            --json)
                __hoopa_json_flag=--json
                shift
                ;;
            --home)
                [[ -n $__hoopa_home && ${2-} == "$__hoopa_home" ]] || break
                shift 2
                ;;
            --home=*)
                [[ -n $__hoopa_home && ${1#--home=} == "$__hoopa_home" ]] || break
                shift
                ;;
            *) break ;;
        esac
    done
    case "${1-}:${2-}" in
        env:on|env:switch|env:off|env:status)
            shift
            if [[ $1 == status && $# == 1 && -n $__hoopa_json_flag ]]; then
                hoopa-env status --json
                return $?
            fi
            hoopa-env "$@"
            ;;
        *) command @HOOPA@ "${__hoopa_args[@]}" ;;
    esac
}
