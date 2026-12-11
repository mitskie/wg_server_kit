#!/usr/bin/env bash
# amneziawg.sh — протокольная логика AmneziaWG (awg0), профили 1.0–3.1
# Диапазоны параметров — дословно из официального README amneziawg-linux-kernel-module:
#   Jc: 1..128 (рекомендуется 4..12)
#   Jmin < Jmax, Jmin < 1280 (рекомендуется 8); Jmax <= 1280 (рекомендуется 80)
#   S1 <= 1132 (=1280-148), S2 <= 1188 (=1280-92), S1+56 != S2 (рекомендуется 15..150)
#   H1..H4 уникальны (рекомендуется 5..2147483647)
# Все параметры сервера и клиента совпадают, кроме Jc/Jmin/Jmax (могут различаться).
# shellcheck shell=bash

awg_conf_path()  { wgm_awg_conf; }
awg_iface_name() { printf '%s' "${AWG_IFACE:-awg0}"; }
awg_tool_bin()   { command -v awg || :; }
awg_quick_bin()  { command -v awg-quick || :; }

awg_params_file() { wgm_awg_params; }

awg_params_read() {
    # печатает строки "KEY=VALUE" из файла параметров; возвращает 1, если файла нет
    local f
    f="$(awg_params_file)"
    [[ -f "$f" ]] || return 1
    cat "$f"
}

awg_params_get() {
    # awg_params_get <key> — значение параметра из root-only файла профиля
    local want="$1" f
    f="$(awg_params_file)"
    [[ -r "$f" ]] || return 1
    awk -F= -v k="$want" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$f"
}

awg_params_get_from_file() {
    local f="$1" want="$2"
    [[ -r "$f" ]] || return 1
    awk -F= -v k="$want" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$f"
}

awg_params_validate() {
    # awg_params_validate <jc> <jmin> <jmax> <s1> <s2> <h1> <h2> <h3> <h4>
    local jc="$1" jmin="$2" jmax="$3" s1="$4" s2="$5" h1="$6" h2="$7" h3="$8" h4="$9"
    is_uint32 "$jc"   || { msg "AWG: Jc должно быть числом"; return 1; }
    is_uint32 "$jmin" || { msg "AWG: Jmin должно быть числом"; return 1; }
    is_uint32 "$jmax" || { msg "AWG: Jmax должно быть числом"; return 1; }
    is_uint32 "$s1"   || { msg "AWG: S1 должно быть числом"; return 1; }
    is_uint32 "$s2"   || { msg "AWG: S2 должно быть числом"; return 1; }
    local h
    for h in "$h1" "$h2" "$h3" "$h4"; do
        is_uint32 "$h" || { msg "AWG: H1..H4 должны быть числами"; return 1; }
        (( h >= 5 && h <= 2147483647 )) || { msg "AWG: H* должно быть в диапазоне 5..2147483647"; return 1; }
    done
    (( jc >= 1 && jc <= 128 ))      || { msg "AWG: Jc вне диапазона 1..128"; return 1; }
    (( jmin >= 1 ))                  || { msg "AWG: Jmin должно быть >= 1"; return 1; }
    (( jmax > jmin ))               || { msg "AWG: требуется Jmax > Jmin"; return 1; }
    (( jmax <= 1280 ))              || { msg "AWG: Jmax <= 1280"; return 1; }
    (( s1 <= 1132 ))                || { msg "AWG: S1 <= 1132"; return 1; }
    (( s2 <= 1188 ))                || { msg "AWG: S2 <= 1188"; return 1; }
    (( s1 + 56 != s2 ))             || { msg "AWG: требуется S1 + 56 != S2"; return 1; }
    local -a hs=("$h1" "$h2" "$h3" "$h4")
    local i j
    for i in 0 1 2 3; do
        for j in 0 1 2 3; do
            (( i < j )) || continue
            if (( hs[i] == hs[j] )); then
                msg "AWG: H1..H4 должны быть уникальны"
                return 1
            fi
        done
    done
    return 0
}

awg_validate_range16() {
    local value="$1" lo hi
    [[ "$value" =~ ^([0-9]+)(-([0-9]+))?$ ]] || return 1
    lo="${BASH_REMATCH[1]}"; hi="${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}"
    (( lo <= 65535 && hi <= 65535 && lo <= hi ))
}

awg_validate_range32() {
    local value="$1" lo hi
    [[ "$value" =~ ^([0-9]+)(-([0-9]+))?$ ]] || return 1
    lo="${BASH_REMATCH[1]}"; hi="${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}"
    (( lo <= 4294967295 && hi <= 4294967295 && lo <= hi ))
}

awg_params_validate_v2() {
    local f="$1" allow_standard_headers="${2:-no}" k v jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4
    for k in jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4; do
        v="$(awg_params_get_from_file "$f" "$k")" || return 1
        [[ -n "$v" ]] || { msg "AWG 2.0: отсутствует параметр $k"; return 1; }
        case "$k" in
            h[1-4]) awg_validate_range32 "$v" || { msg "AWG 2.0: $k — неверный диапазон uint32"; return 1; } ;;
            *) [[ "$v" =~ ^[0-9]+$ ]] || { msg "AWG 2.0: $k должен быть целым числом"; return 1; } ;;
        esac
        printf -v "$k" '%s' "$v"
    done
    (( jc >= 1 && jc <= 128 && jmin >= 1 && jmax > jmin && jmax <= 1280 )) || {
        msg "AWG 2.0: недопустимые Jc/Jmin/Jmax"; return 1; }
    (( s1 <= 1132 && s2 <= 1188 && s3 <= 1216 && s4 <= 32 && s1 + 56 != s2 )) || {
        msg "AWG 2.0: недопустимые S1-S4 (ограничения MTU 1280)"; return 1; }
    # При HeaderProtectionKey в AWG 3.x используются стандартные H1-H4=1..4.
    if [[ "$allow_standard_headers" == "yes" ]]; then
        [[ "$h1" == "1" && "$h2" == "2" && "$h3" == "3" && "$h4" == "4" ]] || return 1
        return 0
    fi
    # H1-H4 должны задавать непересекающиеся диапазоны.
    local -a lows=() highs=()
    for k in h1 h2 h3 h4; do
        v="${!k}"
        if [[ "$v" == *-* ]]; then
            lows+=("${v%%-*}"); highs+=("${v##*-}")
        else
            lows+=("$v"); highs+=("$v")
        fi
    done
    local i j
    for ((i=0;i<4;i++)); do
        (( lows[i] >= 5 && highs[i] <= 4294967295 )) || return 1
        for ((j=i+1;j<4;j++)); do
            if (( lows[i] <= highs[j] && lows[j] <= highs[i] )); then
                msg "AWG 2.0: диапазоны H1-H4 пересекаются"; return 1
            fi
        done
    done
    return 0
}

awg_params_validate_3_1() {
    local f="$1" k v s1 s2 s3 s4 key
    awg_params_validate_v2 "$f" yes || return 1
    for k in s1 s2 s3 s4; do
        v="$(awg_params_get_from_file "$f" "$k")"
        (( v >= 12 )) || { msg "AWG 3.1: $k должен быть не меньше 12 при HeaderProtectionKey"; return 1; }
    done
    for k in h1 h2 h3 h4; do
        v="$(awg_params_get_from_file "$f" "$k")"
        case "$k:$v" in h1:1|h2:2|h3:3|h4:4) ;; *) msg "AWG 3.1: при HeaderProtectionKey нужны H1=1, H2=2, H3=3, H4=4"; return 1 ;; esac
    done
    key="$(awg_params_get_from_file "$f" header_protection_key)" || return 1
    is_valid_pubkey "$key" || { msg "AWG 3.1: HeaderProtectionKey должен быть base64-ключом 32 байта"; return 1; }
    for k in content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts; do
        v="$(awg_params_get_from_file "$f" "$k" || :)"
        [[ -z "$v" ]] || awg_validate_range16 "$v" || { msg "AWG 3.x: некорректный диапазон $k"; return 1; }
    done
    local rekey_after reject_after rekey_max reject_min
    rekey_after="$(awg_params_get_from_file "$f" rekey_after_time || :)"
    reject_after="$(awg_params_get_from_file "$f" reject_after_time || :)"
    if [[ -n "$rekey_after" && -n "$reject_after" ]]; then
        rekey_max="${rekey_after##*-}"
        reject_min="${reject_after%%-*}"
        (( reject_min > rekey_max )) || {
            msg "AWG 3.x: минимальный RejectAfterTime должен быть больше максимального RekeyAfterTime"
            return 1
        }
    fi
    for k in random_trailers disable_cookies; do
        v="$(awg_params_get_from_file "$f" "$k" || :)"
        [[ -z "$v" || "$v" == "on" || "$v" == "off" ]] || { msg "AWG 3.1: $k должен быть on/off"; return 1; }
    done
    return 0
}

awg_params_validate_file() {
    local f="$1" generation jc jmin jmax s1 s2 h1 h2 h3 h4 k i cps_re value
    [[ -r "$f" ]] || return 1
    awk -F= '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        NF < 2 || $1 !~ /^(generation|jc|jmin|jmax|s1|s2|s3|s4|h1|h2|h3|h4|header_protection_key|content_padding_addition|rekey_after_time|rekey_timeout|reject_after_time|keepalive_timeout|max_handshake_attempts|random_trailers|disable_cookies|i1|i2|i3|i4|i5)$/ { bad=1; next }
        seen[$1]++ { bad=1 }
        END { exit bad }
    ' "$f" || { msg "файл параметров AWG содержит некорректные или повторяющиеся ключи"; return 1; }
    generation="$(awg_params_get_from_file "$f" generation || :)"
    generation="${generation:-1.0}" # совместимость с архивами/профилями v1.5.1
    case "$generation" in
        1.0|1.5)
            for k in jc jmin jmax s1 s2 h1 h2 h3 h4; do
                [[ -n "$(awg_params_get_from_file "$f" "$k" || :)" ]] || { msg "AWG $generation: отсутствует $k"; return 1; }
            done
            jc="$(awg_params_get_from_file "$f" jc)"
            jmin="$(awg_params_get_from_file "$f" jmin)"
            jmax="$(awg_params_get_from_file "$f" jmax)"
            s1="$(awg_params_get_from_file "$f" s1)"
            s2="$(awg_params_get_from_file "$f" s2)"
            h1="$(awg_params_get_from_file "$f" h1)"
            h2="$(awg_params_get_from_file "$f" h2)"
            h3="$(awg_params_get_from_file "$f" h3)"
            h4="$(awg_params_get_from_file "$f" h4)"
            awg_params_validate "$jc" "$jmin" "$jmax" "$s1" "$s2" "$h1" "$h2" "$h3" "$h4"
            ;;
        2.0) awg_params_validate_v2 "$f" ;;
        3.0|3.1) awg_params_validate_3_1 "$f" ;;
        *) msg "неподдерживаемое поколение AWG в профиле: $generation"; return 1 ;;
    esac || return 1
    case "$generation" in
        1.0)
            for i in i1 i2 i3 i4 i5; do
                value="$(awg_params_get_from_file "$f" "$i" || :)"
                [[ -z "$value" ]] || { msg "AWG 1.0: CPS-параметр $i требует поколения 1.5 или новее"; return 1; }
            done
            for k in s3 s4 header_protection_key content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts random_trailers disable_cookies; do
                value="$(awg_params_get_from_file "$f" "$k" || :)"
                [[ -z "$value" ]] || { msg "AWG $generation: параметр $k не поддерживается"; return 1; }
            done
            ;;
        1.5)
            for k in s3 s4 header_protection_key content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts random_trailers disable_cookies i2 i3 i4 i5; do
                value="$(awg_params_get_from_file "$f" "$k" || :)"
                [[ -z "$value" ]] || { msg "AWG 1.5: параметр $k не поддерживается; для I2-I5 требуется AWG 2.0+"; return 1; }
            done
            ;;
        2.0)
            for k in header_protection_key content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts random_trailers disable_cookies; do
                value="$(awg_params_get_from_file "$f" "$k" || :)"
                [[ -z "$value" ]] || { msg "AWG 2.0: параметр $k требует поколения 3.x"; return 1; }
            done
            ;;
        3.0)
            for k in random_trailers disable_cookies; do
                value="$(awg_params_get_from_file "$f" "$k" || :)"
                [[ -z "$value" ]] || { msg "AWG 3.0: параметр $k требует поколения 3.1"; return 1; }
            done
            ;;
    esac
    # CPS-цепочка I1-I5 может быть только в клиентских профилях; запрещаем
    # переводы строк/произвольные директивы в root-only файле параметров.
    cps_re='^(<b[[:space:]]+0x[[:xdigit:]]+>|<t>|<r[[:space:]]+[0-9]{1,4}>|<rc[[:space:]]+[0-9]{1,4}>|<rd[[:space:]]+[0-9]{1,4}>)([[:space:]]*(<b[[:space:]]+0x[[:xdigit:]]+>|<t>|<r[[:space:]]+[0-9]{1,4}>|<rc[[:space:]]+[0-9]{1,4}>|<rd[[:space:]]+[0-9]{1,4}>))*$'
    for i in i1 i2 i3 i4 i5; do
        value="$(awg_params_get_from_file "$f" "$i" || :)"
        [[ -z "$value" ]] && continue
        [[ "$value" =~ $cps_re ]] || { msg "AWG: некорректный CPS-параметр $i"; return 1; }
        local cps_token cps_number
        while IFS= read -r cps_token; do
            cps_number="$(sed -E 's/^<[^[:space:]]+[[:space:]]+([0-9]+)>$/\1/' <<<"$cps_token")"
            (( cps_number <= 1000 )) || { msg "AWG: длина CPS-тега в $i превышает 1000"; return 1; }
        done < <(grep -oE '<(r|rc|rd)[[:space:]]+[0-9]+>' <<<"$value" || :)
    done
    return 0
}

awg_params_generate() {
    # Генерация профиля для выбранного серверного движка.
    local generation="${WG_MANAGER_PROTOCOL_AWG_GENERATION:-1.0}"
    local jc=6 jmin=10 jmax=80 s1=60 s2=70 s3=30 s4=12
    local h1=100000000-100000999 h2=1100000000-1100000999
    local h3=2100000000-2100000999 h4=3100000000-3100000999
    local key=""
    case "$generation" in
        1.0|1.5)
            local a b c d
            a=$(( (RANDOM % 9) + 4 ))
            b=$(( (RANDOM % 26) + 15 ))
            c=$(( (RANDOM % 25) + 56 ))
            (( c > b )) || c=$((b + 20))
            d=$(( (RANDOM % 136) + 15 ))
            s1="$d"; s2=$(( (RANDOM % 136) + 15 ))
            (( s1 + 56 == s2 )) && s2=$((s2 + 1))
            h1=$(( (RANDOM % 2147483642) + 5 ))
            h2=$(( (RANDOM % 2147483642) + 5 ))
            h3=$(( (RANDOM % 2147483642) + 5 ))
            h4=$(( (RANDOM % 2147483642) + 5 ))
            # Повторная генерация H до уникального набора.
            while (( h1==h2 || h1==h3 || h1==h4 || h2==h3 || h2==h4 || h3==h4 )); do
                h1=$(( (RANDOM % 2147483642) + 5 ))
                h2=$(( (RANDOM % 2147483642) + 5 ))
                h3=$(( (RANDOM % 2147483642) + 5 ))
                h4=$(( (RANDOM % 2147483642) + 5 ))
            done
            printf 'generation=%s\njc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\nh1=%d\nh2=%d\nh3=%d\nh4=%d\n' \
                "$generation" "$a" "$b" "$c" "$s1" "$s2" "$h1" "$h2" "$h3" "$h4"
            ;;
        2.0)
            printf 'generation=2.0\njc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\ns3=%d\ns4=%d\nh1=%s\nh2=%s\nh3=%s\nh4=%s\n' \
                "$jc" "$jmin" "$jmax" "$s1" "$s2" "$s3" "$s4" "$h1" "$h2" "$h3" "$h4"
            ;;
        3.0|3.1)
            key="$(awg genkey)" || return 1
            printf 'generation=%s\njc=%d\njmin=%d\njmax=%d\ns1=12\ns2=12\ns3=12\ns4=12\nh1=1\nh2=2\nh3=3\nh4=4\nheader_protection_key=%s\ncontent_padding_addition=10-50\nrekey_after_time=120-180\nrekey_timeout=4-7\nreject_after_time=1800-3600\nkeepalive_timeout=8-15\nmax_handshake_attempts=15-20\n' \
                "$generation" "$jc" "$jmin" "$jmax" "$key"
            if [[ "$generation" == "3.1" ]]; then
                printf 'random_trailers=on\ndisable_cookies=off\n'
            fi
            ;;
        *) msg "неподдерживаемое поколение AWG: $generation"; return 1 ;;
    esac
}

awg_params_valid_stored() {
    awg_params_validate_file "$(awg_params_file)"
}

awg_params_store() {
    # awg_params_store <файл с параметрами> — записывает файл параметров (0600)
    local src="$1" dst
    dst="$(awg_params_file)"
    mkdir -p "$(dirname "$dst")" || return 1
    atomic_install "$src" "$dst" 600 || return 1
    return 0
}

awg_check_ready() {
    # готовность выдавать AWG-конфиги: утилиты + параметры + серверный конфиг
    [[ -n "$(awg_tool_bin)" ]] || { msg "утилита awg не установлена (wg-manager install-awg)"; return 1; }
    [[ -n "$(awg_quick_bin)" ]] || { msg "утилита awg-quick не установлена (wg-manager install-awg)"; return 1; }
    [[ -f "$(awg_conf_path)" ]] || { msg "конфиг awg0 отсутствует — выполните install-awg"; return 1; }
    awg_params_valid_stored || { msg "файл параметров AWG отсутствует или некорректен"; return 1; }
    return 0
}

awg_server_privkey() {
    local conf line key=""
    conf="$(awg_conf_path)"
    [[ -f "$conf" ]] || return 1
    while IFS= read -r line; do
        if [[ "$line" =~ ^PrivateKey[[:space:]]*=[[:space:]]*([^[:space:]]+)$ ]]; then
            key="${BASH_REMATCH[1]}"
            break
        fi
    done <"$conf"
    [[ -n "$key" ]] || return 1
    printf '%s' "$key"
}

awg_server_pubkey() {
    local priv
    priv="$(awg_server_privkey)" || return 1
    printf '%s' "$priv" | awg pubkey
}

awg_init_server_key() {
    # awg_init_server_key <stage-dir> — печатает путь к приватному ключу сервера AWG
    local stage="$1"
    local priv="$stage/server-awg.priv"
    (umask 077; awg genkey >"$priv") || return 1
    chmod 600 "$priv"
    printf '%s' "$priv"
}

awg_render_interface_params() {
    # Печатает только серверно-совместимые параметры выбранного поколения.
    local generation k v
    generation="$(awg_params_get generation || :)"
    generation="${generation:-1.0}"
    printf 'Jc = %s\n' "$(awg_params_get jc)"
    printf 'Jmin = %s\n' "$(awg_params_get jmin)"
    printf 'Jmax = %s\n' "$(awg_params_get jmax)"
    printf 'S1 = %s\n' "$(awg_params_get s1)"
    printf 'S2 = %s\n' "$(awg_params_get s2)"
    case "$generation" in
        2.0|3.0|3.1)
            printf 'S3 = %s\n' "$(awg_params_get s3)"
            printf 'S4 = %s\n' "$(awg_params_get s4)"
            ;;
    esac
    printf 'H1 = %s\n' "$(awg_params_get h1)"
    printf 'H2 = %s\n' "$(awg_params_get h2)"
    printf 'H3 = %s\n' "$(awg_params_get h3)"
    printf 'H4 = %s\n' "$(awg_params_get h4)"
    case "$generation" in
        3.0|3.1)
            printf 'HeaderProtectionKey = %s\n' "$(awg_params_get header_protection_key)"
            for k in content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts; do
                v="$(awg_params_get "$k" || :)"
                [[ -n "$v" ]] || continue
                case "$k" in
                    content_padding_addition) k="ContentPaddingAddition" ;;
                    rekey_after_time) k="RekeyAfterTime" ;;
                    rekey_timeout) k="RekeyTimeout" ;;
                    reject_after_time) k="RejectAfterTime" ;;
                    keepalive_timeout) k="KeepaliveTimeout" ;;
                    max_handshake_attempts) k="MaxHandshakeAttempts" ;;
                esac
                printf '%s = %s\n' "$k" "$v"
            done
            [[ "$(awg_params_get random_trailers || :)" == "on" ]] && printf 'RandomTrailers = on\n'
            [[ "$(awg_params_get disable_cookies || :)" == "on" ]] && printf 'DisableCookies = on\n'
            ;;
    esac
    return 0
}

awg_render_client_cps_params() {
    # I1-I5 — CPS-цепочка задаётся отдельно для клиента; сервер не требует её.
    local k v
    for k in i1 i2 i3 i4 i5; do
        v="$(awg_params_get "$k" || :)"
        [[ -z "$v" ]] || printf '%s = %s\n' "${k^^}" "$v"
    done
}

awg_render_server_conf() {
    # awg_render_server_conf <файл нового реестра> — полный конфиг awg0
    local registry="$1" priv
    priv="$(awg_server_privkey)" || { msg "нет приватного ключа сервера AWG"; return 1; }
    printf '[Interface]\n'
    printf 'Address = %s/24\n' "${AWG_SERVER_IP:?}"
    printf 'ListenPort = %s\n' "${AWG_PORT:?}"
    printf 'PrivateKey = %s\n' "$priv"
    awg_render_interface_params
    render_peers_from_registry "$registry"
}

awg_render_client_conf() {
    # awg_render_client_conf <файл приватного ключа клиента> <ip> <dns> <allowed> <keepalive>
    local priv_file="$1" ip="$2" dns="$3" allowed="$4" keepalive="$5"
    local priv server_pub endpoint
    priv="$(cat "$priv_file")" || return 1
    server_pub="$(awg_server_pubkey)" || return 1
    endpoint="$(proto_endpoint_host "awg"):${AWG_PORT:?}"
    printf '[Interface]\n'
    printf 'PrivateKey = %s\n' "$priv"
    printf 'Address = %s/32\n' "$ip"
    if [[ -n "$dns" ]]; then
        printf 'DNS = %s\n' "$dns"
    fi
    # параметры маскировки обязаны совпадать с серверными (кроме Jc/Jmin/Jmax, но
    # мы копируем их без изменений, чтобы профиль был заведомо согласованным)
    awg_render_interface_params
    awg_render_client_cps_params
    printf '[Peer]\n'
    printf 'PublicKey = %s\n' "$server_pub"
    printf 'AllowedIPs = %s\n' "$allowed"
    printf 'Endpoint = %s\n' "$endpoint"
    if [[ -n "$keepalive" ]]; then
        printf 'PersistentKeepalive = %s\n' "$keepalive"
    fi
}

awg_conf_structure_check() {
    # awg_conf_structure_check <файл> — структурная и параметрическая проверка AWG.
    local file="$1" generation k value
    local have_priv=0 have_addr=0 have_port=0
    [[ -f "$file" ]] || { msg "нет файла $file"; return 1; }
    awg_params_valid_stored || { msg "файл параметров AWG отсутствует или некорректен"; return 1; }
    generation="$(awg_params_get generation || :)"
    generation="${generation:-1.0}"

    grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=' "$file" && have_priv=1
    grep -Eq '^[[:space:]]*Address[[:space:]]*=' "$file" && have_addr=1
    grep -Eq '^[[:space:]]*ListenPort[[:space:]]*=' "$file" && have_port=1
    (( have_priv && have_addr && have_port )) || { msg "в $file неполный [Interface] AWG"; return 1; }

    local conf_key
    for k in jc jmin jmax s1 s2 h1 h2 h3 h4; do
        value="$(awg_params_get "$k" || :)"
        [[ -n "$value" ]] || { msg "в профиле AWG поколения $generation отсутствует $k"; return 1; }
        case "$k" in
            jc) conf_key="Jc" ;;
            jmin) conf_key="Jmin" ;;
            jmax) conf_key="Jmax" ;;
            s1|s2) conf_key="${k^^}" ;;
            h1|h2|h3|h4) conf_key="${k^^}" ;;
        esac
        grep -Fqx "$conf_key = $value" "$file" || {
            msg "параметр $conf_key в $file не совпадает с сохранённым профилем AWG"; return 1; }
    done
    case "$generation" in
        2.0|3.0|3.1)
            for k in s3 s4; do
                value="$(awg_params_get "$k")"
                grep -Eq "^[[:space:]]*${k^^}[[:space:]]*=[[:space:]]*${value}[[:space:]]*$" "$file" || return 1
            done
            ;;
    esac
    if [[ "$generation" == "3.0" || "$generation" == "3.1" ]]; then
        value="$(awg_params_get header_protection_key)"
        grep -Fqx "HeaderProtectionKey = $value" "$file" || return 1
    fi

    # Парсер установленной версии awg-quick — последняя проверка синтаксиса,
    # в том числе параметров новых поколений. awg-quick ожидает конфигурационный
    # файл с именем интерфейса и суффиксом .conf; транзакционный файл conf.new
    # таким именем не является. Проверяем его копию awg0.conf в root-only tmpfs,
    # не меняя исходный staged-файл и не записывая секреты на постоянный диск.
    if command -v awg-quick >/dev/null 2>&1; then
        local quick_dir quick_conf quick_reason
        mkdir -p "$(wgm_run_dir)" || { msg "не удалось создать временный каталог для проверки AWG"; return 1; }
        chmod 700 "$(wgm_run_dir)" 2>/dev/null || { msg "не удалось защитить временный каталог AWG"; return 1; }
        quick_dir="$(mktemp -d "$(wgm_run_dir)/awg-check.XXXXXXXX")" || {
            msg "не удалось создать временный каталог проверки AWG"; return 1;
        }
        quick_conf="$quick_dir/awg0.conf"
        if ! cp -- "$file" "$quick_conf" || ! chmod 600 "$quick_conf"; then
            rm -rf -- "$quick_dir"
            msg "не удалось подготовить временную копию AWG-конфига для awg-quick"
            return 1
        fi
        if ! awg-quick strip "$quick_conf" >/dev/null 2>"$quick_dir/strip.err"; then
            quick_reason="$(head -n1 "$quick_dir/strip.err" 2>/dev/null || :)"
            rm -rf -- "$quick_dir"
            if [[ -n "$quick_reason" ]]; then
                msg "awg-quick не принимает конфигурацию $file: $quick_reason"
            else
                msg "awg-quick не принимает конфигурацию $file"
            fi
            return 1
        fi
        rm -rf -- "$quick_dir" || { msg "не удалось удалить временную копию AWG-конфига"; return 1; }
    fi

    local n_peers n_pub n_aip
    n_peers="$(grep -c '^[[:space:]]*\[Peer\][[:space:]]*$' "$file" || :)"
    n_pub="$(grep -c '^[[:space:]]*PublicKey[[:space:]]*=' "$file" || :)"
    n_aip="$(grep -c '^[[:space:]]*AllowedIPs[[:space:]]*=' "$file" || :)"
    (( n_peers == n_pub && n_peers == n_aip )) || { msg "в $file неполные секции [Peer]"; return 1; }
    if grep '^[[:space:]]*PublicKey[[:space:]]*=' "$file" | sort | uniq -d | grep -q .; then
        msg "дублирующийся PublicKey в $file"; return 1
    fi
    return 0
}

awg_module_check() {
    # проверка возможности работы модуля ядра amneziawg
    local kver kbuild
    kver="$(uname -r)"
    if [[ -d "/lib/modules/$kver/build" ]]; then
        kbuild="есть ($(readlink -f "/lib/modules/$kver/build" 2>/dev/null || echo '/lib/modules/$kver/build'))"
    else
        kbuild="ОТСУТСТВУЮТ (пакет linux-headers-$kver)"
    fi
    msg "Ядро: $kver; заголовки для DKMS: $kbuild"
    if command -v modinfo >/dev/null 2>&1 && modinfo amneziawg >/dev/null 2>&1; then
        msg "Модуль ядра amneziawg установлен (modinfo доступен)"
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Установка и удаление AmneziaWG (официальный путь: PPA + DKMS)
# ---------------------------------------------------------------------------
# systemd-служба AmneziaWG (ТЗ7 §2.2): пакет amneziawg поставляет шаблон
# awg-quick@.service — экземпляр для интерфейса awg0 называется
# awg-quick@awg0.service. v1.4.1 ошибочно использовал wg-quick@awg0 —
# исправлено по всему проекту (установка/запуск/остановка/удаление/диагностика/
# backup/restore/rollback/тесты/документация).
awg_quick_unit() { printf 'awg-quick@%s' "$(awg_iface_name)"; }

awg_unit_template_check() {
    # проверка: установленная система ДЕЙСТВИТЕЛЬНО предоставляет шаблон
    # awg-quick@.service (ТЗ7 §2.2). Поиск по файловым путям (в т.ч. с учётом
    # WG_MANAGER_ROOT для тестов) и через systemctl list-unit-files.
    local d
    for d in /lib/systemd/system /usr/lib/systemd/system; do
        if [[ -f "$(wgm "$d/awg-quick@.service")" ]]; then
            return 0
        fi
    done
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl list-unit-files 'awg-quick@.service' --no-legend 2>/dev/null \
                | grep -q '^awg-quick@\.service'; then
            return 0
        fi
    fi
    return 1
}

awg_unit_dropin_install() {
    # drop-in для экземпляра awg-quick@awg0.service: VPN не запускается без
    # firewall менеджера (ТЗ7 §2.1.7 — Requires=wg-manager-firewall.service).
    # Атомарная установка (tmp + rename); права 644 (юниты systemd читаемы root+все).
    local dropdir dropfile tmp
    dropdir="$(wgm "/etc/systemd/system/awg-quick@$(awg_iface_name).service.d")"
    dropfile="$dropdir/50-wg-manager.conf"
    mkdir -p "$dropdir" 2>/dev/null || return 1
    tmp="$(mktemp "$dropdir/wgm-dropin.XXXXXXXX")" 2>/dev/null || return 1
    {
        printf '# wg-manager: VPN не запускается без firewall менеджера (ТЗ7 2.1.7)\n'
        printf '[Unit]\n'
        printf 'After=wg-manager-firewall.service\n'
        printf 'Requires=wg-manager-firewall.service\n'
    } >"$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 644 "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$dropfile" || { rm -f -- "$tmp"; return 1; }
    return 0
}

awg_unit_dropin_remove() {
    # снятие drop-in при удалении AWG (юнит awg-quick@awg0 больше не нужен)
    local dropdir
    dropdir="$(wgm "/etc/systemd/system/awg-quick@$(awg_iface_name).service.d")"
    rm -rf -- "$dropdir" 2>/dev/null || return 1
    return 0
}

awg_os_check() {
    # Поддерживаемые целевые ОС. Совместимость DKMS всё равно проверяется
    # отдельно на фактическом ядре через modinfo/modprobe и capability probe.
    local osr ver os_id
    osr="$(wgm /etc/os-release)"
    [[ -r "$osr" ]] || die "$RC_PRE" "не удалось прочитать /etc/os-release"
    os_id="$(sed -n 's/^ID=//p' "$osr" | tr -d '"')"
    ver="$(sed -n 's/^VERSION_ID=//p' "$osr" | tr -d '"')"
    [[ "$os_id" == "ubuntu" ]] || die "$RC_PRE" "установка AWG через PPA поддерживается только на Ubuntu (ID=$os_id); WireGuard не затронут."
    case "$ver" in
        24.04|26.04)
            msg "ОС: Ubuntu $ver LTS — поддерживаемая цель"
            ;;
        *)
            die "$RC_PRE" "поддерживаются Ubuntu 24.04 LTS и 26.04 LTS; обнаружена VERSION_ID=$ver. WireGuard не затронут."
            ;;
    esac
}

awg_headers_check() {
    local kver
    kver="$(uname -r)"
    if [[ -d "/lib/modules/$kver/build" ]]; then
        msg "заголовки ядра $kver присутствуют"
        return 0
    fi
    msg "заголовки ядра отсутствуют — устанавливается linux-headers-$kver"
    apt-get install -y "linux-headers-$kver" || die "$RC_PRE" "не удалось установить linux-headers-$kver (DKMS невозможен). WireGuard не затронут."
}

awg_ppa_configured() {
    # Проверяем активные deb/deb822-источники, не полагаясь на имя файла:
    # add-apt-repository в разных Ubuntu создаёт .list либо .sources.
    local f sources_list sources_dir
    sources_list="$(wgm /etc/apt/sources.list)"
    sources_dir="$(wgm /etc/apt/sources.list.d)"
    for f in "$sources_list" "$sources_dir"/*.list "$sources_dir"/*.sources; do
        [[ -f "$f" ]] || continue
        if awk '
            BEGIN { stanza_enabled=1 }
            function finish_stanza() {
                if (stanza_uri && stanza_enabled) found=1
                stanza_uri=0; stanza_enabled=1
            }
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*$/ { finish_stanza(); next }
            /^[[:space:]]*deb[[:space:]]/ && /https?:\/\/(ppa\.launchpadcontent\.net|ppa\.launchpad\.net)\/amnezia\/ppa\/ubuntu/ { found=1 }
            /^[[:space:]]*URIs:[[:space:]]*/ && /https?:\/\/(ppa\.launchpadcontent\.net|ppa\.launchpad\.net)\/amnezia\/ppa\/ubuntu/ { stanza_uri=1 }
            /^[[:space:]]*Enabled:[[:space:]]*[Nn][Oo][[:space:]]*$/ { stanza_enabled=0 }
            END { finish_stanza(); exit !found }
        ' "$f"; then
            return 0
        fi
    done
    return 1
}

awg_package_candidate() {
    # awg_package_candidate <package> — печатает Candidate либо возвращает ошибку.
    local package="$1" candidate
    candidate="$(apt-cache policy "$package" | awk '/^[[:space:]]*Candidate:/ {print $2; exit}')"
    [[ -n "$candidate" && "$candidate" != "(none)" ]] || return 1
    printf '%s' "$candidate"
}

awg_probe_kernel_profile() {
    # awg_probe_kernel_profile <1.0|2.0|3.0|3.1> — реальная проверка парсера и модуля
    # на временном интерфейсе. Не трогает awg0 и удаляет probe-интерфейс при любом исходе.
    local generation="$1" probe stage key conf stripped applied rc=1
    stage="$(wgm_new_stage_dir)" || { msg "AWG probe: не удалось создать временный каталог"; return 1; }
    probe="awgp${BASHPID}"
    key="$(awg genkey 2>"$stage/genkey.err")" || {
        msg "AWG probe $generation: awg genkey завершился ошибкой: $(head -n1 "$stage/genkey.err")"
        rm -rf "$stage"; return 1
    }
    conf="$stage/probe.conf"
    stripped="$stage/stripped.conf"
    applied="$stage/applied.conf"
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51999\n' "$key"
        printf 'Jc = 6\nJmin = 10\nJmax = 80\nS1 = 12\nS2 = 12\n'
        case "$generation" in
            1.0|1.5) printf 'H1 = 100000001\nH2 = 110000001\nH3 = 120000001\nH4 = 130000001\n' ;;
            2.0) printf 'S3 = 12\nS4 = 12\nH1 = 100000000-100000999\nH2 = 1100000000-1100000999\nH3 = 2100000000-2100000999\nH4 = 3100000000-3100000999\n' ;;
            3.0|3.1)
                printf 'S3 = 12\nS4 = 12\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n'
                printf 'HeaderProtectionKey = %s\nContentPaddingAddition = 10-20\n' "$key"
                printf 'RekeyAfterTime = 120-180\nRekeyTimeout = 4-7\nRejectAfterTime = 1800-3600\n'
                printf 'KeepaliveTimeout = 8-15\nMaxHandshakeAttempts = 15-20\n'
                # RandomTrailers distinguishes 3.1. DisableCookies is an independent,
                # optional switch and is not a generation capability marker.
                [[ "$generation" == "3.1" ]] && printf 'RandomTrailers = on\n'
                ;;
            *) msg "AWG probe: неподдерживаемое поколение $generation"; rm -rf "$stage"; return 1 ;;
        esac
    } >"$conf"

    if ! ip link add dev "$probe" type amneziawg 2>"$stage/ip-add.err"; then
        msg "AWG probe $generation: не удалось создать временный интерфейс: $(head -n1 "$stage/ip-add.err")"
        rm -rf "$stage"; return 1
    fi

    if ! awg-quick strip "$conf" >"$stripped" 2>"$stage/strip.err"; then
        msg "AWG probe $generation: awg-quick strip отклонил тестовый профиль: $(head -n1 "$stage/strip.err")"
    elif ! awg setconf "$probe" "$stripped" >/dev/null 2>"$stage/setconf.err"; then
        msg "AWG probe $generation: awg setconf отклонил параметры ядром: $(head -n1 "$stage/setconf.err")"
    elif ! awg showconf "$probe" >"$applied" 2>"$stage/showconf.err"; then
        msg "AWG probe $generation: awg showconf завершился ошибкой: $(head -n1 "$stage/showconf.err")"
    else
        case "$generation" in
            2.0)
                grep -Eq '^S3[[:space:]]*=' "$applied" &&
                grep -Eq '^S4[[:space:]]*=' "$applied" &&
                grep -Eq '^H1[[:space:]]*=.*-' "$applied" && rc=0
                ;;
            3.0)
                grep -Eq '^HeaderProtectionKey[[:space:]]*=' "$applied" &&
                grep -Eq '^S4[[:space:]]*=' "$applied" && rc=0
                ;;
            3.1)
                # DisableCookies is intentionally not required: it is optional and
                # independent of the 3.1 generation. RandomTrailers is the 3.1 marker.
                grep -Eq '^HeaderProtectionKey[[:space:]]*=' "$applied" &&
                grep -Eq '^RandomTrailers[[:space:]]*=' "$applied" && rc=0
                ;;
            *) rc=0 ;;
        esac
        if (( rc != 0 )); then
            msg "AWG probe $generation: параметры приняты, но обязательные возможности не отражены в awg showconf"
        fi
    fi

    if ! ip link del dev "$probe" >/dev/null 2>"$stage/ip-del.err"; then
        warn "не удалось удалить временный AWG probe-интерфейс $probe: $(head -n1 "$stage/ip-del.err")"
        rc=1
    fi
    # Never print applied.conf: it contains the temporary private key.
    rm -rf "$stage"
    return "$rc"
}

awg_detect_generation() {
    # Выбираем самое новое поколение, которое реально принимает текущий kernel module.
    if awg_probe_kernel_profile 3.1; then
        printf '3.1'
    elif awg_probe_kernel_profile 3.0; then
        printf '3.0'
    elif awg_probe_kernel_profile 2.0; then
        printf '2.0'
    else
        printf '1.0'
    fi
}

awg_restore_removed_conf_if_present() {
    # Обычная повторная установка после remove-awg должна сохранять серверный
    # ключ и клиентские конфиги. Для явного reset-profile старый конфиг не возвращаем.
    [[ "${WGM_AWG_RESET_PROFILE:-0}" == "1" ]] && return 0
    [[ ! -f "$(awg_conf_path)" ]] || return 0
    [[ -f "$(awg_params_file)" ]] || return 0
    local saved
    saved="$(find "$(wgm_etc_dir)" -maxdepth 1 -type f -name 'awg0.conf.removed.*' -printf '%p\n' 2>/dev/null | sort -r | head -n 1)"
    [[ -n "$saved" && -f "$saved" ]] || return 0
    mkdir -p "$(dirname "$(awg_conf_path)")" || die "$RC_OP" "не удалось создать каталог AWG-конфигурации"
    chmod 700 "$(dirname "$(awg_conf_path)")" 2>/dev/null || warn "не удалось выставить права 700 на каталог AWG-конфигурации"
    cp -a "$saved" "$(awg_conf_path)" || die "$RC_OP" "не удалось восстановить сохранённый awg0.conf"
    chmod 600 "$(awg_conf_path)" || die "$RC_OP" "не удалось защитить восстановленный awg0.conf"
    msg "восстановлен предыдущий awg0.conf; серверный ключ и клиентские конфиги сохранены"
    return 0
}

awg_prepare_profile_reset() {
    # Явная миграция профиля разрешена только после remove-awg: интерфейс
    # должен отсутствовать, а активный конфиг — быть перемещён в .removed.*.
    [[ "${WGM_AWG_RESET_PROFILE:-0}" == "1" ]] || return 0
    local iface unit saved
    iface="$(awg_iface_name)"
    unit="$(awg_quick_unit)"
    [[ ! -f "$(awg_conf_path)" ]] || die "$RC_PRE" "--reset-profile требует сначала выполнить wg-manager remove-awg; активный awg0.conf не тронут"
    iface_exists "$iface" && die "$RC_PRE" "--reset-profile запрещён: интерфейс $iface ещё существует"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit" 2>/dev/null; then
        die "$RC_PRE" "--reset-profile запрещён: служба $unit ещё активна"
    fi
    if [[ -f "$(awg_params_file)" ]]; then
        saved="$(wgm_etc_dir)/awg-params.previous.$(date '+%Y%m%d-%H%M%S')-$$"
        mv -f "$(awg_params_file)" "$saved" || die "$RC_OP" "не удалось сохранить предыдущий AWG-профиль"
        chmod 600 "$saved" || die "$RC_OP" "не удалось защитить предыдущий AWG-профиль"
        msg "предыдущий профиль AWG сохранён: $saved"
    fi
    return 0
}

awg_rebuild_new_install_conf() {
    # Восстановление peers из сохранённого реестра при повторной установке AWG.
    local stage new_conf
    stage="$(wgm_new_stage_dir)" || return 1
    new_conf="$stage/awg0.conf"
    if ! awg_render_server_conf "$(reg_file awg)" >"$new_conf"; then
        rm -rf "$stage"
        return 1
    fi
    chmod 600 "$new_conf" || { rm -rf "$stage"; return 1; }
    if ! awg_conf_structure_check "$new_conf"; then
        rm -rf "$stage"
        return 1
    fi
    if ! mv -f "$new_conf" "$(awg_conf_path)"; then
        rm -rf "$stage"
        return 1
    fi
    rm -rf "$stage"
    return 0
}

awg_init_conf() {
    # создание awg0.conf, параметров и реестра, если их ещё нет (идемпотентность)
    local params_src stage key priv requested stored
    requested="${WG_MANAGER_PROTOCOL_AWG_GENERATION:-auto}"
    if [[ -f "$(awg_params_file)" ]]; then
        stored="$(awg_params_get generation || :)"
        stored="${stored:-1.0}"
        if [[ "$requested" != "auto" && "$requested" != "$stored" ]]; then
            die "$RC_PRE" "AWG уже установлен с профилем $stored; автоматическая смена поколения на $requested не выполняется, чтобы не отключить существующие клиентские конфиги. Для миграции нужна отдельная операция с повторной выдачей клиентам."
        fi
        WG_MANAGER_PROTOCOL_AWG_GENERATION="$stored"
        awg_params_valid_stored || die "$RC_OP" "хранимые параметры AWG некорректны для поколения $stored"
        msg "профиль AWG $stored уже существует — сохранён без изменений"
    else
        if [[ "$requested" == "auto" ]]; then
            requested="$(awg_detect_generation)"
            msg "автоматически выбрано поколение AmneziaWG $requested (проверено на временном kernel-интерфейсе)"
        elif [[ "$requested" == "2.0" || "$requested" == "3.0" || "$requested" == "3.1" ]]; then
            awg_probe_kernel_profile "$requested" || die "$RC_PRE" "установленные awg-tools/kernel module не прошли проверку поколения $requested. WireGuard не затронут."
        fi
        WG_MANAGER_PROTOCOL_AWG_GENERATION="$requested"
        stage="$(wgm_new_stage_dir)"
        params_src="$stage/awg-params.new"
        awg_params_generate >"$params_src" || { rm -rf "$stage"; die "$RC_OP" "не удалось сгенерировать параметры AWG"; }
        awg_params_validate_file "$params_src" || { rm -rf "$stage"; die "$RC_OP" "сгенерированный профиль AWG не прошёл валидацию"; }
        awg_params_store "$params_src" || { rm -rf "$stage"; die "$RC_OP" "не удалось сохранить параметры AWG"; }
        rm -rf "$stage"
        msg "параметры маскировки AWG (поколение $WG_MANAGER_PROTOCOL_AWG_GENERATION) сгенерированы и сохранены"
    fi
    mkdir -p "$(wgm_awg_conf_dir)" || die "$RC_OP" "не удалось создать $(wgm_awg_conf_dir)"
    chmod 700 "$(wgm_awg_conf_dir)" 2>/dev/null || warn "не удалось выставить права 700 на $(wgm_awg_conf_dir)"
    if [[ ! -f "$(awg_conf_path)" ]]; then
        stage="$(wgm_new_stage_dir)"
        key="$(awg_init_server_key "$stage")" || { rm -rf "$stage"; die "$RC_OP" "не удалось создать серверный ключ AWG"; }
        local priv
        priv="$(cat "$key")"
        {
            printf '[Interface]\n'
            printf 'Address = %s/24\n' "${AWG_SERVER_IP:?}"
            printf 'ListenPort = %s\n' "${AWG_PORT:?}"
            printf 'PrivateKey = %s\n' "$priv"
            awg_render_interface_params
        } >"$(awg_conf_path).tmp.$$" || { rm -rf "$stage"; die "$RC_OP" "ошибка записи конфига awg0"; }
        chmod 600 "$(awg_conf_path).tmp.$$"
        mv -f "$(awg_conf_path).tmp.$$" "$(awg_conf_path)" || { rm -rf "$stage"; die "$RC_OP" "ошибка установки конфига awg0"; }
        wgm_wipe_secrets "$key"
        rm -rf "$stage"
        msg "конфиг awg0 создан ($(awg_conf_path))"
    else
        msg "конфиг awg0 уже существует — не перезаписывается"
        awg_conf_structure_check "$(awg_conf_path)" || die "$RC_OP" "существующий awg0.conf не соответствует сохранённому AWG-профилю"
    fi
    local reg
    reg="$(reg_file awg)"
    if [[ ! -f "$reg" ]]; then
        mkdir -p "$(dirname "$reg")" || die "$RC_OP" "не удалось создать каталог реестра"
        chmod 700 "$(dirname "$reg")" 2>/dev/null || warn "не удалось выставить права 700 на $(dirname "$reg")"
        printf '# wg-manager registry v1 (proto=awg) name\tip\tpubkey\tstatus\tallowed_ips\tdns\tkeepalive\tcreated\tupdated\n' >"$reg.tmp.$$"
        chmod 600 "$reg.tmp.$$"
        mv -f "$reg.tmp.$$" "$reg"
        msg "реестр awg создан (пустой)"
    fi
    return 0
}

cmd_install_awg() {
    # Установка AmneziaWG из официального PPA. Все действия до загрузки модуля
    # аддитивны: существующий WireGuard-интерфейс и его конфигурация не меняются.
    require_root
    wgm_load_config
    wgm_lock
    wgm_sweep_run
    txn_recover

    awg_os_check
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        msg "виртуализация: $(systemd-detect-virt 2>/dev/null || echo неизвестно) (информационно; решает фактическая загрузка модуля)"
    fi
    msg "шаг 1/6: обновление индекса пакетов"
    apt-get update || die "$RC_PRE" "apt-get update не выполнен. Вывод APT выше содержит причину; WireGuard не затронут."
    awg_headers_check

    msg "шаг 2/6: подготовка add-apt-repository"
    apt-get install -y software-properties-common python3-launchpadlib gnupg2 || \
        die "$RC_PRE" "не установились зависимости PPA. Вывод APT выше содержит причину; WireGuard не затронут."

    if awg_ppa_configured; then
        msg "шаг 3/6: PPA ppa:amnezia/ppa уже подключён — повторное добавление пропущено"
    else
        msg "шаг 3/6: подключение PPA ppa:amnezia/ppa"
        add-apt-repository -y ppa:amnezia/ppa || \
            die "$RC_PRE" "не удалось подключить PPA ppa:amnezia/ppa. Вывод add-apt-repository выше содержит причину; WireGuard не затронут."
    fi
    apt-get update || die "$RC_PRE" "apt-get update после подключения/проверки PPA не выполнен. Вывод APT выше содержит причину; WireGuard не затронут."

    local package candidate
    for package in dkms amneziawg-dkms amneziawg-tools amneziawg; do
        candidate="$(awg_package_candidate "$package")" || \
            die "$RC_PRE" "пакет $package недоступен в настроенных репозиториях (Candidate отсутствует). WireGuard не затронут."
        msg "кандидат пакета $package: $candidate"
    done

    msg "шаг 4/6: установка DKMS, AWG tools и метапакета amneziawg"
    apt-get install -y dkms amneziawg-dkms amneziawg-tools amneziawg || \
        die "$RC_PRE" "установка пакетов AWG/DKMS завершилась ошибкой. Вывод APT выше содержит причину; проверьте сборку DKMS для ядра $(uname -r). WireGuard не затронут."

    msg "шаг 5/6: проверка инструментов и модуля ядра"
    local package_status dkms_status kver
    kver="$(uname -r)"
    for package in dkms amneziawg-dkms amneziawg-tools amneziawg; do
        package_status="$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || :)"
        [[ "$package_status" == "installed" ]] || die "$RC_PRE" "пакет $package не отмечен dpkg как установленный. WireGuard не затронут."
    done
    command -v dkms >/dev/null 2>&1 || die "$RC_PRE" "команда dkms отсутствует после установки пакетов. WireGuard не затронут."
    dkms_status="$(dkms status -m amneziawg -k "$kver" 2>&1)" || die "$RC_PRE" "DKMS не подтверждает модуль amneziawg для ядра $kver: $dkms_status. WireGuard не затронут."
    printf '%s\n' "$dkms_status" | grep -Eq ", $kver, .*: installed$" || \
        die "$RC_PRE" "модуль amneziawg не имеет статуса DKMS installed для ядра $kver: $dkms_status. WireGuard не затронут."
    command -v awg >/dev/null 2>&1 || die "$RC_PRE" "утилита awg не появилась после установки. WireGuard не затронут."
    command -v awg-quick >/dev/null 2>&1 || die "$RC_PRE" "утилита awg-quick не появилась после установки. WireGuard не затронут."
    local module_vermagic
    module_vermagic="$(modinfo -F vermagic amneziawg 2>/dev/null || :)"
    [[ "$module_vermagic" == "$kver "* ]] || die "$RC_PRE" "модуль amneziawg собран не для текущего ядра $kver (vermagic: ${module_vermagic:-не определён}). WireGuard не затронут."
    modprobe amneziawg || die "$RC_PRE" "модуль ядра amneziawg не загружается. Ошибка ядра выше; WireGuard не затронут."
    msg "модуль amneziawg загружен; утилиты: $(awg --version 2>/dev/null | head -n1)"

    # ТЗ7 §2.2: установленная система обязана предоставлять шаблон awg-quick@.service —
    # иначе менеджер НЕ может управлять awg0 через правильную службу; сообщать об
    # успешной установке было бы ложью (AWG фактически не запускался бы как служба)
    if ! awg_unit_template_check; then
        die "$RC_PRE" "пакет amneziawg установлен, но шаблон юнита awg-quick@.service НЕ найден (пути /lib/systemd/system, /usr/lib/systemd/system, systemctl list-unit-files) — служба awg-quick@awg0 недоступна: установка AWG ПРЕРВАНА до создания конфигурации и правил firewall; WireGuard не затронут. Проверьте пакет amneziawg (awg-quick должен поставляться вместе с юнитом) и повторите install-awg"
    fi
    msg "шаблон awg-quick@.service присутствует — служба awg-quick@$(awg_iface_name) доступна"

    msg "шаг 6/6: инициализация конфигурации awg0 (не трогает WireGuard)"
    awg_restore_removed_conf_if_present
    local had_awg_conf=0
    [[ -f "$(awg_conf_path)" ]] && had_awg_conf=1
    awg_prepare_profile_reset
    awg_init_conf
    if (( ! had_awg_conf )); then
        if ! awg_rebuild_new_install_conf; then
            rm -f -- "$(awg_conf_path)"
            die "$RC_OP" "не удалось собрать awg0.conf из сохранённого реестра; конфиг не оставлен в частично собранном виде, повторите install-awg после исправления ошибки; WireGuard не затронут"
        fi
        msg "конфигурация AWG собрана из реестра; если AWG устанавливается повторно, выдайте клиентам новые конфиги через renew (серверный ключ мог измениться)"
    fi

    # firewall с AWG-портом
    if command -v nft >/dev/null 2>&1; then
        fw_apply "with-awg" "${WGM_FW_FORCE:-}" || die "$RC_OP" "firewall не применён; AWG поднят, но NAT/изоляция не активны до wg-manager firewall apply"
    else
        warn "nft не найден — правила firewall не применены"
    fi

    if command -v systemctl >/dev/null 2>&1; then
        local awg_unit
        awg_unit="$(awg_quick_unit)"
        systemctl enable "$awg_unit" >/dev/null 2>&1 || \
            warn "не удалось включить юнит $awg_unit"
        if ! systemctl start "$awg_unit" >/dev/null 2>&1; then
            warn "не удалось запустить awg0 (см. systemctl status $awg_unit); конфиг сохранён для анализа"
            msg "AmneziaWG установлен, но интерфейс не поднялся; WireGuard продолжает работать независимо."
            log_admin "install-awg" "partial" "unit-start-failed"
            return 1
        fi
    fi
    if awg show "$(awg_iface_name)" >/dev/null 2>&1; then
        # drop-in: awg-quick@awg0 не запускается без firewall менеджера (ТЗ7 §2.1.7)
        if command -v systemctl >/dev/null 2>&1; then
            if awg_unit_dropin_install; then
                systemctl daemon-reload >/dev/null 2>&1 || warn "не удалось выполнить systemctl daemon-reload после установки drop-in $awg_unit (выполните вручную)"
            else
                warn "не удалось установить drop-in для $awg_unit (проверка firewall при загрузке не активна для AWG)"
            fi
        fi
        msg "AmneziaWG готов: интерфейс $(awg_iface_name), служба $awg_unit, UDP ${AWG_PORT}, подсеть ${AWG_SUBNET}"
        log_admin "install-awg" "ok" "iface=$(awg_iface_name) unit=$awg_unit"
    else
        warn "awg show не отвечает; проверьте diagnose"
        log_admin "install-awg" "partial" "awg-show-failed"
        return 1
    fi
    return 0
}

cmd_remove_awg() {
    # Удаление AmneziaWG из активной конфигурации (ТЗ7 §2.3 — безопасная
    # последовательность; WireGuard и данные клиентов НЕ затрагиваются):
    #   1) состояние правильной службы awg-quick@awg0 (is-active -> stop ->
    #      фактическая проверка остановки);
    #   2) фактическое наличие интерфейса awg0 (в т.ч. запущенного ВРУЧНУЮ,
    #      вне systemd — systemctl stop его не трогает);
    #   3) остановка активного интерфейса ИНСТРУМЕНТАМИ AWG (awg-quick down;
    #      резервный путь — ip link del);
    #   4) интерфейс обязан ИСЧЕЗНУТЬ — иначе удаление ПРЕРЫВАЕТСЯ ошибкой
    #      (конфигурация, правила firewall и пакеты НЕ удаляются: они нужны
    #      работающему интерфейсу);
    #   5) служба обязана быть остановлена и отключённой (постоянная И
    #      runtime-области раздельно — обычный disable не снимает runtime-ссылки);
    #   6) обязательное успешное применение firewall without-awg (включая
    #      сохранённый boot-ruleset) ДО удаления конфигурации;
    #   7) снятие drop-in и перенос конфигурации; пакеты — по --purge-packages.
    require_root
    wgm_load_config
    wgm_lock
    wgm_sweep_run
    txn_recover
    local purge="${1:-no}"
    local iface unit
    iface="$(awg_iface_name)"
    unit="$(awg_quick_unit)"

    # --- 1) systemd-служба: состояние и остановка с фактической проверкой ---
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            if ! systemctl stop "$unit" >/dev/null 2>&1; then
                warn "remove-awg: systemctl stop $unit вернул ошибку — проверяю фактическое состояние"
            fi
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                die "$RC_OP" "не удалось остановить службу $unit — удаление AWG ПРЕРВАНО (конфигурация, правила firewall и пакеты НЕ удалены)"
            fi
            msg "служба $unit остановлена (подтверждено фактическим состоянием)"
        else
            msg "служба $unit не активна"
        fi
    fi

    # --- 2) фактическое наличие интерфейса (запущен вручную, вне systemd?) ---
    if iface_exists "$iface"; then
        msg "интерфейс $iface существует — останавливаю инструментами AmneziaWG"
        # --- 3) корректная остановка через AWG-инструменты ---
        local stopped=0
        if command -v awg-quick >/dev/null 2>&1; then
            if awg-quick down "$iface" >/dev/null 2>&1; then
                stopped=1
            else
                warn "awg-quick down $iface завершился ошибкой — пробую прямой путь (ip link del)"
            fi
        fi
        if (( ! stopped )) && command -v ip >/dev/null 2>&1; then
            if ip link del dev "$iface" >/dev/null 2>&1; then
                stopped=1
            fi
        fi
        # --- 4) интерфейс обязан исчезнуть, иначе удаление продолжать НЕЛЬЗЯ ---
        if iface_exists "$iface"; then
            die "$RC_OP" "не удалось остановить интерфейс $iface — удаление AWG ПРЕРВАНО: конфигурация, правила firewall и пакеты НЕ удалены (они необходимы работающему интерфейсу). Остановите его вручную: awg-quick down $iface / ip link del dev $iface — и повторите remove-awg"
        fi
        msg "интерфейс $iface остановлен и исчез (подтверждено фактической проверкой)"
    else
        msg "интерфейс $iface отсутствует"
    fi

    # --- 5) служба остановлена и отключена: обе области включения раздельно ---
    if command -v systemctl >/dev/null 2>&1; then
        local cur
        cur="$(systemctl is-enabled "$unit" 2>/dev/null || :)"
        if [[ "$cur" == "enabled" ]]; then
            if ! systemctl disable "$unit" >/dev/null 2>&1; then
                warn "remove-awg: systemctl disable $unit вернул ошибку — проверяю фактическое состояние"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || :)"
        fi
        if [[ "$cur" == "enabled-runtime" ]]; then
            if ! systemctl disable --runtime "$unit" >/dev/null 2>&1; then
                warn "remove-awg: systemctl disable --runtime $unit вернул ошибку — проверяю фактическое состояние"
            fi
            cur="$(systemctl is-enabled "$unit" 2>/dev/null || :)"
        fi
        case "$cur" in
            enabled|enabled-runtime)
                die "$RC_OP" "юнит $unit остался включённым (фактическое состояние: '$cur') — удаление AWG ПРЕРВАНО (конфигурация, правила firewall и пакеты НЕ удалены)"
                ;;
            *)
                msg "юнит $unit отключён (фактическое состояние: '$cur')"
                ;;
        esac
    fi

    # --- 6) сначала гарантированно убрать AWG-правила из runtime и boot-ruleset
    # Нельзя продолжать удаление конфигурации, если firewall не обновлён:
    # иначе remove-awg вернёт успех, оставив AWG-порт/правила/NAT в сохранённом
    # ruleset, который снова загрузится после reboot. Применяем without-awg ДО
    # переноса awg0.conf (режим явно исключает AWG независимо от наличия файла).
    require_cmd nft "безопасное удаление AWG-правил из firewall"
    fw_apply "without-awg" "${WGM_FW_FORCE:-}" || \\
        die "$RC_OP" "не удалось применить firewall без AWG — удаление ПРЕРВАНО; конфигурация AWG сохранена, WireGuard не затронут. Устраните ошибку nftables и повторите remove-awg"

    # Drop-in awg-quick@awg0 больше не нужен. При ошибке не заявляем успешное
    # удаление: конфигурация ещё на месте, интерфейс остановлен и юнит отключён.
    if command -v systemctl >/dev/null 2>&1; then
        awg_unit_dropin_remove || \\
            die "$RC_OP" "не удалось снять drop-in для $unit — конфигурация AWG сохранена; проверьте /etc/systemd/system/${unit}.d вручную"
        systemctl daemon-reload >/dev/null 2>&1 || \\
            die "$RC_OP" "drop-in для $unit снят, но systemctl daemon-reload завершился ошибкой; конфигурация AWG сохранена, выполните daemon-reload и повторите remove-awg"
    fi

    # Только после подтверждённого firewall без AWG и снятого drop-in переносим
    # конфигурацию. При любой ошибке выше исходный awg0.conf остаётся на месте.
    if [[ -f "$(awg_conf_path)" ]]; then
        local saved
        saved="$(wgm_etc_dir)/awg0.conf.removed.$(date '+%Y%m%d-%H%M%S')-$$"
        mv -f "$(awg_conf_path)" "$saved" || die "$RC_OP" "firewall уже приведён к режиму without-awg, но не удалось переместить awg0.conf; конфиг остался на месте: $(awg_conf_path)"
        msg "конфиг awg0 сохранён в $saved (для анализа/переустановки)"
    else
        msg "конфиг awg0 отсутствует"
    fi
    if [[ "$purge" == "--purge-packages" ]]; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get remove -y amneziawg || warn "не удалось удалить пакет amneziawg"
        fi
    else
        msg "пакеты amneziawg оставлены (удаление пакетов: --purge-packages)"
    fi
    msg "AmneziaWG удалён из активной конфигурации; WireGuard работает независимо"
    msg "реестр awg и параметры маскировки сохранены (используются при повторной установке)"
    log_admin "remove-awg" "ok" "purge=$purge unit=$unit"
    return 0
}
