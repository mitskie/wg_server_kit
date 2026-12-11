#!/usr/bin/env bash
# wireguard.sh — протокольная логика WireGuard (wg0)
# shellcheck shell=bash

wg_conf_path()      { wgm_wg_conf; }
wg_iface_name()     { printf '%s' "${WG_IFACE:-wg0}"; }
wg_quick_bin()      { command -v wg-quick || true; }
wg_tool_bin()       { command -v wg || true; }

wg_server_privkey() {
    # печатает приватный ключ сервера из существующего конфига или ничего
    local conf line key=""
    conf="$(wg_conf_path)"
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

wg_server_pubkey() {
    # печатает публичный ключ сервера (вычисление из приватного через stdin)
    local priv
    priv="$(wg_server_privkey)" || return 1
    printf '%s' "$priv" | wg pubkey
}

wg_init_server_key() {
    # создаёт приватный ключ сервера в файле stage; печатает путь
    local stage="$1"
    local priv="$stage/server-wg.priv"
    (umask 077; wg genkey >"$priv") || return 1
    chmod 600 "$priv"
    printf '%s' "$priv"
}

wg_render_server_conf() {
    # wg_render_server_conf <файл нового реестра> — печатает полный конфиг wg0
    local registry="$1"
    local priv key
    priv="$(wg_server_privkey)" || { msg "нет приватного ключа сервера WG (конфиг не существует?)"; return 1; }
    printf '[Interface]\n'
    printf 'Address = %s/24\n' "${WG_SERVER_IP:?}"
    printf 'ListenPort = %s\n' "${WG_PORT:?}"
    printf 'PrivateKey = %s\n' "$priv"
    render_peers_from_registry "$registry"
}

render_peers_from_registry() {
    # печатает блоки [Peer] для всех enabled-записей реестра (awk: пустые поля корректны)
    local registry="$1"
    [[ -f "$registry" ]] || return 0
    awk -F'\t' '$4=="enabled" {
        printf "# client: %s\n", $1
        printf "[Peer]\n"
        printf "PublicKey = %s\n", $3
        printf "AllowedIPs = %s/32\n", $2
    }' "$registry"
}

wg_render_client_conf() {
    # wg_render_client_conf <файл приватного ключа клиента> <ip> <dns> <allowed_ips> <keepalive>
    # печатает клиентский конфиг (приватный ключ читается из файла, не из argv)
    local priv_file="$1" ip="$2" dns="$3" allowed="$4" keepalive="$5"
    local priv server_pub endpoint
    priv="$(cat "$priv_file")" || return 1
    server_pub="$(wg_server_pubkey)" || return 1
    endpoint="$(proto_endpoint_host "wg"):${WG_PORT:?}"
    printf '[Interface]\n'
    printf 'PrivateKey = %s\n' "$priv"
    printf 'Address = %s/32\n' "$ip"
    if [[ -n "$dns" ]]; then
        printf 'DNS = %s\n' "$dns"
    fi
    printf '[Peer]\n'
    printf 'PublicKey = %s\n' "$server_pub"
    printf 'AllowedIPs = %s\n' "$allowed"
    printf 'Endpoint = %s\n' "$endpoint"
    if [[ -n "$keepalive" ]]; then
        printf 'PersistentKeepalive = %s\n' "$keepalive"
    fi
}

wg_conf_structure_check() {
    # wg_conf_structure_check <файл> — строгая структурная проверка конфига
    local file="$1" line section="" have_priv=0 have_addr=0 have_port=0
    [[ -f "$file" ]] || { msg "нет файла $file"; return 1; }
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// /}" ]] && continue
        case "$line" in
            "[Interface]") section="interface"; have_pub=0; have_aip=0; cur_pub=""; continue ;;
            "[Peer]")      section="peer"; have_pub=0; have_aip=0; cur_pub=""; continue ;;
        esac
        if [[ "$line" =~ ^([A-Za-z0-9]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
            local k v
            k="${BASH_REMATCH[1]}"; v="${BASH_REMATCH[2]}"
            case "$section" in
                interface)
                    case "$k" in
                        PrivateKey) is_valid_pubkey "$v" || { msg "некорректный PrivateKey в $file"; return 1; }; have_priv=1 ;;
                        Address)    ip_in_subnet "${v%/*}" "${WG_SUBNET:?}" || { msg "Address вне подсети в $file"; return 1; }; have_addr=1 ;;
                        ListenPort) [[ "$v" == "${WG_PORT:?}" ]] || { msg "ListenPort != $WG_PORT в $file"; return 1; }; have_port=1 ;;
                        *) ;;
                    esac
                    ;;
                peer)
                    case "$k" in
                        PublicKey) is_valid_pubkey "$v" || { msg "некорректный PublicKey в $file"; return 1; }; have_pub=$((have_pub+1)) ;;
                        AllowedIPs)
                            have_aip=1
                            local entries e
                            IFS=',' read -r -a entries <<<"$v"
                            for e in "${entries[@]}"; do
                                is_cidr4 "$e" || { msg "некорректный AllowedIPs '$e' в $file"; return 1; }
                                ip_in_subnet "${e%/*}" "$WG_SUBNET" || { msg "AllowedIPs вне подсети WG в $file: $e"; return 1; }
                            done
                            peers_ip+=("$v")
                            ;;
                        *) ;;
                    esac
                    ;;
                *) ;;
            esac
        fi
    done <"$file"
    (( have_priv && have_addr && have_port )) || { msg "в $file неполный [Interface]"; return 1; }
    # все peer должны иметь PublicKey и AllowedIPs
    [[ -f "$file" ]] || return 1
    local n_peers n_pub n_aip
    n_peers=$(grep -c '^\[Peer\]' "$file" || true)
    n_pub=$(grep -c '^PublicKey' "$file" || true)
    n_aip=$(grep -c '^AllowedIPs' "$file" || true)
    (( n_peers == n_pub && n_peers == n_aip )) || { msg "в $file неполные секции [Peer] ($n_peers peer, $n_pub PublicKey, $n_aip AllowedIPs)"; return 1; }
    # дубликаты публичных ключей
    if grep '^PublicKey' "$file" | sort | uniq -d | grep -q .; then
        msg "дублирующийся PublicKey в $file"; return 1
    fi
    if grep '^AllowedIPs' "$file" | sort | uniq -d | grep -q .; then
        msg "дублирующийся AllowedIPs в $file"; return 1
    fi
    return 0
}
