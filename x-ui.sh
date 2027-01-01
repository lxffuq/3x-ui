#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
blue='\033[0;34m'
yellow='\033[0;33m'
plain='\033[0m'

#Add some basic function here
function LOGD() {
    echo -e "${yellow}[DEG] $* ${plain}"
}

function LOGE() {
    echo -e "${red}[ERR] $* ${plain}"
}

function LOGI() {
    echo -e "${green}[INF] $* ${plain}"
}

# Port helpers: detect listener and owning process (best effort)
is_port_in_use() {
    local port="$1"
    if command -v ss > /dev/null 2>&1; then
        ss -ltn 2> /dev/null | awk -v p=":${port}$" '$4 ~ p {found = 1} END {exit !found}'
        return
    fi
    if command -v netstat > /dev/null 2>&1; then
        netstat -lnt 2> /dev/null | awk -v p=":${port}$" '$4 ~ p {found = 1} END {exit !found}'
        return
    fi
    if command -v lsof > /dev/null 2>&1; then
        lsof -nP -iTCP:${port} -sTCP:LISTEN > /dev/null 2>&1 && return 0
    fi
    return 1
}

# Simple helpers for domain/IP validation
is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && return 0 || return 1
}
# BEGIN GENERATED IP SSL HELPERS
# shellcheck shell=bash
# Shared IP-certificate helpers, embedded into both standalone entry points.
# Keep this file free of top-level work and optional runtime dependencies.

ip_ssl_ipv4() {
    local value="$1" octet
    local -a octets
    [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    IFS=. read -r -a octets <<< "$value"
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((10#$octet <= 255)) || return 1
    done
}

ip_ssl_expand_ipv6() {
    local value="$1" prefix tail group count missing i
    local -a octets left=() right=() groups=()
    if [[ "$value" == *.* ]]; then
        tail="${value##*:}"
        ip_ssl_ipv4 "$tail" || return 1
        [[ "$value" == *:* ]] || return 1
        IFS=. read -r -a octets <<< "$tail"
        printf -v tail '%x:%x' "$((10#${octets[0]} * 256 + 10#${octets[1]}))" "$((10#${octets[2]} * 256 + 10#${octets[3]}))"
        value="${value%:*}:$tail"
    fi
    [[ "$value" =~ ^[[:xdigit:]:]+$ && "$value" != *:::* ]] || return 1
    [[ "$value" != :* || "$value" == ::* ]] || return 1
    [[ "$value" != *: || "$value" == *:: ]] || return 1
    if [[ "$value" == *::* ]]; then
        prefix="${value%%::*}"
        tail="${value#*::}"
        [[ "$tail" != *::* ]] || return 1
        [[ -z "$prefix" ]] || IFS=: read -r -a left <<< "$prefix"
        [[ -z "$tail" ]] || IFS=: read -r -a right <<< "$tail"
        count=$((${#left[@]} + ${#right[@]}))
        ((count < 8)) || return 1
        missing=$((8 - count))
        groups=("${left[@]}")
        for ((i = 0; i < missing; i++)); do groups+=(0); done
        groups+=("${right[@]}")
    else
        [[ "$value" != :* && "$value" != *: ]] || return 1
        IFS=: read -r -a groups <<< "$value"
        ((${#groups[@]} == 8)) || return 1
    fi
    for group in "${groups[@]}"; do
        [[ "$group" =~ ^[[:xdigit:]]{1,4}$ ]] || return 1
    done
    for ((i = 0; i < 8; i++)); do
        ((i == 0)) || printf ':'
        printf '%04x' "$((16#${groups[i]}))"
    done
    printf '\n'
}

is_ipv6() { ip_ssl_expand_ipv6 "$1" > /dev/null; }

ip_ssl_public_ipv6() {
    local expanded first second
    expanded=$(ip_ssl_expand_ipv6 "$1") || return 1
    first="${expanded%%:*}"
    second="${expanded#*:}"; second="${second%%:*}"
    ((16#$first >= 0x2000 && 16#$first <= 0x3fff)) || return 1
    # Exclude protocol assignments, documentation and deprecated 6to4 space.
    [[ "$first" != 2002 ]] || return 1
    [[ "$first:$second" != 2001:0db8 ]] || return 1
    [[ "$first" != 2001 ]] || ((16#$second >= 0x0200)) || return 1
    [[ "$first" != 3fff ]] || ((16#$second >= 0x1000)) || return 1
}

ip_ssl_detect_ipv6() {
    command -v ip > /dev/null 2>&1 || return 0
    local source preferred='' line cidr address expanded label rank i
    local -a fields stable=() privacy=() chosen=()
    local -A seen=()
    # This consults the kernel route table; it sends no packet to the target.
    source=$(ip -6 route get 2606:4700:4700::1111 2> /dev/null | awk '{for(i=1;i<NF;i++)if($i=="src"){print $(i+1);exit}}') || source=''
    if [[ -n "$source" ]]; then preferred=$(ip_ssl_expand_ipv6 "$source") || preferred=''; fi
    while IFS= read -r line; do
        [[ " $line " == *' scope global '* ]] || continue
        case " $line " in
            *' tentative '*|*' optimistic '*|*' deprecated '*|*' dadfailed '*|*' detached '*|*' preferred_lft 0sec '*) continue ;;
        esac
        IFS=' ' read -r -a fields <<< "$line"
        cidr=''
        for ((i=0; i+1<${#fields[@]}; i++)); do
            if [[ "${fields[i]}" == inet6 ]]; then cidr="${fields[i+1]}"; break; fi
        done
        [[ "$cidr" =~ ^([^/]+)/([0-9]{1,3})$ ]] || continue
        ((10#${BASH_REMATCH[2]} <= 128)) || continue
        address="${BASH_REMATCH[1]}"
        ip_ssl_public_ipv6 "$address" || continue
        expanded=$(ip_ssl_expand_ipv6 "$address") || continue
        if [[ -n "${seen[$expanded]:-}" ]]; then
            [[ "${seen[$expanded]}" == temporary && " $line " != *' temporary '* ]] || continue
        fi
        label=stable; rank=1
        if [[ "$expanded" == "$preferred" ]]; then label='default route'; rank=0; fi
        if [[ " $line " == *' temporary '* ]]; then
            seen[$expanded]=temporary
            privacy+=("$rank"$'\t'"$address"$'\t'"temporary")
        else
            seen[$expanded]=stable
            stable+=("$rank"$'\t'"$address"$'\t'"$label")
        fi
    done < <(ip -o -6 addr show up scope global 2> /dev/null || true)
    if ((${#stable[@]})); then chosen=("${stable[@]}"); else chosen=("${privacy[@]}"); fi
    ((${#chosen[@]})) || return 0
    printf '%s\n' "${chosen[@]}" | LC_ALL=C sort -t $'\t' -k1,1n -k2,2 | cut -f2-
}

ip_ssl_select_ipv6() {
    local interactive="$1" configured="${2:-}" row address answer selection i
    local -a candidates=() labels=()
    if [[ -n "$configured" ]]; then
        if ! ip_ssl_public_ipv6 "$configured"; then
            printf 'XUI_SSL_IPV6 中的公网 IPv6 无效：%s\n' "$configured" >&2
            return 1
        fi
        printf '%s\n' "$configured"
        return 0
    fi
    [[ "$interactive" == 1 ]] || return 0
    printf '正在检测公网 IPv6 地址...\n' >&2
    while IFS=$'\t' read -r address row; do
        [[ -n "$address" ]] || continue
        candidates+=("$address"); labels+=("$row")
    done < <(ip_ssl_detect_ipv6)
    address=''
    if ((${#candidates[@]} == 1)); then
        address="${candidates[0]}"
        printf '\n检测到 IPv6（%s）：\n%s\n' "${labels[0]}" "$address" >&2
    elif ((${#candidates[@]} > 1)); then
        printf '\n检测到 IPv6 候选地址：\n' >&2
        for ((i=0;i<${#candidates[@]};i++)); do printf '%d) %s (%s)\n' "$((i+1))" "${candidates[i]}" "${labels[i]}" >&2; done
        while true; do
            printf '请选择编号，输入 m 手动填写，或按回车跳过：' >&2
            IFS= read -r selection || selection=''
            [[ -n "$selection" ]] || return 0
            [[ "$selection" != m && "$selection" != M ]] || break
            if [[ "$selection" =~ ^[0-9]{1,5}$ ]] && ((10#$selection >= 1 && 10#$selection <= ${#candidates[@]})); then
                address="${candidates[10#$selection-1]}"; break
            fi
            printf '选择无效。\n' >&2
        done
    else
        printf '未检测到合适的公网 IPv6 地址。\n' >&2
    fi
    if [[ -n "$address" ]]; then
        if [[ "${labels[*]}" == *temporary* ]]; then
            printf '临时 IPv6 地址可能会变化；续期要求该地址保持可达。\n' >&2
        fi
        while true; do
            printf '将 %s 包含到 SSL 证书中？[y/N]：' "$address" >&2
            IFS= read -r answer || answer=''
            case "$answer" in
                y|Y) printf '%s\n' "$address"; return 0 ;;
                n|N|'') break ;;
                *) printf '请回答 y 或 n。\n' >&2 ;;
            esac
        done
    fi
    while true; do
        printf '请手动输入公网 IPv6 地址，或按回车跳过：' >&2
        IFS= read -r address || address=''
        address="${address#"${address%%[![:space:]]*}"}"
        address="${address%"${address##*[![:space:]]}"}"
        [[ -n "$address" ]] || return 0
        if ip_ssl_public_ipv6 "$address"; then printf '%s\n' "$address"; return 0; fi
        printf '公网 IPv6 地址无效。请输入单个地址，不要带子网或区域 ID。\n' >&2
    done
}

ip_ssl_dual_stack_probe() (
    local port="$1" probe_dir pid4='' pid6='' attempt body4 body6 serve
    local marker="xui-acme-$$-$RANDOM"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || return 1
    command -v socat > /dev/null 2>&1 && command -v curl > /dev/null 2>&1 || return 1
    probe_dir=$(mktemp -d) || return 1
    trap '[[ -z "$pid4" ]] || { kill "$pid4" 2>/dev/null || true; wait "$pid4" 2>/dev/null || true; }; [[ -z "$pid6" ]] || { kill "$pid6" 2>/dev/null || true; wait "$pid6" 2>/dev/null || true; }; rm -rf -- "$probe_dir"' EXIT
    serve="sleep 0.1; echo 'HTTP/1.0 200 OK'; echo 'Content-Length\: ${#marker}'; echo ''; printf '%s' '$marker'"
    socat "TCP4-LISTEN:$port,crlf,reuseaddr,fork" "SYSTEM:$serve" > /dev/null 2>"$probe_dir/v4.log" &
    pid4=$!
    socat "TCP6-LISTEN:$port,crlf,reuseaddr,fork,ipv6only=1" "SYSTEM:$serve" > /dev/null 2>"$probe_dir/v6.log" &
    pid6=$!
    for ((attempt=0;attempt<10;attempt++)); do
        body4=$(curl --noproxy '*' -4 --silent --fail --connect-timeout 1 --max-time 2 "http://127.0.0.1:$port/" 2> /dev/null) || body4=''
        body6=$(curl --noproxy '*' -6 --silent --fail -g --connect-timeout 1 --max-time 2 "http://[::1]:$port/" 2> /dev/null) || body6=''
        [[ "$body4" != "$marker" || "$body6" != "$marker" ]] || return 0
        if ! kill -0 "$pid4" 2> /dev/null || ! kill -0 "$pid6" 2> /dev/null; then break; fi
        sleep 0.1
    done
    return 1
)

ip_ssl_prepare_listener() {
    local acme="$1" port="$2" ipv6="${3:-}" line version='' major minor patch
    IP_SSL_LISTEN_ARGS=(--listen-v4)
    [[ -n "$ipv6" ]] || return 0
    while IFS= read -r line; do
        if [[ "$line" =~ ^v?([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})($|[^0-9]) ]]; then
            major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"; patch="${BASH_REMATCH[3]}"
            if ((10#$major > 3 || (10#$major == 3 && (10#$minor > 1 || (10#$minor == 1 && 10#$patch >= 5))))); then version=1; fi
            break
        fi
    done < <("$acme" --version 2> /dev/null)
    if [[ -z "$version" ]]; then
        printf '双栈 IP 证书需要 acme.sh 3.1.5 或更高版本。请升级 acme.sh 后重试；已确认的 IPv6 未被省略。\n' >&2
        return 1
    fi
    if ! ip_ssl_dual_stack_probe "$port"; then
        printf '无法在端口 %s 上同时通过 IPv4 和 IPv6 提供 HTTP-01 服务。请检查 socat、IPv6 支持和端口冲突。未发送证书请求。\n' "$port" >&2
        return 1
    fi
    # Consumed as an array by the standalone installer and menu entry points.
    # shellcheck disable=SC2034
    IP_SSL_LISTEN_ARGS=(--listen-v4 --listen-v6)
}

ip_ssl_shell_quote() {
    local value="$1"
    value="${value//\'/\'\\\'\'}"
    printf "'%s'" "$value"
}

ip_ssl_enable_openrc_cron() {
    [[ "$1" == alpine ]] || return 0
    # The Docker image is Alpine without OpenRC, where crond has no service to enable. A crond
    # that died there stays listed as a zombie: the panel is PID 1 and does not reap it.
    if ! command -v rc-service >/dev/null; then
        if ps -e -o stat,comm | awk '$1 !~ /^Z/ && $2 == "crond" {found = 1} END {exit !found}' || crond; then return 0; fi
        printf 'Could not start crond for IP certificate renewal.\n' >&2
        return 1
    fi
    if rc-service crond status >/dev/null 2>&1; then return 0; fi
    if ! rc-update add dcron default || ! rc-service dcron start; then
        printf '无法启用用于 IP 证书续期的 OpenRC cron 服务。\n' >&2
        return 1
    fi
}

# The public paths always resolve through one generation pointer after migration.
ip_ssl_link() {
    # Stage beside current so uutils mv sees both relative links as directories.
    local staged="$1/pending-link" target="$2" link="$3"
    [[ ! -d "$link" || -L "$link" ]] || return 1
    rm -f -- "$staged" &&
        ln -s -- "$target" "$staged" &&
        mv -Tf -- "$staged" "$link"
}

ip_ssl_lock() {
    local dir="$1" state="$1/.xui-ip-ssl"
    command -v flock >/dev/null || { printf 'IP 证书需要 flock。请安装后重试。\n' >&2; return 1; }
    umask 077
    mkdir -p -- "$dir" || return 1
    [[ -d "$dir" && ! -L "$dir" && -O "$dir" ]] || return 1
    chmod go-w -- "$dir" || return 1
    [[ ! -L "$state" ]] && mkdir -p -- "$state" && [[ -O "$state" ]] && chmod 700 -- "$state" || return 1
    exec 9>>"$state/lock" || return 1
    flock -x 9
}

# An old cron can have sourced a legacy config already. Check on both sides
# of retiring its entries. Managed renewals always take the destination lock.
ip_ssl_legacy_busy() {
    local acme="$1" cmdline arg found action
    for cmdline in /proc/[0-9]*/cmdline; do
        [[ -r "$cmdline" ]] || continue
        found=0 action=0
        {
            while IFS= read -r -d '' arg; do
                if [[ "$arg" == "$acme" ]]; then
                    found=1
                elif ((found)); then
                    case "$arg" in
                        --cron|--renew|--renew-all|--renewAll|--renewall|--issue|--install-cert|--installcert|--deploy) action=1 ;;
                    esac
                fi
            done
        } < "$cmdline" 2>/dev/null || continue
        if ((found && action)); then return 0; fi
    done
    return 1
}

ip_ssl_retire_legacy() {
    local state="$1" acme="$2" ipv4="$3" dir="$4" gen="$5" home="$6"
    local entry name conf value destination destinations
    local -a retire=()
    for entry in "$home"/*; do
        [[ -d "$entry" && ! -L "$entry" ]] || continue
        name="${entry##*/}"
        ip_ssl_ipv4 "${name%_ecc}" || continue
        conf="$entry/${name%_ecc}.conf"
        [[ -f "$conf" ]] || continue
        # Retire every legacy IP entry sharing this destination, including an older primary IP.
        destinations=$(sed -n "s/^Le_Real\(FullChain\|Cert\|Key\|CACert\)Path='\(.*\)'$/\2/p" "$conf") || return 1
        while IFS= read -r value; do
            case "${value##*/}" in fullchain.pem|privkey.pem) ;; *) continue ;; esac
            destination=$(cd -P -- "${value%/*}" 2>/dev/null && pwd -P) || continue
            if [[ "$destination" == "$dir" ]]; then
                retire+=("$name")
                break
            fi
        done <<< "$destinations"
    done
    # Retire unfinished orders for this IP. A completed cert without saved
    # destinations may be in use directly by another service.
    for name in "$ipv4" "${ipv4}_ecc"; do
        entry="$home/$name"
        conf="$entry/$ipv4.conf"
        [[ -d "$entry" && ! -L "$entry" ]] || continue
        [[ ! -s "$entry/fullchain.cer" && ! -s "$entry/$ipv4.cer" ]] || continue
        if [[ ! -f "$conf" ]] || ! grep -Eq "^Le_(Real(Cert|Key|CACert|FullChain)Path|(Pre|Post|Renew|Deploy)Hook|ReloadCmd)='[^']+" "$conf"; then
            retire+=("$name")
        fi
    done
    ((${#retire[@]})) || return 0
    # A scheduled runner must be able to restore retired entries after SIGKILL.
    ip_ssl_schedule "$state" "${acme%/*}" || return 1
    if ip_ssl_legacy_busy "$acme"; then
        printf '请等待现有的 acme.sh 命令完成，然后重试 IP 证书设置。\n' >&2
        return 1
    fi
    for name in "${retire[@]}"; do
        [[ -d "$home/$name" ]] || continue
        # Journal before the same-directory rename so a crash can restore it.
        printf '%s\n' "$name" >> "$state/pending/legacy" &&
            mv -T -- "$home/$name" "$home/.xui-retired-$gen-$name" || return 1
    done
    if ip_ssl_legacy_busy "$acme"; then
        printf '迁移期间启动了现有的 acme.sh 命令。请在其退出后重试 IP 证书设置。\n' >&2
        return 1
    fi
}

ip_ssl_recover() {
    local dir="$1" state="$1/.xui-ip-ssl" pending="$1/.xui-ip-ssl/pending"
    local gen home='' current='' entry held file name failed=0 previous=''
    # These directories are unpublished work or journals already detached from recovery.
    if ! rm -rf -- "$state/pending-init" "$state/pending-cleanup"; then
        printf '无法删除 %s 处可丢弃的 IP 证书文件。\n' "$state" >&2
        return 1
    fi
    [[ -e "$pending" || -L "$pending" ]] || return 0
    if [[ ! -d "$pending" || -L "$pending" || ! -f "$pending/generation" ]] ||
        ! IFS= read -r gen < "$pending/generation" || [[ ! "$gen" =~ ^gen\.[a-zA-Z0-9]+$ ]]; then
        printf 'IP 证书生成日志无效。请保留 %s 处的恢复文件。\n' "$pending" >&2
        return 1
    fi
    current=$(readlink -- "$state/current") || current=''
    if [[ -f "$pending/home" ]] && ! IFS= read -r home < "$pending/home"; then
        printf 'IP 证书日志中的 ACME 目录无效。请保留 %s 处的恢复文件。\n' "$pending" >&2
        return 1
    fi

    if [[ "$current" == "$gen" ]]; then
        # Commit is the pointer swap. Never roll back a committed generation.
        if [[ -f "$pending/legacy" ]]; then
            while IFS= read -r entry; do
                ip_ssl_ipv4 "${entry%_ecc}" && [[ -n "$home" ]] &&
                    rm -rf -- "$home/.xui-retired-$gen-$entry" || failed=1
            done < "$pending/legacy"
        fi
        if [[ -f "$state/$gen/previous" ]]; then IFS= read -r previous < "$state/$gen/previous" || failed=1; fi
        for entry in "$state"/gen.*; do
            name="${entry##*/}"
            [[ "$name" != "$gen" && "$name" != "$previous" ]] || continue
            rm -rf -- "$entry" || failed=1
        done
    else
        if [[ -f "$pending/live-changing" ]]; then
            for file in fullchain.pem privkey.pem; do
                if [[ -e "$pending/live/$file" || -L "$pending/live/$file" ]]; then
                    rm -f -- "$pending/restore" &&
                        cp -a -- "$pending/live/$file" "$pending/restore" &&
                        mv -Tf -- "$pending/restore" "$dir/$file" || failed=1
                else
                    rm -f -- "$dir/$file" || failed=1
                fi
            done
        fi
        # Keep stock cron away from the public paths until the original file
        # types are restored. A failed restore may still leave a live alias.
        if ((!failed)) && [[ -f "$pending/legacy" ]]; then
            while IFS= read -r entry; do
                if ! ip_ssl_ipv4 "${entry%_ecc}" || [[ -z "$home" ]]; then failed=1; continue; fi
                held="$home/.xui-retired-$gen-$entry"
                if [[ -e "$held" ]]; then
                    if [[ -e "$home/$entry" || -L "$home/$entry" ]] ||
                        ! mv -T -- "$held" "$home/$entry"; then
                        printf 'ACME 恢复副本保留在 %s\n' "$held" >&2
                        failed=1
                    fi
                elif [[ ! -d "$home/$entry" ]]; then
                    failed=1
                fi
            done < "$pending/legacy"
        fi
        if ((!failed)); then rm -rf -- "${state:?}/${gen:?}" || failed=1; fi
    fi
    if ((failed)); then
        printf 'IP 证书恢复未能完成。请保留 %s 处的恢复文件，解决错误后重试。\n' "$pending" >&2
        return 1
    fi
    # Remove the journal from the recovery path before deleting any of its files.
    if ! rm -f -- "$state/pending-link" "$state/staging/fullchain.pem" "$state/staging/privkey.pem" ||
        ! mv -T -- "$pending" "$state/pending-cleanup"; then
        printf '无法分离 %s 处的 IP 证书日志\n' "$pending" >&2
        return 1
    fi
    if ! rm -rf -- "$state/pending-cleanup"; then
        printf '无法删除 %s 处可丢弃的 IP 证书日志\n' "$state/pending-cleanup" >&2
        return 1
    fi
}

ip_ssl_aliases() {
    local dir="$1" state="$1/.xui-ip-ssl" pending="$1/.xui-ip-ssl/pending"
    local file seed
    if [[ -f "$state/current/config" ]]; then
        for file in fullchain.pem privkey.pem; do
            [[ "$(readlink -- "$dir/$file")" == ".xui-ip-ssl/current/$file" ]] || return 1
        done
        return 0
    fi
    # The seed contains the original bytes, so converting either alias first
    # still exposes the same pair. The journal keeps the original file types.
    seed=$(mktemp -d "$state/gen.XXXXXX") || return 1
    for file in fullchain.pem privkey.pem; do
        if [[ -e "$pending/live/$file" || -L "$pending/live/$file" ]]; then
            # Follow the original live symlink relative to its own directory.
            cp -pL -- "$dir/$file" "$seed/$file" || return 1
        fi
    done
    ip_ssl_link "$state" "${seed##*/}" "$state/current" &&
        touch "$pending/live-changing" || return 1
    for file in fullchain.pem privkey.pem; do
        ip_ssl_link "$state" ".xui-ip-ssl/current/$file" "$dir/$file" || return 1
    done
}

ip_ssl_validate_pair() {
    local chain="$1" key="$2" ipv4="$3" ipv6="$4" cert_pub key_pub
    [[ -s "$chain" && -s "$key" ]] &&
        openssl crl2pkcs7 -nocrl -certfile "$chain" -out /dev/null &&
        openssl verify -purpose sslserver -untrusted "$chain" -verify_ip "$ipv4" "$chain" >/dev/null || return 1
    [[ -z "$ipv6" ]] || openssl verify -purpose sslserver -untrusted "$chain" -verify_ip "$ipv6" "$chain" >/dev/null || return 1
    cert_pub=$(openssl x509 -in "$chain" -pubkey -noout) &&
        key_pub=$(openssl pkey -in "$key" -passin pass: -pubout) &&
        [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]]
}

ip_ssl_reload() {
    local gen="$1" reload="$2"
    if sh -c "$reload" 9>&-; then
        rm -f -- "$gen/reload-pending" ||
            printf '无法清除 IP 证书重载标记。\n' >&2
    else
        printf '已安装有效证书。面板重载失败，将由 IP 证书任务重试。\n' >&2
    fi
}

ip_ssl_schedule() (
    local state="$1" home="$2" command line existing
    [[ "$state" != *[$'\n\r%']* ]] || return 1
    # Different destinations share the user's crontab, but can order and stage in parallel.
    exec 8>>"$home/.xui-ip-crontab.lock" && flock -x 8 || return 1
    command=$(ip_ssl_shell_quote "$state/renew-v1")
    line="19 * * * * $command # x-ui managed IP certificate"
    if ! existing=$(LC_ALL=C crontab -l 2>&1); then
        case "$existing" in
            *"no crontab for "*|*"No such file or directory"*) existing='' ;;
            *) printf '无法读取 crontab：%s\n' "$existing" >&2; return 1 ;;
        esac
    fi
    if grep -Fxq -- "$line" <<< "$existing"; then return 0; fi
    { printf '%s\n' "$existing"; printf '%s\n' "$line"; } | crontab -
)

ip_ssl_account_config() (
    local home="$1" cert_home="$2" ACCOUNT_CONF_PATH=''
    # acme.sh sources account.conf after parsing --cert-home, so a saved
    # CERT_HOME overrides the command line. Keep this override private.
    if [[ -f "$home/account.conf" ]]; then
        # shellcheck disable=SC1091
        source "$home/account.conf" || return 1
    fi
    local original="${ACCOUNT_CONF_PATH:-$home/account.conf}"
    if [[ -f "$original" ]]; then cat -- "$original" || return 1; fi
    printf '\nCERT_HOME=%s\n' "$(ip_ssl_shell_quote "$cert_home")"
)

ip_ssl_legacy_home() (
    local home="$1" ACCOUNT_CONF_PATH='' CERT_HOME=''
    if [[ -f "$home/account.conf" ]]; then
        # shellcheck disable=SC1091
        source "$home/account.conf" || return 1
    fi
    if [[ -n "$ACCOUNT_CONF_PATH" && -f "$ACCOUNT_CONF_PATH" ]]; then
        # shellcheck disable=SC1090
        source "$ACCOUNT_CONF_PATH" || return 1
    fi
    printf '%s\n' "${CERT_HOME:-$home}"
)

ip_ssl_transaction() (
    local action="$1" acme="$2" ipv4="$3" ipv6="$4" port="$5" dir="$6" reload="$7"
    local state="$dir/.xui-ip-ssl" pending="$dir/.xui-ip-ssl/pending" home="${acme%/*}"
    local work gen file previous rc legacy_home stage="$state/staging" pending_init="$state/pending-init"
    local -a scope domains=(-d "$ipv4")
    mkdir -- "$pending_init" || return 1
    # Recovery runs under the caller's flock, including on normal exit.
    trap 'rc=$?; ip_ssl_recover "$dir" || rc=1; exit "$rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    # Publish only a journal with a complete generation record.
    work=$(mktemp -d "$pending_init/gen.XXXXXX") || return 1
    gen="${work##*/}"
    printf '%s\n' "$gen" > "$pending_init/generation" &&
        mkdir -- "$work/acme" "$pending_init/live" &&
        mv -T -- "$pending_init" "$pending" &&
        mv -T -- "$pending/$gen" "$state/$gen" || return 1
    work="$state/$gen"
    if [[ "$action" == issue ]]; then
        legacy_home=$(ip_ssl_legacy_home "$home") || return 1
        [[ "$legacy_home" == /* && "$legacy_home" != *[$'\n\r']* ]] || return 1
        printf '%s\n' "$legacy_home" > "$pending/home" &&
            ip_ssl_retire_legacy "$state" "$acme" "$ipv4" "$dir" "$gen" "$legacy_home" || return 1
    fi
    for file in fullchain.pem privkey.pem; do
        [[ ! -e "$dir/$file" && ! -L "$dir/$file" ]] ||
            cp -a -- "$dir/$file" "$pending/live/$file" || return 1
    done
    if [[ -f "$state/current/config" ]]; then
        previous=$(readlink -- "$state/current") &&
            printf '%s\n' "$previous" > "$work/previous" || return 1
    fi
    if [[ "$action" != issue ]]; then
        cp -a -- "$state/current/acme/." "$work/acme/" || return 1
    fi
    [[ ! -L "$stage" ]] && mkdir -p -- "$stage" && chmod 700 -- "$stage" &&
        rm -f -- "$stage/fullchain.pem" "$stage/privkey.pem" || return 1
    ip_ssl_account_config "$home" "$work/acme" > "$pending/account.conf" || return 1
    scope=(--home "$home" --cert-home "$work/acme" --accountconf "$pending/account.conf")
    # acme.sh saves destinations in single quotes. A fixed private working
    # directory makes relative install paths safe even with a quoted parent.
    cd -- "$state" || return 1
    if [[ "$action" == issue ]]; then
        [[ -z "$ipv6" ]] || domains+=(-d "$ipv6")
        if ! "$acme" --issue "${scope[@]}" "${domains[@]}" --keylength ec-256 --standalone "${IP_SSL_LISTEN_ARGS[@]}" \
            --server letsencrypt --certificate-profile shortlived --days 6 --httpport "$port" --force; then
            printf 'IP 证书签发失败。请检查每个所选地址的外部 80 端口。\n' >&2
            return 1
        fi
    else
        rc=0
        local -a force=()
        [[ "$action" != renew-force ]] || force=(--force)
        "$acme" --renew "${scope[@]}" -d "$ipv4" --ecc "${force[@]}" || rc=$?
        # acme.sh uses 2 when a certificate is not due for renewal.
        if ((rc == 2)); then return 0; fi
        ((rc == 0)) || return "$rc"
    fi
    # A renewal may already have copied to staging. Require both outputs from
    # this explicit install so an incomplete copy cannot reuse an older file.
    rm -f -- "$stage/fullchain.pem" "$stage/privkey.pem" || return 1
    if ! "$acme" --installcert "${scope[@]}" --ecc -d "$ipv4" --key-file staging/privkey.pem \
        --fullchain-file staging/fullchain.pem --reloadcmd ""; then
        printf '无法暂存 IP 证书和密钥。\n' >&2
        return 1
    fi
    if ! ip_ssl_validate_pair "$stage/fullchain.pem" "$stage/privkey.pem" "$ipv4" "$ipv6"; then
        printf '暂存的 IP 证书未通过 SAN、有效期或私钥检查。\n' >&2
        return 1
    fi
    cp -- "$stage/privkey.pem" "$work/privkey.pem" &&
        cp -- "$stage/fullchain.pem" "$work/fullchain.pem" &&
        chmod 600 -- "$work/privkey.pem" && chmod 644 -- "$work/fullchain.pem" &&
        printf 'managed_acme=%q\nmanaged_ipv4=%q\nmanaged_ipv6=%q\nmanaged_reload=%q\n' "$acme" "$ipv4" "$ipv6" "$reload" > "$work/config" &&
        touch "$work/reload-pending" || return 1
    if [[ "$action" == issue ]]; then ip_ssl_schedule "$state" "$home" || return 1; fi
    ip_ssl_aliases "$dir" &&
        ip_ssl_link "$state" "$gen" "$state/current" || return 1
    ip_ssl_reload "$work" "$reload"
)

ip_ssl_scheduled() (
    local dir="$1" state="$1/.xui-ip-ssl" action="${2:-renew}"
    local managed_acme managed_ipv4 managed_ipv6 managed_reload
    ip_ssl_lock "$dir" && ip_ssl_recover "$dir" || return 1
    [[ -f "$state/current/config" ]] || return 0
    # This file is generated with Bash quoting under the private state directory.
    # shellcheck disable=SC1091
    source "$state/current/config" || return 1
    if [[ -f "$state/current/reload-pending" ]]; then ip_ssl_reload "$state/current" "$managed_reload"; fi
    ip_ssl_transaction "$action" "$managed_acme" "$managed_ipv4" "$managed_ipv6" '' "$dir" "$managed_reload"
)

ip_ssl_revoke_managed() (
    local dir="$1" state="$1/.xui-ip-ssl" managed_acme managed_ipv4 gen account
    ip_ssl_lock "$dir" && ip_ssl_recover "$dir" || return 1
    [[ -f "$state/current/config" ]] || return 1
    # shellcheck disable=SC1091
    source "$state/current/config" || return 1
    account=$(mktemp "$state/.account.XXXXXX") || return 1
    trap 'rm -f -- "$account"' EXIT
    ip_ssl_account_config "${managed_acme%/*}" "$state/current/acme" > "$account" || return 1
    "$managed_acme" --revoke --home "${managed_acme%/*}" --cert-home "$state/current/acme" --accountconf "$account" -d "$managed_ipv4" --ecc ||
        printf 'CA 吊销失败。正在删除本地续期状态和文件。\n' >&2
    # Keep the lock inode and inert scheduled runner for later issuance.
    rm -f -- "$state/current" "$dir/fullchain.pem" "$dir/privkey.pem" || return 1
    for gen in "$state"/gen.*; do rm -rf -- "$gen" || return 1; done
)

ip_ssl_write_runner() {
    local state="$1" temp
    temp=$(mktemp "$state/.runner.XXXXXX") || return 1
    if {
        printf '#!/bin/bash\n# x-ui managed IP certificate deployment v1\n'
        # The OpenRC service commands live in /sbin on Alpine.
        # shellcheck disable=SC2016
        printf 'export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
        declare -f ip_ssl_ipv4 ip_ssl_shell_quote ip_ssl_link ip_ssl_lock ip_ssl_legacy_busy \
            ip_ssl_retire_legacy ip_ssl_recover ip_ssl_aliases ip_ssl_validate_pair ip_ssl_reload \
            ip_ssl_schedule ip_ssl_account_config ip_ssl_legacy_home ip_ssl_transaction ip_ssl_scheduled
        # shellcheck disable=SC2016
        printf '\nip_ssl_scheduled "$(cd -- "$(dirname -- "$0")/.." && pwd -P)"\n'
    } > "$temp" && chmod 700 -- "$temp" && mv -Tf -- "$temp" "$state/renew-v1"; then
        return 0
    fi
    rm -f -- "$temp" || printf '无法删除未完成的续期助手 %s\n' "$temp" >&2
    return 1
}

# The renewal job runs the helpers it was written with, so an update has to rewrite it.
ip_ssl_refresh_runner() {
    local state="$1/.xui-ip-ssl"
    [[ ! -f "$state/renew-v1" ]] || ip_ssl_write_runner "$state"
}

ip_ssl_issue_and_install() (
    local acme="$1" ipv4="$2" ipv6="$3" port="$4" dir="$5" reload="$6"
    if ! ip_ssl_ipv4 "$ipv4" || { [[ -n "$ipv6" ]] && ! ip_ssl_public_ipv6 "$ipv6"; }; then
        printf 'IP 证书标识无效；未发送 ACME 请求。\n' >&2
        return 1
    fi
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || return 1
    [[ "$acme" == /* && "$acme" != *[$'\n\r']* && "$dir" == /* && "$dir" != *[$'\n\r%']* ]] || return 1
    command -v crontab >/dev/null || { printf 'IP 证书续期需要 crontab。\n' >&2; return 1; }
    ip_ssl_lock "$dir" && dir=$(cd -- "$dir" && pwd -P) && acme=$(readlink -f -- "$acme") &&
        ip_ssl_recover "$dir" || return 1
    ip_ssl_prepare_listener "$acme" "$port" "$ipv6" &&
        ip_ssl_write_runner "$dir/.xui-ip-ssl" &&
        ip_ssl_transaction issue "$acme" "$ipv4" "$ipv6" "$port" "$dir" "$reload"
)
# END GENERATED IP SSL HELPERS
is_ip() {
    is_ipv4 "$1" || is_ipv6 "$1"
}
is_domain() {
    [[ "$1" =~ ^([A-Za-z0-9](-*[A-Za-z0-9])*\.)+(xn--[a-z0-9]{2,}|[A-Za-z]{2,})$ ]] && return 0 || return 1
}

# acme.sh's standalone server binds IPv4 by default; --listen-v6 makes it
# v6-only, which breaks HTTP-01 validation when the domain's A record points
# at this host's IPv4 (#4994). Only force IPv6 when the host has no global
# IPv4 address at all.
acme_listen_flag() {
    if ip -4 addr show scope global 2> /dev/null | grep -q "inet "; then
        echo ""
    else
        echo "--listen-v6"
    fi
}

# check root
[[ $EUID -ne 0 ]] && LOGE "错误：必须以 root 身份运行此脚本！ \n" && exit 1

# Check OS and set release variable
if [[ -f /etc/os-release ]]; then
    source /etc/os-release
    release=$ID
elif [[ -f /usr/lib/os-release ]]; then
    source /usr/lib/os-release
    release=$ID
else
    echo "无法检测系统 OS，请联系作者！" >&2
    exit 1
fi
echo "操作系统发行版：$release"

os_version=""
os_version=$(grep "^VERSION_ID" /etc/os-release | cut -d '=' -f2 | tr -d '"' | tr -d '.')

running_in_docker="false"
if [[ -f /.dockerenv ]] || [[ "${XUI_IN_DOCKER}" == "true" ]]; then
    running_in_docker="true"
fi

# Declare Variables
if [[ "${running_in_docker}" == "true" ]]; then
    xui_folder="${XUI_MAIN_FOLDER:=/app}"
else
    xui_folder="${XUI_MAIN_FOLDER:=/usr/local/x-ui}"
fi
xui_service="${XUI_SERVICE:=/etc/systemd/system}"
ufw_rules_folder="/etc/ufw"
log_folder="${XUI_LOG_FOLDER:=/var/log/x-ui}"
mkdir -p "${log_folder}"
iplimit_log_path="${log_folder}/3xipl.log"
iplimit_banned_log_path="${log_folder}/3xipl-banned.log"

confirm() {
    if [[ $# -gt 1 ]]; then
        echo && read -rp "$1 [默认 $2]: " temp
        if [[ "${temp}" == "" ]]; then
            temp=$2
        fi
    else
        read -rp "$1 [y/n]: " temp
    fi
    if [[ "${temp}" == "y" || "${temp}" == "Y" ]]; then
        return 0
    else
        return 1
    fi
}

confirm_restart() {
    confirm "重启面板，注意：重启面板同时也会重启 xray" "y"
    if [[ $? == 0 ]]; then
        restart
    else
        show_menu
    fi
}

before_show_menu() {
    echo && echo -n -e "${yellow}按回车返回主菜单：${plain}" && read -r temp
    show_menu
}

install_panel() {
    bash <(curl -Ls https://raw.githubusercontent.com/lxffuq/3x-ui/main/install.sh)
    if [[ $? == 0 ]]; then
        if [[ $# == 0 ]]; then
            start
        else
            start 0
        fi
    fi
}

# The image owns the panel files, so update.sh and install.sh must not replace them.
refuse_update_in_docker_image() {
    [[ "${XUI_IN_DOCKER:-}" == "true" ]] || return 1
    LOGE "此面板运行于 Docker 镜像中，无法原地更新。"
    LOGI "请更新镜像并在宿主机上重建容器："
    LOGI "  docker compose pull && docker compose up -d"
    LOGI "若镜像由仓库自行构建，则："
    LOGI "  git pull && docker compose up -d --build"
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
    return 0
}

update() {
    refuse_update_in_docker_image "$@" && return 1
    confirm "此操作将把所有 x-ui 组件更新到最新版本，且数据不会丢失。是否继续？" "y"
    if [[ $? != 0 ]]; then
        LOGE "已取消"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    bash <(curl -Ls https://raw.githubusercontent.com/lxffuq/3x-ui/main/update.sh)
    if [[ $? == 0 ]]; then
        LOGI "更新完成，面板已自动重启 "
        before_show_menu
    fi
}

update_dev() {
    refuse_update_in_docker_image "$@" && return 1
    confirm "这会将 x-ui 更新到最新的开发版提交（滚动的 dev-latest 构建，不是正式版），数据会被保留。是否继续？" "y"
    if [[ $? != 0 ]]; then
        LOGE "已取消"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    # XUI_UPDATE_TAG tells update.sh to install the dev-latest pre-release
    # instead of the latest stable tag.
    XUI_UPDATE_TAG="dev-latest" bash <(curl -Ls https://raw.githubusercontent.com/lxffuq/3x-ui/main/update.sh)
    if [[ $? == 0 ]]; then
        LOGI "开发版更新完成，面板已自动重启 "
        before_show_menu
    fi
}

replace_xui_script() {
    local url="$1"
    local use_if_modified_since="$2"
    local temp_file="/usr/bin/x-ui-temp.$$"

    rm -f "$temp_file"
    if [[ "$use_if_modified_since" == "true" ]]; then
        curl -fLRo "$temp_file" -z /usr/bin/x-ui "$url"
    else
        curl -fLRo "$temp_file" "$url"
    fi
    if [[ $? != 0 ]]; then
        rm -f "$temp_file"
        return 1
    fi

    if [[ ! -s "$temp_file" ]]; then
        rm -f "$temp_file"
        # -z above means "not modified since /usr/bin/x-ui" rather than a
        # real failure, so an empty download here is success, not an error.
        [[ "$use_if_modified_since" == "true" ]] && return 0
        return 1
    fi

    mv -f "$temp_file" /usr/bin/x-ui
    if [[ $? != 0 ]]; then
        rm -f "$temp_file"
        return 1
    fi
    # The move already landed the new script; a transient chmod failure here
    # shouldn't make callers think the whole replace failed.
    chmod +x /usr/bin/x-ui
    return 0
}

# The menu must match the installed panel, so update it from that release's
# tag; fall back to main only when no script is published for the version.
installed_script_url() {
    local ver
    ver=$("${xui_folder}/x-ui" -v 2> /dev/null | tr -d '[:space:]')
    if [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && curl -fsIL -o /dev/null "https://raw.githubusercontent.com/lxffuq/3x-ui/v${ver}/x-ui.sh"; then
        echo "https://raw.githubusercontent.com/lxffuq/3x-ui/v${ver}/x-ui.sh"
    else
        echo -e "${yellow}未找到已安装版本 (${ver:-unknown}) 对应的 x-ui.sh，将使用 main 分支${plain}" >&2
        echo "https://raw.githubusercontent.com/lxffuq/3x-ui/main/x-ui.sh"
    fi
}

update_menu() {
    echo -e "${yellow}正在更新菜单${plain}"
    confirm "此功能将把菜单更新至最新更改。" "y"
    if [[ $? != 0 ]]; then
        LOGE "已取消"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi

    if replace_xui_script "$(installed_script_url)" "false"; then
        chmod +x ${xui_folder}/x-ui.sh
        echo -e "${green}更新成功，面板已自动重启。${plain}"
        exit 0
    else
        echo -e "${red}更新菜单失败。${plain}"
        return 1
    fi
}

legacy_version() {
    refuse_update_in_docker_image "$@" && return 1
    echo -n "输入面板版本（如 2.4.0）："
    read -r tag_version

    if [ -z "$tag_version" ]; then
        echo "面板版本不能为空。正在退出。"
        exit 1
    fi
    if [[ ! "$tag_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$ ]]; then
        echo -e "${red}面板版本格式无效：${tag_version}${plain}"
        exit 1
    fi

    echo "正在下载并安装面板版本 ${tag_version}..."
    bash <(curl -Ls "https://raw.githubusercontent.com/lxffuq/3x-ui/main/install.sh") "v${tag_version}"
}

# Function to handle the deletion of the script file
delete_script() {
    rm "$0" # Remove the script file itself
    exit 1
}

xui_env_file_path() {
    case "${release}" in
        ubuntu | debian | armbian)
            echo "/etc/default/x-ui"
            ;;
        arch | manjaro | parch | alpine)
            echo "/etc/conf.d/x-ui"
            ;;
        *)
            echo "/etc/sysconfig/x-ui"
            ;;
    esac
}

uninstall() {
    confirm "确定要卸载面板吗？xray 也将被卸载！" "n"
    if [[ $? != 0 ]]; then
        if [[ $# == 0 ]]; then
            show_menu
        fi
        return 0
    fi

    if [[ $release == "alpine" ]]; then
        rc-service x-ui stop
        rc-update del x-ui
        rm /etc/init.d/x-ui -f
    else
        if [[ -e /etc/systemd/system/3x-ui-pg-maintenance.timer || -e /etc/systemd/system/3x-ui-pg-maintenance.service ]]; then
            if [[ -f /usr/local/x-ui/scripts/install-postgres-maintenance.sh ]]; then
                bash /usr/local/x-ui/scripts/install-postgres-maintenance.sh --uninstall || return 1
            else
                echo "卸载 x-ui 前，请先用其主机安装程序移除 PostgreSQL 维护组件。" >&2
                return 1
            fi
        fi
        systemctl stop x-ui
        systemctl disable x-ui
        rm ${xui_service}/x-ui.service -f
        # The sandbox drop-in generated by install.sh/update.sh lives beside the
        # unit; leaving it behind would keep an empty x-ui.service.d around and
        # silently re-apply on a later install of another unit of the same name.
        # Local drop-ins the operator added go with it, which is what an
        # uninstall is expected to do.
        rm -rf -- "${xui_service}/x-ui.service.d"
        systemctl daemon-reload
        systemctl reset-failed
    fi

    local panel_used_postgres="false"
    local db_env_file
    db_env_file="$(xui_env_file_path)"
    if [[ -r "$db_env_file" ]] && grep -q '^XUI_DB_TYPE=postgres' "$db_env_file"; then
        panel_used_postgres="true"
    fi

    rm /etc/x-ui/ -rf
    rm ${xui_folder}/ -rf
    rm -f "$db_env_file"

    if [[ "$panel_used_postgres" == "true" ]] && postgresql_installed; then
        purge_postgresql
    fi

    echo ""
    echo -e "卸载成功。\n"
    echo "如果需要重新安装此面板，可以使用以下命令："
    echo -e "${green}bash <(curl -Ls https://raw.githubusercontent.com/lxffuq/3x-ui/main/install.sh)${plain}"
    echo ""
    # Trap the SIGTERM signal
    trap delete_script SIGTERM
    delete_script
}

reset_user() {
    confirm "确定要重置面板的用户名和密码吗？" "n"
    if [[ $? != 0 ]]; then
        if [[ $# == 0 ]]; then
            show_menu
        fi
        return 0
    fi

    read -rp "请设置登录用户名 [默认为随机用户名]：" config_account
    [[ -z $config_account ]] && config_account=$(gen_random_string 10)
    read -rp "请设置登录密码 [默认为随机密码]：" config_password
    [[ -z $config_password ]] && config_password=$(gen_random_string 18)

    read -rp "是否禁用当前已配置的双重身份验证？(y/n)：" twoFactorConfirm
    if [[ $twoFactorConfirm != "y" && $twoFactorConfirm != "Y" ]]; then
        ${xui_folder}/x-ui setting -username "${config_account}" -password "${config_password}" > /dev/null 2>&1
    else
        ${xui_folder}/x-ui setting -username "${config_account}" -password "${config_password}" -resetTwoFactor=true > /dev/null 2>&1
        echo -e "双重身份验证已禁用。"
    fi

    echo -e "面板登录用户名已重置为：${green} ${config_account} ${plain}"
    echo -e "面板登录密码已重置为：${green} ${config_password} ${plain}"
    echo -e "${green} 请使用新的登录用户名和密码访问 X-UI 面板，并记住它们！ ${plain}"
    confirm_restart
}

gen_random_string() {
    local length="$1"
    openssl rand -base64 $((length * 2)) \
        | tr -dc 'a-zA-Z0-9' \
        | head -c "$length"
}

normalize_menu_webbasepath() {
    local path="$1" LC_ALL=C
    [[ "$path" =~ ^/?[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*/?$ ]] || return 1
    path="/${path#/}"
    printf '%s/\n' "${path%/}"
}

confirm_menu_webbasepath() {
    local answer
    while true; do
        IFS= read -rp "$1 (y/N): " answer || return 1
        answer="${answer#"${answer%%[![:space:]]*}"}"
        answer="${answer%"${answer##*[![:space:]]}"}"
        case "$answer" in
            [yY] | [yY][eE][sS]) return 0 ;;
            [nN] | [nN][oO] | '') return 1 ;;
            *) echo '请输入 yes 或 no（直接回车默认为 No）。' >&2 ;;
        esac
    done
}

# The CLI can report database/getter errors with exit status zero. Require one
# absolute, normalized path record and reject reported getter failures as well.
read_menu_webbasepath() {
    local settings path
    settings=$("${xui_folder}/x-ui" setting -show 2>&1) || return 1
    path=$(awk '
        /^(Database initialization failed:|get .* failed, error info:)/ {failed = 1}
        /^webBasePath: / {count++; value = $0; sub(/^webBasePath: /, "", value)}
        END {if (failed || count != 1) exit 1; print value}
    ' <<< "$settings") || return 1
    [[ "$path" == /* && "$path" == */ ]] || return 1
    printf '%s\n' "$path"
}

reset_webbasepath() {
    echo -e "${yellow}正在重置 Web 访问前缀${plain}"
    if ! confirm_menu_webbasepath '确定要更改 Web 访问前缀吗？'; then
        echo -e "${yellow}操作已取消。${plain}"
        return 0
    fi

    local selection config_webBasePath current_path saved_path settings_output
    echo '请选择 Web 访问前缀配置：'
    echo '1. 生成随机 Web 访问前缀'
    echo '2. 设置自定义 Web 访问前缀'
    echo '0. 取消'
    while true; do
        if ! read -rp '请输入你的选择 [0-2]：' selection; then
            echo '操作已取消。'
            return 0
        fi
        case "$selection" in
            1)
                if ! config_webBasePath=$(gen_random_string 18) || [[ ! "$config_webBasePath" =~ ^[A-Za-z0-9]{18}$ ]]; then
                    echo '生成随机 Web 访问前缀失败。' >&2
                    return 1
                fi
                config_webBasePath=$(normalize_menu_webbasepath "$config_webBasePath") || return 1
                break
                ;;
            2)
                while true; do
                    if ! IFS= read -rp '请输入自定义 Web 访问前缀：' config_webBasePath; then
                        echo '操作已取消。'
                        return 0
                    fi
                    if config_webBasePath=$(normalize_menu_webbasepath "$config_webBasePath"); then
                        break
                    fi
                    echo 'Web 访问前缀无效：请用字母、数字、连字符或下划线组成非空段，并以单个斜杠分隔。' >&2
                done
                break
                ;;
            0) echo '操作已取消。'; return 0 ;;
            *) echo '选择无效，请选择 0、1 或 2。' >&2 ;;
        esac
    done

    if ! current_path=$(read_menu_webbasepath); then
        echo '读取当前 Web 访问前缀失败，未更改任何设置。' >&2
        return 1
    fi
    if [[ "$current_path" == "$config_webBasePath" ]]; then
        echo '无需更改，此 Web 访问前缀已配置。'
        return 0
    fi
    echo -e "Web 访问前缀将设置为：${green}${config_webBasePath}${plain}"
    if ! confirm_menu_webbasepath '应用此 Web 访问前缀吗？'; then
        echo '操作已取消。'
        return 0
    fi

    if ! settings_output=$("${xui_folder}/x-ui" setting -webBasePath "${config_webBasePath}" 2>&1) ||
        ! grep -Fxq 'Base URI path set successfully' <<< "$settings_output"; then
        printf '%s\n' "$settings_output" >&2
        echo 'Web 访问前缀更新失败，面板未重启。' >&2
        return 1
    fi
    if ! saved_path=$(read_menu_webbasepath) || [[ "$saved_path" != "$config_webBasePath" ]]; then
        echo '无法验证已保存的 Web 访问前缀，面板未重启。' >&2
        return 1
    fi
    echo 'Web 访问前缀更新成功。'
    echo -e "${green}请使用 ${config_webBasePath} 访问面板。${plain}"
    restart
}

reset_config() {
    confirm "确定要重置所有面板设置吗？账户数据不会丢失，用户名和密码保持不变" "n"
    if [[ $? != 0 ]]; then
        if [[ $# == 0 ]]; then
            show_menu
        fi
        return 0
    fi
    ${xui_folder}/x-ui setting -reset
    echo -e "所有面板设置已重置为默认值。"
    restart
}

# Sets the caller's server_ip. Fails when the input ends: without a terminal, asking again
# would loop forever.
prompt_server_ipv4() {
    local answer
    while read -rp "请输入服务器的公网 IPv4 地址：" answer; do
        answer="${answer// /}"
        if ip_ssl_ipv4 "$answer"; then
            server_ip="$answer"
            return 0
        fi
        LOGE "无效的 IPv4 地址，请重试。"
    done
    echo ""
    LOGE "未提供服务器 IP。"
    return 1
}

check_config() {
    local info=$(${xui_folder}/x-ui setting -show)
    if [[ $? != 0 ]]; then
        LOGE "获取当前设置出错，请检查日志"
        show_menu
        return
    fi
    LOGI "${info}"

    local db_env_file
    db_env_file="$(xui_env_file_path)"
    if [[ -r "$db_env_file" ]] && grep -q '^XUI_DB_TYPE=postgres' "$db_env_file"; then
        local dsn
        dsn="$(grep -E '^XUI_DB_DSN=' "$db_env_file" | head -1 | cut -d= -f2-)"
        local dsn_safe
        dsn_safe="$(echo "$dsn" | sed -E 's|(://[^:/@]+:)[^@]+@|\1****@|')"
        echo -e "${green}数据库：PostgreSQL — ${dsn_safe}${plain}"
    else
        echo -e "${green}数据库：SQLite (/etc/x-ui/x-ui.db)${plain}"
    fi

    local existing_webBasePath=$(echo "$info" | grep -Eo 'webBasePath: .+' | awk '{print $2}')
    local existing_port=$(echo "$info" | grep -Eo 'port: .+' | awk '{print $2}')
    local existing_cert=$(${xui_folder}/x-ui setting -getCert | grep 'cert:' | awk -F': ' '{print $2}' | tr -d '[:space:]')
    local URL_lists=(
        "https://api4.ipify.org"
        "https://ipv4.icanhazip.com"
        "https://v4.api.ipinfo.io/ip"
        "https://ipv4.myexternalip.com/raw"
        "https://4.ident.me"
        "https://check-host.net/ip"
    )
    local server_ip=""
    for ip_address in "${URL_lists[@]}"; do
        local response=$(curl -s -w "\n%{http_code}" --max-time 3 "${ip_address}" 2> /dev/null)
        local http_code=$(echo "$response" | tail -n1)
        local ip_result=$(echo "$response" | sed '$d' | tr -d '[:space:]"')
        if [[ "${http_code}" == "200" && "${ip_result}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            server_ip="${ip_result}"
            break
        fi
    done

    if [[ -z "$server_ip" ]]; then
        echo -e "${yellow}无法从任何提供商自动检测服务器 IP。${plain}"
        # The settings are still worth showing; only the host in the URL is left to the reader.
        prompt_server_ipv4 || server_ip="SERVER_IP"
    fi

    if [[ -n "$existing_cert" ]]; then
        local domain=$(basename "$(dirname "$existing_cert")")
        # The cert folder name is only the certificate's first domain. A
        # multidomain (SAN) certificate may be served under any name it covers,
        # so read the real names from the certificate itself (#5070).
        local cert_sans=""
        if [[ -f "$existing_cert" ]] && command -v openssl > /dev/null 2>&1; then
            cert_sans=$(openssl x509 -in "$existing_cert" -noout -ext subjectAltName 2> /dev/null \
                | grep -Eo 'DNS:[^,[:space:]]+' | cut -d: -f2)
            if [[ -n "$cert_sans" ]] && ! echo "$cert_sans" | grep -qx "$domain"; then
                domain=$(echo "$cert_sans" | head -n1)
            fi
        fi

        if [[ "$domain" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
            echo -e "${green}访问地址：https://${domain}:${existing_port}${existing_webBasePath}${plain}"
        else
            echo -e "${green}访问地址：https://${server_ip}:${existing_port}${existing_webBasePath}${plain}"
        fi
        if [[ -n "$cert_sans" && $(echo "$cert_sans" | wc -l) -gt 1 ]]; then
            echo -e "${yellow}证书还覆盖：${plain} $(echo "$cert_sans" | grep -vx "$domain" | tr '\n' ' ')"
        fi
    else
        echo -e "${red}⚠ 警告：未配置 SSL 证书！${plain}"
        echo -e "${yellow}您可以为 IP 地址申请 Let's Encrypt 证书（有效期约 6 天，自动续期）。${plain}"
        read -rp "现在为 IP 生成 SSL 证书吗？[y/N]：" gen_ssl
        if [[ "$gen_ssl" == "y" || "$gen_ssl" == "Y" ]]; then
            stop 0 > /dev/null 2>&1
            ssl_cert_issue_for_ip
            if [[ $? -eq 0 ]]; then
                echo -e "${green}访问地址：https://${server_ip}:${existing_port}${existing_webBasePath}${plain}"
                # ssl_cert_issue_for_ip already restarts the panel, but ensure it's running
                start 0 > /dev/null 2>&1
            else
                LOGE "IP 证书设置失败。"
                echo -e "${yellow}您可以重试：主菜单选项 20（SSL 证书管理）。${plain}"
                start 0 > /dev/null 2>&1
            fi
        else
            echo -e "${yellow}访问地址：http://${server_ip}:${existing_port}${existing_webBasePath}${plain}"
            echo -e "${yellow}出于安全考虑，请使用主菜单选项 20（SSL 证书管理）配置 SSL 证书${plain}"
        fi
    fi
}

set_port() {
    echo -n "请输入端口号 [1-65535]："
    read -r port
    if [[ -z "${port}" ]]; then
        LOGD "已取消"
        before_show_menu
    else
        local output
        output=$(${xui_folder}/x-ui setting -port "${port}" 2>&1)
        echo "${output}"
        # The panel refuses a port one of its own inbounds listens on.
        if ! grep -Fxq "Port set successfully: ${port}" <<< "${output}"; then
            LOGE "端口未更改。"
            before_show_menu
            return
        fi
        echo -e "端口已设置，请立即重启面板，并使用新端口 ${green}${port}${plain} 访问面板"
        confirm_restart
    fi
}

start() {
    check_status
    if [[ $? == 0 ]]; then
        echo ""
        LOGI "面板正在运行，无需重复启动。如需重启，请选择重启"
    else
        if [[ "${running_in_docker}" == "true" ]]; then
            LOGE "面板进程未在此容器内运行。"
            LOGI "在 Docker 中，面板是容器的主进程。请重启容器以恢复运行："
            LOGI "  docker restart <container_name>"
            if [[ $# == 0 ]]; then
                before_show_menu
            fi
            return 0
        fi
        if [[ $release == "alpine" ]]; then
            rc-service x-ui start
        else
            systemctl start x-ui
        fi
        sleep 2
        check_status
        if [[ $? == 0 ]]; then
            LOGI "x-ui 启动成功"
        else
            LOGE "面板启动失败，可能是因为启动时间超过两秒，请稍后检查日志信息"
        fi
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

stop() {
    check_status
    if [[ $? == 1 ]]; then
        echo ""
        LOGI "面板已停止，无需重复停止！"
    else
        if [[ "${running_in_docker}" == "true" ]]; then
            LOGI "在 Docker 中，面板以容器的主进程运行。"
            LOGI "要停止它，请在宿主机上停止容器："
            LOGI "  docker stop <container_name>"
            if [[ $# == 0 ]]; then
                before_show_menu
            fi
            return 0
        fi
        if [[ $release == "alpine" ]]; then
            rc-service x-ui stop
        else
            systemctl stop x-ui
        fi
        sleep 2
        check_status
        if [[ $? == 1 ]]; then
            LOGI "x-ui 和 xray 已成功停止"
        else
            LOGE "面板停止失败，可能是停止时间超过两秒，请稍后检查日志"
        fi
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

restart() {
    if [[ "${running_in_docker}" == "true" ]]; then
        local signal_failed=0
        if signal_xui HUP; then
            sleep 1
            signal_xui USR1
            LOGI "重启信号已发送至面板和 xray-core。"
        else
            LOGE "未找到运行中的面板进程以发送信号。"
            signal_failed=1
        fi
        sleep 2
        check_status
        if [[ $? == 0 ]]; then
            LOGI "x-ui 和 xray 重启成功"
        else
            LOGE "面板重启失败，请稍后检查日志信息"
        fi
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        # Certificate renewals retry the reload until this reports success.
        return "$signal_failed"
    fi
    if [[ $release == "alpine" ]]; then
        rc-service x-ui restart
    else
        systemctl restart x-ui
    fi
    sleep 2
    check_status
    if [[ $? == 0 ]]; then
        LOGI "x-ui 和 xray 重启成功"
    else
        LOGE "面板重启失败，可能是启动时间超过两秒，请稍后检查日志信息"
    fi
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

restart_xray() {
    if [[ "${running_in_docker}" == "true" ]]; then
        if signal_xui USR1; then
            LOGI "xray-core 重启信号发送成功，请检查日志信息确认 xray 是否重启成功"
        else
            LOGE "未找到运行中的面板进程以发送信号。"
        fi
        sleep 2
        show_xray_status
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    if [[ $release == "alpine" ]]; then
        rc-service x-ui reload
    else
        systemctl reload x-ui
    fi
    LOGI "xray-core 重启信号发送成功，请检查日志信息确认 xray 是否重启成功"
    sleep 2
    show_xray_status
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

status() {
    if [[ "${running_in_docker}" == "true" ]]; then
        show_status
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    if [[ $release == "alpine" ]]; then
        rc-service x-ui status
    else
        systemctl status x-ui -l
    fi
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

enable() {
    if [[ "${running_in_docker}" == "true" ]]; then
        LOGI "自启动由 Docker 重启策略控制。"
        LOGI "容器内没有需要启用的服务。"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    if [[ $release == "alpine" ]]; then
        rc-update add x-ui default
    else
        systemctl enable x-ui
    fi
    if [[ $? == 0 ]]; then
        LOGI "x-ui 设置开机自启成功"
    else
        LOGE "x-ui 设置开机自启失败"
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

disable() {
    if [[ "${running_in_docker}" == "true" ]]; then
        LOGI "自启动由 Docker 重启策略控制。"
        LOGI "请在宿主机上为容器设置 restart: no 以禁用自启。"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 0
    fi
    if [[ $release == "alpine" ]]; then
        rc-update del x-ui
    else
        systemctl disable x-ui
    fi
    if [[ $? == 0 ]]; then
        LOGI "x-ui 取消开机自启成功"
    else
        LOGE "x-ui 取消开机自启失败"
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

show_log() {
    if [[ $release == "alpine" ]]; then
        echo -e "${green}\t1.${plain} 调试日志"
        echo -e "${green}\t0.${plain} 返回主菜单"
        read -rp "请选择：" choice

        case "$choice" in
            0)
                show_menu
                ;;
            1)
                grep -F 'x-ui[' /var/log/messages
                if [[ $# == 0 ]]; then
                    before_show_menu
                fi
                ;;
            *)
                echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
                show_log
                ;;
        esac
    else
        echo -e "${green}\t1.${plain} 调试日志"
        echo -e "${green}\t2.${plain} 清除所有日志"
        echo -e "${green}\t0.${plain} 返回主菜单"
        read -rp "请选择：" choice

        case "$choice" in
            0)
                show_menu
                ;;
            1)
                journalctl -u x-ui -e --no-pager -f -p debug
                if [[ $# == 0 ]]; then
                    before_show_menu
                fi
                ;;
            2)
                sudo journalctl --rotate
                sudo journalctl --vacuum-time=1s
                echo "所有日志已清除。"
                restart
                ;;
            *)
                echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
                show_log
                ;;
        esac
    fi
}

bbr_menu() {
    echo -e "${green}\t1.${plain} 启用 BBR"
    echo -e "${green}\t2.${plain} 禁用 BBR"
    echo -e "${green}\t0.${plain} 返回主菜单"
    read -rp "请选择：" choice
    case "$choice" in
        0)
            show_menu
            ;;
        1)
            enable_bbr
            bbr_menu
            ;;
        2)
            disable_bbr
            bbr_menu
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            bbr_menu
            ;;
    esac
}

disable_bbr() {

    if [[ $(sysctl -n net.ipv4.tcp_congestion_control) != "bbr" ]] || [[ ! $(sysctl -n net.core.default_qdisc) =~ ^(fq|cake)$ ]]; then
        echo -e "${yellow}BBR 当前未启用。${plain}"
        before_show_menu
    fi

    if [ -f "/etc/sysctl.d/99-bbr-x-ui.conf" ]; then
        old_settings=$(head -1 /etc/sysctl.d/99-bbr-x-ui.conf | tr -d '#')
        # sysctl -w already restores the live values, so no `sysctl --system`
        # afterwards — it would re-apply every sysctl file on the host and
        # surface unrelated errors from the distro's own defaults (see issue #5160)
        sysctl -w net.core.default_qdisc="${old_settings%:*}"
        sysctl -w net.ipv4.tcp_congestion_control="${old_settings#*:}"
        rm /etc/sysctl.d/99-bbr-x-ui.conf
    else
        # Replace BBR with CUBIC configurations
        if [ -f "/etc/sysctl.conf" ]; then
            sed -i 's/net.core.default_qdisc=fq/net.core.default_qdisc=pfifo_fast/' /etc/sysctl.conf
            sed -i 's/net.ipv4.tcp_congestion_control=bbr/net.ipv4.tcp_congestion_control=cubic/' /etc/sysctl.conf
            sysctl -p
        fi
    fi

    if [[ $(sysctl -n net.ipv4.tcp_congestion_control) != "bbr" ]]; then
        echo -e "${green}BBR 已成功替换为 CUBIC。${plain}"
    else
        echo -e "${red}替换 BBR 为 CUBIC 失败，请检查系统配置。${plain}"
    fi
}

enable_bbr() {
    if [[ $(sysctl -n net.ipv4.tcp_congestion_control) == "bbr" ]] && [[ $(sysctl -n net.core.default_qdisc) =~ ^(fq|cake)$ ]]; then
        echo -e "${green}BBR 已启用！${plain}"
        before_show_menu
    fi

    # Enable BBR
    if [ -d "/etc/sysctl.d/" ]; then
        {
            echo "#$(sysctl -n net.core.default_qdisc):$(sysctl -n net.ipv4.tcp_congestion_control)"
            echo "net.core.default_qdisc = fq"
            echo "net.ipv4.tcp_congestion_control = bbr"
        } > "/etc/sysctl.d/99-bbr-x-ui.conf"
        if [ -f "/etc/sysctl.conf" ]; then
            # Backup old settings from sysctl.conf, if any
            sed -i 's/^net.core.default_qdisc/# &/' /etc/sysctl.conf
            sed -i 's/^net.ipv4.tcp_congestion_control/# &/' /etc/sysctl.conf
        fi
        # Apply only our config file; `sysctl --system` would re-apply every
        # sysctl file on the host and surface unrelated errors from the distro's
        # own defaults (see issue #5160)
        sysctl -p /etc/sysctl.d/99-bbr-x-ui.conf
    else
        sed -i '/net.core.default_qdisc/d' /etc/sysctl.conf
        sed -i '/net.ipv4.tcp_congestion_control/d' /etc/sysctl.conf
        echo "net.core.default_qdisc=fq" | tee -a /etc/sysctl.conf
        echo "net.ipv4.tcp_congestion_control=bbr" | tee -a /etc/sysctl.conf
        sysctl -p
    fi

    # Verify that BBR is enabled
    if [[ $(sysctl -n net.ipv4.tcp_congestion_control) == "bbr" ]]; then
        echo -e "${green}BBR 已成功启用。${plain}"
    else
        echo -e "${red}启用 BBR 失败，请检查系统配置。${plain}"
    fi
}

update_shell() {
    if replace_xui_script "$(installed_script_url)" "true"; then
        LOGI "升级脚本成功，请重新运行脚本"
        before_show_menu
    else
        echo ""
        LOGE "下载脚本失败，请检查机器是否能连接 Github"
        before_show_menu
    fi
}

xui_pid() {
    ps -ef 2> /dev/null | grep -F "${xui_folder}/x-ui" | grep -v grep | awk 'NR==1 {print $1}'
}

signal_xui() {
    local sig="$1" pid
    pid="$(xui_pid)"
    if [[ -z "${pid}" ]]; then
        return 1
    fi
    kill -"${sig}" "${pid}" 2> /dev/null
}

# 0: running, 1: not running, 2: not installed
check_status() {
    if [[ "${running_in_docker}" == "true" ]]; then
        if [[ ! -x "${xui_folder}/x-ui" ]]; then
            return 2
        fi
        if [[ -n "$(xui_pid)" ]]; then
            return 0
        else
            return 1
        fi
    fi
    if [[ $release == "alpine" ]]; then
        if [[ ! -f /etc/init.d/x-ui ]]; then
            return 2
        fi
        if [[ $(rc-service x-ui status | grep -F 'status: started' -c) == 1 ]]; then
            return 0
        else
            return 1
        fi
    else
        if [[ ! -f ${xui_service}/x-ui.service ]]; then
            return 2
        fi
        temp=$(systemctl show --property=SubState x-ui)
        temp=${temp#SubState=}
        if [[ "${temp}" == "running" ]]; then
            return 0
        else
            return 1
        fi
    fi
}

check_enabled() {
    if [[ $release == "alpine" ]]; then
        if [[ $(rc-update show | grep -F 'x-ui' | grep default -c) == 1 ]]; then
            return 0
        else
            return 1
        fi
    else
        temp=$(systemctl is-enabled x-ui)
        if [[ "${temp}" == "enabled" ]]; then
            return 0
        else
            return 1
        fi
    fi
}

check_uninstall() {
    check_status
    if [[ $? != 2 ]]; then
        echo ""
        LOGE "面板已安装，请勿重复安装"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 1
    else
        return 0
    fi
}

check_install() {
    check_status
    if [[ $? == 2 ]]; then
        echo ""
        LOGE "请先安装面板"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 1
    else
        return 0
    fi
}

show_status() {
    check_status
    case $? in
        0)
            echo -e "面板状态：${green}运行中${plain}"
            show_enable_status
            ;;
        1)
            echo -e "面板状态：${yellow}未运行${plain}"
            show_enable_status
            ;;
        2)
            echo -e "面板状态：${red}未安装${plain}"
            ;;
    esac
    show_xray_status
    show_mtproto_status
}

show_enable_status() {
    if [[ "${running_in_docker}" == "true" ]]; then
        echo -e "开机自启：${green}由 Docker 管理${plain}"
        return
    fi
    check_enabled
    if [[ $? == 0 ]]; then
        echo -e "开机自启：${green}是${plain}"
    else
        echo -e "开机自启：${red}否${plain}"
    fi
}

check_xray_status() {
    count=$(ps -ef | grep "xray-linux" | grep -v "grep" | wc -l)
    if [[ count -ne 0 ]]; then
        return 0
    else
        return 1
    fi
}

show_xray_status() {
    check_xray_status
    if [[ $? == 0 ]]; then
        echo -e "xray 状态：${green}运行中${plain}"
    else
        echo -e "xray 状态：${red}未运行${plain}"
    fi
}

# show_mtproto_status reports each mtproto inbound's mtg sidecar (one process per
# inbound, run outside xray). Silent when no mtproto inbound is configured.
show_mtproto_status() {
    local cfg_dir="${xui_folder}/bin/mtproto"
    local cfgs=()
    if [[ -d "${cfg_dir}" ]]; then
        for f in "${cfg_dir}"/mtg-*.toml; do
            [[ -e "$f" ]] && cfgs+=("$f")
        done
    fi
    [[ ${#cfgs[@]} -eq 0 ]] && return

    local running
    running=$(ps -ef | grep "mtg-linux" | grep -v "grep" | grep -oE 'mtg-[0-9]+\.toml')
    for f in "${cfgs[@]}"; do
        local name id bind
        name=$(basename "$f")
        id=$(echo "${name}" | sed -E 's/mtg-([0-9]+)\.toml/\1/')
        bind=$(grep -E '^[[:space:]]*bind-to' "$f" | head -1 | cut -d'"' -f2)
        if echo "${running}" | grep -qx "${name}"; then
            echo -e "mtproto 入站 ${id} (${bind})：${green}运行中${plain}"
        else
            echo -e "mtproto 入站 ${id} (${bind})：${red}未运行${plain}"
        fi
    done
}

firewall_menu() {
    echo -e "${green}\t1.${plain} ${green}安装${plain}防火墙"
    echo -e "${green}\t2.${plain} 端口列表 [带编号]"
    echo -e "${green}\t3.${plain} ${green}开放${plain}端口"
    echo -e "${green}\t4.${plain} ${red}删除${plain}列表中的端口"
    echo -e "${green}\t5.${plain} ${green}启用${plain}防火墙"
    echo -e "${green}\t6.${plain} ${red}禁用${plain}防火墙"
    echo -e "${green}\t7.${plain} 防火墙状态"
    echo -e "${green}\t8.${plain} 允许/屏蔽 Ping (ICMP)"
    echo -e "${green}\t0.${plain} 返回主菜单"
    read -rp "请选择：" choice
    case "$choice" in
        0)
            show_menu
            ;;
        1)
            install_firewall
            firewall_menu
            ;;
        2)
            ufw status numbered
            firewall_menu
            ;;
        3)
            open_ports
            firewall_menu
            ;;
        4)
            delete_ports
            firewall_menu
            ;;
        5)
            ufw enable
            firewall_menu
            ;;
        6)
            ufw disable
            firewall_menu
            ;;
        7)
            ufw status verbose
            firewall_menu
            ;;
        8)
            toggle_ping
            firewall_menu
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            firewall_menu
            ;;
    esac
}

install_firewall() {
    if ! command -v ufw &> /dev/null; then
        echo "未安装 ufw 防火墙，正在安装..."
        apt-get update
        apt-get install -y ufw
    else
        echo "ufw 防火墙已安装"
    fi

    # Check if the firewall is inactive
    if ufw status | grep -q "Status: active"; then
        echo "防火墙已处于激活状态"
    else
        echo "正在激活防火墙..."
        # Open the necessary ports
        ufw allow ssh
        ufw allow http
        ufw allow https
        ufw allow 2053/tcp #webPort
        ufw allow 2096/tcp #subport

        # Enable the firewall
        ufw --force enable
    fi
}

open_ports() {
    # Prompt the user to enter the ports they want to open
    read -rp "请输入要开放的端口（例如 80,443,2053 或范围 400-500）：" ports

    # Check if the input is valid
    if ! [[ $ports =~ ^([0-9]+|[0-9]+-[0-9]+)(,([0-9]+|[0-9]+-[0-9]+))*$ ]]; then
        echo "错误：输入无效，请输入以逗号分隔的端口列表或端口范围（例如 80,443,2053 或 400-500）。" >&2
        exit 1
    fi

    # Open the specified ports using ufw
    IFS=',' read -ra PORT_LIST <<< "$ports"
    for port in "${PORT_LIST[@]}"; do
        if [[ $port == *-* ]]; then
            # Split the range into start and end ports
            start_port=$(echo $port | cut -d'-' -f1)
            end_port=$(echo $port | cut -d'-' -f2)
            # Open the port range
            ufw allow $start_port:$end_port/tcp
            ufw allow $start_port:$end_port/udp
        else
            # Open the single port
            ufw allow "$port"
        fi
    done

    # Confirm that the ports are opened
    echo "已开放指定端口："
    for port in "${PORT_LIST[@]}"; do
        if [[ $port == *-* ]]; then
            start_port=$(echo $port | cut -d'-' -f1)
            end_port=$(echo $port | cut -d'-' -f2)
            # Check if the port range has been successfully opened
            (ufw status | grep -q "$start_port:$end_port") && echo "$start_port-$end_port"
        else
            # Check if the individual port has been successfully opened
            (ufw status | grep -q "$port") && echo "$port"
        fi
    done
}

delete_ports() {
    # Display current rules with numbers
    echo "当前 UFW 规则："
    ufw status numbered

    # Ask the user how they want to delete rules
    echo "请选择删除规则的方式："
    echo "1）规则编号"
    echo "2）端口号"
    read -rp "请输入您的选择（1 或 2）：" choice

    if [[ $choice -eq 1 ]]; then
        # Deleting by rule numbers
        read -rp "请输入要删除的规则编号（1、2 等）：" rule_numbers

        # Validate the input
        if ! [[ $rule_numbers =~ ^([0-9]+)(,[0-9]+)*$ ]]; then
            echo "错误：输入无效，请输入以逗号分隔的规则编号列表。" >&2
            exit 1
        fi

        # Split numbers into an array
        IFS=',' read -ra RULE_NUMBERS <<< "$rule_numbers"
        for rule_number in "${RULE_NUMBERS[@]}"; do
            # Delete the rule by number
            ufw delete "$rule_number" || echo "删除规则编号 $rule_number 失败"
        done

        echo "选定的规则已被删除。"

    elif [[ $choice -eq 2 ]]; then
        # Deleting by ports
        read -rp "请输入要删除的端口（例如 80,443,2053 或范围 400-500）：" ports

        # Validate the input
        if ! [[ $ports =~ ^([0-9]+|[0-9]+-[0-9]+)(,([0-9]+|[0-9]+-[0-9]+))*$ ]]; then
            echo "错误：输入无效，请输入以逗号分隔的端口列表或端口范围（例如 80,443,2053 或 400-500）。" >&2
            exit 1
        fi

        # Split ports into an array
        IFS=',' read -ra PORT_LIST <<< "$ports"
        for port in "${PORT_LIST[@]}"; do
            if [[ $port == *-* ]]; then
                # Split the port range
                start_port=$(echo $port | cut -d'-' -f1)
                end_port=$(echo $port | cut -d'-' -f2)
                # Delete the port range
                ufw delete allow $start_port:$end_port/tcp
                ufw delete allow $start_port:$end_port/udp
            else
                # Delete a single port
                ufw delete allow "$port"
            fi
        done

        # Confirmation of deletion
        echo "已删除指定的端口："
        for port in "${PORT_LIST[@]}"; do
            if [[ $port == *-* ]]; then
                start_port=$(echo $port | cut -d'-' -f1)
                end_port=$(echo $port | cut -d'-' -f2)
                # Check if the port range has been deleted
                (ufw status | grep -q "$start_port:$end_port") || echo "$start_port-$end_port"
            else
                # Check if the individual port has been deleted
                (ufw status | grep -q "$port") || echo "$port"
            fi
        done
    else
        echo "${red}错误：${plain}选择无效，请输入 1 或 2。" >&2
        exit 1
    fi
}

# ufw has no command for ping: the echo-request rules in its before.rules
# files accept it, so toggling ping flips their target between ACCEPT and DROP.
ufw_ping_rule() {
    case "$1" in
        before.rules) echo "-A ufw-before-input -p icmp --icmp-type echo-request -j" ;;
        before6.rules) echo "-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j" ;;
    esac
}

# Prints ACCEPT or DROP for the echo-request rule in the given rules file.
ufw_ping_target() {
    local rule
    rule=$(ufw_ping_rule "$1")
    grep -E "^${rule} (ACCEPT|DROP)[[:space:]]*$" "${ufw_rules_folder}/$1" 2>/dev/null | head -n 1 | awk '{print $NF}'
}

toggle_ping() {
    if ! command -v ufw &>/dev/null || [[ ! -f "${ufw_rules_folder}/before.rules" ]]; then
        LOGE "未安装 ufw。请先安装防火墙（选项 1）。"
        return 1
    fi
    local current
    current=$(ufw_ping_target before.rules)
    if [[ -z "${current}" ]]; then
        LOGE "在 ${ufw_rules_folder}/before.rules 中未找到 echo-request 规则，已保持不变。"
        return 1
    fi

    local target
    if [[ "${current}" == "ACCEPT" ]]; then
        echo "服务器当前会响应 Ping。"
        confirm "在 IPv4 和 IPv6 上屏蔽 Ping（ICMP echo 请求）吗？" "n" || return 0
        target="DROP"
    else
        echo "服务器当前会忽略 Ping。"
        confirm "在 IPv4 和 IPv6 上允许 Ping（ICMP echo 请求）吗？" "n" || return 0
        target="ACCEPT"
    fi

    local file rule failed=0
    for file in before.rules before6.rules; do
        [[ -f "${ufw_rules_folder}/${file}" ]] || continue
        rule=$(ufw_ping_rule "${file}")
        # -i.bak, not a bare -i: BSD sed takes the argument after -i as the backup suffix.
        sed -E -i.bak "s/^(${rule}) (ACCEPT|DROP)([[:space:]]*)$/\1 ${target}\3/" "${ufw_rules_folder}/${file}"
        rm -f "${ufw_rules_folder}/${file}.bak"
        if [[ "$(ufw_ping_target "${file}")" != "${target}" ]]; then
            LOGE "无法更新 ${ufw_rules_folder}/${file} 中的 echo-request 规则。"
            failed=1
        fi
    done

    # ufw translates its status line, so read it in the C locale.
    if grep -q "Status: active" <<<"$(LC_ALL=C ufw status)"; then
        if ! ufw reload; then
            LOGE "ufw 重新加载失败。规则文件已更新，但运行中的防火墙仍在使用旧规则。"
            return 1
        fi
    else
        echo "防火墙未启用，该更改将在启用后生效。"
    fi
    [[ ${failed} == 0 ]] || return 1
    if [[ "${target}" == "DROP" ]]; then
        LOGI "Ping 现已被屏蔽。"
    else
        LOGI "Ping 现已允许。"
    fi
}

update_all_geofiles() {
    local failed=0
    update_geofiles "main" || failed=1
    update_geofiles "IR" || failed=1
    update_geofiles "RU" || failed=1
    return $failed
}

update_geofiles() {
    case "${1}" in
        "main")
            dat_files=(geoip geosite)
            dat_source="Loyalsoldier/v2ray-rules-dat"
            ;;
        "IR")
            dat_files=(geoip_IR geosite_IR)
            dat_source="FDeghy/Iran-v2ray-rules"
            ;;
        "RU")
            dat_files=(geoip_RU geosite_RU)
            dat_source="runetfreedom/russia-v2ray-rules-dat"
            ;;
        *)
            echo -e "${red}update_geofiles：未知数据集 '${1}'${plain}"
            return 1
            ;;
    esac
    local failed=0 http_code
    for dat in "${dat_files[@]}"; do
        # Remove suffix for remote filename (e.g., geoip_IR -> geoip)
        remote_file="${dat%%_*}"
        local dest="${xui_folder}/bin/${dat}.dat"
        local temp_file="${dest}.tmp.$$"
        rm -f "$temp_file"
        # -z (against the live file, not the temp file) skips the download
        # (server answers 304) when the local copy is already current.
        http_code=$(curl -sSfLRo "$temp_file" -z "$dest" -w '%{http_code}' \
            https://github.com/${dat_source}/releases/latest/download/${remote_file}.dat)
        if [[ $? -ne 0 ]]; then
            echo -e "${red}${dat}.dat：下载失败${plain}"
            rm -f "$temp_file"
            failed=1
        elif [[ "$http_code" == "304" ]]; then
            echo -e "${dat}.dat：已是最新"
            rm -f "$temp_file"
        elif [[ ! -s "$temp_file" ]]; then
            echo -e "${red}${dat}.dat：下载的文件为空${plain}"
            rm -f "$temp_file"
            failed=1
        else
            mv -f "$temp_file" "$dest"
            if [[ $? -ne 0 ]]; then
                echo -e "${red}${dat}.dat：安装失败${plain}"
                rm -f "$temp_file"
                failed=1
            else
                echo -e "${green}${dat}.dat：已更新${plain}"
                geo_updated=1
            fi
        fi
    done
    return $failed
}

run_geo_update() {
    local name="$1"
    shift
    geo_updated=0
    "$@"
    if [[ $? -ne 0 ]]; then
        echo -e "${red}部分 ${name} 无法更新，请查看上面的错误。${plain}"
    elif [[ $geo_updated -eq 1 ]]; then
        echo -e "${green}${name} 已更新成功！${plain}"
        restart
    else
        echo -e "${green}${name} 已是最新，无需重启。${plain}"
    fi
}

update_geo() {
    echo -e "${green}\t1.${plain} Loyalsoldier (geoip.dat, geosite.dat)"
    echo -e "${green}\t2.${plain} FDeghy (geoip_IR.dat, geosite_IR.dat)"
    echo -e "${green}\t3.${plain} runetfreedom (geoip_RU.dat, geosite_RU.dat)"
    echo -e "${green}\t4.${plain} 全部"
    echo -e "${green}\t0.${plain} 返回主菜单"
    read -rp "请选择：" choice

    case "$choice" in
        0)
            show_menu
            ;;
        1)
            run_geo_update "Loyalsoldier 数据集" update_geofiles "main"
            ;;
        2)
            run_geo_update "FDeghy 数据集" update_geofiles "IR"
            ;;
        3)
            run_geo_update "runetfreedom 数据集" update_geofiles "RU"
            ;;
        4)
            run_geo_update "geo 文件" update_all_geofiles
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            update_geo
            ;;
    esac

    before_show_menu
}

install_acme() {
    # Check if acme.sh is already installed
    if command -v ~/.acme.sh/acme.sh &> /dev/null; then
        LOGI "acme.sh 已经安装。"
        return 0
    fi

    LOGI "正在安装 acme.sh..."
    cd ~ || return 1 # Ensure you can change to the home directory

    curl -s https://get.acme.sh | sh
    if [ $? -ne 0 ]; then
        LOGE "acme.sh 安装失败。"
        return 1
    else
        LOGI "acme.sh 安装成功。"
    fi

    return 0
}

ssl_cert_issue_main() {
    echo -e "${green}\t1.${plain} 获取 SSL 证书（域名）"
    echo -e "${green}\t2.${plain} 吊销并删除"
    echo -e "${green}\t3.${plain} 强制续期"
    echo -e "${green}\t4.${plain} 显示现有域名"
    echo -e "${green}\t5.${plain} 为面板设置证书路径"
    echo -e "${green}\t6.${plain} 为 IP 地址获取 SSL 证书（6 天证书，自动续期）"
    echo -e "${green}\t0.${plain} 返回主菜单"

    read -rp "请选择：" choice
    case "$choice" in
        0)
            show_menu
            ;;
        1)
            ssl_cert_issue
            ssl_cert_issue_main
            ;;
        2)
            local domains=$(find /root/cert/ -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2> /dev/null)
            if [ -z "$domains" ]; then
                echo "未找到可吊销的证书。"
            else
                echo "现有域名："
                echo "$domains"
                read -rp "请从列表中输入要吊销并删除证书的域名：" domain
                if [[ -n "$domain" ]] && printf '%s\n' "$domains" | grep -Fxq -- "$domain"; then
                    # The IP-cert flow (option 6) stores files under /root/cert/ip, but acme.sh
                    # tracks the cert under the actual IP address(es). Resolve those so renewal
                    # state is torn down too; otherwise the acme.sh cron re-creates the deleted cert.
                    local acme_ids="${domain}"
                    if [[ "${domain}" == "ip" && -f /root/cert/ip/.xui-ip-ssl/current/config ]]; then
                        if ! ip_ssl_revoke_managed /root/cert/ip; then
                            LOGE "无法删除托管的 IP 证书。"
                            return 1
                        fi
                        acme_ids=''
                    elif [[ "${domain}" == "ip" ]]; then
                        acme_ids=$(~/.acme.sh/acme.sh --list 2> /dev/null | awk 'NR>1 {print $1}' | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:')
                    fi
                    for id in ${acme_ids}; do
                        [[ -n "${id}" ]] || continue
                        # Best-effort revoke at the CA, then drop acme.sh renewal tracking.
                        ~/.acme.sh/acme.sh --revoke -d "${id}" 2> /dev/null
                        ~/.acme.sh/acme.sh --remove -d "${id}" 2> /dev/null
                        # --remove leaves the cert files on disk, so delete the state dirs (RSA + ECC).
                        rm -rf -- ~/.acme.sh/"${id}" ~/.acme.sh/"${id}_ecc"
                    done
                    # Delete the local certificate files for this domain.
                    if [[ "${domain}" != "ip" || ! -d /root/cert/ip/.xui-ip-ssl ]]; then
                        rm -rf -- "/root/cert/${domain}"
                    fi
                    LOGI "已吊销并删除域名 ${domain} 的证书"

                    # If the panel currently serves this domain's cert, clear the stored paths
                    # so it stops loading the now-deleted files, then restart.
                    local existing_cert=$(${xui_folder}/x-ui setting -getCert | grep 'cert:' | awk -F': ' '{print $2}' | tr -d '[:space:]')
                    if [[ "${existing_cert}" == "/root/cert/${domain}/"* ]]; then
                        ${xui_folder}/x-ui cert -reset
                        LOGI "已清除引用 ${domain} 的面板证书路径，正在重启面板。"
                        restart
                    fi
                else
                    echo "输入的域名无效。"
                fi
            fi
            ssl_cert_issue_main
            ;;
        3)
            local domains=$(find /root/cert/ -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2> /dev/null)
            if [ -z "$domains" ]; then
                echo "未找到可续期的证书。"
            else
                echo "现有域名："
                echo "$domains"
                read -rp "请从列表中输入要续期 SSL 证书的域名：" domain
                if [[ -n "$domain" ]] && printf '%s\n' "$domains" | grep -Fxq -- "$domain"; then
                    if [[ "$domain" == ip && -f /root/cert/ip/.xui-ip-ssl/current/config ]]; then
                        if ip_ssl_scheduled /root/cert/ip renew-force; then
                            LOGI "IP 证书已续期。"
                        else
                            LOGE "IP 证书续期失败。"
                        fi
                    else
                        ~/.acme.sh/acme.sh --renew -d "${domain}" --force
                        LOGI "已强制续期域名 $domain 的证书"
                    fi
                else
                    echo "输入的域名无效。"
                fi
            fi
            ssl_cert_issue_main
            ;;
        4)
            local domains=$(find /root/cert/ -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2> /dev/null)
            if [ -z "$domains" ]; then
                echo "/root/cert 下未找到证书。"
            else
                echo "现有域名及其路径："
                for domain in $domains; do
                    local cert_path="/root/cert/${domain}/fullchain.pem"
                    local key_path="/root/cert/${domain}/privkey.pem"
                    if [[ -f "${cert_path}" && -f "${key_path}" ]]; then
                        echo -e "域名：${domain}"
                        echo -e "\t证书路径：${cert_path}"
                        echo -e "\t私钥路径：${key_path}"
                    else
                        echo -e "域名：${domain} - 证书或私钥缺失。"
                    fi
                done
            fi
            # The panel's configured certificate may live outside /root/cert
            # (e.g. certbot under /etc/letsencrypt) — show it too (#5070).
            local panel_cert=$(${xui_folder}/x-ui setting -getCert | grep 'cert:' | awk -F': ' '{print $2}' | tr -d '[:space:]')
            if [[ -n "${panel_cert}" && "${panel_cert}" != /root/cert/* ]]; then
                echo -e "面板证书（自定义路径）：${panel_cert}"
                if [[ -f "${panel_cert}" ]] && command -v openssl > /dev/null 2>&1; then
                    local panel_sans=$(openssl x509 -in "${panel_cert}" -noout -ext subjectAltName 2> /dev/null \
                        | grep -Eo 'DNS:[^,[:space:]]+' | cut -d: -f2 | tr '\n' ' ')
                    [[ -n "${panel_sans}" ]] && echo -e "\t覆盖域名：${panel_sans}"
                fi
            fi
            ssl_cert_issue_main
            ;;
        5)
            echo -e "${green}\t1.${plain} 使用 /root/cert 中的证书"
            echo -e "${green}\t2.${plain} 输入自定义证书文件路径（例如 certbot、/etc/letsencrypt/...）"
            read -rp "请选择：" pathChoice
            if [[ "$pathChoice" == "2" ]]; then
                read -rp "证书文件路径（fullchain）：" webCertFile
                read -rp "私钥文件路径：" webKeyFile
                if [[ -f "${webCertFile}" && -f "${webKeyFile}" ]]; then
                    ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
                    echo "面板证书路径已设置："
                    echo "  - 证书文件：$webCertFile"
                    echo "  - 私钥文件：$webKeyFile"
                    restart
                else
                    echo "未找到证书或私钥文件。"
                fi
                ssl_cert_issue_main
                return
            fi
            local domains=$(find /root/cert/ -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2> /dev/null)
            if [ -z "$domains" ]; then
                echo "未找到证书。"
            else
                echo "可用域名："
                echo "$domains"
                read -rp "请选择要设置面板路径的域名：" domain

                if [[ -n "$domain" ]] && printf '%s\n' "$domains" | grep -Fxq -- "$domain"; then
                    local webCertFile="/root/cert/${domain}/fullchain.pem"
                    local webKeyFile="/root/cert/${domain}/privkey.pem"

                    if [[ -f "${webCertFile}" && -f "${webKeyFile}" ]]; then
                        ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
                        echo "已为域名 $domain 设置面板路径"
                        echo "  - 证书文件：$webCertFile"
                        echo "  - 私钥文件：$webKeyFile"
                        # Register the acme.sh install-cert hook so auto-renewal copies the
                        # renewed cert to these paths and reloads the panel. Without it acme.sh
                        # renews but never updates /root/cert, silently serving a stale cert.
                        if command -v ~/.acme.sh/acme.sh &> /dev/null && ~/.acme.sh/acme.sh --list 2> /dev/null | awk '{print $1}' | grep -Fxq "${domain}"; then
                            ~/.acme.sh/acme.sh --installcert --force -d "${domain}" \
                                --key-file "${webKeyFile}" \
                                --fullchain-file "${webCertFile}" \
                                --reloadcmd "x-ui restart" 2>&1 || true
                            echo "已为 ${domain} 注册 acme.sh 自动续期钩子。"
                        fi
                        restart
                    else
                        echo "未找到域名 $domain 的证书或私钥。"
                    fi
                else
                    echo "输入的域名无效。"
                fi
            fi
            ssl_cert_issue_main
            ;;
        6)
            echo -e "${yellow}Let's Encrypt IP 地址 SSL 证书${plain}"
            echo -e "这将使用短期配置文件为您的服务器 IP 获取证书。"
            echo -e "${yellow}证书有效期约 6 天，通过 acme.sh 定时任务自动续期。${plain}"
            echo -e "${yellow}80 端口必须开放且可从互联网访问。${plain}"
            confirm "是否继续？" "y"
            if [[ $? == 0 ]]; then
                ssl_cert_issue_for_ip
            fi
            ssl_cert_issue_main
            ;;

        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            ssl_cert_issue_main
            ;;
    esac
}

# Run by the image's entrypoint. A new container has no crontab, and a certificate that came from
# a server still names a service manager, which the image does not have.
restore_ip_ssl_job() {
    local dir="$1" acme_home="$2" config="$1/.xui-ip-ssl/current/config"
    if [[ -f "$config" ]]; then
        sed -i "s/^managed_reload=.*/managed_reload='x-ui restart'/" "$config" || return 1
    fi
    ip_ssl_refresh_runner "$dir" && ip_ssl_schedule "$dir/.xui-ip-ssl" "$acme_home"
}

ssl_cert_issue_for_ip() {
    local certPath="${1:-/root/cert/ip}"
    LOGI "正在开始为服务器 IP 自动生成 SSL 证书..."
    LOGI "使用 Let's Encrypt 短期配置文件（有效期约 6 天，自动续期）"

    local existing_webBasePath=$(${xui_folder}/x-ui setting -show | grep -Eo 'webBasePath: .+' | awk '{print $2}')
    local existing_port=$(${xui_folder}/x-ui setting -show | grep -Eo 'port: .+' | awk '{print $2}')

    # Get server IP
    local URL_lists=(
        "https://api4.ipify.org"
        "https://ipv4.icanhazip.com"
        "https://v4.api.ipinfo.io/ip"
        "https://ipv4.myexternalip.com/raw"
        "https://4.ident.me"
        "https://check-host.net/ip"
    )
    local server_ip=""
    for ip_address in "${URL_lists[@]}"; do
        local response=$(curl -s -w "\n%{http_code}" --max-time 3 "${ip_address}" 2> /dev/null)
        local http_code=$(echo "$response" | tail -n1)
        local ip_result=$(echo "$response" | sed '$d' | tr -d '[:space:]"')
        if [[ "${http_code}" == "200" ]] && ip_ssl_ipv4 "$ip_result"; then
            server_ip="${ip_result}"
            break
        fi
    done

    if [[ -n "$server_ip" ]]; then
        LOGI "检测到服务器 IP：${server_ip}"
        if ! confirm "${server_ip} 是这台服务器正确的入站公网 IPv4 地址吗？" "y"; then
            server_ip=""
        fi
    else
        LOGI "无法从任何提供商自动检测服务器 IP。"
    fi

    if [[ -z "$server_ip" ]]; then
        prompt_server_ipv4 || return 1
    fi

    LOGI "正在为服务器 IP ${server_ip} 签发证书"

    local ipv6_addr
    ipv6_addr=$(ip_ssl_select_ipv6 1) || return 1

    # check for acme.sh first
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        LOGI "未找到 acme.sh，正在安装..."
        install_acme
        if [ $? -ne 0 ]; then
            LOGE "安装 acme.sh 失败"
            return 1
        fi
    fi

    # install socat
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update > /dev/null 2>&1 && apt-get install socat -y > /dev/null 2>&1
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
            dnf makecache -y > /dev/null 2>&1 && dnf -y install socat > /dev/null 2>&1
            ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then
                yum makecache -y > /dev/null 2>&1 && yum -y install socat > /dev/null 2>&1
            else
                dnf makecache -y > /dev/null 2>&1 && dnf -y install socat > /dev/null 2>&1
            fi
            ;;
        arch | manjaro | parch)
            pacman -Sy --noconfirm socat > /dev/null 2>&1
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper refresh > /dev/null 2>&1 && zypper -q install -y socat > /dev/null 2>&1
            ;;
        alpine)
            apk add socat curl openssl flock dcron > /dev/null 2>&1
            ;;
        *)
            LOGW "自动安装 socat 不支持当前操作系统"
            ;;
    esac


    # Choose port for HTTP-01 listener (default 80, allow override)
    local WebPort=""
    read -rp "ACME HTTP-01 监听端口（默认 80）：" WebPort
    WebPort="${WebPort:-80}"
    if ! [[ "${WebPort}" =~ ^[0-9]+$ ]] || ((WebPort < 1 || WebPort > 65535)); then
        LOGE "提供的端口无效，回退到 80 端口。"
        WebPort=80
    fi

    while true; do
        if is_port_in_use "${WebPort}"; then
            LOGI "端口 ${WebPort} 当前正在使用中。"

            local alt_port=""
            read -rp "请为 acme.sh 独立监听输入另一个端口（留空则中止）：" alt_port
            alt_port="${alt_port// /}"
            if [[ -z "${alt_port}" ]]; then
                LOGE "端口 ${WebPort} 繁忙，无法继续签发。"
                return 1
            fi
            if ! [[ "${alt_port}" =~ ^[0-9]+$ ]] || ((alt_port < 1 || alt_port > 65535)); then
                LOGE "提供的端口无效。"
                return 1
            fi
            WebPort="${alt_port}"
            continue
        else
            LOGI "端口 ${WebPort} 空闲，可用于独立验证。"
            break
        fi
    done

    LOGI "将使用端口 ${WebPort} 为 IP ${server_ip} 签发证书"
    if [[ "${WebPort}" -ne 80 ]]; then
        LOGI "提醒：Let's Encrypt 仍会访问 80 端口；请将外部 80 端口转发到 ${WebPort} 以完成验证。"
    fi

    # Reload command - restarts panel after renewal
    local reloadCmd="systemctl restart x-ui 2>/dev/null || rc-service x-ui restart 2>/dev/null"
    if [[ "${XUI_IN_DOCKER:-}" == "true" ]]; then
        reloadCmd="x-ui restart"
    fi

    ip_ssl_enable_openrc_cron "$release" || return 1
    if ! ip_ssl_issue_and_install "$HOME/.acme.sh/acme.sh" "$server_ip" "$ipv6_addr" "$WebPort" "$certPath" "$reloadCmd"; then
        return 1
    fi
    LOGI "证书文件安装并验证成功"
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade > /dev/null 2>&1

    # Prompt user to set panel paths after successful certificate installation
    local webCertFile="${certPath}/fullchain.pem"
    local webKeyFile="${certPath}/privkey.pem"

    read -rp "是否将此证书设置为面板证书？(y/n)：" setPanel
    if [[ "$setPanel" == "y" || "$setPanel" == "Y" ]]; then
        if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
            ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
            LOGI "已为 IP $server_ip 设置面板路径"
            LOGI "  - 证书文件：$webCertFile"
            LOGI "  - 私钥文件：$webKeyFile"
            LOGI "  - 有效期：约 6 天（通过 x-ui IP 证书任务自动续期）"
            echo -e "${green}访问地址：https://${server_ip}:${existing_port}${existing_webBasePath}${plain}"
            if [[ -n "$ipv6_addr" ]]; then
                echo -e "${green}IPv6 访问地址：https://[${ipv6_addr}]:${existing_port}${existing_webBasePath}${plain}"
            fi
            LOGI "面板将重启以应用 SSL 证书："
            restart
        else
            LOGE "错误：未找到 IP $server_ip 的证书或私钥文件。"
            return 1
        fi
    else
        LOGI "跳过面板路径设置。"
    fi

    return 0
}

ssl_cert_issue() {
    local existing_webBasePath=$(${xui_folder}/x-ui setting -show | grep -Eo 'webBasePath: .+' | awk '{print $2}')
    local existing_port=$(${xui_folder}/x-ui setting -show | grep -Eo 'port: .+' | awk '{print $2}')
    # check for acme.sh first
    if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
        echo "未找到 acme.sh，我们将进行安装"
        install_acme
        if [ $? -ne 0 ]; then
            LOGE "安装 acme 失败，请检查日志"
            exit 1
        fi
    fi

    # install socat
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update > /dev/null 2>&1 && apt-get install socat -y > /dev/null 2>&1
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
            dnf makecache -y > /dev/null 2>&1 && dnf -y install socat > /dev/null 2>&1
            ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then
                yum makecache -y > /dev/null 2>&1 && yum -y install socat > /dev/null 2>&1
            else
                dnf makecache -y > /dev/null 2>&1 && dnf -y install socat > /dev/null 2>&1
            fi
            ;;
        arch | manjaro | parch)
            pacman -Sy --noconfirm socat > /dev/null 2>&1
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper refresh > /dev/null 2>&1 && zypper -q install -y socat > /dev/null 2>&1
            ;;
        alpine)
            apk add socat curl openssl > /dev/null 2>&1
            ;;
        *)
            LOGW "自动安装 socat 不支持当前操作系统"
            ;;
    esac
    if [ $? -ne 0 ]; then
        LOGE "安装 socat 失败，请检查日志"
        exit 1
    else
        LOGI "安装 socat 成功..."
    fi

    # get the domain here, and we need to verify it
    local domain=""
    while true; do
        read -rp "请输入您的域名：" domain
        domain="${domain// /}" # Trim whitespace

        if [[ -z "$domain" ]]; then
            LOGE "域名不能为空，请重试。"
            continue
        fi

        if ! is_domain "$domain"; then
            LOGE "域名格式无效：${domain}，请输入有效的域名。"
            continue
        fi

        break
    done
    LOGD "您的域名是：${domain}，正在检查..."
    SSL_ISSUED_DOMAIN="${domain}"

    # detect existing certificate and reuse it only if its files are actually
    # present and non-empty. acme.sh stores ECC certs under ${domain}_ecc and RSA
    # certs under ${domain}; a failed issuance can leave a domain entry in --list
    # with no usable cert files, which must not be reused (it produces a 0-byte
    # fullchain.pem). Broken partial state is cleaned up so issuance can proceed.
    local cert_exists=0
    if ~/.acme.sh/acme.sh --list 2> /dev/null | awk '{print $1}' | grep -Fxq "${domain}"; then
        local acmeCertDir=""
        if [[ -s ~/.acme.sh/${domain}_ecc/fullchain.cer && -s ~/.acme.sh/${domain}_ecc/${domain}.key ]]; then
            acmeCertDir=~/.acme.sh/${domain}_ecc
        elif [[ -s ~/.acme.sh/${domain}/fullchain.cer && -s ~/.acme.sh/${domain}/${domain}.key ]]; then
            acmeCertDir=~/.acme.sh/${domain}
        fi
        if [[ -n "${acmeCertDir}" ]]; then
            cert_exists=1
            local certInfo=$(~/.acme.sh/acme.sh --list 2> /dev/null | grep -F "${domain}")
            LOGI "找到 ${domain} 的现有证书，将重复使用它。"
            [[ -n "${certInfo}" ]] && LOGI "${certInfo}"
        else
            LOGW "发现 ${domain} 的 acme.sh 状态不完整（没有有效的证书文件）；正在清理并重新签发。"
            rm -rf ~/.acme.sh/${domain} ~/.acme.sh/${domain}_ecc
        fi
    fi
    if [[ ${cert_exists} -eq 0 ]]; then
        LOGI "您的域名现在可以开始签发证书了..."
    fi

    # create a directory for the certificate
    certPath="/root/cert/${domain}"
    if [ ! -d "$certPath" ]; then
        mkdir -p "$certPath"
    else
        rm -rf "$certPath"
        mkdir -p "$certPath"
    fi

    # get the port number for the standalone server
    local WebPort=80
    read -rp "请选择要使用的端口（默认 80）：" WebPort
    if [[ -z ${WebPort} ]]; then
        WebPort=80
    elif [[ ! ${WebPort} =~ ^[1-9][0-9]*$ || ${WebPort} -gt 65535 ]]; then
        LOGE "输入的 ${WebPort} 无效，将使用默认端口 80。"
        WebPort=80
    fi
    LOGI "将使用端口 ${WebPort} 签发证书，请确保此端口已开放。"

    if [[ ${cert_exists} -eq 0 ]]; then
        # issue the certificate
        ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force
        ~/.acme.sh/acme.sh --issue -d ${domain} $(acme_listen_flag) --standalone --httpport ${WebPort} --force
        if [ $? -ne 0 ]; then
            LOGE "签发证书失败，请检查日志。"
            rm -rf ~/.acme.sh/${domain} ~/.acme.sh/${domain}_ecc
            exit 1
        else
            LOGE "签发证书成功，正在安装证书..."
        fi
    else
        LOGI "使用现有证书，正在安装证书..."
    fi

    reloadCmd="x-ui restart"

    LOGI "ACME 默认 --reloadcmd 是：${yellow}x-ui restart"
    LOGI "此命令将在每次签发和续期证书时运行。"
    read -rp "是否修改 ACME 的 --reloadcmd？(y/n)：" setReloadcmd
    if [[ "$setReloadcmd" == "y" || "$setReloadcmd" == "Y" ]]; then
        echo -e "\n${green}\t1.${plain} 预设：systemctl reload nginx ; x-ui restart"
        echo -e "${green}\t2.${plain} 输入自定义命令"
        echo -e "${green}\t0.${plain} 保留默认 reloadcmd"
        read -rp "请选择：" choice
        case "$choice" in
            1)
                LOGI "reloadcmd 是：systemctl reload nginx ; x-ui restart"
                reloadCmd="systemctl reload nginx ; x-ui restart"
                ;;
            2)
                LOGD "建议将 x-ui restart 放在最后，这样即使其他服务失败也不会报错"
                read -rp "请输入 reloadcmd（例如：systemctl reload nginx ; x-ui restart）：" reloadCmd
                LOGI "您的 reloadcmd 是：${reloadCmd}"
                ;;
            *)
                LOGI "保留默认 reloadcmd"
                ;;
        esac
    fi

    # install the certificate
    local installOutput=""
    installOutput=$(~/.acme.sh/acme.sh --installcert --force -d ${domain} \
        --key-file /root/cert/${domain}/privkey.pem \
        --fullchain-file /root/cert/${domain}/fullchain.pem --reloadcmd "${reloadCmd}" 2>&1)
    local installRc=$?
    echo "${installOutput}"

    local installWroteFiles=0
    if echo "${installOutput}" | grep -q "Installing key to:" && echo "${installOutput}" | grep -q "Installing full chain to:"; then
        installWroteFiles=1
    fi

    if [[ -f "/root/cert/${domain}/privkey.pem" && -f "/root/cert/${domain}/fullchain.pem" && (${installRc} -eq 0 || ${installWroteFiles} -eq 1) ]]; then
        LOGI "安装证书成功，正在启用自动续期..."
    else
        LOGE "安装证书失败，正在退出。"
        if [[ ${cert_exists} -eq 0 ]]; then
            rm -rf ~/.acme.sh/${domain} ~/.acme.sh/${domain}_ecc
        fi
        exit 1
    fi

    # enable auto-renew
    ~/.acme.sh/acme.sh --upgrade --auto-upgrade
    if [ $? -ne 0 ]; then
        LOGE "自动续期失败，证书详情："
        ls -lah cert/*
        chmod 600 $certPath/privkey.pem
        chmod 644 $certPath/fullchain.pem
        exit 1
    else
        LOGI "自动续期成功，证书详情："
        ls -lah cert/*
        chmod 600 $certPath/privkey.pem
        chmod 644 $certPath/fullchain.pem
    fi

    # Prompt user to set panel paths after successful certificate installation
    read -rp "是否将此证书设置为面板证书？(y/n)：" setPanel
    if [[ "$setPanel" == "y" || "$setPanel" == "Y" ]]; then
        local webCertFile="/root/cert/${domain}/fullchain.pem"
        local webKeyFile="/root/cert/${domain}/privkey.pem"

        if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
            ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
            LOGI "已为域名 $domain 设置面板路径"
            LOGI "  - 证书文件：$webCertFile"
            LOGI "  - 私钥文件：$webKeyFile"
            echo -e "${green}访问地址：https://${domain}:${existing_port}${existing_webBasePath}${plain}"
            restart
        else
            LOGE "错误：未找到域名 $domain 的证书或私钥文件。"
        fi
    else
        LOGI "跳过面板路径设置。"
    fi
}

ssl_cert_issue_CF() {
    local existing_webBasePath=$(${xui_folder}/x-ui setting -show | grep -Eo 'webBasePath: .+' | awk '{print $2}')
    local existing_port=$(${xui_folder}/x-ui setting -show | grep -Eo 'port: .+' | awk '{print $2}')
    LOGI "****** 使用说明 ******"
    LOGI "请按以下步骤完成操作："
    LOGI "1. Cloudflare API 令牌（推荐，权限范围 Zone:DNS:Edit）或 Global API Key + 注册邮箱。"
    LOGI "2. 域名。"
    LOGI "3. 证书签发后，系统会提示您将其设置为面板证书（可选）。"
    LOGI "4. 脚本还支持安装后自动续期 SSL 证书。"

    confirm "您确认信息并希望继续吗？[y/n]" "y"

    if [ $? -eq 0 ]; then
        # Check for acme.sh first
        if ! command -v ~/.acme.sh/acme.sh &> /dev/null; then
            echo "未找到 acme.sh，我们将进行安装。"
            install_acme
            if [ $? -ne 0 ]; then
                LOGE "安装 acme 失败，请检查日志。"
                exit 1
            fi
        fi

        CF_Domain=""

        LOGD "请设置域名："
        read -rp "请在此输入域名：" CF_Domain
        LOGD "域名已设置为：${CF_Domain}"

        # Cloudflare API credentials: an API Token (recommended, scoped to a
        # single zone) or the account-wide Global API Key. acme.sh reads
        # CF_Token for tokens, or CF_Key + CF_Email for the Global Key.
        CF_KeyType=""
        read -rp "您使用的是 Cloudflare API Token 还是 Global API Key？(t/g) [默认 t]：" CF_KeyType
        CF_KeyType=${CF_KeyType:-t}

        if [[ "$CF_KeyType" == "g" || "$CF_KeyType" == "G" ]]; then
            CF_GlobalKey=""
            CF_AccountEmail=""
            LOGD "请设置 Global API Key："
            read -rp "请在此输入密钥：" CF_GlobalKey
            LOGD "请设置注册邮箱："
            read -rp "请在此输入邮箱：" CF_AccountEmail
            export CF_Key="${CF_GlobalKey}"
            export CF_Email="${CF_AccountEmail}"
        else
            CF_ApiToken=""
            LOGD "请设置 API 令牌："
            read -rp "请在此输入令牌：" CF_ApiToken
            export CF_Token="${CF_ApiToken}"
        fi

        # Set the default CA to Let's Encrypt
        ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force
        if [ $? -ne 0 ]; then
            LOGE "默认 CA Let's Encrypt 失败，脚本正在退出..."
            exit 1
        fi

        # Issue the certificate using Cloudflare DNS
        ~/.acme.sh/acme.sh --issue --dns dns_cf -d ${CF_Domain} -d *.${CF_Domain} --log --force
        if [ $? -ne 0 ]; then
            LOGE "证书签发失败，脚本正在退出..."
            exit 1
        else
            LOGI "证书签发成功，正在安装..."
        fi

        # Install the certificate
        certPath="/root/cert/${CF_Domain}"
        if [ -d "$certPath" ]; then
            rm -rf ${certPath}
        fi

        mkdir -p ${certPath}
        if [ $? -ne 0 ]; then
            LOGE "创建目录失败：${certPath}"
            exit 1
        fi

        reloadCmd="x-ui restart"

        LOGI "ACME 默认 --reloadcmd 是：${yellow}x-ui restart"
        LOGI "此命令将在每次签发和续期证书时运行。"
        read -rp "是否修改 ACME 的 --reloadcmd？(y/n)：" setReloadcmd
        if [[ "$setReloadcmd" == "y" || "$setReloadcmd" == "Y" ]]; then
            echo -e "\n${green}\t1.${plain} 预设：systemctl reload nginx ; x-ui restart"
            echo -e "${green}\t2.${plain} 输入自定义命令"
            echo -e "${green}\t0.${plain} 保留默认 reloadcmd"
            read -rp "请选择：" choice
            case "$choice" in
                1)
                    LOGI "reloadcmd 是：systemctl reload nginx ; x-ui restart"
                    reloadCmd="systemctl reload nginx ; x-ui restart"
                    ;;
                2)
                    LOGD "建议将 x-ui restart 放在最后，这样即使其他服务失败也不会报错"
                    read -rp "请输入 reloadcmd（例如：systemctl reload nginx ; x-ui restart）：" reloadCmd
                    LOGI "您的 reloadcmd 是：${reloadCmd}"
                    ;;
                *)
                    LOGI "保留默认 reloadcmd"
                    ;;
            esac
        fi
        ~/.acme.sh/acme.sh --installcert --force -d ${CF_Domain} -d *.${CF_Domain} \
            --key-file ${certPath}/privkey.pem \
            --fullchain-file ${certPath}/fullchain.pem --reloadcmd "${reloadCmd}"

        if [ $? -ne 0 ]; then
            LOGE "证书安装失败，脚本正在退出..."
            exit 1
        else
            LOGI "证书安装成功，正在开启自动更新..."
        fi

        # Enable auto-update
        ~/.acme.sh/acme.sh --upgrade --auto-upgrade
        if [ $? -ne 0 ]; then
            LOGE "自动更新设置失败，脚本正在退出..."
            exit 1
        else
            LOGI "证书已安装并开启自动续期。具体信息如下："
            ls -lah ${certPath}/*
            chmod 600 ${certPath}/privkey.pem
            chmod 644 ${certPath}/fullchain.pem
        fi

        # Prompt user to set panel paths after successful certificate installation
        read -rp "是否将此证书设置为面板证书？(y/n)：" setPanel
        if [[ "$setPanel" == "y" || "$setPanel" == "Y" ]]; then
            local webCertFile="${certPath}/fullchain.pem"
            local webKeyFile="${certPath}/privkey.pem"

            if [[ -f "$webCertFile" && -f "$webKeyFile" ]]; then
                ${xui_folder}/x-ui cert -webCert "$webCertFile" -webCertKey "$webKeyFile"
                LOGI "已为域名 $CF_Domain 设置面板路径"
                LOGI "  - 证书文件：$webCertFile"
                LOGI "  - 私钥文件：$webKeyFile"
                echo -e "${green}访问地址：https://${CF_Domain}:${existing_port}${existing_webBasePath}${plain}"
                restart
            else
                LOGE "错误：未找到域名 $CF_Domain 的证书或私钥文件。"
            fi
        else
            LOGI "跳过面板路径设置。"
        fi
    else
        show_menu
    fi
}

run_speedtest() {
    # Check if Speedtest is already installed
    if ! command -v speedtest &> /dev/null; then
        # If not installed, determine installation method
        if command -v snap &> /dev/null; then
            # Use snap to install Speedtest
            echo "正在使用 snap 安装 Speedtest..."
            snap install speedtest
        else
            # Fallback to using package managers
            local pkg_manager=""
            local speedtest_install_script=""

            if command -v dnf &> /dev/null; then
                pkg_manager="dnf"
                speedtest_install_script="https://packagecloud.io/install/repositories/ookla/speedtest-cli/script.rpm.sh"
            elif command -v yum &> /dev/null; then
                pkg_manager="yum"
                speedtest_install_script="https://packagecloud.io/install/repositories/ookla/speedtest-cli/script.rpm.sh"
            elif command -v apt-get &> /dev/null; then
                pkg_manager="apt-get"
                speedtest_install_script="https://packagecloud.io/install/repositories/ookla/speedtest-cli/script.deb.sh"
            elif command -v apt &> /dev/null; then
                pkg_manager="apt"
                speedtest_install_script="https://packagecloud.io/install/repositories/ookla/speedtest-cli/script.deb.sh"
            fi

            if [[ -z $pkg_manager ]]; then
                echo "错误：未找到包管理器，您可能需要手动安装 Speedtest。"
                return 1
            else
                echo "正在使用 $pkg_manager 安装 Speedtest..."
                curl -s $speedtest_install_script | bash
                $pkg_manager install -y speedtest
            fi
        fi
    fi

    speedtest
}

run_librespeed() {
    local nc=$'\033[0m'
    local ls_user="librespeed" # username
    local ls_bin="/usr/local/bin/librespeed-cli" # path to binary file
    local action launch=0

    if [ "$(id -u)" -ne 0 ]; then # block launch as root
        echo -e "${red}请以 root 身份运行（安装与用户管理需要 root 权限）。${nc}"
        return 1
    fi

    echo -e "${yellow}您想做什么？\n1) 使用\n2) 安装/更新\n3) 删除${nc}" # Menu section
    read -rp ": " action 

    case "$action" in #Launch
        1)
            if [ -x "$ls_bin" ]; then
                launch=1
            else
                echo -e "${red}LibreSpeed 未安装！${nc}"
                return 1
            fi
            ;;

        2)
            echo -e "${yellow}正在安装/更新 LibreSpeed...${nc}"
            (
                set -euo pipefail

                for dep in curl jq tar sha256sum install awk; do
                    command -v "$dep" &>/dev/null || { echo -e "${red}缺少依赖：$dep${nc}"; exit 1; }
                done

                # Architecture detection
                local arch
                case "$(uname -m)" in
                    x86_64|amd64)   arch=amd64 ;;
                    aarch64|arm64)  arch=arm64 ;;
                    armv7l|armv8l)  arch=armv7 ;;
                    armv6l)         arch=armv6 ;;
                    i386|i686)      arch=386 ;;
                    *) echo -e "${red}不支持的架构：$(uname -m)${nc}"; exit 1 ;;
                esac

                # tmp is not local: the EXIT trap of an older bash runs without the function's locals.
                local release_json version asset url sums_url expected actual
                local curl_opts=(--proto '=https' --tlsv1.2 -fsSL)
                tmp=$(mktemp -d) || exit 1
                trap 'rm -rf "$tmp"' EXIT

                release_json=$(curl "${curl_opts[@]}" "https://api.github.com/repos/librespeed/speedtest-cli/releases/latest") || exit 1 # official github api
                version=$(jq -r '.tag_name | ltrimstr("v")' <<<"$release_json") || exit 1
                if [[ -z "$version" || "$version" == "null" ]]; then
                    echo -e "${red}LibreSpeed 发版元数据无效${nc}"
                    exit 1
                fi
                asset="librespeed-cli_${version}_linux_${arch}.tar.gz"

                url=$(jq -r --arg n "$asset" '.assets[] | select(.name==$n) | .browser_download_url' <<<"$release_json") || exit 1
                [ -n "$url" ] || { echo -e "${red}未找到名为 $asset 的发版文件${nc}"; exit 1; }

                echo -e "${yellow}正在下载 $asset...${nc}"
                curl "${curl_opts[@]}" -o "$tmp/$asset" "$url" || exit 1

                # checking hashsum, but it'll stil empty for else function 
                sums_url=$(jq -r '[.assets[] | select(.name | test("checksum|sha256";"i"))][0].browser_download_url // empty' <<<"$release_json") || exit 1
                if [ -n "$sums_url" ]; then
                    curl "${curl_opts[@]}" -o "$tmp/checksums" "$sums_url" || exit 1
                    expected=$(awk -v f="$asset" '$2==f || $2=="*" f {print $1}' "$tmp/checksums") || exit 1
                else
                    expected=$(jq -r --arg n "$asset" '.assets[] | select(.name==$n) | .digest // empty' <<<"$release_json") || exit 1
                    expected=${expected#sha256:}
                fi
                [ -n "$expected" ] || { echo -e "${red}无校验和可用，正在中止。${nc}"; exit 1; }

                actual=$(sha256sum "$tmp/$asset" | awk '{print $1}') || exit 1
                if [ "$actual" != "$expected" ]; then
                    echo -e "${red}校验和不匹配！\n 预期：$expected\n 实际：$actual${nc}" #something is wrong with hashsum
                    exit 1
                fi
                echo -e "${green}校验和正确。${nc}" # all good with hashsum

                # Extract only the binary; install root-owned so the service user can't modify it
                tar -xzf "$tmp/$asset" -C "$tmp" librespeed-cli || exit 1
                command install -o root -g root -m 0755 "$tmp/librespeed-cli" "$ls_bin" || exit 1 # very low privilage permissions
                rm -f /usr/bin/librespeed-cli || exit 1
            ) || { echo -e "${red}安装失败。${nc}"; return 1; } 
            launch=1
            ;;

        3)
            rm -f "$ls_bin" /usr/bin/librespeed-cli # Deleting librespeed-cli
            id -u "$ls_user" &>/dev/null && userdel "$ls_user"
            echo -e "${green}LibreSpeed 已删除！${nc}" 
            ;;

        *)
            echo -e "${red}无效选项。${nc}"
            return 1
            ;;
    esac

    if [ "$launch" -eq 1 ]; then
        # Create the locked-down system account
        if ! id -u "$ls_user" &>/dev/null; then
            useradd --system --no-create-home --home-dir /nonexistent \
                    --shell "$(command -v nologin || echo /usr/sbin/nologin)" "$ls_user" \
                || { echo -e "${red}无法创建用户 $ls_user${nc}"; return 1; }
        fi
        echo -e "${green}正在启动 LibreSpeed...${nc}"
        runuser -u "$ls_user" -- env -i HOME=/nonexistent PATH=/usr/bin:/bin "$ls_bin"
    fi
}

ip_validation() {
    ipv6_regex="^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$"
    ipv4_regex="^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]?|0)\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]?|0)$"
}

iplimit_main() {
    echo -e "\n${green}\t1.${plain} 安装 Fail2ban 并配置 IP 限制"
    echo -e "${green}\t2.${plain} 修改封禁时长"
    echo -e "${green}\t3.${plain} 解封所有人"
    echo -e "${green}\t4.${plain} 封禁日志"
    echo -e "${green}\t5.${plain} 封禁 IP 地址"
    echo -e "${green}\t6.${plain} 解封 IP 地址"
    echo -e "${green}\t7.${plain} 实时日志"
    echo -e "${green}\t8.${plain} 服务状态"
    echo -e "${green}\t9.${plain} 重启服务"
    echo -e "${green}\t10.${plain} 卸载 Fail2ban 和 IP 限制"
    echo -e "${green}\t0.${plain} 返回主菜单"
    read -rp "请选择：" choice
    case "$choice" in
        0)
            show_menu
            ;;
        1)
            echo "IP 限制封禁是全局生效的，可能会中断共享中继后的其他客户端。"
            confirm "启用 IP 限制并重启正在运行的面板以应用该选择？" "n"
            if [[ $? == 0 ]]; then
                install_iplimit
            else
                iplimit_main
            fi
            ;;
        2)
            local preference
            if ! preference=$(read_fail2ban_preference) || [[ "$preference" == "false" ]] || ! iplimit_jail_configured; then
                LOGE "请先启用 IP 限制，再修改封禁时长。"
                iplimit_main
                return
            fi
            read -rp "请输入新的封禁时长（分钟）[默认 30]：" NUM
            if [[ $NUM =~ ^[0-9]+$ ]]; then
                create_iplimit_jails "$NUM" && fail2ban-client reload 3x-ipl
            else
                echo -e "${red}${NUM} 不是数字！请重试。${plain}"
            fi
            iplimit_main
            ;;
        3)
            confirm "是否解除 IP 限制隔离区中所有人的封禁？" "y"
            if [[ $? == 0 ]]; then
                fail2ban-client reload --restart --unban 3x-ipl
                truncate -s 0 "${iplimit_banned_log_path}"
                echo -e "${green}所有用户已成功解封。${plain}"
                iplimit_main
            else
                echo -e "${yellow}已取消。${plain}"
            fi
            iplimit_main
            ;;
        4)
            show_banlog
            iplimit_main
            ;;
        5)
            read -rp "请输入要封禁的 IP 地址：" ban_ip
            ip_validation
            if [[ $ban_ip =~ $ipv4_regex || $ban_ip =~ $ipv6_regex ]]; then
                fail2ban-client set 3x-ipl banip "$ban_ip"
                echo -e "${green}IP 地址 ${ban_ip} 已成功封禁。${plain}"
            else
                echo -e "${red}IP 地址格式无效！请重试。${plain}"
            fi
            iplimit_main
            ;;
        6)
            read -rp "请输入要解封的 IP 地址：" unban_ip
            ip_validation
            if [[ $unban_ip =~ $ipv4_regex || $unban_ip =~ $ipv6_regex ]]; then
                fail2ban-client set 3x-ipl unbanip "$unban_ip"
                echo -e "${green}IP 地址 ${unban_ip} 已成功解封。${plain}"
            else
                echo -e "${red}IP 地址格式无效！请重试。${plain}"
            fi
            iplimit_main
            ;;
        7)
            tail -f /var/log/fail2ban.log
            iplimit_main
            ;;
        8)
            service fail2ban status
            iplimit_main
            ;;
        9)
            if [[ $release == "alpine" ]]; then
                rc-service fail2ban restart
            else
                systemctl restart fail2ban
            fi
            iplimit_main
            ;;
        10)
            remove_iplimit
            iplimit_main
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            iplimit_main
            ;;
    esac
}

read_fail2ban_preference() {
    (
        local envfile
        envfile=$(xui_env_file_path)
        if [[ -e "$envfile" ]]; then
            # shellcheck disable=SC1090
            source "$envfile" || return 1
        fi
        if [[ ${XUI_ENABLE_FAIL2BAN+x} ]]; then
            if [[ "$XUI_ENABLE_FAIL2BAN" == "true" ]]; then
                printf 'true\n'
            else
                printf 'false\n'
            fi
        fi
    )
}

persist_fail2ban_preference() {
    local choice="$1" envfile temp
    envfile=$(xui_env_file_path)
    if [[ -L "$envfile" ]]; then
        envfile=$(readlink -f -- "$envfile") || return 1
    fi
    mkdir -p -- "${envfile%/*}" || return 1
    temp=$(mktemp "${envfile}.XXXXXX") || return 1
    if [[ -e "$envfile" ]] && ! {
        cp -p -- "$envfile" "$temp" &&
            awk '!/^[[:space:]]*(export[[:space:]]+)?XUI_ENABLE_FAIL2BAN=/' "$envfile" > "$temp"
    }; then
        rm -f -- "$temp"
        return 1
    fi
    if ! printf 'XUI_ENABLE_FAIL2BAN=%s\n' "$choice" >> "$temp" || ! mv -f -- "$temp" "$envfile"; then
        rm -f -- "$temp"
        return 1
    fi
}

iplimit_jail_configured() {
    [[ -f /etc/fail2ban/jail.d/3x-ipl.conf ]] ||
        grep -Eq '^[[:space:]]*\[3x-ipl\]' /etc/fail2ban/jail.conf /etc/fail2ban/jail.local 2>/dev/null ||
        fail2ban-client status 3x-ipl > /dev/null 2>&1
}

setup_fail2ban_for_lifecycle() {
    local mode="$1" choice
    choice=$(read_fail2ban_preference) || return 1
    if [[ -z "$choice" ]] && iplimit_jail_configured; then
        # Preserve legacy jails, including later overrides to their enabled state.
        ensure_iplimit_ban_tools
        return
    fi
    if [[ -z "$choice" ]]; then
        choice=false
        if [[ "$mode" == "install" && "${NONINTERACTIVE:-1}" == "0" ]]; then
            echo "IP 限制封禁是全局生效的，可能会中断共享中继后的其他客户端。"
            if confirm "安装 Fail2ban 并启用 IP 限制？" "n"; then
                choice=true
            fi
        fi
    fi
    persist_fail2ban_preference "$choice" || return 1
    if [[ "$choice" == "false" ]]; then
        echo "已选择不启用 IP 限制。"
        return 0
    fi
    if command -v fail2ban-client > /dev/null 2>&1 && iplimit_jail_configured; then
        ensure_iplimit_ban_tools || return 1
        fail2ban-client status 3x-ipl > /dev/null 2>&1 || start_iplimit_jail
        return
    fi
    XUI_ENABLE_FAIL2BAN=true setup_fail2ban_iplimit
}

setup_fail2ban_iplimit() {
    if ! command -v fail2ban-client &> /dev/null; then
        echo -e "${green}Fail2ban 未安装，正在安装...${plain}\n"

        # Install fail2ban together with nftables. Recent fail2ban packages
        # default to `banaction = nftables-multiport` in /etc/fail2ban/jail.conf,
        # but the `nftables` package isn't pulled in as a dependency on most
        # minimal server images (Debian 12+, Ubuntu 24+, fresh RHEL-family).
        # Without `nft` in PATH the default sshd jail fails to ban with
        #   stderr: '/bin/sh: 1: nft: not found'
        # even though our own 3x-ipl jail uses iptables. Bundling the binary
        # at install time prevents that confusing log spam for new installs.
        case "${release}" in
            ubuntu)
                apt-get update
                if [[ "${os_version}" -ge 2400 ]]; then
                    apt-get install python3-pip -y
                    python3 -m pip install pyasynchat --break-system-packages
                fi
                if [[ "$os_version" -ge 2200 ]]; then
                    apt-get install -y python3-systemd
                fi
                apt-get install fail2ban nftables -y
                ;;
            debian)
                apt-get update
                if [ "$os_version" -ge 12 ]; then
                    apt-get install -y python3-systemd
                fi
                apt-get install -y fail2ban nftables
                ;;
            armbian)
                apt-get update && apt-get install fail2ban nftables -y
                ;;
            fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
                if [[ "${release}" != "fedora" ]] && ! dnf repolist enabled 2> /dev/null | grep -qiw epel; then
                    dnf install -y epel-release \
                        || dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm" \
                        || echo -e "${yellow}无法启用 EPEL 仓库；在此发行版上 fail2ban 仅可从 EPEL 获取。${plain}"
                fi
                dnf makecache -y && dnf -y install fail2ban nftables
                ;;
            centos)
                if [[ "${VERSION_ID}" =~ ^7 ]]; then
                    yum makecache -y && yum install epel-release -y
                    # On EL7 fail2ban pulls in firewalld, which is enabled on the
                    # next boot and blocks every panel/inbound port. The IP Limit
                    # jail uses raw iptables, so a firewalld that was not there
                    # before is not needed: keep it from starting on reboot.
                    rpm -q firewalld &> /dev/null && had_firewalld=1 || had_firewalld=0
                    yum -y install fail2ban nftables
                    if [[ "${had_firewalld}" == "0" ]] && rpm -q firewalld &> /dev/null; then
                        systemctl disable firewalld 2> /dev/null
                        echo -e "${yellow}firewalld 是由 fail2ban 引入的，已被禁用，以免重启后阻止您的端口。${plain}
"
                    fi
                else
                    dnf makecache -y && dnf -y install fail2ban nftables
                fi
                ;;
            arch | manjaro | parch)
                pacman -Sy --noconfirm fail2ban nftables
                ;;
            alpine)
                apk add fail2ban nftables
                ;;
            *)
                echo -e "${red}不支持的操作系统，请检查脚本并手动安装必要的软件包。${plain}\n"
                return 1
                ;;
        esac

        if ! command -v fail2ban-client &> /dev/null; then
            echo -e "${red}Fail2ban 安装失败。${plain}\n"
            return 1
        fi

        echo -e "${green}Fail2ban 安装成功！${plain}\n"
    else
        echo -e "${yellow}Fail2ban 已安装。${plain}\n"
    fi

    echo -e "${green}正在配置 IP 限制...${plain}\n"

    # make sure there's no conflict for jail files
    iplimit_remove_conflicts || return 1

    # Check if log file exists
    if ! test -f "${iplimit_banned_log_path}"; then
        touch "$iplimit_banned_log_path" || return 1
    fi

    # Check if service log file exists so fail2ban won't return error
    if ! test -f "${iplimit_log_path}"; then
        touch "$iplimit_log_path" || return 1
    fi

    # Create the iplimit jail files
    # we didn't pass the bantime here to use the default value
    create_iplimit_jails || return 1

    start_iplimit_jail || return 1

    echo -e "${green}IP 限制已安装并配置成功！${plain}\n"
    return 0
}

configure_default_sshd_backend() {
    local config_dir="$1" auth_log="$2" jail_file
    local override="$config_dir/jail.d/3x-ipl-backend.conf"
    [[ ( "$release" == "debian" && ${os_version:-0} -ge 12 ) || ( "$release" == "ubuntu" && ${os_version:-0} -ge 2200 ) ]] || return 0
    [[ ! -e "$auth_log" && ! -e "$override" && ! -L "$override" && ! -e "$config_dir/paths-overrides.local" ]] || return 0

    # Repair the distro's stock SSH jail for journal-only hosts.
    awk '
        /^[[:space:]]*\[/ { section = $0 }
        section ~ /\[DEFAULT\]/ && /^[[:space:]]*backend[[:space:]]*=[[:space:]]*auto[[:space:]]*$/ { stock_backend = 1 }
        section ~ /\[sshd\]/ && /^[[:space:]]*backend[[:space:]]*=[[:space:]]*%[(]sshd_backend[)]s[[:space:]]*$/ { stock_ssh = 1 }
        section ~ /\[sshd\]/ && /^[[:space:]]*logpath[[:space:]]*=[[:space:]]*%[(]sshd_log[)]s[[:space:]]*$/ { stock_log = 1 }
        END { exit !(stock_backend && stock_ssh && stock_log) }
    ' "$config_dir/jail.conf" 2>/dev/null || return 0

    for jail_file in "$config_dir/jail.local" "$config_dir/jail.d/"*.conf "$config_dir/jail.d/"*.local; do
        [[ -f "$jail_file" ]] || continue
        if awk '
            /^[[:space:]]*\[/ { section = $0 }
            section ~ /\[(DEFAULT|sshd)\]/ && /^[[:space:]]*(backend|logpath)[[:space:]]*=/ { custom = 1 }
            END { exit !custom }
        ' "$jail_file"; then
            return 0
        fi
    done

    if ! /usr/bin/python3 -c 'from systemd import journal' > /dev/null 2>&1; then
        apt-get install -y python3-systemd || return 1
    fi
    printf '[sshd]\nbackend = systemd\n' > "$override"
}

start_iplimit_jail() {
    if fail2ban-client ping > /dev/null 2>&1; then
        fail2ban-client reload --if-exists 3x-ipl || return 1
    else
        configure_default_sshd_backend /etc/fail2ban /var/log/auth.log || return 1
        if [[ $release == "alpine" ]]; then
            rc-service fail2ban start && rc-update add fail2ban || return 1
        else
            systemctl start fail2ban && systemctl enable fail2ban || return 1
        fi
    fi
    fail2ban-client status 3x-ipl > /dev/null 2>&1
}

apply_iplimit_preference() {
    local choice="$1"
    persist_fail2ban_preference "$choice" || {
        LOGE "无法保存 IP 限制偏好设置。"
        return 1
    }
    export XUI_ENABLE_FAIL2BAN="$choice"
}

install_iplimit() {
    if apply_iplimit_preference true && setup_fail2ban_iplimit; then
        if check_status; then restart 0; fi
    else
        LOGE "IP 限制设置未完成。"
    fi
    before_show_menu
}

iplimit_can_uninstall() {
    local status dump jails
    status=$(LC_ALL=C fail2ban-client status 2>/dev/null) || return 1
    jails=$(sed -nE 's/^.*Jail list:[[:space:]]*//p' <<< "$status")
    [[ "$jails" == "3x-ipl" ]] || return 1
    dump=$(LC_ALL=C fail2ban-client -d 2>/dev/null) || return 1
    jails=$(grep -E "^\[['\"]add['\"]," <<< "$dump")
    # Require a known dump containing only the managed jail before removing the package.
    [[ "$jails" == "['add', '3x-ipl', "* && "$jails" != *$'\n'* ]]
}

remove_iplimit_jail() {
    if fail2ban-client status 3x-ipl > /dev/null 2>&1; then
        fail2ban-client stop 3x-ipl || return 1
    fi
    iplimit_remove_conflicts || return 1
    rm -f -- /etc/fail2ban/filter.d/3x-ipl.conf /etc/fail2ban/action.d/3x-ipl.conf /etc/fail2ban/jail.d/3x-ipl.conf
}

remove_iplimit() {
    echo -e "${green}\t1.${plain} 仅删除 IP 限制配置"
    echo -e "${green}\t2.${plain} 卸载 Fail2ban 和 IP 限制"
    echo -e "${green}\t0.${plain} 返回主菜单"
    local num uninstall_package=false
    read -rp "请选择（运行中的面板将重启以应用更改）：" num
    case "$num" in
        1 | 2)
            if [[ "$num" == "2" ]] && iplimit_can_uninstall; then
                uninstall_package=true
            fi
            if ! apply_iplimit_preference false || ! remove_iplimit_jail; then
                LOGE "IP 限制删除未完成。"
                return 1
            fi
            if [[ "$uninstall_package" == "true" ]]; then
                case "${release}" in
                    ubuntu | debian | armbian) apt-get remove -y fail2ban ;;
                    fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol) dnf remove -y fail2ban ;;
                    centos)
                        if [[ "${VERSION_ID}" =~ ^7 ]]; then yum remove -y fail2ban; else dnf remove -y fail2ban; fi
                        ;;
                    arch | manjaro | parch) pacman -R --noconfirm fail2ban ;;
                    alpine) apk del fail2ban ;;
                    *) false ;;
                esac || LOGE "无法卸载 Fail2ban。"
            elif [[ "$num" == "2" ]]; then
                echo "因存在其他 jail 或无法验证其配置，保留 Fail2ban。"
            fi
            if check_status; then restart 0; fi
            echo -e "${green}IP 限制已删除，今后的更新将尊重此选择。${plain}\n"
            before_show_menu
            ;;
        0)
            show_menu
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            remove_iplimit
            ;;
    esac
}

show_banlog() {
    local system_log="/var/log/fail2ban.log"

    echo -e "${green}正在检查封禁日志...${plain}\n"

    if [[ $release == "alpine" ]]; then
        if [[ $(rc-service fail2ban status | grep -F 'status: started' -c) == 0 ]]; then
            echo -e "${red}Fail2ban 服务未运行！${plain}\n"
            return 1
        fi
    else
        if ! systemctl is-active --quiet fail2ban; then
            echo -e "${red}Fail2ban 服务未运行！${plain}\n"
            return 1
        fi
    fi

    if [[ -f "$system_log" ]]; then
        echo -e "${green}fail2ban.log 中的近期系统封禁活动：${plain}"
        grep "3x-ipl" "$system_log" | grep -E "Ban|Unban" | tail -n 10 || echo -e "${yellow}未找到近期系统封禁活动${plain}"
        echo ""
    fi

    if [[ -f "${iplimit_banned_log_path}" ]]; then
        echo -e "${green}3X-IPL 封禁日志条目：${plain}"
        if [[ -s "${iplimit_banned_log_path}" ]]; then
            grep -v "INIT" "${iplimit_banned_log_path}" | tail -n 10 || echo -e "${yellow}未找到封禁条目${plain}"
        else
            echo -e "${yellow}封禁日志文件为空${plain}"
        fi
    else
        echo -e "${red}未在以下位置找到封禁日志文件：${iplimit_banned_log_path}${plain}"
    fi

    echo -e "\n${green}当前 jail 状态：${plain}"
    fail2ban-client status 3x-ipl || echo -e "${yellow}无法获取 jail 状态${plain}"
}

iplimit_ban_tools_present() {
    command -v iptables > /dev/null 2>&1 && command -v ip6tables > /dev/null 2>&1
}

# The 3x-ipl action bans with iptables and ip6tables, which Debian and Ubuntu do not
# install with fail2ban; without them a ban is listed by fail2ban and never applied.
ensure_iplimit_ban_tools() {
    iplimit_ban_tools_present && return 0
    case "${release}" in
        ubuntu | debian | armbian) apt-get update && apt-get install -y iptables ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol) dnf -y install iptables ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then yum -y install iptables; else dnf -y install iptables; fi
            ;;
        arch | manjaro | parch) pacman -Sy --noconfirm iptables ;;
        alpine) apk add iptables ;;
    esac
    if ! iplimit_ban_tools_present; then
        LOGE "IP Limit 封禁需要 iptables 与 ip6tables，未能安装。"
        return 1
    fi
    # Bans recorded while the tools were missing get their rules when the jail restarts.
    if fail2ban-client status 3x-ipl > /dev/null 2>&1; then
        fail2ban-client restart 3x-ipl > /dev/null || return 1
    fi
}

create_iplimit_jails() {
    # Use default bantime if not passed => 30 minutes
    local bantime="${1:-30}"

    ensure_iplimit_ban_tools || return 1

    cat << EOF > /etc/fail2ban/jail.d/3x-ipl.conf || return 1
[3x-ipl]
enabled=true
backend=auto
filter=3x-ipl
action=3x-ipl
logpath=${iplimit_log_path}
maxretry=1
findtime=32
bantime=${bantime}m
EOF

    cat << EOF > /etc/fail2ban/filter.d/3x-ipl.conf || return 1
[Definition]
datepattern = ^%%Y/%%m/%%d %%H:%%M:%%S
failregex   = \[LIMIT_IP\]\s*Email\s*=\s*<F-USER>.+</F-USER>\s*\|\|\s*Disconnecting OLD IP\s*=\s*<ADDR>\s*\|\|\s*Timestamp\s*=\s*\d+
ignoreregex =
EOF

    # Ports to exempt from the ban so an over-limit proxy client can never lock
    # the administrator out of SSH or the panel. The ban still covers every other
    # TCP and UDP port (including all Xray inbounds, e.g. UDP-based Hysteria2), so
    # IP-limit keeps working for inbounds added later without regenerating these files.
    local ssh_ports
    ssh_ports=$(grep -oP '^[[:space:]]*Port[[:space:]]+\K[0-9]+' /etc/ssh/sshd_config 2>/dev/null | paste -sd, -)
    [[ -z "${ssh_ports}" ]] && ssh_ports="22"
    local panel_port
    panel_port=$(${xui_folder}/x-ui setting -show 2>/dev/null | grep -Eo 'port: .+' | awk '{print $2}')
    local exempt_ports="${ssh_ports}"
    [[ -n "${panel_port}" ]] && exempt_ports="${exempt_ports},${panel_port}"

    cat << EOF > /etc/fail2ban/action.d/3x-ipl.conf || return 1
[INCLUDES]
before = iptables-allports.conf

[Definition]
actionstart = <iptables> -N f2b-<name>
              <iptables> -A f2b-<name> -j <returntype>
              <iptables> -I <chain> -j f2b-<name>

actionstop = <iptables> -D <chain> -j f2b-<name>
             <actionflush>
             <iptables> -X f2b-<name>

actioncheck = <iptables> -n -L <chain> | grep -q 'f2b-<name>[ \t]'

actionban = <iptables> -I f2b-<name> 1 -s <ip> -p tcp -m multiport ! --dports <exemptports> -j <blocktype>
            <iptables> -I f2b-<name> 1 -s <ip> -p udp -m multiport ! --dports <exemptports> -j <blocktype>
            echo "\$(date +"%%Y/%%m/%%d %%H:%%M:%%S")   BAN   [Email] = <F-USER> [IP] = <ip> banned for <bantime> seconds." >> ${iplimit_banned_log_path}

actionunban = <iptables> -D f2b-<name> -s <ip> -p tcp -m multiport ! --dports <exemptports> -j <blocktype>
              <iptables> -D f2b-<name> -s <ip> -p udp -m multiport ! --dports <exemptports> -j <blocktype>
              echo "\$(date +"%%Y/%%m/%%d %%H:%%M:%%S")   UNBAN   [Email] = <F-USER> [IP] = <ip> unbanned." >> ${iplimit_banned_log_path}

[Init]
name = default
chain = INPUT
exemptports = ${exempt_ports}
EOF

    echo -e "${green}IP 限制 jail 文件已创建，封禁时长为 ${bantime} 分钟。${plain}"
}

iplimit_remove_conflicts() {
    local jail_files=(
        /etc/fail2ban/jail.conf
        /etc/fail2ban/jail.local
    )

    local file temp
    for file in "${jail_files[@]}"; do
        [[ -f "$file" ]] && grep -Eq '^[[:space:]]*\[3x-ipl\]' "$file" || continue
        if [[ -L "$file" ]]; then
            file=$(readlink -f -- "$file") || return 1
        fi
        temp=$(mktemp "${file}.XXXXXX") || return 1
        if ! {
            cp -p -- "$file" "$temp" &&
                awk '/^[[:space:]]*\[/ { managed = ($0 ~ /^[[:space:]]*\[3x-ipl\]/) } !managed' "$file" > "$temp" &&
                mv -f -- "$temp" "$file"
        }; then
            rm -f -- "$temp"
            return 1
        fi
    done
}

SSH_port_forwarding() {
    local URL_lists=(
        "https://api4.ipify.org"
        "https://ipv4.icanhazip.com"
        "https://v4.api.ipinfo.io/ip"
        "https://ipv4.myexternalip.com/raw"
        "https://4.ident.me"
        "https://check-host.net/ip"
    )
    local server_ip=""
    for ip_address in "${URL_lists[@]}"; do
        local response=$(curl -s -w "\n%{http_code}" --max-time 3 "${ip_address}" 2> /dev/null)
        local http_code=$(echo "$response" | tail -n1)
        local ip_result=$(echo "$response" | sed '$d' | tr -d '[:space:]"')
        if [[ "${http_code}" == "200" && "${ip_result}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            server_ip="${ip_result}"
            break
        fi
    done

    if [[ -z "$server_ip" ]]; then
        echo -e "${yellow}无法从任何提供商自动检测服务器 IP。${plain}"
        prompt_server_ipv4 || return 1
    fi

    local existing_webBasePath=$(${xui_folder}/x-ui setting -show | grep -Eo 'webBasePath: .+' | awk '{print $2}')
    local existing_port=$(${xui_folder}/x-ui setting -show | grep -Eo 'port: .+' | awk '{print $2}')
    local existing_listenIP=$(${xui_folder}/x-ui setting -getListen | grep -Eo 'listenIP: .+' | awk '{print $2}')
    local existing_cert=$(${xui_folder}/x-ui setting -getCert | grep -Eo 'cert: .+' | awk '{print $2}')
    local existing_key=$(${xui_folder}/x-ui setting -getCert | grep -Eo 'key: .+' | awk '{print $2}')

    local config_listenIP=""
    local listen_choice=""

    if [[ -n "$existing_cert" && -n "$existing_key" ]]; then
        echo -e "${green}面板已通过 SSL 保护。${plain}"
        before_show_menu
    fi
    if [[ -z "$existing_cert" && -z "$existing_key" && (-z "$existing_listenIP" || "$existing_listenIP" == "0.0.0.0") ]]; then
        echo -e "\n${red}警告：未找到证书和私钥！面板不安全。${plain}"
        echo "请获取证书或设置 SSH 端口转发。"
    fi

    if [[ -n "$existing_listenIP" && "$existing_listenIP" != "0.0.0.0" && (-z "$existing_cert" && -z "$existing_key") ]]; then
        echo -e "\n${green}当前 SSH 端口转发配置：${plain}"
        echo -e "标准 SSH 命令："
        echo -e "${yellow}ssh -L 2222:${existing_listenIP}:${existing_port} root@${server_ip}${plain}"
        echo -e "\n如果使用 SSH 密钥："
        echo -e "${yellow}ssh -i <sshkeypath> -L 2222:${existing_listenIP}:${existing_port} root@${server_ip}${plain}"
        echo -e "\n连接后，在以下地址访问面板："
        echo -e "${yellow}http://localhost:2222${existing_webBasePath}${plain}"
    fi

    echo -e "\n请选择："
    echo -e "${green}1.${plain} 设置监听 IP"
    echo -e "${green}2.${plain} 清除监听 IP"
    echo -e "${green}0.${plain} 返回主菜单"
    read -rp "请选择：" num

    case "$num" in
        1)
            if [[ -z "$existing_listenIP" || "$existing_listenIP" == "0.0.0.0" ]]; then
                echo -e "\n未配置 listenIP，请选择："
                echo -e "1. 使用默认 IP (127.0.0.1)"
                echo -e "2. 设置自定义 IP"
                read -rp "请选择（1 或 2）：" listen_choice

                config_listenIP="127.0.0.1"
                [[ "$listen_choice" == "2" ]] && read -rp "请输入要监听的自定义 IP：" config_listenIP

                local set_output set_status=0
                set_output=$(${xui_folder}/x-ui setting -listenIP "${config_listenIP}" 2>&1) || set_status=$?
                # The CLI refuses an address this server does not have, or one an inbound holds.
                if [[ "$set_status" != 0 ]] || ! grep -Fxq "listen ${config_listenIP} set successfully" <<< "${set_output}"; then
                    echo "${set_output}"
                    LOGE "监听 IP 未设置。"
                    return 1
                fi
                echo -e "${green}监听 IP 已设置为 ${config_listenIP}。${plain}"
                echo -e "\n${green}SSH 端口转发配置：${plain}"
                echo -e "标准 SSH 命令："
                echo -e "${yellow}ssh -L 2222:${config_listenIP}:${existing_port} root@${server_ip}${plain}"
                echo -e "\n如果使用 SSH 密钥："
                echo -e "${yellow}ssh -i <sshkeypath> -L 2222:${config_listenIP}:${existing_port} root@${server_ip}${plain}"
                echo -e "\n连接后，在以下地址访问面板："
                echo -e "${yellow}http://localhost:2222${existing_webBasePath}${plain}"
                restart
            else
                config_listenIP="${existing_listenIP}"
                echo -e "${green}当前监听 IP 已设置为 ${config_listenIP}。${plain}"
            fi
            ;;
        2)
            local cleared clear_status=0
            cleared=$(${xui_folder}/x-ui setting -listenIP 0.0.0.0 2>&1) || clear_status=$?
            # Listening on every address is refused when an inbound holds the panel's port on one.
            if [[ "$clear_status" == 0 ]] && grep -Fxq "listen 0.0.0.0 set successfully" <<< "${cleared}"; then
                echo -e "${green}监听 IP 已清除。${plain}"
                restart
            else
                echo "${cleared}"
                LOGE "监听 IP 未清除。"
                return 1
            fi
            ;;
        0)
            show_menu
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            SSH_port_forwarding
            ;;
    esac
}

# PostgreSQL service management (for panels configured with XUI_DB_TYPE=postgres).

postgresql_installed() {
    command -v pg_lsclusters > /dev/null 2>&1 || command -v psql > /dev/null 2>&1 || command -v postgres > /dev/null 2>&1
}

# Prints "VER CLUSTER" of the first configured cluster on Debian-style installs (e.g. "16 main").
pg_cluster_info() {
    if command -v pg_lsclusters > /dev/null 2>&1; then
        pg_lsclusters 2> /dev/null | awk '$1 ~ /^[0-9]+$/ {print $1, $2; exit}'
    fi
}

# Resolves the systemd unit used to manage the PostgreSQL server.
pg_systemd_unit() {
    local info ver cluster
    info="$(pg_cluster_info)"
    if [[ -n "$info" ]]; then
        ver="${info%% *}"
        cluster="${info##* }"
        echo "postgresql@${ver}-${cluster}"
    elif [[ -f "/usr/lib/systemd/system/postgresql-${PG_TARGET_MAJOR}.service" ]]; then
        echo "postgresql-${PG_TARGET_MAJOR}"
    else
        echo "postgresql"
    fi
}

postgresql_status() {
    if ! postgresql_installed; then
        LOGE "PostgreSQL 似乎未安装在此系统上。"
        return 1
    fi
    if command -v pg_lsclusters > /dev/null 2>&1; then
        pg_lsclusters
    else
        systemctl status "$(pg_systemd_unit)" --no-pager
    fi
    echo ""
    if command -v ss > /dev/null 2>&1; then
        local listening
        listening=$(ss -ltnp 2> /dev/null | grep ':5432')
        if [[ -n "$listening" ]]; then
            echo -e "${green}PostgreSQL 正在监听 5432 端口：${plain}"
            echo "$listening"
        else
            echo -e "${red}5432 端口上没有任何监听——数据库未运行。${plain}"
        fi
    fi
}

postgresql_start() {
    pg_require_installed || return 1
    if [[ $release == "alpine" ]]; then
        rc-service postgresql start
    else
        systemctl start "$(pg_systemd_unit)"
    fi
    sleep 1
    postgresql_status
}

postgresql_stop() {
    pg_require_installed || return 1
    if [[ $release == "alpine" ]]; then
        rc-service postgresql stop
    else
        systemctl stop "$(pg_systemd_unit)"
    fi
    LOGI "PostgreSQL 停止信号已发送。"
}

postgresql_restart() {
    pg_require_installed || return 1
    if [[ $release == "alpine" ]]; then
        rc-service postgresql restart
    else
        systemctl restart "$(pg_systemd_unit)"
    fi
    sleep 1
    postgresql_status
}

postgresql_enable() {
    pg_require_installed || return 1
    if [[ $release == "alpine" ]]; then
        rc-update add postgresql default
    else
        systemctl enable "$(pg_systemd_unit)"
    fi
    if [[ $? == 0 ]]; then
        LOGI "PostgreSQL 已设置为开机自启。"
    else
        LOGE "启用 PostgreSQL 开机自启失败。"
    fi
}

postgresql_log() {
    pg_require_installed || return 1
    local info ver cluster logfile
    info="$(pg_cluster_info)"
    if [[ -n "$info" ]]; then
        ver="${info%% *}"
        cluster="${info##* }"
        logfile="/var/log/postgresql/postgresql-${ver}-${cluster}.log"
    fi
    if [[ -n "$logfile" && -f "$logfile" ]]; then
        tail -n 40 "$logfile"
    elif command -v journalctl > /dev/null 2>&1; then
        journalctl -u "$(pg_systemd_unit)" -n 40 --no-pager
    else
        LOGE "未找到 PostgreSQL 日志。"
    fi
}

pg_require_installed() {
    if ! postgresql_installed; then
        LOGE "PostgreSQL 未安装。请先使用此菜单中的选项 1（安装 PostgreSQL）。"
        return 1
    fi
}

# Completely removes the PostgreSQL server and ALL of its databases from the system.
# Gated behind an explicit confirmation because this is system-wide and irreversible:
# any other application sharing this PostgreSQL instance loses its data too. Mirrors the
# package names used by pg_install_local() so the right packages are removed per distro.
purge_postgresql() {
    echo ""
    echo -e "${yellow}此面板正在使用 PostgreSQL。${plain}"
    echo -e "${red}警告：${plain}清除操作将删除 PostgreSQL 服务器及其 ${red}全部${plain}"
    echo -e "的所有数据库，包括其他应用程序使用的数据库。此操作不可逆。"
    confirm "是否同时彻底清除 PostgreSQL 并删除其所有数据？" "n"
    if [[ $? != 0 ]]; then
        LOGI "保留 PostgreSQL 安装；其数据未被删除。"
        return 0
    fi

    if [[ $release == "alpine" ]]; then
        rc-service postgresql stop 2> /dev/null
        rc-update del postgresql 2> /dev/null
    else
        systemctl stop "$(pg_systemd_unit)" 2> /dev/null
        systemctl disable "$(pg_systemd_unit)" 2> /dev/null
    fi

    local pgdg_pkgs=()
    command -v rpm > /dev/null 2>&1 && mapfile -t pgdg_pkgs < <(rpm -qa --qf '%{NAME}\n' "postgresql${PG_TARGET_MAJOR}*")
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get -y --purge remove 'postgresql*'
            apt-get -y autoremove --purge
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
            dnf remove -y postgresql postgresql-server postgresql-contrib "${pgdg_pkgs[@]}"
            ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then
                yum remove -y postgresql postgresql-server postgresql-contrib
            else
                dnf remove -y postgresql postgresql-server postgresql-contrib "${pgdg_pkgs[@]}"
            fi
            ;;
        arch | manjaro | parch)
            pacman -Rns --noconfirm postgresql
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper -q remove -y postgresql postgresql-server postgresql-contrib
            ;;
        alpine)
            apk del postgresql postgresql-contrib postgresql-client
            ;;
        *)
            LOGE "不支持的发行版，无法自动清除 PostgreSQL：${release}，请手动删除。"
            return 1
            ;;
    esac

    rm -rf /var/lib/postgresql /var/lib/pgsql /var/lib/postgres /etc/postgresql
    LOGI "PostgreSQL 已被彻底清除。"
}

# RHEL-family initdb writes pg_hba.conf host rules with ident auth, which
# compares the OS username against the Postgres role and always rejects the
# randomly generated panel role over TCP (#5806). Prepend password-auth rules
# scoped to the panel database; first match wins, and md5 also accepts
# scram-sha-256-stored verifiers, so this works on every supported distro.
# Mirrors pg_ensure_hba_password_auth() from install.sh.
pg_ensure_hba_password_auth() {
    local pg_db="$1"
    local hba_file
    hba_file=$(sudo -u postgres psql -tAc 'SHOW hba_file' 2> /dev/null | tr -d '[:space:]')
    [[ -n "${hba_file}" && -f "${hba_file}" ]] || return 0
    grep -Eq "^host[[:space:]]+${pg_db}[[:space:]]" "${hba_file}" && return 0
    local tmp
    tmp=$(mktemp) || return 1
    {
        echo "# Added by 3x-ui: allow password logins for the panel database."
        echo "host    ${pg_db}    all    127.0.0.1/32    md5"
        echo "host    ${pg_db}    all    ::1/128         md5"
        cat "${hba_file}"
    } > "${tmp}" || {
        rm -f "${tmp}"
        return 1
    }
    cat "${tmp}" > "${hba_file}" || {
        rm -f "${tmp}"
        return 1
    }
    rm -f "${tmp}"
    sudo -u postgres psql -tAc 'SELECT pg_reload_conf()' > /dev/null 2>&1 || true
}

# New installs get this PostgreSQL major from the official PGDG repository; distros or
# CPU architectures PGDG does not build for fall back to the distribution's own package.
PG_TARGET_MAJOR=18

pg_has_debian_cluster() {
    command -v pg_lsclusters > /dev/null 2>&1 && [[ -n "$(pg_lsclusters -h 2> /dev/null)" ]]
}

# Installs postgresql-${PG_TARGET_MAJOR} from apt.postgresql.org. On failure it removes the
# repository it added, so an unsupported release cannot break later `apt-get update` runs.
pg_apt_install_pgdg_server() {
    local list added_lists=()
    for list in /etc/apt/sources.list.d/pgdg.list /etc/apt/sources.list.d/pgdg.sources; do
        [[ -e "${list}" ]] || added_lists+=("${list}")
    done
    if apt-get install -y -q postgresql-common ca-certificates gnupg >&2 \
        && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >&2 \
        && apt-get install -y -q "postgresql-${PG_TARGET_MAJOR}" >&2; then
        return 0
    fi
    for list in "${added_lists[@]}"; do
        rm -f "${list}"
    done
    apt-get update >&2 || true
    echo -e "${yellow}PostgreSQL ${PG_TARGET_MAJOR} 不适用于此系统；将改为安装发行版自带的 PostgreSQL。${plain}" >&2
    return 1
}

# Installs postgresql${PG_TARGET_MAJOR}-server from the PGDG yum repository (EL 8+ only); on
# failure it undoes the repository and module changes it made. The caller runs initdb.
pg_el_install_pgdg_server() {
    local elver
    elver=$(rpm -E %rhel 2> /dev/null)
    [[ "${elver}" =~ ^[0-9]+$ && "${elver}" -ge 8 ]] && command -v dnf > /dev/null 2>&1 || return 1
    [[ -f /var/lib/pgsql/data/PG_VERSION ]] && return 1
    local added_repo=false
    if ! rpm -q pgdg-redhat-repo > /dev/null 2>&1; then
        if dnf install -y -q "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${elver}-$(uname -m)/pgdg-redhat-repo-latest.noarch.rpm" >&2; then
            added_repo=true
            dnf -qy module disable postgresql > /dev/null 2>&1 || true
        fi
    fi
    if rpm -q pgdg-redhat-repo > /dev/null 2>&1 \
        && dnf install -y -q "postgresql${PG_TARGET_MAJOR}-server" "postgresql${PG_TARGET_MAJOR}-contrib" >&2; then
        return 0
    fi
    if [[ "${added_repo}" == "true" ]]; then
        dnf -qy module reset postgresql > /dev/null 2>&1 || true
        dnf remove -y -q pgdg-redhat-repo >&2 || true
    fi
    echo -e "${yellow}PostgreSQL ${PG_TARGET_MAJOR} 不适用于此系统；将改为安装发行版自带的 PostgreSQL。${plain}" >&2
    return 1
}

# Installs a local PostgreSQL server and creates a dedicated xui user/database.
# New installs print the DSN to stdout for the SQLite migration menu. Existing
# PostgreSQL panels use --server-only and verify their saved login separately.
pg_install_local() {
    local pg_user pg_pass pg_db pg_host pg_port
    pg_db="xui"
    pg_host="127.0.0.1"
    pg_port="5432"

    local pg_service="postgresql"
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update >&2 || return 1
            if pg_has_debian_cluster || ! pg_apt_install_pgdg_server; then
                apt-get install -y -q postgresql >&2 || return 1
            fi
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol | centos)
            if [[ "${release}" != "fedora" && "${release}" != "amzn" ]] && pg_el_install_pgdg_server; then
                pg_service="postgresql-${PG_TARGET_MAJOR}"
                [[ -f "/var/lib/pgsql/${PG_TARGET_MAJOR}/data/PG_VERSION" ]] \
                    || "/usr/pgsql-${PG_TARGET_MAJOR}/bin/postgresql-${PG_TARGET_MAJOR}-setup" initdb >&2 || return 1
            else
                if [[ "${release}" == "centos" && "${VERSION_ID}" =~ ^7 ]]; then
                    yum install -y postgresql-server postgresql-contrib >&2 || return 1
                else
                    dnf install -y -q postgresql-server postgresql-contrib >&2 || return 1
                fi
                [[ -d /var/lib/pgsql/data && -f /var/lib/pgsql/data/PG_VERSION ]] || postgresql-setup --initdb >&2 || return 1
            fi
            ;;
        arch | manjaro | parch)
            pacman -Sy --noconfirm postgresql >&2 || return 1
            if [[ ! -f /var/lib/postgres/data/PG_VERSION ]]; then
                sudo -u postgres initdb -D /var/lib/postgres/data >&2 || return 1
            fi
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper -q install -y postgresql-server postgresql-contrib >&2 || return 1
            if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
                command install -d -o postgres -g postgres -m 700 /var/lib/pgsql/data >&2 || return 1
                su - postgres -c "initdb -D /var/lib/pgsql/data" >&2 || return 1
            fi
            ;;
        alpine)
            apk add --no-cache postgresql postgresql-contrib >&2 || return 1
            if [[ ! -f /var/lib/postgresql/data/PG_VERSION ]]; then
                /etc/init.d/postgresql setup >&2 || return 1
            fi
            rc-update add postgresql default >&2 2> /dev/null || true
            rc-service postgresql start >&2 || return 1
            ;;
        *)
            echo -e "${red}不支持的发行版，无法自动安装 PostgreSQL：${release}${plain}" >&2
            return 1
            ;;
    esac

    if [[ "${release}" != "alpine" ]]; then
        systemctl enable --now "${pg_service}" >&2 || return 1
    fi

    local i ready=false
    for i in 1 2 3 4 5; do
        if sudo -u postgres psql -X -w -p "$pg_port" -tAc 'SELECT 1' > /dev/null 2>&1; then
            ready=true
            break
        fi
        sleep 1
    done
    if [[ "$ready" != true ]]; then
        echo "Local PostgreSQL is not ready on port $pg_port." >&2
        return 1
    fi
    # The caller works with the login its panel has saved, not with a new one.
    [[ "${1:-}" == --server-only ]] && return 0

    local existing_owner
    existing_owner=$(sudo -u postgres psql -X -w -p "$pg_port" -tAc \
        "SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_database WHERE datname='${pg_db}'") || return 1
    pg_user="${existing_owner:-$(gen_random_string 8)}"
    pg_pass=$(gen_random_string 24)
    [[ -n "$pg_user" && -n "$pg_pass" ]] || return 1
    if [[ -n "$existing_owner" ]]; then
        # An earlier run printed this role's password once and saved it nowhere, so a new one is the only way on.
        echo "The local xui database already exists. To keep its password, enter its DSN under option 2 instead." >&2
        if [[ ! "$pg_user" =~ ^[a-zA-Z0-9_]+$ ]] || ! pg_panel_owner_matches "$pg_user"; then
            echo "Its owner \"$pg_user\" is not a role this menu may change. No password changed." >&2
            return 1
        fi
        if ! confirm "Set a new password for its owner \"$pg_user\"? Anything else using this role must be updated." "n" >&2; then
            echo "No password changed." >&2
            return 1
        fi
        sudo -u postgres psql -X -w -p "$pg_port" -v ON_ERROR_STOP=1 \
            <<< "ALTER USER \"$pg_user\" WITH PASSWORD '$pg_pass';" >&2 || return 1
    else
        sudo -u postgres psql -X -w -p "$pg_port" -v ON_ERROR_STOP=1 \
            <<< "CREATE USER \"$pg_user\" WITH PASSWORD '$pg_pass';" >&2 || return 1
        sudo -u postgres psql -X -w -p "$pg_port" -c \
            "CREATE DATABASE \"$pg_db\" OWNER \"$pg_user\";" >&2 || return 1
    fi

    pg_ensure_hba_password_auth "${pg_db}" \
        || echo -e "${yellow}警告：无法更新 pg_hba.conf；PostgreSQL 可能会拒绝面板的 TCP 登录（ident 认证）。${plain}" >&2

    local pg_pass_enc
    pg_pass_enc=$(printf '%s' "${pg_pass}" | sed -e 's/%/%25/g' -e 's/:/%3A/g' -e 's/@/%40/g' -e 's|/|%2F|g' -e 's/?/%3F/g' -e 's/#/%23/g')

    echo "postgres://${pg_user}:${pg_pass_enc}@${pg_host}:${pg_port}/${pg_db}?sslmode=disable"
    return 0
}

# Installs the PostgreSQL client tools (pg_dump/pg_restore) used by in-panel backup.
pg_ensure_client() {
    if command -v pg_dump > /dev/null 2>&1 && command -v pg_restore > /dev/null 2>&1; then
        return 0
    fi
    echo -e "${yellow}正在安装 PostgreSQL 客户端工具 (pg_dump/pg_restore)...${plain}" >&2
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update >&2 && apt-get install -y -q postgresql-client >&2 || return 1
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol)
            dnf install -y -q postgresql >&2 || return 1
            ;;
        centos)
            if [[ "${VERSION_ID}" =~ ^7 ]]; then
                yum install -y postgresql >&2 || return 1
            else
                dnf install -y -q postgresql >&2 || return 1
            fi
            ;;
        arch | manjaro | parch)
            pacman -Sy --noconfirm postgresql >&2 || return 1
            ;;
        opensuse-tumbleweed | opensuse-leap)
            zypper -q install -y postgresql >&2 || return 1
            ;;
        alpine)
            apk add --no-cache postgresql-client >&2 || return 1
            ;;
        *)
            return 1
            ;;
    esac
    command -v pg_dump > /dev/null 2>&1 && command -v pg_restore > /dev/null 2>&1
}

# Prints the major version of the installed pg_restore, or nothing when absent.
pg_client_major() {
    command -v pg_restore > /dev/null 2>&1 || return 1
    pg_restore --version 2> /dev/null | grep -oE '[0-9]+' | head -n 1
}

# Installs or upgrades the PostgreSQL client tools (pg_dump/pg_restore) so their
# major version is at least $1 (e.g. 17); with no argument any installed version
# is accepted. Falls back to the official PostgreSQL package repository when the
# distribution one is too old. Restoring a panel backup made by a newer pg_dump
# needs this:   x-ui pgclient <major>
pg_upgrade_client() {
    local want="$1" have
    if [[ -n "$want" && ! "$want" =~ ^[0-9]+$ ]]; then
        LOGE "PostgreSQL 主版本号 '${want}' 无效（应为数字，例如 17）。"
        return 1
    fi
    have=$(pg_client_major)
    if [[ -n "$have" ]]; then
        if [[ -z "$want" || "$have" -ge "$want" ]]; then
            LOGI "PostgreSQL 客户端工具已安装（版本 ${have}）。"
            return 0
        fi
        LOGI "已安装的 PostgreSQL 客户端工具版本为 ${have}，需要 ${want} 或更高版本。"
    fi
    if [[ "${running_in_docker}" == "true" ]]; then
        LOGI "注意：容器内安装的软件包在重建容器时会丢失。"
    fi
    case "${release}" in
        ubuntu | debian | armbian)
            apt-get update >&2 || return 1
            if [[ -z "$want" ]]; then
                apt-get install -y -q postgresql-client >&2 || return 1
            elif ! apt-get install -y -q "postgresql-client-${want}" >&2; then
                LOGI "postgresql-client-${want} 不在发行版仓库中；正在添加官方 PostgreSQL apt 仓库..."
                apt-get install -y -q postgresql-common ca-certificates gnupg >&2 || return 1
                /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >&2 || return 1
                apt-get install -y -q "postgresql-client-${want}" >&2 || return 1
            fi
            ;;
        fedora | amzn | virtuozzo | rhel | almalinux | rocky | ol | centos)
            local pkg_mgr="dnf"
            command -v dnf > /dev/null 2>&1 || pkg_mgr="yum"
            if [[ -z "$want" ]]; then
                "$pkg_mgr" install -y -q postgresql >&2 || return 1
            elif ! "$pkg_mgr" install -y -q "postgresql${want}" >&2; then
                local elver
                elver=$(rpm -E %rhel 2> /dev/null)
                if [[ ! "$elver" =~ ^[0-9]+$ ]]; then
                    LOGE "无法确定 Enterprise Linux 发行版本；请手动安装 PostgreSQL ${want} 客户端工具。"
                    return 1
                fi
                LOGI "postgresql${want} 不在已启用的仓库中；正在添加官方 PostgreSQL yum 仓库..."
                "$pkg_mgr" install -y "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${elver}-$(uname -m)/pgdg-redhat-repo-latest.noarch.rpm" >&2 || return 1
                if [[ "$pkg_mgr" == "dnf" ]]; then
                    dnf -qy module disable postgresql >&2 || true
                fi
                "$pkg_mgr" install -y -q "postgresql${want}" >&2 || return 1
            fi
            ;;
        arch | manjaro | parch)
            pacman -Sy --noconfirm postgresql >&2 || return 1
            ;;
        opensuse-tumbleweed | opensuse-leap)
            if [[ -z "$want" ]] || ! zypper -q install -y "postgresql${want}" >&2; then
                zypper -q install -y postgresql >&2 || return 1
            fi
            ;;
        alpine)
            if [[ -z "$want" ]] || ! apk add --no-cache "postgresql${want}-client" >&2; then
                apk add --no-cache postgresql-client >&2 || return 1
            fi
            ;;
        *)
            LOGE "不支持的操作系统 '${release}'；请手动安装 PostgreSQL 客户端工具。"
            return 1
            ;;
    esac
    hash -r 2> /dev/null
    have=$(pg_client_major)
    if [[ -n "$want" && ( -z "$have" || "$have" -lt "$want" ) && -x "/usr/pgsql-${want}/bin/pg_restore" ]]; then
        ln -sf "/usr/pgsql-${want}/bin/pg_dump" /usr/local/bin/pg_dump
        ln -sf "/usr/pgsql-${want}/bin/pg_restore" /usr/local/bin/pg_restore
        hash -r 2> /dev/null
        have=$(pg_client_major)
    fi
    if [[ -z "$have" ]]; then
        LOGE "安装后 pg_dump/pg_restore 仍然不可用。"
        return 1
    fi
    if [[ -n "$want" && "$have" -lt "$want" ]]; then
        LOGE "安装后 PostgreSQL 客户端工具版本为 ${have}，但需要 ${want} 或更高版本；请手动安装。"
        return 1
    fi
    LOGI "PostgreSQL 客户端工具已就绪（版本 ${have}）。"
    return 0
}

# Writes XUI_DB_TYPE/XUI_DB_DSN into the service env file, preserving other entries.
pg_write_env() {
    local dsn="$1" envfile temp
    envfile="$(xui_env_file_path)"
    command install -d -m 755 "$(dirname "$envfile")"
    touch "$envfile"
    temp=$(mktemp "${envfile}.XXXXXX") || return 1
    # Every spelling pg_service_setting reads, or it would find two assignments and refuse the file.
    if ! awk '!/^[ \t]*(export[ \t]+)?XUI_DB_(TYPE|DSN)[ \t]*=/' "$envfile" > "$temp" ||
        ! printf 'XUI_DB_TYPE=postgres\nXUI_DB_DSN=%s\n' "$dsn" >> "$temp" || ! mv -f -- "$temp" "$envfile"; then
        rm -f -- "$temp"
        return 1
    fi
}

# Read the service file without executing it. Refuse ambiguous assignments.
# No [[:space:]] here: the mawk of Debian 10 and Ubuntu 18.04 never matches it.
pg_service_setting() {
    local file="$1" key="$2"
    [[ -e "$file" || -L "$file" ]] || return 0
    [[ -f "$file" && -r "$file" ]] || return 1
    awk -v key="$key" '
        { sub(/^[ \t]*/, ""); sub(/^export[ \t]+/, "") }
        $0 ~ ("^" key "[ \t]*=") {
            if (++seen > 1) exit 1
            sub(/^[^=]*=[ \t]*/, ""); sub(/[ \t\r]+$/, "")
            if (/^".*"$/ || /^\047.*\047$/) $0 = substr($0, 2, length($0)-2)
            print
        }
    ' "$file"
}

pg_panel_backend() {
    local kind
    kind=$(pg_service_setting "$1" XUI_DB_TYPE) || return 1
    kind="${kind:-${XUI_DB_TYPE:-sqlite}}"
    case "$(printf '%s' "$kind" | tr '[:upper:]' '[:lower:]')" in
        pg | postgres | postgresql) echo postgres ;;
        sqlite) echo sqlite ;;
        *) return 1 ;;
    esac
}

# Verify the same TCP login as the panel, independently of the admin socket. The password is not
# in a file: psql names the file in its answer, and pg_password_rejected compares two answers.
pg_check_panel_login() {
    (
        unset PGHOSTADDR PGSERVICE PGOPTIONS
        LC_ALL=C PGPASSWORD="$2" PGPASSFILE=/dev/null PGSSLMODE=disable PGCONNECT_TIMEOUT=5 \
            psql -X -w -h 127.0.0.1 -p 5432 -U "$1" -d xui -tAc 'SELECT 1' > /dev/null
    )
}

pg_panel_owner_matches() {
    local owner
    owner=$(sudo -u postgres psql -X -w -p 5432 -tAc \
        "SELECT r.rolname FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
         WHERE d.datname='xui' AND r.rolcanlogin AND NOT r.rolsuper") || return 1
    [[ "$owner" == "$1" && "$owner" != postgres ]]
}

# PostgreSQL translates its answer, so a rejected password is told by comparing it with the answer to a wrong one.
pg_password_rejected() {
    local user="$1" answer="$2"
    [[ "$(pg_check_panel_login "$user" "" 2>&1)" == *"no password supplied"* ]] &&
        [[ "$(pg_check_panel_login "$user" "$(gen_random_string 24)" 2>&1)" == "$answer" ]]
}

pg_port_open() {
    (exec 3<> /dev/tcp/127.0.0.1/5432) 2> /dev/null
}

# A server that is new or was rebuilt has no panel database. Creates only what is missing.
pg_create_panel_database() {
    local user="$1" pass="$2" found
    found=$(sudo -u postgres psql -X -w -p 5432 -tAc "SELECT datname FROM pg_database WHERE datname='xui'") || return 1
    [[ -z "$found" ]] || return 0
    LOGE "The local PostgreSQL server has no xui database."
    confirm "Create it empty, with the login this panel has saved?" "n" || return 1
    found=$(sudo -u postgres psql -X -w -p 5432 -tAc "SELECT rolname FROM pg_roles WHERE rolname='$user'") || return 1
    if [[ -z "$found" ]]; then
        sudo -u postgres psql -X -w -p 5432 -v ON_ERROR_STOP=1 \
            <<< "CREATE USER \"$user\" WITH PASSWORD '$pass';" > /dev/null || return 1
    fi
    sudo -u postgres psql -X -w -p 5432 -c "CREATE DATABASE \"xui\" OWNER \"$user\";" > /dev/null
}

# The panel exits when its database stays away for about a minute. OpenRC does not bring
# it back and still counts it as started, so a plain start would do nothing.
pg_offer_panel_start() {
    check_status
    [[ $? == 1 ]] || return 0
    confirm "The panel is not running. Start it now?" "y" || return 0
    restart 0
}

pg_reinstall_local() {
    local file="$1" dsn user pass answer works=false
    # Only the DSN format generated by our local installer may be repaired.
    local pattern='^postgres://([a-zA-Z0-9_]+):([a-zA-Z0-9]{24})@127\.0\.0\.1:5432/xui\?sslmode=disable$'
    if ! dsn=$(pg_service_setting "$file" XUI_DB_DSN) || [[ ! "$dsn" =~ $pattern ]]; then
        LOGE "No installer-managed local PostgreSQL connection in $file. Check the configured server."
        return 1
    fi
    user="${BASH_REMATCH[1]}"
    pass="${BASH_REMATCH[2]}"
    # Packages come last, and only when no server answers: installing them can upgrade one that works.
    if command -v psql > /dev/null 2>&1 && pg_check_panel_login "$user" "$pass" 2> /dev/null; then
        works=true
    else
        pg_port_open || postgresql_start > /dev/null 2>&1
        if ! pg_port_open && ! pg_install_local --server-only || ! pg_create_panel_database "$user" "$pass"; then
            LOGE "PostgreSQL setup did not finish. Credentials are unchanged."
            return 1
        fi
        if answer=$(pg_check_panel_login "$user" "$pass" 2>&1); then
            works=true
        elif ! pg_password_rejected "$user" "$answer"; then
            # Red Hat's default rules answer a TCP login with ident and never ask for the password (#5806).
            pg_ensure_hba_password_auth xui || LOGE "Could not update pg_hba.conf."
            if answer=$(pg_check_panel_login "$user" "$pass" 2>&1); then
                works=true
            elif ! pg_password_rejected "$user" "$answer"; then
                LOGE "The panel's PostgreSQL login failed: $answer"
                LOGE "Its password is not the cause. Credentials are unchanged."
                return 1
            fi
        fi
    fi
    if [[ "$works" == true ]]; then
        LOGI "The configured PostgreSQL login works. Credentials are unchanged."
        return 0
    fi
    LOGE "The panel's PostgreSQL login failed: $answer"

    # Older menu versions reset the database owner's password without updating
    # the service file. Offer recovery only for the matching local owner.
    if ! pg_panel_owner_matches "$user"; then
        LOGE "No matching local panel database owner. Credentials are unchanged."
        return 1
    fi
    LOGE "Other clients using this role may need to update their passwords."
    confirm "Reset the local xui owner's password to the value saved in $file?" "n" || return 1
    local current
    if ! pg_panel_owner_matches "$user" || [[ "$(pg_panel_backend "$file")" != postgres ]] ||
        ! current=$(pg_service_setting "$file" XUI_DB_DSN) || [[ "$current" != "$dsn" ]]; then
        LOGE "Database configuration changed during setup. Cancelled."
        return 1
    fi
    if ! sudo -u postgres psql -X -w -p 5432 -v ON_ERROR_STOP=1 \
        <<< "ALTER USER \"$user\" WITH PASSWORD '$pass';" > /dev/null ||
        ! pg_check_panel_login "$user" "$pass"; then
        LOGE "Could not verify the configured PostgreSQL login. Check the local server."
        return 1
    fi
    LOGI "Restored and verified the configured PostgreSQL login."
}

pg_install_server_action() {
    local file backend
    file=$(xui_env_file_path) || return 1
    if ! backend=$(pg_panel_backend "$file"); then
        LOGE "Cannot determine the database type from $file."
        return 1
    fi
    if postgresql_installed; then
        LOGI "PostgreSQL 似乎已安装在此系统上。"
        local question="仍要运行安装程序吗（确保 xui 数据库/用户存在）？"
        [[ "$backend" == postgres ]] && question="检查此面板使用的 PostgreSQL 登录？"
        confirm "$question" "n" || return 0
    fi
    if [[ "$backend" == postgres ]]; then
        PG_LAST_DSN=""
        pg_reinstall_local "$file" || return 1
        pg_ensure_client || LOGE "无法安装 pg_dump/pg_restore（面板数据库备份可能不可用）。"
        pg_offer_panel_start
        return 0
    fi
    LOGI "正在安装 PostgreSQL 服务器并创建专用用户/数据库..."
    local dsn
    dsn=$(pg_install_local)
    if [[ $? -ne 0 || -z "$dsn" ]]; then
        LOGE "PostgreSQL 安装未完成。"
        return 1
    fi
    PG_LAST_DSN="$dsn"
    pg_ensure_client || LOGE "无法安装 pg_dump/pg_restore（面板数据库备份可能不可用）。"
    echo ""
    LOGI "PostgreSQL 已安装并就绪。"
    echo -e "${green}连接 DSN：${plain} ${dsn}"
    echo -e "${yellow}请使用选项 2 迁移 SQLite 数据并将面板切换到 PostgreSQL。${plain}"
}

# Copies the current SQLite data into PostgreSQL, then switches the panel over.
migrate_to_postgres() {
    if [[ "$(pg_panel_backend "$(xui_env_file_path)")" != sqlite ]]; then
        LOGE "SQLite migration requires a panel configured for SQLite. Check your database settings."
        return 1
    fi
    if [[ ! -x "${xui_folder}/x-ui" ]]; then
        LOGE "x-ui 未安装。"
        return 1
    fi
    echo ""
    echo -e "${yellow}这会将当前 SQLite 数据复制到 PostgreSQL 数据库中，${plain}"
    echo -e "${yellow}然后将面板切换到 PostgreSQL 并重启它。${plain}"
    echo -e "${red}目标中现有的面板表将被清除并覆盖。${plain}"
    confirm "继续吗？" "n" || return 0

    local dsn="" pg_mode
    if [[ -n "$PG_LAST_DSN" ]]; then
        echo -e "在此会话中创建了 PostgreSQL 数据库："
        echo -e "  ${green}${PG_LAST_DSN}${plain}"
        confirm "是否迁移到此数据库？" "y" && dsn="$PG_LAST_DSN"
    fi

    if [[ -z "$dsn" ]]; then
        echo ""
        echo -e "${green}\t1.${plain} 在本地安装 PostgreSQL 并创建专用用户/数据库（推荐）"
        echo -e "${green}\t2.${plain} 使用现有的 PostgreSQL 服务器（输入 DSN）"
        read -rp "请选择 [1]：" pg_mode
        pg_mode="${pg_mode:-1}"
        if [[ "$pg_mode" == "2" ]]; then
            while [[ -z "$dsn" ]]; do
                read -rp "请输入 PostgreSQL DSN (postgres://user:pass@host:port/dbname?sslmode=disable)：" dsn
                dsn="${dsn// /}"
            done
        else
            LOGI "正在本地安装 PostgreSQL（这可能需要一会儿）..."
            dsn=$(pg_install_local)
            if [[ $? -ne 0 || -z "$dsn" ]]; then
                LOGE "PostgreSQL 安装未完成。正在中止迁移。"
                return 1
            fi
            PG_LAST_DSN="$dsn"
        fi
    fi

    pg_ensure_client || LOGE "无法安装 pg_dump/pg_restore（面板内数据库备份/恢复可能不可用）。"

    LOGI "正在停止面板以获取一致的快照..."
    stop 0 > /dev/null 2>&1

    echo ""
    LOGI "正在将数据迁移到 PostgreSQL..."
    if ! ${xui_folder}/x-ui migrate-db --dsn "$dsn"; then
        LOGE "迁移失败。面板未切换到 PostgreSQL。"
        start 0 > /dev/null 2>&1
        return 1
    fi

    if ! pg_write_env "$dsn"; then
        LOGE "无法写入 $(xui_env_file_path)。面板未切换到 PostgreSQL。"
        start 0 > /dev/null 2>&1
        return 1
    fi
    LOGI "数据库设置已写入 $(xui_env_file_path) (XUI_DB_TYPE=postgres)。"
    LOGI "正在 PostgreSQL 上重启面板..."
    restart 0
    sleep 1
    if check_status; then
        LOGI "迁移完成。面板现在运行在 PostgreSQL 上。"
    else
        LOGE "面板未能启动。请检查日志（主菜单选项 17）。您的 SQLite 数据保持完好。"
    fi
}

pg_setup_auto_maintenance() {
    if [[ $EUID -ne 0 ]]; then
        LOGE "请以 root 身份运行此选项（sudo x-ui）。"
        return 1
    fi
    if [[ ! -x "${xui_folder}/x-ui" ]]; then
        LOGE "x-ui 未安装在 ${xui_folder}/x-ui。"
        return 1
    fi
    local setup_script="${xui_folder}/scripts/install-postgres-maintenance.sh"
    if [[ ! -f "$setup_script" ]]; then
        local self_dir
        self_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
        if [[ -f "${self_dir}/scripts/install-postgres-maintenance.sh" ]]; then
            setup_script="${self_dir}/scripts/install-postgres-maintenance.sh"
        else
            LOGE "未在 ${setup_script} 找到维护设置脚本，请先更新 x-ui。"
            return 1
        fi
    fi

    echo ""
    echo -e "${green}=== PostgreSQL 自动维护设置 ===${plain}"
    bash "$setup_script" --status || true
    echo ""
    echo -e "${yellow}此操作为本地 PostgreSQL 16-18（带 systemd 的 Debian/Ubuntu）准备可选的${plain}"
    echo -e "${yellow}public.clients 自动压缩：${plain}"
    echo "  - 验证当前本地 PostgreSQL 目标与受限所有者角色"
    echo "  - 缺失时从已配置的 apt 源安装匹配的 pg_repack（>=1.5.3）与 pgstattuple"
    echo "  - 应用受限所有者模式授权、数据目录辅助程序与最小 --x 穿越 ACL"
    echo "  - 注册无特权的 xui-pg-maintenance 运行器，启用 1 分钟 systemd 定时器，"
    echo "    验证运行器就绪状态，并启用自动维护（保留原计划，默认 03:00）"
    echo -e "${yellow}设置期间不会强制压缩；计划压缩仅在达到阈值时运行。${plain}"
    echo ""
    confirm "继续设置 PostgreSQL 自动维护吗？" "n" || return 0

    if bash "$setup_script" --provision --enable-timer --enable-setting; then
        echo ""
        LOGI "PostgreSQL 自动维护已配置并启用。"
        return 0
    fi
    echo ""
    LOGE "PostgreSQL 自动维护设置未完成。请查看上方错误；未强制进行任何不安全更改。"
    return 1
}

postgresql_menu() {
    echo -e "${green}\t1.${plain} ${green}安装${plain} PostgreSQL（服务器 + 客户端 + xui 数据库）"
    echo -e "${green}\t2.${plain} 迁移 SQLite ${green}->${plain} PostgreSQL"
    echo -e "${green}\t3.${plain} 状态（集群和 5432 端口）"
    echo -e "${green}\t4.${plain} ${green}启动${plain} PostgreSQL"
    echo -e "${green}\t5.${plain} ${red}停止${plain} PostgreSQL"
    echo -e "${green}\t6.${plain} 重启 PostgreSQL"
    echo -e "${green}\t7.${plain} ${green}启用${plain}开机自启"
    echo -e "${green}\t8.${plain} 查看 PostgreSQL 日志"
    echo -e "${green}\t9.${plain} 转换 SQLite ${green}.db <-> .dump${plain}"
    echo -e "${green}\t10.${plain} 安装/升级客户端工具 (pg_dump/pg_restore)"
    echo -e "${green}\t11.${plain} ${green}设置并启用${plain}自动维护"
    echo -e "${green}\t0.${plain} 返回主菜单"
    read -rp "请选择：" choice
    case "$choice" in
        0)
            show_menu
            ;;
        1)
            pg_install_server_action
            postgresql_menu
            ;;
        2)
            migrate_to_postgres
            postgresql_menu
            ;;
        3)
            postgresql_status
            postgresql_menu
            ;;
        4)
            postgresql_start
            postgresql_menu
            ;;
        5)
            postgresql_stop
            postgresql_menu
            ;;
        6)
            postgresql_restart
            postgresql_menu
            ;;
        7)
            postgresql_enable
            postgresql_menu
            ;;
        8)
            postgresql_log
            postgresql_menu
            ;;
        9)
            migrate_db_prompt
            postgresql_menu
            ;;
        10)
            read -rp "所需的 PostgreSQL 主版本号（留空 = 任意）：" pg_client_ver
            pg_upgrade_client "$pg_client_ver"
            postgresql_menu
            ;;
        11)
            pg_setup_auto_maintenance
            postgresql_menu
            ;;
        *)
            echo -e "${red}选项无效，请输入有效的数字。${plain}\n"
            postgresql_menu
            ;;
    esac
}

# Convert between the panel's SQLite database and a portable .dump (SQL text)
# file using the bundled x-ui binary. With no arguments it dumps the installed
# panel database; an optional second argument overrides the output path.
#   x-ui migrateDB [file.db|file.dump] [output]
migrate_db() {
    local input="$1" output="$2"
    local default_db="/etc/x-ui/x-ui.db"
    local bin="${xui_folder}/x-ui"

    [[ -z "$input" ]] && input="$default_db"

    if [[ ! -x "$bin" ]]; then
        LOGE "在 ${bin} 未找到 x-ui 二进制文件，面板是否已安装？"
        return 1
    fi

    if ! "$bin" migrate-db -h 2>&1 | grep -q -- '-dump'; then
        LOGE "此 x-ui 版本尚不支持 .db <-> .dump 转换。"
        LOGE "请先更新面板 (x-ui update) 到支持 'migrate-db --dump/--restore' 的版本。"
        return 1
    fi

    if [[ ! -f "$input" ]]; then
        LOGE "未找到输入文件：${input}"
        echo -e "用法：${green}x-ui migrateDB [file.db|file.dump] [output]${plain}"
        return 1
    fi

    local mode
    case "$input" in
        *.db | *.sqlite | *.sqlite3)
            mode="dump"
            ;;
        *.dump | *.sql)
            mode="restore"
            ;;
        *)
            if head -c 16 "$input" | grep -q "SQLite format 3"; then
                mode="dump"
            else
                mode="restore"
            fi
            ;;
    esac

    if [[ "$mode" == "dump" ]]; then
        [[ -z "$output" ]] && output="${input%.*}.dump"
        if [[ -f "$output" ]]; then
            confirm "输出文件 ${output} 已存在并将被覆盖，继续吗？" "n" || return 0
        fi
        LOGI "正在将 SQLite 数据库导出为 SQL 文本："
        echo -e "  ${green}${input}${plain} -> ${green}${output}${plain}"
        if "$bin" migrate-db --src "$input" --dump "$output"; then
            LOGI "完成，已写入 ${output}。"
        else
            LOGE "导出失败。"
            return 1
        fi
    else
        [[ -z "$output" ]] && output="${input%.*}.db"
        if [[ "$output" == "$default_db" ]] && check_status > /dev/null 2>&1; then
            LOGE "拒绝在 x-ui 运行时恢复到正在使用的数据库 (${default_db})。"
            LOGE "请先停止面板 (x-ui stop) 或选择其他输出路径。"
            return 1
        fi
        if [[ -f "$output" ]]; then
            confirm "输出文件 ${output} 已存在并将被覆盖，继续吗？" "n" || return 0
            rm -f "$output"
        fi
        LOGI "正在从 SQL 文本重建 SQLite 数据库："
        echo -e "  ${green}${input}${plain} -> ${green}${output}${plain}"
        if "$bin" migrate-db --restore "$input" --out "$output"; then
            LOGI "完成，已创建 ${output}。"
        else
            LOGE "恢复失败。"
            rm -f "$output"
            return 1
        fi
    fi
}

# Interactive wrapper around migrate_db for the menu: prompts for the paths and
# lets migrate_db auto-detect the direction.
migrate_db_prompt() {
    local default_db="/etc/x-ui/x-ui.db"
    local input output
    echo -e "在 SQLite ${green}.db${plain} 和可移植的 ${green}.dump${plain} 之间转换（自动检测方向）。"
    read -rp "输入文件 [${default_db}]：" input
    input="${input:-$default_db}"
    read -rp "输出文件（留空则在输入文件旁自动命名）：" output
    migrate_db "$input" "$output"
}

show_usage() {
    echo -e "┌────────────────────────────────────────────────────────────────┐
│  ${blue}x-ui 控制菜单子命令用法：${plain}                                   │
│                                                                │
│  ${blue}x-ui${plain}                       - 打开管理脚本菜单                 │
│  ${blue}x-ui start${plain}                 - 启动面板                         │
│  ${blue}x-ui stop${plain}                  - 停止面板                         │
│  ${blue}x-ui restart${plain}               - 重启面板                         │
│  ${blue}x-ui restart-xray${plain}          - 重启 Xray                        │
│  ${blue}x-ui status${plain}                - 当前状态                         │
│  ${blue}x-ui settings${plain}              - 当前设置                         │
│  ${blue}x-ui enable${plain}                - 开启开机自启                     │
│  ${blue}x-ui disable${plain}               - 关闭开机自启                     │
│  ${blue}x-ui log${plain}                   - 查看日志                         │
│  ${blue}x-ui banlog${plain}                - 查看 Fail2ban 封禁日志           │
│  ${blue}x-ui update${plain}                - 更新面板                         │
│  ${blue}x-ui update-dev${plain}            - 更新到开发版                     │
│  ${blue}x-ui update-all-geofiles${plain}   - 更新所有 geo 文件                │
│  ${blue}x-ui migrateDB [file]${plain}      - 转换 .db <-> .dump (SQLite)      │
│  ${blue}x-ui pgclient [ver]${plain}        - 升级 pg_dump/pg_restore 工具     │
│  ${blue}x-ui legacy${plain}                - 安装旧版本                       │
│  ${blue}x-ui install${plain}               - 安装面板                         │
│  ${blue}x-ui uninstall${plain}             - 卸载面板                         │
└────────────────────────────────────────────────────────────────┘"
}

show_menu() {
    echo -e "
╔────────────────────────────────────────────────╗
│  ${green}3X-UI 面板管理脚本${plain}                          │
│  ${green}0.${plain} 退出脚本                               │
│────────────────────────────────────────────────│
│  ${green}1.${plain} 安装面板                               │
│  ${green}2.${plain} 更新面板                               │
│  ${green}3.${plain} 更新到开发版 (最新提交)                 │
│  ${green}4.${plain} 更新菜单脚本                           │
│  ${green}5.${plain} 安装指定旧版本                         │
│  ${green}6.${plain} 卸载面板                               │
│────────────────────────────────────────────────│
│  ${green}7.${plain} 重置用户名与密码                       │
│  ${green}8.${plain} 重置 Web 访问前缀                      │
│  ${green}9.${plain} 重置面板设置                           │
│  ${green}10.${plain} 修改面板端口                           │
│  ${green}11.${plain} 查看当前设置                           │
│────────────────────────────────────────────────│
│  ${green}12.${plain} 启动面板                               │
│  ${green}13.${plain} 停止面板                               │
│  ${green}14.${plain} 重启面板                               │
│  ${green}15.${plain} 重启 Xray                              │
│  ${green}16.${plain} 检查运行状态                           │
│  ${green}17.${plain} 日志管理                               │
│────────────────────────────────────────────────│
│  ${green}18.${plain} 设置开机自启                           │
│  ${green}19.${plain} 取消开机自启                           │
│────────────────────────────────────────────────│
│  ${green}20.${plain} SSL 证书管理                           │
│  ${green}21.${plain} Cloudflare SSL 证书                    │
│  ${green}22.${plain} IP 限制管理                            │
│  ${green}23.${plain} 防火墙管理                             │
│  ${green}24.${plain} SSH 端口转发管理                       │
│  ${green}25.${plain} PostgreSQL 管理                        │
│────────────────────────────────────────────────│
│  ${green}26.${plain} 启用 BBR                               │
│  ${green}27.${plain} 更新 Geo 路由文件                      │
│  ${green}28.${plain} Ookla 测速                             │
│  ${green}29.${plain} LibreSpeed 测速                        │
╚────────────────────────────────────────────────╝
"
    show_status
    echo && read -rp "请输入您的选择 [0-29]：" num

    case "${num}" in
        0)
            exit 0
            ;;
        1)
            check_uninstall && install_panel
            ;;
        2)
            check_install && update
            ;;
        3)
            check_install && update_dev
            ;;
        4)
            check_install && update_menu
            ;;
        5)
            check_install && legacy_version
            ;;
        6)
            check_install && uninstall
            ;;
        7)
            check_install && reset_user
            ;;
        8)
            check_install && reset_webbasepath
            ;;
        9)
            check_install && reset_config
            ;;
        10)
            check_install && set_port
            ;;
        11)
            check_install && check_config
            ;;
        12)
            check_install && start
            ;;
        13)
            check_install && stop
            ;;
        14)
            check_install && restart
            ;;
        15)
            check_install && restart_xray
            ;;
        16)
            check_install && status
            ;;
        17)
            check_install && show_log
            ;;
        18)
            check_install && enable
            ;;
        19)
            check_install && disable
            ;;
        20)
            ssl_cert_issue_main
            ;;
        21)
            ssl_cert_issue_CF
            ;;
        22)
            iplimit_main
            ;;
        23)
            firewall_menu
            ;;
        24)
            SSH_port_forwarding
            ;;
        25)
            postgresql_menu
            ;;
        26)
            bbr_menu
            ;;
        27)
            update_geo
            ;;
        28)
            run_speedtest
            ;;
        29)
            run_librespeed
            ;;
        *)
            LOGE "请输入正确的数字 [0-29]"
            ;;
    esac
}

if [[ $# -gt 0 ]]; then
    case $1 in
        "start")
            check_install 0 && start 0
            ;;
        "stop")
            check_install 0 && stop 0
            ;;
        "restart")
            check_install 0 && restart 0
            ;;
        "restart-xray")
            check_install 0 && restart_xray 0
            ;;
        "status")
            check_install 0 && status 0
            ;;
        "settings")
            check_install 0 && check_config 0
            ;;
        "enable")
            check_install 0 && enable 0
            ;;
        "disable")
            check_install 0 && disable 0
            ;;
        "log")
            check_install 0 && show_log 0
            ;;
        "banlog")
            check_install 0 && show_banlog 0
            ;;
        "setup-fail2ban")
            setup_fail2ban_for_lifecycle "${2:-update}"
            ;;
        "refresh-ip-ssl-job")
            ip_ssl_refresh_runner /root/cert/ip
            ;;
        "restore-ip-ssl-job")
            restore_ip_ssl_job /root/cert/ip /root/.acme.sh
            ;;
        "update")
            check_install 0 && update 0
            ;;
        "update-dev")
            check_install 0 && update_dev 0
            ;;
        "legacy")
            check_install 0 && legacy_version 0
            ;;
        "install")
            check_uninstall 0 && install_panel 0
            ;;
        "uninstall")
            check_install 0 && uninstall 0
            ;;
        "update-all-geofiles")
            geo_updated=0
            if check_install 0 && update_all_geofiles 0; then
                [[ $geo_updated -eq 0 ]] || restart 0
            fi
            ;;
        "migrateDB")
            migrate_db "$2" "$3"
            ;;
        "pgclient")
            pg_upgrade_client "$2"
            ;;
        *) show_usage ;;
    esac
else
    show_menu
fi
