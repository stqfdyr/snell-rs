#!/bin/sh
# 全部测试，需要 root；给出官方 snell-server 的绝对路径时，same 组再对官方跑一遍
set -eu
cd "$(dirname "$0")/.."
cargo test --quiet
# 本机有多个公网地址的情形，放在单独的网络命名空间里测
unshare --net sh -euc '
    ip link set lo up
    ip link add wan type dummy
    ip address add 203.0.113.10/24 dev wan
    ip address add 203.0.113.11/24 dev wan
    ip address add 2001:db8::10/64 dev wan nodad
    ip address add 2001:db8::11/64 dev wan nodad
    ip link set wan up
    ip route add default dev wan
    ip route add local 2001:db8:1::/64 dev lo
    # 内核默认只在往外连时用 Fast Open，3 是监听口也用
    echo 3 > /proc/sys/net/ipv4/tcp_fastopen
    cargo test --quiet --test server -- --ignored
    [ $# -eq 0 ] || SNELL_SERVER=$1 cargo test --quiet --test server same:: -- --ignored
' sh "$@"
[ $# -eq 0 ] || SNELL_SERVER=$1 cargo test --quiet --test server same::
