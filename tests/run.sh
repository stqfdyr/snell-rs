#!/bin/sh
# 全部测试；给出官方 snell-server 的路径时，same 组再对官方跑一遍
set -eu
cd "$(dirname "$0")/.."
cargo test --quiet
[ $# -eq 0 ] || SNELL_SERVER=$1 cargo test --quiet --test server same::
