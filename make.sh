#!/usr/bin/env bash

set -o pipefail

export CC=clang
export LUAJIT_PREFIX=/opt/luajit21
export LUAJIT_LIB=$LUAJIT_PREFIX/lib
export LD_LIBRARY_PATH=$LUAJIT_LIB:$LD_LIBRARY_PATH
export LUAJIT_INC=$LUAJIT_PREFIX/include/luajit-2.1
export LUA_INCLUDE_DIR=$LUAJIT_INC
#export PCRE_VER=8.45
#export PCRE_PREFIX=/opt/pcre
#export PCRE_LIB=$PCRE_PREFIX/lib
#export PCRE_INC=$PCRE_PREFIX/include

export PCRE2_VER=10.46
export PCRE2_PREFIX=/opt/pcre2
export PCRE2_LIB=$PCRE2_PREFIX/lib
export PCRE2_INC=$PCRE2_PREFIX/include

export OPENSSL_PREFIX=/opt/ssl3
export OPENSSL_LIB=$OPENSSL_PREFIX/lib
export OPENSSL_INC=$OPENSSL_PREFIX/include
export JOBS=3
export NGX_BUILD_JOBS=$JOBS
export TEST_NGINX_SLEEP=0.006
export NGINX_VERSION=1.31.9
export OPENSSL_VER=3.5.6
export MALLOC_PERTURB_=33

#export TEST_NGINX_USE_VALGRIND=1
#export TEST_NGINX_VALGRIND_EXIT_ON_FIRST_ERR=1
export TEST_NGINX_RANDOMIZE=1
#export TEST_NGINX_NO_CLEAN=1
#export TEST_NGINX_USE_HUP=1

#export TEST_NGINX_CHECK_LEAK=1
#export TEST_NGINX_CHECK_LEAK_COUNT=100

export PATH="$PWD/work/nginx/sbin:$PWD/../openresty-devel-utils:$PATH"
export NGX_BUILD_CC=$CC
reindex t/*.t > /dev/null 2>&1

unset NGX_BUILD_ASAN
rm -fr buildroot
sh util/build.sh "$NGINX_VERSION" 2>&1 | tee build.log || exit 1
export TEST_NGINX_BINARY="$PWD/work/nginx/sbin/nginx"
"$TEST_NGINX_BINARY" -V || exit 1
ldd "$TEST_NGINX_BINARY" | grep -E 'luajit|ssl|pcre'
MOCKEAGAIN_SO=$PWD/../mockeagain/mockeagain.so
export LD_LIBRARY_PATH=$PWD/../mockeagain:$LD_LIBRARY_PATH
export TEST_NGINX_RESOLVER=${TEST_NGINX_RESOLVER:-192.168.0.1}

failed_logs=()
run_tests() {
    local log=$1
    if ! prove -I../test-nginx/lib -I../test-nginx/inc -j10 -I. -It/lib -r t/ \
        2>&1 | tee "$log"; then
        failed_logs+=("$log")
    fi
}

run_tests test.log
for mode in rw w r; do
    TEST_NGINX_EVENT_TYPE=poll TEST_NGINX_POSTPONE_OUTPUT=1 \
        MOCKEAGAIN="$mode" LD_PRELOAD="$MOCKEAGAIN_SO" run_tests "mocke_$mode.log"
done

# Build a fresh, instrumented binary for the ASan run.
export NGX_BUILD_ASAN=1
export ASAN_OPTIONS='detect_leaks=0:halt_on_error=1'
rm -fr buildroot
sh util/build.sh "$NGINX_VERSION" 2>&1 | tee build-asan.log || exit 1
if ! nm "$TEST_NGINX_BINARY" | grep -E '[[:space:]]__asan_init$' > /dev/null; then
    echo "ASan instrumentation missing from $TEST_NGINX_BINARY" >&2
    exit 1
fi

export TEST_NGINX_GC_STRESS=1
#export TEST_NGINX_INIT_BY_LUA="debug.sethook(function () collectgarbage() end, 'l') jit.off() require 'resty.core' require('resty.core.base').set_string_buf_size(1) require('resty.core.regex').set_buf_grow_ratio(1)"
export TEST_NGINX_TIMEOUT=30
run_tests asan.log

if (( ${#failed_logs[@]} )); then
    printf 'Failed test run: %s\n' "${failed_logs[@]}" >&2
    exit 1
fi

#prove -j1 -I. -r  t/068-socket-keepalive.t
#prove -j1 -I. -r  t/066-socket-receiveuntil.t
